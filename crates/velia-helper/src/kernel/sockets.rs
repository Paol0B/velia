//! Destroys the sockets that keep a withdrawn split mark,
//! through `sock_diag` netlink: `SOCK_DIAG_BY_FAMILY` dumps TCP and
//! UDP sockets of IPv4 and IPv6 with their fwmark and cgroup id, and
//! `SOCK_DESTROY` closes one by its exact identity (addresses, ports,
//! interface and cookie). The netlink socket comes from `rustix`'s safe API,
//! which also gives the sender of each reply (only the kernel, port 0, is
//! accepted); the messages are built and read here, byte by byte, each
//! reply checked against its request's sequence number.
//!
//! After the destruction the TCP sockets are dumped again: a doomed TCP
//! socket still there is an error (the kernel answers `ENOENT` also when the
//! lookup finds a sibling socket whose cookie differs). UDP cannot be
//! checked that way: an aborted UDP socket bound to an explicit port stays
//! in the dump and may send again, and one that was auto-bound leaves the
//! dump and comes back on a new port at its next send; neither proves or
//! disproves the destruction. The guard program is what stops UDP.
//!
//! Scope, strictly: mark equal to the fwmark, cgroup inside the owner's
//! `user-<uid>.slice` tree, none of its ancestors of levels 3 to 5 still
//! marked, not the daemon's cgroup, not bound to a loopback address. A TCP
//! socket stays closed; a UDP socket gets the error once and may send again,
//! which the guard program then drops (`bpf/split.bpf.c`).

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::Duration;

use rustix::net::netlink::{SOCK_DIAG, SocketAddrNetlink};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType, recvfrom, send, socket};

use super::KernelError;
use crate::nft::FWMARK;
use crate::split::CgroupNode;
use crate::split::cgroups::walk;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const SOCK_DESTROY: u16 = 21;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const INET_DIAG_MARK: u16 = 15;
const INET_DIAG_CGROUP_ID: u16 = 21;
const TCP_CLOSE: u8 = 7;
const TCP_BOUND_INACTIVE: u8 = 13;
/// Every TCP state but TIME_WAIT (6) and NEW_SYN_RECV (12), which are not
/// full sockets and cannot be destroyed, and CLOSE (7) and BOUND_INACTIVE
/// (13), which send nothing. A socket bound to a fixed port (a listener, or
/// a client that called `bind()`) stays in the bind table after
/// `SOCK_DESTROY` and is dumped in one of those two states, with its cookie
/// and mark; were it asked for, the check after the destruction would take
/// it for a survivor (seen in the VM on 7.2.11). If it connects or listens
/// again, its marked packets meet the guard program.
const TCP_STATES: u32 = !((1 << 6) | (1 << TCP_CLOSE) | (1 << 12) | (1 << TCP_BOUND_INACTIVE));
const ALL_STATES: u32 = u32::MAX;
const ENOENT: i32 = 2;

const HEADER: usize = 16;
const SOCKID: usize = 48;
const REQUEST: usize = 8 + SOCKID;
const DIAG_MSG: usize = 4 + SOCKID + 20;

/// One socket of a dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiagSocket {
    pub family: u8,
    pub protocol: u8,
    /// `inet_diag_sockid`, as the kernel gave it: what `SOCK_DESTROY` needs.
    pub id: [u8; SOCKID],
    pub mark: Option<u32>,
    pub cgroup: Option<u64>,
    /// `idiag_state`: a TCP state, or 7 (CLOSE) for an unconnected UDP
    /// socket.
    pub state: u8,
}

impl DiagSocket {
    fn local_address(&self) -> IpAddr {
        let src = &self.id[4..20];
        if self.family == AF_INET {
            IpAddr::V4(Ipv4Addr::new(src[0], src[1], src[2], src[3]))
        } else {
            let mut b = [0u8; 16];
            b.copy_from_slice(src);
            IpAddr::V6(Ipv6Addr::from(b))
        }
    }

    /// Bound to a loopback address: it can only talk to this machine.
    fn is_loopback(&self) -> bool {
        match self.local_address() {
            IpAddr::V4(a) => a.is_loopback(),
            IpAddr::V6(a) => a.is_loopback() || a.to_ipv4_mapped().is_some_and(|v| v.is_loopback()),
        }
    }
}

/// A netlink message: header, then `body`.
fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER + body.len()).expect("a small message");
    let mut m = Vec::with_capacity(HEADER + body.len());
    m.extend_from_slice(&len.to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(body);
    m
}

/// `inet_diag_req_v2`.
fn request(family: u8, protocol: u8, states: u32, id: &[u8; SOCKID]) -> Vec<u8> {
    let mut r = Vec::with_capacity(REQUEST);
    r.extend_from_slice(&[family, protocol, 0, 0]);
    r.extend_from_slice(&states.to_ne_bytes());
    r.extend_from_slice(id);
    r
}

pub(crate) fn dump_request(family: u8, protocol: u8, seq: u32) -> Vec<u8> {
    let states = if protocol == IPPROTO_TCP {
        TCP_STATES
    } else {
        ALL_STATES
    };
    message(
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &request(family, protocol, states, &[0; SOCKID]),
    )
}

pub(crate) fn destroy_request(socket: &DiagSocket, seq: u32) -> Vec<u8> {
    message(
        SOCK_DESTROY,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        &request(socket.family, socket.protocol, ALL_STATES, &socket.id),
    )
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn malformed() -> KernelError {
    KernelError::Socket("malformed sock_diag reply".to_owned())
}

impl DiagSocket {
    /// A TCP socket that sends nothing: closed, or only bound. The request
    /// leaves these states out; this is the check for a kernel that lists
    /// one anyway. Not for UDP, whose unconnected sockets are all CLOSE.
    fn is_idle_tcp(&self) -> bool {
        self.protocol == IPPROTO_TCP && matches!(self.state, TCP_CLOSE | TCP_BOUND_INACTIVE)
    }

    /// The kernel's cookie of the socket: unique while it lives.
    fn cookie(&self) -> &[u8] {
        &self.id[40..48]
    }
}

/// What one read of the netlink socket held.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reply {
    pub sockets: Vec<DiagSocket>,
    /// `NLMSG_DONE` came: the dump is complete.
    pub done: bool,
    /// The errors of `NLMSG_ERROR` messages (0 is an acknowledgement).
    pub errors: Vec<i32>,
}

/// A netlink error code: 0 or a negative errno. Returns the errno (0 for
/// an acknowledgement); anything else is malformed.
fn errno(body: &[u8]) -> Result<i32, KernelError> {
    let code = i32::from_ne_bytes(
        body.get(..4)
            .ok_or_else(malformed)?
            .try_into()
            .map_err(|_| malformed())?,
    );
    if code > 0 {
        return Err(malformed());
    }
    code.checked_neg().ok_or_else(malformed)
}

/// Reads the messages of one datagram from the kernel, the reply to the
/// request numbered `seq`. A message of another request is an error, and so
/// is an `NLMSG_DONE` that carries an error: the dump stopped midway.
pub(crate) fn parse(buf: &[u8], protocol: u8, seq: u32) -> Result<Reply, KernelError> {
    let mut reply = Reply::default();
    let mut at = 0;
    while at + HEADER <= buf.len() {
        let len = u32_at(buf, at).ok_or_else(malformed)? as usize;
        let kind = u16_at(buf, at + 4).ok_or_else(malformed)?;
        if len < HEADER || at + len > buf.len() {
            return Err(malformed());
        }
        if u32_at(buf, at + 8) != Some(seq) {
            return Err(KernelError::Socket(
                "a sock_diag reply to another request".to_owned(),
            ));
        }
        let body = &buf[at + HEADER..at + len];
        match kind {
            NLMSG_DONE => {
                if body.len() >= 4 {
                    let e = errno(body)?;
                    if e != 0 {
                        return Err(KernelError::Socket(format!(
                            "sock_diag dump stopped: errno {e}"
                        )));
                    }
                }
                reply.done = true;
            }
            NLMSG_ERROR => reply.errors.push(errno(body)?),
            SOCK_DIAG_BY_FAMILY => reply.sockets.push(diag_socket(body, protocol)?),
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(reply)
}

/// `inet_diag_msg` and its attributes.
fn diag_socket(body: &[u8], protocol: u8) -> Result<DiagSocket, KernelError> {
    if body.len() < DIAG_MSG {
        return Err(malformed());
    }
    let mut id = [0u8; SOCKID];
    id.copy_from_slice(&body[4..4 + SOCKID]);
    let mut socket = DiagSocket {
        family: body[0],
        state: body[1],
        protocol,
        id,
        mark: None,
        cgroup: None,
    };
    let mut at = DIAG_MSG;
    while at + 4 <= body.len() {
        let len = usize::from(u16_at(body, at).ok_or_else(malformed)?);
        let kind = u16_at(body, at + 2).ok_or_else(malformed)? & 0x3fff;
        if len < 4 || at + len > body.len() {
            return Err(malformed());
        }
        // A value is read only from an attribute that holds all of it.
        match kind {
            INET_DIAG_MARK if len >= 8 => socket.mark = u32_at(body, at + 4),
            INET_DIAG_CGROUP_ID if len >= 12 => socket.cgroup = u64_at(body, at + 4),
            INET_DIAG_MARK | INET_DIAG_CGROUP_ID => return Err(malformed()),
            _ => {}
        }
        at += (len + 3) & !3;
    }
    Ok(socket)
}

/// The ids of a cgroup's ancestors at levels 3 to 5, from the tree.
fn ancestors(node: &CgroupNode, by_path: &HashMap<&str, u64>) -> Vec<u64> {
    let parts: Vec<&str> = node.path.split('/').collect();
    (3..=5)
        .filter(|&level| level <= parts.len())
        .filter_map(|level| by_path.get(parts[..level].join("/").as_str()).copied())
        .collect()
}

/// The sockets to destroy (the scope of the module comment).
pub(crate) fn doomed<'a>(
    sockets: &'a [DiagSocket],
    tree: &[CgroupNode],
    uid: u32,
    keep: &BTreeSet<u64>,
    daemon_cgroup: Option<&str>,
) -> Result<Vec<&'a DiagSocket>, KernelError> {
    let by_path: HashMap<&str, u64> = tree.iter().map(|n| (n.path.as_str(), n.id)).collect();
    let by_id: HashMap<u64, &CgroupNode> = tree.iter().map(|n| (n.id, n)).collect();
    let canonical =
        format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice/velia-daemon.service");
    let is_daemon = |path: &str| {
        [Some(canonical.as_str()), daemon_cgroup]
            .into_iter()
            .flatten()
            .any(|d| path == d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/')))
    };
    let mut out = Vec::new();
    for socket in sockets
        .iter()
        .filter(|s| s.mark == Some(FWMARK) && !s.is_idle_tcp())
    {
        let cgroup = socket.cgroup.ok_or_else(|| {
            KernelError::Socket(
                "the kernel reports no cgroup id for sockets (5.9 or later needed)".to_owned(),
            )
        })?;
        let Some(node) = by_id.get(&cgroup) else {
            // Outside the owner's tree, or a cgroup already gone.
            continue;
        };
        if ancestors(node, &by_path).iter().any(|a| keep.contains(a))
            || is_daemon(&node.path)
            || socket.is_loopback()
        {
            continue;
        }
        out.push(socket);
    }
    Ok(out)
}

/// A `sock_diag` netlink socket.
struct Diag {
    fd: OwnedFd,
    seq: u32,
    buffer: Vec<u8>,
}

fn io(what: &str, e: impl std::fmt::Display) -> KernelError {
    KernelError::Socket(format!("sock_diag {what}: {e}"))
}

impl Diag {
    fn open() -> Result<Self, KernelError> {
        let fd = socket(AddressFamily::NETLINK, SocketType::DGRAM, Some(SOCK_DIAG))
            .map_err(|e| io("socket", e))?;
        set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_secs(5)))
            .map_err(|e| io("timeout", e))?;
        Ok(Diag {
            fd,
            seq: 0,
            buffer: vec![0; 64 * 1024],
        })
    }

    fn request(&mut self, message: impl FnOnce(u32) -> Vec<u8>) -> Result<u32, KernelError> {
        self.seq += 1;
        send(&self.fd, &message(self.seq), SendFlags::empty()).map_err(|e| io("send", e))?;
        Ok(self.seq)
    }

    /// One datagram, from the kernel only, whole.
    fn read(&mut self, protocol: u8, seq: u32) -> Result<Reply, KernelError> {
        let (_, len, from) = recvfrom(&self.fd, &mut self.buffer[..], RecvFlags::TRUNC)
            .map_err(|e| io("read", e))?;
        let from = from
            .and_then(|a| SocketAddrNetlink::try_from(a).ok())
            .ok_or_else(|| KernelError::Socket("a sock_diag reply with no sender".to_owned()))?;
        if from.pid() != 0 {
            return Err(KernelError::Socket(format!(
                "a sock_diag reply from port {}, not the kernel",
                from.pid()
            )));
        }
        if len > self.buffer.len() {
            return Err(KernelError::Socket("a sock_diag reply too long".to_owned()));
        }
        parse(&self.buffer[..len], protocol, seq)
    }

    fn dump(&mut self, family: u8, protocol: u8) -> Result<Vec<DiagSocket>, KernelError> {
        let seq = self.request(|seq| dump_request(family, protocol, seq))?;
        let mut sockets = Vec::new();
        loop {
            let reply = self.read(protocol, seq)?;
            if let Some(&e) = reply.errors.iter().find(|&&e| e != 0) {
                return Err(KernelError::Socket(format!("sock_diag dump: errno {e}")));
            }
            sockets.extend(reply.sockets);
            if reply.done {
                return Ok(sockets);
            }
        }
    }

    /// `ENOENT` (gone meanwhile, or a sibling socket found) is checked by
    /// the dump that follows the destruction.
    fn destroy(&mut self, socket: &DiagSocket) -> Result<(), KernelError> {
        let seq = self.request(|seq| destroy_request(socket, seq))?;
        let reply = self.read(socket.protocol, seq)?;
        match reply.errors.first() {
            Some(0) => Ok(()),
            Some(&e) if e == ENOENT => Ok(()),
            Some(&e) => Err(KernelError::Socket(format!("SOCK_DESTROY: errno {e}"))),
            None => Err(malformed()),
        }
    }
}

/// The marked sockets of every family and protocol. Sockets without any
/// mark attribute mean the kernel hides marks (no `CAP_NET_ADMIN`): an
/// error, never "nothing marked".
fn marked(diag: &mut Diag, protocols: &[u8]) -> Result<Vec<DiagSocket>, KernelError> {
    let mut all = Vec::new();
    for family in [AF_INET, AF_INET6] {
        for &protocol in protocols {
            all.extend(diag.dump(family, protocol)?);
        }
    }
    check_marks_visible(&all)?;
    Ok(all.into_iter().filter(|s| s.mark == Some(FWMARK)).collect())
}

fn check_marks_visible(sockets: &[DiagSocket]) -> Result<(), KernelError> {
    if !sockets.is_empty() && sockets.iter().all(|s| s.mark.is_none()) {
        return Err(KernelError::Socket(
            "the kernel reports no socket marks (CAP_NET_ADMIN needed)".to_owned(),
        ));
    }
    Ok(())
}

/// The doomed TCP sockets that a dump taken after their destruction still
/// shows in a state that can send. One that comes back closed or only bound
/// is not a survivor.
fn survivors<'a>(doomed: &[&'a DiagSocket], after: &[DiagSocket]) -> Vec<&'a DiagSocket> {
    doomed
        .iter()
        .filter(|d| d.protocol == IPPROTO_TCP)
        .filter(|d| {
            after
                .iter()
                .any(|a| a.family == d.family && a.cookie() == d.cookie() && !a.is_idle_tcp())
        })
        .copied()
        .collect()
}

/// Destroys the owner's sockets that carry the fwmark while no ancestor of
/// their cgroup is in `keep` (the module comment), then checks that no
/// doomed TCP socket is left. Returns how many. The tree is read only when a
/// socket carries the mark.
pub(super) fn drop_marked(
    root: &Path,
    uid: u32,
    keep: &BTreeSet<u64>,
    daemon_cgroup: Option<&str>,
) -> Result<usize, KernelError> {
    let mut diag = Diag::open()?;
    let sockets = marked(&mut diag, &[IPPROTO_TCP, IPPROTO_UDP])?;
    if sockets.is_empty() {
        return Ok(0);
    }
    let tree = walk(root, uid)?;
    let doomed = doomed(&sockets, &tree, uid, keep, daemon_cgroup)?;
    for socket in &doomed {
        diag.destroy(socket)?;
    }
    if doomed.iter().any(|d| d.protocol == IPPROTO_TCP) {
        let after = marked(&mut diag, &[IPPROTO_TCP])?;
        let left = survivors(&doomed, &after);
        if !left.is_empty() {
            let states: Vec<u8> = after
                .iter()
                .filter(|a| left.iter().any(|l| l.cookie() == a.cookie()))
                .map(|a| a.state)
                .collect();
            return Err(KernelError::Socket(format!(
                "{} marked TCP socket(s) survived SOCK_DESTROY (states {states:?})",
                left.len()
            )));
        }
    }
    Ok(doomed.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = 4 + payload.len();
        let mut a = Vec::new();
        a.extend_from_slice(&u16::try_from(len).unwrap().to_ne_bytes());
        a.extend_from_slice(&kind.to_ne_bytes());
        a.extend_from_slice(payload);
        while a.len() % 4 != 0 {
            a.push(0);
        }
        a
    }

    fn diag(family: u8, src: [u8; 4], mark: Option<u32>, cgroup: Option<u64>) -> Vec<u8> {
        let mut body = vec![family, 1, 0, 0];
        let mut id = [0u8; SOCKID];
        id[0..2].copy_from_slice(&4242u16.to_be_bytes());
        id[4..8].copy_from_slice(&src);
        id[40..44].copy_from_slice(&7u32.to_ne_bytes());
        body.extend_from_slice(&id);
        body.extend_from_slice(&[0u8; 20]);
        if let Some(m) = mark {
            body.extend(attr(INET_DIAG_MARK, &m.to_ne_bytes()));
        }
        body.extend(attr(5, &[1])); // TOS: ignored
        if let Some(c) = cgroup {
            body.extend(attr(INET_DIAG_CGROUP_ID, &c.to_ne_bytes()));
        }
        message(SOCK_DIAG_BY_FAMILY, 0x2, 1, &body)
    }

    fn sock(family: u8, src: [u8; 4], mark: Option<u32>, cgroup: Option<u64>) -> DiagSocket {
        let reply = parse(&diag(family, src, mark, cgroup), IPPROTO_UDP, 1).unwrap();
        reply.sockets[0].clone()
    }

    #[test]
    fn requests_have_the_kernel_layout() {
        let dump = dump_request(AF_INET6, IPPROTO_TCP, 9);
        assert_eq!(dump.len(), HEADER + REQUEST);
        assert_eq!(u32_at(&dump, 0), Some(72));
        assert_eq!(u16_at(&dump, 4), Some(SOCK_DIAG_BY_FAMILY));
        assert_eq!(u16_at(&dump, 6), Some(NLM_F_REQUEST | NLM_F_DUMP));
        assert_eq!(u32_at(&dump, 8), Some(9));
        assert_eq!(&dump[16..20], &[AF_INET6, IPPROTO_TCP, 0, 0]);
        assert_eq!(u32_at(&dump, 20), Some(TCP_STATES));
        let s = sock(AF_INET, [10, 0, 0, 1], Some(FWMARK), Some(5));
        let destroy = destroy_request(&s, 3);
        assert_eq!(u16_at(&destroy, 4), Some(SOCK_DESTROY));
        assert_eq!(u16_at(&destroy, 6), Some(NLM_F_REQUEST | NLM_F_ACK));
        assert_eq!(&destroy[16..18], &[AF_INET, IPPROTO_UDP]);
        assert_eq!(&destroy[24..], &s.id);
    }

    #[test]
    fn replies_are_read_with_their_attributes() {
        let mut buf = diag(AF_INET, [10, 0, 0, 1], Some(FWMARK), Some(77));
        buf.extend(diag(AF_INET, [10, 0, 0, 2], None, Some(78)));
        buf.extend(message(NLMSG_DONE, 0x2, 1, &0i32.to_ne_bytes()));
        let reply = parse(&buf, IPPROTO_UDP, 1).unwrap();
        assert!(reply.done);
        assert_eq!(reply.sockets.len(), 2);
        assert_eq!(reply.sockets[0].mark, Some(FWMARK));
        assert_eq!(reply.sockets[0].cgroup, Some(77));
        assert_eq!(reply.sockets[1].mark, None);
        let mut err = (-ENOENT).to_ne_bytes().to_vec();
        err.extend_from_slice(&[0; HEADER]);
        let ack = parse(&message(NLMSG_ERROR, 0, 2, &err), IPPROTO_TCP, 2).unwrap();
        assert_eq!(ack.errors, vec![ENOENT]);
        // Cut short: an error, never a panic.
        assert!(parse(&buf[..buf.len() - 30], IPPROTO_UDP, 1).is_err());
        assert!(parse(&[0xff; 20], IPPROTO_UDP, 1).is_err());
    }

    fn node(level: u8, path: &str, id: u64) -> CgroupNode {
        CgroupNode {
            level,
            path: path.to_owned(),
            id,
        }
    }

    #[test]
    fn only_withdrawn_marks_of_the_owner_go() {
        let m = "user.slice/user-1000.slice/user@1000.service";
        let tree = vec![
            node(3, m, 31),
            node(4, &format!("{m}/app.slice"), 41),
            node(5, &format!("{m}/app.slice/app-a@1.service"), 51),
            node(6, &format!("{m}/app.slice/app-a@1.service/child"), 61),
            node(5, &format!("{m}/app.slice/app-b@1.service"), 52),
            node(5, &format!("{m}/app.slice/velia-daemon.service"), 54),
            node(5, &format!("{m}/app.slice/other-daemon.service"), 55),
            node(6, &format!("{m}/app.slice/other-daemon.service/x"), 65),
        ];
        let lan = [192, 0, 2, 1];
        let sockets = vec![
            sock(AF_INET, lan, Some(FWMARK), Some(61)), // child of a, withdrawn
            sock(AF_INET, lan, Some(FWMARK), Some(52)), // b, still marked
            sock(AF_INET, lan, Some(FWMARK), Some(54)), // the daemon
            sock(AF_INET, lan, Some(FWMARK), Some(65)), // inside the daemon given
            sock(AF_INET, lan, Some(FWMARK), Some(999)), // not in the tree
            sock(AF_INET, lan, Some(1), Some(51)),      // another mark
            sock(AF_INET, lan, None, Some(51)),         // no mark
            sock(AF_INET, [127, 0, 0, 1], Some(FWMARK), Some(51)), // loopback
            sock(AF_INET, [0, 0, 0, 0], Some(FWMARK), Some(51)), // a, withdrawn
        ];
        let keep: BTreeSet<u64> = [52].into();
        let daemon = format!("{m}/app.slice/other-daemon.service");
        let doomed = doomed(&sockets, &tree, 1000, &keep, Some(&daemon)).unwrap();
        let doomed: Vec<_> = doomed.iter().map(|s| s.cgroup.unwrap()).collect();
        assert_eq!(doomed, vec![61, 51]);
        // Keeping a's level 5 ancestor keeps its child too.
        let keep: BTreeSet<u64> = [51, 52].into();
        assert!(
            super::doomed(&sockets, &tree, 1000, &keep, Some(&daemon))
                .unwrap()
                .is_empty()
        );
        // Without the daemon given, only the canonical one is spared.
        assert_eq!(doomed_ids(&sockets, &tree, &keep), vec![65]);
        // A marked socket without a cgroup id: an error, never a guess.
        let blind = vec![sock(AF_INET, lan, Some(FWMARK), None)];
        assert!(super::doomed(&blind, &tree, 1000, &keep, None).is_err());
    }

    fn doomed_ids(sockets: &[DiagSocket], tree: &[CgroupNode], keep: &BTreeSet<u64>) -> Vec<u64> {
        doomed(sockets, tree, 1000, keep, None)
            .unwrap()
            .iter()
            .map(|s| s.cgroup.unwrap())
            .collect()
    }

    #[test]
    fn replies_are_checked_strictly() {
        let one = diag(AF_INET, [10, 0, 0, 1], Some(FWMARK), Some(77));
        // Another request's reply.
        assert!(parse(&one, IPPROTO_UDP, 2).is_err());
        // A dump that stopped midway: NLMSG_DONE with an error.
        let stopped = message(NLMSG_DONE, 0x2, 1, &(-16i32).to_ne_bytes());
        assert!(parse(&stopped, IPPROTO_UDP, 1).is_err());
        let done = message(NLMSG_DONE, 0x2, 1, &0i32.to_ne_bytes());
        assert!(parse(&done, IPPROTO_UDP, 1).unwrap().done);
        // Error codes: negative errnos only, no overflow.
        for bad in [i32::MIN, 5] {
            let mut body = bad.to_ne_bytes().to_vec();
            body.extend_from_slice(&[0; HEADER]);
            assert!(
                parse(&message(NLMSG_ERROR, 0, 1, &body), IPPROTO_UDP, 1).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn short_attributes_are_refused() {
        let mut body = vec![AF_INET, 1, 0, 0];
        body.extend_from_slice(&[0u8; SOCKID]);
        body.extend_from_slice(&[0u8; 20]);
        // A mark attribute with 2 bytes of payload, then a cgroup id.
        let mut short = Vec::new();
        short.extend_from_slice(&6u16.to_ne_bytes());
        short.extend_from_slice(&INET_DIAG_MARK.to_ne_bytes());
        short.extend_from_slice(&[0x41, 0x4c, 0, 0]);
        body.extend(short);
        body.extend(attr(INET_DIAG_CGROUP_ID, &77u64.to_ne_bytes()));
        assert!(parse(&message(SOCK_DIAG_BY_FAMILY, 2, 1, &body), IPPROTO_UDP, 1).is_err());
        let mut body = vec![AF_INET, 1, 0, 0];
        body.extend_from_slice(&[0u8; SOCKID + 20]);
        body.extend(attr(INET_DIAG_CGROUP_ID, &[1, 2, 3, 4]));
        assert!(parse(&message(SOCK_DIAG_BY_FAMILY, 2, 1, &body), IPPROTO_UDP, 1).is_err());
    }

    #[test]
    fn hidden_marks_are_an_error() {
        assert!(check_marks_visible(&[]).is_ok());
        let unmarked = sock(AF_INET, [10, 0, 0, 1], None, Some(5));
        assert!(check_marks_visible(std::slice::from_ref(&unmarked)).is_err());
        let marked = sock(AF_INET, [10, 0, 0, 2], Some(0), Some(5));
        assert!(check_marks_visible(&[unmarked, marked]).is_ok());
    }

    #[test]
    fn a_tcp_socket_still_there_is_a_survivor() {
        let mut tcp = sock(AF_INET, [10, 0, 0, 1], Some(FWMARK), Some(5));
        tcp.protocol = IPPROTO_TCP;
        tcp.id[40..48].copy_from_slice(&1u64.to_ne_bytes());
        let mut other = tcp.clone();
        other.id[40..48].copy_from_slice(&2u64.to_ne_bytes());
        let mut udp = tcp.clone();
        udp.protocol = IPPROTO_UDP;
        assert_eq!(
            survivors(&[&tcp, &udp], &[tcp.clone(), udp.clone()]),
            vec![&tcp]
        );
        assert!(survivors(&[&tcp], &[other]).is_empty());
    }

    #[test]
    fn a_destroyed_socket_that_stays_bound_is_not_a_survivor() {
        let mut tcp = sock(AF_INET, [10, 0, 0, 1], Some(FWMARK), Some(5));
        tcp.protocol = IPPROTO_TCP;
        tcp.state = 1;
        tcp.id[40..48].copy_from_slice(&9u64.to_ne_bytes());
        let back = |state: u8| {
            let mut a = tcp.clone();
            a.state = state;
            a
        };
        // Closed (7) or only bound (13): sends nothing, not a survivor.
        for idle in [TCP_CLOSE, TCP_BOUND_INACTIVE] {
            assert!(survivors(&[&tcp], &[back(idle)]).is_empty(), "{idle}");
        }
        // Established (1) or listening (10): can still send, a survivor.
        for live in [1, 10] {
            assert_eq!(survivors(&[&tcp], &[back(live)]), vec![&tcp], "{live}");
        }
        // The request leaves both idle states out, and the dead ones.
        for state in [6, TCP_CLOSE, 12, TCP_BOUND_INACTIVE] {
            assert_eq!(TCP_STATES & (1 << state), 0, "{state}");
        }
        for state in [1, 2, 3, 4, 5, 8, 9, 10, 11] {
            assert_ne!(TCP_STATES & (1 << state), 0, "{state}");
        }
    }

    #[test]
    fn idle_tcp_is_never_doomed_but_udp_close_is() {
        let m = "user.slice/user-1000.slice/user@1000.service/app.slice/app-a@1.service";
        let tree = vec![node(5, m, 51)];
        let lan = [192, 0, 2, 1];
        let mut bound = sock(AF_INET, lan, Some(FWMARK), Some(51));
        bound.protocol = IPPROTO_TCP;
        bound.state = TCP_BOUND_INACTIVE;
        let mut listening = bound.clone();
        listening.state = 10;
        let mut udp = sock(AF_INET, lan, Some(FWMARK), Some(51));
        udp.state = TCP_CLOSE;
        let sockets = [bound, listening, udp];
        let doomed = doomed(&sockets, &tree, 1000, &BTreeSet::new(), None).unwrap();
        let states: Vec<(u8, u8)> = doomed.iter().map(|s| (s.protocol, s.state)).collect();
        assert_eq!(states, vec![(IPPROTO_TCP, 10), (IPPROTO_UDP, TCP_CLOSE)]);
    }
}
