//! The kernel through `/usr/sbin/nft` and `/usr/sbin/ip`: argv without a
//! shell, an empty environment, the input on standard input, 10 s at most.
//! The eBPF program goes through aya ([`super::bpf`]).

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::{Kernel, KernelError, SplitMemory, WriteLock, bpf, rules, sockets};
use crate::nft::{ApiException, IPV6_TABLE, NFT, TABLE};
use crate::policy::{Cidr, Split};
use crate::split::cgroups::CGROUP_ROOT;

const LIMIT: Duration = Duration::from_secs(10);
/// At most this much of a program's standard error goes into an error.
const MAX_STDERR: usize = 2048;

/// The real kernel. Needs `CAP_NET_ADMIN`, even to list, and `CAP_BPF` for
/// split tunneling. The eBPF attachment belongs to the process, as the
/// write lock does: every `LiveKernel` shares it.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveKernel;

/// The split writes of the process, as the eBPF attachment is.
static MEMORY: SplitMemory = SplitMemory::new();

/// Runs blocking kernel work (syscalls, the eBPF verifier, `/sys` reads) off
/// the runtime's threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, KernelError> + Send + 'static,
) -> Result<T, KernelError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| KernelError::Bpf(format!("the blocking task failed: {e}")))?
}

/// How a run of a program failed.
pub(super) enum Failure {
    /// It ran and exited with an error; the text is its standard error.
    Exited(String),
    /// It could not be started or read, or ran out of time.
    Other(KernelError),
}

impl From<Failure> for KernelError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Exited(text) => KernelError::Command(text),
            Failure::Other(e) => e,
        }
    }
}

/// `text` cut to [`MAX_STDERR`] bytes.
pub(super) fn cut(mut text: String) -> String {
    if text.len() > MAX_STDERR {
        let mut end = MAX_STDERR;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str(" [...]");
    }
    text
}

/// The program's standard error, cut to [`MAX_STDERR`] bytes.
fn stderr_text(output: &std::process::Output) -> String {
    let text = cut(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    if text.is_empty() {
        format!("exit status {}", output.status)
    } else {
        text
    }
}

/// Runs `program` (a fixed absolute path) with `args`, feeding `input`, and
/// returns its standard output.
pub(super) async fn run(
    program: &str,
    args: &[&str],
    input: Option<Vec<u8>>,
) -> Result<Vec<u8>, Failure> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // On the time limit the future is dropped, and the child with it.
        .kill_on_drop(true);
    let other = |text: String| Failure::Other(KernelError::Command(text));
    let run = async {
        let mut child = command
            .spawn()
            .map_err(|e| other(format!("cannot start {program}: {e}")))?;
        // A failed write (the program exited early) still waits for it: its
        // standard error says why.
        let mut write_error = None;
        if let Some(bytes) = input {
            match child.stdin.take() {
                Some(mut stdin) => {
                    if let Err(e) = stdin.write_all(&bytes).await {
                        write_error = Some(e);
                    }
                    // Closing stdin ends the input.
                    drop(stdin);
                }
                None => write_error = Some(std::io::Error::other("no stdin")),
            }
        }
        let output = child
            .wait_with_output()
            .await
            .map_err(|e| other(format!("cannot read the result of {program}: {e}")))?;
        if !output.status.success() {
            return Err(Failure::Exited(stderr_text(&output)));
        }
        if let Some(e) = write_error {
            return Err(other(format!("cannot write to {program}: {e}")));
        }
        Ok(output.stdout)
    };
    match tokio::time::timeout(LIMIT, run).await {
        Err(_) => Err(Failure::Other(KernelError::Timeout)),
        Ok(result) => result,
    }
}

impl Kernel for LiveKernel {
    async fn apply_rules(&self, _lock: &WriteLock<'_>, doc: &Value) -> Result<(), KernelError> {
        let bytes = serde_json::to_vec(doc)
            .map_err(|e| KernelError::Command(format!("cannot write the document: {e}")))?;
        Ok(run(NFT, &["-j", "-f", "-"], Some(bytes)).await.map(drop)?)
    }

    /// Only nft's refusal of the cgroup path is `KernelError::Cgroup`: that
    /// is the daemon gone between the check and the load.
    async fn apply_api_exception(
        &self,
        _lock: &WriteLock<'_>,
        exception: &ApiException,
    ) -> Result<(), KernelError> {
        let script = exception.script().as_bytes().to_vec();
        match run(NFT, &["-f", "-"], Some(script)).await {
            Ok(_) => Ok(()),
            Err(Failure::Exited(text)) if text.contains("cgroupv2 path fails") => {
                Err(KernelError::Cgroup(text))
            }
            Err(failure) => Err(failure.into()),
        }
    }

    async fn list_velia_tables(&self) -> Result<Vec<String>, KernelError> {
        let out = run(NFT, &["-j", "list", "tables"], None)
            .await
            .map_err(KernelError::from)?;
        let listing: Value = serde_json::from_slice(&out)
            .map_err(|e| KernelError::Command(format!("cannot read nft's listing: {e}")))?;
        let empty = Vec::new();
        let present = |family: &str, name: &str| {
            listing["nftables"]
                .as_array()
                .unwrap_or(&empty)
                .iter()
                .filter_map(|item| item.get("table"))
                .any(|t| t["family"] == family && t["name"] == name)
        };
        Ok([("inet", TABLE), ("ip6", IPV6_TABLE)]
            .into_iter()
            .filter(|(family, name)| present(family, name))
            .map(|(family, name)| format!("{family} {name}"))
            .collect())
    }

    fn split_owner(&self) -> Option<u32> {
        bpf::owner()
    }

    fn split_memory(&self) -> &SplitMemory {
        &MEMORY
    }

    async fn attach_split(&self, _lock: &WriteLock<'_>, uid: u32) -> Result<(), KernelError> {
        blocking(move || bpf::attach(uid)).await
    }

    async fn set_marked(
        &self,
        _lock: &WriteLock<'_>,
        ids: &BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        let ids = ids.clone();
        blocking(move || bpf::set_marked(&ids)).await
    }

    async fn retain_marked(
        &self,
        _lock: &WriteLock<'_>,
        keep: &BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        let keep = keep.clone();
        blocking(move || bpf::retain(&keep)).await
    }

    async fn drop_marked_sockets(
        &self,
        _lock: &WriteLock<'_>,
        uid: u32,
        keep: &BTreeSet<u64>,
        daemon_cgroup: Option<&str>,
    ) -> Result<usize, KernelError> {
        let keep = keep.clone();
        let daemon = daemon_cgroup.map(str::to_owned);
        blocking(move || {
            sockets::drop_marked(Path::new(CGROUP_ROOT), uid, &keep, daemon.as_deref())
        })
        .await
    }

    async fn detach_split(&self, _lock: &WriteLock<'_>) -> Result<(), KernelError> {
        blocking(bpf::detach).await
    }

    async fn find_guards(&self, _lock: &WriteLock<'_>) -> Result<Vec<u32>, KernelError> {
        blocking(bpf::find_guards).await
    }

    async fn remove_guards(&self, _lock: &WriteLock<'_>) -> Result<usize, KernelError> {
        blocking(bpf::remove_guards).await
    }

    async fn count_ip_rules(&self) -> Result<usize, KernelError> {
        rules::count().await
    }

    async fn replace_ip_rules(
        &self,
        _lock: &WriteLock<'_>,
        mode: Split,
        ips: &[Cidr],
    ) -> Result<(), KernelError> {
        rules::replace(mode, ips).await
    }
}
