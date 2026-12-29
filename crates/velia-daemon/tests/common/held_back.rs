//! A zbus runtime on the current Tokio runtime that holds back the task in
//! which zbus reads method calls for an object server, until the test lets it
//! run: as on a loaded machine, where that task may start late.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::pin::Pin;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::watch;
use zbus::runtime::traits::{PollIo, Runtime, TaskHandle};
use zbus::runtime::{Interest, IoSource};

/// The name zbus 6 gives the task that reads method calls for the object
/// server.
const OBJECT_SERVER_TASK: &str = "obj_server_task";

#[derive(Clone)]
pub struct HeldBack {
    handle: Handle,
    open: Arc<watch::Sender<bool>>,
    held: Arc<AtomicUsize>,
}

impl HeldBack {
    /// On the current Tokio runtime, holding the object server's task.
    pub fn new() -> Self {
        Self {
            handle: Handle::current(),
            open: Arc::new(watch::Sender::new(false)),
            held: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// How many object server tasks were held back.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }

    /// Lets the held tasks run, and the next ones at once.
    pub fn release(&self) {
        self.open.send_replace(true);
    }
}

impl Runtime for HeldBack {
    type RegisteredIoSource = Registration;
    type Sleep = Pin<Box<tokio::time::Sleep>>;
    type Task<T>
        = Task<T>
    where
        T: Send + 'static;

    fn register_io_source(&self, source: IoSource) -> io::Result<Registration> {
        let _guard = self.handle.enter();
        // SAFETY: `source` owns its descriptor, and the `AsyncFd` owns
        // `source`: the descriptor stays open as long as it is registered.
        Ok(Registration(unsafe { AsyncFd::register(source) }?))
    }

    fn sleep(&self, duration: Duration) -> Self::Sleep {
        let _guard = self.handle.enter();
        Box::pin(tokio::time::sleep(duration))
    }

    fn spawn<T>(&self, name: &str, future: impl Future<Output = T> + Send + 'static) -> Task<T>
    where
        T: Send + 'static,
    {
        if name != OBJECT_SERVER_TASK {
            return Task(Some(self.handle.spawn(future)));
        }
        self.held.fetch_add(1, Ordering::SeqCst);
        let mut open = self.open.subscribe();
        Task(Some(self.handle.spawn(async move {
            let _ = open.wait_for(|open| *open).await;
            future.await
        })))
    }

    async fn connect_tcp(&self, address: SocketAddr) -> io::Result<IoSource> {
        let stream = tokio::net::TcpStream::connect(address).await?.into_std()?;
        Ok(IoSource::from(OwnedFd::from(stream)))
    }

    async fn connect_unix(&self, path: &Path) -> io::Result<IoSource> {
        let stream = tokio::net::UnixStream::connect(path).await?.into_std()?;
        Ok(IoSource::from(OwnedFd::from(stream)))
    }

    fn spawn_process(
        &self,
        _command: Command,
        _stdin: Stdio,
        _stdout: Stdio,
        _stderr: Stdio,
    ) -> io::Result<Pin<Box<dyn Future<Output = io::Result<ExitStatus>> + Send + 'static>>> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn spawn_blocking<T>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Pin<Box<dyn Future<Output = T> + Send + 'static>>
    where
        T: Send + 'static,
    {
        let task = self.handle.spawn_blocking(work);
        Box::pin(async move { task.await.expect("blocking work of zbus") })
    }
}

pub struct Registration(AsyncFd<IoSource>);

impl PollIo for Registration {
    fn poll_io<T>(
        &self,
        cx: &mut Context<'_>,
        interest: Interest,
        mut operation: impl FnMut() -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        loop {
            let mut guard = match interest {
                Interest::Writable => std::task::ready!(self.0.poll_write_ready(cx))?,
                _ => std::task::ready!(self.0.poll_read_ready(cx))?,
            };
            match operation() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => guard.clear_ready(),
                result => return Poll::Ready(result),
            }
        }
    }
}

/// Aborts its task when dropped, unless detached, as zbus's own Tokio tasks.
pub struct Task<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> Future for Task<T> {
    type Output = io::Result<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let handle = self
            .get_mut()
            .0
            .as_mut()
            .expect("polled before it is detached");
        Pin::new(handle)
            .poll(cx)
            .map(|r| r.map_err(io::Error::other))
    }
}

impl<T: Send + 'static> TaskHandle<T> for Task<T> {
    fn detach(mut self) {
        drop(self.0.take());
    }
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}
