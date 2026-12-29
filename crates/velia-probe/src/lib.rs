//! Probe: does Proton accept Velia's client identity?

pub mod flow;
pub mod prompt;
pub mod report;

/// The runtime `velia-probe` runs on. Prompts and the CAPTCHA window block the
/// thread that drives the probe. The HTTP connections run on a worker thread,
/// so the client still sees the server close an idle connection meanwhile.
pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
}
