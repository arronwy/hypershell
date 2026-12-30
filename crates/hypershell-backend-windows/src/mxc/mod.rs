mod gateway_protocol;
mod network_plan;
mod standby;

#[cfg(windows)]
mod backend;
#[cfg(windows)]
mod compatibility;
#[cfg(windows)]
mod console;
#[cfg(windows)]
mod deny_glob;
#[cfg(windows)]
mod launcher;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod peer;

#[cfg(windows)]
pub use backend::WindowsBackend;
#[cfg(windows)]
pub use launcher::run_helper;

#[cfg(windows)]
use native::{capabilities, native_request, probe_request, spawn, LaunchRequest};
