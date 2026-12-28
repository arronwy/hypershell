//! Windows sandbox backends and their trusted runtime entry points.

#[cfg(windows)]
mod job;
#[cfg(windows)]
mod legacy;
#[cfg(any(windows, test))]
mod mxc;
#[cfg(windows)]
mod path;
#[cfg(windows)]
mod process;
#[cfg(windows)]
mod python;
#[cfg(windows)]
mod terminal;

#[cfg(windows)]
pub use legacy::{provision_legacy, run_service_dispatcher, WindowsLegacyBackend};
#[cfg(windows)]
pub use mxc::{run_helper, WindowsBackend};
#[cfg(windows)]
pub use terminal::console_viewport;
