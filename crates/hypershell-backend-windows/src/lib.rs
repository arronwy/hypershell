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
mod python;
#[cfg(windows)]
mod terminal;

#[cfg(all(windows, feature = "cli"))]
pub use legacy::run_service_dispatcher;
#[cfg(windows)]
pub use legacy::{provision_legacy, WindowsLegacyBackend};
#[cfg(windows)]
pub use mxc::{run_helper, WindowsBackend};
#[cfg(windows)]
pub use terminal::console_viewport;
