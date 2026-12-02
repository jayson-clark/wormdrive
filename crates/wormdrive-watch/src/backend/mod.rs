//! Platform watcher backends. Each sends [`Msg`]s for the folder root until its guard
//! is dropped.

#[cfg(target_os = "macos")]
mod fsevents;
#[cfg(target_os = "macos")]
pub use fsevents::{Guard, start};

#[cfg(target_os = "linux")]
mod inotify;
#[cfg(target_os = "linux")]
pub use self::inotify::{Guard, start};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("wormdrive-watch supports macOS and Linux in v1");
