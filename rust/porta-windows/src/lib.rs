//! Headless Windows VPN backend library loaded by the Flutter desktop app via
//! `dart:ffi`. Owns profiles (DPAPI), fail-closed WFP/Wintun tunnel lifecycle,
//! logon scheduled task, captive portal sign-in pause, and protected logs.

#[cfg(target_os = "windows")]
mod desktop;
#[cfg(target_os = "windows")]
mod service;

#[cfg(target_os = "windows")]
pub use desktop::{
    porta_win_call_json, porta_win_create, porta_win_destroy, porta_win_free_string,
    porta_win_last_init_error, porta_win_poll_event_json, PortaWinHandle,
};
#[cfg(target_os = "windows")]
pub use service::{porta_win_run_service, CONTROL_PIPE_NAME};
