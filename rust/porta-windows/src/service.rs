//! Windows Service Control Manager (SCM) & hardened Named Pipe daemon.
//!
//! Runs the privileged Wintun/WFP/DPAPI tunnel controller under the `PortaClient`
//! Windows Service (LocalSystem) while exposing a newline-delimited JSON RPC
//! channel over `\\.\pipe\porta-client-control` restricted via SDDL to `SYSTEM`,
//! `Administrators`, and local `INTERACTIVE` desktop users (with remote SMB
//! clients rejected by the kernel). Unprivileged `porta.exe` GUI instances
//! automatically attach to this pipe when the service is running.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_PIPE_BUSY};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::desktop::{create_in_process_controller, Controller};

/// Local Named Pipe path exposed by the `PortaClient` Windows Service.
pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\porta-client-control";

/// SDDL granting full access to SYSTEM (SY) and Built-in Administrators (BA),
/// and read/write access to local interactive console users (IU) only.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";
const MAX_PIPE_LINE_BYTES: usize = 1024 * 1024;
const MAX_PIPE_CLIENTS: usize = 64;
const PIPE_CALL_TIMEOUT: Duration = Duration::from_secs(70);

static SERVICE_CANCEL: OnceLock<Mutex<Option<CancellationToken>>> = OnceLock::new();
static SERVICE_STATUS_HANDLE_CELL: Mutex<usize> = Mutex::new(0);

/// Client proxy talking to an already-running `PortaClient` Windows Service
/// over `\\.\pipe\porta-client-control` without requiring UAC elevation.
pub(crate) struct PipeClient {
    queued_events: Mutex<VecDeque<String>>,
}

impl PipeClient {
    /// Probes whether the `PortaClient` Windows Service pipe is listening.
    pub(crate) fn try_connect(runtime: &Runtime) -> Option<Self> {
        let ok = runtime.block_on(async {
            let probe = tokio::time::timeout(
                Duration::from_millis(300),
                send_pipe_request(&json!({"command": "snapshot"})),
            )
            .await;
            matches!(probe, Ok(Ok(val)) if val.get("error").is_none())
        });
        if ok {
            Some(Self {
                queued_events: Mutex::new(VecDeque::new()),
            })
        } else {
            None
        }
    }

    pub(crate) fn call_json(&self, runtime: &Runtime, request: Value) -> Value {
        runtime.block_on(async {
            match tokio::time::timeout(PIPE_CALL_TIMEOUT, send_pipe_request(&request)).await {
                Ok(Ok(value)) => value,
                Ok(Err(err)) => json!({"error": err}),
                Err(_) => json!({"error": "Porta Windows service timed out"}),
            }
        })
    }

    pub(crate) fn pop_event(&self, runtime: &Runtime) -> Option<String> {
        if let Ok(mut guard) = self.queued_events.lock() {
            if let Some(item) = guard.pop_front() {
                return Some(item);
            }
        }
        let fetched = runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(400),
                send_pipe_request(&json!({"command": "poll_events"})),
            )
            .await
            .ok()
            .and_then(Result::ok)
        })?;
        let items = fetched.get("events")?.as_array()?;
        let mut guard = self.queued_events.lock().ok()?;
        for item in items {
            if let Some(raw) = item.as_str() {
                guard.push_back(raw.to_owned());
            }
        }
        guard.pop_front()
    }
}

async fn open_pipe_client() -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    for _ in 0..10 {
        match ClientOptions::new().open(CONTROL_PIPE_NAME) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(format!("connect to Porta Windows service: {err}")),
        }
    }
    Err("Porta Windows service control pipe is busy".to_owned())
}

async fn send_pipe_request(request: &Value) -> Result<Value, String> {
    let mut client = open_pipe_client().await?;
    let mut line = serde_json::to_string(request).map_err(|e| e.to_string())?;
    line.push('\n');
    client
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("write to Porta service pipe: {e}"))?;
    client
        .flush()
        .await
        .map_err(|e| format!("flush Porta service pipe: {e}"))?;

    let mut reader = BufReader::new(client);
    let mut response = String::new();
    let n = reader
        .read_line(&mut response)
        .await
        .map_err(|e| format!("read from Porta service pipe: {e}"))?;
    if n == 0 {
        return Err("Porta service closed control pipe".to_owned());
    }
    serde_json::from_str(response.trim())
        .map_err(|e| format!("invalid response from Porta service: {e}"))
}

struct OwnedSecurityDescriptor {
    ptr: *mut c_void,
}

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; Windows allocates `sd` freed via `LocalFree`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err("failed to build SDDL security descriptor for control pipe".to_owned());
        }
        Ok(Self { ptr: sd })
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                LocalFree(self.ptr);
            }
        }
    }
}

fn create_hardened_pipe_server(
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, String> {
    let sd = OwnedSecurityDescriptor::from_sddl(PIPE_SDDL)?;
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.ptr,
        bInheritHandle: 0,
    };
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` for the duration of `CreateNamedPipeW`.
    unsafe {
        opts.create_with_security_attributes_raw(
            CONTROL_PIPE_NAME,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
        )
    }
    .map_err(|e| format!("create control pipe {CONTROL_PIPE_NAME}: {e}"))
}

async fn handle_pipe_client(
    stream: tokio::net::windows::named_pipe::NamedPipeServer,
    controller: Arc<Controller>,
    rt: tokio::runtime::Handle,
) {
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(1024);
    let read_res = tokio::time::timeout(Duration::from_secs(10), async {
        (&mut reader)
            .take((MAX_PIPE_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)
            .await
    })
    .await;
    let Ok(Ok(n)) = read_res else {
        return;
    };
    if n == 0 || buf.len() > MAX_PIPE_LINE_BYTES {
        return;
    }
    let response = match serde_json::from_slice::<Value>(&buf) {
        Ok(request) => match request.get("command").and_then(Value::as_str) {
            Some("poll_events") => {
                let mut events = Vec::new();
                for _ in 0..32 {
                    match controller.pop_event() {
                        Some(raw) => events.push(Value::String(raw)),
                        None => break,
                    }
                }
                json!({"events": events})
            }
            // Closing an unprivileged GUI window detaches from the Windows
            // Service without stopping the tunnel or setting state.quitting.
            Some("quit") => controller.dispatch(&rt, json!({"command": "snapshot"})),
            // Never allow unprivileged IU named-pipe clients to export stored
            // DPAPI credentials; require running elevated (in-process).
            Some("export_encrypted_backup") => json!({
                "error": "Encrypted backup export requires Administrator privileges so DPAPI-protected tokens stay isolated from unprivileged desktop processes."
            }),
            // Run blocking portal HTTPS requests on the blocking threadpool so
            // `rt.block_on` never panics inside the async pipe task.
            // `portal_ticket` strictly enforces `"scope": "downloads"` inside
            // `porta_client::portal_account::request_portal_ticket` so unprivileged
            // pipe callers never receive plaintext credentials or device-control access.
            Some("account_overview") | Some("forget_device") | Some("portal_ticket") => {
                let ctrl = Arc::clone(&controller);
                let rt_clone = rt.clone();
                tokio::task::spawn_blocking(move || ctrl.dispatch(&rt_clone, request))
                    .await
                    .unwrap_or_else(|e| json!({"error": format!("portal request failed: {e}")}))
            }
            _ => controller.dispatch(&rt, request),
        },
        Err(err) => json!({"error": format!("invalid JSON request: {err}")}),
    };
    let mut out = response.to_string();
    out.push('\n');
    let mut stream = reader.into_inner();
    let _ = tokio::time::timeout(Duration::from_secs(10), async {
        let _ = stream.write_all(out.as_bytes()).await;
        let _ = stream.flush().await;
    })
    .await;
}

/// Runs the Named Pipe control daemon until `cancel` is triggered.
/// Calls `on_ready` only after the controller and first pipe instance are ready.
pub fn run_pipe_daemon(
    cancel: CancellationToken,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), String> {
    let (runtime, controller) = create_in_process_controller(true)?;
    let result = runtime.block_on(async {
        let semaphore = Arc::new(Semaphore::new(MAX_PIPE_CLIENTS));
        let mut server = create_hardened_pipe_server(true)?;
        let rt_handle = tokio::runtime::Handle::current();
        // Auto-connect any profile marked `connect_at_login` when the service starts.
        let _ = controller.dispatch(&rt_handle, json!({"command": "connect_at_login"}));
        if let Some(cb) = on_ready {
            cb();
        }

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = server.connect() => {
                    if let Err(err) = res {
                        eprintln!("porta-service: named pipe accept failed: {err}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        match create_hardened_pipe_server(false) {
                            Ok(next) => server = next,
                            Err(create_err) => {
                                eprintln!("porta-service: recreate pipe failed: {create_err}");
                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                        }
                        continue;
                    }
                    let connected = server;
                    loop {
                        match create_hardened_pipe_server(false) {
                            Ok(next) => {
                                server = next;
                                break;
                            }
                            Err(err) => {
                                eprintln!("porta-service: create next pipe instance failed: {err}");
                                if cancel.is_cancelled() {
                                    drop(connected);
                                    return Ok::<(), String>(());
                                }
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            }
                        }
                    }
                    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                        drop(connected);
                        continue;
                    };
                    let ctrl = Arc::clone(&controller);
                    let handle = rt_handle.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_pipe_client(connected, ctrl, handle).await;
                    });
                }
            }
        }
        Ok::<(), String>(())
    });
    controller.shutdown_gracefully(&runtime);
    runtime.shutdown_timeout(Duration::from_secs(5));
    result
}

fn report_scm_status(current_state: u32, exit_code: u32, wait_hint: u32) {
    let raw_handle = SERVICE_STATUS_HANDLE_CELL.lock().map(|g| *g).unwrap_or(0);
    if raw_handle == 0 {
        return;
    }
    let controls_accepted = if current_state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    // SAFETY: `raw_handle` was registered by `RegisterServiceCtrlHandlerExW`.
    unsafe {
        SetServiceStatus(raw_handle as SERVICE_STATUS_HANDLE, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_scm_status(SERVICE_STOP_PENDING, 0, 5000);
            if let Some(cell) = SERVICE_CANCEL.get() {
                if let Ok(guard) = cell.lock() {
                    if let Some(token) = guard.as_ref() {
                        token.cancel();
                    }
                }
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name: Vec<u16> = "PortaClient"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle =
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_ctrl_handler), ptr::null_mut());
    if handle.is_null() {
        return;
    }
    if let Ok(mut guard) = SERVICE_STATUS_HANDLE_CELL.lock() {
        *guard = handle as usize;
    }
    report_scm_status(SERVICE_START_PENDING, 0, 5000);

    let cancel = CancellationToken::new();
    let cell = SERVICE_CANCEL.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        *guard = Some(cancel.clone());
    }

    let exit_code = match run_pipe_daemon(
        cancel,
        Some(Box::new(|| report_scm_status(SERVICE_RUNNING, 0, 0))),
    ) {
        Ok(()) => 0,
        Err(_) => 1,
    };
    report_scm_status(SERVICE_STOPPED, exit_code, 0);
}

/// Runs the Porta Windows Service (`foreground = false` via Windows SCM) or
/// foreground Named Pipe daemon (`foreground = true`, stopped by Ctrl+C).
/// Returns `0` on clean exit, non-zero on error.
#[no_mangle]
pub extern "C" fn porta_win_run_service(foreground: bool) -> i32 {
    std::panic::catch_unwind(|| {
        if foreground {
            let cancel = CancellationToken::new();
            let sig_cancel = cancel.clone();
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    let _ = rt.block_on(tokio::signal::ctrl_c());
                    sig_cancel.cancel();
                }
            });
            return match run_pipe_daemon(cancel, None) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("porta-service: {err}");
                    1
                }
            };
        }

        let mut name: Vec<u16> = "PortaClient"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: `table` is properly null-terminated and `name` outlives the call.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok != 0 {
            0
        } else {
            1
        }
    })
    .unwrap_or(1)
}
