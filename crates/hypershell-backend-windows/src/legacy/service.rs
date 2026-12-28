//! Windows SCM-owned endpoint for authenticated Legacy requests.
use super::{installation::InstalledController, local_pipe};
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    ptr::null,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_GEN_FAILURE, NO_ERROR},
    System::Services::*,
};

const NAME: &str = "HyperShellLegacy";
static STOP: AtomicBool = AtomicBool::new(false);

fn wide_name() -> Vec<u16> {
    NAME.encode_utf16().chain([0]).collect()
}

#[cfg(feature = "cli")]
pub fn run_service_dispatcher() -> io::Result<()> {
    let mut name = wide_name();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // Contract: only the fixed SCM dispatcher starts the service entry point.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle =
        unsafe { RegisterServiceCtrlHandlerExW(wide_name().as_ptr(), Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let result = std::panic::catch_unwind(|| serve(handle));
    let code = match result {
        Ok(Ok(())) => NO_ERROR,
        Ok(Err(err)) => err.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32) as u32,
        Err(_) => ERROR_GEN_FAILURE,
    };
    // Last SCM operation; report STOPPED once, after resources are closed.
    let _ = publish(handle, SERVICE_STOPPED, code);
}

fn publish(handle: SERVICE_STATUS_HANDLE, state: u32, error: u32) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let value = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP
        } else {
            0
        },
        dwWin32ExitCode: error,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 3000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &value) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP => {
            STOP.store(true, Ordering::Release);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn serve(status: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    publish(status, SERVICE_START_PENDING, NO_ERROR)?;
    let installed = InstalledController::open()?;
    let mut first = installed.local_endpoint()?;
    let mut peers = (1..local_pipe::SERVICE_INSTANCES)
        .map(|_| installed.local_worker_endpoint())
        .collect::<io::Result<Vec<_>>>()?;
    publish(status, SERVICE_RUNNING, NO_ERROR)?;

    let result = {
        let coordinator = super::trial::TrialCoordinator::new(&installed);
        // Borrow the pipes so even a failed worker holds its endpoint until all workers exit.
        let result = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for pipe in std::iter::once(&mut first).chain(&mut peers) {
                let worker = std::thread::Builder::new().spawn_scoped(scope, || {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        serve_worker(&installed, &coordinator, pipe)
                    }))
                    .unwrap_or_else(|_| Err(io::Error::other("Legacy service worker panicked")))
                    .inspect_err(|_| STOP.store(true, Ordering::Release))
                });
                workers.push(worker.inspect_err(|_| STOP.store(true, Ordering::Release))?);
            }
            // The scope joins remaining workers even on an early error.
            for worker in workers {
                worker
                    .join()
                    .expect("Legacy worker panic handled in worker")?;
            }
            Ok(())
        });
        let stopping = publish(status, SERVICE_STOP_PENDING, NO_ERROR);
        let cleanup = coordinator.shutdown();
        result.and(stopping).and(cleanup)
    };
    result
}

fn serve_worker(
    installed: &InstalledController,
    coordinator: &super::trial::TrialCoordinator<'_>,
    pipe: &mut local_pipe::LocalPipe,
) -> io::Result<()> {
    use local_pipe::Request;
    while !STOP.load(Ordering::Acquire) {
        if let Ok((peer, request)) = pipe.receive_request(Duration::from_millis(250)) {
            if installed.verify_status_peer(&peer).is_ok() {
                let budget = Duration::from_secs(1);
                let _ = match request {
                    Request::Status => pipe.reply_status(budget),
                    Request::InfrastructureProbe if coordinator.ready() => {
                        pipe.reply_infrastructure_ready(budget)
                    }
                    Request::InfrastructureProbe => pipe.reply_run_unavailable(budget),
                    Request::Run(intent) => {
                        let frame = match coordinator
                            .run(&peer, &intent, pipe, || STOP.load(Ordering::Acquire))
                        {
                            Ok((result, pending, queued)) => {
                                super::trial::reply(result, pending, queued)
                            }
                            Err(failure) => super::trial::rejected_reply(failure, || {
                                installed.cleanup_clear().unwrap_or(false)
                            }),
                        };
                        pipe.reply_trial(&frame, Duration::from_secs(6))
                    }
                };
            }
        }
        pipe.reset()?;
    }
    Ok(())
}

struct ScHandle(SC_HANDLE);

impl ScHandle {
    fn new(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn open_service() -> io::Result<ScHandle> {
    let manager = ScHandle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    ScHandle::new(unsafe { OpenServiceW(manager.0, wide_name().as_ptr(), SERVICE_QUERY_STATUS) })
}

fn running_pid(service: &ScHandle) -> io::Result<u32> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    if unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if status.dwProcessId == 0
        || status.dwCurrentState != SERVICE_RUNNING
        || status.dwServiceType != SERVICE_WIN32_OWN_PROCESS
    {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "dedicated Legacy SCM service is not running",
        ));
    }
    Ok(status.dwProcessId)
}

pub(crate) fn probe_status() -> io::Result<()> {
    let service = open_service()?;
    local_pipe::query_status(|| running_pid(&service))
}

pub(crate) fn probe_infrastructure() -> io::Result<()> {
    let service = open_service()?;
    local_pipe::query_infrastructure_ready(|| running_pid(&service))
}

pub(crate) fn run_legacy_trial(
    plan: &super::trial::TrialPrepared,
    limits: super::trial::TrialLimits,
    terminal_input: Option<&std::sync::mpsc::Receiver<Vec<u8>>>,
    cancelled: impl Fn() -> bool,
    started: impl FnMut(u32),
    on_output: impl FnMut(bool, &[u8]) -> io::Result<()>,
) -> io::Result<(
    super::trial::TrialResult,
    hypershell_core::execution::OutputUsage,
)> {
    let service = open_service()?;
    super::trial::request(
        || running_pid(&service),
        plan,
        limits,
        terminal_input,
        cancelled,
        started,
        on_output,
    )
}
