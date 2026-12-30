//! Best-effort cleanup of job-control groups in a private Darwin session.
//! The launcher still owns the unreaped session leader. A shell can already
//! have dropped its controlling tty, so a device lookup would miss its jobs.

use libc::{c_int, c_void, mach_port_t, pid_t};
use std::{ffi::CStr, io, mem::transmute, ptr};

const PROC_UID_ONLY: u32 = 4; // sys/proc_info.h
const TASK_AUDIT_TOKEN: u32 = 15; // mach/task_info.h

#[repr(C)]
struct AuditToken([u32; 8]);

unsafe extern "C" {
    fn mach_port_deallocate(task: mach_port_t, name: mach_port_t) -> c_int;
}

type ListPids = unsafe extern "C" fn(u32, u32, *mut c_void, c_int) -> c_int;
type TaskName = unsafe extern "C" fn(mach_port_t, pid_t, *mut mach_port_t) -> c_int;
type Signal = unsafe extern "C" fn(*mut AuditToken, c_int) -> c_int;

// libproc.h marks its interfaces private. mach_traps.h lists
// task_name_for_pid as obsolete. Keep these out of the binary's imports,
// including for callers that never use an interactive terminal.
struct System(*mut c_void);

impl System {
    fn open() -> Option<Self> {
        let flags = libc::RTLD_NOLOAD | libc::RTLD_FIRST | libc::RTLD_LAZY | libc::RTLD_LOCAL;
        let image = unsafe { libc::dlopen(c"/usr/lib/libSystem.B.dylib".as_ptr(), flags) };
        if image.is_null() {
            return None;
        }
        Some(Self(image))
    }

    fn symbol(&self, name: &CStr) -> Option<*mut c_void> {
        let symbol = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        (!symbol.is_null()).then_some(symbol)
    }
}

impl Drop for System {
    fn drop(&mut self) {
        unsafe { libc::dlclose(self.0) };
    }
}

// Request a name port, not control of the target task. Release the send
// right even when task_info fails. Only the kernel supplies token contents.
#[allow(deprecated)] // libc's mach_task_self wrapper
fn identity(task_name_for_pid: TaskName, pid: pid_t) -> Option<AuditToken> {
    let caller = unsafe { libc::mach_task_self() };
    let mut name = 0;
    if unsafe { task_name_for_pid(caller, pid, &mut name) } != 0 {
        return None;
    }
    let mut token = AuditToken([0; 8]);
    let mut count = token.0.len() as u32;
    let status = unsafe {
        let status = libc::task_info(
            name,
            TASK_AUDIT_TOKEN,
            token.0.as_mut_ptr().cast(),
            &mut count,
        );
        mach_port_deallocate(caller, name);
        status
    };
    (status == 0 && count == token.0.len() as u32).then_some(token)
}

// An embedding host must also leave waitpid for this child to the launcher.
// A custom SIGCHLD handler could reap it between waitid and a group signal.
pub(super) fn check_reaping() -> io::Result<()> {
    let mut action = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    if unsafe { libc::sigaction(libc::SIGCHLD, ptr::null(), action.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let action = unsafe { action.assume_init() };
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other("PTY requires exclusive child reaping"));
    }
    Ok(())
}

pub(super) fn stop_jobs(leader: u32) -> &'static str {
    System::open()
        .and_then(|system| scan(&system, leader))
        .unwrap_or("unavailable")
}

fn scan(system: &System, leader: u32) -> Option<&'static str> {
    // SAFETY: use only these SDK signatures on the already loaded system
    // image. No pointer escapes its handle. Resolve all three before scanning.
    let (list, name, signal) = unsafe {
        (
            transmute::<*mut c_void, ListPids>(system.symbol(c"proc_listpids")?),
            transmute::<*mut c_void, TaskName>(system.symbol(c"task_name_for_pid")?),
            transmute::<*mut c_void, Signal>(system.symbol(c"proc_signal_with_audittoken")?),
        )
    };
    let sid = leader as pid_t;
    let uid = unsafe { libc::geteuid() };
    // Only numeric IDs for this uid. A snapshot can miss a concurrent fork
    // or a detached session; it never establishes complete descendant cleanup.
    let bytes = unsafe { list(PROC_UID_ONLY, uid, ptr::null_mut(), 0) };
    let width = size_of::<pid_t>() as c_int;
    if bytes <= 0 || bytes % width != 0 {
        return Some("incomplete");
    }
    let mut pids: Vec<pid_t> = vec![0; (bytes / width) as usize];
    let used = unsafe { list(PROC_UID_ONLY, uid, pids.as_mut_ptr().cast(), bytes) };
    if used <= 0 || used > bytes || used % width != 0 {
        return Some("incomplete");
    }
    let mut status = if used == bytes {
        "incomplete"
    } else {
        "attempted"
    };
    for &pid in &pids[..(used / width) as usize] {
        if pid <= 1 || pid == sid || unsafe { libc::getsid(pid) } != sid {
            continue;
        }
        let Some(mut token) = identity(name, pid) else {
            status = "incomplete";
            continue;
        };
        // Check membership *after* binding the process identity, and ensure
        // the leader still pins the SID. Never fall back to kill(pid, ...).
        if unsafe { libc::getsid(pid) } != sid {
            status = "incomplete";
            continue;
        }
        if super::launcher::exited(leader).is_err() {
            return Some("incomplete");
        }
        if unsafe { signal(&mut token, libc::SIGKILL) } != 0 {
            status = "incomplete";
        }
    }
    Some(status)
}
