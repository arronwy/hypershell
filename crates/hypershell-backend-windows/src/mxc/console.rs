//! MXC helper launch through a Windows pseudoconsole.
use super::{launcher, native_request, LaunchRequest};
use crate::{
    job::Job,
    process::{check, AttributeList},
    terminal::{
        close_console, console_viewport, create_console, spawn_input_relay, stop_relay,
        wait_for_console_close, Relay, Terminal,
    },
};
use mxc_sdk::v1::{self, WaitResult};
use std::{
    fs::File,
    io::{self, Write},
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr::null,
    sync::{atomic::AtomicBool, Arc},
    thread,
};
use windows_sys::Win32::{
    Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT},
    System::{Console::HPCON, Threading::*},
};

pub(crate) struct MxcConsole {
    console: HPCON,
    input: Relay,
    stopping: Arc<AtomicBool>,
}

impl MxcConsole {
    pub(crate) fn input_stopped(&self) -> bool {
        self.input.is_finished()
    }

    pub(crate) fn close<T>(self, output: &thread::JoinHandle<T>) -> io::Result<()> {
        stop_relay(self.input, &self.stopping)?;
        wait_for_console_close(self.console, Some(output))
    }
}

// The parent owns the console and places the helper in the Job at creation.
// Control pipes stay separate from the console inherited by the workload.
pub(crate) fn start_mxc(job: &Job, payload: Vec<u8>) -> io::Result<launcher::Started> {
    let (request_input, mut request_output) = io::pipe()?;
    let (status_input, status_output) = io::pipe()?;
    let (console, reader, writer) = create_console(console_viewport())?;
    let child = spawn_console_child(job, console, &request_input, &status_output);
    drop(request_input);
    drop(status_output);
    let process = match child {
        Ok(child) => child,
        Err(error) => {
            drop(writer);
            drop(reader);
            let _ = close_console(console, None);
            return Err(error);
        }
    };
    thread::spawn(move || {
        let _ = request_output.write_all(&payload);
    });
    let (terminal, receiver) = Terminal::new();
    let stopping = Arc::new(AtomicBool::new(false));
    let input = spawn_input_relay(writer, console, receiver, stopping.clone());
    Ok(launcher::Started {
        process,
        stdout: Box::new(reader),
        stderr: None,
        status: Some(status_input),
        terminal: Some((
            terminal,
            MxcConsole {
                console,
                input,
                stopping,
            },
        )),
    })
}

fn spawn_console_child(
    job: &Job,
    console: HPCON,
    request: &impl AsRawHandle,
    status: &impl AsRawHandle,
) -> io::Result<OwnedHandle> {
    let handles = [request.as_raw_handle(), status.as_raw_handle()];
    let jobs = [job.as_handle().as_raw_handle()];
    let mut attributes = AttributeList::new(3)?;
    let exe = std::env::current_exe()?;
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
    let mut command: Vec<u16> = format!(
        "hypershell --__hypershell-mxc terminal {} {}",
        handles[0] as usize, handles[1] as usize
    )
    .encode_utf16()
    .chain([0])
    .collect();
    unsafe {
        for handle in handles {
            check(SetHandleInformation(
                handle,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            ))?;
        }
        attributes.update(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            size_of_val(&handles),
        )?;
        attributes.update(
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
            console as *const _,
            size_of::<HPCON>(),
        )?;
        attributes.update(
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            jobs.as_ptr().cast(),
            size_of_val(&jobs),
        )?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.as_mut_ptr();
        let mut process = PROCESS_INFORMATION::default();
        check(CreateProcessW(
            path.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &startup.StartupInfo,
            &mut process,
        ))?;
        drop(OwnedHandle::from_raw_handle(process.hThread));
        Ok(OwnedHandle::from_raw_handle(process.hProcess))
    }
}

pub(crate) fn run_mxc_helper() -> io::Result<()> {
    let mut args = std::env::args().skip(3);
    let mut handle = || -> io::Result<File> {
        let value = args
            .next()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v != 0)
            .ok_or_else(|| io::Error::other("missing terminal control handle"))?;
        unsafe {
            let file = File::from_raw_handle(value as _);
            check(SetHandleInformation(
                file.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                0,
            ))?;
            Ok(file)
        }
    };
    let input = handle()?;
    let mut status = handle()?;
    let launch = (|| -> io::Result<_> {
        let request: LaunchRequest = serde_json::from_reader(input)?;
        use windows_sys::Win32::System::Console::{
            SetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
        };
        // CreateProcessW restricts inheritance to the two control handles.
        // Reopen the pseudoconsole devices explicitly before SDK launch.
        let console_input = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")?;
        let console_output = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONOUT$")?;
        unsafe {
            check(SetStdHandle(
                STD_INPUT_HANDLE,
                console_input.as_raw_handle(),
            ))?;
            check(SetStdHandle(
                STD_OUTPUT_HANDLE,
                console_output.as_raw_handle(),
            ))?;
            check(SetStdHandle(
                STD_ERROR_HANDLE,
                console_output.as_raw_handle(),
            ))?;
        }

        let mut options = v1::SpawnExtendedOptions::default();
        options.stdio = v1::SpawnStdio::Inherit;
        let child = v1::spawn_with_extended_options(native_request(&request)?, options)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok((child, console_input, console_output))
    })();
    let (mut child, _console_input, _console_output) = match launch {
        Ok(launch) => launch,
        Err(error) => {
            let message = error.to_string();
            status.write_all(&launcher::LAUNCH_ERROR_PID.to_le_bytes())?;
            status
                .write_all(&message.as_bytes()[..message.len().min(launcher::LAUNCH_ERROR_MAX)])?;
            return Ok(());
        }
    };
    status.write_all(&child.id().to_le_bytes())?;
    drop(status);
    match child.wait()? {
        WaitResult::Exited(code) => std::process::exit(code),
        WaitResult::TimedOut => std::process::exit(124),
    }
}
