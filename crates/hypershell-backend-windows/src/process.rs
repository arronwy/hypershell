//! Shared Win32 process creation primitives.
use std::{
    ffi::c_void,
    io,
    mem::{size_of, size_of_val},
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Console::HPCON,
    System::Threading::{
        DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList,
        UpdateProcThreadAttribute, WaitForSingleObject, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, STARTUPINFOEXW,
    },
};

pub(crate) fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) struct AttributeList(Vec<usize>);

impl AttributeList {
    pub(crate) fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: null list with a size pointer requests the required allocation.
        if unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) } != 0 {
            return Err(io::Error::other("unexpected attribute sizing result"));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        if size == 0 || size > 64 * 1024 {
            return Err(io::Error::other("invalid process attribute list size"));
        }
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: storage is aligned, initialized and large enough for the list.
        check(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self(storage))
    }

    /// # Safety
    /// The value and any referenced data must satisfy the selected attribute's
    /// Win32 contract and remain valid until the attribute list is dropped.
    pub(crate) unsafe fn update<T: ?Sized>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        unsafe {
            self.update_raw(
                attribute,
                std::ptr::from_ref(value).cast(),
                size_of_val(value),
            )
        }
    }

    /// # Safety
    /// The pseudoconsole must remain open until this list is dropped.
    pub(crate) unsafe fn pseudoconsole(&mut self, console: HPCON) -> io::Result<()> {
        // Unlike pointer-based attributes, the console handle is passed by value.
        unsafe {
            self.update_raw(
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                console as *const _,
                size_of::<HPCON>(),
            )
        }
    }

    unsafe fn update_raw(
        &mut self,
        attribute: u32,
        value: *const c_void,
        size: usize,
    ) -> io::Result<()> {
        check(unsafe {
            UpdateProcThreadAttribute(
                self.as_mut_ptr(),
                0,
                attribute as usize,
                value,
                size,
                null_mut(),
                null(),
            )
        })
    }

    pub(crate) fn startup_info(&mut self) -> STARTUPINFOEXW {
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = self.as_mut_ptr();
        startup
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: only a successfully initialized list is wrapped.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) }
    }
}

pub(crate) fn wait_process(process: BorrowedHandle<'_>, timeout: Duration) -> io::Result<bool> {
    // Reserve INFINITE. Round a fractional millisecond up.
    let ms = timeout
        .as_nanos()
        .div_ceil(1_000_000)
        .min(u128::from(u32::MAX - 1)) as u32;
    // SAFETY: live process handle.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), ms) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(crate) fn exit_status(
    process: BorrowedHandle<'_>,
    timeout: Duration,
) -> io::Result<Option<u32>> {
    if !wait_process(process, timeout)? {
        return Ok(None);
    }
    let mut code = 0;
    // SAFETY: the process handle stays live and the DWORD is writable.
    check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
    Ok(Some(code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::system_command_interpreter;
    use std::{
        io::Write,
        os::windows::io::AsHandle,
        process::{Command, Stdio},
    };

    #[test]
    fn distinguishes_running_process_from_exit_code_259() -> io::Result<()> {
        let mut child = Command::new(system_command_interpreter()?)
            .args(["/D", "/Q"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        assert_eq!(exit_status(child.as_handle(), Duration::ZERO)?, None);
        let mut input = child.stdin.take().expect("piped stdin");
        input.write_all(b"exit 259\r\n")?;
        drop(input);
        assert_eq!(
            exit_status(child.as_handle(), Duration::from_secs(5))?,
            Some(259)
        );
        Ok(())
    }
}
