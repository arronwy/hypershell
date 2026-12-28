//! Temporary private window station + desktop for the fixed test payload.
//! No changes to the session default station/desktop DACL.
use super::{io_ok, wide};
use crate::legacy::access::SecurityDescriptor;
use std::{ffi::OsStr, io, ptr::null};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, SetProcessWindowStation, HDESK, HWINSTA,
};

pub struct PrivateDesktop {
    pub selector: Vec<u16>,
    desktop: HDESK,
    station: HWINSTA,
}
impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        // SAFETY: owned handles, closed in reverse order of acquisition.
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}

pub fn open(account_sid: &str, task_sid: &str) -> io::Result<PrivateDesktop> {
    let numeric_sid = |s: &str| {
        s.bytes()
            .all(|b| b == b'S' || b == b'-' || b.is_ascii_digit())
    };
    if !account_sid.starts_with("S-1-5-21-")
        || !task_sid.starts_with("S-1-9-")
        || !numeric_sid(account_sid)
        || !numeric_sid(task_sid)
    {
        return Err(io::Error::other("unexpected qualification SID"));
    }
    // Rights only on these new, invisible user objects, not WinSta0 or Default.
    let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{account_sid})(A;;GA;;;{task_sid})");
    let descriptor = SecurityDescriptor::from_sddl(&sddl).map_err(|error| {
        io::Error::other(format!(
            "qualification desktop security descriptor: {error}"
        ))
    })?;
    let station_label = format!("HyperShellQualification-{task_sid}");
    let station_name = wide(OsStr::new(&station_label));
    let desktop = wide(OsStr::new("Task"));
    let selector = wide(OsStr::new(&format!("{station_label}\\Task")));
    let attrs = descriptor.noninheritable_attributes();
    // SAFETY: descriptors are local allocations; Windows copies the supplied
    // descriptor during object creation. The switch affects only this worker.
    unsafe {
        let previous = GetProcessWindowStation();
        if previous.is_null() {
            return Err(io::Error::last_os_error());
        }
        let station = CreateWindowStationW(station_name.as_ptr(), 0, 0x1000_0000, &attrs);
        if station.is_null() {
            return Err(io::Error::other(format!(
                "CreateWindowStationW: {}",
                io::Error::last_os_error()
            )));
        }
        if let Err(error) = io_ok(
            SetProcessWindowStation(station),
            "SetProcessWindowStation private",
        ) {
            CloseWindowStation(station);
            return Err(error);
        }
        let desk = CreateDesktopW(desktop.as_ptr(), null(), null(), 0, 0x1000_0000, &attrs);
        let error = desk.is_null().then(io::Error::last_os_error);
        if SetProcessWindowStation(previous) == 0 {
            // This qualification worker must never proceed on an unexpected station.
            std::process::abort();
        }
        if let Some(error) = error {
            CloseWindowStation(station);
            return Err(io::Error::other(format!("CreateDesktopW: {error}")));
        }
        Ok(PrivateDesktop {
            selector,
            desktop: desk,
            station,
        })
    }
}
