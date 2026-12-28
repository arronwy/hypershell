//! Native launch primitive for an already isolated legacy runner.
//! A trusted caller owns the token, the named private desktop, the job and
//! the pipe ends; policy compilation and provisioning are deliberately absent.

use super::access::SecurityDescriptor;
use crate::{
    path::wide,
    process::{check, exit_status, wait_process, AttributeList},
};
use hypershell_core::policy::PolicySnapshot;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        DuplicateHandle, GetHandleInformation, DUPLICATE_SAME_ACCESS, HANDLE, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE,
    },
    Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE},
    System::{
        Console::HPCON,
        JobObjects::{
            IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
        },
        StationsAndDesktops::{
            CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
            GetProcessWindowStation, SetProcessWindowStation, HDESK, HWINSTA,
        },
        Threading::{
            CreateProcessAsUserW, GetCurrentProcess, QueryFullProcessImageNameW, ResumeThread,
            TerminateProcess, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
            EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES,
        },
    },
};

pub(crate) struct Launch<'a> {
    /// An exact local executable selected by trusted policy, not a search name.
    pub program: &'a Path,
    /// Excludes argv[0]. Encoded for the Windows CRT command line convention.
    pub args: &'a [OsString],
    pub cwd: &'a Path,
    /// Complete environment. Values are UTF-16; names must be ASCII.
    pub environment: &'a [(OsString, OsString)],
    /// Trusted explicit station\desktop created for this runner.
    pub private_desktop: &'a OsStr,
}

pub(crate) const PRIVATE_DIRECTORIES: &[&str] = &[
    "APPDATA",
    "HOME",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
];

/// Build the initial environment without inheriting the controller's home or secrets.
/// The trusted caller must already have provisioned and verified the private directory.
pub(crate) fn private_environment(
    system_root: &Path,
    private_root: &Path,
) -> io::Result<Vec<(OsString, OsString)>> {
    let system = environment_path(system_root)?;
    let private = environment_path(private_root)?;
    let mut values = vec![("SystemRoot".into(), system)];
    values.extend(
        PRIVATE_DIRECTORIES
            .iter()
            .map(|&key| (key.into(), private.clone())),
    );
    Ok(values)
}

fn same_private_root(value: &OsStr, scratch: &Path, scratch_root: &Path) -> bool {
    let path = Path::new(value);
    path == scratch
        || path == scratch_root
        || super::file_plan::same_local_path(path, scratch).unwrap_or(false)
        || super::file_plan::same_local_path(path, scratch_root).unwrap_or(false)
}

pub(super) fn merge_profile_environment(
    values: &mut Vec<(OsString, OsString)>,
    snapshot: &PolicySnapshot,
    scratch: &Path,
) -> io::Result<()> {
    let denied = |reason| io::Error::new(io::ErrorKind::PermissionDenied, reason);
    let Some(task) = snapshot.task_policy() else {
        return Ok(());
    };
    for (key, value) in &task.environment {
        let previous = values
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(key));
        if previous
            .as_ref()
            .is_some_and(|(_, current)| current == value)
        {
            continue;
        }
        if PRIVATE_DIRECTORIES
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name))
        {
            // The compiler binds SANDBOX_TMP to the root. The launch has a
            // separate private child unless the profile selects workspace state.
            let path = Path::new(value);
            if same_private_root(value, scratch, snapshot.job_scratch_root()) {
                continue;
            }
            if !super::file_plan::local_path_within(path, snapshot.workspace_root())? {
                return Err(denied(
                    "Legacy directory override requires a workspace-local path",
                ));
            }
            if let Some((_, current)) = previous {
                *current = environment_path(path)?;
            }
        } else if key.eq_ignore_ascii_case("SYSTEMROOT") {
            return Err(denied(
                "Legacy profile environment conflicts with a reserved system key",
            ));
        } else if previous.is_some() {
            return Err(denied(
                "Legacy profile environment repeats an application key with a different value",
            ));
        } else {
            values.push((key.clone(), value.clone()));
        }
    }
    Ok(())
}

pub(crate) fn add_command_environment(
    values: &mut Vec<(OsString, OsString)>,
    system_root: &Path,
    program: &Path,
    workspace: &Path,
    git_root: Option<&Path>,
    filtered_path: bool,
) -> io::Result<()> {
    if !filtered_path {
        let mut paths = Vec::<PathBuf>::new();
        let mut push = |path: &Path| -> io::Result<()> {
            let path = environment_path(path)?;
            if !paths
                .iter()
                .any(|entry| entry.as_os_str().eq_ignore_ascii_case(&path))
            {
                paths.push(path.into());
            }
            Ok(())
        };
        if let Some(git_root) = git_root {
            push(&git_root.join("cmd"))?;
            if super::file_plan::same_local_path(program, &git_root.join(r"usr\bin\bash.exe"))? {
                push(&git_root.join(r"usr\bin"))?;
            }
        }
        if let Some((_, value)) = values
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        {
            for path in std::env::split_paths(value) {
                push(&path)?;
            }
        }
        if let Some(parent) = program.parent() {
            push(parent)?;
        }
        push(&system_root.join("System32"))?;
        push(system_root)?;
        let path = std::env::join_paths(paths).map_err(io::Error::other)?;
        values.retain(|(key, _)| !key.eq_ignore_ascii_case("PATH"));
        values.push(("PATH".into(), path));
    }
    if !values
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("PATHEXT"))
    {
        values.push(("PATHEXT".into(), ".COM;.EXE;.BAT;.CMD".into()));
    }
    let Some(git_root) = git_root else {
        return Ok(());
    };

    // Reset inherited safe.directory values. Pin the hook path beneath the
    // Git executable and disable the independent fsmonitor hook.
    let config = [
        ("safe.directory", OsString::new()),
        ("safe.directory", git_path(workspace)?),
        ("core.hooksPath", git_path(&git_root.join(r"cmd\git.exe"))?),
        ("core.fsmonitor", "false".into()),
    ];
    values.push(("GIT_CONFIG_COUNT".into(), config.len().to_string().into()));
    for (index, (key, value)) in config.into_iter().enumerate() {
        values.push((format!("GIT_CONFIG_KEY_{index}").into(), key.into()));
        values.push((format!("GIT_CONFIG_VALUE_{index}").into(), value));
    }
    // Preserve command config when MSYS launches the native Git image.
    values.push(("MSYS2_ENV_CONV_EXCL".into(), "GIT_CONFIG_VALUE_".into()));
    Ok(())
}

fn git_path(path: &Path) -> io::Result<OsString> {
    // Git for Windows uses drive paths with forward slashes. Keep the path
    // as a single config value, including whitespace and Unicode.
    let mut units = text(&environment_path(path)?)?;
    for unit in &mut units {
        if *unit == u16::from(b'\\') {
            *unit = u16::from(b'/');
        }
    }
    Ok(OsString::from_wide(&units))
}

pub(crate) fn environment_path(path: &Path) -> io::Result<OsString> {
    let validated = local_path(path)?;
    // Environment consumers such as the Windows PowerShell 5.1 filesystem
    // provider require an ordinary drive path. These are trusted provisioned
    // paths; local_path already rejects ambiguous components and UNC prefixes.
    let start = match path.components().next() {
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)) => 4,
        _ => 0,
    };
    Ok(OsString::from_wide(&validated[start..validated.len() - 1]))
}

static DESKTOP_CREATION: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) struct Desktop {
    pub(super) selector: String,
    desktop: HDESK,
    station: HWINSTA,
}

impl Desktop {
    pub(super) fn create(logon: &str, cap: [u32; 4]) -> io::Result<Self> {
        let _station_change = DESKTOP_CREATION
            .lock()
            .map_err(|_| io::Error::other("Legacy desktop lock poisoned"))?;
        let [a, b, c, d] = cap;
        let capability = format!("S-1-9-{a}-{b}-{c}-{d}");
        let label = format!("HyperShellTrial-{a}-{b}-{c}-{d}");
        let selector = format!(r"{label}\Task");
        let descriptor = SecurityDescriptor::from_sddl(&format!(
            "O:SYD:P(A;;GA;;;SY)(A;;GA;;;{logon})(A;;GA;;;{capability})"
        ))?;
        let attrs = descriptor.noninheritable_attributes();
        // SAFETY: fixed station/desktop, copied local descriptors, noninheritable
        // handles. Desktop creation holds the process window station lock.
        unsafe {
            let previous = GetProcessWindowStation();
            if previous.is_null() {
                return Err(io::Error::last_os_error());
            }
            let station = CreateWindowStationW(wide(&label).as_ptr(), 0, 0x1000_0000, &attrs);
            if station.is_null() {
                return Err(io::Error::last_os_error());
            }
            if SetProcessWindowStation(station) == 0 {
                let error = io::Error::last_os_error();
                CloseWindowStation(station);
                return Err(error);
            }
            let desktop = CreateDesktopW(
                wide("Task").as_ptr(),
                null(),
                null(),
                0,
                0x1000_0000,
                &attrs,
            );
            let error = desktop.is_null().then(io::Error::last_os_error);
            if SetProcessWindowStation(previous) == 0 {
                std::process::abort();
            }
            if let Some(error) = error {
                CloseWindowStation(station);
                return Err(error);
            }
            Ok(Self {
                selector,
                desktop,
                station,
            })
        }
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        let _station_change = DESKTOP_CREATION
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}

pub(crate) struct StdioPipes<'a> {
    pub stdin: BorrowedHandle<'a>,
    pub stdout: BorrowedHandle<'a>,
    pub stderr: BorrowedHandle<'a>,
}

/// Owns the controller's non-inheritable pipe ends and three explicit child
/// duplicates. After launch, consuming the set closes the controller copies
/// of the child ends so a completed Job produces EOF on both readers.
pub(crate) struct WorkloadPipes {
    host: HostStdio,
    input: OwnedHandle,
    output: OwnedHandle,
    errors: OwnedHandle,
}

pub(crate) struct HostStdio {
    pub stdin: File,
    pub stdout: File,
    pub stderr: File,
}

impl WorkloadPipes {
    pub(crate) fn new() -> io::Result<Self> {
        let (input, stdin) = io::pipe()?;
        let (stdout, output) = io::pipe()?;
        let (stderr, errors) = io::pipe()?;
        Ok(Self {
            host: HostStdio {
                stdin: File::from(OwnedHandle::from(stdin)),
                stdout: File::from(OwnedHandle::from(stdout)),
                stderr: File::from(OwnedHandle::from(stderr)),
            },
            input: duplicate_for_child(input.as_handle())?,
            output: duplicate_for_child(output.as_handle())?,
            errors: duplicate_for_child(errors.as_handle())?,
        })
    }

    pub(crate) fn workload(&self) -> StdioPipes<'_> {
        StdioPipes {
            stdin: self.input.as_handle(),
            stdout: self.output.as_handle(),
            stderr: self.errors.as_handle(),
        }
    }

    pub(crate) fn into_host(self) -> HostStdio {
        self.host
    }
}

fn duplicate_for_child(source: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let mut child_end = null_mut();
    // SAFETY: living handles in the same trusted process, and one valid
    // writable output. Launch uses only these explicit inheritable copies.
    unsafe {
        let this = GetCurrentProcess();
        check(DuplicateHandle(
            this,
            source.as_raw_handle(),
            this,
            &mut child_end,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(OwnedHandle::from_raw_handle(child_end))
    }
}

#[derive(Debug)]
pub(crate) struct StartedProcess {
    process: OwnedHandle,
    pid: u32,
}

impl StartedProcess {
    #[cfg(test)]
    pub(crate) fn from_test_child(child: &std::process::Child) -> io::Result<Self> {
        Ok(Self {
            process: child.as_handle().try_clone_to_owned()?,
            pid: child.id(),
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn process(&self) -> BorrowedHandle<'_> {
        self.process.as_handle()
    }

    pub(crate) fn wait(&self, timeout: Duration) -> io::Result<Option<u32>> {
        exit_status(self.process(), timeout)
    }
}

/// Start under an already isolated primary token. Use only from a
/// single-purpose trusted runner: other callers in this process must not
/// concurrently start children with broad handle inheritance. Stdio handles
/// must be the inheritable child ends of this request's private pipes;
/// all other handles are excluded from inheritance by an explicit allowlist.
/// Keep the per-task Job alive until descendants have been reaped.
pub(crate) fn start(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    pipes: StdioPipes<'_>,
) -> io::Result<StartedProcess> {
    start_with_stdio(token, job, launch, Some(pipes), None)
}

pub(crate) fn start_terminal(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    console: HPCON,
) -> io::Result<StartedProcess> {
    start_with_stdio(token, job, launch, None, Some(console))
}

fn start_with_stdio(
    token: BorrowedHandle<'_>,
    job: BorrowedHandle<'_>,
    launch: Launch<'_>,
    pipes: Option<StdioPipes<'_>>,
    console: Option<HPCON>,
) -> io::Result<StartedProcess> {
    let program = local_path(launch.program)?;
    if !launch
        .program
        .extension()
        .is_some_and(|part| part.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid("legacy launcher requires an explicit executable"));
    }
    let cwd = local_path(launch.cwd)?;
    let desktop = desktop_path(launch.private_desktop)?;
    let mut argv = command_line(launch.program.as_os_str(), launch.args)?;
    let environment = environment_block(launch.environment)?;
    validate_job(job)?;

    let mut allowed = Vec::with_capacity(3);
    if let Some(ref pipes) = pipes {
        for handle in [pipes.stdin, pipes.stdout, pipes.stderr] {
            let raw = handle.as_raw_handle();
            let mut flags = 0;
            // SAFETY: caller owns each live pipe handle for the duration of the call.
            check(unsafe { GetHandleInformation(raw, &mut flags) })?;
            // SAFETY: raw was just validated by GetHandleInformation.
            if flags & HANDLE_FLAG_INHERIT == 0 || unsafe { GetFileType(raw) } != FILE_TYPE_PIPE {
                return Err(invalid("legacy stdio requires inheritable pipe handles"));
            }
            if !allowed.contains(&raw) {
                allowed.push(raw);
            }
        }
    }
    // Both arrays must outlive CreateProcessAsUserW. The Job is not in the
    // inherited handle list: the kernel enrolls the process, not its handle table.
    let jobs = [job.as_raw_handle()];
    let mut attributes = AttributeList::new(2)?;
    // SAFETY: the inherited handles and one-element Job array remain live through
    // process creation and list destruction. A pseudoconsole is passed by value.
    unsafe {
        if let Some(console) = console {
            attributes.pseudoconsole(console)?;
        } else {
            attributes.update(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, allowed.as_slice())?;
        }
        attributes.update(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    }
    let mut startup = attributes.startup_info();
    startup.StartupInfo.lpDesktop = desktop.as_ptr().cast_mut();
    if let Some(pipes) = pipes {
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = pipes.stdin.as_raw_handle();
        startup.StartupInfo.hStdOutput = pipes.stdout.as_raw_handle();
        startup.StartupInfo.hStdError = pipes.stderr.as_raw_handle();
    }

    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: caller owns token/job/stdio handles, the UTF-16 buffers remain
    // live, argv is writable, and StartupInfo is embedded first in the extended
    // structure as required by CreateProcessAsUserW.
    if unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            argv.as_mut_ptr(),
            null(),
            null(),
            i32::from(console.is_none()),
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | if console.is_none() {
                    CREATE_NO_WINDOW
                } else {
                    0
                },
            environment.as_ptr().cast(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }

    let process = owned_handle(info.hProcess);
    let thread = owned_handle(info.hThread);
    let process =
        process.ok_or_else(|| io::Error::other("Windows returned no child process handle"))?;
    let initialize = || -> io::Result<()> {
        let thread = thread
            .as_ref()
            .ok_or_else(|| io::Error::other("Windows returned no initial thread handle"))?;
        if info.dwProcessId == 0 {
            return Err(io::Error::other("Windows returned no child PID"));
        }
        let mut enrolled = 0;
        // SAFETY: both handles are live, and enrolled is a writable BOOL.
        check(unsafe {
            IsProcessInJob(process.as_raw_handle(), job.as_raw_handle(), &mut enrolled)
        })?;
        if enrolled == 0 {
            return Err(io::Error::other(
                "Windows did not enroll the suspended process in its Legacy Job",
            ));
        }
        verify_suspended_image(process.as_handle(), launch.program)?;
        // SAFETY: newly created initial thread; membership was just verified.
        match unsafe { ResumeThread(thread.as_raw_handle()) } {
            1 => Ok(()),
            u32::MAX => Err(io::Error::last_os_error()),
            _ => Err(io::Error::other("unexpected initial suspend count")),
        }
    };
    if let Err(error) = initialize() {
        if let Err(cleanup) = terminate_and_reap(process.as_handle()) {
            return Err(io::Error::other(format!(
                "{error}; cannot confirm child cleanup: {cleanup}"
            )));
        }
        return Err(error);
    }

    Ok(StartedProcess {
        process,
        pid: info.dwProcessId,
    })
}

fn verify_suspended_image(process: BorrowedHandle<'_>, expected: &Path) -> io::Result<()> {
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    // SAFETY: process is the suspended child handle; buffer is writable.
    check(unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut size)
    })?;
    let actual = PathBuf::from(OsString::from_wide(&buffer[..size as usize]));
    if !super::file_plan::same_local_path(&actual, expected)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Legacy suspended process image does not match the pinned executable",
        ));
    }
    Ok(())
}

fn owned_handle(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        None
    } else {
        // SAFETY: only used for newly owned PROCESS_INFORMATION handles.
        Some(unsafe { OwnedHandle::from_raw_handle(handle) })
    }
}

fn validate_job(job: BorrowedHandle<'_>) -> io::Result<()> {
    let limits = crate::job::extended_limits(job)?;
    let flags = limits.BasicLimitInformation.LimitFlags;
    if flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
        || flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
    {
        return Err(invalid(
            "legacy job must kill on close and disallow breakaway",
        ));
    }
    Ok(())
}

fn terminate_and_reap(process: BorrowedHandle<'_>) -> io::Result<()> {
    // SAFETY: live handle; this is only the freshly created child.
    if unsafe { TerminateProcess(process.as_raw_handle(), 125) } == 0 {
        let error = io::Error::last_os_error();
        return if wait_process(process, Duration::ZERO)? {
            Ok(())
        } else {
            Err(error)
        };
    }
    if wait_process(process, Duration::from_secs(5))? {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "legacy child did not terminate",
        ))
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn text(value: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = value.encode_wide().collect();
    if wide.contains(&0) {
        return Err(invalid("Windows value contains an embedded NUL"));
    }
    Ok(wide)
}

fn local_path(path: &Path) -> io::Result<Vec<u16>> {
    let (_, _, parts) = crate::path::disk_root(path)
        .ok_or_else(|| invalid("legacy launch requires absolute local paths"))?;
    for part in parts {
        let Component::Normal(value) = part else {
            return Err(invalid("unsupported component in legacy launch path"));
        };
        let value = text(value)?;
        if value.last().is_some_and(|v| matches!(*v, 0x20 | 0x2e))
            || value.iter().any(|v| {
                matches!(
                    *v,
                    0x01..=0x1f | 0x22 | 0x2a | 0x3a | 0x3c | 0x3e | 0x3f | 0x7c
                )
            })
        {
            return Err(invalid("unsupported character in legacy launch path"));
        }
    }
    let mut value = text(path.as_os_str())?;
    value.push(0);
    Ok(value)
}

fn desktop_path(desktop: &OsStr) -> io::Result<Vec<u16>> {
    const SEP: u16 = b'\\' as u16;
    let mut value = text(desktop)?;
    let mut components = value.split(|unit| *unit == SEP);
    let (Some(station), Some(name), None) =
        (components.next(), components.next(), components.next())
    else {
        return Err(invalid(
            "legacy runner requires explicit private station and desktop",
        ));
    };
    if station.is_empty()
        || name.is_empty()
        || String::from_utf16_lossy(station).eq_ignore_ascii_case("WinSta0")
    {
        return Err(invalid(
            "legacy runner must not use the interactive window station",
        ));
    }
    value.push(0);
    Ok(value)
}

fn command_line(program: &OsStr, args: &[OsString]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const SPACE: u16 = b' ' as u16;
    // argv[0] follows the Windows executable-token rules, not CRT argument
    // escaping. local_path already rejects literal quotes.
    let mut command = vec![QUOTE];
    command.extend(text(program)?);
    command.push(QUOTE);
    for arg in args {
        command.push(SPACE);
        append_argument(&mut command, &text(arg)?);
    }
    if command.len() >= 32_767 {
        return Err(invalid("legacy command line exceeds the Windows limit"));
    }
    command.push(0);
    Ok(command)
}

/// CRT quoting, including the backslash run preceding a quote or closing
/// delimiter. Always quoting avoids special cases for whitespace and "".
fn append_argument(out: &mut Vec<u16>, arg: &[u16]) {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    out.push(QUOTE);
    let mut slashes = 0;
    for &unit in arg {
        match unit {
            SLASH => slashes += 1,
            QUOTE => {
                out.extend(std::iter::repeat_n(SLASH, 2 * slashes + 1));
                out.push(QUOTE);
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(SLASH, slashes));
                out.push(unit);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n(SLASH, 2 * slashes));
    out.push(QUOTE);
}

fn environment_block(pairs: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut entries = Vec::with_capacity(pairs.len());
    for (name, value) in pairs {
        let key = text(name)?;
        if key.is_empty()
            || !key
                .iter()
                .all(|&unit| (0x20..=0x7e).contains(&unit) && unit != b'=' as u16)
        {
            return Err(invalid("invalid environment name for legacy launch"));
        }
        let folded = key
            .iter()
            .map(|&unit| (unit as u8).to_ascii_uppercase())
            .collect::<Vec<_>>();
        entries.push((folded, key, text(value)?));
    }
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(invalid("duplicate environment name for legacy launch"));
    }
    let mut block = Vec::new();
    for (_, key, value) in entries {
        block.extend(key);
        block.push(b'=' as u16);
        block.extend(value);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(input: &str) -> String {
        let mut out = Vec::new();
        append_argument(&mut out, &input.encode_utf16().collect::<Vec<_>>());
        String::from_utf16(&out).unwrap()
    }

    #[test]
    fn quotes_empty_unicode_embedded_quotes_and_trailing_slashes() {
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("安全 mode"), "\"安全 mode\"");
        assert_eq!(quoted("prefix\\"), "\"prefix\\\\\"");
        assert_eq!(quoted("a\\\"b"), "\"a\\\\\\\"b\"");
    }

    #[test]
    fn private_environment_uses_only_provisioned_paths() {
        let root = Path::new(r"C:\Windows");
        let home = Path::new(r"C:\private workspace\profile");
        let pairs = private_environment(root, home).unwrap();
        let names = pairs
            .iter()
            .map(|(key, _)| key.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "SystemRoot",
                "APPDATA",
                "HOME",
                "LOCALAPPDATA",
                "TEMP",
                "TMP",
                "TMPDIR",
                "USERPROFILE"
            ]
        );
        for (key, value) in pairs {
            assert_eq!(
                Path::new(&value),
                if key == "SystemRoot" { root } else { home }
            );
        }
        let canonical = Path::new(r"\\?\C:\private workspace\profile");
        assert_eq!(
            private_environment(root, canonical).unwrap(),
            private_environment(root, home).unwrap()
        );
        assert!(private_environment(root, Path::new(r"relative\profile")).is_err());
        assert!(private_environment(root, Path::new(r"\\host\share\profile")).is_err());
    }

    #[test]
    fn git_environment_scopes_the_exception_and_search_path() {
        let system = Path::new(r"C:\Windows");
        let git = Path::new(r"C:\Program Files\Git");
        let bash = git.join(r"usr\bin\bash.exe");
        let git_program = git.join(r"cmd\git.exe");
        let workspace = Path::new(r"\\?\C:\Projects\工作区;second=value");
        for program in [&bash, &git_program] {
            let mut pairs = private_environment(system, Path::new(r"C:\scratch")).unwrap();
            add_command_environment(&mut pairs, system, program, workspace, Some(git), false)
                .unwrap();
            let get = |key: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, value)| value.as_os_str())
                    .unwrap()
            };
            let mut expected = vec![git.join("cmd")];
            if program == &bash {
                expected.push(git.join(r"usr\bin"));
            }
            expected.extend([system.join("System32"), system.to_owned()]);
            assert_eq!(
                std::env::split_paths(get("PATH")).collect::<Vec<_>>(),
                expected
            );
            assert_eq!(get("GIT_CONFIG_COUNT"), "4");
            assert_eq!(get("GIT_CONFIG_KEY_0"), "safe.directory");
            assert_eq!(get("GIT_CONFIG_VALUE_0"), "");
            assert_eq!(get("GIT_CONFIG_KEY_1"), "safe.directory");
            assert_eq!(get("GIT_CONFIG_VALUE_1"), "C:/Projects/工作区;second=value");
            assert_eq!(get("GIT_CONFIG_KEY_2"), "core.hooksPath");
            assert_eq!(
                get("GIT_CONFIG_VALUE_2"),
                "C:/Program Files/Git/cmd/git.exe"
            );
            assert_eq!(get("GIT_CONFIG_KEY_3"), "core.fsmonitor");
            assert_eq!(get("GIT_CONFIG_VALUE_3"), "false");
        }
    }

    #[test]
    fn explicit_path_keeps_the_compiler_result() {
        let system = Path::new(r"C:\Windows");
        let git = Path::new(r"C:\Program Files\Git");
        let program = git.join(r"usr\bin\bash.exe");
        let workspace = Path::new(r"C:\workspace");
        let mut pairs = private_environment(system, Path::new(r"C:\scratch")).unwrap();
        pairs.push(("PATH".into(), OsString::new()));
        add_command_environment(&mut pairs, system, &program, workspace, Some(git), true).unwrap();
        assert!(pairs.contains(&("PATH".into(), OsString::new())));
        assert!(pairs.contains(&("GIT_CONFIG_COUNT".into(), "4".into())));
    }

    #[test]
    fn environment_is_explicit_sorted_and_double_terminated() {
        let env = [("ZED".into(), "最后".into()), ("apple".into(), "".into())];
        let output = environment_block(&env).unwrap();
        assert_eq!(String::from_utf16(&output).unwrap(), "apple=\0ZED=最后\0\0");
        assert_eq!(environment_block(&[]).unwrap(), vec![0, 0]);
        assert!(environment_block(&[("a".into(), "".into()), ("A".into(), "".into())]).is_err());
        assert!(environment_block(&[("k=v".into(), "".into())]).is_err());
    }

    #[test]
    fn rejects_implicit_or_interactive_desktop() {
        assert!(desktop_path(OsStr::new("Default")).is_err());
        assert!(desktop_path(OsStr::new("winsta0\\Default")).is_err());
        assert!(desktop_path(OsStr::new("TaskStation\\Task")).is_ok());
    }
}
