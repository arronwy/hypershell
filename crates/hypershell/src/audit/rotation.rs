//! Linux audit log writer. All capacity work stays off the notification thread.
use super::writer::Stats;
use super::{storage::AUDIT_OPEN_FLAGS, storage::DEFAULT_LOG, *};
use rustix::{
    fs::{
        self as linux, FileType, FlockOperation, Mode, OFlags, RawDir, RenameFlags, XattrFlags, CWD,
    },
    io::Errno,
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    fs::{self, Metadata, OpenOptions},
    io::{BufRead, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{DirEntryExt, MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

const VOLUME: u64 = 32 * 1024 * 1024;
const INITIAL_ALLOWANCE: u64 = 16 * 1024;
pub(super) const PREPARE_WAIT: Duration = Duration::from_millis(200);
const HISTORY_VOLUMES: usize = 2;
const VOLUME_COUNT: u64 = HISTORY_VOLUMES as u64 + 1;

pub(super) struct VolumeWriter {
    target: Destination,
    stats: Arc<Stats>,
    existing: bool,
    initial_open: bool,
    current: Option<File>,
    first: u64,
    last: u64,
    bytes: u64,
    allowance: u64,
    history: Option<Box<History>>,
    volume: u64,
    closed: VecDeque<Segment>,
    pub damaged: bool,
}

impl VolumeWriter {
    pub fn new(target: &Destination, stats: &Arc<Stats>) -> Self {
        Self {
            target: target.clone(),
            stats: stats.clone(),
            existing: false,
            initial_open: true,
            current: None,
            first: 0,
            last: 0,
            bytes: 0,
            allowance: 0,
            history: None,
            volume: VOLUME,
            closed: VecDeque::new(),
            damaged: false,
        }
    }

    pub fn attach(&mut self, file: File) -> io::Result<()> {
        let bytes = file.metadata()?.len();
        if self.target.managed {
            lock(&file)?;
            let _ = reservation(&file, Some(0));
        }
        self.existing = bytes != 0;
        self.bytes = bytes;
        self.current = Some(file);
        self.initial_open = false;
        Ok(())
    }

    pub(super) fn large_history(&self) -> bool {
        // On filesystems with directory link counts, each subdirectory
        // contributes one link. This is a scheduling hint, never a quota.
        self.target
            .previous_root
            .is_some_and(|(_, _, links)| links >= 1024)
    }

    // Overlap cold scans, then take the exclusive root lock to issue the grant.
    // Never delete history until an actual record needs the space.
    pub fn prime(&mut self) {
        if self.target.managed && self.current.is_some() && self.bytes == 0 {
            if self.large_history() {
                self.history = self.prepare_history().ok().flatten();
            }
            if let Ok((limit, _)) = self.reserve(0) {
                self.allowance = limit;
            }
        }
    }

    fn prepare_history(&self) -> io::Result<Option<Box<History>>> {
        let path = &self.target.path;
        let dir = open_directory(managed_root(path)?)?;
        // A warm credit is taken and validated under the exclusive lock.
        if let Ok(Some((stamp, free))) = read_credit(&dir) {
            if (MAX_RECORD_BYTES as u64..=self.volume * VOLUME_COUNT).contains(&free)
                && (Some(stamp) == self.target.previous_root
                    || Some(stamp) == storage::root_stamp(&dir.metadata()?))
            {
                return Ok(None);
            }
        }
        linux::flock(&dir, FlockOperation::NonBlockingLockShared)?;
        let mut history = Box::<History>::default();
        history.discover(&dir, path, &self.stats, self.volume)?;
        // Cover directories created during the scan before taking the
        // exclusive lock, without walking the known runs a second time.
        if history.stamp != storage::root_stamp(&dir.metadata()?) {
            history.discover(&dir, path, &self.stats, self.volume)?;
        }
        Ok(Some(history))
    }

    pub fn write_line(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        if line.len() > MAX_RECORD_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.initial_open && self.current.is_none() && !self.target.managed {
            self.attach(self.target.open()?)?;
        }
        let after = self.bytes + line.len() as u64;
        if after <= self.allowance {
            if self.bytes == 0 {
                storage::check_retry(self.current.as_ref().unwrap(), &self.target, 0)?;
            }
            return self.append(sequence, line);
        }
        let mut line = std::borrow::Cow::Borrowed(line);
        loop {
            let before = self.stats.storage_counts();
            let (limit, _guard) = self.reserve(line.len() as u64)?;
            let counts = self.stats.storage_counts();
            if before != counts && self.stats.scan_deadline.get().is_some() {
                if let Some(updated) = refresh_exit(&line, counts)? {
                    line = std::borrow::Cow::Owned(updated);
                    if self.bytes + line.len() as u64 > limit {
                        continue;
                    }
                }
            }
            self.append(sequence, &line)?;
            self.allowance = limit;
            return Ok(());
        }
    }

    fn reserve(&mut self, length: u64) -> io::Result<(u64, Option<File>)> {
        let previous = std::mem::take(&mut self.allowance);
        self.target.check_parent()?;
        let root = if self.target.managed {
            Some(lock_root(
                managed_root(&self.target.path)?,
                &self.stats,
                length == 0,
                self.large_history(),
            )?)
        } else {
            None
        };
        self.rotate_if_full(length)?;
        let next = self.bytes + length;
        let (limit, available) = match &root {
            Some(file) => self.shared_limit(file, previous, next)?,
            None => (self.volume, self.volume),
        };
        let path = &self.target.path;
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let space = linux::statvfs(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        let free = available_bytes(space.f_blocks, space.f_bavail, space.f_frsize);
        let mut allowed = writable_limit(limit, self.bytes, free, next)?;
        if self.current.is_none() {
            let file = storage::create_private_file(path)?;
            if self.target.managed {
                lock(&file)?;
            }
            self.current = Some(file);
            self.initial_open = false;
        }
        if let Some(quota) = &root {
            let file = self.current.as_ref().unwrap();
            // Without a visible grant only append the current record under
            // the root lock. Never let a peer assume unseen space is free.
            if reservation(file, Some(allowed)).is_err() {
                allowed = next;
            }
            save_credit(quota, available - allowed);
        }
        Ok((allowed, root))
    }

    fn rotate_if_full(&mut self, length: u64) -> io::Result<()> {
        let path = &self.target.path;
        if let Some(file) = &self.current {
            let meta = file.metadata()?;
            storage::check_file(path, &meta, self.bytes, self.target.managed)?;
            if self.bytes + length > self.volume {
                let stem = path.file_stem().ok_or(io::ErrorKind::InvalidInput)?;
                let archive = |suffix: &str| {
                    let mut name = stem.to_owned();
                    name.push(format!(".{}-{}{suffix}", self.first, self.last));
                    if let Some(ext) = path.extension() {
                        name.push(".");
                        name.push(ext);
                    }
                    let name = path.with_file_name(name);
                    linux::renameat_with(CWD, path, CWD, &name, RenameFlags::NOREPLACE)
                        .map(|()| name)
                        .map_err(io::Error::from)
                };
                // Explicit paths can span runs with identical sequence ranges.
                let name = match archive("") {
                    Err(e) if !self.target.managed && e.kind() == io::ErrorKind::AlreadyExists => {
                        archive(&format!(".{}", meta.ino()))?
                    }
                    result => result?,
                };
                if !self.target.managed && !self.existing {
                    self.closed.push_back(Segment { path: name, meta });
                }
                self.existing = false;
                self.current = None;
                self.history = None;
                self.bytes = 0;
                self.stats.rotations.fetch_add(1, Relaxed);
            }
        }
        while self.closed.len() > HISTORY_VOLUMES {
            match self.closed[0].remove(&self.stats) {
                Ok(0) => return Err(io::Error::other("cannot verify retired audit log")),
                Ok(_) => {}
                // An external collector may have moved the closed volume.
                Err(e) if e.kind() == io::ErrorKind::NotFound && self.target.check_parent()? => {}
                Err(e) => return Err(e),
            }
            self.closed.pop_front();
        }
        Ok(())
    }

    fn shared_limit(&mut self, root: &File, previous: u64, next: u64) -> io::Result<(u64, u64)> {
        let budget = self.volume * VOLUME_COUNT;
        let fresh = self.last == 0 && self.current.is_some();
        // The preferred grant controls how often we re-enter accounting.
        // Only the next record can justify removing a closed file.
        let wanted =
            if (fresh || self.stats.scan_deadline.get().is_some()) && next <= INITIAL_ALLOWANCE {
                INITIAL_ALLOWANCE
            } else {
                allowance(next)
            }
            .min(self.volume);
        let before = self.target.previous_root.filter(|_| fresh);
        let cached = take_credit(root, before)?.and_then(|n| n.checked_add(previous));
        // For a cold start with little credit, collect candidates now
        // rather than delaying a full scan until the first expansion.
        let required = if next > 0 {
            next
        } else if self.large_history() {
            MAX_RECORD_BYTES as u64
        } else {
            wanted
        };
        let available = match cached {
            Some(n)
                if self.current.is_some()
                    && (fresh || previous != 0)
                    && (required..=budget).contains(&n) =>
            {
                n
            }
            _ => {
                let mut history = self.history.take().unwrap_or_default();
                let free =
                    history.available(root, &self.target.path, &self.stats, self.volume, next)?;
                self.history = Some(history);
                free
            }
        };
        Ok((wanted.min(available), available))
    }

    // Best-effort refund. The next census always uses real lengths after close.
    fn refund(&self) -> io::Result<()> {
        if !self.target.managed || self.allowance <= self.bytes {
            return Ok(());
        }
        let Some(file) = &self.current else {
            return Ok(());
        };
        let root = open_directory(managed_root(&self.target.path)?)?;
        lock(&root)?;
        if let Some((stamp, free)) = read_credit(&root)? {
            let unused = self.allowance - self.bytes;
            if free <= self.volume * VOLUME_COUNT - unused
                && Some(stamp) == storage::root_stamp(&root.metadata()?)
            {
                self.target.check_parent()?;
                storage::check_file(&self.target.path, &file.metadata()?, self.bytes, true)?;
                // Keep the original stamp. A concurrent mkdir must not make
                // a stale estimate look valid or lose the next run's credit.
                write_credit(&root, stamp, free + unused, XattrFlags::REPLACE);
            }
        }
        Ok(())
    }

    fn append(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        let file = self.current.as_mut().expect("an allowance has a live file");
        if let Err(e) = file.write_all(line) {
            self.damaged = file.metadata().map_or(true, |m| m.len() != self.bytes);
            self.allowance = 0;
            return Err(e);
        }
        if self.last == 0 || self.bytes == 0 {
            self.first = sequence;
        }
        self.bytes += line.len() as u64;
        self.last = sequence;
        Ok(())
    }
}

impl Drop for VolumeWriter {
    fn drop(&mut self) {
        let _ = self.refund();
    }
}

impl Stats {
    fn storage_counts(&self) -> (u64, u64) {
        (
            self.rotations.load(Relaxed),
            self.pruned_bytes.load(Relaxed),
        )
    }
}

// The exit snapshot predates its own reservation. Re-encode only when that
// reservation changed the counters, keeping the already redacted payload.
fn refresh_exit(line: &[u8], (rotations, pruned): (u64, u64)) -> io::Result<Option<Vec<u8>>> {
    let Ok(mut row) = serde_json::from_slice::<Value>(line) else {
        return Ok(None);
    };
    if row["component"] != "sandbox" || row["event_type"] != "SandboxExited" {
        return Ok(None);
    }
    let Some(status) = row.pointer_mut("/payload/audit_detail/seccomp_notify") else {
        return Ok(None);
    };
    status["rotations"] = rotations.into();
    status["pruned_bytes"] = pruned.into();
    let mut bytes = Vec::new();
    if !hypershell_core::audit::encode_line(&mut bytes, &row, false, MAX_RECORD_BYTES)? {
        row["payload"]
            .as_object_mut()
            .unwrap()
            .remove("audit_detail");
        if !hypershell_core::audit::encode_line(&mut bytes, &row, false, MAX_RECORD_BYTES)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(Some(bytes))
}

fn available_bytes(blocks: u64, available: u64, block_size: u64) -> u64 {
    // tmpfs with size=0 reports no block limit. Let writes detect ENOSPC.
    if blocks == 0 {
        u64::MAX
    } else {
        available.saturating_mul(block_size)
    }
}

// A volume is a ceiling, not a reservation of disk space. Recheck when
// the next record no longer fits in the cached allowance.
fn writable_limit(limit: u64, written: u64, free: u64, next: u64) -> io::Result<u64> {
    let allowed = limit.min(written.saturating_add(free));
    if allowed < next {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(allowed)
}

fn lock(file: &File) -> io::Result<()> {
    Ok(linux::flock(
        file,
        FlockOperation::NonBlockingLockExclusive,
    )?)
}

const READ_FLAGS: OFlags = OFlags::RDONLY.union(OFlags::from_bits_retain(AUDIT_OPEN_FLAGS as _));

fn open_directory(root: &Path) -> io::Result<File> {
    Ok(linux::open(root, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())?.into())
}

fn managed_root(path: &Path) -> io::Result<&Path> {
    path.parent()
        .and_then(Path::parent)
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}

fn lock_root(root: &Path, stats: &Stats, initial: bool, large: bool) -> io::Result<File> {
    let file = open_directory(root)?;
    // Give a concurrent initial census time to finish in the background.
    // Never extend the existing shutdown deadline for lock contention.
    let wait = if initial && large {
        PREPARE_WAIT
    } else if initial || large {
        super::writer::SHUTDOWN
    } else {
        Duration::from_millis(15)
    };
    let start = Instant::now();
    loop {
        check_scan_time(stats)?;
        match lock(&file) {
            Ok(()) => return Ok(file),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && start.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
}

// Only the managed root carries this optional hint. Account for a whole
// allowance per live tail, never persist a list of files or deletion targets.
const CREDIT: &std::ffi::CStr = c"user.hypershell.audit.free.v1";

fn read_credit(root: &File) -> io::Result<Option<(storage::RootStamp, u64)>> {
    let mut bytes = [0u8; 128];
    match linux::fgetxattr(root, CREDIT, &mut bytes[..]) {
        Ok(n) => Ok(serde_json::from_slice(&bytes[..n]).ok()),
        Err(Errno::NODATA | Errno::NOSYS | Errno::RANGE | Errno::NOTSUP) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn take_credit(root: &File, previous: Option<storage::RootStamp>) -> io::Result<Option<u64>> {
    let Some((stamp, free)) = read_credit(root)? else {
        return Ok(None);
    };
    linux::fremovexattr(root, CREDIT)?;
    // Creating our own run directory changes the root mtime. Concurrent
    // creators may already have been counted by a more recent reservation.
    Ok(
        (Some(stamp) == previous || storage::root_stamp(&root.metadata()?) == Some(stamp))
            .then_some(free),
    )
}

fn save_credit(root: &File, free: u64) {
    let Some(stamp) = root.metadata().ok().and_then(|m| storage::root_stamp(&m)) else {
        return;
    };
    // An exclusive census also replaces an unparseable hint.
    write_credit(root, stamp, free, XattrFlags::empty());
}

fn write_credit(root: &File, stamp: storage::RootStamp, free: u64, flags: XattrFlags) {
    // Unsupported attributes merely force a fresh census.
    if let Ok(bytes) = serde_json::to_vec(&(stamp, free)) {
        let _ = linux::fsetxattr(root, CREDIT, &bytes, flags);
    }
}

fn allowance(bytes: u64) -> u64 {
    bytes
        .max(4096)
        .checked_next_power_of_two()
        .unwrap_or(u64::MAX)
}

struct Segment {
    path: PathBuf,
    meta: Metadata,
}

impl Segment {
    fn remove(&self, stats: &Stats) -> io::Result<u64> {
        // A changed historical file is not a permanent failure of the live log.
        match self.try_remove(stats) {
            Err(e) if storage::invalid_target(&e) => Ok(0),
            result => result,
        }
    }

    fn try_remove(&self, stats: &Stats) -> io::Result<u64> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(AUDIT_OPEN_FLAGS)
            .open(&self.path)?;
        lock(&file)?;
        let verify = |meta: &Metadata| storage::check_file(&self.path, meta, self.meta.len(), true);
        verify(&self.meta)?;
        verify(&file.metadata()?)?;
        // Check the producer before retiring a previous run's tail. Never
        // treat an arbitrary file with the same name as a disposable log.
        let mut first = Vec::new();
        BufReader::new((&file).take(MAX_RECORD_BYTES as u64)).read_until(b'\n', &mut first)?;
        if !first.ends_with(b"\n")
            || !serde_json::from_slice::<Value>(&first).is_ok_and(|v| {
                v["schema"] == 1
                    && v["sequence"].as_u64().is_some_and(|n| n > 0)
                    && v["pid"].as_u64().is_some_and(|p| p > 0)
                    && v["timestamp_ms"].is_u64()
                    && v["event_type"].as_str().is_some_and(|s| !s.is_empty())
                    && matches!(v["record_type"].as_str(), Some("audit" | "alert"))
                    && v["payload"].is_object()
                    && match v["component"].as_str() {
                        Some("sandbox") => {
                            v["record_type"] == "audit"
                                && matches!(v["category"].as_str(), Some("base" | "diagnostic"))
                        }
                        Some("gateway" | "credential") => true,
                        _ => false,
                    }
            })
        {
            return Ok(0);
        }
        verify(&self.meta)?;
        fs::remove_file(&self.path)?;
        stats.pruned_bytes.fetch_add(self.meta.len(), Relaxed);
        Ok(self.meta.len())
    }
}

fn managed_name(name: &str, prefix: &str, delimiter: char) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.split_once(delimiter))
        .is_some_and(|(a, b)| a.parse::<u64>().is_ok() && b.parse::<u128>().is_ok())
}

fn check_scan_time(stats: &Stats) -> io::Result<()> {
    if stats
        .scan_deadline
        .get()
        .is_some_and(|d| Instant::now() >= *d)
    {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

// Publish the granted extent on the live file description. It follows the
// writer's lifetime, does not allocate disk space and works without xattrs.
fn reservation(file: &File, grant: Option<u64>) -> io::Result<Option<u64>> {
    let mut range = libc::flock {
        l_type: if grant.is_some() {
            libc::F_WRLCK
        } else {
            libc::F_RDLCK
        } as _,
        l_whence: libc::SEEK_SET as _,
        l_start: VOLUME as _,
        l_len: (grant.unwrap_or(0) + 1) as _,
        l_pid: 0,
    };
    let cmd = if grant.is_some() {
        libc::F_OFD_SETLK
    } else {
        libc::F_OFD_GETLK
    };
    // SAFETY: fd is open, range is initialized and writable for F_OFD_GETLK.
    if unsafe { libc::fcntl(file.as_raw_fd(), cmd, &mut range) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((range.l_pid == -1
        && range.l_type == libc::F_WRLCK as libc::c_short
        && range.l_start == VOLUME as libc::off_t
        && range.l_len > 0)
        .then(|| range.l_len as u64 - 1))
}

// Per-writer snapshot. Sealed segments cannot grow. Only runs that could
// still write need to be reopened under the exclusive quota lock.
#[derive(Default)]
struct History {
    stamp: Option<storage::RootStamp>,
    seen: HashSet<u64>,
    closed: BTreeMap<(i64, i64, u64, u64), Segment>,
    used: u64,
    pending: Vec<(PathBuf, Option<std::time::SystemTime>)>,
    live: u64,
    uncertain: bool,
}

impl History {
    fn scan(&mut self, fd: &File, current: &Path, stats: &Stats, volume: u64) -> io::Result<()> {
        let stamp = storage::root_stamp(&fd.metadata()?);
        if stamp.is_none() || self.stamp.map(|s| s.1) != stamp.map(|s| s.1) {
            *self = Self::default();
        }
        let uid = unsafe { libc::geteuid() };
        self.live = 0;
        self.uncertain = false;
        for (dir, idle_since) in std::mem::take(&mut self.pending) {
            check_scan_time(stats)?;
            // A retired directory and a run between mkdir and open both
            // have no tail. Avoid reading unchanged empty directories again.
            if let Some(time) = idle_since {
                // On coarse clocks a newly created tail can share the
                // directory's timestamp. Check its name in that case.
                if fs::symlink_metadata(&dir)?.modified()? == time
                    && (self.stamp.is_some_and(|s| time < s.0)
                        || fs::symlink_metadata(dir.join(DEFAULT_LOG))
                            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound))
                {
                    self.pending.push((dir, idle_since));
                    continue;
                }
            }
            self.visit(fd, dir, false, uid, stats, volume)?;
        }
        self.discover(fd, current, stats, volume)
    }

    fn discover(
        &mut self,
        fd: &File,
        current: &Path,
        stats: &Stats,
        volume: u64,
    ) -> io::Result<()> {
        let stamp = storage::root_stamp(&fd.metadata()?);
        if stamp.is_some() && stamp == self.stamp {
            return Ok(());
        }
        let uid = unsafe { libc::geteuid() };
        self.stamp = stamp;
        // A concurrent mkdir invalidates the directory listing only.
        for entry in fs::read_dir(managed_root(current)?)? {
            check_scan_time(stats)?;
            let entry = entry?;
            if managed_name(&entry.file_name().to_string_lossy(), "run-", '-')
                && self.seen.insert(entry.ino())
            {
                let dir = entry.path();
                let own = current.parent() == Some(dir.as_path());
                self.visit(fd, dir, own, uid, stats, volume)?;
            }
        }
        Ok(())
    }

    // A peer may have retired a later entry while an older tail was locked.
    // Reconcile the cached paths before choosing a victim under the root lock.
    fn forget_missing(&mut self, stats: &Stats) -> io::Result<()> {
        let mut missing = Vec::new();
        for (&key, segment) in &self.closed {
            check_scan_time(stats)?;
            match fs::symlink_metadata(&segment.path) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => missing.push(key),
                Err(e) => return Err(e),
            }
        }
        for key in missing {
            if let Some(segment) = self.closed.remove(&key) {
                self.used = self.used.saturating_sub(segment.meta.len());
            }
        }
        Ok(())
    }

    fn available(
        &mut self,
        root: &File,
        current: &Path,
        stats: &Stats,
        volume: u64,
        next: u64,
    ) -> io::Result<u64> {
        let budget = volume * VOLUME_COUNT;
        // Closed volumes alone can already rule out a speculative grant.
        // Recheck the snapshot once a real record actually needs space.
        if next == 0 && self.used >= budget {
            return Ok(0);
        }
        let cached = !self.closed.is_empty();
        self.scan(root, current, stats, volume)?;
        let needs_space =
            |h: &Self| next > 0 && h.used.saturating_add(h.live) > budget.saturating_sub(next);
        if cached && needs_space(self) {
            self.forget_missing(stats)?;
        }
        while needs_space(self) {
            check_scan_time(stats)?;
            if self.uncertain {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let (_, oldest) = self
                .closed
                .pop_first()
                .ok_or_else(|| io::Error::other("audit budget in use"))?;
            if !storage::has_private_access(&oldest.meta, unsafe { libc::geteuid() }) {
                continue;
            }
            let bytes = match oldest.remove(stats) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => oldest.meta.len(),
                result => result?,
            };
            self.used = self.used.saturating_sub(bytes);
        }
        Ok(budget.saturating_sub(self.used.saturating_add(self.live)))
    }

    fn visit(
        &mut self,
        root: &File,
        dir: PathBuf,
        own: bool,
        uid: u32,
        stats: &Stats,
        volume: u64,
    ) -> io::Result<()> {
        let name = dir.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let handle = match linux::openat(root, name, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())
        {
            Ok(f) => File::from(f),
            Err(Errno::NOTDIR) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let meta = handle.metadata()?;
        if meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other("untrusted audit run directory"));
        }
        let mut finished = own;
        let mut idle_since = meta.modified().ok();
        // Reuse the verified directory handle for enumeration and tail probes.
        let mut buffer = [std::mem::MaybeUninit::uninit(); 4096];
        let mut files = RawDir::new(&handle, &mut buffer);
        while let Some(entry) = files.next() {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            let tail = name == DEFAULT_LOG;
            if (tail && own)
                || (!tail
                    && !name
                        .strip_suffix(".jsonl")
                        .is_some_and(|s| managed_name(s, "hypershell_log.", '-')))
                || !matches!(entry.file_type(), FileType::RegularFile | FileType::Unknown)
            {
                continue;
            }
            check_scan_time(stats)?;
            let path = dir.join(name);
            if entry.file_type() == FileType::Unknown && !fs::symlink_metadata(&path)?.is_file() {
                continue;
            }
            let meta = if tail {
                idle_since = None;
                match self.tail(&handle, entry.file_name(), volume) {
                    Ok(Some(meta)) => {
                        finished = meta.len() != 0;
                        meta
                    }
                    Ok(None) => continue,
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        self.charge(fs::symlink_metadata(&path)?.len(), None, volume);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else {
                fs::symlink_metadata(&path)?
            };
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let key = (meta.mtime(), meta.mtime_nsec(), meta.dev(), meta.ino());
            if let std::collections::btree_map::Entry::Vacant(slot) = self.closed.entry(key) {
                self.used = self.used.saturating_add(meta.len());
                slot.insert(Segment { path, meta });
            }
        }
        if !finished {
            self.pending.push((dir, idle_since));
        }
        Ok(())
    }

    fn tail(
        &mut self,
        dir: &File,
        name: &std::ffi::CStr,
        volume: u64,
    ) -> io::Result<Option<Metadata>> {
        let file = File::from(linux::openat(dir, name, READ_FLAGS, Mode::empty())?);
        match linux::flock(&file, FlockOperation::NonBlockingLockShared) {
            Ok(()) => file.metadata().map(Some),
            Err(Errno::AGAIN) => {
                let size = file.metadata()?.len();
                let grant = reservation(&file, None).ok().flatten();
                self.charge(size, grant, volume);
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn charge(&mut self, size: u64, grant: Option<u64>, volume: u64) {
        self.live = self.live.saturating_add(
            grant
                .filter(|&n| (size..=volume).contains(&n))
                .unwrap_or_else(|| {
                    self.uncertain = true;
                    allowance(size).max(INITIAL_ALLOWANCE.min(volume))
                }),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "hs-roll-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn target(&self, n: u32, managed: bool) -> Destination {
            let previous = storage::root_stamp(&fs::metadata(&self.0).unwrap());
            let dir = self.0.join(format!("run-1-{n}"));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let mut dest = Destination::explicit(&dir.join("hypershell_log.jsonl"));
            dest.managed = managed;
            dest.previous_root = previous;
            dest
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn line(i: u64) -> Vec<u8> {
        padded_line(i, 4096)
    }

    fn padded_line(i: u64, size: u64) -> Vec<u8> {
        let mut bytes=format!(r#"{{"schema":1,"component":"sandbox","record_type":"audit","category":"base","event_type":"PolicyApplied","payload":{{}},"pid":1,"timestamp_ms":1,"sequence":{i}}}"#).into_bytes();
        bytes.resize(size as usize - 1, b' ');
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn retired_volumes_must_have_a_recognizable_first_record() {
        let temp = Temp::new();
        let path = temp.target(1, true).path;
        let stats = Stats::default();
        let remove = |record: Value| {
            fs::write(&path, format!("{record}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let meta = fs::symlink_metadata(&path).unwrap();
            Segment {
                path: path.clone(),
                meta,
            }
            .remove(&stats)
            .unwrap()
        };
        let mut row: Value = serde_json::from_slice(&line(1)).unwrap();
        for (component, category) in [
            ("sandbox", "base"),
            ("sandbox", "diagnostic"),
            ("gateway", ""),
            ("credential", ""),
        ] {
            row["component"] = component.into();
            if component == "sandbox" {
                row["category"] = category.into();
            } else {
                row.as_object_mut().unwrap().remove("category");
                row["record_type"] = "alert".into();
            }
            assert!(remove(row.clone()) > 0);
        }
        row["payload"] = Value::Null;
        assert_eq!(remove(row), 0);
        assert_eq!(
            remove(
                json!({"schema":1,"module":"sandbox","type":"audit","category":"base",
            "event":"PolicyApplied","hypershell_pid":1,"timestamp_ms":1,"sequence":1})
            ),
            0
        );
        assert!(path.exists());
    }

    #[test]
    fn zero_total_blocks_differ_from_zero_free_blocks() {
        let unknown = available_bytes(0, 0, 4096);
        let full = available_bytes(256, 0, 4096);
        assert_eq!(writable_limit(8192, 4096, unknown, 4596).unwrap(), 8192);
        for (free, next) in [(unknown, 8193), (full, 4097)] {
            assert_eq!(
                writable_limit(8192, 4096, free, next)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn small_filesystems_only_need_space_for_the_next_record() {
        let free = available_bytes(8192, 4096, 4096);
        assert_eq!(free, 16 * 1024 * 1024);
        assert_eq!(writable_limit(VOLUME, 0, free, 500).unwrap(), free);
        assert_eq!(writable_limit(8192, 4096, 500, 4596).unwrap(), 4596);
        assert_eq!(writable_limit(8192, 4096, free, 4596).unwrap(), 8192);
        for (limit, free) in [(8192, 499), (4595, 500)] {
            assert_eq!(
                writable_limit(limit, 4096, free, 4596)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn large_base_record_can_start_a_retired_volume() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut w = VolumeWriter::new(&dest, &stats);
        w.volume = 8192;
        let mut first = line(1);
        first.pop();
        first.resize(8191, b' ');
        first.push(b'\n');
        for i in 1..=6 {
            w.write_line(i, &first).unwrap();
        }
        assert_eq!(stats.pruned_bytes.load(Relaxed), 3 * 8192);
    }

    #[test]
    fn explicit_append_keeps_the_mixed_volume_out_of_cleanup() {
        let temp = Temp::new();
        let dest = Destination::explicit(&temp.0.join("run.custom"));
        fs::write(&dest.path, line(90)).unwrap();
        let mut w = VolumeWriter::new(&dest, &Arc::default());
        w.volume = 8192;
        for n in 1..=10 {
            w.write_line(n, &line(n)).unwrap();
        }
        assert_eq!(
            fs::read(temp.0.join("run.1-1.custom")).unwrap(),
            [line(90), line(1)].concat()
        );
        assert_eq!(fs::read(&dest.path).unwrap(), line(10));
    }

    #[test]
    fn line_limit_includes_the_newline() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let mut oversized = line(2);
        oversized.resize(MAX_RECORD_BYTES + 1, b' ');
        let error = writer.write_line(2, &oversized).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn roll_before_crossing_limit() {
        assert_eq!(VOLUME, 32 * 1024 * 1024);
        assert_eq!(VOLUME * VOLUME_COUNT, 96 * 1024 * 1024);
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = 8192;
        for n in 1..=7 {
            writer.write_line(n, &line(n)).unwrap();
        }
        let dir = dest.path.parent().unwrap();
        assert!(!dir.join("hypershell_log.1-2.jsonl").exists());
        assert_eq!(
            fs::read(dir.join("hypershell_log.3-4.jsonl")).unwrap(),
            [line(3), line(4)].concat()
        );
        assert_eq!(fs::read(&dest.path).unwrap(), line(7));
    }

    #[test]
    fn evict_only_closed_owned_segments() {
        let temp = Temp::new();
        let dest = temp.target(0, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = 4096;
        writer.write_line(1, &line(1)).unwrap();
        let sibling = dest.path.with_file_name("hypershell_log.1-1.jsonl");
        fs::write(&sibling, b"existing").unwrap();
        assert!(writer.write_line(2, &line(2)).is_err());
        assert_eq!(fs::read(sibling).unwrap(), b"existing");
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn explicit_rotation_survives_repeated_sequence_ranges() {
        let temp = Temp::new();
        let dest = Destination::explicit(&temp.0.join("run.jsonl"));
        fs::write(&dest.path, line(90)).unwrap();
        for run in 1..=3 {
            let stats = Arc::new(Stats::default());
            let mut writer = VolumeWriter::new(&dest, &stats);
            writer.volume = 4096;
            writer.write_line(1, &line(run)).unwrap();
            writer.write_line(2, &line(run + 10)).unwrap();
            assert_eq!(stats.rotations.load(Relaxed), 2);
            assert_eq!(fs::read(&dest.path).unwrap(), line(run + 10));
            assert_eq!(fs::read(temp.0.join("run.0-0.jsonl")).unwrap(), line(90));
            assert_eq!(fs::read(temp.0.join("run.1-1.jsonl")).unwrap(), line(1));
            assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1 + 2 * run as usize);
        }
    }

    #[test]
    fn initial_budget_is_shared_without_pruning_or_double_booking() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let mut active = Vec::new();
        for run in 1..=4 {
            let dest = temp.target(run, true);
            let mut writer = VolumeWriter::new(&dest, &stats);
            writer.volume = INITIAL_ALLOWANCE;
            writer.attach(dest.open().unwrap()).unwrap();
            writer.prime();
            assert_eq!(
                writer.allowance,
                if run <= 3 { INITIAL_ALLOWANCE } else { 0 }
            );
            active.push(writer);
        }
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        for writer in &mut active[..3] {
            writer.write_line(1, &line(1)).unwrap();
        }
        assert!(active[3].write_line(1, &line(1)).is_err());
        drop(active.remove(0));
        active[2].write_line(1, &line(1)).unwrap();
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn check_and_run_return_unused_credit_without_counting_live_space_twice() {
        let temp = Temp::new();
        let root = File::open(&temp.0).unwrap();
        let budget = VOLUME * VOLUME_COUNT;
        save_credit(&root, budget);
        if take_credit(&root, None).unwrap().is_none() {
            eprintln!("SKIP: test filesystem does not support audit credit");
            return;
        }
        let stats = Arc::new(Stats::default());
        let dest = temp.target(1, true);
        let mut run = VolumeWriter::new(&dest, &stats);
        run.attach(dest.open().unwrap()).unwrap();
        run.prime();
        run.write_line(1, &line(1)).unwrap();
        let dest = temp.target(2, true);
        // A check writes directly without calling prime.
        let mut check = VolumeWriter::new(&dest, &stats);
        check.attach(dest.open().unwrap()).unwrap();
        check.write_line(1, &line(1)).unwrap();
        drop(check);
        let written = fs::metadata(&dest.path).unwrap().len();
        let expected = budget - INITIAL_ALLOWANCE - written;
        assert_eq!(take_credit(&root, None).unwrap(), Some(expected));
        save_credit(&root, expected);
        // Grow from 16 to 32 KiB. Charge only the difference and return
        // the unused part of the larger reservation when the run ends.
        for i in 2..=5 {
            run.write_line(i, &line(i)).unwrap();
        }
        assert_eq!(
            read_credit(&root).unwrap().unwrap().1,
            expected - INITIAL_ALLOWANCE
        );
        drop(run);
        assert_eq!(
            take_credit(&root, None).unwrap(),
            Some(budget - 5 * 4096 - written)
        );
    }

    #[test]
    fn prune_only_when_the_actual_record_exceeds_the_budget() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let old = temp.target(1, true);
        let mut file = old.open().unwrap();
        file.write_all(&line(1)).unwrap();
        let free = 3 * 4096;
        let history = VOLUME_COUNT * INITIAL_ALLOWANCE - free;
        file.set_len(history).unwrap();
        drop(file);
        let dest = temp.target(2, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, free);
        for i in 1..=3 {
            writer.write_line(i, &line(i)).unwrap();
        }
        // Exactly 12 KiB fits, even though the next power of two is 16 KiB.
        assert_eq!(writer.bytes, free);
        assert!(old.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        writer.write_line(4, &line(4)).unwrap();
        assert!(!old.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), history);
    }

    #[test]
    fn partial_grants_survive_a_recount_after_another_run_exits() {
        const SIZE: u64 = 64 * 1024;
        for (grant, written) in [(14_900, 12_500), (30_000, 20_000)] {
            let temp = Temp::new();
            let stats = Arc::new(Stats::default());
            let start = |n| {
                let dest = temp.target(n, true);
                let mut w = VolumeWriter::new(&dest, &stats);
                w.volume = SIZE;
                w.attach(dest.open().unwrap()).unwrap();
                w.prime();
                w
            };
            // Leave one 32 KiB reservation and one partial reservation.
            let mut history = start(1);
            for (i, bytes) in [SIZE, SIZE, SIZE - 32_768 - grant].into_iter().enumerate() {
                history
                    .write_line(i as u64 + 1, &padded_line(1, bytes))
                    .unwrap();
            }
            let oldest = history
                .target
                .path
                .with_file_name("hypershell_log.1-1.jsonl");
            drop(history);
            File::open(&oldest)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH)
                .unwrap();
            let mut a = start(2);
            a.write_line(1, &padded_line(1, 17_658)).unwrap();
            assert_eq!(a.allowance, 32_768);
            let mut b = start(3);
            b.write_line(1, &padded_line(1, written)).unwrap();
            assert_eq!(b.allowance, grant);
            drop(a);
            // A returns 15,110 bytes. Even a cold scan must honor B's real grant.
            take_credit(&File::open(&temp.0).unwrap(), None).unwrap();
            let mut c = start(4);
            c.write_line(1, &padded_line(1, 14_477)).unwrap();
            b.write_line(2, &padded_line(2, grant - written)).unwrap();
            c.write_line(2, &padded_line(2, 633)).unwrap();
            assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
            c.write_line(3, &line(3)).unwrap();
            assert_eq!(stats.pruned_bytes.load(Relaxed), SIZE);
        }
    }

    #[test]
    fn cold_start_counts_closed_short_logs_before_pruning() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        for n in 1..=3 {
            let dest = temp.target(n, true);
            dest.open().unwrap().write_all(&line(1)).unwrap();
        }
        let dest = temp.target(4, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, INITIAL_ALLOWANCE);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn a_run_can_open_and_close_between_quota_checks() {
        let temp = Temp::new();
        let stats = Stats::default();
        let dest = temp.target(1, true);
        let mut history = History::default();
        let mut scan = || {
            let guard = lock_root(&temp.0, &stats, false, false).unwrap();
            let free = history
                .available(&guard, &temp.0.join("pending/file"), &stats, VOLUME, 0)
                .unwrap();
            (VOLUME * VOLUME_COUNT - free, history.pending.is_empty())
        };
        assert_eq!(scan(), (0, false));
        assert_eq!(scan(), (0, false));
        let mut file = dest.open().unwrap();
        lock(&file).unwrap();
        file.write_all(&line(1)).unwrap();
        assert_eq!(scan(), (INITIAL_ALLOWANCE, false));
        drop(file);
        assert_eq!(scan(), (4096, true));
    }

    #[test]
    fn unknown_live_grant_cannot_authorize_deletion() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let old = temp.target(1, true);
        old.open().unwrap().write_all(&line(1)).unwrap();
        let live = temp.target(2, true).open().unwrap();
        lock(&live).unwrap();
        let dest = temp.target(3, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = 4096;
        writer.write_line(1, &line(1)).unwrap();
        assert!(writer.write_line(2, &line(2)).is_err());
        assert!(old.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        drop(live);
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn changed_history_invalidates_initial_credit() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let dest = temp.target(1, true);
        let mut writer = VolumeWriter::new(&dest, &stats);
        writer.volume = INITIAL_ALLOWANCE;
        writer.attach(dest.open().unwrap()).unwrap();
        writer.prime();
        assert_eq!(writer.allowance, INITIAL_ALLOWANCE);
        let extra = temp.target(2, true);
        extra
            .open()
            .unwrap()
            .set_len(2 * INITIAL_ALLOWANCE)
            .unwrap();
        // Make the out-of-band directory change visible even on coarse clocks.
        File::open(&temp.0)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        let other = temp.target(3, true);
        let mut second = VolumeWriter::new(&other, &stats);
        second.volume = INITIAL_ALLOWANCE;
        second.attach(other.open().unwrap()).unwrap();
        second.prime();
        assert_eq!(second.allowance, 0);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn concurrent_runs_share_budget() {
        let temp = Temp::new();
        let targets = (0..4).map(|n| temp.target(n, true)).collect::<Vec<_>>();
        let stats = Arc::new(Stats::default());
        let mut writers = targets
            .iter()
            .map(|d| {
                let mut w = VolumeWriter::new(d, &stats);
                w.volume = 4096;
                w
            })
            .collect::<Vec<_>>();
        for w in &mut writers[..3] {
            w.write_line(1, &line(1)).unwrap();
        }
        assert!(writers[3].write_line(1, &line(1)).is_err());
        drop(writers.remove(0));
        writers[2].write_line(2, &line(2)).unwrap();
        assert!(!targets[0].path.exists());
        for t in &targets[1..] {
            assert_eq!(fs::metadata(&t.path).unwrap().len(), 4096);
        }
    }

    #[test]
    fn private_file_checks_apply_to_rotation_and_managed_recovery() {
        let temp = Temp::new();
        let dest = temp.target(1, true);
        let file = storage::create_private_file(&dest.path).unwrap();
        let original = file.metadata().unwrap();
        assert!(!storage::has_private_access(&original, original.uid() ^ 1));
        let check = |valid| {
            assert_eq!(
                storage::check_file(&dest.path, &original, original.len(), true).is_ok(),
                valid
            );
            assert_eq!(storage::check_retry(&file, &dest, 0).is_ok(), valid);
        };
        check(true);
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        check(false);
        storage::check_retry(&file, &Destination::explicit(&dest.path), 0).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        check(true);
        fs::hard_link(&dest.path, temp.0.join("link")).unwrap();
        check(false);
    }

    #[test]
    fn retry_checks_the_run_directory_and_file_identity() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let dir = target.path.parent().unwrap();
        fs::rename(dir, temp.0.join("saved")).unwrap();
        let other = temp.target(1, true);
        assert!(writer.write_line(2, &line(2)).is_err());
        assert!(!other.path.exists());
        let original = temp.0.join("saved/hypershell_log.jsonl");
        assert_eq!(fs::read(&original).unwrap(), line(1));
        let file = File::open(&original).unwrap();
        let destination = Destination::explicit(&original);
        storage::check_retry(&file, &destination, 4096).unwrap();
        assert!(storage::check_retry(&file, &destination, 4095).is_err());
        fs::rename(&original, temp.0.join("old")).unwrap();
        fs::write(&original, line(2)).unwrap();
        assert!(storage::check_retry(&file, &destination, 4096).is_err());
    }

    fn full_history(dest: &Destination, stats: &Arc<Stats>) -> VolumeWriter {
        let mut writer = VolumeWriter::new(dest, stats);
        writer.volume = 4096;
        for i in 1..=3 {
            writer.write_line(i, &line(i)).unwrap();
        }
        writer
    }

    #[test]
    fn concurrent_writers_recheck_the_same_full_history() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let old = temp.target(1, true);
        drop(full_history(&old, &stats));
        let start = |n| {
            let dest = temp.target(n, true);
            let mut w = VolumeWriter::new(&dest, &stats);
            w.volume = 4096;
            w.attach(dest.open().unwrap()).unwrap();
            w.prime();
            assert_eq!(w.allowance, 0);
            w
        };
        let mut a = start(2);
        let mut b = start(3);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        a.write_line(1, &line(1)).unwrap();
        b.write_line(1, &line(1)).unwrap();
        assert_eq!(stats.pruned_bytes.load(Relaxed), 8192);
        assert_eq!(fs::read(&a.target.path).unwrap(), line(1));
        assert_eq!(fs::read(&b.target.path).unwrap(), line(1));
        assert_eq!(fs::read_dir(old.path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn peer_pruning_preserves_an_older_volume_that_closes_later() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let full = |n| {
            let dest = temp.target(n, true);
            let mut file = dest.open().unwrap();
            file.write_all(&line(1)).unwrap();
            file.set_len(VOLUME).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(n.into()))
                .unwrap();
            (dest, file)
        };
        let (oldest, live) = full(1);
        lock(&live).unwrap();
        reservation(&live, Some(VOLUME)).unwrap();
        let (retired, _) = full(2);
        let (newest, _) = full(3);
        let start = |n| {
            let dest = temp.target(n, true);
            let mut writer = VolumeWriter::new(&dest, &stats);
            writer.attach(dest.open().unwrap()).unwrap();
            writer.prime();
            assert_eq!(writer.allowance, 0);
            writer
        };
        let mut waiting = start(4);
        let mut peer = start(5);
        peer.write_line(1, &line(1)).unwrap();
        assert!(!retired.path.exists());
        drop(live);
        // Force a recount even on filesystems with a warm credit.
        take_credit(&File::open(&temp.0).unwrap(), None).unwrap();
        waiting.write_line(1, &line(1)).unwrap();
        assert!(oldest.path.exists() && newest.path.exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), VOLUME);
    }

    #[test]
    fn priming_never_authorizes_deleting_a_replacement() {
        let temp = Temp::new();
        let stats = Arc::new(Stats::default());
        let old = temp.target(1, true);
        drop(full_history(&old, &stats));
        let path = old.path.with_file_name("hypershell_log.1-1.jsonl");
        File::open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        let dest = temp.target(2, true);
        let mut w = VolumeWriter::new(&dest, &stats);
        w.volume = 4096;
        w.attach(dest.open().unwrap()).unwrap();
        w.prime();
        fs::rename(&path, temp.0.join("saved")).unwrap();
        let mut replacement = storage::create_private_file(&path).unwrap();
        replacement.write_all(&line(9)).unwrap();
        replacement.set_modified(std::time::UNIX_EPOCH).unwrap();
        w.write_line(1, &line(1)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), line(9));
        assert_eq!(stats.pruned_bytes.load(Relaxed), 4096);
    }

    #[test]
    fn exit_record_includes_its_own_rotation_and_pruning() {
        let temp = Temp::new();
        let dest = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        stats
            .scan_deadline
            .set(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut exit: Value = serde_json::from_slice(&line(4)).unwrap();
        exit["event_type"] = "SandboxExited".into();
        exit["payload"]["exit_code"] = 17.into();
        exit["payload"]["audit_detail"] =
            json!({"seccomp_notify":{"rotations":2,"pruned_bytes":0,"sent":8}});
        writer
            .write_line(4, format!("{exit}\n").as_bytes())
            .unwrap();
        let bytes = fs::read(&dest.path).unwrap();
        assert_eq!(bytes.len() as u64, writer.bytes);
        assert!(bytes.ends_with(b"\n"));
        exit["payload"]["audit_detail"]["seccomp_notify"]["rotations"] = 3.into();
        exit["payload"]["audit_detail"]["seccomp_notify"]["pruned_bytes"] = 4096.into();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), exit);
    }

    #[test]
    fn archived_history_does_not_block_later_rotations() {
        let temp = Temp::new();
        let dest = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        let dir = dest.path.parent().unwrap();
        let archive = temp.0.join("archived");
        fs::rename(dir.join("hypershell_log.1-1.jsonl"), &archive).unwrap();
        writer.write_line(4, &line(4)).unwrap();
        assert_eq!(fs::read(&dest.path).unwrap(), line(4));
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);

        writer.write_line(5, &line(5)).unwrap();
        assert_eq!(fs::read(archive).unwrap(), line(1));
        assert!(!dir.join("hypershell_log.2-2.jsonl").exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 4096);
        assert_eq!(fs::read(&dest.path).unwrap(), line(5));
    }

    #[test]
    fn missing_history_requires_a_known_parent() {
        let temp = Temp::new();
        let dir = temp.0.join("late");
        let dest = Destination::explicit(&dir.join("hypershell_log.jsonl"));
        fs::create_dir(&dir).unwrap();
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&dest, &stats);
        fs::remove_file(dir.join("hypershell_log.1-1.jsonl")).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn refuse_to_reclaim_a_replaced_segment() {
        let temp = Temp::new();
        let target = temp.target(1, false);
        let stats = Arc::new(Stats::default());
        let mut writer = full_history(&target, &stats);
        let oldest = target.path.with_file_name("hypershell_log.1-1.jsonl");
        fs::write(&oldest, vec![b'x'; 4096]).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert!(!storage::invalid_target(&err));
        assert_eq!(fs::read(oldest).unwrap(), vec![b'x'; 4096]);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        assert!(!target.path.exists());
    }

    #[test]
    fn failed_drain_releases_the_budget_for_other_runs() {
        for fail_first in [true, false] {
            let temp = Temp::new();
            let a = temp.target(1, true);
            let b = temp.target(2, true);
            let stats = Arc::new(Stats::default());
            stats
                .scan_deadline
                .set(Instant::now() + Duration::from_secs(1))
                .unwrap();
            let mut writer = VolumeWriter::new(&a, &stats);
            if fail_first {
                storage::create_private_file(&a.path).unwrap();
            } else {
                writer.write_line(1, &line(1)).unwrap();
                assert!(lock(&File::open(&temp.0).unwrap()).is_ok());
                // Force the cached append to fail without filling the disk.
                writer.current = Some(File::open(&a.path).unwrap());
            }
            let err = writer.write_line(2, &line(2)).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(if fail_first {
                    libc::EEXIST
                } else {
                    libc::EBADF
                })
            );
            VolumeWriter::new(&b, &Arc::new(Stats::default()))
                .write_line(1, &line(1))
                .unwrap();
            assert_eq!(writer.allowance, 0);
        }
    }

    #[test]
    fn replaced_current_file_stops_retries_and_invalidates_cached_space() {
        let temp = Temp::new();
        let dest = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&dest, &stats);
        let short = b"{}\n";
        writer.write_line(1, short).unwrap();
        let original = temp.0.join("original");
        fs::rename(&dest.path, &original).unwrap();
        storage::create_private_file(&dest.path)
            .unwrap()
            .write_all(short)
            .unwrap();
        let err = writer.write_line(2, &line(2)).unwrap_err();
        assert!(storage::invalid_target(&err));
        assert_eq!(writer.allowance, 0);
        assert!(writer.write_line(3, short).is_err());
        assert_eq!(fs::read(original).unwrap(), short);
        assert_eq!(fs::read(&dest.path).unwrap(), short);
    }

    #[test]
    fn shutdown_reuses_free_space_and_stops_slow_scans() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        stats
            .scan_deadline
            .set(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut writer = VolumeWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.bytes, 8192);
        assert!(writer.allowance > writer.bytes);
        drop(writer);
        let other = temp.target(2, true);
        let late = Arc::new(Stats::default());
        late.scan_deadline.set(Instant::now()).unwrap();
        let mut writer = VolumeWriter::new(&other, &late);
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!other.path.exists());
        assert_eq!(fs::metadata(target.path).unwrap().len(), 8192);
    }

    #[test]
    fn quota_lock_contention_is_retryable() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Arc::new(Stats::default());
        let mut writer = VolumeWriter::new(&target, &stats);
        let guard = lock_root(&temp.0, &stats, false, false).unwrap();
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.first, 2);
        assert_eq!(fs::read(&target.path).unwrap(), line(2));
    }

    #[test]
    fn parallel_volume_changes_keep_newest_records() {
        let temp = Temp::new();
        let barrier = std::sync::Barrier::new(2);
        let stats = Arc::new(Stats::default());
        std::thread::scope(|scope| {
            for run in 1..=2 {
                let dest = temp.target(run, true);
                let (gate, counters) = (&barrier, &stats);
                scope.spawn(move || {
                    let mut writer = VolumeWriter::new(&dest, counters);
                    writer.volume = 16384;
                    gate.wait();
                    for n in 1..=17 {
                        writer.write_line(n, &line(n)).unwrap();
                    }
                    assert_eq!(fs::read(&dest.path).unwrap(), line(17));
                });
            }
        });
        let guard = lock_root(&temp.0, &stats, false, false).unwrap();
        let used = VOLUME_COUNT * 16384
            - History::default()
                .available(&guard, &temp.0.join("pending/file"), &stats, 16384, 0)
                .unwrap();
        assert!(used <= VOLUME_COUNT * 16384);
        assert_eq!(used + stats.pruned_bytes.load(Relaxed), 34 * 4096);
    }

    #[test]
    #[ignore = "writes over 256 MiB of synthetic audit data"]
    fn real_capacity() {
        let temp = Temp::new();
        for managed in [true, false] {
            let dest = temp.target(managed as u32, managed);
            let stats = Arc::new(Stats::default());
            let mut writer = VolumeWriter::new(&dest, &stats);
            let per = VOLUME / 4096;
            let dir = dest.path.parent().unwrap();
            let main = dir.join("audit.jsonl");
            fs::write(&main, b"main").unwrap();
            for n in 1..=4 * per + 1 {
                writer.write_line(n, &line(n)).unwrap();
                if n % per <= 1 {
                    let used = fs::read_dir(dir)
                        .unwrap()
                        .map(|e| e.unwrap().metadata().unwrap().len())
                        .sum::<u64>()
                        - 4;
                    assert!(used <= VOLUME_COUNT * VOLUME);
                    if n == VOLUME_COUNT * per {
                        assert_eq!(used, VOLUME_COUNT * VOLUME);
                    }
                    eprintln!("managed={managed} sequence={n} bytes={used}");
                }
            }
            assert_eq!(fs::read(main).unwrap(), b"main");
            assert_eq!(fs::read(&dest.path).unwrap(), line(4 * per + 1));
            assert!(!dir.join(format!("hypershell_log.1-{per}.jsonl")).exists());
            assert_eq!(
                stats.rotations.load(std::sync::atomic::Ordering::Relaxed),
                4
            );
            assert_eq!(
                stats
                    .pruned_bytes
                    .load(std::sync::atomic::Ordering::Relaxed),
                2 * VOLUME
            );
        }
    }
}
