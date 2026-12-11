//! A single flushed, protected recovery record binds exact file changes and
//! WFP keys to one run. It contains neither credentials nor untrusted paths.
use crate::{
    legacy_acl::{AclMode, AclUndoEntry, FileIdentity, MAX_TARGETS},
    legacy_journal::{FenceRecord, MAX_RECORD_BYTES},
    legacy_journal_dir::{TrustedJournalDir, verify_record_security},
    legacy_journal_io::{self, JournalOpen},
};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::size_of,
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle},
    ptr::null,
};

const MAGIC: &[u8; 8] = b"HSLRUN1\0";
// Limit each pair of ACLs and the aggregate storage before allocating/parsing.
const MAX_ACE_BYTES: usize = 16 * 1024;
const MAX_RUN_BYTES: usize = 1 << 20;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct RunRecord {
    pub(crate) fence: FenceRecord,
    pub(crate) files: Vec<AclUndoEntry>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let (taken, tail) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| invalid("truncated run record"))?;
        self.0 = tail;
        Ok(taken)
    }
    fn num<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn bytes(&mut self, cap: usize) -> io::Result<Vec<u8>> {
        let len = usize::from(u16::from_le_bytes(self.num()?));
        if len > cap {
            return Err(invalid("run field exceeds configured bound"));
        }
        Ok(self.take(len)?.to_vec())
    }
}

fn field(out: &mut Vec<u8>, bytes: &[u8], cap: usize) -> io::Result<()> {
    if bytes.len() > cap || out.len() + 2 + bytes.len() > MAX_RUN_BYTES {
        return Err(invalid("run recovery record exceeds configured bound"));
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

impl RunRecord {
    fn encode(&self) -> io::Result<Vec<u8>> {
        if self.files.is_empty() || self.files.len() > MAX_TARGETS {
            return Err(invalid("invalid recovery file count"));
        }
        let mut out = MAGIC.to_vec();
        field(
            &mut out,
            self.fence.encode()?.as_bytes(),
            MAX_RECORD_BYTES as usize,
        )?;
        out.push(self.files.len() as u8);
        for (i, entry) in self.files.iter().enumerate() {
            if self.files[..i].iter().any(|prior| prior.file == entry.file) {
                return Err(invalid("duplicate recovery file"));
            }
            if entry.original.len() > MAX_ACE_BYTES || entry.replacement.len() > MAX_ACE_BYTES {
                return Err(invalid("run recovery ACL exceeds configured bound"));
            }
            entry.verify()?;
            out.extend_from_slice(&entry.file.volume_serial.to_le_bytes());
            out.extend_from_slice(&entry.file.file_index.to_le_bytes());
            // Bits 0..2: ACL revision (verify accepts only 2 and 4);
            // bits 3..6: DACL mode; bit 7: object kind.
            out.push(
                entry.revision
                    | ((entry.mode as u8) << 3)
                    | if entry.file.directory { 0x80 } else { 0 },
            );
            field(&mut out, &entry.owner, 68)?;
            field(&mut out, &entry.original, MAX_ACE_BYTES)?;
            field(&mut out, &entry.replacement, MAX_ACE_BYTES)?;
        }
        Ok(out)
    }

    fn decode(bytes: &[u8], lease: u128) -> io::Result<Self> {
        if bytes.len() > MAX_RUN_BYTES {
            return Err(invalid("oversized run recovery record"));
        }
        let mut reader = Reader(bytes);
        if reader.take(MAGIC.len())? != MAGIC {
            return Err(invalid("invalid run recovery record format"));
        }
        let fence = FenceRecord::decode(&reader.bytes(MAX_RECORD_BYTES as usize)?, lease)?;
        let count = usize::from(reader.num::<1>()?[0]);
        if count == 0 || count > MAX_TARGETS {
            return Err(invalid("invalid recovery file count"));
        }
        let mut files: Vec<AclUndoEntry> = Vec::with_capacity(count);
        for _ in 0..count {
            let volume_serial = u32::from_le_bytes(reader.num()?);
            let file_index = u64::from_le_bytes(reader.num()?);
            let wire_revision = reader.num::<1>()?[0];
            let file = FileIdentity {
                volume_serial,
                file_index,
                directory: wire_revision & 0x80 != 0,
            };
            if files.iter().any(|entry| entry.file == file) {
                return Err(invalid("duplicate recovery file"));
            }
            let entry = AclUndoEntry {
                file,
                revision: wire_revision & 0x07,
                mode: AclMode::from_wire((wire_revision >> 3) & 0x0f)?,
                owner: reader.bytes(68)?,
                original: reader.bytes(MAX_ACE_BYTES)?,
                replacement: reader.bytes(MAX_ACE_BYTES)?,
            };
            entry.verify()?;
            files.push(entry);
        }
        if !reader.0.is_empty() {
            return Err(invalid("unexpected run record trailer"));
        }
        Ok(Self { fence, files })
    }
}

pub(crate) struct TrustedRunJournal<'a>(&'a TrustedJournalDir);

impl<'a> TrustedRunJournal<'a> {
    pub(crate) fn new(dir: &'a TrustedJournalDir) -> Self {
        Self(dir)
    }

    fn open(&self, lease: u128, mode: JournalOpen) -> io::Result<File> {
        let file = legacy_journal_io::open_run_record(self.0.as_handle(), lease, mode)?;
        verify_record_security(&file)?;
        Ok(file)
    }

    pub(crate) fn write_before_install(&self, record: &RunRecord) -> io::Result<()> {
        let data = record.encode()?;
        let mut file = self.open(record.fence.lease_id, JournalOpen::CreateNew)?;
        file.write_all(&data)?;
        file.sync_all()
    }

    pub(crate) fn read(&self, lease: u128) -> io::Result<RunRecord> {
        Self::read_file(self.open(lease, JournalOpen::Read)?, lease)
    }

    fn read_file(file: impl Read, lease: u128) -> io::Result<RunRecord> {
        let mut data = Vec::new();
        file.take((MAX_RUN_BYTES + 1) as u64)
            .read_to_end(&mut data)?;
        RunRecord::decode(&data, lease)
    }

    /// Repair only ACLs on the trusted directory's pinned volume. The caller
    /// must have stopped the specific recorded run and excluded concurrent
    /// authorization/restore. This operation deliberately cannot retire WFP.
    pub(crate) fn restore_files_after_reap(&self, record: &RunRecord) -> io::Result<()> {
        let from_disk = self.read(record.fence.lease_id)?;
        if &from_disk != record {
            return Err(invalid("refusing to restore files of a different run"));
        }
        // Reopen every exact identity before any mutation. A moved path does
        // not select a different object, and missing/multi-link objects fail closed.
        let files = record
            .files
            .iter()
            .map(|entry| self.reopen(entry.file))
            .collect::<io::Result<Vec<_>>>()?;
        for (entry, file) in record.files.iter().zip(files.iter()).rev() {
            entry.restore_confirmed(file)?;
        }
        Ok(())
    }

    fn reopen(&self, identity: FileIdentity) -> io::Result<File> {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
        };
        open_by_id(
            self.0,
            identity,
            FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
        )
    }

    pub(crate) fn remove_after_cleanup(&self, record: &RunRecord) -> io::Result<()> {
        let lease = record.fence.lease_id;
        let mut file = self.open(lease, JournalOpen::Retire)?;
        if &Self::read_file(&mut file, lease)? != record {
            return Err(invalid("refusing to delete a different run record"));
        }
        legacy_journal_io::retire_record(file)
    }
}

pub(crate) fn open_by_id(
    directory: &TrustedJournalDir,
    identity: FileIdentity,
    access: u32,
) -> io::Result<File> {
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
            FILE_ID_DESCRIPTOR_0, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType, OpenFileById,
        },
    };
    if identity.volume_serial != directory.volume_serial() || identity.file_index == 0 {
        return Err(invalid(
            "run file identity does not match trusted recovery volume",
        ));
    }
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: identity.file_index as i64,
        },
    };
    // SAFETY: the verified directory handle pins the volume independently
    // of drive letter and the descriptor selects an exact NTFS file.
    let raw = unsafe {
        OpenFileById(
            directory.as_handle().as_raw_handle(),
            &descriptor,
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            FILE_FLAG_OPEN_REPARSE_POINT
                | if identity.directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_handle(raw) };
    if FileIdentity::inspect(&file)? != identity {
        return Err(invalid("reopened Legacy recovery file identity differs"));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_kind_survives_recovery_framing() {
        let mut record = example();
        record.files[0].file.directory = true;
        assert_eq!(
            RunRecord::decode(&record.encode().unwrap(), 1).unwrap(),
            record
        );
    }

    fn example() -> RunRecord {
        // One ordinary allow ACE with SYSTEM SID, and a distinct baseline.
        let ace = vec![0, 0, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        RunRecord {
            fence: FenceRecord {
                lease_id: 1,
                account: "hsqual-test".into(),
                sid: "S-1-5-21-11-12-13-1001".into(),
                keys: [1, 2, 3, 4, 5],
            },
            files: vec![AclUndoEntry {
                file: FileIdentity {
                    volume_serial: 7,
                    file_index: 23,
                    directory: false,
                },
                owner: vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
                revision: 2,
                mode: AclMode::Exact,
                original: vec![],
                replacement: ace,
            }],
        }
    }

    #[test]
    fn run_record_binds_network_and_file_undo_and_rejects_partial_writes() {
        let mut record = example();
        let full = record.encode().unwrap();
        assert_eq!(RunRecord::decode(&full, 1).unwrap(), record);
        assert!(RunRecord::decode(&full, 2).is_err());
        for split in 0..full.len() {
            assert!(RunRecord::decode(&full[..split], 1).is_err());
        }
        let mut bad = full.clone();
        bad.push(0);
        assert!(RunRecord::decode(&bad, 1).is_err());
        record.files[0].replacement[2] = 8;
        assert!(record.encode().is_err());
    }
}
