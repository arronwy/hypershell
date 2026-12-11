//! Recovery metadata for a Legacy fence, not an authorization database.
//! Only a trusted controller may use an installer-provisioned directory that
//! is inaccessible to workloads and verified against reparse/ACL substitution.
use crate::{legacy_identity, legacy_network::RetainedFenceKeys};
use std::io;

pub(crate) const MAX_RECORD_BYTES: u64 = 384;
const MAGIC: &str = "hypershell-legacy-lease-v1";

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct FenceRecord {
    pub(crate) lease_id: u128,
    pub(crate) account: String,
    pub(crate) sid: String,
    pub(crate) keys: [u128; 5],
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn number(text: &str) -> io::Result<u128> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("invalid Legacy journal key"));
    }
    u128::from_str_radix(text, 16).map_err(|_| invalid("invalid Legacy journal key"))
}

impl FenceRecord {
    pub(crate) fn encode(&self) -> io::Result<String> {
        legacy_identity::validate_binding(&self.account, &self.sid)?;
        RetainedFenceKeys::from_journal_words(self.keys)?;
        if self.lease_id == 0 || self.lease_id != self.keys[0] {
            return Err(invalid("Legacy lease ID must match the WFP sublayer key"));
        }
        let [a, b, c, d, e] = self.keys;
        Ok(format!(
            "{MAGIC}\n{:032x}\n{}\n{}\n{a:032x}\n{b:032x}\n{c:032x}\n{d:032x}\n{e:032x}\n",
            self.lease_id, self.account, self.sid
        ))
    }

    pub(crate) fn decode(input: &[u8], expected_id: u128) -> io::Result<Self> {
        let text =
            std::str::from_utf8(input).map_err(|_| invalid("Legacy journal is not UTF-8"))?;
        let fields: Vec<_> = text.split('\n').collect();
        let [magic, id, account, sid, a, b, c, d, e, ""] = fields.as_slice() else {
            return Err(invalid("invalid Legacy journal framing"));
        };
        let id = number(id)?;
        if *magic != MAGIC || id != expected_id || id == 0 {
            return Err(invalid("Legacy journal header or lease ID mismatch"));
        }
        let record = Self {
            lease_id: id,
            account: account.to_string(),
            sid: sid.to_string(),
            keys: [number(a)?, number(b)?, number(c)?, number(d)?, number(e)?],
        };
        if record.encode()?.as_bytes() != input {
            return Err(invalid("noncanonical Legacy journal record"));
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> FenceRecord {
        FenceRecord {
            lease_id: 0x1234,
            account: "hsqual-test".into(),
            sid: "S-1-5-21-11-12-13-1001".into(),
            keys: [0x1234, 2, 3, 4, 5],
        }
    }

    #[test]
    fn journal_rejects_incomplete_or_substituted_records() {
        let record = sample();
        let bytes = record.encode().unwrap();
        assert_eq!(
            FenceRecord::decode(bytes.as_bytes(), record.lease_id).unwrap(),
            record
        );
        assert!(FenceRecord::decode(bytes.as_bytes(), 99).is_err());
        assert!(
            FenceRecord::decode(&bytes.as_bytes()[..bytes.len() - 1], record.lease_id).is_err()
        );
        let mut duplicate = sample();
        duplicate.keys = [record.lease_id, 2, 3, 4, 4];
        assert!(duplicate.encode().is_err());
        let mut substituted = sample();
        substituted.keys[0] = 6;
        assert!(substituted.encode().is_err());
        let tampered = record.encode().unwrap().replacen(
            &format!("\n{:032x}\n{:032x}\n", record.keys[0], record.keys[1]),
            &format!("\n{:032x}\n{:032x}\n", 6, record.keys[1]),
            1,
        );
        assert_ne!(tampered.as_bytes(), bytes.as_bytes());
        assert!(FenceRecord::decode(tampered.as_bytes(), record.lease_id).is_err());
    }
}
