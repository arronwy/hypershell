//! Per-account WFP fences for direct traffic. DNS requests made
//! by other Windows services are outside this contract. A future caller
//! must prove the SID is its dedicated account and retain the blocks
//! until the entire job has been reaped.
use super::access::SecurityDescriptor;
use crate::path::wide;
use hypershell_core::policy::v1::{parse_legacy_ipv4_target, Network};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::GetSecurityDescriptorLength,
        System::{Com::CoCreateGuid, Rpc::RPC_C_AUTHN_WINNT},
    },
};

#[must_use = "dropping the fence removes its temporary WFP rules"]
pub(crate) struct DirectFence(HANDLE);

impl DirectFence {
    fn transaction(&self, operation: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        // SAFETY: handle belongs to this live engine session. The transaction
        // is aborted on every reported failure, including commit failure.
        unsafe {
            status(FwpmTransactionBegin0(self.0, 0), "FwpmTransactionBegin0")?;
            let result = operation()
                .and_then(|()| status(FwpmTransactionCommit0(self.0), "FwpmTransactionCommit0"));
            if result.is_err() {
                FwpmTransactionAbort0(self.0);
            }
            result
        }
    }

    unsafe fn add_filter(
        &self,
        mut filter: FWPM_FILTER0,
        name: &mut [u16],
        error_label: &str,
    ) -> io::Result<()> {
        filter.displayData.name = name.as_mut_ptr();
        // SAFETY: the callers supply initialized fields and hold their
        // pointed-to conditions and descriptors through this synchronous call.
        status(
            unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()) },
            error_label,
        )
    }
}

impl Drop for DirectFence {
    fn drop(&mut self) {
        // SAFETY: owned dynamic filter-engine session.
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

fn status(code: u32, api: &str) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("{api}: WFP status 0x{code:08x}")))
    }
}

const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

const RETAINED_MARKER: &[u8] = b"hypershell:legacy:account-fence:v1";

fn marker() -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: RETAINED_MARKER.len() as u32,
        data: RETAINED_MARKER.as_ptr().cast_mut(),
    }
}

fn new_key() -> io::Result<GUID> {
    let mut key = GUID::from_u128(0);
    // SAFETY: key is a writable GUID.
    let hr = unsafe { CoCreateGuid(&mut key) };
    if hr < 0 {
        return Err(io::Error::other(format!("CoCreateGuid: 0x{hr:08x}")));
    }
    Ok(key)
}

fn same_key(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Exact keys known before installing session-independent blocks. A trusted
/// controller has to journal them before installing and retire them only after
/// it proves the corresponding account has no runnable workload. Merely
/// losing the controller or its WFP handle does not retire these objects.
/// These are static WFP objects, not boot-time or persistent-across-reboot
/// objects; production must separately handle BFE restart and recovery.
pub(crate) struct RetainedFenceKeys {
    sublayer: GUID,
    filters: [GUID; 4],
}

impl RetainedFenceKeys {
    /// Encodes the sublayer followed by the four layer/filter keys, for the
    /// authenticated controller's durable journal. Do not accept task input.
    pub(crate) fn journal_words(&self) -> [u128; 5] {
        fn word(key: GUID) -> u128 {
            (u128::from(key.data1) << 96)
                | (u128::from(key.data2) << 80)
                | (u128::from(key.data3) << 64)
                | u128::from(u64::from_be_bytes(key.data4))
        }
        let [a, b, c, d] = self.filters;
        [word(self.sublayer), word(a), word(b), word(c), word(d)]
    }

    /// Rebuild only from the trusted journal after the controller verifies
    /// the record's owner and that the workload cannot still run.
    pub(crate) fn from_journal_words(words: [u128; 5]) -> io::Result<Self> {
        for (index, value) in words.iter().enumerate() {
            if *value == 0 || words[..index].contains(value) {
                return Err(io::Error::other(
                    "invalid or duplicate recorded Legacy WFP key",
                ));
            }
        }
        let [sublayer, a, b, c, d] = words.map(GUID::from_u128);
        Ok(Self {
            sublayer,
            filters: [a, b, c, d],
        })
    }

    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            sublayer: new_key()?,
            filters: [new_key()?, new_key()?, new_key()?, new_key()?],
        })
    }

    pub(crate) fn install(&self, account_sid: &str) -> io::Result<()> {
        // Transaction commits before closing this non-dynamic engine session.
        install_block(account_sid, self)
    }

    /// Trusted recovery primitive. The caller owns this exact recorded lease
    /// and has confirmed the job has no remaining processes. Never call this
    /// from a drop handler which might run while a task is still executing.
    pub(crate) fn retire_after_reap(&self) -> io::Result<()> {
        let engine = open_engine(false)?;
        // SAFETY: WFP owns query buffers until their local RAII release.
        engine.transaction(|| unsafe {
            let mut raw_layer = null_mut();
            let result = FwpmSubLayerGetByKey0(engine.0, &self.sublayer, &mut raw_layer);
            let _layer_memory = WfpResult(raw_layer.cast());
            let layer_is_present = result != FWP_E_SUBLAYER_NOT_FOUND as u32;
            if layer_is_present {
                status(result, "FwpmSubLayerGetByKey0")?;
                if raw_layer.is_null() || !has_marker(&(*raw_layer).providerData) {
                    return Err(io::Error::other(
                        "refusing to retire an unowned Legacy WFP sublayer",
                    ));
                }
            }
            for (key, layer) in self.filters.iter().zip(LAYERS) {
                let mut raw = null_mut();
                let result = FwpmFilterGetByKey0(engine.0, key, &mut raw);
                let _memory = WfpResult(raw.cast());
                if result == FWP_E_FILTER_NOT_FOUND as u32 {
                    continue;
                }
                status(result, "FwpmFilterGetByKey0")?;
                if raw.is_null() || !layer_is_present {
                    return Err(io::Error::other("unexpected retained Legacy WFP filter"));
                }
                let value = &*raw;
                if !has_marker(&value.providerData)
                    || !same_key(&value.subLayerKey, &self.sublayer)
                    || !same_key(&value.layerKey, &layer)
                    || value.action.r#type != FWP_ACTION_BLOCK
                {
                    return Err(io::Error::other(
                        "refusing to retire an unowned Legacy WFP filter",
                    ));
                }
                status(
                    FwpmFilterDeleteByKey0(engine.0, key),
                    "FwpmFilterDeleteByKey0",
                )?;
            }
            if layer_is_present {
                status(
                    FwpmSubLayerDeleteByKey0(engine.0, &self.sublayer),
                    "FwpmSubLayerDeleteByKey0",
                )?;
            }
            Ok(())
        })
    }
}

struct WfpResult(*mut core::ffi::c_void);
impl Drop for WfpResult {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: non-null values are WFP-owned query allocations.
            unsafe {
                FwpmFreeMemory0(&mut self.0);
            }
        }
    }
}

unsafe fn has_marker(data: &FWP_BYTE_BLOB) -> bool {
    if data.size as usize != RETAINED_MARKER.len() || data.data.is_null() {
        return false;
    }
    // SAFETY: callers only pass a blob in a live, successful WFP query buffer.
    unsafe { std::slice::from_raw_parts(data.data, data.size as usize) == RETAINED_MARKER }
}

fn open_engine(dynamic: bool) -> io::Result<DirectFence> {
    let session = FWPM_SESSION0 {
        flags: if dynamic {
            FWPM_SESSION_FLAG_DYNAMIC
        } else {
            0
        },
        txnWaitTimeoutInMSec: 5000,
        ..Default::default()
    };
    let mut raw = null_mut();
    // SAFETY: initialized session and writable handle output.
    status(
        unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut raw) },
        "FwpmEngineOpen0",
    )?;
    if raw.is_null() {
        return Err(io::Error::other("WFP returned an empty session handle"));
    }
    Ok(DirectFence(raw))
}

fn user_descriptor(sid: &str) -> io::Result<(SecurityDescriptor, FWP_BYTE_BLOB)> {
    let descriptor =
        SecurityDescriptor::from_sddl(&format!("D:(A;;0x{FWP_ACTRL_MATCH_FILTER:x};;;{sid})"))?;
    let raw = descriptor.as_ptr();
    let blob = FWP_BYTE_BLOB {
        // SAFETY: the descriptor was validated and allocated by Windows.
        size: unsafe { GetSecurityDescriptorLength(raw) },
        data: raw.cast(),
    };
    Ok((descriptor, blob))
}

/// Install all four account-scoped blocks or none.
fn install_block(account_sid: &str, keys: &RetainedFenceKeys) -> io::Result<()> {
    super::identity::pinned_sid(account_sid)?;
    let (_descriptor, mut blob) = user_descriptor(account_sid)?;
    let mut condition = FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_ALE_USER_ID,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_SECURITY_DESCRIPTOR_TYPE,
            Anonymous: FWP_CONDITION_VALUE0_0 { sd: &mut blob },
        },
    };
    let mut name = wide("HyperShell legacy direct-traffic fence");
    let engine = open_engine(false)?;
    // SAFETY: Structures and their referenced descriptors are kept alive through
    // the synchronous calls. All changes are in one transaction.
    engine.transaction(|| unsafe {
        let mut sublayer = FWPM_SUBLAYER0 {
            subLayerKey: keys.sublayer,
            weight: u16::MAX,
            ..Default::default()
        };
        sublayer.displayData.name = name.as_mut_ptr();
        sublayer.providerData = marker();
        status(
            FwpmSubLayerAdd0(engine.0, &sublayer, null_mut()),
            "FwpmSubLayerAdd0",
        )?;
        let mut filter = FWPM_FILTER0 {
            subLayerKey: keys.sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 0 },
            },
            numFilterConditions: 1,
            filterCondition: &mut condition,
            providerData: marker(),
            ..Default::default()
        };
        filter.action.r#type = FWP_ACTION_BLOCK;
        for (layer, key) in LAYERS.into_iter().zip(keys.filters) {
            filter.layerKey = layer;
            filter.filterKey = key;
            engine.add_filter(filter, &mut name, "FwpmFilterAdd0")?;
        }
        Ok(())
    })
}

const LOOPBACK: u32 = u32::from_be_bytes(Ipv4Addr::LOCALHOST.octets());

pub(crate) struct ServiceIngress(GUID);

impl RetainedFenceKeys {
    pub(crate) fn service_ingress(&self) -> ServiceIngress {
        ServiceIngress(self.sublayer)
    }
}

impl ServiceIngress {
    /// Apply loopback ingress and the selected L4 egress rules before launch.
    pub(crate) fn open_static(
        &self,
        image: &Path,
        logon: &str,
        network: &Network,
    ) -> io::Result<Option<DirectFence>> {
        if !network.allows_ingress() && network.egress.allow.is_empty() {
            return Ok(None);
        }
        let parts = logon
            .strip_prefix("S-1-5-5-")
            .and_then(|id| id.split_once('-'));
        if !parts.is_some_and(|(a, b)| a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()) {
            return Err(io::Error::other("invalid Legacy job logon SID"));
        }
        let (_descriptor, mut user) = user_descriptor(logon)?;
        let mut app = null_mut();
        status(
            unsafe { FwpmGetAppIdFromFileName0(wide(image).as_ptr(), &mut app) },
            "FwpmGetAppIdFromFileName0",
        )?;
        let _app = WfpResult(app.cast());
        if app.is_null() {
            return Err(io::Error::other("missing Legacy application ID"));
        }
        let session = open_engine(true)?;
        if network.allows_ingress() {
            add_permit(&session, self.0, app, &mut user, Permit::LoopbackIngress)?;
        }
        let mut seen = std::collections::BTreeSet::new();
        for rule in &network.egress.allow {
            if !rule.is_legacy_l4_tcp() {
                return Err(io::Error::other(
                    "Legacy egress rule is outside the L4 TCP contract",
                ));
            }
            let mut addresses = Vec::new();
            for host in &rule.hosts {
                addresses.extend(resolve_ipv4(host)?);
            }
            for cidr in &rule.cidrs {
                let address = parse_legacy_ipv4_target(cidr)
                    .ok_or_else(|| io::Error::other("invalid Legacy egress IPv4 address"))?;
                addresses.push(u32::from(address));
            }
            if addresses.is_empty() {
                return Err(io::Error::other(
                    "Legacy egress rule resolved to no IPv4 address",
                ));
            }
            for address in addresses {
                for &port in &rule.ports {
                    if seen.insert((address, port)) {
                        add_permit(
                            &session,
                            self.0,
                            app,
                            &mut user,
                            Permit::Egress(address, port),
                        )?;
                    }
                }
            }
        }
        Ok(Some(session))
    }
}

enum Permit {
    LoopbackIngress,
    Egress(u32, u16),
}

fn permit_conditions(
    app: *mut FWP_BYTE_BLOB,
    user: &mut FWP_BYTE_BLOB,
    permit: Permit,
) -> (GUID, [FWPM_FILTER_CONDITION0; 5], &'static str) {
    let eq = |field, kind, value| FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    };
    type Value = FWP_CONDITION_VALUE0_0;
    // Both directions require the entry image, the job logon and TCP.
    // Inbound matches both addresses and intentionally has no port condition.
    let address = |field, addr| eq(field, FWP_UINT32, Value { uint32: addr });
    let (layer, remote, extra, label) = match permit {
        Permit::LoopbackIngress => (
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            LOOPBACK,
            address(FWPM_CONDITION_IP_LOCAL_ADDRESS, LOOPBACK),
            "HyperShell Legacy loopback ingress",
        ),
        Permit::Egress(addr, port) => (
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            addr,
            eq(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                Value { uint16: port },
            ),
            "HyperShell Legacy static egress",
        ),
    };
    let conditions = [
        eq(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            Value { byteBlob: app },
        ),
        eq(
            FWPM_CONDITION_ALE_USER_ID,
            FWP_SECURITY_DESCRIPTOR_TYPE,
            Value { sd: user },
        ),
        eq(FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, Value { uint8: 6 }),
        address(FWPM_CONDITION_IP_REMOTE_ADDRESS, remote),
        extra,
    ];
    (layer, conditions, label)
}

fn add_permit(
    session: &DirectFence,
    sublayer: GUID,
    app: *mut FWP_BYTE_BLOB,
    user: &mut FWP_BYTE_BLOB,
    permit: Permit,
) -> io::Result<()> {
    let (layer, mut conditions, label) = permit_conditions(app, user, permit);
    let mut filter = FWPM_FILTER0 {
        layerKey: layer,
        subLayerKey: sublayer,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: 15 },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        ..Default::default()
    };
    filter.action.r#type = FWP_ACTION_PERMIT;
    // SAFETY: condition storage, application blob and user descriptor remain live.
    unsafe { session.add_filter(filter, &mut wide(label), label) }
}

fn resolve_ipv4(host: &str) -> io::Result<Vec<u32>> {
    if let Some(address) = parse_legacy_ipv4_target(host) {
        return Ok(vec![u32::from(address)]);
    }
    let endpoints: Vec<_> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| io::Error::other("unresolved Legacy egress host"))?
        .filter_map(|endpoint| match endpoint {
            SocketAddr::V4(addr) if !addr.ip().is_unspecified() => Some(u32::from(*addr.ip())),
            _ => None,
        })
        .collect();
    if endpoints.is_empty() {
        return Err(io::Error::other("Legacy egress host has no IPv4 address"));
    }
    Ok(endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(guid: GUID) -> (u32, u16, u16, [u8; 8]) {
        (guid.data1, guid.data2, guid.data3, guid.data4)
    }

    #[test]
    fn loopback_tcp_has_no_port_condition_and_egress_keeps_its_port() {
        let mut user = FWP_BYTE_BLOB::default();
        let (layer, conditions, _) =
            permit_conditions(null_mut(), &mut user, Permit::LoopbackIngress);
        assert_eq!(key(layer), key(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4));
        assert_eq!(
            conditions.map(|c| key(c.fieldKey)),
            [
                FWPM_CONDITION_ALE_APP_ID,
                FWPM_CONDITION_ALE_USER_ID,
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_LOCAL_ADDRESS,
            ]
            .map(key)
        );
        let (layer, out, _) =
            permit_conditions(null_mut(), &mut user, Permit::Egress(LOOPBACK, 443));
        assert_eq!(key(layer), key(FWPM_LAYER_ALE_AUTH_CONNECT_V4));
        assert_eq!(key(out[4].fieldKey), key(FWPM_CONDITION_IP_REMOTE_PORT));
        // SAFETY: permit_conditions initializes these union fields with the indicated types.
        unsafe {
            assert_eq!(conditions[2].conditionValue.Anonymous.uint8, 6);
            assert_eq!(conditions[3].conditionValue.Anonymous.uint32, LOOPBACK);
            assert_eq!(conditions[4].conditionValue.Anonymous.uint32, LOOPBACK);
            assert_eq!(out[4].conditionValue.Anonymous.uint16, 443);
        }
    }

    #[test]
    fn resolution_returns_only_ipv4_addresses_in_wfp_order() {
        assert_eq!(resolve_ipv4("127.0.0.1").unwrap(), [LOOPBACK]);
        assert_eq!(resolve_ipv4("203.0.113.10").unwrap(), [0xcb00_710a]);
        assert!(resolve_ipv4("::1").is_err());
    }

    #[test]
    fn retained_fence_keys_round_trip_and_reject_invalid_records() {
        let words = [0xf123456789ab_cdef_fedc_ba9876543210, 2, 3, 4, 5];
        let keys = RetainedFenceKeys::from_journal_words(words).unwrap();
        assert_eq!(keys.journal_words(), words);
        assert!(RetainedFenceKeys::from_journal_words([1, 2, 3, 4, 0]).is_err());
        assert!(RetainedFenceKeys::from_journal_words([1, 2, 3, 4, 1]).is_err());
    }
}
