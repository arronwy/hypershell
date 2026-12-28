use hypershell_core::{
    backend::{Backend, BackendDescriptor, BackendProbe, Boundary, ControlSupport, PreparedTask},
    execution::{CleanupScope, ExecutionError, JobSpec},
    policy::v1::{
        WINDOWS_LEGACY_BACKEND, WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL,
        WINDOWS_LEGACY_WORKSPACE_CONTROL,
    },
};
use serde_json::json;
use std::{collections::BTreeMap, io};

const LEGACY_RUNTIME_BLOCKER: &str = "Windows legacy execution is not available: trusted account provisioning, filesystem enforcement and the direct network fence are not qualified";

/// Explicit Windows compatibility profile; never substitutes for native MXC.
pub struct WindowsLegacyBackend;

impl Backend for WindowsLegacyBackend {
    fn descriptor(&self) -> BackendDescriptor {
        BackendDescriptor {
            id: WINDOWS_LEGACY_BACKEND,
            boundary: Boundary::Process,
            cleanup_scope: CleanupScope::ProcessTree,
        }
    }

    fn supports_output_streaming(&self) -> bool {
        true
    }

    fn probe(&self) -> Result<BackendProbe, ExecutionError> {
        let (ready, reachable, probe_error) = match super::service::probe_infrastructure() {
            Ok(true) => (true, true, None),
            Ok(false) => (false, true, Some(io::ErrorKind::Unsupported.into())),
            Err(error) => (false, super::service::probe_status().is_ok(), Some(error)),
        };
        Ok(BackendProbe {
            controls: legacy_controls(ready),
            blockers: if ready {
                Vec::new()
            } else {
                let mut blockers = vec![LEGACY_RUNTIME_BLOCKER.into()];
                blockers.extend(probe_error.map(|error: io::Error| {
                    format!(
                        "Legacy infrastructure probe: {:?}, OS status {:?}",
                        error.kind(),
                        error.raw_os_error()
                    )
                }));
                blockers
            },
            details: legacy_boundary_details(json!({
                "local_status_reachable": reachable,
                "infrastructure_ready": ready,
                "system_dns_policy": "inherit",
                "system_dns_enforced": false,
                "direct_network_available": ready,
                "direct_network_enforced": false,
            })),
        })
    }

    fn prepare(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, false)
    }

    fn prepare_inspection(&self, job: &JobSpec) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        Self::prepare_legacy(job, true)
    }
}

impl WindowsLegacyBackend {
    fn prepare_legacy(
        job: &JobSpec,
        inspection: bool,
    ) -> Result<Box<dyn PreparedTask>, ExecutionError> {
        let declaration = job.snapshot.declaration();
        if declaration.legacy_network().is_none() && !declaration.legacy_host_network() {
            return Err(ExecutionError::Unsupported(
                "windows.legacy requires an explicit Legacy policy with inherited DNS and enforceable static direct traffic".into(),
            ));
        }
        super::trial::TrialPrepared::prepare(job.clone(), inspection)
            .map(|prepared| Box::new(prepared) as Box<dyn PreparedTask>)
    }
}

// Report the scoped grants separately from host permissions that the
// compatibility profile does not override.
pub(crate) fn legacy_boundary_details(mut details: serde_json::Value) -> serde_json::Value {
    details["filesystem_scope"] = json!("caller_workspace");
    details["global_reads"] = json!("host_acl");
    details["world_writable_writes"] = json!("host_acl");
    details["system_dns"] = json!("inherit");
    details["system_service_egress"] = json!("not_enforced");
    details["offline_boundary"] = json!(false);
    details["direct_network_fence_survives_bfe_restart"] = json!(false);
    details
}

pub(crate) fn legacy_controls(ready: bool) -> BTreeMap<String, ControlSupport> {
    let native = if ready {
        ControlSupport::Native
    } else {
        ControlSupport::Unsupported
    };
    let general = if ready {
        ControlSupport::Partial
    } else {
        ControlSupport::Unsupported
    };
    [
        ("identity".into(), native),
        ("filesystem".into(), general),
        ("network".into(), general),
        (WINDOWS_LEGACY_WORKSPACE_CONTROL.into(), native),
        (WINDOWS_LEGACY_DIRECT_NETWORK_CONTROL.into(), native),
    ]
    .into()
}

#[cfg(test)]
mod legacy_tests {
    use super::*;
    use hypershell_core::backend::BackendRegistry;
    use std::sync::Arc;

    #[test]
    fn legacy_selection_requires_a_qualified_service() {
        let registry = BackendRegistry::new(vec![Arc::new(WindowsLegacyBackend)]).unwrap();
        let report = WindowsLegacyBackend.probe().unwrap();
        let ready = report.details["infrastructure_ready"] == true;
        assert_eq!(report.blockers.is_empty(), ready);
        assert_eq!(report.controls, legacy_controls(ready));
        for requested in ["auto", WINDOWS_LEGACY_BACKEND] {
            let result = registry.select(requested, &[], Boundary::Process, &[]);
            if ready {
                assert_eq!(result.unwrap().descriptor().id, WINDOWS_LEGACY_BACKEND);
            } else {
                assert!(matches!(result, Err(reason) if reason.contains(LEGACY_RUNTIME_BLOCKER)));
            }
        }
        assert_eq!(report.details["filesystem_scope"], "caller_workspace");
        assert_eq!(report.details["system_dns_policy"], "inherit");
        assert_eq!(report.details["system_dns_enforced"], false);
        assert_eq!(report.details["direct_network_enforced"], false);
        assert_eq!(report.details["global_reads"], "host_acl");
        assert_eq!(report.details["world_writable_writes"], "host_acl");
        assert_eq!(report.details["system_service_egress"], "not_enforced");
        assert_eq!(report.details["offline_boundary"], false);
        assert_eq!(
            report.details["direct_network_fence_survives_bfe_restart"],
            false
        );
    }
}
