//! Unsupported-backend diagnostics. This module never launches a workload.

pub(crate) const LEGACY_BLOCKER: &str = "Windows legacy cannot substitute for MXC's strict offline policy (including system DNS blocking); an explicitly selected Legacy policy is required";

pub(crate) const LEGACY_RUNTIME_BLOCKER: &str = "Windows legacy execution is not available: trusted account provisioning, filesystem enforcement and the direct network fence are not qualified";

pub(crate) fn launch_blocker(psec: bool, mxc_blocker: Option<&str>) -> Option<String> {
    if psec {
        // Preserve the MXC diagnostic, including other native prerequisites.
        return mxc_blocker.map(str::to_owned);
    }

    let reason = mxc_blocker.unwrap_or("MXC PSEC unavailable");
    Some(format!("{reason}; {LEGACY_BLOCKER}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_psec_is_refused_even_without_an_sdk_error() {
        let error = launch_blocker(false, None).expect("no PSEC must always block launch");
        assert!(error.starts_with("MXC PSEC unavailable"));
        assert!(error.contains(LEGACY_BLOCKER));
    }

    #[test]
    fn absent_psec_retains_the_actual_sdk_error() {
        assert_eq!(
            launch_blocker(false, Some("native probe declined")).as_deref(),
            Some(format!("native probe declined; {LEGACY_BLOCKER}").as_str())
        );
    }

    #[test]
    fn present_psec_preserves_existing_mxc_behavior() {
        assert_eq!(launch_blocker(true, None), None);
        assert_eq!(
            launch_blocker(true, Some("native probe declined")).as_deref(),
            Some("native probe declined")
        );
    }
}
