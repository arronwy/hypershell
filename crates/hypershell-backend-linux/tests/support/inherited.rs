use hypershell_backend_linux::LinuxBackend;
use hypershell_core::{
    backend::BackendRegistry,
    execution::{JobSpec, Runtime},
    policy::{CompileContext, PolicyCompiler, PolicySnapshot},
};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

pub struct Fixture {
    pub root: PathBuf,
    pub source: String,
}
impl Fixture {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "hs-inherited-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let base = include_str!("../../../../profiles/agent-base.toml");
        let start = base.find("[resources]").unwrap();
        let end = start + base[start..].find("[execution]").unwrap();
        let source = format!("{}[resources]\nmode='external'\nwall_time='20s'\nstdout_max='1MiB'\nstderr_max='1MiB'\n{}\n", &base[..start], &base[end..])
            .replace("process_view = \"private\"", "process_view = \"inherit\"")
            .replace("mode = \"unprivileged\"", "mode = \"inherit\"")
            .replace("read_only = [", "read_only = [\"/proc\", ");
        Self { root, source }
    }
    pub fn snapshot(&self) -> Arc<PolicySnapshot> {
        Arc::new(
            PolicyCompiler::new(None)
                .compile_source(
                    "inherit",
                    &self.source,
                    &CompileContext {
                        workspace: self.root.clone(),
                        job_scratch: self.root.clone(),
                        agent_root: PathBuf::new(),
                        uid: unsafe { libc::geteuid() },
                    },
                    None,
                )
                .unwrap(),
        )
    }
    pub fn job(&self, script: &str) -> JobSpec {
        JobSpec::new(
            self.snapshot(),
            ["/usr/bin/python3", "-I", "-S", "-c", script],
        )
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
pub fn runtime() -> Runtime {
    Runtime::new(BackendRegistry::new(vec![Arc::new(LinuxBackend::new().unwrap())]).unwrap())
        .unwrap()
}

// Tests may run on developer hosts without namespace permission. Strict VM runs
// set HYPERSHELL_REQUIRE_KERNEL_TESTS and must fail rather than silently skip.
pub fn available() -> bool {
    let probe = hypershell_backend_linux::capabilities::probe().unwrap();
    let available = probe.namespace_ok && probe.nnp_ok && probe.seccomp_ok;
    if !available {
        assert!(
            std::env::var_os("HYPERSHELL_REQUIRE_KERNEL_TESTS").is_none(),
            "{probe:?}"
        );
        eprintln!("SKIP: namespace, no_new_privs or seccomp unavailable");
    }
    available
}
