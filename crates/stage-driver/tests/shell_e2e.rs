//! Slice 1 end to end: a `#!/bin/sh` test runs through the engine's shell path (the same
//! `Engine::run_test` the CLI uses) and calls `$STAGE_DRIVER session info` against a live agent.
#[cfg(test)]
mod shell_e2e {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;
    use std::sync::Arc;

    use stage_core::error::StageError;
    use stage_core::evidence_v2::RunResult;
    use stage_core::mode::ModeId;
    use stage_core::redact::Redactor;
    use stage_core::stagefile::PlanOptions;
    use stage_driver::agent::{Agent, AgentConfig};
    use stage_driver::backend::DisplayDescriptor;
    use stage_driver::token::OsEntropy;
    use stage_engine::engine::{Engine, TestRunRequest};
    use stage_engine::platform::OpContext;
    use stage_engine::roots::EngineRoots;
    use stage_testkit::{FakeDriverAgent, FakeDriverBackend, FakeDriverLauncher, FakePlatform};

    struct AgentHandle(Agent);

    impl FakeDriverAgent for AgentHandle {
        fn close(self: Box<Self>) -> Result<(), StageError> {
            self.0.close()
        }
    }

    struct Launcher {
        backend: Arc<FakeDriverBackend>,
    }

    impl FakeDriverLauncher for Launcher {
        fn launch(&self, ctx: &OpContext) -> Result<Box<dyn FakeDriverAgent>, StageError> {
            let config = AgentConfig {
                run_id: ctx.run_id.clone(),
                session_id: format!("session-{}", ctx.run_id),
                driver_dir: ctx.run_root.join("driver"),
                journal_path: ctx.run_root.join("artifacts/driver/journal.ndjson"),
                euid: stage_platform::unix::current_uid()?,
                redactor: Redactor::for_single_user("stage-test", "/tmp/stage-test-home")?,
                timeouts: stage_driver::limits::Timeouts::v1_defaults(),
                broker: Arc::new(stage_testkit::FakeBroker::ready()),
                run_deadline: std::time::Instant::now() + std::time::Duration::from_secs(3600),
            };
            let agent = Agent::start(config, self.backend.clone(), &OsEntropy)?;
            Ok(Box::new(AgentHandle(agent)))
        }
    }

    fn write_script(root: &Path, relative: &str, body: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn shell_test_calls_session_info_through_the_engine() {
        let root = stage_test_support::short_temp_root().unwrap();
        let project = root.path().join("project");
        fs::create_dir_all(&project).unwrap();
        write_script(
        &project,
        "tests/info.sh",
        "#!/bin/sh\nset -eu\ninfo=$(\"$STAGE_DRIVER\" session info --json)\ncase \"$info\" in *'\"ref\":\"d:1\"'*'\"scale\":2'*) ;; *) echo \"unexpected: $info\" >&2; exit 1;; esac\n",
    );
        fs::write(
        project.join("Stagefile.yaml"),
        "version: 1\nname: driver-e2e\nworkspace:\n  source: .\ntests:\n  - name: info\n    run: ./tests/info.sh\n    timeout: 20s\n",
    )
    .unwrap();
        let discovered =
            stage_project::discover(Some(&project.join("Stagefile.yaml")), &project).unwrap();
        let loaded = stage_project::load_discovered(discovered).unwrap();
        let outcome = stage_project::build_plan(
            &loaded,
            &PlanOptions {
                modes: Some(vec![ModeId::Twin]),
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
        let roots = EngineRoots::under(root.path());
        fs::create_dir_all(roots.driver_cli.parent().unwrap()).unwrap();
        symlink(env!("CARGO_BIN_EXE_stage-driver"), &roots.driver_cli).unwrap();
        let backend = Arc::new(FakeDriverBackend::new(DisplayDescriptor {
            reference: String::from("d:1"),
            width_pt: 1280,
            height_pt: 800,
            scale: 2,
            fidelity: String::from("emulated"),
        }));
        let platform = FakePlatform::new(1_790_000_000)
            .with_driver_launcher(Arc::new(Launcher {
                backend: backend.clone(),
            }))
            .unwrap();
        let run_id = stage_core::evidence_v2::format_run_id(1_790_000_000, "d1e2f3a4");
        let engine = Engine::new(roots.clone(), platform.bundle());
        let result = engine
            .run_test(&TestRunRequest {
                run_id: run_id.clone(),
                stage: loaded.manifest.name.clone(),
                mode: ModeId::Twin,
                owner: String::from("test-owner"),
                correlation_id: Some(String::from("corr-test")),
                idempotency_scope: None,
                loaded: loaded.clone(),
                plan: outcome.plan,
                profile: String::from("default"),
                selection: Vec::new(),
                lockfile_sha256: None,
                lease_ttl_secs: 120,
                cancel: None,
            })
            .unwrap();
        assert!(result.envelope.ok, "{:?}", result.envelope.errors);
        assert_eq!(result.result, RunResult::Pass);
        assert_eq!(backend.calls(), 1);
        // The run root is archived and removed after the run; the agent must not outlive it.
        let run_root = roots.run_root(&run_id).unwrap();
        assert!(
            !run_root.join("driver").exists(),
            "agent left driver/ behind"
        );
    }
}
