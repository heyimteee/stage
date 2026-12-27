#![cfg_attr(
    test,
    expect(
        clippy::unwrap_used,
        reason = "integration test helpers unwrap supervisor fixtures and temp roots"
    )
)]

use stage_engine::supervisor::{LocalSupervisor, ProcessSpec, ProcessSupervisor};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn temp_root(_name: &str) -> stage_test_support::ShortTempRoot {
    stage_test_support::short_temp_root().unwrap()
}

fn write_script(root: &Path, name: &str, body: &str) -> PathBuf {
    let path = root.join(name);
    fs::write(&path, body).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).unwrap();
    path
}

fn supervisor() -> LocalSupervisor {
    let gate =
        stage_engine::spawn_gate::SpawnGate::new(env!("CARGO_BIN_EXE_stage-spawn-gate")).unwrap();
    LocalSupervisor::new(gate)
}

fn alive(pid: u32) -> bool {
    use stage_engine::platform::ProcessProbe;
    stage_engine::platform::SystemProcessProbe
        .alive(pid)
        .unwrap()
}

#[test]
fn local_supervisor_runs_argv_exactly_captures_exit_and_bounds_timeout() {
    let root = temp_root("exit-timeout");
    let _ignored = fs::remove_file(root.join("child.pid"));
    let script = write_script(
        &root,
        "long.sh",
        "#!/bin/sh\nsleep 30 &\necho $! > \"$1\"\nwait\n",
    );
    let pid_file = root.join("child.pid");
    let _ignored = fs::remove_file(&pid_file);
    let supervisor = supervisor();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 250,
        kill_grace_ms: 100,
        stdout_path: root.join("out.stdout"),
        stderr_path: root.join("out.stderr"),
        ledger: None,
    };
    let started = Instant::now();
    let result = supervisor.run(&spec, &|| false).unwrap();
    let elapsed = started.elapsed();
    assert!(result.timed_out);
    assert!(!result.cancelled);
    assert!(result.duration_ms >= 200);
    assert!(elapsed < Duration::from_secs(5), "timeout took {elapsed:?}");
    assert!(result.exit_code.is_none() || result.signal.is_some());
    assert!(root.join("out.stdout").is_file());
    assert!(root.join("out.stderr").is_file());
    if let Ok(text) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            let _ignored = Command::new("kill")
                .arg("-KILL")
                .arg(format!("-{pid}"))
                .status();
            assert!(!alive(pid), "child process {pid} survived timeout kill");
        }
    }

    let exit_script = write_script(
        &root,
        "exit7.sh",
        "#!/bin/sh\necho out\necho err >&2\nexit 7\n",
    );
    let spec = ProcessSpec {
        argv: vec![exit_script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("exit.stdout"),
        stderr_path: root.join("exit.stderr"),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(7));
    assert!(!result.timed_out);
    assert_eq!(
        fs::read_to_string(root.join("exit.stdout")).unwrap(),
        "out\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("exit.stderr")).unwrap(),
        "err\n"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_cancel_kills_process_group_and_sets_cancelled() {
    let root = temp_root("cancel");
    let ready = root.join("cancel.ready");
    let mut script_body = String::from("#!/bin/sh\nprintf 'ready\\n' > \"");
    script_body.push_str(&ready.to_string_lossy());
    script_body.push_str("\"\nexec sleep 30\n");
    let script = write_script(&root, "sleep.sh", &script_body);
    let supervisor = supervisor();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            ready.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        kill_grace_ms: 100,
        stdout_path: root.join("cancel.stdout"),
        stderr_path: root.join("cancel.stderr"),
        ledger: None,
    };
    let started = Instant::now();
    let cancel_ready = ready.clone();
    let result = supervisor.run(&spec, &|| cancel_ready.exists()).unwrap();
    assert!(result.cancelled);
    assert!(!result.timed_out);
    assert!(started.elapsed() < Duration::from_secs(5));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_drains_background_survivors_on_normal_exit() {
    let root = temp_root("drain-normal");
    let pid_file = root.join("survivor.pid");
    let script = write_script(
        &root,
        "background.sh",
        "#!/bin/sh\nsleep 30 &\necho $! > \"$1\"\nexit 0\n",
    );
    let supervisor = supervisor();
    let spec = ProcessSpec {
        argv: vec![
            script.to_string_lossy().into_owned(),
            pid_file.to_string_lossy().into_owned(),
        ],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("drain.stdout"),
        stderr_path: root.join("drain.stderr"),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert!(result.residual_group_killed);
    let pid: u32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        !alive(pid),
        "background survivor {pid} survived normal exit drain"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn local_supervisor_bounds_head_and_tail_log_capture_with_truncation_marker() {
    let root = temp_root("bounded-output");
    let script = write_script(
        &root,
        "loud.sh",
        "#!/bin/sh\nhead -c 6000000 /dev/zero | tr '\\0' 'x'\nhead -c 6000000 /dev/zero | tr '\\0' 'y' >&2\nexit 0\n",
    );
    let supervisor = supervisor();
    let stdout_path = root.join("loud.stdout");
    let stderr_path = root.join("loud.stderr");
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        // A failure bound, not a pace: 12 MB through two pipelines is slow under 36 parallel runs.
        timeout_ms: 300_000,
        kill_grace_ms: 100,
        stdout_path: stdout_path.clone(),
        stderr_path: stderr_path.clone(),
        ledger: None,
    };
    let result = supervisor.run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert!(result.stdout_truncated);
    assert!(result.stderr_truncated);
    assert_eq!(result.stdout_total_bytes, 6_000_000);
    assert_eq!(result.stderr_total_bytes, 6_000_000);
    let stdout = fs::read(&stdout_path).unwrap();
    let stderr = fs::read(&stderr_path).unwrap();
    let max_captured = 2 * 1024 * 1024 + 128;
    assert!(
        stdout.len() <= max_captured,
        "stdout captured {} bytes",
        stdout.len()
    );
    assert!(
        stderr.len() <= max_captured,
        "stderr captured {} bytes",
        stderr.len()
    );
    let stdout_text = String::from_utf8_lossy(&stdout);
    assert!(stdout_text.contains("[truncated "));
    assert!(stdout.starts_with(&vec![b'x'; 1024]));
    assert!(stdout.ends_with(&vec![b'x'; 1024]));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn supervisor_records_prespawn_intent_then_confirms_started_identity() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerConfig};
    let root = temp_root("intent");
    let ledger_path = root.join("processes.jsonl");
    let script = write_script(&root, "ok.sh", "#!/bin/sh\nexit 0\n");
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("intent.stdout"),
        stderr_path: root.join("intent.stderr"),
        ledger: Some(ProcessLedgerConfig {
            path: ledger_path.clone(),
            owner_op: String::from("op-1"),
            stage: String::from("demo"),
            run_id: String::from("run-1"),
            kind: ProcessKind::Job,
        }),
    };
    let result = supervisor().run(&spec, &|| false).unwrap();
    assert_eq!(result.exit_code, Some(0));
    let entries = ProcessLedger::new(&ledger_path).read_all().unwrap();
    let events: Vec<&str> = entries.iter().map(|entry| entry.event.as_str()).collect();
    assert_eq!(events, vec!["intent", "started", "finished"], "{entries:?}");
    assert_eq!(entries[0].pid, 0);
    assert!(entries[0].start_identity.is_none());
    assert!(entries[1].pid > 0);
    assert!(entries[1]
        .start_identity
        .as_deref()
        .is_some_and(|value| !value.is_empty()));
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn supervisor_refuses_to_run_ledgered_process_without_start_identity() {
    use stage_engine::platform::ProcessProbe;
    use stage_engine::supervisor::{ProcessKind, ProcessLedger, ProcessLedgerConfig};
    struct NoIdentity;
    impl ProcessProbe for NoIdentity {
        fn alive(&self, _pid: u32) -> Result<bool, stage_core::error::StageError> {
            Ok(true)
        }
    }
    let root = temp_root("no-identity");
    let ledger_path = root.join("processes.jsonl");
    let pid_file = root.join("child.pid");
    let mut script_body = String::from("#!/bin/sh\necho $$ > \"");
    script_body.push_str(&pid_file.to_string_lossy());
    script_body.push_str("\"\nsleep 30\n");
    let script = write_script(&root, "sleep.sh", &script_body);
    let spec = ProcessSpec {
        argv: vec![script.to_string_lossy().into_owned()],
        cwd: Some(root.to_path_buf()),
        env: BTreeMap::new(),
        timeout_ms: 5000,
        kill_grace_ms: 100,
        stdout_path: root.join("no-id.stdout"),
        stderr_path: root.join("no-id.stderr"),
        ledger: Some(ProcessLedgerConfig {
            path: ledger_path.clone(),
            owner_op: String::from("op-1"),
            stage: String::from("demo"),
            run_id: String::from("run-1"),
            kind: ProcessKind::Job,
        }),
    };
    let supervisor = LocalSupervisor::with_probe(
        Arc::new(NoIdentity),
        stage_engine::spawn_gate::SpawnGate::new(env!("CARGO_BIN_EXE_stage-spawn-gate")).unwrap(),
    );
    let error = supervisor.run(&spec, &|| false).unwrap_err();
    assert_eq!(error.code, stage_core::error::ErrorCode::HostCommandFailed);
    if let Ok(text) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = text.trim().parse::<u32>() {
            assert!(!alive(pid), "unidentified process {pid} survived refusal");
        }
    }
    let entries = ProcessLedger::new(&ledger_path).read_all().unwrap();
    assert!(
        entries.iter().all(|entry| entry.event != "started"),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|entry| entry.event == "intent"),
        "{entries:?}"
    );
    let _ignored = fs::remove_dir_all(&root);
}

#[test]
fn ledgered_process_never_runs_before_its_started_record_is_durable() {
    use stage_engine::supervisor::{ProcessKind, ProcessLedgerConfig};
    let root = temp_root("ledger-before-exec");
    let ledger_path = root.join("processes.jsonl");
    let script = write_script(
        &root,
        "snapshot.sh",
        "#!/bin/sh\ncat \"$1\" > \"$2\"\necho \"$$\" > \"$3\"\n",
    );
    let supervisor = supervisor();
    for round in 0..12 {
        let snapshot = root.join(format!("ledger-at-start-{round}"));
        let pid_file = root.join(format!("pid-{round}"));
        let spec = ProcessSpec {
            argv: vec![
                script.to_string_lossy().into_owned(),
                ledger_path.to_string_lossy().into_owned(),
                snapshot.to_string_lossy().into_owned(),
                pid_file.to_string_lossy().into_owned(),
            ],
            cwd: Some(root.to_path_buf()),
            env: BTreeMap::new(),
            timeout_ms: 5_000,
            kill_grace_ms: 100,
            stdout_path: root.join("out.stdout"),
            stderr_path: root.join("out.stderr"),
            ledger: Some(ProcessLedgerConfig {
                path: ledger_path.clone(),
                owner_op: String::from("op-1"),
                stage: String::from("demo"),
                run_id: format!("run-{round}"),
                kind: ProcessKind::Job,
            }),
        };
        let result = supervisor.run(&spec, &|| false).unwrap();
        assert_eq!(result.exit_code, Some(0), "round {round}: {result:?}");
        let pid = fs::read_to_string(&pid_file).unwrap().trim().to_owned();
        let seen = fs::read_to_string(&snapshot).unwrap();
        assert!(
            seen.lines().any(
                |line| line.contains("\"started\"") && line.contains(&format!("\"pid\":{pid}"))
            ),
            "round {round}: program ran before its started record was durable: {seen}"
        );
    }
}

mod gate_parity {
    //! A ledgered spawn goes through the start gate; nothing the program or the caller can
    //! observe may differ from a direct (unledgered) spawn.
    use super::*;
    use stage_core::error::StageError;
    use stage_engine::supervisor::{ProcessKind, ProcessLedgerConfig, ProcessResult};

    fn spec_for(
        root: &Path,
        argv: Vec<String>,
        ledgered: bool,
        env: BTreeMap<String, String>,
    ) -> ProcessSpec {
        ProcessSpec {
            argv,
            cwd: Some(root.to_path_buf()),
            env,
            timeout_ms: 10_000,
            kill_grace_ms: 100,
            stdout_path: root.join("gate.stdout"),
            stderr_path: root.join("gate.stderr"),
            ledger: ledgered.then(|| ProcessLedgerConfig {
                path: root.join("gate-processes.jsonl"),
                owner_op: String::from("op-1"),
                stage: String::from("demo"),
                run_id: String::from("run-gate"),
                kind: ProcessKind::Job,
            }),
        }
    }

    fn run_both(
        root: &Path,
        argv: Vec<String>,
    ) -> (
        Result<ProcessResult, StageError>,
        Result<ProcessResult, StageError>,
    ) {
        let supervisor = supervisor();
        let direct = supervisor.run(
            &spec_for(root, argv.clone(), false, BTreeMap::new()),
            &|| false,
        );
        let gated = supervisor.run(&spec_for(root, argv, true, BTreeMap::new()), &|| false);
        (direct, gated)
    }

    fn assert_same_spawn_error(root: &Path, argv: Vec<String>) {
        let (direct, gated) = run_both(root, argv);
        assert!(gated.is_err(), "gated spawn must fail like a direct spawn");
        let (Some(direct), Some(gated)) = (direct.err(), gated.err()) else {
            return;
        };
        assert_eq!(gated.code, direct.code);
        assert_eq!(gated.message, direct.message);
        assert_eq!(gated.phase, direct.phase);
    }

    #[test]
    fn missing_program_is_the_same_typed_spawn_error() {
        let root = temp_root("gate-missing");
        assert_same_spawn_error(
            &root,
            vec![root.join("nope").to_string_lossy().into_owned()],
        );
        assert_same_spawn_error(&root, vec![String::from("stage-no-such-program-xyz")]);
    }

    #[test]
    fn non_executable_and_directory_programs_are_the_same_typed_spawn_error() {
        let root = temp_root("gate-nonexec");
        let plain = root.join("plain");
        fs::write(&plain, "#!/bin/sh\n").unwrap();
        assert_same_spawn_error(&root, vec![plain.to_string_lossy().into_owned()]);
        let dir = root.join("adir");
        fs::create_dir(&dir).unwrap();
        assert_same_spawn_error(&root, vec![dir.to_string_lossy().into_owned()]);
    }

    #[test]
    fn exec_failing_after_validation_is_the_same_typed_spawn_error_not_an_exit_status() {
        // Validation passes (regular, executable) but the kernel cannot exec it: the shebang
        // names an interpreter that does not exist.
        let root = temp_root("gate-race");
        let script = root.join("badinterp");
        fs::write(&script, "#!/nonexistent/interpreter\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        assert_same_spawn_error(&root, vec![script.to_string_lossy().into_owned()]);
    }

    #[test]
    fn a_program_name_starting_with_a_dash_is_run_not_read_as_an_option() {
        let root = temp_root("gate-dash");
        write_script(&root, "-dash.sh", "#!/bin/sh\nexit 7\n");
        let mut env = BTreeMap::new();
        env.insert(String::from("PATH"), root.to_string_lossy().into_owned());
        let supervisor = supervisor();
        for ledgered in [false, true] {
            let spec = spec_for(&root, vec![String::from("-dash.sh")], ledgered, env.clone());
            let result = supervisor.run(&spec, &|| false).unwrap();
            assert_eq!(result.exit_code, Some(7), "ledgered={ledgered}");
        }
    }

    #[test]
    fn a_program_exiting_126_or_127_is_a_result_never_a_spawn_error() {
        let root = temp_root("gate-exit-codes");
        for code in [125, 126, 127] {
            let body = ["#!/bin/sh\nexit ", &code.to_string(), "\n"].concat();
            let script = write_script(&root, &["exit", &code.to_string(), ".sh"].concat(), &body);
            let (direct, gated) = run_both(&root, vec![script.to_string_lossy().into_owned()]);
            assert_eq!(direct.unwrap().exit_code, Some(code));
            assert_eq!(gated.unwrap().exit_code, Some(code));
        }
    }

    // Linux only: macOS does not fail exec with ETXTBSY for a file open for writing, so the
    // busy window cannot be produced there. The retry code itself is platform-neutral.
    #[cfg(target_os = "linux")]
    #[test]
    fn etxtbsy_is_retried_within_the_same_bounds() {
        let root = temp_root("gate-busy");
        let script = write_script(&root, "busy.sh", "#!/bin/sh\nexit 0\n");
        let supervisor = supervisor();
        // Held open for writing: exec fails with ETXTBSY until the writer is dropped.
        let writer = fs::OpenOptions::new().append(true).open(&script).unwrap();
        // A watcher lets go of the writer once the ledger shows a failed exec attempt, so the
        // next attempt can exec. (The supervisor's `cancel` poll cannot do this reliably: under
        // load the gate exits before the first poll of an attempt.)
        let ledger_path = root.join("gate-processes.jsonl");
        let watcher = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while std::time::Instant::now() < deadline {
                if fs::read_to_string(&ledger_path)
                    .is_ok_and(|ledger| ledger.contains("exec_failed"))
                {
                    drop(writer);
                    return true;
                }
                std::thread::park_timeout(std::time::Duration::from_millis(1));
            }
            false
        });
        let spec = spec_for(
            &root,
            vec![script.to_string_lossy().into_owned()],
            true,
            BTreeMap::new(),
        );
        let result = supervisor
            .run(&spec, &|| false)
            .expect("retry outlasts a short writer");
        assert_eq!(result.exit_code, Some(0));
        assert!(watcher.join().unwrap(), "the busy window was exercised");

        // A writer that outlives the bounded retries ends in the busy error.
        let writer = fs::OpenOptions::new().append(true).open(&script).unwrap();
        let error = supervisor.run(&spec, &|| false).unwrap_err();
        drop(writer);
        assert!(error.message.contains("busy"), "{error:?}");
    }

    #[test]
    fn argv_env_cwd_stdin_and_fds_are_byte_identical_with_and_without_the_gate() {
        let root = temp_root("gate-parity");
        let probe = write_script(
            &root,
            "probe.sh",
            "#!/bin/sh\n\
             out=$1; shift\n\
             { printf '%s\\0' \"$0\" \"$@\"; pwd; env | sort; \
               if IFS= read -r _l; then echo STDIN-DATA; else echo STDIN-EOF; fi; \
               ls /dev/fd | sort -n | tr '\\n' ' '; } > \"$out\" 2>&1\n",
        );
        let args: Vec<&str> = vec![
            "plain",
            "with space",
            "quo\"te'd",
            "dollar $HOME `x` $(y)",
            "new\nline",
            "-n",
            "--",
            "-e",
            "",
            "back\\slash",
            "*glob*",
        ];
        let mut env = BTreeMap::new();
        env.insert(String::from("PATH"), String::from("/usr/bin:/bin"));
        env.insert(String::from("STAGE_PARITY"), String::from("a b\nc"));
        // Given explicitly, the variable macOS adds on its own must survive; absent, it must not.
        env.insert(
            String::from("__CF_USER_TEXT_ENCODING"),
            String::from("0x1F5:0x0:0x0"),
        );
        let supervisor = supervisor();
        let mut captured = Vec::new();
        for ledgered in [false, true] {
            let out = root.join(format!("out-{ledgered}"));
            let mut argv = vec![
                probe.to_string_lossy().into_owned(),
                out.to_string_lossy().into_owned(),
            ];
            argv.extend(args.iter().map(|arg| (*arg).to_owned()));
            let result = supervisor
                .run(&spec_for(&root, argv, ledgered, env.clone()), &|| false)
                .unwrap();
            assert_eq!(result.exit_code, Some(0));
            captured.push(fs::read(&out).unwrap());
        }
        let text = String::from_utf8_lossy(&captured[0]).into_owned();
        assert!(text.contains("STDIN-EOF"), "stdin must be null: {text}");
        assert_eq!(
            captured[0],
            captured[1],
            "the gate changed what the program observes:\n{}\n---\n{}",
            String::from_utf8_lossy(&captured[0]),
            String::from_utf8_lossy(&captured[1])
        );
    }
}

mod spawn_gate_config {
    use super::*;
    use stage_core::error::ErrorCode;
    use stage_engine::spawn_gate::SpawnGate;
    use stage_engine::supervisor::{ProcessKind, ProcessLedgerConfig};

    #[test]
    fn the_gate_path_must_be_absolute_regular_and_executable() {
        let root = temp_root("gate-config");
        for (name, path) in [
            ("relative", PathBuf::from("stage-spawn-gate")),
            ("missing", root.join("absent")),
            ("directory", root.to_path_buf()),
            ("not executable", {
                let plain = root.join("plain");
                fs::write(&plain, "x").unwrap();
                plain
            }),
        ] {
            let error = SpawnGate::new(path).expect_err(name);
            assert_eq!(error.code, ErrorCode::ConfigUsageInvalid, "{name}");
        }
        assert!(SpawnGate::new(env!("CARGO_BIN_EXE_stage-spawn-gate")).is_ok());
    }

    fn ledgered_spec(root: &Path) -> ProcessSpec {
        ProcessSpec {
            argv: vec![String::from("/usr/bin/true")],
            cwd: Some(root.to_path_buf()),
            env: BTreeMap::new(),
            timeout_ms: 5_000,
            kill_grace_ms: 100,
            stdout_path: root.join("o.stdout"),
            stderr_path: root.join("o.stderr"),
            ledger: Some(ProcessLedgerConfig {
                path: root.join("processes.jsonl"),
                owner_op: String::from("op-1"),
                stage: String::from("demo"),
                run_id: String::from("run-1"),
                kind: ProcessKind::Job,
            }),
        }
    }

    #[test]
    fn a_binary_that_does_not_host_the_gate_never_runs_the_program() {
        let root = temp_root("gate-wrong-host");
        // `true` is executable but never acknowledges: the spawn is refused, not run ungated.
        let wrong = LocalSupervisor::new(SpawnGate::new("/usr/bin/true").unwrap());
        let error = wrong.run(&ledgered_spec(&root), &|| false).unwrap_err();
        assert_eq!(error.code, ErrorCode::ConfigUsageInvalid, "{error:?}");
        let ledger = fs::read_to_string(root.join("processes.jsonl")).unwrap_or_default();
        assert!(!ledger.contains("\"started\""), "{ledger}");
    }

    #[test]
    fn a_misconfigured_supervisor_refuses_every_ledgered_spawn() {
        let root = temp_root("gate-misconfigured");
        let cause = SpawnGate::new(root.join("absent")).unwrap_err();
        let supervisor = LocalSupervisor::misconfigured(
            std::sync::Arc::new(stage_engine::platform::SystemProcessProbe),
            cause.clone(),
        );
        let error = supervisor
            .run(&ledgered_spec(&root), &|| false)
            .unwrap_err();
        assert_eq!(error.code, cause.code);
        assert!(!root.join("o.stdout").exists());
    }
}
