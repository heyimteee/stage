use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use stage_core::error::{ErrorCode, StageError};
use stage_core::helper::{ConsoleIdentity, HelperOp};
use stage_core::mode::{CapabilityFidelity, CapabilityStatus, ModeId, SipPosture};
use stage_core::observe::{ObservationPolicy, ObservationSource};
use stage_engine::platform::{Clock, HelperClient, HelperOperation, HelperRequest};
use stage_engine::roots::EngineRoots;
use stage_macos::plan::PlanAction;
use stage_macos::probe::{CommandProbeSource, ProbeConfig};
use stage_macos::{
    plan_account_setup, plan_daemon_setup, AccountPlanInputs, CommandOutput, DaemonPlanInputs,
    MacHostConfig, MacPlatform, ProcessRunner, SystemProcessRunner,
};

struct FakeRunner {
    responses: BTreeMap<String, Result<CommandOutput, StageError>>,
}

impl FakeRunner {
    fn new() -> Self {
        Self {
            responses: BTreeMap::new(),
        }
    }

    fn on(mut self, argv: &[&str], output: CommandOutput) -> Self {
        self.responses.insert(argv.join(" "), Ok(output));
        self
    }

    fn on_owned(mut self, argv: &[String], output: CommandOutput) -> Self {
        self.responses.insert(argv.join(" "), Ok(output));
        self
    }

    fn err_owned(mut self, argv: &[String], error: StageError) -> Self {
        self.responses.insert(argv.join(" "), Err(error));
        self
    }
}

impl ProcessRunner for FakeRunner {
    fn run(&self, argv: &[String], _timeout_ms: u64) -> Result<CommandOutput, StageError> {
        let key = argv.join(" ");
        match self.responses.get(&key) {
            Some(Ok(output)) => Ok(output.clone()),
            Some(Err(error)) => Err(error.clone()),
            None => Err(StageError::new(
                ErrorCode::HostCommandFailed,
                stage_core::error::Phase::Execute,
                format!("unexpected command in test: {key}"),
            )),
        }
    }
}

struct TestClock {
    now_ms: AtomicU64,
}

impl TestClock {
    fn new(unix: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(unix * 1000),
        }
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn sleep_ms(&self, ms: u64) {
        self.now_ms.fetch_add(ms, Ordering::SeqCst);
    }
}

struct TempRoot {
    root: stage_test_support::ShortTempRoot,
}

impl TempRoot {
    #[cfg(test)]
    fn new(_name: &str) -> Self {
        Self {
            root: stage_test_support::short_temp_root().expect("short temp root"),
        }
    }
}

impl std::ops::Deref for TempRoot {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        self.root.path()
    }
}

const SIP_FULL: &str = "System Integrity Protection status: enabled.\n\nConfiguration:\n\tApple Internal: enabled\n\tKext Signing: enabled\n\tFilesystem Protections: enabled\n\tDebugging Restrictions: enabled\n\tDTrace Restrictions: enabled\n\tNVRAM Protections: enabled\n";

#[cfg(test)]
fn accept_with_read_timeout(
    listener: &std::os::unix::net::UnixListener,
) -> std::os::unix::net::UnixStream {
    let (stream, _) = listener.accept().expect("accept socket");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .expect("set read timeout");
    stream
}

/// `ioreg -n Root -d1 -a` shape: a plist array holding the root entry with `IOConsoleUsers`.
fn ioreg_sessions(sessions: &[(&str, u32, bool)]) -> String {
    let rendered: Vec<(&str, String, bool)> = sessions
        .iter()
        .map(|(name, uid, on)| (*name, uid.to_string(), *on))
        .collect();
    ioreg_sessions_raw(&rendered)
}

fn ioreg_sessions_raw(sessions: &[(&str, String, bool)]) -> String {
    let mut body = String::new();
    for (name, uid, on_console) in sessions {
        body.push_str(&format!(
            "<dict><key>kCGSSessionUserNameKey</key><string>{name}</string>\
             <key>kCGSSessionUserIDKey</key><integer>{uid}</integer>\
             <key>kCGSSessionOnConsoleKey</key><{on_console}/></dict>"
        ));
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><array><dict>\
         <key>IORegistryEntryName</key><string>Root</string>\
         <key>IOConsoleUsers</key><array>{body}</array></dict></array></plist>"
    )
}

fn fixture_runner(panel: &str, id_output: &str, console_uid: &str) -> FakeRunner {
    FakeRunner::new()
        .on_owned(
            &stage_macos::sip_probe_argv(),
            CommandOutput::succeed(SIP_FULL),
        )
        .on(
            &["/bin/ps", "-axo", "uid=,comm="],
            CommandOutput::succeed(format!(
                "{console_uid} /System/Library/CoreServices/loginwindow\n"
            )),
        )
        .on(
            &["/bin/ps", "-axo", "uid=,pid=,args="],
            CommandOutput::succeed("501 1 /sbin/launchd\n"),
        )
        .on(
            &["/bin/launchctl", "list"],
            CommandOutput::succeed("PID\tStatus\tLabel\n"),
        )
        .on(
            &["/usr/bin/sw_vers", "-productVersion"],
            CommandOutput::succeed("15.1\n"),
        )
        .on(
            &["/sbin/route", "-n", "get", "default"],
            CommandOutput::succeed("gateway: 127.0.0.1\n"),
        )
        .on(
            &["/usr/bin/locale", "-a"],
            CommandOutput::succeed("en_US.UTF-8\n"),
        )
        .on_owned(
            &stage_macos::console_sessions_probe_argv(),
            CommandOutput::succeed(ioreg_sessions_raw(&[(
                "consoleowner",
                console_uid.to_owned(),
                true,
            )])),
        )
        .on(
            &["/usr/bin/id", "-un", console_uid],
            CommandOutput::succeed("consoleowner\n"),
        )
        .on(
            &["/usr/bin/id", "-u", "consoleowner"],
            CommandOutput::succeed(format!("{console_uid}\n")),
        )
        .on(
            &["/usr/bin/id", "-u", "stageaccount"],
            CommandOutput::succeed(format!("{id_output}\n")),
        )
        .on(
            &["/usr/bin/id", "-un", "502"],
            CommandOutput::succeed("stageaccount\n"),
        )
        .on(
            &["/usr/bin/id", "-Gn", "stageaccount"],
            CommandOutput::succeed("staff\n"),
        )
        .on(&["/path/to/panelprobe"], CommandOutput::succeed(panel))
}

fn probe_config(uid: u32) -> ProbeConfig {
    ProbeConfig {
        account: String::from("stageaccount"),
        uid,
        panel_probe: Some(vec![String::from("/path/to/panelprobe")]),
    }
}

const PANEL_JSON: &str = r#"{"is_builtin":true,"width":1728.0,"height":1117.0,"backing_scale":2,"max_fps":120,"safe_area_top":38,"virtual_display_ready":true}"#;
const PANEL_JSON_NO_VIRTUAL_DISPLAY: &str = r#"{"is_builtin":true,"width":1728.0,"height":1117.0,"backing_scale":2,"max_fps":120,"safe_area_top":38}"#;

#[test]
fn probe_facts_are_tri_state_and_twin_presents_panel_virtual_display() {
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let source = CommandProbeSource::new(runner, clock.clone(), true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    assert_eq!(
        facts.sip_posture.source(),
        Some(ObservationSource::HostProbe)
    );
    assert_eq!(
        facts.sip_posture.value(),
        Some(&SipPosture::Full),
        "fixture SIP parsed"
    );
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    assert!(observation.available);
    assert_eq!(observation.display.width_pt, Some(1728));
    assert_eq!(observation.display.height_pt, Some(1117));
    assert_eq!(observation.display.backing_scale, Some(2));
    assert_eq!(observation.display.refresh_hz, Some(120));
    assert_eq!(observation.display.safe_area_top_pt, Some(38));
    assert_eq!(observation.display.notch, Some(true));
    assert!(!observation.display.physical);
    assert_eq!(
        observation.display.kind,
        stage_core::mode::DisplayKind::VirtualDisplay
    );
    let panel = observation
        .capability(stage_core::mode::CapabilityId::PhysicalPanel)
        .unwrap();
    assert_eq!(panel.status(), CapabilityStatus::Available);
    assert_eq!(panel.fidelity(), Some(CapabilityFidelity::Emulated));
    assert_eq!(
        panel.observation_source(),
        Some(ObservationSource::HostProbe)
    );
    let sip = observation
        .capability(stage_core::mode::CapabilityId::FullSip)
        .unwrap();
    assert_eq!(sip.status(), CapabilityStatus::Available);
    assert_eq!(sip.fidelity(), Some(CapabilityFidelity::Native));

    let isolated = observation
        .capability(stage_core::mode::CapabilityId::IsolatedSession)
        .unwrap();
    assert_eq!(isolated.status(), CapabilityStatus::Available);
    assert_eq!(isolated.fidelity(), Some(CapabilityFidelity::Native));

    // Unavailable facts are observed, never assumed available.
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "777", "501"));
    let source = CommandProbeSource::new(runner, clock.clone(), true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    let isolated = observation
        .capability(stage_core::mode::CapabilityId::IsolatedSession)
        .unwrap();
    assert_eq!(isolated.status(), CapabilityStatus::Unavailable);

    // Console account identity is refused / unavailable.
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "501", "501"));
    let source = CommandProbeSource::new(runner, clock.clone(), true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    let isolated = observation
        .capability(stage_core::mode::CapabilityId::IsolatedSession)
        .unwrap();
    assert_eq!(isolated.status(), CapabilityStatus::Unavailable);
}

#[test]
fn failing_probes_yield_unprobed_never_assumed_capabilities() {
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(FakeRunner::new().err_owned(
        &stage_macos::sip_probe_argv(),
        StageError::new(
            ErrorCode::HostCommandFailed,
            stage_core::error::Phase::Execute,
            "probe failed",
        ),
    ));
    let source = CommandProbeSource::new(runner, clock, true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    assert!(facts.sip_posture.is_unprobed());
    assert!(facts.gui_session.is_unprobed());
    assert!(facts.pointer_input.is_unprobed());
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    assert_eq!(observation.status, stage_core::mode::ProbeState::Unprobed);
    assert!(!observation.available);
    let full_sip = observation
        .capability(stage_core::mode::CapabilityId::FullSip)
        .unwrap();
    assert_eq!(full_sip.status(), CapabilityStatus::Unprobed);
    assert_eq!(full_sip.fidelity(), None);
    let capture = observation
        .capability(stage_core::mode::CapabilityId::CaptureScreenshot)
        .unwrap();
    assert_eq!(capture.status(), CapabilityStatus::Unprobed);
}

#[test]
fn non_macos_probe_source_probes_nothing() {
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(FakeRunner::new());
    let source = CommandProbeSource::new(runner, clock, false);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    assert!(facts.sip_posture.is_unprobed());
    assert!(facts
        .sip_posture
        .value_from(ObservationPolicy::Real)
        .is_none());
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    assert!(!observation.available);
}

#[test]
fn tcp_reachability_does_not_claim_capture_or_input_capabilities() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let source = CommandProbeSource::new(runner, clock, true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    for id in [
        stage_core::mode::CapabilityId::CaptureScreenshot,
        stage_core::mode::CapabilityId::PointerInput,
        stage_core::mode::CapabilityId::KeyboardInput,
        stage_core::mode::CapabilityId::InputUnicode,
        stage_core::mode::CapabilityId::RealCursor,
    ] {
        let result = observation.capability(id).unwrap();
        assert_ne!(result.status(), CapabilityStatus::Available, "{id}");
    }
    drop(listener);
}
#[test]
fn daemon_and_account_setup_plans_render_exact_steps_and_refuse_console() {
    let root = TempRoot::new("plans");
    let daemon = plan_daemon_setup(&DaemonPlanInputs {
        label: String::from("io.stage.staged"),
        backend: String::from("macos"),
        program: root.join("bin/staged"),
        socket: root.join("run/control.sock"),
        launch_agents_dir: root.join("LaunchAgents"),
        logs_dir: root.join("logs"),
        config: root.join("stage.toml"),
        uid: 502,
        action: PlanAction::Setup,
    })
    .unwrap();
    assert_eq!(daemon.kind, "daemon");
    assert_eq!(daemon.action, "setup");
    assert!(daemon
        .files
        .iter()
        .any(|file| file.ends_with("io.stage.staged.plist")));
    assert_eq!(daemon.launchd_labels, vec![String::from("io.stage.staged")]);
    assert!(daemon
        .steps
        .iter()
        .any(|step| step.argv.contains(&String::from("bootstrap"))));
    let uninstall = plan_daemon_setup(&DaemonPlanInputs {
        label: String::from("io.stage.staged"),
        backend: String::from("macos"),
        program: root.join("bin/staged"),
        socket: root.join("run/control.sock"),
        launch_agents_dir: root.join("LaunchAgents"),
        logs_dir: root.join("logs"),
        config: root.join("stage.toml"),
        uid: 502,
        action: PlanAction::Uninstall,
    })
    .unwrap();
    // The plist hands the daemon its config, and the log dir exists before bootstrap.
    let write = daemon
        .steps
        .iter()
        .find(|step| step.id == "write-launch-agent")
        .unwrap();
    let plist = write.file_contents.as_deref().unwrap();
    assert!(plist.contains(&format!(
        "<string>--config</string>\n    <string>{}</string>",
        root.join("stage.toml").display()
    )));
    let ids: Vec<&str> = daemon.steps.iter().map(|step| step.id.as_str()).collect();
    let position = |id: &str| ids.iter().position(|found| *found == id).unwrap();
    assert!(position("ensure-log-dir") < position("write-launch-agent"));
    assert!(position("ensure-log-dir") < position("bootstrap"));
    let logs = &daemon.steps[position("ensure-log-dir")];
    assert_eq!(logs.action, "ensure-private-dir");
    assert_eq!(logs.files, vec![root.join("logs").display().to_string()]);
    assert_eq!(uninstall.action, "uninstall");
    assert!(uninstall
        .steps
        .iter()
        .any(|step| step.id == "remove-staged.out.log"
            && step.files[0].ends_with("logs/staged.out.log")));
    assert!(uninstall
        .steps
        .iter()
        .any(|step| step.argv.contains(&String::from("bootout"))));
    assert!(plan_daemon_setup(&DaemonPlanInputs {
        label: String::from("bad label"),
        backend: String::from("macos"),
        program: root.join("bin/staged"),
        socket: root.join("run/control.sock"),
        launch_agents_dir: root.join("LaunchAgents"),
        logs_dir: root.join("logs"),
        config: root.join("stage.toml"),
        uid: 502,
        action: PlanAction::Setup,
    })
    .is_err());

    let console = ConsoleIdentity {
        account: String::from("consoleowner"),
        uid: 501,
    };
    let inputs = AccountPlanInputs {
        account: String::from("stageaccount"),
        uid: 502,
        full_name: String::from("Stage Account"),
        profile_hash: String::from("abc123"),
        golden_home_tag: String::from("golden-abc123"),
        prelogin_disable_labels: vec![String::from("com.example.noncritical")],
        console: Some(console.clone()),
        helper_binary: PathBuf::from("/Library/PrivilegedHelperTools/stage-helper"),
        now_unix: 1_000,
        action: PlanAction::Setup,
    };
    let account = plan_account_setup(&inputs).unwrap();
    assert_eq!(account.kind, "account");
    assert_eq!(account.steps.len(), 4);
    let ids: Vec<&str> = account.steps.iter().map(|step| step.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "create-account",
            "seed-golden-home",
            "verify-account",
            "verify-golden-home"
        ]
    );
    assert!(account.users.contains(&String::from("stageaccount")));
    assert!(account
        .files
        .iter()
        .any(|file| { file.starts_with("/Users/") && file.ends_with("stageaccount") }));
    assert!(account
        .launchd_labels
        .iter()
        .any(|label| label.contains("com.example.noncritical")));
    assert!(account.steps[0]
        .privileges
        .iter()
        .any(|item| item.contains("standard")));

    let mut uninstall_inputs = inputs.clone();
    uninstall_inputs.action = PlanAction::Uninstall;
    let uninstall = plan_account_setup(&uninstall_inputs).unwrap();
    assert_eq!(uninstall.action, "uninstall");
    assert!(uninstall.steps[0].requires_approval);
    assert!(uninstall.helper_plans[0].requires_approval);

    let mut console_inputs = inputs.clone();
    console_inputs.account = String::from("consoleowner");
    console_inputs.uid = 501;
    let error = plan_account_setup(&console_inputs).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);
    let mut console_uid = inputs.clone();
    console_uid.uid = 501;
    let error = plan_account_setup(&console_uid).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);
    let mut protected = inputs.clone();
    protected.prelogin_disable_labels = vec![String::from("com.apple.SystemUIServer.agent")];
    let error = plan_account_setup(&protected).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyProtectedLabel);

    // Previewing uninstall without approval still renders the approval requirement.
    let op = HelperOp::RemoveStageAccount {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let preview = stage_core::helper::preview_helper_op(op, 1_000, Some(&console)).unwrap();
    assert!(preview.requires_approval);
    assert!(preview.approval_id.is_none());
}

#[test]
fn helper_client_uses_root_channel_and_maps_refusal_console_and_receipt_errors() {
    use stage_core::helper::{
        helper_op_binding_digest, HelperChannelAction, HelperChannelRequest, HelperChannelResponse,
        HelperOp, HelperReceipt,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    fn serve_once(
        root: &TempRoot,
        name: &str,
        respond: impl FnOnce(&HelperChannelRequest) -> HelperChannelResponse + Send + 'static,
    ) -> (
        PathBuf,
        std::thread::JoinHandle<HelperChannelRequest>,
        Arc<std::sync::Mutex<Option<HelperChannelResponse>>>,
    ) {
        let socket = root.join(format!("h-{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let holder = Arc::new(std::sync::Mutex::new(None));
        let holder_thread = holder.clone();
        let handle = std::thread::spawn(move || {
            let mut stream = accept_with_read_timeout(&listener);
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let request: HelperChannelRequest = serde_json::from_str(line.trim()).unwrap();
            let response = respond(&request);
            *holder_thread.lock().unwrap() = Some(response.clone());
            if response.ok || response.code.is_some() {
                stream
                    .write_all(serde_json::to_string(&response).unwrap().as_bytes())
                    .unwrap();
                stream.write_all(b"\n").unwrap();
                stream.flush().unwrap();
            }
            request
        });
        (socket, handle, holder)
    }

    fn expect_execute_request(request: &HelperChannelRequest) {
        match &request.action {
            HelperChannelAction::Execute { op } => {
                assert!(matches!(op, HelperOp::VerifyBaseline { .. }));
            }
            _ => panic!("expected execute action"),
        }
    }
    let root = TempRoot::new("helper-channel");

    // Policy refusal response.
    let (socket, join, _holder) = serve_once(&root, "refuse", |req| {
        expect_execute_request(req);
        HelperChannelResponse::failure(
            ErrorCode::PolicyHelperOpUnapproved,
            "approval is not approved",
        )
    });
    let client =
        stage_macos::MacHelperClient::new(socket, String::from("stageaccount"), 502, 2_000)
            .with_expected_server_uid(stage_platform::unix::current_uid().unwrap());
    let error = client
        .invoke(&HelperRequest {
            op_id: String::from("op-1"),
            run_id: String::from("run-1"),
            operation: HelperOperation::VerifyBaseline,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperOpUnapproved);
    drop(join.join());

    // Console refusal response.
    let (socket, join, _holder) = serve_once(&root, "console", |req| {
        expect_execute_request(req);
        HelperChannelResponse::failure(
            ErrorCode::PolicyConsoleUserTarget,
            "refusing to touch the console user",
        )
    });
    let client =
        stage_macos::MacHelperClient::new(socket, String::from("stageaccount"), 502, 2_000)
            .with_expected_server_uid(stage_platform::unix::current_uid().unwrap());
    let error = client
        .invoke(&HelperRequest {
            op_id: String::from("op-2"),
            run_id: String::from("run-2"),
            operation: HelperOperation::VerifyBaseline,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);
    drop(join.join());

    // Successful receipt with matching signed typed operation digest.
    let op = HelperOp::VerifyBaseline {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let digest = helper_op_binding_digest(&op).expect("digest");
    let (socket, join, _holder) = serve_once(&root, "ok", move |req| {
        expect_execute_request(req);
        HelperChannelResponse {
            ok: true,
            summary: Some(String::from("baseline verified")),
            receipt: Some(HelperReceipt {
                op_kind: String::from("verify-baseline"),
                op_digest: digest.clone(),
                executed: true,
                verified: true,
                detail: String::from("baseline verified"),
                outputs: vec![],
                completed_at_unix: 10,
            }),
            ..HelperChannelResponse::default()
        }
    });
    let client =
        stage_macos::MacHelperClient::new(socket, String::from("stageaccount"), 502, 2_000)
            .with_expected_server_uid(stage_platform::unix::current_uid().unwrap());
    let result = client
        .invoke(&HelperRequest {
            op_id: String::from("op-3"),
            run_id: String::from("run-3"),
            operation: HelperOperation::VerifyBaseline,
        })
        .unwrap();
    assert!(result.ok);
    assert_eq!(result.detail, "baseline verified");
    drop(join.join());

    // Tampered receipt digest fails closed.
    let (socket, join, _holder) = serve_once(&root, "tamper", |req| {
        expect_execute_request(req);
        HelperChannelResponse {
            ok: true,
            summary: Some(String::from("baseline verified")),
            receipt: Some(HelperReceipt {
                op_kind: String::from("verify-baseline"),
                op_digest: String::from("bad-digest"),
                executed: true,
                verified: true,
                detail: String::from("baseline verified"),
                outputs: vec![],
                completed_at_unix: 10,
            }),
            ..HelperChannelResponse::default()
        }
    });
    let client =
        stage_macos::MacHelperClient::new(socket, String::from("stageaccount"), 502, 2_000)
            .with_expected_server_uid(stage_platform::unix::current_uid().unwrap());
    let error = client
        .invoke(&HelperRequest {
            op_id: String::from("op-4"),
            run_id: String::from("run-4"),
            operation: HelperOperation::VerifyBaseline,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::HarnessInvariantViolation);
    drop(join.join());

    // Timeout maps to timeout.operation without a wall-clock sleep.
    let socket = root.join("h-timeout.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let join = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        assert!(done_rx.recv().is_ok());
        drop(stream);
    });
    let client = stage_macos::MacHelperClient::new(socket, String::from("stageaccount"), 502, 100)
        .with_expected_server_uid(stage_platform::unix::current_uid().unwrap());
    let error = client
        .invoke(&HelperRequest {
            op_id: String::from("op-5"),
            run_id: String::from("run-5"),
            operation: HelperOperation::VerifyBaseline,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::TimeoutOperation);
    assert!(done_tx.send(()).is_ok());
    drop(join.join());
}

#[test]
fn system_runner_times_out_and_reaps_child_process() {
    let root = TempRoot::new("timeout");
    let script = root.join("slow-helper");
    let pid_file = root.join("pid");
    let mut body = String::from("#!/bin/sh\necho $$ > '");
    body.push_str(&pid_file.display().to_string());
    body.push_str("'\nexec sleep 30\n");
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(stage_engine::platform::SystemClock);
    let runner = SystemProcessRunner::new(clock);
    let argv = vec![script.to_string_lossy().into_owned()];
    let error = runner.run(&argv, 250).unwrap_err();
    assert_eq!(error.code, ErrorCode::TimeoutOperation);
    let pid: u32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let alive = std::process::Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(
        !alive,
        "timed-out helper child {pid} must be killed and reaped"
    );
}

#[test]
fn macos_platform_builds_real_observation_bundle_from_probe_source() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let root = TempRoot::new("platform");
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let probe = Arc::new(CommandProbeSource::new(runner.clone(), clock.clone(), true));
    let mut config =
        MacHostConfig::new("stageaccount", 502, root.join("secret"), "127.0.0.1", port);
    config.panel_probe = Some(vec![String::from("/path/to/panelprobe")]);
    config.viewerd_bin = root.join("stage-viewerd");
    let roots = EngineRoots::under(&root);
    let platform = MacPlatform::new(config, roots, clock, runner, probe).unwrap();
    let observation = platform.observation();
    assert_eq!(observation.mode, ModeId::Twin);
    assert!(observation.available);
    assert_eq!(observation.display.refresh_hz, Some(120));
    assert_eq!(observation.display.safe_area_top_pt, Some(38));
    let bundle = platform.bundle();
    assert_eq!(bundle.info.backend().kind, "macos");
    assert_eq!(bundle.observation_policy(), ObservationPolicy::Real);
    assert_eq!(
        bundle.info.host_facts().sip_posture.source(),
        Some(ObservationSource::HostProbe)
    );
    let snapshot = stage_macos::probe_summary(&platform, SipPosture::Full, Some(501));
    assert_eq!(snapshot["backend"]["kind"], "macos");
    assert_eq!(
        snapshot["capabilities"]["physical-panel"]["fidelity"],
        "emulated"
    );
}

#[test]
fn local_v2_config_without_mac_builds_and_redacts_observed_identities() {
    let root = TempRoot::new("local-v2-config");
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let probe = Arc::new(CommandProbeSource::new(runner.clone(), clock.clone(), true));
    let config = stage_core::Config {
        mac: stage_core::config::Mac::default(),
        local: stage_core::config::Local::default(),
        stage: stage_core::config::Stage {
            name: String::from("demo"),
            account: String::from("stageaccount"),
            uid: 502,
            secret_file: root.join("secret").to_string_lossy().into_owned(),
            shared: String::from("/Users/Shared/stage"),
            evidence: root.join("evidence").to_string_lossy().into_owned(),
            idle_down_minutes: None,
            helper_bin: None,
            viewerd_bin: None,
            panel_probe: Some(vec![String::from("/path/to/panelprobe")]),
            golden_home_tag: None,
            profile_hash: None,
            prelogin_disable_labels: Vec::new(),
            viewer_grace_ms: None,
            install_layout: None,
        },
        shadow: stage_core::config::ShadowConfig::default(),
    };
    config
        .validate()
        .expect("local-v2 config validates without [mac]");
    let host = MacHostConfig::from_config(&config);
    assert_eq!(host.rfb_host, "127.0.0.1");
    assert_eq!(host.rfb_port, 5900);
    host.validate().expect("local host config validates");
    let platform = MacPlatform::build(
        host,
        EngineRoots::under(&root),
        clock,
        runner,
        probe,
        Arc::new(stage_macos::SystemViewerSpawner),
    )
    .expect("local-v2 MacPlatform::build succeeds without [mac]");
    assert_eq!(
        platform
            .console_identity()
            .map(|identity| identity.account.as_str()),
        Some("consoleowner")
    );
    let identities = platform
        .bundle()
        .info
        .observed_identities()
        .expect("observed identities");
    assert_eq!(identities.console_account(), "consoleowner");
    assert_eq!(identities.stage_account(), "stageaccount");
    let console_home = format!("/{}/{}", "Users", "consoleowner");
    let stage_home = format!("/{}/{}", "Users", "stageaccount");
    let redactor = stage_core::redact::Redactor::for_observed_identities(&identities, Vec::new())
        .expect("redactor")
        .with_known_secrets(&[String::from("configured-secret")]);
    let scrubbed = redactor.scrub_value(&serde_json::json!({
        "console": format!("consoleowner {console_home}/Library/out"),
        "stage": format!("stageaccount {stage_home}/out"),
        "secret": "token=configured-secret",
    }));
    let text = serde_json::to_string(&scrubbed).unwrap();
    for forbidden in [
        String::from("consoleowner"),
        String::from("stageaccount"),
        console_home,
        stage_home,
        String::from("configured-secret"),
    ] {
        assert!(!text.contains(&forbidden), "leaked {forbidden}: {text}");
    }
    assert!(text.contains("<USER>"));
    assert!(text.contains("<HOME>"));
    assert!(text.contains("<REDACTED>"));

    // Local typed section ignores the legacy [mac] endpoint/console fields completely.
    let mut ignored_mac = config.clone();
    ignored_mac.mac = stage_core::config::Mac {
        ssh_host: None,
        vnc_host: String::from("192.0.2.10"),
        vnc_port: 5999,
        console_user: String::from("legacy-console"),
        lab_dir: String::from("dev/stage-lab"),
    };
    ignored_mac.local = stage_core::config::Local {
        rfb_host: String::from("::1"),
        rfb_port: 5901,
    };
    ignored_mac.validate().expect("local override validates");
    let host = MacHostConfig::from_config(&ignored_mac);
    assert_eq!(host.rfb_host, "::1");
    assert_eq!(host.rfb_port, 5901);
}

#[test]
fn host_config_refuses_non_loopback_endpoint_and_uid_floor() {
    let root = TempRoot::new("config");
    let config = MacHostConfig::new("stageaccount", 502, root.join("secret"), "192.0.2.7", 5901);
    assert_eq!(
        config.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let config = MacHostConfig::new("stageaccount", 501, root.join("secret"), "127.0.0.1", 5901);
    assert_eq!(
        config.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
}

#[test]
fn console_probe_requires_read_only_observation_and_rejects_inconsistency() {
    let runner = fixture_runner(PANEL_JSON, "502", "501");
    let observed = stage_macos::probe_console_identity(&runner).unwrap();
    assert_eq!(observed.account, "consoleowner");
    assert_eq!(observed.uid, 501);

    let missing = FakeRunner::new();
    let error = stage_macos::probe_console_identity(&missing).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);

    let inconsistent = FakeRunner::new()
        .on_owned(
            &stage_macos::console_sessions_probe_argv(),
            CommandOutput::succeed(ioreg_sessions(&[("consoleowner", 501, true)])),
        )
        .on(
            &["/usr/bin/id", "-un", "501"],
            CommandOutput::succeed("consoleowner\n"),
        )
        .on(
            &["/usr/bin/id", "-u", "consoleowner"],
            CommandOutput::succeed("777\n"),
        );
    let error = stage_macos::probe_console_identity(&inconsistent).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);
}

#[test]
fn backend_refuses_mutating_account_ops_without_observed_or_distinct_console() {
    use stage_engine::platform::AccountProvider;

    let root = TempRoot::new("console-refusal");
    let clock = Arc::new(TestClock::new(1_000));
    let roots = EngineRoots::under(&root);
    let runner_no_console: Arc<dyn ProcessRunner> = Arc::new(FakeRunner::new());
    let probe = Arc::new(CommandProbeSource::new(
        runner_no_console.clone(),
        clock.clone(),
        true,
    ));
    let config = MacHostConfig::new("stageaccount", 502, root.join("secret"), "127.0.0.1", 5901);
    let platform = MacPlatform::new(
        config,
        roots.clone(),
        clock.clone(),
        runner_no_console,
        probe,
    )
    .unwrap();
    assert!(platform.console_identity().is_none());
    let ctx = stage_engine::platform::OpContext::new(
        "op-1",
        "run-1",
        "demo",
        ModeId::Twin,
        roots.run_root("run-1").unwrap(),
    );
    let error = platform.account().verify_account(&ctx).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);

    let runner_target: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let probe = Arc::new(CommandProbeSource::new(
        runner_target.clone(),
        clock.clone(),
        true,
    ));
    let config = MacHostConfig::new("consoleowner", 502, root.join("secret"), "127.0.0.1", 5901);
    let platform = MacPlatform::new(config, roots, clock, runner_target, probe).unwrap();
    let error = platform.account().verify_account(&ctx).unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget);

    let admin_runner = FakeRunner::new()
        .on(
            &["/usr/bin/id", "-u", "stageaccount"],
            CommandOutput::succeed("502\n"),
        )
        .on(
            &["/usr/bin/id", "-un", "502"],
            CommandOutput::succeed("stageaccount\n"),
        )
        .on(
            &["/usr/bin/id", "-Gn", "stageaccount"],
            CommandOutput::succeed("staff admin\n"),
        );
    let console = ConsoleIdentity {
        account: String::from("consoleowner"),
        uid: 501,
    };
    let error =
        stage_macos::observe_stage_account(&admin_runner, "stageaccount", 502, Some(&console))
            .unwrap_err();
    assert_eq!(error.code, ErrorCode::PolicyHelperOpUnapproved);
}

struct LogoutRunner {
    inner: FakeRunner,
    logged_out: Arc<std::sync::atomic::AtomicBool>,
    calls: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
}

impl ProcessRunner for LogoutRunner {
    #[cfg(test)]
    fn run(&self, argv: &[String], timeout_ms: u64) -> Result<CommandOutput, StageError> {
        self.calls.lock().unwrap().push(argv.to_vec());
        if argv.first().map(String::as_str) == Some("/bin/ps") {
            if self.logged_out.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(CommandOutput::succeed(
                    "501 Mon Dec 23 10:00:00 2026 /sbin/launchd\n",
                ));
            }
            return Ok(CommandOutput::succeed(
                "502 Mon Dec 23 10:00:00 2026 /System/Library/CoreServices/loginwindow\n",
            ));
        }
        self.inner.run(argv, timeout_ms)
    }
}

#[test]
fn stage_logout_uses_scoped_helper_channel_and_never_osascript() {
    use stage_core::helper::{
        helper_op_binding_digest, HelperChannelAction, HelperChannelResponse, HelperOp,
        HelperReceipt,
    };
    use stage_engine::platform::{OpContext, SessionBinding, SessionProvider};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    let root = TempRoot::new("logout");
    let clock = Arc::new(TestClock::new(1_000));
    let roots = EngineRoots::under(&root);
    let inner = fixture_runner(PANEL_JSON, "502", "501");
    let logged_out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let runner: Arc<dyn ProcessRunner> = Arc::new(LogoutRunner {
        inner,
        logged_out: logged_out.clone(),
        calls: calls.clone(),
    });
    let probe = Arc::new(CommandProbeSource::new(runner.clone(), clock.clone(), true));
    let socket = root.join("h.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let expected_op = HelperOp::LogoutStageSession {
        account: String::from("stageaccount"),
        uid: 502,
    };
    let logged_out_channel = logged_out.clone();
    let channel = std::thread::spawn(move || {
        let mut stream = accept_with_read_timeout(&listener);
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        let request: stage_core::helper::HelperChannelRequest =
            serde_json::from_str(line.trim()).unwrap();
        let response = match &request.action {
            HelperChannelAction::Execute { op, .. } => HelperChannelResponse {
                ok: true,
                summary: Some(String::from("logged out stage session")),
                receipt: Some(HelperReceipt {
                    op_kind: String::from("logout-stage-session"),
                    op_digest: helper_op_binding_digest(op).expect("digest"),
                    executed: true,
                    verified: true,
                    detail: String::from("logged out stage session"),
                    outputs: vec![],
                    completed_at_unix: 1001,
                }),
                ..HelperChannelResponse::default()
            },
            _ => HelperChannelResponse::failure(
                ErrorCode::PolicyHelperOpUnapproved,
                "unexpected channel action",
            ),
        };
        // The fake session ends when the op executes, before the reply is visible: the
        // client's post-logout probe can then never observe the old session on a slow host.
        logged_out_channel.store(true, std::sync::atomic::Ordering::SeqCst);
        stream
            .write_all(serde_json::to_string(&response).unwrap().as_bytes())
            .unwrap();
        stream.write_all(b"\n").unwrap();
        stream.flush().unwrap();
        request
    });
    let mut config =
        MacHostConfig::new("stageaccount", 502, root.join("secret"), "127.0.0.1", 5901);
    config.helper_socket = socket;
    config.helper_expected_server_uid = stage_platform::unix::current_uid().unwrap();
    let platform = MacPlatform::new(config, roots.clone(), clock, runner, probe).unwrap();
    let ctx = OpContext::new(
        "op-1",
        "run-1",
        "demo",
        ModeId::Twin,
        roots.run_root("run-1").unwrap(),
    );
    let session = SessionBinding {
        session_id: String::from("session-1"),
        login_epoch: 1,
    };
    platform
        .session()
        .logout(&ctx, &session)
        .expect("logout must succeed through the helper channel");
    let request = channel.join().unwrap();
    match request.action {
        HelperChannelAction::Execute { op } => {
            assert_eq!(op, expected_op);
        }
        other => panic!("expected logout execute action, got {other:?}"),
    }
    assert!(logged_out.load(std::sync::atomic::Ordering::SeqCst));
    for argv in calls.lock().unwrap().iter() {
        let joined = argv.join(" ");
        assert!(
            !joined.contains("osascript"),
            "no osascript allowed: {joined}"
        );
        assert!(
            !joined.to_ascii_lowercase().contains("loginwindow")
                || argv.first().map(String::as_str) == Some("/bin/ps"),
            "no loginwindow control commands allowed: {joined}"
        );
    }
}

#[test]
fn legacy_config_maps_lifecycle_fields_without_environment_selection() {
    let config = stage_core::Config {
        mac: stage_core::config::Mac {
            ssh_host: Some(String::from("labhost")),
            vnc_host: String::from("127.0.0.1"),
            vnc_port: 5900,
            console_user: String::from("consoleuser"),
            lab_dir: String::from("dev/stage-lab"),
        },
        local: stage_core::config::Local::default(),
        stage: stage_core::config::Stage {
            name: String::from("demo"),
            account: String::from("stageaccount"),
            uid: 502,
            secret_file: String::from("~/.secret"),
            shared: String::from("/Users/Shared/stage"),
            evidence: String::from("~/.stage/evidence"),
            idle_down_minutes: None,
            helper_bin: Some(String::from(
                "/Library/PrivilegedHelperTools/io.stage/stage-helper",
            )),
            viewerd_bin: Some(String::from("/opt/stage/stage-viewerd")),
            panel_probe: Some(vec![
                String::from("/opt/stage/panel-probe"),
                String::from("--json"),
            ]),
            golden_home_tag: Some(String::from("golden-1")),
            profile_hash: Some(String::from("profile-1")),
            prelogin_disable_labels: vec![String::from("com.example.prelogin")],
            viewer_grace_ms: Some(1234),
            install_layout: Some(String::from(
                "/Library/PrivilegedHelperTools/io.stage/stage-install.layout.json",
            )),
        },
        shadow: stage_core::config::ShadowConfig::default(),
    };
    let host = MacHostConfig::from_legacy_config(&config);
    assert_eq!(
        host.helper_bin,
        PathBuf::from("/Library/PrivilegedHelperTools/io.stage/stage-helper")
    );
    assert_eq!(host.viewerd_bin, PathBuf::from("/opt/stage/stage-viewerd"));
    assert_eq!(
        host.panel_probe,
        Some(vec![
            String::from("/opt/stage/panel-probe"),
            String::from("--json")
        ])
    );
    assert_eq!(host.golden_home_tag.as_deref(), Some("golden-1"));
    assert_eq!(host.profile_hash.as_deref(), Some("profile-1"));
    assert_eq!(
        host.prelogin_disable_labels,
        vec![String::from("com.example.prelogin")]
    );
    assert_eq!(host.viewer_grace_ms, 1234);
    host.validate().expect("configured host config validates");

    let mut unsafe_path = host.clone();
    unsafe_path.helper_bin = PathBuf::from("relative/helper");
    assert_eq!(
        unsafe_path.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut bad_label = host.clone();
    bad_label.prelogin_disable_labels = vec![String::from("bad label")];
    assert_eq!(
        bad_label.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
    let mut zero_grace = host;
    zero_grace.viewer_grace_ms = 0;
    assert_eq!(
        zero_grace.validate().unwrap_err().code,
        ErrorCode::ConfigUsageInvalid
    );
}

#[test]
fn login_epoch_comes_from_lstart_not_etime_and_windowserver_lines_are_irrelevant() {
    let output = concat!(
        "502 Mon Dec 23 09:59:58 2026 /System/Library/CoreServices/loginwindow\n",
        "502 Mon Dec 23 10:00:00 2026 /System/Library/CoreServices/loginwindow\n",
        "501 Thu Dec 19 08:00:00 2026 /System/Library/CoreServices/loginwindow\n",
        "502 Mon Dec 23 09:00:00 2026 /System/Library/CoreServices/WindowServer\n",
    );
    let probe = stage_macos::parse_ps_sessions(output, 502).expect("valid ps output");
    assert!(probe.present);
    assert_eq!(probe.loginwindow_processes.len(), 2);
    let early =
        chrono::NaiveDateTime::parse_from_str("Dec 23 09:59:58 2026", "%b %e %T %Y").unwrap();
    use chrono::TimeZone as _;
    let early_epoch = chrono::Local
        .from_local_datetime(&early)
        .earliest()
        .unwrap()
        .timestamp() as u64;
    assert_eq!(probe.login_epoch, Some(early_epoch));
    assert_eq!(probe.login_epoch, Some(early_epoch), "stable across calls");
    let window_only = stage_macos::parse_ps_sessions(
        "502 Mon Dec 23 09:00:00 2026 /System/Library/CoreServices/WindowServer\n",
        502,
    )
    .expect("valid window-only ps output");
    assert!(!window_only.present);
    assert_eq!(window_only.login_epoch, None);
}

#[test]
fn macos_tool_parsers_reject_empty_malformed_and_truncated_outputs() {
    for (name, output) in [
        ("empty", ""),
        ("malformed", "not a process line\n"),
        ("truncated", "502 Mon Dec 23 09:59:58\n"),
        ("bad-date", "502 someday 99:99:99 2026 /bin/loginwindow\n"),
    ] {
        assert!(
            stage_macos::parse_ps_sessions(output, 502).is_err(),
            "ps sessions {name} must fail: {output:?}"
        );
    }
    for (name, output) in [
        ("empty", ""),
        ("malformed", "uid pid\n"),
        ("bad-uid", "x 1 /sbin/launchd\n"),
    ] {
        assert!(
            stage_macos::parse_ps_uid_comm(output).is_err(),
            "ps uid/comm {name} must fail: {output:?}"
        );
        assert!(
            stage_macos::parse_ps_processes(output).is_err(),
            "ps uid/pid/args {name} must fail: {output:?}"
        );
    }
    for (name, output) in [
        ("empty", ""),
        ("truncated", "{\"width\":1728"),
        ("malformed", "not json"),
    ] {
        assert!(
            stage_macos::parse_panel_probe(output).is_none(),
            "panel probe {name} must fail closed"
        );
        assert!(
            stage_macos::parse_virtual_display_support(output).is_none(),
            "virtual display {name} must fail closed"
        );
    }
    for (name, output) in [
        ("empty", ""),
        ("truncated", "{\"virtual_display_ready\""),
        ("not-bool", "{\"virtual_display_ready\":\"yes\"}"),
    ] {
        assert!(
            stage_macos::parse_virtual_display_support(output).is_none(),
            "virtual display {name} must fail closed"
        );
    }
    let console = ConsoleIdentity {
        account: String::from("consoleowner"),
        uid: 501,
    };
    for (name, groups) in [("empty", ""), ("malformed", "staff bad/group\n")] {
        let runner = FakeRunner::new()
            .on(
                &["/usr/bin/id", "-u", "stageaccount"],
                CommandOutput::succeed("502\n"),
            )
            .on(
                &["/usr/bin/id", "-un", "502"],
                CommandOutput::succeed("stageaccount\n"),
            )
            .on(
                &["/usr/bin/id", "-Gn", "stageaccount"],
                CommandOutput::succeed(groups),
            );
        assert!(
            stage_macos::observe_stage_account(&runner, "stageaccount", 502, Some(&console))
                .is_err(),
            "id group observation {name} must fail"
        );
    }
    for (name, ioreg_output, account_output) in [
        ("empty-ioreg", String::new(), "consoleowner\n"),
        ("not-a-plist", String::from("not a plist"), "consoleowner\n"),
        (
            "empty-account",
            ioreg_sessions(&[("consoleowner", 501, true)]),
            "\n",
        ),
        (
            "malformed-account",
            ioreg_sessions(&[("consoleowner", 501, true)]),
            "bad/name\n",
        ),
    ] {
        let runner = FakeRunner::new()
            .on_owned(
                &stage_macos::console_sessions_probe_argv(),
                CommandOutput::succeed(ioreg_output),
            )
            .on(
                &["/usr/bin/id", "-un", "501"],
                CommandOutput::succeed(account_output),
            );
        assert!(
            stage_macos::probe_console_identity(&runner).is_err(),
            "console probe {name} must fail"
        );
    }
}

#[test]
fn virtual_display_support_requires_explicit_probe_report_not_os_version() {
    let clock = Arc::new(TestClock::new(1_000));
    let runner: Arc<dyn ProcessRunner> =
        Arc::new(fixture_runner(PANEL_JSON_NO_VIRTUAL_DISPLAY, "502", "501"));
    let source = CommandProbeSource::new(runner, clock.clone(), true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    assert!(
        facts.virtual_display_support.is_unprobed(),
        "macOS version alone must not claim virtual display support"
    );
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    let virtual_display = observation
        .capability(stage_core::mode::CapabilityId::VirtualDisplay)
        .unwrap();
    assert_eq!(virtual_display.status(), CapabilityStatus::Unprobed);

    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let source = CommandProbeSource::new(runner, clock, true);
    let facts = source.probe_facts(&probe_config(502), 1_000);
    assert_eq!(
        facts.virtual_display_support.value(),
        Some(&true),
        "only the configured display probe can report virtual display readiness"
    );
    let observation = stage_core::mode::observe(ModeId::Twin, &facts, ObservationPolicy::Real);
    let virtual_display = observation
        .capability(stage_core::mode::CapabilityId::VirtualDisplay)
        .unwrap();
    assert_eq!(virtual_display.status(), CapabilityStatus::Available);
    assert_eq!(virtual_display.fidelity(), Some(CapabilityFidelity::Native));
}

struct InProcessViewerChild {
    pid: u32,
    done: Arc<std::sync::atomic::AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
    socket: PathBuf,
}

impl stage_macos::viewer::ViewerChild for InProcessViewerChild {
    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> Option<Option<i32>> {
        if self.done.load(Ordering::SeqCst) {
            Some(Some(0))
        } else {
            None
        }
    }

    fn kill(&mut self) {
        if !self.done.load(Ordering::SeqCst) {
            drop(stage_viewerd::ViewerClient::new(&self.socket).shutdown());
        }
        if let Some(join) = self.join.take() {
            drop(join.join());
        }
        self.done.store(true, Ordering::SeqCst);
    }
}

struct FakeViewerTransport {
    alive: Arc<std::sync::atomic::AtomicBool>,
}

impl stage_viewerd::ViewerTransport for FakeViewerTransport {
    fn capture(
        &mut self,
        _timeout_ms: u64,
    ) -> Result<stage_rfb::Frame, stage_viewerd::ViewerTransportError> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err(stage_viewerd::ViewerTransportError::closed(
                "fake viewer transport closed",
            ));
        }
        Ok(stage_rfb::Frame {
            width: 2,
            height: 1,
            rgb: vec![10, 20, 30, 40, 50, 60],
        })
    }

    fn input(
        &mut self,
        _command: &stage_viewerd::InputCommand,
    ) -> Result<u64, stage_viewerd::ViewerTransportError> {
        if !self.alive.load(Ordering::SeqCst) {
            return Err(stage_viewerd::ViewerTransportError::closed(
                "fake viewer transport closed",
            ));
        }
        Ok(1)
    }

    fn size(&self) -> (u32, u32) {
        (2, 1)
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }
}

struct FakeViewerSpawner {
    spawns: Arc<std::sync::atomic::AtomicUsize>,
    fail_start: bool,
}

impl stage_macos::ViewerSpawner for FakeViewerSpawner {
    #[cfg(test)]
    fn spawn(
        &self,
        argv: &[String],
    ) -> Result<Box<dyn stage_macos::viewer::ViewerChild>, StageError> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        let mut socket = PathBuf::new();
        let mut state = PathBuf::new();
        let mut generation = 1u64;
        let mut stage = String::new();
        let mut index = 1;
        while index + 1 < argv.len() {
            let value = argv[index + 1].clone();
            match argv[index].as_str() {
                "--socket" => socket = PathBuf::from(value),
                "--state" => state = PathBuf::from(value),
                "--generation" => generation = value.parse().unwrap(),
                "--stage" => stage = value,
                _ => {}
            }
            index += 2;
        }
        if self.fail_start {
            let child = InProcessViewerChild {
                pid: 424242,
                done: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                join: None,
                socket,
            };
            return Ok(Box::new(child));
        }
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let config = stage_viewerd::ViewerConfig {
            socket_path: socket.clone(),
            metadata_path: state,
            generation,
            stage,
            login_epoch: None,
            capture_timeout_ms: 1_000,
            black_fraction_threshold: 0.001,
            connected_since: 1,
        };
        let running =
            stage_viewerd::ViewerServer::new(config, Box::new(FakeViewerTransport { alive }))
                .start()?;
        let bound_socket = running.socket_path().to_path_buf();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_thread = done.clone();
        let join = std::thread::spawn(move || {
            running.wait();
            done_thread.store(true, Ordering::SeqCst);
        });
        Ok(Box::new(InProcessViewerChild {
            pid: 424242,
            done,
            join: Some(join),
            socket: bound_socket,
        }))
    }
}

#[cfg(test)]
fn viewer_test_platform(
    root: &TempRoot,
    clock: Arc<TestClock>,
    fail_start: bool,
) -> (MacPlatform, Arc<std::sync::atomic::AtomicUsize>) {
    let runner: Arc<dyn ProcessRunner> = Arc::new(fixture_runner(PANEL_JSON, "502", "501"));
    let probe = Arc::new(CommandProbeSource::new(runner.clone(), clock.clone(), true));
    let mut config =
        MacHostConfig::new("stageaccount", 502, root.join("secret"), "127.0.0.1", 5901);
    config.panel_probe = Some(vec![String::from("/path/to/panelprobe")]);
    config.viewerd_bin = root.join("stage-viewerd");
    config.viewer_start_timeout_ms = 1_000;
    let spawns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let spawner = FakeViewerSpawner {
        spawns: spawns.clone(),
        fail_start,
    };
    let platform = MacPlatform::build(
        config,
        EngineRoots::under(root),
        clock,
        runner,
        probe,
        Arc::new(spawner),
    )
    .unwrap();
    (platform, spawns)
}

#[test]
fn helper_client_rejects_oversize_or_truncated_reply_lines_without_unbounded_reads() {
    use stage_core::helper::{HelperChannelAction, HelperChannelRequest};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let root = TempRoot::new("helper-bounded-reply");
    for (name, reply) in [
        (
            "oversize",
            "x".repeat(stage_macos::MAX_HELPER_REPLY_BYTES + 64),
        ),
        ("truncated", String::from("{\"ok\":true")),
    ] {
        let socket = root.join(format!("{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let join = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            // The client stops reading at its limit and closes; with small macOS socket
            // buffers the oversize write then sees EPIPE, which is expected here.
            drop(stream.write_all(reply.as_bytes()));
            drop(stream.flush());
        });
        let request = HelperChannelRequest {
            request_id: String::from("bounded-1"),
            action: HelperChannelAction::Ping,
        };
        let error = stage_macos::send_helper_request_expecting_peer(
            &socket,
            &request,
            2_000,
            stage_platform::unix::current_uid().unwrap(),
        )
        .unwrap_err();
        assert_eq!(
            error.code,
            ErrorCode::HarnessInvariantViolation,
            "{name}: {error:?}"
        );
        join.join().unwrap();
    }
}

#[test]
fn viewer_receipts_gate_capture_and_input_capabilities_before_input() {
    use stage_core::mode::CapabilityStatus;
    use stage_engine::platform::{
        InputRequest, ModeBackend, OpContext, SessionBinding, ViewerDriver,
    };

    let root = TempRoot::new("viewer-receipts");
    let clock = Arc::new(TestClock::new(1_000));
    let (platform, spawns) = viewer_test_platform(&root, clock, false);
    let ctx = OpContext::new(
        "op-viewer",
        "run-viewer",
        "demo",
        ModeId::Twin,
        platform.roots().run_root("run-viewer").unwrap(),
    );
    let session = SessionBinding {
        session_id: String::from("session-1"),
        login_epoch: 1,
    };
    let before = platform.backend().observation();
    assert_eq!(
        before
            .capability(stage_core::mode::CapabilityId::CaptureScreenshot)
            .unwrap()
            .status(),
        CapabilityStatus::Unprobed
    );
    let refused = platform
        .backend()
        .deliver_input(
            &ctx,
            &stage_engine::platform::ViewerBinding {
                generation: 1,
                owner_pid: 1,
                connected_since: 1,
            },
            &InputRequest {
                operation: String::from("input.click"),
                action: serde_json::json!({"x": 1, "y": 2}),
            },
        )
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::CapabilityModeUnavailable);

    let binding = platform.viewer().start(&ctx, &session).unwrap();
    platform.viewer().verify_ready(&ctx, &binding).unwrap();
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let after = platform.backend().observation();
    assert_eq!(
        after
            .capability(stage_core::mode::CapabilityId::CaptureScreenshot)
            .unwrap()
            .status(),
        CapabilityStatus::Available,
        "capture capability transitions from authenticated capture receipt"
    );
    for capability in [
        stage_core::mode::CapabilityId::PointerInput,
        stage_core::mode::CapabilityId::KeyboardInput,
    ] {
        assert_eq!(
            after.capability(capability).unwrap().status(),
            CapabilityStatus::Unprobed,
            "input capability {capability} must stay unprobed until an input is actually delivered"
        );
    }
    let delivery = platform
        .backend()
        .deliver_input(
            &ctx,
            &binding,
            &InputRequest {
                operation: String::from("input.click"),
                action: serde_json::json!({"x": 1, "y": 2}),
            },
        )
        .unwrap();
    assert_eq!(delivery.events, 1);
    assert_eq!(delivery.mechanism, "viewer RFB HID");
    let after_input = platform.backend().observation();
    for capability in [
        stage_core::mode::CapabilityId::PointerInput,
        stage_core::mode::CapabilityId::KeyboardInput,
    ] {
        assert_eq!(
            after_input.capability(capability).unwrap().status(),
            CapabilityStatus::Available,
            "input capability {capability} transitions only after delivered-input receipt"
        );
    }

    // Starting again reattaches to the existing generation instead of spawning a duplicate.
    let again = platform.viewer().start(&ctx, &session).unwrap();
    assert_eq!(again.generation, binding.generation);
    assert_eq!(spawns.load(Ordering::SeqCst), 1);

    platform.viewer().stop(&ctx, &binding).unwrap();
    assert!(platform.viewer().verify_absent(&ctx).unwrap());
    let stopped = platform.backend().observation();
    assert_eq!(
        stopped
            .capability(stage_core::mode::CapabilityId::CaptureScreenshot)
            .unwrap()
            .status(),
        CapabilityStatus::Unprobed
    );
}

#[test]
fn viewer_start_failure_cleans_socket_metadata_and_keeps_capabilities_unprobed() {
    use stage_core::mode::CapabilityStatus;
    use stage_engine::platform::{ModeBackend, OpContext, ViewerDriver};

    let root = TempRoot::new("viewer-start-failure");
    let clock = Arc::new(TestClock::new(1_000));
    let (platform, spawns) = viewer_test_platform(&root, clock, true);
    let ctx = OpContext::new(
        "op-viewer-fail",
        "run-viewer-fail",
        "demo",
        ModeId::Twin,
        platform.roots().run_root("run-viewer-fail").unwrap(),
    );
    let error = platform.viewer().ensure_running(&ctx).unwrap_err();
    assert_eq!(error.code, ErrorCode::ViewerDropped);
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    let socket = platform.viewer().socket_path("demo").unwrap();
    let metadata = platform.viewer().metadata_path("demo").unwrap();
    assert!(
        !socket.exists(),
        "failed viewer start must not leave a socket"
    );
    assert!(
        !metadata.exists(),
        "failed viewer start must not leave metadata"
    );
    assert!(platform.viewer().verify_absent(&ctx).unwrap());
    let after = platform.backend().observation();
    assert_eq!(
        after
            .capability(stage_core::mode::CapabilityId::CaptureScreenshot)
            .unwrap()
            .status(),
        CapabilityStatus::Unprobed
    );
    assert_eq!(
        after
            .capability(stage_core::mode::CapabilityId::PointerInput)
            .unwrap()
            .status(),
        CapabilityStatus::Unprobed
    );
}

#[test]
fn viewer_verify_absent_detects_orphan_viewer_process_without_metadata() {
    use stage_engine::platform::{OpContext, ViewerDriver};

    let root = TempRoot::new("orphan-viewer");
    let clock = Arc::new(TestClock::new(1_000));
    let roots = EngineRoots::under(&root);
    let socket = roots.runtime_root.join("viewers/demo.sock");
    let runner: Arc<dyn ProcessRunner> = Arc::new(
        fixture_runner(PANEL_JSON, "502", "501").on(
            &["/bin/ps", "-axo", "uid=,pid=,args="],
            CommandOutput::succeed(format!(
                "501 4242 /Library/PrivilegedHelperTools/io.stage/stage-viewerd --socket {} --stage demo\n",
                socket.display()
            )),
        ),
    );
    let probe = Arc::new(CommandProbeSource::new(runner.clone(), clock.clone(), true));
    let mut config =
        MacHostConfig::new("stageaccount", 502, root.join("secret"), "127.0.0.1", 5901);
    config.panel_probe = Some(vec![String::from("/path/to/panelprobe")]);
    config.viewerd_bin = root.join("stage-viewerd");
    let spawner = FakeViewerSpawner {
        spawns: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        fail_start: false,
    };
    let platform = MacPlatform::build(
        config,
        roots.clone(),
        clock,
        runner,
        probe,
        Arc::new(spawner),
    )
    .unwrap();
    let ctx = OpContext::new(
        "op-orphan",
        "run-orphan",
        "demo",
        ModeId::Twin,
        roots.run_root("run-orphan").unwrap(),
    );
    assert!(
        !platform.viewer().verify_absent(&ctx).unwrap(),
        "orphan stage-viewerd process must make verify_absent false even without socket/metadata"
    );
}

fn console_runner_for(sessions: &[(&str, u32, bool)]) -> FakeRunner {
    FakeRunner::new()
        .on_owned(
            &stage_macos::console_sessions_probe_argv(),
            CommandOutput::succeed(ioreg_sessions(sessions)),
        )
        .on(
            &["/usr/bin/id", "-un", "501"],
            CommandOutput::succeed("consoleowner\n"),
        )
        .on(
            &["/usr/bin/id", "-u", "consoleowner"],
            CommandOutput::succeed("501\n"),
        )
        .on(
            &["/usr/bin/id", "-un", "502"],
            CommandOutput::succeed("stageaccount\n"),
        )
        .on(
            &["/usr/bin/id", "-u", "stageaccount"],
            CommandOutput::succeed("502\n"),
        )
}

#[test]
fn console_identity_is_the_on_console_session_not_the_dev_console_owner() {
    // Stage logged in through fast user switching: the stage session is the most recent login
    // (so it owns /dev/console) but the owner's session is the one on screen.
    let runner = console_runner_for(&[("stageaccount", 502, false), ("consoleowner", 501, true)]);
    let observed = stage_macos::probe_console_identity(&runner).unwrap();
    assert_eq!(observed.account, "consoleowner");
    assert_eq!(observed.uid, 501);
    // The fake has no `/dev/console` stat response, so consulting it would have failed.
}

#[test]
fn console_identity_is_unobserved_without_exactly_one_on_console_session() {
    let cases: [(&str, String); 6] = [
        (
            "login window",
            ioreg_sessions(&[("stageaccount", 502, false)]),
        ),
        ("no sessions", ioreg_sessions(&[])),
        (
            "two on console",
            ioreg_sessions(&[("consoleowner", 501, true), ("stageaccount", 502, true)]),
        ),
        (
            "missing on-console key",
            ioreg_sessions(&[("consoleowner", 501, true)])
                .replace("kCGSSessionOnConsoleKey", "kCGSSessionOtherKey"),
        ),
        (
            "missing uid key",
            ioreg_sessions(&[("consoleowner", 501, true)])
                .replace("kCGSSessionUserIDKey", "kCGSSessionOtherKey"),
        ),
        (
            "missing IOConsoleUsers",
            ioreg_sessions(&[("consoleowner", 501, true)])
                .replace("IOConsoleUsers", "SomethingElse"),
        ),
    ];
    for (name, ioreg_output) in cases {
        let runner = console_runner_for(&[]).on_owned(
            &stage_macos::console_sessions_probe_argv(),
            CommandOutput::succeed(ioreg_output),
        );
        let error = stage_macos::probe_console_identity(&runner)
            .expect_err(&format!("{name} must be unobserved"));
        assert_eq!(error.code, ErrorCode::PolicyConsoleUserTarget, "{name}");
        assert_eq!(
            error.details["reason"], "console_identity_unobserved",
            "{name}: {error:?}"
        );
    }
}

#[test]
fn host_config_is_loaded_from_the_named_file() -> Result<(), Box<dyn std::error::Error>> {
    let root = TempRoot::new("named-config");
    let path = root.join("named.toml");
    std::fs::write(
        &path,
        format!(
            "[stage]\nname = \"named\"\naccount = \"named-account\"\nuid = 777\nsecret_file = \"/srv/operator/secret\"\nshared = \"{}/Shared/named\"\nevidence = \"/srv/operator/evidence\"\n[mac]\nconsole_user = \"operator\"\n",
            stage_core::helper::MACOS_USERS_ROOT
        ),
    )?;
    let host = MacHostConfig::from_config_path(Some(&path))?;
    assert_eq!(host.account, "named-account");
    assert_eq!(host.uid, 777);
    Ok(())
}
