//! Executable form of the slice-1 entries of the driver adversarial corpus
//! (`docs/plan/areas/driver-contract.md` §9). Test names carry the corpus number.
#[cfg(test)]
mod corpus {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{json, Value};
    use stage_core::error::ErrorCode;
    use stage_core::redact::Redactor;
    use stage_driver::agent::{Agent, AgentConfig};
    use stage_driver::backend::DisplayDescriptor;
    use stage_driver::limits;
    use stage_driver::token::OsEntropy;
    use stage_driver::wire::{parse_frame, FrameFault};
    use stage_test_support::{short_temp_root, ShortTempRoot};
    use stage_testkit::FakeDriverBackend;

    const RUN_ID: &str = "run-1790000000-a1b2c3d4";
    const IO_TIMEOUT: Duration = Duration::from_secs(20);
    const SPLIT_GAP: Duration = Duration::from_millis(10);

    struct Fixture {
        _root: ShortTempRoot,
        run_root: PathBuf,
        driver_dir: PathBuf,
        journal: PathBuf,
        backend: Arc<FakeDriverBackend>,
        agent: Option<Agent>,
    }

    fn euid() -> u32 {
        stage_platform::unix::current_uid().unwrap()
    }

    fn private_dir(path: &Path) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn display() -> DisplayDescriptor {
        DisplayDescriptor {
            reference: String::from("d:1"),
            width_pt: 1280,
            height_pt: 800,
            scale: 2,
            fidelity: String::from("emulated"),
        }
    }

    fn config(run_root: &Path) -> AgentConfig {
        AgentConfig {
            run_id: RUN_ID.to_owned(),
            session_id: String::from("session-test"),
            driver_dir: run_root.join("driver"),
            journal_path: run_root.join("artifacts/driver/journal.ndjson"),
            euid: euid(),
            redactor: Redactor::for_single_user("stage-test", "/tmp/stage-test-home").unwrap(),
            timeouts: stage_driver::limits::Timeouts::v1_defaults(),
            broker: Arc::new(stage_testkit::FakeBroker::ready()),
            run_deadline: std::time::Instant::now() + std::time::Duration::from_secs(3600),
        }
    }

    fn start_fixture() -> Fixture {
        start_with(stage_driver::limits::Timeouts::v1_defaults())
    }

    fn start_with(timeouts: stage_driver::limits::Timeouts) -> Fixture {
        start_cfg(|cfg| cfg.timeouts = timeouts)
    }

    fn start_cfg(adjust: impl FnOnce(&mut AgentConfig)) -> Fixture {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let mut cfg = config(&run_root);
        adjust(&mut cfg);
        let agent = Agent::start(cfg, backend.clone(), &OsEntropy).unwrap();
        Fixture {
            driver_dir: run_root.join("driver"),
            journal: run_root.join("artifacts/driver/journal.ndjson"),
            run_root,
            _root: root,
            backend,
            agent: Some(agent),
        }
    }

    impl Fixture {
        fn token(&self) -> String {
            fs::read_to_string(self.driver_dir.join("token"))
                .unwrap()
                .trim_end()
                .to_owned()
        }

        fn journal_text(&self) -> String {
            fs::read_to_string(&self.journal).unwrap_or_default()
        }

        fn journal_events(&self) -> Vec<Value> {
            self.journal_text()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(agent) = self.agent.take() {
                agent.close().unwrap();
            }
        }
    }

    struct Conn {
        reader: BufReader<UnixStream>,
        writer: UnixStream,
    }

    fn connect(fx: &Fixture) -> Conn {
        connect_to(&fx.driver_dir.join("driver.sock"))
    }

    fn connect_to(sock: &Path) -> Conn {
        connect_to_within(sock, IO_TIMEOUT)
    }

    fn connect_to_within(sock: &Path, io_timeout: Duration) -> Conn {
        let stream = UnixStream::connect(sock).unwrap();
        stream.set_read_timeout(Some(io_timeout)).unwrap();
        stream.set_write_timeout(Some(io_timeout)).unwrap();
        Conn {
            reader: BufReader::new(stream.try_clone().unwrap()),
            writer: stream,
        }
    }

    impl Conn {
        fn send(&mut self, bytes: &[u8]) {
            self.writer.write_all(bytes).unwrap();
        }

        fn send_line(&mut self, value: &Value) {
            let mut text = serde_json::to_string(value).unwrap();
            text.push('\n');
            self.send(text.as_bytes());
        }

        fn frame(&mut self) -> Option<Value> {
            let mut line = String::new();
            let read = self.reader.read_line(&mut line).unwrap();
            (read > 0).then(|| serde_json::from_str(line.trim_end()).unwrap())
        }

        fn expect_closed(&mut self) {
            let mut rest = Vec::new();
            // A close with unread input may surface as a reset instead of a clean EOF.
            match self.reader.read_to_end(&mut rest) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => panic!("connection did not close: {error}"),
            }
            assert!(rest.is_empty(), "unexpected bytes before close: {rest:?}");
        }
    }

    fn hello(token: &str, run_id: &str, min: u64, max: u64) -> Value {
        json!({"v":1,"id":"h","op":"hello","args":{
        "protocol":{"min":min,"max":max},"run_id":run_id,"role":"client","token":token,
        "client":{"name":"corpus","version":"0"}}})
    }

    /// A ready connection whose client I/O only gives up at `AGENT_PROGRESS_BOUND`, for tests
    /// that move megabytes through a held agent and must not depend on CPU speed.
    fn ready_patient(fx: &Fixture) -> Conn {
        let mut conn = connect_to_within(&fx.driver_dir.join("driver.sock"), AGENT_PROGRESS_BOUND);
        conn.send_line(&hello(&fx.token(), RUN_ID, 1, 1));
        let reply = conn.frame().unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
        conn
    }

    fn ready(fx: &Fixture) -> Conn {
        let mut conn = connect(fx);
        conn.send_line(&hello(&fx.token(), RUN_ID, 1, 1));
        let reply = conn.frame().unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
        conn
    }

    fn session_info() -> Value {
        json!({"v":1,"id":"s1","op":"session.info","args":{}})
    }

    fn error_code(frame: &Value) -> &str {
        assert_eq!(frame["ok"], false, "{frame}");
        frame["error"]["code"].as_str().unwrap()
    }

    fn nested(levels: usize) -> String {
        format!("{}{}", "[".repeat(levels), "]".repeat(levels))
    }

    #[test]
    fn corpus_01_oversize_frame_closes_the_connection_and_the_agent_keeps_serving() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let mut writer = conn.writer.try_clone().unwrap();
        let flood = std::thread::spawn(move || {
            // The agent closes after the cap; the tail of the write may fail, which is the point.
            let chunk = vec![b'a'; 64 * 1024];
            let mut sent = 0;
            while sent <= limits::MAX_REQUEST_FRAME_BYTES {
                if writer.write_all(&chunk).is_err() {
                    break;
                }
                sent += chunk.len();
            }
        });
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "request.invalid");
        assert_eq!(reply["id"], Value::Null);
        assert_eq!(reply["error"]["details"]["reason"], "frame_too_large");
        assert_eq!(
            reply["error"]["details"]["limit"],
            limits::MAX_REQUEST_FRAME_BYTES
        );
        flood.join().unwrap();
        let mut again = ready(&fx);
        again.send_line(&session_info());
        assert_eq!(again.frame().unwrap()["ok"], true);
    }

    /// A real-time gap between bytes is the behaviour under test (a frame arriving in slow pieces),
    /// so this waits on a condition nothing signals instead of sleeping.
    fn pause(gap: Duration) {
        let gate = std::sync::Mutex::new(());
        let never = std::sync::Condvar::new();
        let guard = gate.lock().unwrap();
        drop(never.wait_timeout(guard, gap).unwrap());
    }

    #[test]
    fn corpus_02_split_frame_executes_once() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let mut line = serde_json::to_string(&session_info()).unwrap();
        line.push('\n');
        for byte in line.bytes() {
            conn.send(&[byte]);
            pause(SPLIT_GAP);
        }
        assert_eq!(conn.frame().unwrap()["ok"], true);
        assert_eq!(fx.backend.calls(), 1);
    }

    #[test]
    fn corpus_03_partial_frame_at_eof_is_not_executed() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let line = serde_json::to_string(&session_info()).unwrap();
        conn.send(&line.as_bytes()[..line.len() - 1]);
        conn.writer.shutdown(std::net::Shutdown::Write).unwrap();
        conn.expect_closed();
        assert_eq!(fx.backend.calls(), 0);
        assert!(fx
            .journal_events()
            .iter()
            .any(|event| event["event"] == "frame.partial"));
    }

    #[test]
    fn corpus_05_invalid_utf8_and_surrogates_are_rejected() {
        let fx = start_fixture();
        let cases: [(&[u8], &str); 3] = [
            (b"\xC3\x28", "invalid_utf8"),
            (b"\xC0\xAF", "invalid_utf8"),
            (b"\\ud800", "invalid_json"),
        ];
        for (payload, reason) in cases {
            let mut conn = ready(&fx);
            let mut frame = br#"{"v":1,"id":"u","op":"session.info","args":{"x":""#.to_vec();
            frame.extend_from_slice(payload);
            frame.extend_from_slice(b"\"}}\n");
            conn.send(&frame);
            let reply = conn.frame().unwrap();
            assert_eq!(error_code(&reply), "request.invalid");
            assert_eq!(reply["error"]["details"]["reason"], reason);
            conn.expect_closed();
        }
        assert_eq!(fx.backend.calls(), 0);
    }

    #[test]
    fn corpus_06_duplicate_keys_never_execute() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        conn.send(br#"{"v":1,"id":"d","op":"session.info","op":"run.close","args":{}}"#);
        conn.send(b"\n");
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "request.invalid");
        assert_eq!(reply["error"]["details"]["reason"], "duplicate_key");
        conn.expect_closed();
        let token = fx.token();
        let mut anon = connect(&fx);
        let frame = format!(
            r#"{{"v":1,"id":"h","op":"hello","args":{{"protocol":{{"min":1,"max":1}},"run_id":"{RUN_ID}","role":"client","token":"x","token":"{token}"}}}}"#
        );
        anon.send(frame.as_bytes());
        anon.send(b"\n");
        let reply = anon.frame().unwrap();
        assert_eq!(error_code(&reply), "request.invalid");
        assert_eq!(reply["error"]["details"]["reason"], "duplicate_key");
        anon.expect_closed();
        assert_eq!(fx.backend.calls(), 0);
    }

    #[test]
    fn corpus_07_depth_above_the_limit_is_rejected() {
        let too_deep = format!(
            r#"{{"v":1,"id":"d","op":"session.info","args":{{"a":{}}}}}"#,
            nested(limits::MAX_JSON_DEPTH - 1)
        );
        assert_eq!(
            parse_frame(too_deep.as_bytes(), limits::MAX_REQUEST_PARSED_BYTES).unwrap_err(),
            FrameFault::TooDeep
        );
        let at_limit = format!(
            r#"{{"v":1,"id":"d","op":"session.info","args":{{"a":{}}}}}"#,
            nested(limits::MAX_JSON_DEPTH - 2)
        );
        assert!(parse_frame(at_limit.as_bytes(), limits::MAX_REQUEST_PARSED_BYTES).is_ok());
        let fx = start_fixture();
        let mut conn = ready(&fx);
        conn.send(too_deep.as_bytes());
        conn.send(b"\n");
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "request.invalid");
        assert_eq!(reply["error"]["details"]["reason"], "too_deep");
        conn.expect_closed();
    }

    #[test]
    fn corpus_08_unknown_op_and_unknown_arg_keep_the_connection() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        conn.send_line(&json!({"v":1,"id":"u","op":"no.such.op","args":{}}));
        assert_eq!(error_code(&conn.frame().unwrap()), "request.unknown_op");
        conn.send_line(&json!({"v":1,"id":"a","op":"session.info","args":{"bogus":1}}));
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "driver.invalid_argument");
        assert_eq!(reply["error"]["details"]["pointer"], "/args/bogus");
        conn.send_line(&session_info());
        let reply = conn.frame().unwrap();
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["display"]["ref"], "d:1");
        assert_eq!(fx.backend.calls(), 1);
    }

    #[test]
    fn corpus_09_op_before_hello_and_second_hello_are_denied() {
        let fx = start_fixture();
        let mut early = connect(&fx);
        early.send_line(&session_info());
        assert_eq!(error_code(&early.frame().unwrap()), "policy.peer_denied");
        early.expect_closed();
        let mut again = ready(&fx);
        again.send_line(&hello(&fx.token(), RUN_ID, 1, 1));
        assert_eq!(error_code(&again.frame().unwrap()), "policy.peer_denied");
        again.expect_closed();
        assert_eq!(fx.backend.calls(), 0);
    }

    #[test]
    fn corpus_10_protocol_without_overlap_is_unsupported() {
        let fx = start_fixture();
        let mut conn = connect(&fx);
        conn.send_line(&hello(&fx.token(), RUN_ID, 2, 3));
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "driver.protocol_unsupported");
        assert_eq!(
            reply["error"]["details"],
            json!({"agent":{"min":1,"max":1},"client":{"min":2,"max":3}})
        );
        assert_eq!(reply["error"]["class"], "harness_failure");
        assert!(!reply["error"]["remediation"]["summary"]
            .as_str()
            .unwrap()
            .is_empty());
        conn.expect_closed();
    }

    #[test]
    fn corpus_17_wrong_credentials_are_indistinguishable_and_leak_nothing() {
        let fx = start_fixture();
        let good = fx.token();
        let mut flipped = good.clone().into_bytes();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        let flipped = String::from_utf8(flipped).unwrap();
        let cases = [
            (flipped, RUN_ID, "token_value"),
            (good[..63].to_owned(), RUN_ID, "token_format"),
            (good.to_uppercase(), RUN_ID, "token_format"),
            (good.clone(), "run-1790000000-ffffffff", "run_id"),
        ];
        let mut messages = Vec::new();
        let mut outputs = String::new();
        for (token, run_id, _) in &cases {
            let mut conn = connect(&fx);
            conn.send_line(&hello(token, run_id, 1, 1));
            let reply = conn.frame().unwrap();
            assert_eq!(error_code(&reply), "policy.peer_denied");
            messages.push(reply["error"]["message"].as_str().unwrap().to_owned());
            outputs.push_str(&reply.to_string());
            conn.expect_closed();
        }
        assert!(messages.windows(2).all(|pair| pair[0] == pair[1]));
        let checks: Vec<String> = fx
            .journal_events()
            .iter()
            .filter(|event| event["event"] == "auth.denied")
            .map(|event| event["data"]["check"].as_str().unwrap().to_owned())
            .collect();
        let expected: Vec<String> = cases.iter().map(|case| case.2.to_owned()).collect();
        assert_eq!(checks, expected);
        outputs.push_str(&fx.journal_text());
        for (token, _, _) in &cases {
            assert!(!outputs.contains(token.as_str()));
        }
        assert!(!outputs.contains(&good));
    }

    fn craft_driver_dir(root: &Path, name: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::MetadataExt;
        let dir = root.join(name);
        private_dir(&dir);
        // The socket file outlives the dropped listener, which is all the client inspects.
        drop(std::os::unix::net::UnixListener::bind(dir.join("driver.sock")).unwrap());
        let socket = fs::symlink_metadata(dir.join("driver.sock")).unwrap();
        let ready = json!({"schema_version":1,"run_id":RUN_ID,"protocol":{"min":1,"max":1},
            "pid":1,"start_identity":"linux:test:1","euid":euid(),"socket":{"dev":socket.dev(),"ino":socket.ino()}});
        fs::write(dir.join("ready.json"), ready.to_string()).unwrap();
        fs::set_permissions(dir.join("ready.json"), fs::Permissions::from_mode(0o600)).unwrap();
        (dir.join("driver.sock"), dir.join("token"))
    }

    fn token_text() -> String {
        format!("{}\n", "ab".repeat(32))
    }

    fn write_token(path: &Path, text: &str, mode: u32) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn denied(sock: &Path, token: &Path) -> bool {
        match stage_driver::client::read_credentials(sock, token, euid()) {
            Ok(_) => false,
            Err(error) => error.code == ErrorCode::PolicyPeerDenied,
        }
    }

    #[test]
    fn corpus_19_unsafe_token_files_are_refused_before_connecting() {
        let root = short_temp_root().unwrap();
        let (sock, token) = craft_driver_dir(root.path(), "ok");
        write_token(&token, &token_text(), 0o600);
        let credentials = match stage_driver::client::read_credentials(&sock, &token, euid()) {
            Ok(credentials) => credentials,
            Err(error) => panic!("valid credentials were refused: {}", error.message),
        };
        assert_eq!(credentials.run_id, RUN_ID);
        for (name, mode) in [("m0640", 0o640), ("m0604", 0o604)] {
            let (sock, token) = craft_driver_dir(root.path(), name);
            write_token(&token, &token_text(), mode);
            assert!(denied(&sock, &token), "{name}");
        }
        let (sock, token) = craft_driver_dir(root.path(), "hardlink");
        write_token(&token, &token_text(), 0o600);
        fs::hard_link(&token, token.with_file_name("alias")).unwrap();
        assert!(denied(&sock, &token));
        let (sock, token) = craft_driver_dir(root.path(), "symlink");
        write_token(&token.with_file_name("real"), &token_text(), 0o600);
        symlink("real", &token).unwrap();
        assert!(denied(&sock, &token));
        let (sock, token) = craft_driver_dir(root.path(), "fifo");
        nix::unistd::mkfifo(&token, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        assert!(denied(&sock, &token));
        let (sock, token) = craft_driver_dir(root.path(), "long");
        write_token(&token, &format!("{}\r\n", "ab".repeat(32)), 0o600);
        assert_eq!(fs::metadata(&token).unwrap().len(), 66);
        assert!(denied(&sock, &token));
        let foreign = stage_platform::unix::SecretFileMeta {
            is_file: true,
            uid: euid() + 1,
            mode: 0o600,
            nlink: 1,
        };
        assert!(stage_platform::unix::check_private_secret_meta(&foreign, euid(), true).is_err());
    }

    #[test]
    fn corpus_20_symlinked_driver_dir_is_refused() {
        let fx = start_fixture();
        let link = fx.run_root.join("driver-link");
        symlink(&fx.driver_dir, &link).unwrap();
        assert!(denied(&link.join("driver.sock"), &link.join("token")));
        let (sock, _) = craft_driver_dir(&fx.run_root, "other");
        assert!(denied(&sock, &fx.driver_dir.join("token")));
    }

    #[test]
    fn corpus_21_existing_driver_dir_is_a_conflict_and_is_left_alone() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        private_dir(&run_root.join("driver"));
        fs::write(run_root.join("driver/planted"), "keep").unwrap();
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let error = match Agent::start(config(&run_root), backend, &OsEntropy) {
            Ok(_) => panic!("agent started over an existing driver dir"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::DriverConflict);
        let mut entries: Vec<_> = fs::read_dir(run_root.join("driver"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(entries, vec![std::ffi::OsString::from("planted")]);
        assert_eq!(
            fs::read_to_string(run_root.join("driver/planted")).unwrap(),
            "keep"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    struct ExecFixture {
        root: ShortTempRoot,
        workspace: PathBuf,
    }

    fn exec_fixture() -> ExecFixture {
        let root = short_temp_root().unwrap();
        let workspace = root.path().join("workspace");
        private_dir(&workspace);
        ExecFixture { root, workspace }
    }

    impl ExecFixture {
        fn script(&self, name: &str, body: &str) -> PathBuf {
            let path = self.workspace.join(name);
            fs::write(&path, body).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        fn run(&self, path: &Path, args: &[&[u8]]) -> (std::process::Output, u32) {
            self.run_env(path, args, &[])
        }

        fn run_env(
            &self,
            path: &Path,
            args: &[&[u8]],
            extra_env: &[(&str, &str)],
        ) -> (std::process::Output, u32) {
            let mut argv = vec![hex(path.as_os_str().as_encoded_bytes())];
            argv.extend(args.iter().map(|arg| hex(arg)));
            let pid_file = self.root.path().join("pid");
            let mut env = json!({"OUT":self.workspace.join("out.bin"),"PATH":"/usr/bin:/bin"});
            for (key, value) in extra_env {
                env[*key] = json!(value);
            }
            let spec = json!({"schema_version":1,"path":path,"argv_hex":argv,
            "cwd":self.workspace,"workspace":self.workspace,
            "env":env,"pid_file":pid_file});
            let spec_path = self.root.path().join("spec.json");
            fs::write(&spec_path, spec.to_string()).unwrap();
            let child = std::process::Command::new(env!("CARGO_BIN_EXE_stage-driver"))
                .arg("exec-spec")
                .arg(&spec_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let child_pid = child.id();
            (child.wait_with_output().unwrap(), child_pid)
        }

        fn stderr_code(output: &std::process::Output) -> String {
            let error: Value = serde_json::from_slice(&output.stderr).unwrap();
            error["code"].as_str().unwrap().to_owned()
        }
    }

    #[test]
    fn corpus_32_argv_reaches_the_script_byte_exact() {
        let fx = exec_fixture();
        let marker = fx.workspace.join("MARK");
        let script = fx.script(
            "args.sh",
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\"; done > \"$OUT\"\n",
        );
        let marker_text = marker.display().to_string();
        let inject = ["$(touch ", marker_text.as_str(), ")"].concat();
        let backtick = ["`touch ", marker_text.as_str(), "`"].concat();
        let args: Vec<&[u8]> = vec![
            inject.as_bytes(),
            b";",
            b"|",
            backtick.as_bytes(),
            b"*",
            b"a\nb",
            b"'",
            b"\"",
            b"",
            b"\xff\xfe",
        ];
        let (output, child_pid) = fx.run(&script, &args);
        assert!(output.status.success(), "{:?}", output);
        let mut expected = Vec::new();
        for arg in &args {
            expected.extend_from_slice(arg);
            expected.push(0);
        }
        assert_eq!(fs::read(fx.workspace.join("out.bin")).unwrap(), expected);
        assert!(!marker.exists());
        assert_eq!(
            fs::read_to_string(fx.root.path().join("pid"))
                .unwrap()
                .trim(),
            child_pid.to_string()
        );
    }

    #[test]
    fn corpus_33_paths_outside_the_workspace_are_refused_at_run_time() {
        let fx = exec_fixture();
        let outside = fx.root.path().join("outside.sh");
        fs::write(&outside, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
        let dotdot = fx.workspace.join("../outside.sh");
        let link = fx.workspace.join("sh");
        symlink("/bin/sh", &link).unwrap();
        for path in [dotdot, PathBuf::from("/bin/sh"), link] {
            let (output, _) = fx.run(&path, &[]);
            assert_eq!(
                ExecFixture::stderr_code(&output),
                "policy.guard_refused",
                "{}",
                path.display()
            );
            assert_eq!(output.status.code(), Some(97));
        }
    }

    #[test]
    fn corpus_33_shebang_runs_and_shebangless_text_is_never_given_to_a_shell() {
        let fx = exec_fixture();
        let ok = fx.script("ok.sh", "#!/bin/sh\nprintf ran > \"$OUT\"\n");
        let (output, _) = fx.run(&ok, &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            fs::read_to_string(fx.workspace.join("out.bin")).unwrap(),
            "ran"
        );
        let marker = fx.workspace.join("MARK");
        let bare = fx.script("bare", "echo not-run > MARK\n");
        let (output, _) = fx.run(&bare, &[]);
        assert_eq!(ExecFixture::stderr_code(&output), "test.adapter_failed");
        assert_eq!(output.status.code(), Some(5));
        assert!(!marker.exists());
    }

    #[test]
    fn corpus_33_test_paths_outside_the_workspace_are_refused_at_plan_time() {
        for run in ["../x", "/bin/sh", "./tests/../../x"] {
            let root = short_temp_root().unwrap();
            fs::write(
                root.path().join("Stagefile.yaml"),
                format!(
                "version: 1\nname: escape\ntests:\n  - name: t\n    run: {run}\n    timeout: 5s\n"
            ),
            )
            .unwrap();
            let discovered =
                stage_project::discover(Some(&root.path().join("Stagefile.yaml")), root.path())
                    .unwrap();
            let refused = match stage_project::load_discovered(discovered) {
                Ok(_) => false,
                Err(error) => error
                    .errors
                    .iter()
                    .any(|error| error.code == ErrorCode::ConfigManifestPathEscape),
            };
            assert!(refused, "{run} was not refused at plan time");
        }
    }

    #[test]
    fn followup_02_client_refuses_a_socket_that_is_not_the_one_the_agent_bound() {
        let fx = start_fixture();
        let sock = fx.driver_dir.join("driver.sock");
        fs::remove_file(&sock).unwrap();
        let _impostor = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(denied(&sock, &fx.driver_dir.join("token")));
    }

    #[test]
    fn followup_04_exec_spec_is_read_nofollow_and_size_capped() {
        let fx = exec_fixture();
        let ok = fx.script("ok.sh", "#!/bin/sh\nexit 0\n");
        let (output, _) = fx.run(&ok, &[]);
        assert!(output.status.success());
        let real = fx.root.path().join("spec.json");
        let link = fx.root.path().join("link.json");
        symlink(&real, &link).unwrap();
        let run_spec = |spec: &Path| {
            std::process::Command::new(env!("CARGO_BIN_EXE_stage-driver"))
                .arg("exec-spec")
                .arg(spec)
                .output()
                .unwrap()
        };
        let output = run_spec(&link);
        assert_eq!(ExecFixture::stderr_code(&output), "driver.invalid_argument");
        let big = fx.root.path().join("big.json");
        let padding =
            vec![b' '; usize::try_from(stage_driver::exec_spec::MAX_SPEC_BYTES).unwrap() + 1];
        fs::write(&big, padding).unwrap();
        let output = run_spec(&big);
        let error: Value = serde_json::from_slice(&output.stderr).unwrap();
        assert!(error["message"].as_str().unwrap().contains("exceeds"));
    }

    #[test]
    fn followup_06_exec_spec_refuses_token_values_and_reserved_driver_keys() {
        let fx = exec_fixture();
        let ok = fx.script("ok.sh", "#!/bin/sh\nexit 0\n");
        let token_file = fx.root.path().join("token");
        write_token(&token_file, &token_text(), 0o600);
        let token_path = token_file.to_str().unwrap();
        let token = "ab".repeat(32);
        let leak = fx.run_env(
            &ok,
            &[],
            &[
                ("STAGE_DRIVER_TOKEN_FILE", token_path),
                ("LEAK", token.as_str()),
            ],
        );
        assert_eq!(ExecFixture::stderr_code(&leak.0), "policy.guard_refused");
        let reserved = fx.run_env(&ok, &[], &[("STAGE_DRIVER_EVIL", "1")]);
        assert_eq!(
            ExecFixture::stderr_code(&reserved.0),
            "policy.guard_refused"
        );
        let allowed = fx.run_env(
            &ok,
            &[],
            &[
                ("STAGE_DRIVER", "/x"),
                ("STAGE_DRIVER_SOCK", "/y"),
                ("STAGE_DRIVER_TOKEN_FILE", token_path),
            ],
        );
        assert!(allowed.0.status.success(), "{:?}", allowed.0);
    }

    #[test]
    fn followup_07_a_failed_journal_taints_the_session() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        fs::write(run_root.join("blocker"), "file").unwrap();
        let mut cfg = config(&run_root);
        cfg.journal_path = run_root.join("blocker/journal.ndjson");
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let agent = Agent::start(cfg, backend, &OsEntropy).unwrap();
        for _ in 0..2 {
            // The journal fails at `conn.open`, so the agent speaks first and closes; the client
            // sends nothing (a late write would race the close).
            let mut conn = connect_to(&run_root.join("driver/driver.sock"));
            let reply = conn.frame().unwrap();
            assert_eq!(error_code(&reply), "session.tainted");
        }
        agent.close().unwrap();
    }

    #[test]
    fn followup_08_a_negotiated_protocol_outside_the_offer_is_refused() {
        assert_eq!(stage_driver::client::accept_protocol(1, (1, 1)).unwrap(), 1);
        assert!(stage_driver::client::accept_protocol(7, (1, 1)).is_err());
        assert!(stage_driver::client::accept_protocol(0, (1, 3)).is_err());
    }

    fn cred(uid: u32, pid: Option<u32>) -> stage_platform::unix::PeerCred {
        stage_platform::unix::PeerCred { uid, pid }
    }

    #[test]
    fn corpus_23_peer_authorization_uses_synthetic_credentials() {
        use stage_driver::peer::{authorize_client, verify_server};
        assert_eq!(authorize_client(&cred(7, Some(42)), 7), Ok(42));
        assert!(authorize_client(&cred(8, Some(42)), 7).is_err());
        assert!(authorize_client(&cred(7, None), 7).is_err());
        let ok = |c: &stage_platform::unix::PeerCred, pid, ident: &str, actual: Option<&str>| {
            verify_server(c, 7, pid, ident, actual)
        };
        assert!(ok(&cred(7, Some(42)), 42, "id", Some("id")).is_ok());
        assert!(ok(&cred(8, Some(42)), 42, "id", Some("id")).is_err());
        assert!(ok(&cred(7, Some(43)), 42, "id", Some("id")).is_err());
        assert!(ok(&cred(7, None), 42, "id", Some("id")).is_err());
        assert!(ok(&cred(7, Some(42)), 42, "id", Some("other")).is_err());
        assert!(ok(&cred(7, Some(42)), 42, "id", None).is_err());
    }

    fn forge_ready(fx: &Fixture, pid: u32, identity: &str) {
        let path = fx.driver_dir.join("ready.json");
        let mut ready: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        ready["pid"] = json!(pid);
        ready["start_identity"] = json!(identity);
        stage_platform::store::write_atomic_private(&path, ready.to_string().as_bytes(), 0o600)
            .unwrap();
    }

    fn connects(fx: &Fixture) -> bool {
        stage_driver::client::Client::connect(
            &fx.driver_dir.join("driver.sock"),
            &fx.driver_dir.join("token"),
        )
        .is_ok()
    }

    #[test]
    fn corpus_22_a_server_that_is_not_the_recorded_process_gets_no_token() {
        let fx = start_fixture();
        assert!(connects(&fx), "the genuine agent must still be accepted");
        let sleeper = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let mut sleeper = KillOnDrop(sleeper);
        let other = sleeper.0.id();
        let other_identity = stage_platform::process::ProcessIdentity::of(other).unwrap();
        // The listener belongs to this process, ready.json names another pid.
        forge_ready(&fx, other, other_identity.as_str());
        assert!(!connects(&fx));
        // Right pid, wrong start identity (a reused pid).
        forge_ready(&fx, std::process::id(), "linux:forged:1");
        assert!(!connects(&fx));
        sleeper.0.kill().unwrap();
        sleeper.0.wait().unwrap();
    }

    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            drop(self.0.kill());
        }
    }

    #[test]
    fn corpus_22_an_impostor_listener_reads_no_token_bytes() {
        let fx = start_fixture();
        let sock = fx.driver_dir.join("driver.sock");
        fs::remove_file(&sock).unwrap();
        let impostor = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert!(!connects(&fx));
        // The identity check refuses before connecting, so nothing was ever accepted.
        impostor.set_nonblocking(true).unwrap();
        assert!(impostor.accept().is_err());
    }

    #[test]
    fn corpus_29_unknown_process_identity_never_matches() {
        use stage_platform::process::identity_matches;
        assert!(!identity_matches(None, None));
        assert!(!identity_matches(Some("a"), None));
        assert!(identity_matches(Some("a"), Some("a")));
    }

    struct FailingEntropy;

    impl stage_driver::token::Entropy for FailingEntropy {
        fn fill(&self, _buf: &mut [u8]) -> Result<(), stage_core::error::StageError> {
            Err(stage_core::error::StageError::new(
                ErrorCode::HarnessInternalError,
                stage_core::error::Phase::Execute,
                "entropy source failed",
            ))
        }
    }

    #[test]
    fn corpus_25_entropy_failure_leaves_no_token_and_no_driver_dir() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let error = match Agent::start(config(&run_root), backend, &FailingEntropy) {
            Ok(_) => panic!("started without entropy"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::HarnessInternalError);
        assert!(!run_root.join("driver").exists());
    }

    /// Platform probes for the two process-wide checks below; each fails the test when it
    /// cannot run, so a check never silently passes.
    mod probe {
        #[cfg(target_os = "linux")]
        pub fn inet_socket_count(pid: u32) -> usize {
            let mut inodes = std::collections::BTreeSet::new();
            for entry in std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
                let target = std::fs::read_link(entry.unwrap().path());
                if let Some(inode) = target
                    .ok()
                    .and_then(|t| t.to_str().map(str::to_owned))
                    .and_then(|t| {
                        t.strip_prefix("socket:[")
                            .map(|r| r.trim_end_matches(']').to_owned())
                    })
                {
                    inodes.insert(inode);
                }
            }
            assert!(!inodes.is_empty(), "the probe saw no sockets at all");
            let mut inet = 0;
            for table in ["tcp", "tcp6", "udp", "udp6"] {
                let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap();
                for row in text.lines().skip(1) {
                    let inode = row.split_whitespace().nth(9).unwrap();
                    if inodes.contains(inode) {
                        inet += 1;
                    }
                }
            }
            inet
        }

        #[cfg(target_os = "macos")]
        pub fn inet_socket_count(pid: u32) -> usize {
            let output = std::process::Command::new("/usr/sbin/lsof")
                .args(["-nP", "-a", "-p", &pid.to_string(), "-i"])
                .env("LC_ALL", "C")
                .output()
                .expect("lsof could not be run");
            let stderr = String::from_utf8_lossy(&output.stderr);
            // lsof exits 1 with no output when nothing matches; any other failure is a failure.
            match output.status.code() {
                Some(0) => String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .skip(1)
                    .count(),
                Some(1) if output.stdout.is_empty() && stderr.is_empty() => 0,
                code => panic!("lsof failed ({code:?}): {stderr}"),
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        pub fn inet_socket_count(_pid: u32) -> usize {
            panic!("no inet-socket probe for this OS");
        }

        #[cfg(target_os = "linux")]
        pub fn all_process_cmdlines() -> String {
            let mut all = String::new();
            for entry in std::fs::read_dir("/proc").unwrap().flatten() {
                if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
                    all.push_str(&String::from_utf8_lossy(&cmdline));
                }
            }
            all
        }

        #[cfg(target_os = "macos")]
        pub fn all_process_cmdlines() -> String {
            let output = std::process::Command::new("/bin/ps")
                .args(["-axww", "-o", "command="])
                .env("LC_ALL", "C")
                .output()
                .expect("ps could not be run");
            assert!(output.status.success(), "ps failed: {:?}", output.status);
            String::from_utf8_lossy(&output.stdout).into_owned()
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        pub fn all_process_cmdlines() -> String {
            panic!("no process-list probe for this OS");
        }
    }

    #[test]
    fn corpus_26_the_agent_opens_no_inet_socket() {
        let fx = start_fixture();
        let _conn = ready(&fx);
        assert_eq!(probe::inet_socket_count(std::process::id()), 0);
    }

    #[test]
    fn corpus_18_tokens_are_not_replayable_across_runs_or_attempts() {
        let first = start_fixture();
        let old_token = first.token();
        let second = start_fixture();
        let mut conn = connect(&second);
        conn.send_line(&hello(&old_token, RUN_ID, 1, 1));
        assert_eq!(error_code(&conn.frame().unwrap()), "policy.peer_denied");
        let mut again = ready(&second);
        again.send_line(&session_info());
        assert_eq!(again.frame().unwrap()["ok"], true);
        let mut leaked = second.journal_text();
        leaked.push_str(&first.journal_text());
        leaked.push_str(&probe::all_process_cmdlines());
        assert!(!leaked.contains(&old_token));
        assert!(!leaked.contains(&second.token()));
    }

    fn short_timeouts(
        handshake_ms: u64,
        frame_read_ms: u64,
        write_ms: u64,
    ) -> stage_driver::limits::Timeouts {
        stage_driver::limits::Timeouts {
            handshake_ms,
            frame_read_ms,
            write_ms,
            idle_ms: 60_000,
            default_op_ms: 10_000,
            release_ms: 500,
        }
    }

    fn journal_count(fx: &Fixture, event: &str) -> usize {
        fx.journal_events()
            .iter()
            .filter(|entry| entry["event"] == event)
            .count()
    }

    /// Longest a test waits for the agent to reach a state it must reach. It is a failure bound,
    /// not a pace: the wait ends the moment the journal shows the state, however slow the CPU.
    const AGENT_PROGRESS_BOUND: Duration = Duration::from_secs(300);

    fn wait_for_journal_count(fx: &Fixture, event: &str, count: usize) {
        let started = std::time::Instant::now();
        while journal_count(fx, event) < count {
            assert!(
                started.elapsed() < AGENT_PROGRESS_BOUND,
                "the journal never showed {count} x {event}: {}",
                fx.journal_text()
            );
            pause(Duration::from_millis(5));
        }
    }

    /// Wait until the agent has charged more request memory than `before`: it has admitted a
    /// further request, so everything the reader saw earlier on that connection is decided.
    fn wait_for_high_water_above(fx: &Fixture, before: usize) {
        let started = std::time::Instant::now();
        while fx.agent.as_ref().unwrap().request_memory_high_water() <= before {
            assert!(
                started.elapsed() < AGENT_PROGRESS_BOUND,
                "the agent never admitted another request: {}",
                fx.journal_text()
            );
            pause(Duration::from_millis(5));
        }
    }

    /// Timeouts that a held backend op and a slow client cannot trip: these tests hold the fake
    /// gate closed and assert on queueing, not on any deadline.
    fn patient_timeouts() -> stage_driver::limits::Timeouts {
        stage_driver::limits::Timeouts {
            frame_read_ms: 60_000,
            write_ms: 60_000,
            idle_ms: 3_600_000,
            default_op_ms: limits::MAX_OP_TIMEOUT_MS,
            ..stage_driver::limits::Timeouts::v1_defaults()
        }
    }

    fn info(id: &str) -> Value {
        json!({"v":1,"id":id,"op":"session.info","args":{}})
    }

    #[test]
    fn corpus_04_a_stalled_frame_is_closed_and_never_executed() {
        let fx = start_with(short_timeouts(1_000, 100, 5_000));
        let mut conn = ready(&fx);
        let line = serde_json::to_string(&session_info()).unwrap();
        conn.send(&line.as_bytes()[..line.len() / 2]);
        conn.expect_closed();
        assert_eq!(fx.backend.calls(), 0);
        assert_eq!(journal_count(&fx, "frame.timeout"), 1);
    }

    #[test]
    fn corpus_11_connections_that_never_say_hello_are_closed_and_free_their_slots() {
        let fx = start_with(short_timeouts(100, 5_000, 5_000));
        let mut idle: Vec<Conn> = (0..limits::MAX_CONNECTIONS).map(|_| connect(&fx)).collect();
        for conn in &mut idle {
            conn.expect_closed();
        }
        assert_eq!(
            journal_count(&fx, "handshake.timeout"),
            limits::MAX_CONNECTIONS
        );
        let mut real = ready(&fx);
        real.send_line(&session_info());
        assert_eq!(real.frame().unwrap()["ok"], true);
    }

    #[test]
    fn corpus_12_a_duplicate_in_flight_id_conflicts_without_disturbing_the_first() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&info("dup"));
        fx.backend.wait_entered(1);
        let before = fx.agent.as_ref().unwrap().request_memory_high_water();
        conn.send_line(&info("dup"));
        // Replies are in request order, so the conflict cannot be read while the first op is
        // held. A request sent after it is charged only when admitted, which proves the reader
        // has already judged the duplicate, with the first op still provably in flight.
        conn.send_line(&info("probe"));
        wait_for_high_water_above(&fx, before);
        fx.backend.open_gate();
        let first = conn.frame().unwrap();
        let second = conn.frame().unwrap();
        let probe = conn.frame().unwrap();
        assert_eq!(first["id"], "dup");
        assert_eq!(first["ok"], true, "{first}");
        assert_eq!(probe["ok"], true, "{probe}");
        assert_eq!(error_code(&second), "driver.conflict");
        assert_eq!(second["error"]["details"]["reason"], "duplicate_id");
        assert_eq!(fx.backend.calls(), 2);
    }

    #[test]
    fn corpus_13_pipelined_requests_answer_in_order_and_a_full_queue_stops_reading() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        let total = limits::MAX_QUEUED_PER_CONN + 2;
        for index in 0..total {
            conn.send_line(&info(&format!("p{index}")));
        }
        fx.backend.wait_entered(1);
        fx.backend.open_gate();
        for index in 0..total {
            let reply = conn.frame().unwrap();
            assert_eq!(reply["id"], format!("p{index}"));
            assert_eq!(reply["ok"], true);
        }
        assert!(journal_count(&fx, "queue.full") >= 1);
    }

    #[test]
    fn corpus_13_the_connection_after_the_cap_is_refused_with_a_conflict() {
        let fx = start_fixture();
        let held: Vec<Conn> = (0..limits::MAX_CONNECTIONS).map(|_| ready(&fx)).collect();
        let mut extra = connect(&fx);
        let reply = extra.frame().unwrap();
        assert_eq!(error_code(&reply), "driver.conflict");
        assert_eq!(reply["error"]["details"]["reason"], "too_many_connections");
        extra.expect_closed();
        drop(held);
    }

    #[test]
    fn corpus_14_a_client_that_stops_reading_is_closed_after_the_write_timeout() {
        let fx = start_with(short_timeouts(1_000, 5_000, 100));
        let conn = ready(&fx);
        let mut writer = conn.writer.try_clone().unwrap();
        let flood = std::thread::spawn(move || {
            for index in 0..40_000 {
                let mut line = serde_json::to_vec(&info(&format!("f{index}"))).unwrap();
                line.push(b'\n');
                if writer.write_all(&line).is_err() {
                    return;
                }
            }
        });
        flood.join().unwrap();
        drop(conn);
        assert_eq!(journal_count(&fx, "write.timeout"), 1);
    }

    #[test]
    fn corpus_15_cancel_stops_in_flight_and_queued_requests_and_reports_unknown_ids() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&info("a1"));
        fx.backend.wait_entered(1);
        conn.send_line(&info("a2"));
        conn.send_line(&info("a3"));
        let cancel = |id: &str, target: &str| json!({"v":1,"id":id,"op":"cancel","args":{"target_id":target}});
        conn.send_line(&cancel("k1", "a3"));
        conn.send_line(&cancel("k2", "a1"));
        let mut frames = std::collections::BTreeMap::new();
        // Both cancels are answered while a1 is provably still held and a2/a3 still queued.
        for _ in 0..2 {
            let frame = conn.frame().unwrap();
            frames.insert(frame["id"].as_str().unwrap().to_owned(), frame);
        }
        fx.backend.open_gate();
        for _ in 0..3 {
            let frame = conn.frame().unwrap();
            frames.insert(frame["id"].as_str().unwrap().to_owned(), frame);
        }
        assert_eq!(frames["k1"]["result"]["state"], "cancelled");
        assert_eq!(frames["k2"]["result"]["state"], "cancelled");
        assert_eq!(error_code(&frames["a1"]), "cancel.requested");
        assert_eq!(frames["a2"]["ok"], true);
        assert_eq!(error_code(&frames["a3"]), "cancel.requested");
        conn.send_line(&cancel("k3", "a2"));
        assert_eq!(conn.frame().unwrap()["result"]["state"], "not_found");
        conn.send_line(&cancel("k4", "never-sent"));
        assert_eq!(conn.frame().unwrap()["result"]["state"], "not_found");
    }

    #[test]
    fn slice2_an_op_past_its_deadline_times_out_and_zero_timeout_is_invalid() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&json!({"v":1,"id":"t1","op":"session.info","args":{},"timeout_ms":100}));
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "timeout.operation");
        fx.backend.open_gate();
        conn.send_line(&json!({"v":1,"id":"t2","op":"session.info","args":{},"timeout_ms":0}));
        assert_eq!(
            error_code(&conn.frame().unwrap()),
            "driver.invalid_argument"
        );
    }

    fn policy_value(euid: u32) -> Value {
        json!({"schema_version":1,"run_id":RUN_ID,"attempt_id":"attempt-1","target_uid":euid,
            "owner_uid":euid + 1,"lab_gid":1,"session":{"asid":7},
            "broker":{"pid":1,"start_identity":"linux:x:1"},
            "run_root":"/r","workspace":"/r/workspace","artifacts":"/r/artifacts",
            "deadline_unix_ms":1,"launch":{"allowed_paths":[],"allowed_bundle_ids":[]},
            "attach":{"allowed_bundle_ids":[]},
            "declared":{"requirements":[],"entry":{"kind":"test","name":"t","pointer":"/tests/0/requires"}},
            "limits":{"handshake_ms":2000,"frame_read_ms":5000,"write_ms":5000,"idle_ms":300000,"default_op_ms":10000,"release_ms":500},
            "redaction":{"known_secrets_sha256":[]}})
    }

    #[test]
    fn slice2_policy_text_is_parsed_strictly() {
        use stage_driver::policy::parse_policy;
        let good = policy_value(euid());
        assert!(parse_policy(good.to_string().as_bytes(), euid()).is_ok());
        let mut extra = good.clone();
        extra["surprise"] = json!(1);
        assert!(parse_policy(extra.to_string().as_bytes(), euid()).is_err());
        let mut nested = good.clone();
        nested["launch"]["surprise"] = json!(1);
        assert!(parse_policy(nested.to_string().as_bytes(), euid()).is_err());
        let mut other = good.clone();
        other["target_uid"] = json!(euid() + 5);
        assert!(parse_policy(other.to_string().as_bytes(), euid()).is_err());
        let mut schema = good;
        schema["schema_version"] = json!(2);
        assert!(parse_policy(schema.to_string().as_bytes(), euid()).is_err());
    }

    #[test]
    fn slice2_policy_file_must_not_be_writable_by_the_agent() {
        use stage_driver::policy::{check_policy_meta, load_policy, PolicyFileMeta};
        let meta = |is_file, uid, mode| PolicyFileMeta { is_file, uid, mode };
        assert!(check_policy_meta(&meta(true, 1000, 0o640), 1000, 1001).is_ok());
        assert!(check_policy_meta(&meta(true, 1000, 0o660), 1000, 1001).is_err());
        assert!(check_policy_meta(&meta(true, 1000, 0o644), 1000, 1001).is_err());
        assert!(check_policy_meta(&meta(true, 999, 0o640), 1000, 1001).is_err());
        assert!(check_policy_meta(&meta(true, 1000, 0o640), 1000, 1000).is_err());
        assert!(check_policy_meta(&meta(false, 1000, 0o640), 1000, 1001).is_err());
        let root = short_temp_root().unwrap();
        let path = root.path().join("policy.json");
        let mut value = policy_value(euid());
        value["owner_uid"] = json!(euid());
        write_token(&path, &value.to_string(), 0o640);
        let error = load_policy(&path, euid(), euid()).unwrap_err();
        assert_eq!(error.code, ErrorCode::PolicyGuardRefused);
        let link = root.path().join("link.json");
        symlink(&path, &link).unwrap();
        assert!(load_policy(&link, euid(), euid()).is_err());
        assert!(!root.path().join("driver").exists());
    }

    #[test]
    fn slice2_clients_are_not_served_until_the_broker_is_up() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        let broker = Arc::new(stage_testkit::FakeBroker::gated());
        let mut cfg = config(&run_root);
        cfg.broker = broker.clone();
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let starter = std::thread::spawn(move || Agent::start(cfg, backend, &OsEntropy));
        broker.wait_dialing();
        let sock = run_root.join("driver/driver.sock");
        let token = run_root.join("driver/token");
        let early = stage_driver::client::Client::connect(&sock, &token);
        assert_eq!(early.err().unwrap().code, ErrorCode::SessionNotUp);
        broker.release();
        let agent = starter.join().unwrap().unwrap();
        assert!(stage_driver::client::Client::connect(&sock, &token).is_ok());
        agent.close().unwrap();
    }

    #[test]
    fn slice2_a_refused_broker_fails_start_and_leaves_nothing_behind() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        let mut cfg = config(&run_root);
        cfg.broker = Arc::new(stage_testkit::FakeBroker::failing());
        let backend = Arc::new(FakeDriverBackend::new(display()));
        let error = match Agent::start(cfg, backend, &OsEntropy) {
            Ok(_) => panic!("started without a broker"),
            Err(error) => error,
        };
        assert_eq!(error.code, ErrorCode::SessionNotUp);
        assert!(!run_root.join("driver").exists());
    }

    fn call(conn: &mut Conn, id: &str, op: &str, args: Value) -> Value {
        conn.send_line(&json!({"v":1,"id":id,"op":op,"args":args}));
        conn.frame().unwrap()
    }

    fn drain_events(conn: &mut Conn, mut after: u64) -> Vec<Value> {
        let mut all = Vec::new();
        for round in 0.. {
            let reply = call(
                conn,
                &format!("poll{round}"),
                "events.poll",
                json!({"after_seq": after}),
            );
            assert_eq!(reply["ok"], true, "{reply}");
            let events = reply["result"]["events"].as_array().unwrap().clone();
            if events.is_empty() {
                break;
            }
            after = reply["result"]["next_after_seq"].as_u64().unwrap();
            all.extend(events);
        }
        all
    }

    #[test]
    fn corpus_16_ring_overflow_reports_one_gap_then_strictly_increasing_events() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let extra = 10;
        let count = limits::EVENT_RING_CAPACITY + extra;
        assert_eq!(
            call(&mut conn, "e", "fake.emit", json!({"count": count}))["ok"],
            true
        );
        let events = drain_events(&mut conn, 0);
        assert_eq!(events[0]["kind"], "events.gap");
        assert_eq!(events[0]["data"], json!({"from": 1, "to": extra}));
        assert_eq!(events.len(), limits::EVENT_RING_CAPACITY + 1);
        let seqs: Vec<u64> = events.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
        assert!(seqs.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(*seqs.last().unwrap(), count as u64);
        assert_eq!(
            events.iter().filter(|e| e["kind"] == "events.gap").count(),
            1
        );
        // A poll that is already inside the ring sees no gap.
        let inside = drain_events(&mut conn, count as u64 - 3);
        assert_eq!(inside.len(), 3);
        assert!(inside.iter().all(|e| e["kind"] != "events.gap"));
    }

    #[test]
    fn slice2_events_poll_rejects_bad_arguments() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let reply = call(&mut conn, "a", "events.poll", json!({}));
        assert_eq!(error_code(&reply), "driver.invalid_argument");
        let reply = call(
            &mut conn,
            "b",
            "events.poll",
            json!({"after_seq": 0, "max": 100_000}),
        );
        assert_eq!(error_code(&reply), "driver.invalid_argument");
        let reply = call(
            &mut conn,
            "c",
            "events.poll",
            json!({"after_seq": 0, "surprise": 1}),
        );
        assert_eq!(error_code(&reply), "driver.invalid_argument");
    }

    #[test]
    fn corpus_37_a_vanished_client_has_its_held_button_released_exactly_once() {
        let fx = start_fixture();
        let mut doomed = ready(&fx);
        assert_eq!(
            call(&mut doomed, "h", "fake.hold", json!({"button": "1"}))["ok"],
            true
        );
        assert_eq!(fx.backend.button_ups(), 0);
        drop(doomed);
        fx.backend.wait_button_ups(1);
        fx.agent.as_ref().unwrap().wait_idle().unwrap();
        let mut next = ready(&fx);
        let held = call(&mut next, "q", "fake.held", json!({}));
        assert_eq!(held["result"]["buttons"], json!([]));
        let events = drain_events(&mut next, 0);
        let released: Vec<&Value> = events
            .iter()
            .filter(|e| e["kind"] == "input.released")
            .collect();
        assert_eq!(released.len(), 1);
        assert_eq!(fx.backend.button_ups(), 1);
        let journal = fx.journal_events();
        let entry = journal
            .iter()
            .find(|e| e["event"] == "input.released")
            .unwrap();
        assert!(entry["data"]["elapsed_ms"].as_u64().unwrap() <= 500);
        assert_eq!(journal_count(&fx, "release.late"), 0);
    }

    #[test]
    fn corpus_14_the_closed_slow_reader_also_has_its_held_state_released() {
        let fx = start_with(short_timeouts(1_000, 5_000, 100));
        let mut conn = ready(&fx);
        assert_eq!(
            call(&mut conn, "h", "fake.hold", json!({"button": "2"}))["ok"],
            true
        );
        let mut writer = conn.writer.try_clone().unwrap();
        let flood = std::thread::spawn(move || {
            for index in 0..40_000 {
                let mut line = serde_json::to_vec(&info(&format!("g{index}"))).unwrap();
                line.push(b'\n');
                if writer.write_all(&line).is_err() {
                    return;
                }
            }
        });
        flood.join().unwrap();
        fx.backend.wait_button_ups(1);
        drop(conn);
        fx.agent.as_ref().unwrap().wait_idle().unwrap();
    }

    #[test]
    fn slice2_mutations_are_one_fifo_lane_while_reads_run_alongside() {
        let fx = start_fixture();
        let mut first = ready(&fx);
        let mut second = ready(&fx);
        let mut reader = ready(&fx);
        fx.backend.close_gate();
        first.send_line(&json!({"v":1,"id":"m1","op":"fake.mutate","args":{"tag":"m1"}}));
        fx.backend.wait_entered(1);
        second.send_line(&json!({"v":1,"id":"m2","op":"fake.mutate","args":{"tag":"m2"}}));
        reader.send_line(&json!({"v":1,"id":"r1","op":"fake.read","args":{"tag":"r1"}}));
        // m1 holds the lane and r1 is a read, so r1 enters while m1 is still inside.
        fx.backend.wait_entered(2);
        fx.backend.open_gate();
        assert_eq!(first.frame().unwrap()["ok"], true);
        assert_eq!(second.frame().unwrap()["ok"], true);
        assert_eq!(reader.frame().unwrap()["ok"], true);
        let log = fx.backend.log();
        let at = |entry: &str| log.iter().position(|line| line == entry).unwrap();
        assert!(at("enter r1") < at("exit m1"), "{log:?}");
        assert!(at("exit m1") < at("enter m2"), "{log:?}");
    }

    #[test]
    fn slice2_backend_op_classes_decide_unknown_ops() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let reply = call(&mut conn, "u", "fake.nothing", json!({}));
        assert_eq!(error_code(&reply), "request.unknown_op");
        assert_eq!(fx.backend.calls(), 0);
    }

    #[test]
    fn slice2_a_response_that_needed_redaction_journals_that_it_did() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let token = fx.token();
        let before = journal_count(&fx, "redaction.applied");
        let reply = call(
            &mut conn,
            "r",
            "fake.echo",
            json!({"text": format!("leak {token}")}),
        );
        let text = reply.to_string();
        assert!(!text.contains(&token), "{text}");
        let journal = fx.journal_text();
        assert!(!journal.contains(&token));
        assert_eq!(journal_count(&fx, "redaction.applied"), before + 1);
    }

    #[test]
    fn corpus_28_a_reused_pid_gets_no_signal() {
        use stage_driver::target::{signal_if_current, AppRecord};
        use stage_platform::process::ProcessIdentity;
        let child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let mut sleeper = KillOnDrop(child);
        let pid = sleeper.0.id();
        let real = ProcessIdentity::of(pid).unwrap();
        let term = nix::sys::signal::Signal::SIGTERM;
        let forged = AppRecord {
            pid,
            start_identity: Some("linux:forged:1".to_owned()),
        };
        assert_eq!(
            signal_if_current(&forged, term).unwrap_err().code,
            ErrorCode::DriverStaleRef
        );
        let unknown = AppRecord {
            pid,
            start_identity: None,
        };
        assert_eq!(
            signal_if_current(&unknown, term).unwrap_err().code,
            ErrorCode::DriverStaleRef
        );
        assert!(
            sleeper.0.try_wait().unwrap().is_none(),
            "the sleeper was signalled"
        );
        let genuine = AppRecord {
            pid,
            start_identity: Some(real.as_str().to_owned()),
        };
        signal_if_current(&genuine, term).unwrap();
        sleeper.0.wait().unwrap();
    }

    #[test]
    fn review_01_a_client_id_holding_a_secret_never_reaches_the_journal() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let token = fx.token();
        let reply = call(&mut conn, &token, "session.info", json!({}));
        assert_eq!(reply["ok"], true);
        let echoed = call(
            &mut conn,
            "e",
            "fake.echo",
            json!({"text": format!("x {token}")}),
        );
        assert_eq!(echoed["ok"], true);
        assert!(!fx.journal_text().contains(&token));
    }

    #[test]
    fn review_02_many_sequential_connections_leave_at_most_the_cap_of_workers() {
        let fx = start_fixture();
        for _ in 0..limits::MAX_CONNECTIONS * 4 {
            drop(ready(&fx));
            fx.agent.as_ref().unwrap().wait_idle().unwrap();
        }
        let tracked = fx.agent.as_ref().unwrap().tracked_workers().unwrap();
        assert!(
            tracked <= limits::MAX_CONNECTIONS,
            "{tracked} worker handles kept"
        );
    }

    #[test]
    fn review_03_a_huge_timeout_is_clamped_and_never_panics() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let mut request = info("big");
        request["timeout_ms"] = json!(u64::MAX);
        conn.send_line(&request);
        assert_eq!(conn.frame().unwrap()["ok"], true);
        let again = call(&mut conn, "after", "session.info", json!({}));
        assert_eq!(again["ok"], true, "the connection survived");
    }

    #[test]
    fn review_03_an_op_never_outlives_the_test_deadline() {
        let fx = start_cfg(|cfg| {
            cfg.run_deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
        });
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        let mut request = info("late");
        request["timeout_ms"] = json!(600_000);
        conn.send_line(&request);
        let reply = conn.frame().unwrap();
        assert_eq!(error_code(&reply), "timeout.operation");
    }

    fn idle_timeouts(idle_ms: u64) -> stage_driver::limits::Timeouts {
        stage_driver::limits::Timeouts {
            idle_ms,
            ..stage_driver::limits::Timeouts::v1_defaults()
        }
    }

    #[test]
    fn review_04_idle_time_does_not_run_while_an_op_is_in_flight() {
        let fx = start_with(idle_timeouts(1_000));
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&info("long"));
        fx.backend.wait_entered(1);
        pause(Duration::from_millis(1_600));
        fx.backend.open_gate();
        let reply = conn.frame().unwrap();
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(journal_count(&fx, "idle.timeout"), 0);
    }

    #[test]
    fn review_04_a_connection_with_nothing_queued_still_idles_out() {
        let fx = start_with(idle_timeouts(1_000));
        let mut conn = ready(&fx);
        conn.expect_closed();
        assert_eq!(journal_count(&fx, "idle.timeout"), 1);
    }

    #[test]
    fn review_05_queued_raw_bytes_are_capped_and_the_cap_is_advertised() {
        let fx = start_with(patient_timeouts());
        let mut hello_conn = connect(&fx);
        hello_conn.send_line(&hello(&fx.token(), RUN_ID, 1, 1));
        let advertised = hello_conn.frame().unwrap();
        assert_eq!(
            advertised["result"]["limits"]["max_queued_bytes_per_conn"],
            limits::MAX_QUEUED_BYTES_PER_CONN
        );
        let mut conn = ready_patient(&fx);
        fx.backend.close_gate();
        let pad = "p".repeat(limits::MAX_REQUEST_FRAME_BYTES * 3 / 4);
        let total = 8;
        let mut writer = conn.writer.try_clone().unwrap();
        // The client's own writes block once the agent stops reading, so send from a thread.
        let sender = std::thread::spawn(move || {
            for index in 0..total {
                let mut line = serde_json::to_vec(
                    &json!({"v":1,"id":format!("b{index}"),"op":"fake.read","args":{"tag":pad}}),
                )
                .unwrap();
                line.push(b'\n');
                writer.write_all(&line).unwrap();
            }
        });
        fx.backend.wait_entered(1);
        // The agent journals `queue.full` before it stops reading; wait for exactly that.
        wait_for_journal_count(&fx, "queue.full", 1);
        fx.backend.open_gate();
        for index in 0..total {
            let reply = conn.frame().unwrap();
            assert_eq!(reply["id"], format!("b{index}"));
            assert_eq!(reply["ok"], true);
        }
        sender.join().unwrap();
        let journal = fx.journal_events();
        let full = journal
            .iter()
            .find(|entry| entry["event"] == "queue.full")
            .expect("a queue.full entry");
        assert_eq!(full["data"]["reason"], "bytes");
        assert!(
            full["data"]["queued_bytes"].as_u64().unwrap() as usize
                <= limits::MAX_QUEUED_BYTES_PER_CONN
        );
    }

    fn hold_request(id: &str, button: &str) -> Value {
        json!({"v":1,"id":id,"op":"fake.hold","args":{"button":button}})
    }

    #[test]
    fn review_06_cancelling_an_op_releases_what_that_op_held() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&hold_request("h1", "3"));
        fx.backend.wait_entered(1);
        conn.send_line(&json!({"v":1,"id":"k","op":"cancel","args":{"target_id":"h1"}}));
        let mut frames = std::collections::BTreeMap::new();
        for _ in 0..2 {
            let frame = conn.frame().unwrap();
            frames.insert(frame["id"].as_str().unwrap().to_owned(), frame);
        }
        assert_eq!(error_code(&frames["h1"]), "cancel.requested");
        assert_eq!(
            fx.backend.button_ups(),
            1,
            "released before the answer was sent"
        );
        fx.backend.open_gate();
        let held = call(&mut conn, "q", "fake.held", json!({}));
        assert_eq!(held["result"]["buttons"], json!([]));
    }

    #[test]
    fn review_06_an_op_that_times_out_releases_what_it_held() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        let mut request = hold_request("h2", "4");
        request["timeout_ms"] = json!(100);
        conn.send_line(&request);
        assert_eq!(error_code(&conn.frame().unwrap()), "timeout.operation");
        assert_eq!(fx.backend.button_ups(), 1);
        // The connection is still open and a later op works.
        fx.backend.open_gate();
        assert_eq!(call(&mut conn, "q", "fake.held", json!({}))["ok"], true);
    }

    #[test]
    fn review_06_a_backend_that_will_not_release_is_given_up_on_at_the_deadline() {
        let fx = start_with(stage_driver::limits::Timeouts {
            release_ms: 100,
            ..stage_driver::limits::Timeouts::v1_defaults()
        });
        fx.backend.block_release();
        let mut conn = ready(&fx);
        assert_eq!(
            call(&mut conn, "h", "fake.hold", json!({"button": "5"}))["ok"],
            true
        );
        drop(conn);
        let finished = std::sync::Mutex::new(false);
        let signal = std::sync::Condvar::new();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                fx.agent.as_ref().unwrap().wait_idle().unwrap();
                *finished.lock().unwrap() = true;
                signal.notify_all();
            });
            let (guard, _) = signal
                .wait_timeout_while(finished.lock().unwrap(), Duration::from_secs(5), |done| {
                    !*done
                })
                .unwrap();
            let outcome = *guard;
            drop(guard);
            // Let a hung release finish so the scope can end even when this assertion fails.
            fx.backend.unblock_release();
            assert!(outcome, "the connection never finished releasing");
        });
        assert_eq!(journal_count(&fx, "release.late"), 1);
        let mut next = connect(&fx);
        assert_eq!(error_code(&next.frame().unwrap()), "session.tainted");
    }

    #[test]
    fn review_07_policy_metadata_is_judged_before_the_content_is_parsed() {
        use stage_driver::policy::load_policy;
        let root = short_temp_root().unwrap();
        let path = root.path().join("policy.json");
        write_token(&path, "this is not json", 0o640);
        // Not owned by the expected owner: refused for that, without a parse error.
        let error = load_policy(&path, euid(), euid() + 1).unwrap_err();
        assert!(error.message.contains("not owned"), "{}", error.message);
        // Owned by the agent itself: refused for that.
        let error = load_policy(&path, euid(), euid()).unwrap_err();
        assert!(
            error.message.contains("agent's own uid"),
            "{}",
            error.message
        );
    }

    #[test]
    fn review_07_a_gap_event_does_not_invent_timestamps() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let count = limits::EVENT_RING_CAPACITY + 3;
        assert_eq!(
            call(&mut conn, "e", "fake.emit", json!({"count": count}))["ok"],
            true
        );
        let reply = call(
            &mut conn,
            "p",
            "events.poll",
            json!({"after_seq": 0, "max": 1}),
        );
        let gap = &reply["result"]["events"][0];
        assert_eq!(gap["kind"], "events.gap");
        assert!(gap["ts_mono_ms"].is_null(), "{gap}");
        assert!(gap["ts_unix_ms"].is_null(), "{gap}");
    }

    #[test]
    fn review_07_polling_after_the_largest_seq_is_empty_not_a_panic() {
        let fx = start_fixture();
        let mut conn = ready(&fx);
        let reply = call(
            &mut conn,
            "p",
            "events.poll",
            json!({"after_seq": u64::MAX}),
        );
        assert_eq!(reply["ok"], true, "{reply}");
        assert_eq!(reply["result"]["events"], json!([]));
        assert_eq!(
            call(&mut conn, "q", "events.poll", json!({"after_seq": 0}))["ok"],
            true
        );
    }

    #[test]
    fn corpus_21_racing_starters_all_lose_with_a_conflict_but_one() {
        let root = short_temp_root().unwrap();
        let run_root = root.path().join("run");
        private_dir(&run_root);
        let starters = 8;
        let barrier = std::sync::Barrier::new(starters);
        let results: Vec<Result<Agent, stage_core::error::StageError>> =
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..starters)
                    .map(|_| {
                        scope.spawn(|| {
                            let backend = Arc::new(FakeDriverBackend::new(display()));
                            barrier.wait();
                            Agent::start(config(&run_root), backend, &OsEntropy)
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
        let winners = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(winners, 1);
        for result in &results {
            if let Err(error) = result {
                assert_eq!(error.code, ErrorCode::DriverConflict, "{}", error.message);
            }
        }
        // The winner's directory was never touched by a loser's cleanup.
        let winner = results.into_iter().find_map(Result::ok).unwrap();
        let token = run_root.join("driver/token");
        let sock = run_root.join("driver/driver.sock");
        assert!(stage_driver::client::Client::connect(&sock, &token).is_ok());
        winner.close().unwrap();
    }

    #[test]
    fn followup_idle_means_a_full_idle_interval_after_the_last_op_ends() {
        let fx = start_with(idle_timeouts(1_000));
        let mut conn = ready(&fx);
        fx.backend.close_gate();
        conn.send_line(&info("long"));
        fx.backend.wait_entered(1);
        pause(Duration::from_millis(1_600));
        fx.backend.open_gate();
        assert_eq!(conn.frame().unwrap()["ok"], true);
        // The op ended well inside the second idle window; a restarted clock allows a full
        // idle_ms from here, so the connection is still usable after most of that.
        pause(Duration::from_millis(600));
        let reply = call(&mut conn, "after", "session.info", json!({}));
        assert_eq!(reply["ok"], true, "{reply}");
    }

    #[test]
    fn followup_the_parsed_size_estimate_charges_small_nodes_their_real_weight() {
        let numbers = format!("[{}0]", "0,".repeat(100_000));
        let parsed: Value = serde_json::from_str(&numbers).unwrap();
        // 100 001 numbers: far more than their two text bytes each.
        assert!(stage_driver::wire::estimate_value_bytes(&parsed) >= 100_001 * 16);
        let text = Value::String("p".repeat(10_000));
        assert!(stage_driver::wire::estimate_value_bytes(&text) >= 10_000);
    }

    #[test]
    fn followup_matrix_covers_total_request_memory_under_the_documented_ceiling_on_every_connection(
    ) {
        let fx = start_with(patient_timeouts());
        fx.backend.close_gate();
        let pad = "p".repeat(1024 * 1024);
        let mut conns: Vec<Conn> = (0..limits::MAX_CONNECTIONS)
            .map(|_| ready_patient(&fx))
            .collect();
        let senders: Vec<_> = conns
            .iter()
            .enumerate()
            .map(|(conn_index, conn)| {
                let mut writer = conn.writer.try_clone().unwrap();
                let pad = pad.clone();
                std::thread::spawn(move || {
                    for index in 0..10 {
                        let mut line = serde_json::to_vec(
                            &json!({"v":1,"id":format!("m{conn_index}-{index}"),
                            "op":"fake.read","args":{"tag":pad}}),
                        )
                        .unwrap();
                        line.push(b'\n');
                        if writer.write_all(&line).is_err() {
                            return;
                        }
                    }
                })
            })
            .collect();
        // Every connection fills its budget and the agent says so before the gate opens.
        wait_for_journal_count(&fx, "queue.full", limits::MAX_CONNECTIONS);
        let high = fx.agent.as_ref().unwrap().request_memory_high_water();
        fx.backend.open_gate();
        // Read every connection at once: a client that drains one while the others stall would
        // trip the agent's write timeout on the rest.
        let readers: Vec<_> = conns
            .drain(..)
            .map(|mut conn| {
                std::thread::spawn(move || {
                    for _ in 0..10 {
                        let reply = conn.frame().unwrap();
                        assert_eq!(reply["ok"], true);
                    }
                })
            })
            .collect();
        for reader in readers {
            reader.join().unwrap();
        }
        for sender in senders {
            sender.join().unwrap();
        }
        assert!(high > 0, "nothing was charged");
        assert!(
            high <= limits::MAX_CONNECTIONS * limits::MAX_QUEUED_BYTES_PER_CONN,
            "{high}"
        );
        assert!(limits::REQUEST_MEMORY_CEILING_BYTES >= high);
    }

    #[test]
    fn corpus_28_pids_that_name_a_group_or_everyone_are_never_signalled() {
        use stage_driver::target::{signal_if_current, AppRecord};
        let term = nix::sys::signal::Signal::SIGTERM;
        for pid in [0, u32::MAX, i32::MAX as u32 + 1] {
            let record = AppRecord {
                pid,
                start_identity: Some(String::from("linux:x:1")),
            };
            let error = signal_if_current(&record, term).unwrap_err();
            assert_eq!(error.code, ErrorCode::DriverStaleRef, "pid {pid}");
        }
    }

    #[test]
    fn followup_the_parser_aborts_at_the_parsed_size_limit_without_building_the_tree() {
        use stage_driver::wire::{estimate_value_bytes, parse_frame, FrameFault};
        // A flat array of n zeros costs exactly the estimate of its tree; the limit is inclusive.
        let frame = |n: usize| format!("{{\"a\":[{}]}}", vec!["0"; n].join(","));
        let cost =
            |n: usize| estimate_value_bytes(&parse_frame(frame(n).as_bytes(), usize::MAX).unwrap());
        let limit = cost(1_000);
        assert!(parse_frame(frame(1_000).as_bytes(), limit).is_ok());
        assert_eq!(
            parse_frame(frame(1_001).as_bytes(), limit).unwrap_err(),
            FrameFault::TooComplex
        );
        // A frame of the maximum size that is all small nodes is refused at the limit, not
        // after its tree (up to 96 bytes per 2 bytes of text) exists.
        let huge = frame(limits::MAX_REQUEST_FRAME_BYTES / 2 - 8);
        assert!(huge.len() <= limits::MAX_REQUEST_FRAME_BYTES);
        assert_eq!(
            parse_frame(huge.as_bytes(), limits::MAX_REQUEST_PARSED_BYTES).unwrap_err(),
            FrameFault::TooComplex
        );
    }

    #[test]
    fn followup_request_memory_ceiling_is_built_from_what_one_connection_can_hold() {
        let per_connection = limits::MAX_QUEUED_BYTES_PER_CONN
            + limits::MAX_REQUEST_FRAME_BYTES
            + limits::MAX_REQUEST_PARSED_BYTES
            + limits::MAX_REQUEST_FRAME_BYTES;
        assert_eq!(
            limits::REQUEST_MEMORY_CEILING_BYTES,
            limits::MAX_CONNECTIONS * per_connection
        );
    }
}
