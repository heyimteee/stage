use crate::*;

pub(crate) fn daemon_envelope_exit(value: &Value) -> i32 {
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        return 0;
    }
    let Some(errors) = value.get("errors").and_then(Value::as_array) else {
        return 5;
    };
    let classes: Vec<&str> = errors
        .iter()
        .filter_map(|error| error.get("class").and_then(Value::as_str))
        .collect();
    if classes.contains(&"cleanup_failure") {
        return 70;
    }
    let Some(primary) = errors.first() else {
        return 5;
    };
    if let Some(code) = primary.get("code").and_then(Value::as_str) {
        if let Some(entry) = stage_core::error::lookup_code(code) {
            if entry.exit != 0 {
                return i32::from(entry.exit);
            }
        }
    }
    primary
        .get("class")
        .and_then(Value::as_str)
        .and_then(stage_core::error::ErrorClass::from_name)
        .map(|class| i32::from(class.default_exit_code()))
        .unwrap_or(5)
}

pub(crate) fn print_daemon_response(
    cli: &Cli,
    value: Value,
    human: impl FnOnce(&Value) -> String,
) -> i32 {
    let redactor = configured_redactor();
    let value = redact_envelope_value(redactor, value);
    let exit = daemon_envelope_exit(&value);
    if cli.ndjson {
        let mut line = value;
        if let Value::Object(ref mut object) = line {
            object.insert(String::from("type"), Value::String(String::from("result")));
        }
        println!("{}", serde_json::to_string(&line).unwrap_or_default());
        return exit;
    }
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_default()
        );
        return exit;
    }
    if value.get("ok").and_then(Value::as_bool) == Some(true) {
        let result = value.get("result").cloned().unwrap_or(Value::Null);
        println!("{}", human(&result));
    } else if let Some(primary) = value
        .get("errors")
        .and_then(Value::as_array)
        .and_then(|errors| errors.first())
    {
        eprintln!(
            "stage: [{}] {}",
            primary.get("code").and_then(Value::as_str).unwrap_or("-"),
            primary.get("message").and_then(Value::as_str).unwrap_or("")
        );
    }
    exit
}

pub(crate) fn split_csv(text: &str) -> Vec<Value> {
    text.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| Value::String(item.to_owned()))
        .collect()
}

pub(crate) fn attach_client_manifest_location(params: &mut serde_json::Map<String, Value>) {
    if let Ok(cwd) = std::env::current_dir() {
        params.insert(
            String::from("cwd"),
            json!(cwd.to_string_lossy().into_owned()),
        );
    }
    if let Some(file) = std::env::var_os("STAGE_FILE") {
        if !file.is_empty() {
            params.insert(
                String::from("file"),
                json!(PathBuf::from(file).to_string_lossy().into_owned()),
            );
        }
    }
}

pub(crate) fn try_daemon_command(cli: &Cli) -> Result<Option<i32>> {
    let Some(client) = client::DaemonClient::connect(cli.socket.as_deref(), cli.owner.as_deref())?
    else {
        return Ok(None);
    };
    match &cli.cmd {
        Cmd::Modes { mode } => {
            let mut params = serde_json::Map::new();
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            let value = client.call("modes.list", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                let modes = result["modes"].as_array().cloned().unwrap_or_default();
                modes
                    .iter()
                    .map(|entry| {
                        format!(
                            "{}: available={}",
                            entry["id"].as_str().unwrap_or("?"),
                            entry["available"] == true
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })))
        }
        Cmd::Plan {
            file,
            mode,
            modes,
            all,
            profile,
            probe,
            frozen,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(file) = file {
                params.insert(
                    String::from("file"),
                    json!(file.to_string_lossy().into_owned()),
                );
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(modes) = modes {
                params.insert(String::from("modes"), Value::Array(split_csv(modes)));
            }
            if *all {
                params.insert(String::from("modes"), Value::Array(Vec::new()));
            }
            if let Some(profile) = profile {
                params.insert(String::from("profile"), json!(profile));
            }
            params.insert(String::from("probe"), json!(probe));
            params.insert(String::from("frozen"), json!(frozen));
            let value = client.call("plan.resolve", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "plan {} hash={}",
                    result["name"].as_str().unwrap_or("-"),
                    result["plan_hash"].as_str().unwrap_or("-")
                )
            })))
        }
        Cmd::Doctor {
            offline,
            online,
            deep,
            mode,
            install_layout,
            bundle,
            fix,
        } => {
            let operation = if *fix && bundle.is_none() {
                "doctor.fix"
            } else if *fix && bundle.is_some() {
                // Apply safe fixes first, then emit a read-only diagnostic bundle report.
                let mut fix_params = serde_json::Map::new();
                fix_params.insert(String::from("offline"), json!(*offline));
                fix_params.insert(String::from("online"), json!(*online));
                fix_params.insert(String::from("deep"), json!(*deep));
                if let Some(mode) = mode {
                    fix_params.insert(String::from("mode"), json!(mode));
                }
                if let Some(layout) = install_layout {
                    fix_params.insert(
                        String::from("install_layout"),
                        json!(layout.to_string_lossy().into_owned()),
                    );
                }
                let _ = client.call("doctor.fix", Value::Object(fix_params));
                "doctor.bundle"
            } else if bundle.is_some() {
                "doctor.bundle"
            } else {
                "doctor"
            };
            let mut params = serde_json::Map::new();
            params.insert(String::from("offline"), json!(*offline));
            params.insert(String::from("online"), json!(*online));
            params.insert(String::from("deep"), json!(*deep));
            if operation == "doctor.fix" {
                params.insert(String::from("fix"), json!(true));
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(layout) = install_layout {
                params.insert(
                    String::from("install_layout"),
                    json!(layout.to_string_lossy().into_owned()),
                );
            }
            if let Some(path) = bundle {
                let resolved = if path.is_absolute() {
                    path.clone()
                } else {
                    std::env::current_dir()?.join(path)
                };
                params.insert(
                    String::from("bundle"),
                    json!(resolved.to_string_lossy().into_owned()),
                );
            }
            let value = client.call(operation, Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                result["checks"]
                    .as_array()
                    .map(|checks| {
                        checks
                            .iter()
                            .map(|check| {
                                format!(
                                    "{:<24} {:<10} {}",
                                    check["id"].as_str().unwrap_or("?"),
                                    check["status"].as_str().unwrap_or("?"),
                                    check["message"].as_str().unwrap_or("")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_else(|| {
                        format!("doctor: {}", result["kind"].as_str().unwrap_or("reported"))
                    })
            })))
        }
        Cmd::Test {
            file,
            mode,
            modes,
            profile,
            idempotency_key,
            backend,
            tests,
            detach,
        } => {
            if backend.is_some() {
                return Ok(None);
            }
            let mut params = serde_json::Map::new();
            if let Some(file) = file {
                params.insert(
                    String::from("file"),
                    json!(file.to_string_lossy().into_owned()),
                );
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            if let Some(modes) = modes {
                params.insert(String::from("modes"), Value::Array(split_csv(modes)));
            }
            if let Some(profile) = profile {
                params.insert(String::from("profile"), json!(profile));
            }
            if !tests.is_empty() {
                params.insert(
                    String::from("tests"),
                    Value::Array(tests.iter().map(|item| json!(item)).collect()),
                );
            }
            params.insert(String::from("wait"), json!(!detach));
            let mut response = client.call_with(
                "tests.run",
                Value::Object(params),
                side_owner(cli).as_deref(),
                idempotency_key.as_deref(),
                None,
            );
            if !detach {
                response = client.wait_for_run(response);
            }
            Ok(Some(print_daemon_response(cli, response, |result| {
                format!(
                    "run {} mode={} result={} cleanup={}",
                    result["run_id"].as_str().unwrap_or("-"),
                    result["mode"].as_str().unwrap_or("-"),
                    result["result"]
                        .as_str()
                        .or_else(|| result["work_result"].as_str())
                        .unwrap_or("-"),
                    result["cleanup"]["status"].as_str().unwrap_or("-"),
                )
            })))
        }
        Cmd::Events {
            since,
            category,
            stage,
            run_id,
            limit,
            follow,
            wait_ms,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(since) = since {
                params.insert(String::from("since_seq"), json!(since));
            }
            if let Some(category) = category {
                params.insert(String::from("category"), json!(category));
            }
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(run_id) = run_id {
                params.insert(String::from("run_id"), json!(run_id));
            }
            if let Some(limit) = limit {
                params.insert(String::from("limit"), json!(limit));
            }
            if *follow {
                if let Some(wait_ms) = wait_ms {
                    params.insert(String::from("wait_ms"), json!(wait_ms));
                }
                let mut last_is_error = false;
                let last = client.stream_subscribe(Value::Object(params), |frame| {
                    println!("{}", serde_json::to_string(frame).unwrap_or_default());
                    last_is_error = frame.get("type").and_then(Value::as_str) == Some("error");
                    true
                });
                if last.get("type").and_then(Value::as_str) == Some("error") {
                    return Ok(Some(1));
                }
                if last.is_null() && last_is_error {
                    return Ok(Some(1));
                }
                return Ok(Some(0));
            }
            let value = client.call("events.list", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        Cmd::Runs { action } => {
            let value = match action {
                RunsCmd::List {
                    stage,
                    mode,
                    limit,
                    cursor,
                } => {
                    let mut params = serde_json::Map::new();
                    if let Some(stage) = stage {
                        params.insert(String::from("stage"), json!(stage));
                    }
                    if let Some(mode) = mode {
                        params.insert(String::from("mode"), json!(mode));
                    }
                    if let Some(limit) = limit {
                        params.insert(String::from("limit"), json!(limit));
                    }
                    if let Some(cursor) = cursor {
                        params.insert(String::from("cursor"), json!(cursor));
                    }
                    client.call("runs.list", Value::Object(params))
                }
                RunsCmd::Show { run_id } => client.call("runs.show", json!({"run_id": run_id})),
                RunsCmd::Wait { run_id, timeout_ms } => {
                    let mut params = serde_json::Map::new();
                    params.insert(String::from("run_id"), json!(run_id));
                    if let Some(timeout_ms) = timeout_ms {
                        params.insert(String::from("timeout_ms"), json!(timeout_ms));
                    }
                    let response = client.call("runs.wait", Value::Object(params));
                    if timeout_ms.is_none() {
                        client.wait_for_run(response)
                    } else {
                        response
                    }
                }
                RunsCmd::Cancel { run_id, reason } => {
                    let mut params = serde_json::Map::new();
                    params.insert(String::from("run_id"), json!(run_id));
                    if let Some(reason) = reason {
                        params.insert(String::from("reason"), json!(reason));
                    }
                    client.call("runs.cancel", Value::Object(params))
                }
            };
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        Cmd::Logs {
            component,
            run_id,
            stage,
            test,
            format,
            follow,
            limit,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(component) = component {
                params.insert(String::from("component"), json!(component));
            }
            if let Some(run_id) = run_id {
                params.insert(String::from("run_id"), json!(run_id));
            }
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(test) = test {
                params.insert(String::from("test"), json!(test));
            }
            if let Some(limit) = limit {
                params.insert(String::from("limit"), json!(limit));
            }
            if let Some(format) = format {
                params.insert(String::from("format"), json!(format));
            }
            if *follow {
                params.insert(String::from("follow"), json!(true));
            }
            let value = client.call("logs.tail", Value::Object(params));
            if format.as_deref() == Some("ndjson") {
                let redactor = configured_redactor();
                let value = redact_envelope_value(redactor, value);
                let exit = daemon_envelope_exit(&value);
                if let Some(lines) = value
                    .get("result")
                    .and_then(|result| result.get("lines"))
                    .and_then(Value::as_array)
                {
                    for line in lines {
                        println!("{}", serde_json::to_string(line).unwrap_or_default());
                    }
                } else if value.get("ok").and_then(Value::as_bool) != Some(true) {
                    eprintln!("{}", serde_json::to_string(&value).unwrap_or_default());
                }
                return Ok(Some(exit));
            }
            Ok(Some(print_daemon_response(cli, value, |result| {
                result["lines"]
                    .as_array()
                    .map(|lines| {
                        lines
                            .iter()
                            .map(|line| {
                                line["message"]
                                    .as_str()
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| {
                                        serde_json::to_string(line).unwrap_or_default()
                                    })
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default()
            })))
        }
        Cmd::Metrics => {
            let value = client.call("daemon.metrics", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "metrics: runs={} evidence_runs={} local_only={}",
                    result["counters"]
                        .as_array()
                        .and_then(|items| items
                            .iter()
                            .find(|item| item["name"] == "stage.runs.total"))
                        .and_then(|item| item["value"].as_u64())
                        .unwrap_or(0),
                    result["gauges"]
                        .as_array()
                        .and_then(|items| items
                            .iter()
                            .find(|item| item["name"] == "stage.evidence.runs"))
                        .and_then(|item| item["value"].as_u64())
                        .unwrap_or(0),
                    result["local_only"].as_bool().unwrap_or(true),
                )
            })))
        }
        Cmd::Status { .. } => {
            let value = client.call("daemon.health", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "daemon {} pid={} uptime={}s",
                    result["status"].as_str().unwrap_or("unknown"),
                    result["pid"].as_u64().unwrap_or(0),
                    result["uptime_s"].as_u64().unwrap_or(0)
                )
            })))
        }
        Cmd::Up { mode, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            if let Some(mode) = mode {
                params.insert(String::from("mode"), json!(mode));
            }
            let value = client.call("stages.up", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Down { force, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            } else {
                attach_client_manifest_location(&mut params);
            }
            params.insert(String::from("force"), json!(force));
            let value = client.call("stages.down", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Reset { force, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            } else {
                attach_client_manifest_location(&mut params);
            }
            params.insert(String::from("force"), json!(force));
            let value = client.call("stages.reset", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!("stage state={}", result["state"].as_str().unwrap_or("-"))
            })))
        }
        Cmd::Shot { out, scale, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("selector"), json!("screenshot"));
            params.insert(String::from("scale"), json!(scale));
            let value = client.call("shots.capture", Value::Object(params));
            if value.get("ok").and_then(Value::as_bool) == Some(true) {
                if let Some(relative) = value
                    .get("result")
                    .and_then(|result| result.get("artifact_path"))
                    .and_then(Value::as_str)
                {
                    let source = stage_engine::roots::EngineRoots::from_env()
                        .evidence_root
                        .join(relative);
                    if let Ok(bytes) = std::fs::read(&source) {
                        stage_platform::store::write_atomic_user(out, &bytes)
                            .map_err(|error| anyhow!(error.message.clone()))?;
                    }
                }
            }
            Ok(Some(print_daemon_response(cli, value, |result| {
                format!(
                    "captured {} ({} bytes)",
                    result["artifact_path"].as_str().unwrap_or("-"),
                    result["bytes"].as_u64().unwrap_or(0)
                )
            })))
        }
        Cmd::Click { x, y, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x));
            params.insert(String::from("y"), json!(y));
            let value = client.call("input.click", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("clicked")
            })))
        }
        Cmd::Move { x, y, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x));
            params.insert(String::from("y"), json!(y));
            let value = client.call("input.move", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("moved")
            })))
        }
        Cmd::Drag {
            x1,
            y1,
            x2,
            y2,
            stage,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("x"), json!(x1));
            params.insert(String::from("y"), json!(y1));
            params.insert(String::from("x2"), json!(x2));
            params.insert(String::from("y2"), json!(y2));
            let value = client.call("input.drag", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("dragged")
            })))
        }
        Cmd::Type { text, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("text"), json!(text));
            let value = client.call("input.type", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("typed")
            })))
        }
        Cmd::Key { name, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("key"), json!(name));
            let value = client.call("input.key", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("key pressed")
            })))
        }
        Cmd::Combo { keys, stage } => {
            let mut params = serde_json::Map::new();
            if let Some(stage) = stage {
                params.insert(String::from("stage"), json!(stage));
            }
            params.insert(String::from("keys"), Value::Array(split_csv(keys)));
            let value = client.call("input.combo", Value::Object(params));
            Ok(Some(print_daemon_response(cli, value, |_| {
                String::from("combo pressed")
            })))
        }
        Cmd::Evidence { action } => match action {
            EvidenceCmd::List {
                kind,
                mode,
                result,
                since,
                limit,
                cursor,
            } => {
                let mut params = serde_json::Map::new();
                if kind != "all" {
                    params.insert(String::from("kind"), json!(kind));
                }
                if let Some(mode) = mode {
                    params.insert(String::from("mode"), json!(mode));
                }
                if let Some(result) = result {
                    params.insert(String::from("result"), json!(result));
                }
                if let Some(since) = since {
                    params.insert(String::from("since"), json!(since));
                }
                params.insert(String::from("limit"), json!(limit));
                if let Some(cursor) = cursor {
                    params.insert(String::from("cursor"), json!(cursor));
                }
                let value = client.call("evidence.list", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Show {
                id_or_path,
                section,
            } => {
                let value = client.call(
                    "evidence.show",
                    json!({"id": id_or_path, "section": section}),
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Verify { id_or_path } => {
                let value = client.call("evidence.verify", json!({"id": id_or_path}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Artifacts { id_or_path, verify } => {
                let value = client.call(
                    "evidence.artifacts",
                    json!({"id": id_or_path, "verify": verify}),
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Measurements { id_or_path, test } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                if let Some(test) = test {
                    params.insert(String::from("test"), json!(test));
                }
                let value = client.call("evidence.measurements", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Pin {
                id_or_path,
                reason,
                until,
            } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                params.insert(String::from("reason"), json!(reason));
                if let Some(until) = until {
                    params.insert(String::from("until"), json!(until));
                }
                let value = client.call("evidence.pin", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Unpin { id_or_path } => {
                let value = client.call("evidence.unpin", json!({"id": id_or_path}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Prune {
                kind,
                keep,
                keep_completed,
                keep_failed,
                older_than,
                max_bytes,
                dry_run,
                force,
            } => {
                let mut params = serde_json::Map::new();
                if let Some(kind) = kind {
                    params.insert(String::from("kind"), json!(kind));
                }
                if let Some(keep) = keep {
                    params.insert(String::from("keep"), json!(keep));
                }
                if let Some(keep) = keep_completed {
                    params.insert(String::from("keep_completed"), json!(keep));
                }
                if let Some(keep) = keep_failed {
                    params.insert(String::from("keep_failed"), json!(keep));
                }
                if let Some(older) = older_than {
                    params.insert(String::from("older_than"), json!(older));
                }
                if let Some(bytes) = max_bytes {
                    params.insert(String::from("max_bytes"), json!(bytes));
                }
                params.insert(String::from("dry_run"), json!(*dry_run));
                params.insert(String::from("confirm"), json!(!*dry_run));
                params.insert(String::from("force"), json!(*force));
                let value = client.call("evidence.prune", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Export {
                id_or_path,
                out,
                format,
                include_logs,
                include_artifacts,
                include_visual,
                include_events,
            } => {
                let mut params = serde_json::Map::new();
                params.insert(String::from("id"), json!(id_or_path));
                params.insert(String::from("out"), json!(out.to_string_lossy()));
                if let Some(format) = format {
                    params.insert(String::from("format"), json!(format));
                }
                params.insert(String::from("include_logs"), json!(include_logs));
                params.insert(String::from("include_artifacts"), json!(include_artifacts));
                params.insert(String::from("include_visual"), json!(include_visual));
                params.insert(String::from("include_events"), json!(include_events));
                let value = client.call("evidence.export", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            EvidenceCmd::Import { file, target } => {
                let cwd = std::env::current_dir()?;
                let file_path = if file.is_absolute() {
                    file.clone()
                } else {
                    cwd.join(file)
                };
                let mut params = serde_json::Map::new();
                params.insert(
                    String::from("file"),
                    json!(file_path.to_string_lossy().into_owned()),
                );
                if let Some(target) = target {
                    let resolved = if target.is_absolute() {
                        target.clone()
                    } else {
                        cwd.join(target)
                    };
                    params.insert(
                        String::from("target"),
                        json!(resolved.to_string_lossy().into_owned()),
                    );
                }
                let value = client.call("evidence.import", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
        },
        Cmd::Approvals { action } => match action {
            ApprovalsCmd::List { status, .. } => {
                let mut params = serde_json::Map::new();
                if status != "all" {
                    params.insert(String::from("status"), json!(status));
                }
                let value = client.call("approvals.list", Value::Object(params));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            ApprovalsCmd::Request {
                stage,
                kind,
                by,
                reason,
                ..
            } => {
                let value = client.call_with(
                    "approvals.request",
                    json!({"kind": kind, "summary": reason, "stage": stage}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            ApprovalsCmd::Approve { id, by, .. } => {
                let value = client.call_with(
                    "approvals.approve",
                    json!({"approval_id": id}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |_| String::new())))
            }
            ApprovalsCmd::Deny { id, by, .. } => {
                let value = client.call_with(
                    "approvals.deny",
                    json!({"approval_id": id}),
                    Some(by),
                    None,
                    None,
                );
                Ok(Some(print_daemon_response(cli, value, |_| String::new())))
            }
            _ => Ok(None),
        },
        Cmd::Stages { action } => match action {
            StagesCmd::List { .. } => {
                let value = client.call("stages.list", json!({}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            StagesCmd::Show { name } => {
                let value = client.call("stages.show", json!({"stage": name}));
                Ok(Some(print_daemon_response(cli, value, |result| {
                    serde_json::to_string_pretty(result).unwrap_or_default()
                })))
            }
            _ => Ok(None),
        },
        Cmd::Lease {
            action: LeaseCmd::Status,
        } => {
            let value = client.call("leases.status", json!({}));
            Ok(Some(print_daemon_response(cli, value, |result| {
                serde_json::to_string_pretty(result).unwrap_or_default()
            })))
        }
        _ => Ok(None),
    }
}

pub(crate) fn side_owner(cli: &Cli) -> Option<String> {
    cli.owner.clone()
}

pub(crate) fn run_staged_alias(cli: &Cli) -> Result<i32> {
    let Cmd::Daemon {
        backend,
        heartbeat_ms,
        max_subscriptions,
        subscriber_queue,
        max_wait_ms,
        max_input_ops_per_sec,
    } = &cli.cmd
    else {
        bail!("run_staged_alias is only valid for `stage daemon`");
    };
    let Some(backend) = backend.as_deref().filter(|value| !value.trim().is_empty()) else {
        bail!(
            "stage daemon requires explicit --backend (fail closed; no implicit backend selection)"
        );
    };
    let exe = std::env::current_exe()?;
    let candidate = exe
        .parent()
        .map(|dir| dir.join("staged"))
        .ok_or_else(|| anyhow!("cannot locate sibling staged binary"))?;
    if !candidate.is_file() {
        bail!(
            "staged daemon binary not found at {}; install staged beside stage (no legacy daemon fallback exists)",
            candidate.display()
        );
    }
    let mut command = std::process::Command::new(&candidate);
    command.args(["--backend", backend]);
    if let Some(config) = &cli.config {
        command.arg("--config").arg(config);
    }
    if let Some(socket) = &cli.socket {
        command.arg("--socket").arg(socket);
    }
    if let Some(value) = heartbeat_ms {
        command.args(["--heartbeat-ms", &value.to_string()]);
    }
    if let Some(value) = max_subscriptions {
        command.args(["--max-subscriptions", &value.to_string()]);
    }
    if let Some(value) = subscriber_queue {
        command.args(["--subscriber-queue", &value.to_string()]);
    }
    if let Some(value) = max_wait_ms {
        command.args(["--max-wait-ms", &value.to_string()]);
    }
    if let Some(value) = max_input_ops_per_sec {
        command.args(["--max-input-ops-per-sec", &value.to_string()]);
    }
    let status = command.status()?;
    Ok(status.code().unwrap_or(5))
}
