use std::path::{Path, PathBuf};
use std::process::ExitCode;

use stage_core::error::{ErrorCode, Phase, StageError};
use stage_driver::client::Client;

const ENV_SOCK: &str = "STAGE_DRIVER_SOCK";
const ENV_TOKEN_FILE: &str = "STAGE_DRIVER_TOKEN_FILE";

fn usage(message: impl Into<String>) -> StageError {
    StageError::new(ErrorCode::ConfigUsageInvalid, Phase::Parse, message)
}

fn env_path(key: &str) -> Result<PathBuf, StageError> {
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| usage(format!("{key} is not set; run inside a stage test")))
}

fn session_info() -> Result<String, StageError> {
    let mut client = Client::connect(&env_path(ENV_SOCK)?, &env_path(ENV_TOKEN_FILE)?)?;
    let result = client.call("session.info", serde_json::json!({}))?;
    serde_json::to_string(&result)
        .map_err(|error| usage(format!("encode session info: {error}")))
}

fn fail(error: &StageError) -> ExitCode {
    match serde_json::to_string(error) {
        Ok(text) => eprintln!("{text}"),
        Err(encode) => eprintln!("{}: {}", error.code.as_str(), encode),
    }
    ExitCode::from(error.code.exit())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parts: Vec<&str> = args.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["exec-spec", spec] => fail(&stage_driver::exec_spec::run(Path::new(spec))),
        ["session", "info", "--json"] => match session_info() {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(error) => fail(&error),
        },
        _ => fail(&usage(
            "usage: stage-driver session info --json | exec-spec <spec.json>",
        )),
    }
}
