use std::path::Path;
use std::process::ExitCode;

use serde_json::json;
use stage_core::error::{ErrorCode, Phase, StageError};

fn fail(error: &StageError) -> ExitCode {
    eprintln!(
        "{}",
        serde_json::to_string(error).unwrap_or_else(|_| String::from("{}"))
    );
    ExitCode::from(error.code.exit())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["exec-spec", spec] => fail(&stage_driver::exec_spec::run(Path::new(spec))),
        _ => {
            let _ = json!({});
            fail(&StageError::new(
                ErrorCode::ConfigUsageInvalid,
                Phase::Parse,
                "usage: stage-driver session info --json | exec-spec <file>",
            ))
        }
    }
}
