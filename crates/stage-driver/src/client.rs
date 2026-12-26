//! Client side: credential discovery (§2.3) and a blocking request/response connection.

use std::path::Path;

use serde_json::Value;
use stage_core::error::StageError;

use crate::token::DriverToken;

pub struct Credentials {
    pub run_id: String,
    pub token: DriverToken,
}

/// Validate the driver dir and token file, then read `ready.json` and the token.
pub fn read_credentials(
    _sock: &Path,
    _token_file: &Path,
    _euid: u32,
) -> Result<Credentials, StageError> {
    Err(crate::not_implemented("read credentials"))
}

pub struct Client {}

impl Client {
    pub fn connect(_sock: &Path, _token_file: &Path) -> Result<Client, StageError> {
        Err(crate::not_implemented("client connect"))
    }

    pub fn call(&mut self, _op: &str, _args: Value) -> Result<Value, StageError> {
        Err(crate::not_implemented("client call"))
    }
}
