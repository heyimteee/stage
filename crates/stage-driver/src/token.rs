//! Driver token: 32 CSPRNG bytes, 64 lowercase hex on disk, compared in constant time.

use stage_core::error::StageError;

pub const TOKEN_BYTES: usize = 32;
pub const TOKEN_FILE_BYTES: usize = TOKEN_BYTES * 2 + 1;

pub trait Entropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), StageError>;
}

pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), StageError> {
        Err(crate::not_implemented("os entropy"))
    }
}

pub struct DriverToken([u8; TOKEN_BYTES]);

impl DriverToken {
    pub fn mint(_entropy: &dyn Entropy) -> Result<Self, StageError> {
        Err(crate::not_implemented("token mint"))
    }

    /// Parse a token file body: exactly 64 lowercase hex characters and one `\n`.
    pub fn parse_file_text(_text: &str) -> Option<Self> {
        None
    }

    /// Parse the 64-hex form used inside `hello` (no trailing newline).
    pub fn parse_hex(_hex: &str) -> Option<Self> {
        None
    }

    pub fn hex(&self) -> String {
        String::new()
    }

    pub fn matches(&self, _other: &DriverToken) -> bool {
        false
    }
}
