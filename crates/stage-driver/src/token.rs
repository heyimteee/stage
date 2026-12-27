//! Driver token: 32 CSPRNG bytes, 64 lowercase hex on disk, compared in constant time.

use stage_core::error::StageError;
use stage_platform::secret::{ct_eq_32, os_random};

use crate::hex;

pub const TOKEN_BYTES: usize = 32;
pub const TOKEN_FILE_BYTES: usize = TOKEN_BYTES * 2 + 1;

/// Source of randomness for minting. Production wires only the OS source.
pub trait Entropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), StageError>;
}

pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&self, buf: &mut [u8]) -> Result<(), StageError> {
        os_random(buf)
    }
}

pub struct DriverToken([u8; TOKEN_BYTES]);

impl DriverToken {
    pub fn mint(entropy: &dyn Entropy) -> Result<Self, StageError> {
        let mut bytes = [0u8; TOKEN_BYTES];
        entropy.fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Parse a token file body: exactly 64 lowercase hex characters and one `\n`.
    pub fn parse_file_text(text: &str) -> Option<Self> {
        if text.len() != TOKEN_FILE_BYTES {
            return None;
        }
        Self::parse_hex(text.strip_suffix('\n')?)
    }

    /// Parse the 64-hex form used inside `hello` (no trailing newline).
    pub fn parse_hex(text: &str) -> Option<Self> {
        let bytes = hex::decode(text)?;
        match <[u8; TOKEN_BYTES]>::try_from(bytes) {
            Ok(array) => Some(Self(array)),
            Err(_) => None,
        }
    }

    pub fn hex(&self) -> String {
        hex::encode(&self.0)
    }

    pub fn file_text(&self) -> String {
        format!("{}\n", self.hex())
    }

    pub fn matches(&self, other: &DriverToken) -> bool {
        ct_eq_32(&self.0, &other.0)
    }
}

impl Drop for DriverToken {
    fn drop(&mut self) {
        self.0 = [0u8; TOKEN_BYTES];
        std::hint::black_box(&mut self.0);
    }
}

/// Overwrite a string's bytes before it is freed (best effort: the allocator and any earlier
/// copies of the contents are outside this function's reach).
pub fn wipe_string(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}
