//! Secret material primitives: OS entropy and constant-time comparison.

use stage_core::error::{ErrorCode, Phase, StageError};

/// Compare two fixed-length secrets without an early exit on the first differing byte.
pub fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= std::hint::black_box(a ^ b);
    }
    std::hint::black_box(difference) == 0
}

/// Fill `buf` from the operating system CSPRNG (`/dev/urandom`, the kernel generator on Linux
/// and macOS). There is no fallback source: an unreadable device is an error.
pub fn os_random(buf: &mut [u8]) -> Result<(), StageError> {
    random_from_device(std::path::Path::new(OS_RANDOM_DEVICE), buf)
}

fn random_from_device(device: &std::path::Path, buf: &mut [u8]) -> Result<(), StageError> {
    use std::io::Read;
    let failure = |error: std::io::Error| {
        StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Execute,
            format!("OS random source unavailable: {error}"),
        )
    };
    use std::os::unix::fs::FileTypeExt;
    let mut file = std::fs::File::open(device).map_err(failure)?;
    // A swapped-in regular file or FIFO would hand out predictable bytes or block.
    if !file
        .metadata()
        .map_err(failure)?
        .file_type()
        .is_char_device()
    {
        return Err(StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Execute,
            format!("{} is not a character device", device.display()),
        ));
    }
    file.read_exact(buf).map_err(failure)
}

const OS_RANDOM_DEVICE: &str = "/dev/urandom";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_32_detects_every_single_bit_difference() {
        let base = [0x5au8; 32];
        assert!(ct_eq_32(&base, &base));
        for index in 0..32 {
            for bit in 0..8 {
                let mut other = base;
                other[index] ^= 1 << bit;
                assert!(!ct_eq_32(&base, &other), "byte {index} bit {bit}");
            }
        }
    }

    #[test]
    fn a_regular_file_is_not_an_entropy_source() {
        // The running test binary is a regular file that exists on every platform.
        let path = std::env::current_exe().unwrap();
        let mut buf = [0u8; 32];
        let result = random_from_device(&path, &mut buf);
        assert!(result.is_err());
    }

    #[test]
    fn os_random_fills_the_whole_buffer_with_distinct_draws() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        os_random(&mut first).unwrap();
        os_random(&mut second).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, [0u8; 32]);
    }
}
