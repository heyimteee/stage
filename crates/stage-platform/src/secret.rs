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

/// Fill `buf` from the operating system CSPRNG (`getrandom`). There is no fallback source.
pub fn os_random(buf: &mut [u8]) -> Result<(), StageError> {
    let wanted = buf.len();
    let filled = rustix::rand::getrandom(buf, rustix::rand::GetRandomFlags::empty()).map_err(
        |error| {
            StageError::new(
                ErrorCode::HarnessInternalError,
                Phase::Execute,
                format!("OS random source unavailable: {error}"),
            )
        },
    )?;
    if filled == wanted {
        Ok(())
    } else {
        Err(StageError::new(
            ErrorCode::HarnessInternalError,
            Phase::Execute,
            format!("OS random source returned {filled} of {wanted} bytes"),
        ))
    }
}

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
    fn os_random_fills_the_whole_buffer_with_distinct_draws() {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        os_random(&mut first).unwrap();
        os_random(&mut second).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, [0u8; 32]);
    }
}
