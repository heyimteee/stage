//! Newline-delimited reads with a hard cap, shared by journals, ledgers and the driver wire.

use std::io::{BufRead, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CappedLine {
    /// End of input with nothing read.
    Eof,
    /// A complete line: the output ends with `\n`.
    Line,
    /// Input ended after at least one byte but before a `\n`.
    Partial,
    /// The cap was crossed before a `\n`; nothing beyond the cap was buffered.
    TooLong,
}

pub fn read_capped_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<CappedLine> {
    output.clear();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(if output.is_empty() {
                CappedLine::Eof
            } else {
                CappedLine::Partial
            });
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |index| index + 1);
        if output.len().saturating_add(take) > max_bytes {
            return Ok(CappedLine::TooLong);
        }
        output.extend_from_slice(&available[..take]);
        reader.consume(take);
        if newline.is_some() {
            return Ok(CappedLine::Line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_line_partial_eof_and_too_long() {
        let mut out = Vec::new();
        assert_eq!(
            read_capped_line(&mut &b"ab\n"[..], 8, &mut out).unwrap(),
            CappedLine::Line
        );
        assert_eq!(
            read_capped_line(&mut &b"ab"[..], 8, &mut out).unwrap(),
            CappedLine::Partial
        );
        assert_eq!(
            read_capped_line(&mut &b""[..], 8, &mut out).unwrap(),
            CappedLine::Eof
        );
        assert_eq!(
            read_capped_line(&mut &b"abcdef"[..], 3, &mut out).unwrap(),
            CappedLine::TooLong
        );
    }
}
