use std::io::{BufRead, Result};

pub(crate) enum CappedLine {
    Eof,
    Line,
    TooLong,
}

pub(crate) fn read_capped_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<CappedLine> {
    output.clear();
    loop {
        let available = stage_core::io_retry::fill_buf(reader)?;
        if available.is_empty() {
            return Ok(if output.is_empty() {
                CappedLine::Eof
            } else {
                CappedLine::Line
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
