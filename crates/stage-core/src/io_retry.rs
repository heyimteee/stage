//! Blocking reads that survive `EINTR`.
//!
//! `BufRead::read_line`, `read_until`, `read_exact` and `read_to_end` retry `Interrupted`
//! themselves; a bare `read` or `fill_buf` does not. A socket with a read timeout returns
//! `EINTR` whenever any signal makes a thread's wait wake up, even for a signal whose disposition
//! ignores it (a `SIGCHLD` from an exiting child that is queued to a thread that currently has
//! signals blocked, for instance), so every direct `read`/`fill_buf` on a socket goes through here.

use std::io::{self, BufRead, ErrorKind, Read};

/// `reader.fill_buf()`, retried while the call is interrupted.
pub fn fill_buf<R: BufRead + ?Sized>(reader: &mut R) -> io::Result<&[u8]> {
    loop {
        match reader.fill_buf() {
            Ok(_) => break,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    // The data is buffered now, so this returns it without another system call.
    reader.fill_buf()
}

/// `reader.read(buf)`, retried while the call is interrupted.
pub fn read<R: Read + ?Sized>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    /// Fails with `Interrupted` the given number of times before each real read, exactly what a
    /// signal does to a blocking socket read.
    struct Interrupting<R> {
        inner: R,
        pending: usize,
    }

    impl<R: Read> Read for Interrupting<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pending > 0 {
                self.pending -= 1;
                return Err(io::Error::from(ErrorKind::Interrupted));
            }
            self.inner.read(buf)
        }
    }

    #[test]
    fn fill_buf_and_read_continue_through_interrupted_reads() {
        let source = Interrupting {
            inner: &b"hello\n"[..],
            pending: 3,
        };
        let mut reader = BufReader::new(source);
        assert!(reader.fill_buf().is_err(), "std's fill_buf gives up");
        let available = fill_buf(&mut reader).unwrap();
        assert_eq!(available, b"hello\n");

        let mut source = Interrupting {
            inner: &b"abc"[..],
            pending: 2,
        };
        let mut buffer = [0_u8; 8];
        assert!(source.read(&mut buffer).is_err(), "std's read gives up");
        source.pending = 2;
        assert_eq!(read(&mut source, &mut buffer).unwrap(), 3);
    }
}
