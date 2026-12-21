//! The GS preface: the client's first bytes on a QUIC game stream, so the server-first game protocol can start.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::PeerStream;

pub const PREFACE_MAGIC: [u8; 4] = *b"D2GQ";
pub const PREFACE_VERSION: u8 = 1;
/// Flag bit 0: the body carries a ticket. Bits 1..=7 are reserved and must be 0.
pub const FLAG_TICKET: u8 = 0x01;
pub const HEADER_LEN: usize = 8;
pub const MAX_PREFACE_LEN: usize = 1024;
pub const MAX_BODY_LEN: usize = MAX_PREFACE_LEN - HEADER_LEN;
pub const MAX_TICKET_LEN: usize = MAX_BODY_LEN - 2;
/// How long the server waits for the whole preface.
pub const PREFACE_DEADLINE: Duration = Duration::from_secs(5);

/// `magic[4] · version u8 · flags u8 · body_len u16 · body { ticket_len u16 · ticket }`, little-endian.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GsPreface {
    pub ticket: Vec<u8>,
}

impl std::fmt::Debug for GsPreface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GsPreface").field("ticket", &format_args!("<redacted {} bytes>", self.ticket.len())).finish()
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("GS preface: {message}"))
}

/// Validates the fixed header and returns `(flags, body_len)`.
fn check_header(header: &[u8; HEADER_LEN]) -> io::Result<(u8, usize)> {
    if header[..4] != PREFACE_MAGIC {
        return Err(invalid("bad magic"));
    }
    if header[4] != PREFACE_VERSION {
        return Err(invalid("unknown version"));
    }
    let flags = header[5];
    if flags & !FLAG_TICKET != 0 {
        return Err(invalid("reserved flag set"));
    }
    let body_len = usize::from(u16::from_le_bytes([header[6], header[7]]));
    if !(2..=MAX_BODY_LEN).contains(&body_len) {
        return Err(invalid("body length out of range"));
    }
    Ok((flags, body_len))
}

fn decode_body(flags: u8, body: &[u8]) -> io::Result<GsPreface> {
    let ticket_len = usize::from(u16::from_le_bytes([body[0], body[1]]));
    if ticket_len != body.len() - 2 {
        return Err(invalid("ticket length does not match body length"));
    }
    if (flags & FLAG_TICKET != 0) != (ticket_len > 0) {
        return Err(invalid("ticket flag does not match ticket length"));
    }
    Ok(GsPreface { ticket: body[2..].to_vec() })
}

impl GsPreface {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with_ticket(ticket: Vec<u8>) -> Self {
        Self { ticket }
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.ticket.len() > MAX_TICKET_LEN {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "GS preface: ticket too long"));
        }
        let ticket_len = self.ticket.len() as u16;
        let flags = if self.ticket.is_empty() { 0 } else { FLAG_TICKET };
        let mut out = Vec::with_capacity(HEADER_LEN + 2 + self.ticket.len());
        out.extend_from_slice(&PREFACE_MAGIC);
        out.push(PREFACE_VERSION);
        out.push(flags);
        out.extend_from_slice(&(ticket_len + 2).to_le_bytes());
        out.extend_from_slice(&ticket_len.to_le_bytes());
        out.extend_from_slice(&self.ticket);
        Ok(out)
    }

    /// Decodes exactly one preface; trailing bytes are an error.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let header: &[u8; HEADER_LEN] =
            bytes.get(..HEADER_LEN).and_then(|h| h.try_into().ok()).ok_or_else(|| invalid("truncated header"))?;
        let (flags, body_len) = check_header(header)?;
        let body = &bytes[HEADER_LEN..];
        if body.len() != body_len {
            return Err(invalid("length does not match body length"));
        }
        decode_body(flags, body)
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.encode()?)
    }

    /// Reads one preface, validating the header before reading the body.
    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut header = [0; HEADER_LEN];
        r.read_exact(&mut header)?;
        let (flags, body_len) = check_header(&header)?;
        let mut body = vec![0; body_len];
        r.read_exact(&mut body)?;
        decode_body(flags, &body)
    }

    /// Reads one preface from a blocking stream within `deadline` (`TimedOut` past it); restores the read timeout.
    pub fn read_from_stream(stream: &mut PeerStream, deadline: Duration) -> io::Result<Self> {
        let previous = stream.read_timeout()?;
        let mut reader = DeadlineReader { stream, end: Instant::now() + deadline };
        let result = Self::read_from(&mut reader);
        let restored = reader.stream.set_read_timeout(previous);
        let preface = result?;
        restored?;
        Ok(preface)
    }
}

struct DeadlineReader<'a> {
    stream: &'a mut PeerStream,
    end: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let remaining = self.end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "GS preface: deadline passed"));
            }
            self.stream.set_read_timeout(Some(remaining))?;
            match self.stream.read(buf) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) => {}
                other => return other,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn debug_redacts_ticket() {
        let out = format!("{:?}", super::GsPreface::with_ticket(vec![0xAB; 6]));
        assert!(out.contains("<redacted 6 bytes>"));
        assert!(!out.contains("171") && !out.contains("ab"), "leaked: {out}");
    }

    use super::*;

    fn kind(bytes: &[u8]) -> io::ErrorKind {
        GsPreface::decode(bytes).unwrap_err().kind()
    }

    #[test]
    fn empty_preface_wire() {
        let bytes = GsPreface::empty().encode().unwrap();
        assert_eq!(bytes, [b'D', b'2', b'G', b'Q', 1, 0, 2, 0, 0, 0]);
        assert_eq!(GsPreface::decode(&bytes).unwrap(), GsPreface::empty());
    }

    #[test]
    fn ticket_preface_round_trips() {
        let preface = GsPreface::with_ticket(vec![0xAB; 300]);
        let bytes = preface.encode().unwrap();
        assert_eq!(&bytes[4..8], &[1, FLAG_TICKET, 0x2E, 0x01]);
        assert_eq!(&bytes[8..10], &[0x2C, 0x01]);
        assert_eq!(GsPreface::decode(&bytes).unwrap(), preface);
        let mut cursor = io::Cursor::new(bytes);
        assert_eq!(GsPreface::read_from(&mut cursor).unwrap(), preface);
    }

    #[test]
    fn maximal_ticket_fits_and_one_more_does_not() {
        let max = GsPreface::with_ticket(vec![7; MAX_TICKET_LEN]);
        let bytes = max.encode().unwrap();
        assert_eq!(bytes.len(), MAX_PREFACE_LEN);
        assert_eq!(GsPreface::decode(&bytes).unwrap(), max);
        assert!(GsPreface::with_ticket(vec![7; MAX_TICKET_LEN + 1]).encode().is_err());
    }

    #[test]
    fn rejects_malformed() {
        let good = GsPreface::with_ticket(vec![1, 2, 3]).encode().unwrap();
        let with = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            bytes
        };
        assert_eq!(kind(&with(0, b'X')), io::ErrorKind::InvalidData);
        assert_eq!(kind(&with(4, 2)), io::ErrorKind::InvalidData);
        assert_eq!(kind(&with(5, FLAG_TICKET | 0x02)), io::ErrorKind::InvalidData);
        assert_eq!(kind(&with(5, 0x80 | FLAG_TICKET)), io::ErrorKind::InvalidData);
        assert_eq!(kind(&with(5, 0)), io::ErrorKind::InvalidData);
        assert_eq!(kind(&with(8, 2)), io::ErrorKind::InvalidData);
        let mut oversize = good.clone();
        oversize[6..8].copy_from_slice(&((MAX_BODY_LEN + 1) as u16).to_le_bytes());
        assert_eq!(kind(&oversize), io::ErrorKind::InvalidData);
        let mut short_body = good.clone();
        short_body[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(kind(&short_body), io::ErrorKind::InvalidData);
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(kind(&trailing), io::ErrorKind::InvalidData);
        assert_eq!(kind(&good[..good.len() - 1]), io::ErrorKind::InvalidData);
        assert_eq!(kind(&good[..5]), io::ErrorKind::InvalidData);
        let flagged_empty = [b'D', b'2', b'G', b'Q', 1, FLAG_TICKET, 2, 0, 0, 0];
        assert_eq!(kind(&flagged_empty), io::ErrorKind::InvalidData);
    }

    #[test]
    fn stream_read_rejects_bad_header_before_body() {
        let mut cursor = io::Cursor::new(vec![b'D', b'2', b'G', b'Q', 1, 0, 0xFF, 0xFF]);
        assert_eq!(GsPreface::read_from(&mut cursor).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn reads_from_peer_stream_and_restores_timeout() {
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        let preface = GsPreface::with_ticket(b"ticket".to_vec());
        preface.write_to(&mut client).unwrap();
        client.write_all(b"next").unwrap();
        server.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
        assert_eq!(GsPreface::read_from_stream(&mut server, PREFACE_DEADLINE).unwrap(), preface);
        assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_secs(9)));
        let mut next = [0; 4];
        server.read_exact(&mut next).unwrap();
        assert_eq!(&next, b"next");
    }

    #[test]
    fn silent_client_times_out() {
        let (_client, mut server) = PeerStream::test_pair().unwrap();
        let start = Instant::now();
        let error = GsPreface::read_from_stream(&mut server, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(100));
        assert_eq!(server.read_timeout().unwrap(), None);
    }

    #[test]
    fn partial_preface_times_out() {
        let (mut client, mut server) = PeerStream::test_pair().unwrap();
        client.write_all(&GsPreface::empty().encode().unwrap()[..6]).unwrap();
        let error = GsPreface::read_from_stream(&mut server, Duration::from_millis(100)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
