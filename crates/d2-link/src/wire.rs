//! Little-endian cursor reader and writer shared by the control and stream codecs.

use crate::{LinkError, LinkResult};

pub(crate) fn invalid<T>(why: &'static str) -> LinkResult<T> {
    Err(LinkError::Protocol(why))
}

macro_rules! wire_enum {
    ($(#[$meta:meta])* $vis:vis enum $name:ident { $($(#[$vmeta:meta])* $variant:ident = $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u8)]
        $vis enum $name { $($(#[$vmeta])* $variant = $value),+ }

        impl $name {
            pub const fn code(self) -> u8 {
                self as u8
            }

            pub fn from_code(code: u8) -> $crate::LinkResult<Self> {
                match code {
                    $($value => Ok(Self::$variant),)+
                    _ => Err($crate::LinkError::Protocol(concat!("unknown ", stringify!($name), " value"))),
                }
            }
        }
    };
}
pub(crate) use wire_enum;

pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    pub fn take(&mut self, n: usize) -> LinkResult<&'a [u8]> {
        if self.rest.len() < n {
            return invalid("truncated");
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> LinkResult<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> LinkResult<u8> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> LinkResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> LinkResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> LinkResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    pub fn bool(&mut self) -> LinkResult<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => invalid("bool byte is not 0 or 1"),
        }
    }

    pub fn str8(&mut self) -> LinkResult<String> {
        let len = usize::from(self.u8()?);
        match std::str::from_utf8(self.take(len)?) {
            Ok(s) => Ok(s.to_owned()),
            Err(_) => invalid("string is not utf-8"),
        }
    }

    /// A `u32`-prefixed byte string no longer than `max`.
    pub fn bytes32(&mut self, max: usize) -> LinkResult<&'a [u8]> {
        let len = usize::try_from(self.u32()?).or_else(|_| invalid("length overflow"))?;
        if len > max {
            return invalid("byte string exceeds its limit");
        }
        self.take(len)
    }

    /// `count` elements; each must consume bytes, so a forged count cannot allocate more than the input holds.
    pub fn list<T>(
        &mut self,
        count: usize,
        mut item: impl FnMut(&mut Self) -> LinkResult<T>,
    ) -> LinkResult<Vec<T>> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(item(self)?);
        }
        Ok(out)
    }

    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    pub fn finish(self) -> LinkResult<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            invalid("trailing bytes")
        }
    }
}

#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.raw(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.raw(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.raw(&v.to_le_bytes());
    }

    pub fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub fn str8(&mut self, s: &str) -> LinkResult<()> {
        let len = u8::try_from(s.len()).or_else(|_| invalid("string longer than 255 bytes"))?;
        self.u8(len);
        self.raw(s.as_bytes());
        Ok(())
    }

    pub fn count16(&mut self, n: usize) -> LinkResult<()> {
        self.u16(u16::try_from(n).or_else(|_| invalid("list longer than 65535 entries"))?);
        Ok(())
    }

    pub fn bytes32(&mut self, bytes: &[u8], max: usize) -> LinkResult<()> {
        if bytes.len() > max {
            return invalid("byte string exceeds its limit");
        }
        self.u32(u32::try_from(bytes.len()).or_else(|_| invalid("length overflow"))?);
        self.raw(bytes);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}
