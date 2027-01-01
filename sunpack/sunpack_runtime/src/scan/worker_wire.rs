//! Binary worker frames. The matching C++ codec is internal/worker_wire.hpp.
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::{fmt, io};

#[derive(Debug)]
pub(super) struct Error(String);
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Self(message.to_string())
    }
}
impl From<Error> for io::Error {
    fn from(error: Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, error)
    }
}
pub(super) fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
fn invalid(message: &str) -> Error {
    Error(message.into())
}

pub(super) struct Decoder<'a> {
    pub data: &'a [u8],
    depth: usize,
}
impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, depth: 0 }
    }
    pub fn routing_text(&mut self, field: &str) -> Result<&'a str, Error> {
        if self.byte()? != 10 {
            return Err(invalid("worker object expected"));
        }
        while self.data.first() != Some(&0) {
            let key = <&str>::deserialize(&mut *self)?;
            if key == field {
                return <&str>::deserialize(&mut *self);
            }
            de::IgnoredAny::deserialize(&mut *self)?;
        }
        Err(Error(format!("worker {field} missing")))
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if count > self.data.len() {
            return Err(invalid("truncated worker value"));
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Ok(head)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let count = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        self.take(count)
    }
    fn finish_container(&mut self) -> Result<(), Error> {
        self.depth -= 1;
        if self.byte()? != 0 {
            return Err(invalid("worker container has extra values"));
        }
        Ok(())
    }
}
impl<'de> de::Deserializer<'de> for &mut Decoder<'de> {
    type Error = Error;
    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.byte()? {
            1 => visitor.visit_unit(),
            2 => visitor.visit_bool(false),
            3 => visitor.visit_bool(true),
            4 => visitor.visit_u64(u64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            5 => visitor.visit_i64(i64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            6 => visitor.visit_f64(f64::from_le_bytes(self.take(8)?.try_into().unwrap())),
            7 => visitor.visit_borrowed_str(
                std::str::from_utf8(self.string()?).map_err(|_| invalid("invalid worker UTF-8"))?,
            ),
            8 => visitor.visit_borrowed_bytes(self.string()?),
            tag @ (9 | 10) => {
                if self.depth == 64 {
                    return Err(invalid("worker value nesting exceeds schema"));
                }
                self.depth += 1;
                let value = if tag == 9 {
                    visitor.visit_seq(&mut *self)?
                } else {
                    visitor.visit_map(&mut *self)?
                };
                self.finish_container()?;
                Ok(value)
            }
            11 => visitor.visit_u64(self.byte()? as u64),
            12 => visitor.visit_u64(u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as u64),
            _ => Err(invalid("invalid worker value tag")),
        }
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.data.first() == Some(&1) {
            self.byte()?;
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }
    // Serde's borrowed byte visitor also accepts text. A binary field must
    // keep its wire type even when its contents happen to be valid UTF-8.
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        if self.byte()? != 8 { return Err(invalid("worker binary field expected")); }
        visitor.visit_borrowed_bytes(self.string()?)
    }
    serde::forward_to_deserialize_any! { bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string byte_buf unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any }
}
impl<'de> SeqAccess<'de> for &mut Decoder<'de> {
    type Error = Error;
    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        if self.data.first() == Some(&0) {
            Ok(None)
        } else {
            seed.deserialize(&mut **self).map(Some)
        }
    }
}
impl<'de> MapAccess<'de> for &mut Decoder<'de> {
    type Error = Error;
    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        match self.data.first() {
            Some(0) => Ok(None),
            Some(7) => seed.deserialize(&mut **self).map(Some),
            _ => Err(invalid("worker object key must be text")),
        }
    }
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        seed.deserialize(&mut **self)
    }
}

pub(crate) fn encode_worker_frame(value: &impl serde::Serialize) -> io::Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(96);
    frame.extend_from_slice(&HEADER);
    request::encode(&mut frame, value)?;
    if frame.get(HEADER.len()) != Some(&10) {
        return Err(protocol_error("worker object expected"));
    }
    finish_frame(&mut frame, false)?;
    Ok(frame)
}

const HEADER: [u8; 8] = *b"SPBF\0\0\0\0";
const MORE: u32 = 1 << 31;
const REQUEST_CHUNK_BYTES: usize = 512 * 1024;

fn finish_frame(frame: &mut [u8], more: bool) -> io::Result<()> {
    let len = u32::try_from(frame.len() - HEADER.len()).ok().filter(|len| *len < MORE)
        .ok_or_else(|| protocol_error("worker frame exceeds protocol length"))?;
    let size = len | if more { MORE } else { 0 };
    frame[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(())
}

#[path = "worker_wire/request.rs"]
mod request;
pub(crate) use request::{small_request, write_request};

pub(super) fn frame_payload(frame: &[u8]) -> io::Result<&[u8]> {
    let size = frame_size(frame)?;
    if size != frame.len() {
        return Err(protocol_error("truncated or trailing worker frame"));
    }
    Ok(&frame[8..])
}
fn frame_size(header: &[u8]) -> io::Result<usize> {
    if header.len() < 8 || &header[..4] != b"SPBF" {
        return Err(protocol_error("invalid worker frame header"));
    }
    Ok(u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize + 8)
}

/// Holds only an incomplete frame. Complete frames in the incoming read are
/// decoded in place without full-stream copies.
#[derive(Default)]
pub(crate) struct NativeWorkerFrameDecoder {
    pending: Vec<u8>,
}
impl NativeWorkerFrameDecoder {
    /// Dispatch each complete frame before decoding the next, so a damaged
    /// suffix cannot prevent delivery of the valid prefix.
    pub(crate) fn feed(
        &mut self,
        mut data: &[u8],
        mut dispatch: impl FnMut(super::worker_event::WorkerFrame<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        use super::worker_event::parse_worker_transport_event;

        while !data.is_empty() {
            if self.pending.is_empty() && data.len() >= HEADER.len() {
                let size = frame_size(data)?;
                if data.len() >= size {
                    dispatch(parse_worker_transport_event(&data[..size])?)?;
                    data = &data[size..];
                    continue;
                }
                self.pending.extend_from_slice(data);
                break;
            }
            if self.pending.len() < HEADER.len() {
                let count = (HEADER.len() - self.pending.len()).min(data.len());
                self.pending.extend_from_slice(&data[..count]);
                data = &data[count..];
                if self.pending.len() < HEADER.len() {
                    break;
                }
            }
            let size = frame_size(&self.pending)?;
            let count = (size - self.pending.len()).min(data.len());
            self.pending.extend_from_slice(&data[..count]);
            data = &data[count..];
            if self.pending.len() == size {
                // A borrowed event lives only through this call. Do not retain
                // the peak frame allocation while the worker is idle.
                dispatch(parse_worker_transport_event(&std::mem::take(&mut self.pending))?)?;
            }
        }
        Ok(())
    }
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.pending = Vec::new();
            return Err(protocol_error("truncated worker frame at EOF"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/worker_wire/tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::decode_request;
