mod boolean;
mod integer;
mod null;
mod sequence;
mod utf8_string;

use crate::de::boolean::Boolean;
use crate::de::integer::UnsignedInteger;
use crate::de::null::Null;
use crate::de::sequence::Sequence;
use crate::de::utf8_string::Utf8String;
use crate::misc::{Length, PeekableReader, ReadExt};
use crate::{Asn1DerError, Asn1RawDer, Result};
use picky_asn1::Asn1Type;
use picky_asn1::tag::Tag;
use picky_asn1::wrapper::*;
use serde::Deserialize;
use serde::de::Visitor;
use std::io::{Cursor, Read};
use zeroize::{Zeroize, Zeroizing};

const DEFAULT_MAX_LEN: usize = 10240;

/// Deserializes `T` from `bytes`
pub fn from_bytes<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    debug_log!("deserialization using `from_bytes`");
    let mut deserializer = Deserializer::new_from_bytes(bytes);
    T::deserialize(&mut deserializer)
}

/// Deserializes `T` from `reader`
pub fn from_reader<'a, T: Deserialize<'a>>(reader: impl Read + 'a) -> Result<T> {
    from_reader_with_max_len(reader, DEFAULT_MAX_LEN)
}

/// Deserializes `T` from `reader` reading at most n bytes.
pub fn from_reader_with_max_len<'a, T: Deserialize<'a>>(reader: impl Read + 'a, max_len: usize) -> Result<T> {
    debug_log!(
        "deserialization using `from_reader_with_max_len`, max_len = {}",
        max_len
    );
    let mut deserializer = Deserializer::new_from_reader(reader, max_len);
    T::deserialize(&mut deserializer)
}

/// An ASN.1-DER deserializer for `serde`
pub struct Deserializer<'de> {
    reader: PeekableReader<Box<dyn Read + 'de>>,
    buf: Vec<u8>,
    encapsulator_tag_stack: Vec<Tag>,
    header_only: bool,
    raw_der: bool,
    max_len: usize,
    /// End offset of the innermost enclosing `SEQUENCE` in `reader`, when deserializing inside a sequence.
    ///
    /// INVARIANT: When `Some(end)`, `end` is an absolute byte offset in `reader` at or before every outer sequence's end offset.
    /// All bounded read and lookahead helpers stop at `end`, and `Sequence::next_element_seed` restores the previous value on exit.
    end_pos: Option<usize>,
}

impl Drop for Deserializer<'_> {
    fn drop(&mut self) {
        self.zeroize_buf();
    }
}

impl<'de> Deserializer<'de> {
    /// Creates a new deserializer over `bytes`
    pub fn new_from_bytes(bytes: &'de [u8]) -> Self {
        Self::new_from_reader(Cursor::new(bytes), bytes.len())
    }
    /// Creates a new deserializer for `reader`
    pub fn new_from_reader(reader: impl Read + 'de, max_len: usize) -> Self {
        Self {
            reader: PeekableReader::new(Box::new(reader)),
            buf: Vec::new(),
            encapsulator_tag_stack: Vec::with_capacity(3),
            header_only: false,
            raw_der: false,
            max_len,
            end_pos: None,
        }
    }

    fn zeroize_buf(&mut self) {
        // UNTESTED: wipe the entire scratch allocation before reallocation or drop so decoded secret key bytes do not linger on the heap.
        // No test can observe freed heap memory after reallocation or drop; keep resizing to capacity before calling `zeroize`.
        self.buf.resize(self.buf.capacity(), 0);
        self.buf.as_mut_slice().zeroize();
    }

    fn resize_buf(&mut self, len: usize) {
        if self.buf.capacity() < len {
            self.zeroize_buf();
        }
        self.buf.resize(len, 0);
    }

    fn remaining_in_sequence(&self) -> Option<usize> {
        self.end_pos.map(|end_pos| end_pos.saturating_sub(self.reader.pos()))
    }

    fn h_max_payload_len(&self) -> usize {
        match self.remaining_in_sequence() {
            Some(remaining) => self.max_len.min(remaining),
            None => self.max_len,
        }
    }

    fn h_peek_one(&mut self) -> Result<u8> {
        if self.remaining_in_sequence() == Some(0) {
            return Err(Asn1DerError::TruncatedData);
        }
        Ok(self.reader.peek_one()?)
    }

    fn h_read_one(&mut self) -> Result<u8> {
        if self.remaining_in_sequence() == Some(0) {
            return Err(Asn1DerError::TruncatedData);
        }
        Ok(self.reader.read_one()?)
    }

    /// Reads tag and length of the next DER object without reading past any enclosing sequence.
    fn h_next_tag_len(&mut self) -> Result<(Tag, usize)> {
        let limit = self
            .remaining_in_sequence()
            .map_or(u64::MAX, |remaining| remaining as u64);
        let mut bounded = (&mut self.reader).take(limit);
        let tag = Tag::from(bounded.read_one()?);
        let len = Length::deserialized(bounded)?;
        Ok((tag, len))
    }

    /// Reads the next DER TLV verbatim into `self.buf` without peeking past its header or payload.
    fn h_read_raw_der_object(&mut self) -> Result<Tag> {
        let max_len = self.h_max_payload_len();
        if max_len < 2 {
            return Err(Asn1DerError::TruncatedData);
        }

        let tag_byte = self.h_read_one()?;
        let first_len = self.h_read_one()?;

        let mut header = Zeroizing::new([0u8; 2 + std::mem::size_of::<usize>()]);
        header[0] = tag_byte;
        header[1] = first_len;

        let (header_len, msg_len) = if first_len < 128 {
            (2, usize::from(first_len))
        } else {
            let num_len_bytes = usize::from(first_len & 0x7f);
            if std::mem::size_of::<usize>() < num_len_bytes {
                return Err(Asn1DerError::UnsupportedValue);
            }
            if max_len < 2 + num_len_bytes {
                return Err(Asn1DerError::TruncatedData);
            }
            self.reader.read_exact(&mut header[2..2 + num_len_bytes])?;

            let msg_len = header[2..2 + num_len_bytes]
                .iter()
                .fold(0usize, |acc, &byte| (acc << 8) | usize::from(byte));
            (2 + num_len_bytes, msg_len)
        };

        let total_len = header_len.checked_add(msg_len).ok_or(Asn1DerError::TruncatedData)?;
        let tag = Tag::from(tag_byte);
        debug_log!("object read: {} (len = {})", tag, total_len);

        if max_len < total_len {
            debug_log!("TRUNCATED DATA (invalid len: found {}, max is {})", total_len, max_len);
            return Err(Asn1DerError::TruncatedData);
        }

        self.resize_buf(total_len);
        self.buf[..header_len].copy_from_slice(&header[..header_len]);
        self.reader.read_exact(&mut self.buf[header_len..])?;

        debug_log!("object buffer: {:02X?}", self.buf);

        Ok(tag)
    }

    /// Reads the next DER object into `self.buf` and returns the tag.
    fn h_next_object(&mut self) -> Result<Tag> {
        let raw_der = std::mem::take(&mut self.raw_der);
        let (tag, len) = match self.h_decapsulate()? {
            Some((tag, len)) if tag.is_primitive() && !tag.is_universal() => (tag, len),
            _ => {
                if raw_der {
                    return self.h_read_raw_der_object();
                } else {
                    self.h_next_tag_len()?
                }
            }
        };

        debug_log!("object read: {} (len = {})", tag, len);

        let max_len = self.h_max_payload_len();
        if max_len < len {
            debug_log!("TRUNCATED DATA (invalid len: found {}, max is {})", len, max_len);
            return Err(Asn1DerError::TruncatedData);
        }

        self.resize_buf(len);
        self.reader.read_exact(self.buf.as_mut_slice())?;

        debug_log!("object buffer: {:02X?}", self.buf);

        Ok(tag)
    }

    /// Peeks the next DER object tag (ignoring encapsulator).
    fn h_peek_object(&mut self) -> Result<Tag> {
        if self.encapsulator_tag_stack.is_empty() {
            Ok(Tag::from(self.h_peek_one()?))
        } else {
            let max_bytes = self.remaining_in_sequence().unwrap_or(usize::MAX);
            let slice = self.reader.peek_buffer_bounded(max_bytes)?;
            let mut cursor = 0;
            for encapsulator_tag in self
                .encapsulator_tag_stack
                .iter()
                .filter(|tag| tag.is_constructed() || **tag == Tag::BIT_STRING || **tag == Tag::OCTET_STRING)
            {
                let encapsulator_tag = *encapsulator_tag;
                debug_log!("encapsulator: {}", encapsulator_tag);

                if slice.len() < cursor + 2 {
                    debug_log!("peek_object: TRUNCATED DATA (couldn't read encapsulator tag or length)");
                    return Err(Asn1DerError::TruncatedData);
                }

                // Check tag.
                if slice[cursor] != encapsulator_tag.inner() {
                    debug_log!(
                        "peek_object: INVALID (found {}, expected encapsulator tag {})",
                        Tag::from(slice[cursor]),
                        encapsulator_tag
                    );
                    self.encapsulator_tag_stack.clear();
                    return Err(Asn1DerError::InvalidData);
                }

                let length = {
                    let len = Length::deserialized(&mut Cursor::new(&slice[cursor + 1..]))?;
                    Length::encoded_len(len)
                };

                cursor = if encapsulator_tag == BitStringAsn1Container::<()>::TAG {
                    cursor + length + 2
                } else {
                    cursor + length + 1
                };
            }

            if slice.len() <= cursor {
                debug_log!("peek_object: TRUNCATED DATA (couldn't read object tag)");
                return Err(Asn1DerError::TruncatedData);
            }

            Ok(Tag::from(slice[cursor]))
        }
    }

    fn h_encapsulate(&mut self, tag: Tag) {
        debug_log!("{} pushed as encapsulator", tag);
        self.encapsulator_tag_stack.push(tag);
    }

    fn h_decapsulate(&mut self) -> Result<Option<(Tag, usize)>> {
        if self.encapsulator_tag_stack.is_empty() {
            Ok(None)
        } else {
            let mut tag = Tag::NULL;
            let mut len = 0;
            for idx in 0..self.encapsulator_tag_stack.len() {
                let encapsulator_tag = self.encapsulator_tag_stack[idx];

                tag = Tag::from(self.h_peek_one()?);
                if tag != encapsulator_tag {
                    debug_log!(
                        "decapsulate: INVALID (found {}, expected encapsulator tag {})",
                        tag,
                        encapsulator_tag
                    );
                    // Clear the stack so the next deserialization does not inherit stale encapsulators.
                    self.encapsulator_tag_stack.clear();
                    return Err(Asn1DerError::InvalidData);
                }

                let (_, next_len) = self.h_next_tag_len()?;
                len = next_len;

                if encapsulator_tag == Tag::BIT_STRING {
                    // Discard unused-bits count.
                    self.h_read_one()?;
                }
            }

            self.encapsulator_tag_stack.clear();
            Ok(Some((tag, len)))
        }
    }
}

impl<'de> serde::de::Deserializer<'de> for &mut Deserializer<'de> {
    type Error = Asn1DerError;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_any");
        match self.h_peek_object()? {
            Tag::BOOLEAN => self.deserialize_bool(visitor),
            Tag::INTEGER => {
                debug_log!("deserialize_any: can't be used on INTEGER");
                Err(Asn1DerError::InvalidData)
            }
            Tag::NULL => self.deserialize_unit(visitor),
            Tag::OCTET_STRING => self.deserialize_byte_buf(visitor),
            Tag::SEQUENCE => self.deserialize_seq(visitor),
            Tag::UTF8_STRING => self.deserialize_string(visitor),
            Tag::BMP_STRING => self.deserialize_string(visitor),
            Tag::OID => self.deserialize_bytes(visitor),
            Tag::BIT_STRING => self.deserialize_byte_buf(visitor),
            Tag::UTC_TIME => self.deserialize_bytes(visitor),
            Tag::GENERALIZED_TIME => self.deserialize_bytes(visitor),
            Tag::PRINTABLE_STRING => self.deserialize_byte_buf(visitor),
            Tag::NUMERIC_STRING => self.deserialize_byte_buf(visitor),
            Tag::IA5_STRING => self.deserialize_byte_buf(visitor),
            Tag::GENERAL_STRING => self.deserialize_byte_buf(visitor),
            ExplicitContextTag0::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag0::<()>::NAME, visitor),
            ExplicitContextTag1::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag1::<()>::NAME, visitor),
            ExplicitContextTag2::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag2::<()>::NAME, visitor),
            ExplicitContextTag3::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag3::<()>::NAME, visitor),
            ExplicitContextTag4::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag4::<()>::NAME, visitor),
            ExplicitContextTag5::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag5::<()>::NAME, visitor),
            ExplicitContextTag6::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag6::<()>::NAME, visitor),
            ExplicitContextTag7::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag7::<()>::NAME, visitor),
            ExplicitContextTag8::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag8::<()>::NAME, visitor),
            ExplicitContextTag9::<()>::TAG => self.deserialize_newtype_struct(ExplicitContextTag9::<()>::NAME, visitor),
            ExplicitContextTag10::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag10::<()>::NAME, visitor)
            }
            ExplicitContextTag11::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag11::<()>::NAME, visitor)
            }
            ExplicitContextTag12::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag12::<()>::NAME, visitor)
            }
            ExplicitContextTag13::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag13::<()>::NAME, visitor)
            }
            ExplicitContextTag14::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag14::<()>::NAME, visitor)
            }
            ExplicitContextTag15::<()>::TAG => {
                self.deserialize_newtype_struct(ExplicitContextTag15::<()>::NAME, visitor)
            }
            ImplicitContextTag0::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag0::<()>::NAME, visitor),
            ImplicitContextTag1::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag1::<()>::NAME, visitor),
            ImplicitContextTag2::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag2::<()>::NAME, visitor),
            ImplicitContextTag3::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag3::<()>::NAME, visitor),
            ImplicitContextTag4::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag4::<()>::NAME, visitor),
            ImplicitContextTag5::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag5::<()>::NAME, visitor),
            ImplicitContextTag6::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag6::<()>::NAME, visitor),
            ImplicitContextTag7::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag7::<()>::NAME, visitor),
            ImplicitContextTag8::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag8::<()>::NAME, visitor),
            ImplicitContextTag9::<()>::TAG => self.deserialize_newtype_struct(ImplicitContextTag9::<()>::NAME, visitor),
            ImplicitContextTag10::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag10::<()>::NAME, visitor)
            }
            ImplicitContextTag11::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag11::<()>::NAME, visitor)
            }
            ImplicitContextTag12::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag12::<()>::NAME, visitor)
            }
            ImplicitContextTag13::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag13::<()>::NAME, visitor)
            }
            ImplicitContextTag14::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag14::<()>::NAME, visitor)
            }
            ImplicitContextTag15::<()>::TAG => {
                self.deserialize_newtype_struct(ImplicitContextTag15::<()>::NAME, visitor)
            }
            _ => {
                debug_log!("deserialize_any: INVALID");
                Err(Asn1DerError::InvalidData)
            }
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_bool");
        match self.h_peek_object()? {
            Tag::BOOLEAN => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_bool: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_bool(Boolean::deserialize(&self.buf)?)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_i8: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_i16: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_i32: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_i64: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_i128<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_i128: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_u8");
        match self.h_peek_object()? {
            Tag::INTEGER => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_u8: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_u8(UnsignedInteger::deserialize(&self.buf)?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_u16");
        match self.h_peek_object()? {
            Tag::INTEGER => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_u16: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_u16(UnsignedInteger::deserialize(&self.buf)?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_u32");
        match self.h_peek_object()? {
            Tag::INTEGER => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_u32: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_u32(UnsignedInteger::deserialize(&self.buf)?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_u64");
        match self.h_peek_object()? {
            Tag::INTEGER => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_u64: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_u64(UnsignedInteger::deserialize(&self.buf)?)
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_u128");
        match self.h_peek_object()? {
            Tag::INTEGER => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_u128: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_u128(UnsignedInteger::deserialize(&self.buf)?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_f32: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_f64: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_char");
        match self.h_peek_object()? {
            Tag::UTF8_STRING => {}
            Tag::BMP_STRING => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_char: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }

        self.h_next_object()?;
        let s = Utf8String::deserialize(&self.buf)?;

        let c = s.chars().next().ok_or(Asn1DerError::UnsupportedValue)?;
        visitor.visit_char(c)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_str");
        match self.h_peek_object()? {
            Tag::UTF8_STRING => {}
            Tag::BMP_STRING => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_str: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_str(Utf8String::deserialize(&self.buf)?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_string");
        match self.h_peek_object()? {
            Tag::UTF8_STRING => {}
            Tag::BMP_STRING => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_string: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        visitor.visit_string(Utf8String::deserialize(&self.buf)?.to_string())
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_bytes");
        match self.h_peek_object()? {
            Tag::OCTET_STRING => {}
            Tag::OID => {}
            Tag::BIT_STRING => {}
            Tag::INTEGER => {}
            Tag::UTC_TIME => {}
            Tag::GENERALIZED_TIME => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                if self.header_only {
                    self.header_only = false;
                    if self.remaining_in_sequence().is_some_and(|remaining| remaining < 2) {
                        return Err(Asn1DerError::TruncatedData);
                    }
                    self.resize_buf(2);
                    self.reader.read_exact(&mut self.buf)?;
                    return visitor.visit_bytes(&self.buf);
                }

                debug_log!("deserialize_bytes: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }

        self.h_next_object()?;
        visitor.visit_bytes(&self.buf)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_byte_buf");
        if !self.raw_der {
            match self.h_peek_object()? {
                Tag::OCTET_STRING => {}
                Tag::BIT_STRING => {}
                Tag::INTEGER => {}
                Tag::UTF8_STRING => {}
                Tag::BMP_STRING => {}
                Tag::PRINTABLE_STRING => {}
                Tag::NUMERIC_STRING => {}
                Tag::IA5_STRING => {}
                Tag::GENERAL_STRING => {}
                tag if tag.is_primitive() && !tag.is_universal() => {}
                _tag => {
                    debug_log!("deserialize_byte_buf: INVALID (found {})", _tag);
                    return Err(Asn1DerError::InvalidData);
                }
            }
        }
        self.h_next_object()?;
        visitor.visit_byte_buf(self.buf.to_vec())
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_option");
        visitor.visit_some(self)
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_unit");
        match self.h_peek_object()? {
            Tag::NULL => {}
            tag if tag.is_primitive() && !tag.is_universal() => {}
            _tag => {
                debug_log!("deserialize_unit: INVALID (found {})", _tag);
                return Err(Asn1DerError::InvalidData);
            }
        }
        self.h_next_object()?;
        Null::deserialize(&self.buf)?;
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_unit_struct");
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_newtype_struct: {}", name);
        match name {
            BitStringAsn1Container::<()>::NAME => self.h_encapsulate(Tag::BIT_STRING),
            OctetStringAsn1Container::<()>::NAME => self.h_encapsulate(Tag::OCTET_STRING),
            ExplicitContextTag0::<()>::NAME => self.h_encapsulate(ExplicitContextTag0::<()>::TAG),
            ExplicitContextTag1::<()>::NAME => self.h_encapsulate(ExplicitContextTag1::<()>::TAG),
            ExplicitContextTag2::<()>::NAME => self.h_encapsulate(ExplicitContextTag2::<()>::TAG),
            ExplicitContextTag3::<()>::NAME => self.h_encapsulate(ExplicitContextTag3::<()>::TAG),
            ExplicitContextTag4::<()>::NAME => self.h_encapsulate(ExplicitContextTag4::<()>::TAG),
            ExplicitContextTag5::<()>::NAME => self.h_encapsulate(ExplicitContextTag5::<()>::TAG),
            ExplicitContextTag6::<()>::NAME => self.h_encapsulate(ExplicitContextTag6::<()>::TAG),
            ExplicitContextTag7::<()>::NAME => self.h_encapsulate(ExplicitContextTag7::<()>::TAG),
            ExplicitContextTag8::<()>::NAME => self.h_encapsulate(ExplicitContextTag8::<()>::TAG),
            ExplicitContextTag9::<()>::NAME => self.h_encapsulate(ExplicitContextTag9::<()>::TAG),
            ExplicitContextTag10::<()>::NAME => self.h_encapsulate(ExplicitContextTag10::<()>::TAG),
            ExplicitContextTag11::<()>::NAME => self.h_encapsulate(ExplicitContextTag11::<()>::TAG),
            ExplicitContextTag12::<()>::NAME => self.h_encapsulate(ExplicitContextTag12::<()>::TAG),
            ExplicitContextTag13::<()>::NAME => self.h_encapsulate(ExplicitContextTag13::<()>::TAG),
            ExplicitContextTag14::<()>::NAME => self.h_encapsulate(ExplicitContextTag14::<()>::TAG),
            ExplicitContextTag15::<()>::NAME => self.h_encapsulate(ExplicitContextTag15::<()>::TAG),
            ImplicitContextTag0::<()>::NAME => self.h_encapsulate(ImplicitContextTag0::<()>::TAG),
            ImplicitContextTag1::<()>::NAME => self.h_encapsulate(ImplicitContextTag1::<()>::TAG),
            ImplicitContextTag2::<()>::NAME => self.h_encapsulate(ImplicitContextTag2::<()>::TAG),
            ImplicitContextTag3::<()>::NAME => self.h_encapsulate(ImplicitContextTag3::<()>::TAG),
            ImplicitContextTag4::<()>::NAME => self.h_encapsulate(ImplicitContextTag4::<()>::TAG),
            ImplicitContextTag5::<()>::NAME => self.h_encapsulate(ImplicitContextTag5::<()>::TAG),
            ImplicitContextTag6::<()>::NAME => self.h_encapsulate(ImplicitContextTag6::<()>::TAG),
            ImplicitContextTag7::<()>::NAME => self.h_encapsulate(ImplicitContextTag7::<()>::TAG),
            ImplicitContextTag8::<()>::NAME => self.h_encapsulate(ImplicitContextTag8::<()>::TAG),
            ImplicitContextTag9::<()>::NAME => self.h_encapsulate(ImplicitContextTag9::<()>::TAG),
            ImplicitContextTag10::<()>::NAME => self.h_encapsulate(ImplicitContextTag10::<()>::TAG),
            ImplicitContextTag11::<()>::NAME => self.h_encapsulate(ImplicitContextTag11::<()>::TAG),
            ImplicitContextTag12::<()>::NAME => self.h_encapsulate(ImplicitContextTag12::<()>::TAG),
            ImplicitContextTag13::<()>::NAME => self.h_encapsulate(ImplicitContextTag13::<()>::TAG),
            ImplicitContextTag14::<()>::NAME => self.h_encapsulate(ImplicitContextTag14::<()>::TAG),
            ImplicitContextTag15::<()>::NAME => self.h_encapsulate(ImplicitContextTag15::<()>::TAG),
            HeaderOnly::<()>::NAME => self.header_only = true,
            Asn1RawDer::NAME => self.raw_der = true,
            _ => {}
        }

        let result = visitor.visit_newtype_struct(&mut *self);

        // `Optional` recovers from this error and moves on to the next field, which must not inherit the
        // encapsulators or the raw DER and header-only modes set up for the failed value.
        if result.is_err() {
            self.encapsulator_tag_stack.clear();
            self.raw_der = false;
            self.header_only = false;
        }

        result
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_seq");

        self.h_decapsulate()?;

        // Read tag and length.
        let (tag, len) = self.h_next_tag_len()?;
        debug_log!("tag: {}, len: {}", tag, len);
        if !tag.is_constructed() {
            debug_log!("deserialize_seq: INVALID (found {})", tag);
            return Err(Asn1DerError::InvalidData);
        }
        if self.remaining_in_sequence().is_some_and(|remaining| remaining < len) {
            return Err(Asn1DerError::TruncatedData);
        }

        visitor.visit_seq(Sequence::deserialize_lazy(self, len))
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_tuple: {}", _len);
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value> {
        debug_log!("deserialize_tuple_struct: {}({})", _name, _len);
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_map: UNSUPPORTED");
        Err(Asn1DerError::UnsupportedType)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        debug_log!("deserialize_struct: {}", _name);
        self.deserialize_seq(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value> {
        debug_log!("deserialize_enum: deserialize sequence as choice");
        let max_bytes = self.remaining_in_sequence().unwrap_or(usize::MAX);
        let slice = self.reader.peek_buffer_bounded(max_bytes)?;
        if slice.len() < 2 {
            debug_log!("TRUNCATED DATA (couldn't read length)");
            return Err(Asn1DerError::TruncatedData);
        }
        let payload_len = Length::deserialized(&mut Cursor::new(&slice[1..]))?;
        let header_len = 1 + Length::encoded_len(payload_len);
        let len = header_len.checked_add(payload_len).ok_or(Asn1DerError::TruncatedData)?;
        if self.remaining_in_sequence().is_some_and(|remaining| remaining < len) {
            return Err(Asn1DerError::TruncatedData);
        }
        visitor.visit_seq(Sequence::deserialize_lazy(self, len))
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_identifier: peek next tag id");
        let tag = self.h_peek_object()?;
        debug_log!("next tag id: {}", tag);
        visitor.visit_u8(tag.inner())
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value> {
        debug_log!("deserialize_ignored_any");

        // Skip tag and read length without reading past any enclosing sequence.
        let (_tag, len) = self.h_next_tag_len()?;

        // Bound skipped payload length by both the configured limit and any enclosing sequence.
        let max_len = self.h_max_payload_len();
        if max_len < len {
            debug_log!("TRUNCATED DATA (invalid len: found {}, max is {})", len, max_len);
            return Err(Asn1DerError::TruncatedData);
        }

        // UNTESTED: the discard buffer is wrapped in `Zeroizing` so skipped secret key material is wiped on success, error, or unwind.
        // No test can reliably observe stack memory after drop; keep `Zeroizing::new` around the discard buffer.
        let mut discard = Zeroizing::new([0u8; 256]);
        let mut remaining = len;
        while remaining != 0 {
            let chunk = remaining.min(discard.len());
            self.reader.read_exact(&mut discard[..chunk])?;
            remaining -= chunk;
        }
        drop(discard);

        visitor.visit_unit()
    }
}
