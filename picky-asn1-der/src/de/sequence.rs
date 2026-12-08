use crate::de::Deserializer;
use crate::{Asn1DerError, Result};
use serde::de::{DeserializeSeed, SeqAccess};

/// A deserializer for sequences
pub struct Sequence<'a, 'de> {
    de: &'a mut Deserializer<'de>,
    len: usize,
}

impl<'a, 'de> Sequence<'a, 'de> {
    /// Creates a lazy deserializer that can walk through the sequence's sub-elements
    pub fn deserialize_lazy(de: &'a mut Deserializer<'de>, len: usize) -> Self {
        Self { de, len }
    }
}

impl<'de> SeqAccess<'de> for Sequence<'_, 'de> {
    type Error = Asn1DerError;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>> {
        // Check if there are still some data remaining
        if self.len == 0 {
            return Ok(None);
        }

        // Deserialize the element within the remaining sequence bytes.
        let pos = self.de.reader.pos();
        let seq_end_pos = pos.saturating_add(self.len);
        let prev_end_pos = self.de.end_pos;
        self.de.end_pos = Some(match prev_end_pos {
            Some(end) => end.min(seq_end_pos),
            None => seq_end_pos,
        });
        let element = seed.deserialize(&mut *self.de);
        self.de.end_pos = prev_end_pos;
        let element = element?;

        let read = self.de.reader.pos() - pos;
        if self.len < read {
            debug_log!("TRUNCATED DATA (read more than necessary??)");
            return Err(Asn1DerError::TruncatedData);
        }
        self.len -= read;

        Ok(Some(element))
    }
}
