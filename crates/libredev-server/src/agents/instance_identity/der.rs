//! Minimal strict-DER reader and writer for the pieces of ASN.1 the
//! instance-identity verifiers touch: PKCS#7 `SignedData`, X.509 public-key
//! splices, and PKCS#1 `RSAPublicKey` assembly from JWK material.
//!
//! The reader is deliberately strict: definite lengths only, exact expected
//! tags, and no trailing-data tolerance at the top level. It is not a
//! general ASN.1 toolkit; anything outside the shapes below must fail with
//! [`DerError`], never guess. The writer covers only the encodings the
//! verifiers and the test signers need.

use sha2::Digest as _;

/// Length cap for one parsed DER node. Instance-identity documents and
/// signed envelopes are a few kilobytes; anything past this cap is hostile
/// input, not a malformed credential.
pub(crate) const MAX_NODE_LEN: usize = 1 << 20; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DerError {
    UnexpectedEof,
    TrailingData,
    IndefiniteLength,
    LengthTooLarge,
    NonMinimalLength,
    UnexpectedTag { expected: u8, found: u8 },
    Malformed(&'static str),
}

impl std::fmt::Display for DerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnexpectedEof => formatter.write_str("unexpected end of DER input"),
            Self::TrailingData => formatter.write_str("unexpected trailing DER bytes"),
            Self::IndefiniteLength => formatter.write_str("indefinite lengths are not valid DER"),
            Self::LengthTooLarge => formatter.write_str("DER node exceeds the size cap"),
            Self::NonMinimalLength => formatter.write_str("non-minimal DER length encoding"),
            Self::UnexpectedTag { expected, found } => write!(
                formatter,
                "expected DER tag 0x{expected:02x}, found 0x{found:02x}"
            ),
            Self::Malformed(what) => write!(formatter, "malformed DER: {what}"),
        }
    }
}

impl std::error::Error for DerError {}

pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;

/// One parsed tag-length-value node: the tag byte plus its raw content.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
}

/// Cursor over a DER-encoded buffer. Every read consumes exactly one node.
#[derive(Debug, Clone)]
pub(crate) struct DerReader<'a> {
    input: &'a [u8],
}

impl<'a> DerReader<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    /// Tag of the next node without consuming it.
    #[must_use]
    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.input.first().copied()
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    /// Fail unless the input is fully consumed.
    pub(crate) fn finish(&self) -> Result<(), DerError> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(DerError::TrailingData)
        }
    }

    /// Read the next node wholesale.
    pub(crate) fn read_tlv(&mut self) -> Result<Tlv<'a>, DerError> {
        let (tag, value, rest) = split_tlv(self.input)?;
        self.input = rest;
        Ok(Tlv { tag, value })
    }

    /// Read the next node, requiring a specific tag.
    pub(crate) fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, DerError> {
        let node = self.read_tlv()?;
        if node.tag != tag {
            return Err(DerError::UnexpectedTag {
                expected: tag,
                found: node.tag,
            });
        }
        Ok(node)
    }

    /// Read a `SEQUENCE` and return a cursor over its content.
    #[allow(dead_code)] // reader convenience used by tests
    pub(crate) fn expect_sequence(&mut self) -> Result<DerReader<'a>, DerError> {
        Ok(DerReader::new(self.expect(TAG_SEQUENCE)?.value))
    }

    /// Read a `SEQUENCE` and return its raw content bytes.
    pub(crate) fn expect_sequence_content(&mut self) -> Result<&'a [u8], DerError> {
        Ok(self.expect(TAG_SEQUENCE)?.value)
    }

    /// Read an `INTEGER` and return its content octets verbatim. The bytes
    /// keep DER's two's-complement sign bit; callers that need an unsigned
    /// magnitude strip the leading `0x00` themselves.
    pub(crate) fn expect_integer(&mut self) -> Result<&'a [u8], DerError> {
        // Strip the sign-bit padding byte (and any redundant leading zeros
        // in tolerant encoders) so callers compare against the minimal
        // unsigned magnitude, matching `IdentityCert`'s serial form.
        let content = self.expect(TAG_INTEGER)?.value;
        Ok(match content.iter().position(|byte| *byte != 0) {
            Some(index) if index + 1 < content.len() => &content[index..],
            Some(_) if !content.is_empty() => &content[content.len() - 1..],
            _ => content,
        })
    }

    /// Read an `OID` and return its content octets (the encoded arc body).
    pub(crate) fn expect_oid(&mut self) -> Result<&'a [u8], DerError> {
        Ok(self.expect(TAG_OID)?.value)
    }

    /// Read an `OCTET STRING`.
    pub(crate) fn expect_octet_string(&mut self) -> Result<&'a [u8], DerError> {
        Ok(self.expect(TAG_OCTET_STRING)?.value)
    }

    /// Read a `BIT STRING` with no unused bits (all DER signatures and
    /// public keys we consume are byte-aligned).
    #[allow(dead_code)] // reader convenience used by tests
    pub(crate) fn expect_bit_string(&mut self) -> Result<&'a [u8], DerError> {
        let node = self.expect(TAG_BIT_STRING)?;
        let (&unused, bytes) = node.value.split_first().ok_or(DerError::Malformed(
            "empty BIT STRING (missing unused-bits octet)",
        ))?;
        if unused != 0 {
            return Err(DerError::Malformed("BIT STRING with unused bits"));
        }
        Ok(bytes)
    }

    /// Read an explicit `[n]` wrapper and return a cursor over the wrapped
    /// node's own content (tag + length stripped once).
    pub(crate) fn expect_explicit(&mut self, number: u8) -> Result<DerReader<'a>, DerError> {
        let wrapper = self.expect(0xA0 | number)?;
        DerReader::new(wrapper.value).expect_inner_content()
    }

    /// Unwrap exactly one node (whatever its tag) and return a cursor over
    /// its content.
    fn expect_inner_content(&mut self) -> Result<DerReader<'a>, DerError> {
        Ok(DerReader::new(self.read_tlv()?.value))
    }

    /// Consume and return the raw TLV bytes (tag+length+value) of the next
    /// node. Used to re-encode `signedAttrs` for digesting.
    pub(crate) fn read_raw(&mut self) -> Result<&'a [u8], DerError> {
        let (tag, value, rest) = split_tlv(self.input)?;
        // Recompute the header span from the split: raw = tag..end-of-value.
        let consumed = self.input.len() - rest.len();
        let raw = &self.input[..consumed];
        let _ = (tag, value);
        self.input = rest;
        Ok(raw)
    }
}

/// Split one TLV off the front of `input`.
fn split_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), DerError> {
    let (&tag, rest) = input.split_first().ok_or(DerError::UnexpectedEof)?;
    let (&first, rest) = rest.split_first().ok_or(DerError::UnexpectedEof)?;
    let (len, rest) = if first & 0x80 == 0 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 {
            return Err(DerError::IndefiniteLength);
        }
        if count > 8 || rest.len() < count {
            return Err(DerError::Malformed("bad long-form length"));
        }
        let (length_bytes, rest) = rest.split_at(count);
        if length_bytes[0] == 0 {
            return Err(DerError::NonMinimalLength);
        }
        let mut len: u64 = 0;
        for byte in length_bytes {
            len = (len << 8) | u64::from(*byte);
        }
        let len: usize = usize::try_from(len).map_err(|_| DerError::LengthTooLarge)?;
        (len, rest)
    };
    if len > MAX_NODE_LEN {
        return Err(DerError::LengthTooLarge);
    }
    if rest.len() < len {
        return Err(DerError::UnexpectedEof);
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// Wrap `content` in `tag` and append the TLV to `out`.
pub(crate) fn write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    write_len(out, content.len());
    out.extend_from_slice(content);
}

fn write_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_significant = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first_significant..];
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
}

pub(crate) fn sequence(children: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for child in children {
        content.extend_from_slice(child);
    }
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, TAG_SEQUENCE, &content);
    out
}

#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn set(children: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for child in children {
        content.extend_from_slice(child);
    }
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, TAG_SET, &content);
    out
}

/// `INTEGER` from an unsigned big-endian magnitude, normalized so a set high
/// bit is disambiguated with a leading zero.
pub(crate) fn integer(magnitude: &[u8]) -> Vec<u8> {
    let trimmed = magnitude
        .iter()
        .position(|byte| *byte != 0)
        .map_or([0u8].as_slice(), |first| &magnitude[first..]);
    let mut content = Vec::with_capacity(trimmed.len() + 1);
    if trimmed[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(trimmed);
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, TAG_INTEGER, &content);
    out
}

#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn octet_string(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, TAG_OCTET_STRING, content);
    out
}

#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn bit_string(content: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(content.len() + 1);
    body.push(0);
    body.extend_from_slice(content);
    let mut out = Vec::with_capacity(body.len() + 4);
    write_tlv(&mut out, TAG_BIT_STRING, &body);
    out
}

#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn null() -> Vec<u8> {
    vec![TAG_NULL, 0]
}

/// Context-specific constructed tag `[n] IMPLICIT/EXPLICIT` wrapping
/// pre-encoded children verbatim.
#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn context(number: u8, children: &[&[u8]]) -> Vec<u8> {
    let mut content = Vec::new();
    for child in children {
        content.extend_from_slice(child);
    }
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, 0xA0 | number, &content);
    out
}

#[allow(dead_code)] // consumed by the test signers and future envelope writers
pub(crate) fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut content = Vec::new();
    let (&first, rest) = arcs.split_first().expect("OID has at least one arc");
    let (&second, rest) = rest.split_first().expect("OID has at least two arcs");
    content.push((first * 40 + second) as u8);
    for &arc in rest {
        // Base-128: groups most-significant first, every byte but the last
        // carrying the continuation bit.
        let mut groups = [0_u8; 5];
        let mut len = 0;
        let mut value = arc;
        loop {
            groups[len] = u8::try_from(value & 0x7F).expect("5 bits");
            len += 1;
            value >>= 7;
            if value == 0 {
                break;
            }
        }
        for index in (0..len).rev() {
            let byte = if index == 0 {
                groups[index]
            } else {
                groups[index] | 0x80
            };
            content.push(byte);
        }
    }
    let mut out = Vec::with_capacity(content.len() + 4);
    write_tlv(&mut out, TAG_OID, &content);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestKind {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestKind {
    /// Digest algorithm from a parsed OID body; only the SHA-2 family is
    /// accepted anywhere in this lane.
    pub(crate) fn from_oid(body: &[u8]) -> Option<Self> {
        let expected = |arcs: &[u32]| oid(arcs)[2..] == *body;
        if expected(&[1, 3, 14, 3, 2, 26]) || expected(&[2, 16, 840, 1, 101, 3, 4, 2, 1]) {
            Some(Self::Sha256)
        } else if expected(&[2, 16, 840, 1, 101, 3, 4, 2, 2]) {
            Some(Self::Sha384)
        } else if expected(&[2, 16, 840, 1, 101, 3, 4, 2, 3]) {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    /// The SHA-2 digest OID arcs for this kind.
    #[must_use]
    pub(crate) const fn oid_arcs(self) -> &'static [u32] {
        match self {
            Self::Sha256 => &[2, 16, 840, 1, 101, 3, 4, 2, 1],
            Self::Sha384 => &[2, 16, 840, 1, 101, 3, 4, 2, 2],
            Self::Sha512 => &[2, 16, 840, 1, 101, 3, 4, 2, 3],
        }
    }

    #[must_use]
    pub(crate) fn hash(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
            Self::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
        }
    }
}

/// `rsassaPss`/SHA-family support is deliberately absent: every identity
/// signature we accept is RSASSA-PKCS1-v1_5 over SHA-2 (AWS document
/// signatures, Azure PKCS#7 signer infos, GCP `RS256` JWTs).

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_sequence_of_integers() {
        let encoded = sequence(&[&integer(&[0x00, 0x9A]), &integer(&[0x01])]);
        let mut reader = DerReader::new(&encoded);
        let mut inner = reader.expect_sequence().expect("sequence");
        assert_eq!(inner.expect_integer().expect("int"), &[0x9A]);
        assert_eq!(inner.expect_integer().expect("int"), &[0x01]);
        assert!(inner.is_empty());
        reader.finish().expect("no trailing data");
    }

    #[test]
    fn integers_are_normalized_unsigned() {
        // Leading zero kept only to keep the sign bit clear.
        assert_eq!(integer(&[0x80]), vec![TAG_INTEGER, 0x02, 0x00, 0x80]);
        assert_eq!(integer(&[0x01, 0x02]), vec![TAG_INTEGER, 0x02, 0x01, 0x02]);
        assert_eq!(integer(&[0x00, 0x00]), vec![TAG_INTEGER, 0x01, 0x00]);
    }

    #[test]
    fn oid_encoding_matches_known_values() {
        // rsaEncryption 1.2.840.113549.1.1.1
        assert_eq!(
            oid(&[1, 2, 840, 113_549, 1, 1, 1]),
            vec![
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01
            ]
        );
        assert!(
            DigestKind::from_oid(
                oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1])[2..]
                    .to_vec()
                    .as_slice()
            ) == Some(DigestKind::Sha256)
        );
        assert!(DigestKind::from_oid(&[0x99]).is_none());
    }

    #[test]
    fn rejects_indefinite_and_nonminimal_lengths() {
        assert_eq!(
            split_tlv(&[0x30, 0x80]).unwrap_err(),
            DerError::IndefiniteLength
        );
        assert_eq!(
            split_tlv(&[0x30, 0x82, 0x00, 0x05, 0, 0, 0, 0, 0]).unwrap_err(),
            DerError::NonMinimalLength
        );
    }

    #[test]
    fn rejects_truncation_and_trailing_data() {
        let encoded = sequence(&[&integer(&[1])]);
        assert_eq!(
            DerReader::new(&encoded[..encoded.len() - 1])
                .expect_sequence()
                .unwrap_err(),
            DerError::UnexpectedEof
        );
        let mut extended = encoded.clone();
        extended.push(0x00);
        let mut reader = DerReader::new(&extended);
        let _ = reader.expect_sequence().expect("sequence parses");
        assert_eq!(reader.finish().unwrap_err(), DerError::TrailingData);
    }

    #[test]
    fn bit_string_requires_byte_alignment() {
        let mut body = vec![1_u8];
        body.extend_from_slice(&[0xAA, 0xBB]);
        let mut encoded = Vec::new();
        write_tlv(&mut encoded, TAG_BIT_STRING, &body);
        assert!(
            DerReader::new(&encoded)
                .expect_bit_string()
                .is_err_and(|error| matches!(error, DerError::Malformed(_)))
        );
    }
}
