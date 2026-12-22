//! Minimal msgpack codec for protocol 6 `DynamicValue` payloads.
//!
//! The protocol mandates msgpack for state, config, and plan values, encoded
//! as `cty` values (see the `cty/msgpack` format in go-cty and
//! `docs/plugin-protocol/` in `OpenTofu`). The workspace intentionally has no
//! msgpack dependency, so this module hand-rolls the narrow slice the
//! `libredev` schemas need: nil, bool, signed/unsigned ints, floats, UTF-8
//! strings, binary, arrays, string-keyed maps/objects, and the cty `unknown`
//! extension (extension type `0` with the one-byte payload `[0x00]`).
#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // every narrowing cast sits behind an explicit range guard
#![allow(clippy::cast_possible_wrap)]
//!
//! Marks: go-cty also multiplexes value marks on extension type `0` (payload
//! `[0x01, marked value]` for the sensitive mark, `[0x00, name list, marked
//! value]` otherwise). Protocol 6 requires core to strip marks before calling
//! a provider, so decoding unwraps and ignores them defensively, and encoding
//! never emits them (sensitivity is declared in the schema instead).

/// `cty` extension type shared by unknown values and marks.
const EXT_CTY: u8 = 0;
/// Mark payload prefix for the sensitive mark.
const MARK_SENSITIVE: u8 = 0x01;
/// Mark payload prefix for a named mark list.
const MARK_NAMED: u8 = 0x00;
/// Nesting cap that keeps hostile payloads from exhausting the stack.
const MAX_DEPTH: usize = 64;

/// One decoded msgpack value, mirroring the shapes the provider's schemas use.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Absent value (cty `null`).
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed integer.
    Int(i64),
    /// Unsigned integer beyond `i64::MAX`.
    Uint(u64),
    /// Floating point number.
    F64(f64),
    /// UTF-8 string.
    Str(String),
    /// Raw bytes (unused by the current schemas, decoded for completeness).
    Bin(Vec<u8>),
    /// Array or tuple element list.
    Array(Vec<Value>),
    /// Object or map with string keys, insertion-ordered.
    Map(Vec<(String, Value)>),
    /// cty unknown value (planned attributes not yet determined).
    Unknown,
}

impl Value {
    /// Build a `Map` from ordered name/value pairs.
    #[must_use]
    pub fn object(fields: impl IntoIterator<Item = (&'static str, Value)>) -> Self {
        Self::Map(
            fields
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    }

    /// Look up an object field; `None` when absent or not an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Map(fields) => fields.iter().find(|(name, _)| name == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Borrowed string view for [`Value::Str`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }

    /// True for `Null` (absent) values; unknown is not null.
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Best-effort integer view for cty `Number` attributes.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            Self::Uint(value) => i64::try_from(*value).ok(),
            Self::F64(value) if value.fract() == 0.0 => i64::try_from(*value as i128).ok(),
            _ => None,
        }
    }
}

/// Failure decoding an untrusted msgpack stream.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DecodeError {
    /// The stream ended mid-value.
    #[error("unexpected end of msgpack input")]
    Eof,
    /// Bytes remain after the leading value.
    #[error("trailing bytes after msgpack value")]
    Trailing,
    /// Nesting deeper than [`MAX_DEPTH`].
    #[error("msgpack input nests too deeply")]
    Depth,
    /// A format byte this codec does not implement.
    #[error("unsupported msgpack format byte 0x{0:02x}")]
    Unsupported(u8),
    /// An extension value that is neither a cty unknown nor a marked value.
    #[error("unsupported cty extension payload")]
    UnsupportedExtension,
    /// String bytes were not valid UTF-8.
    #[error("msgpack string is not valid UTF-8")]
    Utf8,
    /// A JSON fallback payload was unreadable.
    #[error("invalid JSON state payload: {0}")]
    Json(String),
}

/// Encode `value` into `out` with deterministic byte output.
pub fn encode(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.push(0xc0),
        Value::Bool(false) => out.push(0xc2),
        Value::Bool(true) => out.push(0xc3),
        Value::Int(value) => encode_int(*value, out),
        Value::Uint(value) => encode_uint(*value, out),
        Value::F64(value) => {
            out.push(0xcb);
            out.extend_from_slice(&value.to_bits().to_be_bytes());
        }
        Value::Str(value) => {
            push_str_head(out, value.len());
            out.extend_from_slice(value.as_bytes());
        }
        Value::Bin(value) => {
            push_bin_head(out, value.len());
            out.extend_from_slice(value);
        }
        Value::Array(items) => {
            push_array_head(out, items.len());
            for item in items {
                encode(item, out);
            }
        }
        Value::Map(fields) => {
            push_map_head(out, fields.len());
            for (name, item) in fields {
                push_str_head(out, name.len());
                out.extend_from_slice(name.as_bytes());
                encode(item, out);
            }
        }
        // cty unknown: fixext1, extension type 0, payload byte 0x00.
        Value::Unknown => out.extend_from_slice(&[0xd4, EXT_CTY, 0x00]),
    }
}

fn encode_int(value: i64, out: &mut Vec<u8>) {
    if (0..=0x7f).contains(&value) {
        out.push(value as u8);
    } else if (i64::from(i8::MIN)..=0xff).contains(&value) {
        // cty round-trips negative fixints too, but uint8 also covers 0x80..=0xff.
        if value >= 0 {
            out.extend_from_slice(&[0xcc, value as u8]);
        } else {
            out.extend_from_slice(&[0xd0, value as u8]);
        }
    } else if (i64::from(i16::MIN)..=i64::from(i16::MAX)).contains(&value) {
        out.push(0xd1);
        out.extend_from_slice(&(value as i16).to_be_bytes());
    } else if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&value) {
        out.push(0xd2);
        out.extend_from_slice(&(value as i32).to_be_bytes());
    } else {
        out.push(0xd3);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn encode_uint(value: u64, out: &mut Vec<u8>) {
    if value <= 0x7f {
        out.push(value as u8);
    } else if u8::try_from(value).is_ok() {
        out.extend_from_slice(&[0xcc, value as u8]);
    } else if u16::try_from(value).is_ok() {
        out.push(0xcd);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if u32::try_from(value).is_ok() {
        out.push(0xce);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(0xcf);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn push_str_head(out: &mut Vec<u8>, len: usize) {
    if len <= 0x1f {
        out.push(0xa0 | len as u8);
    } else if u8::try_from(len).is_ok() {
        out.extend_from_slice(&[0xd9, len as u8]);
    } else if u16::try_from(len).is_ok() {
        out.push(0xda);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdb);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn push_bin_head(out: &mut Vec<u8>, len: usize) {
    if u8::try_from(len).is_ok() {
        out.extend_from_slice(&[0xc4, len as u8]);
    } else if u16::try_from(len).is_ok() {
        out.push(0xc5);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xc6);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn push_array_head(out: &mut Vec<u8>, len: usize) {
    if len <= 0x0f {
        out.push(0x90 | len as u8);
    } else if u16::try_from(len).is_ok() {
        out.push(0xdc);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdd);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

fn push_map_head(out: &mut Vec<u8>, len: usize) {
    if len <= 0x0f {
        out.push(0x80 | len as u8);
    } else if u16::try_from(len).is_ok() {
        out.push(0xde);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0xdf);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

/// Decode exactly one complete msgpack value; trailing bytes are rejected.
///
/// # Errors
///
/// Returns a [`DecodeError`] for malformed, over-deep, or unsupported input.
pub fn decode(input: &[u8]) -> Result<Value, DecodeError> {
    let mut cursor = Cursor {
        bytes: input,
        position: 0,
    };
    let value = cursor.value(0)?;
    if cursor.position != input.len() {
        return Err(DecodeError::Trailing);
    }
    Ok(value)
}

/// Decode a JSON state payload (the `DynamicValue.json` fallback and the
/// `UpgradeResourceState` raw state) into the same value model. JSON has no
/// unknown values, so cty unknowns cannot appear here by construction.
///
/// # Errors
///
/// Returns [`DecodeError::Json`] when the bytes are not valid JSON.
pub fn decode_json(input: &[u8]) -> Result<Value, DecodeError> {
    let parsed: serde_json::Value =
        serde_json::from_slice(input).map_err(|error| DecodeError::Json(error.to_string()))?;
    Ok(from_json(&parsed))
}

/// Convert parsed JSON into the value model (numbers keep integralness).
#[must_use]
pub fn from_json(parsed: &serde_json::Value) -> Value {
    match parsed {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(value) => Value::Bool(*value),
        serde_json::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Value::Int(value)
            } else if let Some(value) = number.as_u64() {
                Value::Uint(value)
            } else {
                Value::F64(number.as_f64().unwrap_or_default())
            }
        }
        serde_json::Value::String(value) => Value::Str(value.clone()),
        serde_json::Value::Array(items) => items.iter().map(from_json).collect::<Vec<_>>().into(),
        serde_json::Value::Object(map) => Value::Map(
            map.iter()
                .map(|(name, value)| (name.clone(), from_json(value)))
                .collect(),
        ),
    }
}

impl From<Vec<Value>> for Value {
    fn from(items: Vec<Value>) -> Self {
        Self::Array(items)
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

/// cty numbers do not distinguish signed from unsigned; decoded uints that
/// fit `i64` normalize to [`Value::Int`] so encode/decode round-trips are
/// equality-preserving.
fn uint_value(raw: u64) -> Value {
    match i64::try_from(raw) {
        Ok(small) => Value::Int(small),
        Err(_) => Value::Uint(raw),
    }
}

impl Cursor<'_> {
    fn take(&mut self, len: usize) -> Result<&[u8], DecodeError> {
        let end = self.position.checked_add(len).ok_or(DecodeError::Eof)?;
        if end > self.bytes.len() {
            return Err(DecodeError::Eof);
        }
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn int_be<const N: usize>(&mut self) -> Result<i64, DecodeError> {
        let bytes: [u8; N] = self.take(N)?.try_into().expect("exact length");
        Ok(i128::from_be_bytes(sign_extend::<N>(bytes)) as i64)
    }

    fn uint_be<const N: usize>(&mut self) -> Result<u64, DecodeError> {
        let bytes: [u8; N] = self.take(N)?.try_into().expect("exact length");
        let mut value: u64 = 0;
        for byte in bytes {
            value = (value << 8) | u64::from(byte);
        }
        Ok(value)
    }

    fn float_be<const N: usize>(&mut self) -> Result<f64, DecodeError> {
        let bytes: [u8; N] = self.take(N)?.try_into().expect("exact length");
        if N == 4 {
            let bits: [u8; 4] = bytes[..4].try_into().expect("exact length");
            Ok(f64::from(f32::from_bits(u32::from_be_bytes(bits))))
        } else {
            let mut wide = [0_u8; 8];
            wide[..N].copy_from_slice(&bytes);
            Ok(f64::from_bits(u64::from_be_bytes(wide)))
        }
    }

    fn string(&mut self, len: usize) -> Result<String, DecodeError> {
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| DecodeError::Utf8)
    }

    /// Decode an N-byte length header; lengths that cannot be represented as
    /// `usize` cannot possibly fit in memory, so they fail as truncated input.
    fn len_be<const N: usize>(&mut self) -> Result<usize, DecodeError> {
        usize::try_from(self.uint_be::<N>()?).map_err(|_| DecodeError::Eof)
    }

    fn array(&mut self, len: usize, depth: usize) -> Result<Value, DecodeError> {
        let mut items = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            items.push(self.value(depth)?);
        }
        Ok(Value::Array(items))
    }

    fn map(&mut self, len: usize, depth: usize) -> Result<Value, DecodeError> {
        let mut fields = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            let key = self.value(depth)?;
            let Value::Str(key) = key else {
                return Err(DecodeError::Unsupported(0x01));
            };
            fields.push((key, self.value(depth)?));
        }
        Ok(Value::Map(fields))
    }

    fn ext(&mut self, len: usize, depth: usize) -> Result<Value, DecodeError> {
        let kind = self.u8()?;
        let payload = self.take(len)?.to_vec();
        if kind != EXT_CTY {
            return Err(DecodeError::UnsupportedExtension);
        }
        if len == 1 && payload[0] == MARK_NAMED {
            return Ok(Value::Unknown);
        }
        // Marked value: unwrap and decode the inner value (marks are stripped
        // by core before reaching a provider; tolerate them anyway).
        match payload.first() {
            Some(&MARK_SENSITIVE) if len > 1 => {
                let mut inner_cursor = Cursor {
                    bytes: &payload[1..],
                    position: 0,
                };
                let value = inner_cursor.value(depth + 1)?;
                if inner_cursor.position != payload.len() - 1 {
                    return Err(DecodeError::Trailing);
                }
                Ok(value)
            }
            Some(&MARK_NAMED) if len > 1 => {
                let mut skip = Cursor {
                    bytes: &payload,
                    position: 1,
                };
                skip.value(1)?; // mark-name string
                let mut rest = Cursor {
                    bytes: &payload[skip.position..],
                    position: 0,
                };
                let value = rest.value(depth + 1)?;
                if rest.position != payload.len() - skip.position {
                    return Err(DecodeError::Trailing);
                }
                Ok(value)
            }
            _ => Err(DecodeError::UnsupportedExtension),
        }
    }

    #[allow(clippy::too_many_lines)] // one flat msgpack format dispatch
    fn value(&mut self, depth: usize) -> Result<Value, DecodeError> {
        if depth > MAX_DEPTH {
            return Err(DecodeError::Depth);
        }
        let byte = self.u8()?;
        let value = match byte {
            0x00..=0x7f => Value::Int(i64::from(byte)),
            0x80..=0x8f => self.map(usize::from(byte & 0x0f), depth + 1)?,
            0x90..=0x9f => self.array(usize::from(byte & 0x0f), depth + 1)?,
            0xa0..=0xbf => Value::Str(self.string(usize::from(byte & 0x1f))?),
            0xc0 => Value::Null,
            0xc1 => return Err(DecodeError::Unsupported(byte)),
            0xc2 => Value::Bool(false),
            0xc3 => Value::Bool(true),
            0xc4 => {
                let len = usize::from(self.u8()?);
                Value::Bin(self.take(len)?.to_vec())
            }
            0xc5 => {
                let len = self.len_be::<2>()?;
                Value::Bin(self.take(len)?.to_vec())
            }
            0xc6 => {
                let len = self.len_be::<4>()?;
                Value::Bin(self.take(len)?.to_vec())
            }
            0xc7 => {
                let len = usize::from(self.u8()?);
                self.ext(len, depth)?
            }
            0xc8 => {
                let len = self.len_be::<2>()?;
                self.ext(len, depth)?
            }
            0xc9 => {
                let len = self.len_be::<4>()?;
                self.ext(len, depth)?
            }
            0xca => Value::F64(self.float_be::<4>()?),
            0xcb => Value::F64(self.float_be::<8>()?),
            0xcc => uint_value(u64::from(self.u8()?)),
            0xcd => uint_value(self.uint_be::<2>()?),
            0xce => uint_value(self.uint_be::<4>()?),
            0xcf => uint_value(self.uint_be::<8>()?),
            0xd0 => Value::Int(self.int_be::<1>()?),
            0xd1 => Value::Int(self.int_be::<2>()?),
            0xd2 => Value::Int(self.int_be::<4>()?),
            0xd3 => Value::Int(self.int_be::<8>()?),
            0xd4 => self.ext(1, depth)?,
            0xd5 => self.ext(2, depth)?,
            0xd6 => self.ext(4, depth)?,
            0xd7 => self.ext(8, depth)?,
            0xd8 => self.ext(16, depth)?,
            0xd9 => {
                let len = usize::from(self.u8()?);
                Value::Str(self.string(len)?)
            }
            0xda => {
                let len = self.len_be::<2>()?;
                Value::Str(self.string(len)?)
            }
            0xdb => {
                let len = self.len_be::<4>()?;
                Value::Str(self.string(len)?)
            }
            0xdc => {
                let len = self.len_be::<2>()?;
                self.array(len, depth + 1)?
            }
            0xdd => {
                let len = self.len_be::<4>()?;
                self.array(len, depth + 1)?
            }
            0xde => {
                let len = self.len_be::<2>()?;
                self.map(len, depth + 1)?
            }
            0xdf => {
                let len = self.len_be::<4>()?;
                self.map(len, depth + 1)?
            }
            0xe0..=0xff => Value::Int(i64::from(byte as i8)),
        };
        Ok(value)
    }
}

const fn sign_extend<const N: usize>(bytes: [u8; N]) -> [u8; 16] {
    // Big-endian: the payload sits RIGHT-aligned and the leading bytes carry
    // the sign extension.
    let mut wide = [if bytes[0] & 0x80 == 0x80 { 0xff } else { 0x00 }; 16];
    let mut index = 0;
    while index < N {
        wide[16 - N + index] = bytes[index];
        index += 1;
    }
    wide
}

#[cfg(test)]
mod tests {
    use super::{DecodeError, Value, decode, decode_json, encode};

    fn round_trip(value: &Value) {
        let mut buffer = Vec::new();
        encode(value, &mut buffer);
        let decoded = decode(&buffer).expect("decodes");
        assert_eq!(&decoded, value);
        let mut again = Vec::new();
        encode(&decoded, &mut again);
        assert_eq!(buffer, again, "encoding is deterministic");
    }

    #[test]
    fn scalars_round_trip() {
        for value in [
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            Value::Int(0),
            Value::Int(127),
            Value::Int(128),
            Value::Int(-1),
            Value::Int(-33),
            Value::Int(i64::MIN),
            Value::Int(i64::MAX),
            Value::Uint(u64::MAX),
            Value::F64(-2.5),
            Value::Str(String::new()),
            Value::Str("ldv_ag_Ab3dEf7hIjK9_secret".into()),
            Value::Str("héllo 🦀".into()),
            Value::Bin(vec![0x00, 0xff, 0x10]),
            Value::Unknown,
        ] {
            round_trip(&value);
        }
    }

    #[test]
    fn nested_structures_round_trip() {
        round_trip(&Value::object([
            ("id", Value::Str("agent-1".into())),
            ("env", Value::object([("A", Value::Str("1".into()))])),
            (
                "metadata",
                Value::Array(vec![Value::object([
                    ("key", Value::Str("cpu".into())),
                    ("interval", Value::Int(10)),
                    ("unknown_child", Value::Unknown),
                ])]),
            ),
        ]));
        let long = "x".repeat(300);
        round_trip(&Value::object([("startup_script", Value::Str(long))]));
        let wide = Value::Array((0..40_i64).map(Value::Int).collect());
        round_trip(&wide);
    }

    #[test]
    fn decode_rejects_trailing_and_malformed_input() {
        assert!(matches!(decode(&[]), Err(DecodeError::Eof)));
        assert!(matches!(decode(&[0x01, 0x02]), Err(DecodeError::Trailing)));
        assert!(matches!(
            decode(&[0xc1]),
            Err(DecodeError::Unsupported(0xc1))
        ));
        assert!(matches!(decode(&[0xa1, 0xff]), Err(DecodeError::Utf8)));
        assert!(matches!(
            decode(&[0xd4, 0x05, 0x00]),
            Err(DecodeError::UnsupportedExtension)
        ));
    }

    #[test]
    fn cty_unknown_and_sensitive_marks_decode_correctly() {
        // Unknown: fixext1, ext type 0, payload [0].
        assert_eq!(decode(&[0xd4, 0x00, 0x00]), Ok(Value::Unknown));
        // Sensitive mark wrapping int 42: ext8, len 2, type 0, [0x01, 0x2a].
        assert_eq!(decode(&[0xc7, 0x02, 0x00, 0x01, 0x2a]), Ok(Value::Int(42)));
    }

    #[test]
    fn json_fallback_maps_to_the_same_model() {
        let value = decode_json(br#"{"a": 1, "b": [true, null, "s"], "c": 2.5}"#).expect("json");
        assert_eq!(
            value,
            Value::object([
                ("a", Value::Int(1)),
                (
                    "b",
                    Value::Array(vec![Value::Bool(true), Value::Null, Value::Str("s".into())])
                ),
                ("c", Value::F64(2.5)),
            ])
        );
    }
}
