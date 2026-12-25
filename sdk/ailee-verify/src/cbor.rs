use crate::error::{need, Result, VerifyError};
use serde_json::Value;

pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_CBOR_DEPTH: usize = 16;
pub const MAX_MAP_ENTRIES: usize = 64;
pub const MAX_ARRAY_ITEMS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    Null,
    Bool(bool),
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(CborValue, CborValue)>),
    Tag18(Box<CborValue>),
}

impl CborValue {
    pub fn from_json(v: &Value) -> Result<Self> {
        match v {
            Value::Null => Ok(CborValue::Null),
            Value::Bool(b) => Ok(CborValue::Bool(*b)),
            Value::Number(num) => {
                if let Some(u) = num.as_u64() {
                    Ok(CborValue::Int(i128::from(u)))
                } else if let Some(i) = num.as_i64() {
                    Ok(CborValue::Int(i128::from(i)))
                } else {
                    Err(VerifyError::new("ERR_CBOR_UNSUPPORTED_TYPE", "floats forbidden"))
                }
            }
            Value::String(s) => Ok(CborValue::Text(s.clone())),
            Value::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(Self::from_json(item)?);
                }
                Ok(CborValue::Array(out))
            }
            Value::Object(map) => {
                let mut out = Vec::with_capacity(map.len());
                for (k, val) in map {
                    out.push((CborValue::Text(k.clone()), Self::from_json(val)?));
                }
                Ok(CborValue::Map(out))
            }
        }
    }

    pub fn to_json(&self) -> Result<Value> {
        match self {
            CborValue::Null => Ok(Value::Null),
            CborValue::Bool(b) => Ok(Value::Bool(*b)),
            CborValue::Int(i) => {
                if *i >= 0 {
                    let u = u64::try_from(*i)
                        .map_err(|_| VerifyError::new("ERR_CBOR_INT_RANGE", "int > u64::MAX"))?;
                    Ok(Value::Number(serde_json::Number::from(u)))
                } else {
                    let signed = i64::try_from(*i)
                        .map_err(|_| VerifyError::new("ERR_CBOR_INT_RANGE", "int < i64::MIN"))?;
                    Ok(Value::Number(serde_json::Number::from(signed)))
                }
            }
            CborValue::Bytes(b) => Ok(Value::String(hex::encode(b))),
            CborValue::Text(s) => Ok(Value::String(s.clone())),
            CborValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(item.to_json()?);
                }
                Ok(Value::Array(out))
            }
            CborValue::Map(entries) => {
                let mut out = serde_json::Map::new();
                for (k, v) in entries {
                    let key_s = match k {
                        CborValue::Text(s) => s.clone(),
                        CborValue::Int(i) => i.to_string(),
                        _ => return Err(VerifyError::new("ERR_CBOR_KEY_TYPE", "invalid map key")),
                    };
                    out.insert(key_s, v.to_json()?);
                }
                Ok(Value::Object(out))
            }
            CborValue::Tag18(inner) => inner.to_json(),
        }
    }

    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn map_get_str(&self, key: &str) -> Option<&CborValue> {
        self.as_map()?
            .iter()
            .find(|(k, _)| matches!(k, CborValue::Text(s) if s == key))
            .map(|(_, v)| v)
    }

    pub fn map_get_int(&self, key: i128) -> Option<&CborValue> {
        self.as_map()?
            .iter()
            .find(|(k, _)| matches!(k, CborValue::Int(i) if *i == key))
            .map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            CborValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

fn encode_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let base = major << 5;
    if n < 24 {
        out.push(base | (n as u8));
    } else if n < 256 {
        out.push(base | 24);
        out.push(n as u8);
    } else if n < 65_536 {
        out.push(base | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < (1u64 << 32) {
        out.push(base | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(base | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn encode_cbor(value: &CborValue) -> Result<Vec<u8>> {
    encode_cbor_with_bounds(value, 0, MAX_FRAME_BYTES, MAX_ARRAY_ITEMS, MAX_MAP_ENTRIES)
}

pub fn encode_cbor_with_bounds(
    value: &CborValue,
    depth: usize,
    max_bytes: usize,
    max_array_items: usize,
    max_map_entries: usize,
) -> Result<Vec<u8>> {
    need(depth <= MAX_CBOR_DEPTH, "ERR_CBOR_DEPTH_EXCEEDED", "depth exceeded")?;
    let mut out = Vec::new();
    match value {
        CborValue::Null => out.push(0xf6),
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Int(v) => {
            if *v >= 0 {
                let n = u64::try_from(*v)
                    .map_err(|_| VerifyError::new("ERR_CBOR_INT_RANGE", "int exceeds 64-bit bound"))?;
                encode_head(&mut out, 0, n);
            } else {
                let mag = (-1i128) - *v;
                let n = u64::try_from(mag)
                    .map_err(|_| VerifyError::new("ERR_CBOR_INT_RANGE", "int exceeds 64-bit bound"))?;
                encode_head(&mut out, 1, n);
            }
        }
        CborValue::Bytes(b) => {
            need(b.len() <= max_bytes, "ERR_FRAME_TOO_LARGE", "byte string exceeds limit")?;
            encode_head(&mut out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            let b = s.as_bytes();
            need(b.len() <= max_bytes, "ERR_FRAME_TOO_LARGE", "text string exceeds limit")?;
            encode_head(&mut out, 3, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborValue::Array(items) => {
            need(items.len() <= max_array_items, "ERR_CBOR_ARRAY_LIMIT", "array length exceeded")?;
            encode_head(&mut out, 4, items.len() as u64);
            for item in items {
                let enc = encode_cbor_with_bounds(
                    item,
                    depth + 1,
                    max_bytes,
                    max_array_items,
                    max_map_entries,
                )?;
                out.extend_from_slice(&enc);
            }
        }
        CborValue::Map(entries) => {
            need(entries.len() <= max_map_entries, "ERR_CBOR_MAP_LIMIT", "map entries exceeded")?;
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                need(
                    matches!(k, CborValue::Int(_) | CborValue::Text(_)),
                    "ERR_CBOR_KEY_TYPE",
                    "unsupported map key type",
                )?;
                let ek = encode_cbor_with_bounds(
                    k,
                    depth + 1,
                    max_bytes,
                    max_array_items,
                    max_map_entries,
                )?;
                let ev = encode_cbor_with_bounds(
                    v,
                    depth + 1,
                    max_bytes,
                    max_array_items,
                    max_map_entries,
                )?;
                pairs.push((ek, ev));
            }
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            for i in 1..pairs.len() {
                need(pairs[i - 1].0 != pairs[i].0, "ERR_CBOR_DUPLICATE_KEY", "duplicate map key")?;
            }
            encode_head(&mut out, 5, pairs.len() as u64);
            for (ek, ev) in pairs {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
        CborValue::Tag18(inner) => {
            out.push(0xd2);
            let enc = encode_cbor_with_bounds(
                inner,
                depth + 1,
                max_bytes,
                max_array_items,
                max_map_entries,
            )?;
            out.extend_from_slice(&enc);
        }
    }
    Ok(out)
}

pub fn decode_cbor(raw: &[u8], allow_tag18: bool) -> Result<CborValue> {
    decode_cbor_with_bounds(raw, allow_tag18, MAX_FRAME_BYTES, MAX_ARRAY_ITEMS, MAX_MAP_ENTRIES)
}

pub fn decode_cbor_with_bounds(
    raw: &[u8],
    allow_tag18: bool,
    max_bytes: usize,
    max_array_items: usize,
    max_map_entries: usize,
) -> Result<CborValue> {
    need(!raw.is_empty(), "ERR_CBOR_EMPTY", "empty CBOR payload")?;
    need(raw.len() <= max_bytes, "ERR_FRAME_TOO_LARGE", "CBOR length > max_bytes")?;

    let mut pos: usize = 0;

    fn take<'a>(raw: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
        if pos.checked_add(n).map(|end| end <= raw.len()).unwrap_or(false) {
            let chunk = &raw[*pos..*pos + n];
            *pos += n;
            Ok(chunk)
        } else {
            Err(VerifyError::new("ERR_CBOR_TRUNCATED", "unexpected end of CBOR data"))
        }
    }

    fn read_uint(raw: &[u8], pos: &mut usize, ai: u8) -> Result<u64> {
        if ai < 24 {
            return Ok(u64::from(ai));
        }
        if ai == 31 {
            return Err(VerifyError::new("ERR_CBOR_INDEFINITE_LENGTH", "indefinite CBOR forbidden"));
        }
        if ai > 27 {
            return Err(VerifyError::new("ERR_CBOR_UNSUPPORTED_AI", format!("reserved ai={ai}")));
        }
        let width = 1usize << (ai - 24);
        let chunk = take(raw, pos, width)?;
        let val = match width {
            1 => u64::from(chunk[0]),
            2 => u64::from(u16::from_be_bytes([chunk[0], chunk[1]])),
            4 => u64::from(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])),
            8 => u64::from_be_bytes(chunk.try_into().unwrap()),
            _ => unreachable!(),
        };
        let min_val = match ai {
            24 => 24u64,
            25 => 256u64,
            26 => 65_536u64,
            27 => 1u64 << 32,
            _ => unreachable!(),
        };
        need(val >= min_val, "ERR_CBOR_NONCANONICAL_INT", "non-canonical integer width")?;
        Ok(val)
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_item(
        raw: &[u8],
        pos: &mut usize,
        depth: usize,
        allow_tag18: bool,
        max_bytes: usize,
        max_array_items: usize,
        max_map_entries: usize,
    ) -> Result<CborValue> {
        need(depth <= MAX_CBOR_DEPTH, "ERR_CBOR_DEPTH_EXCEEDED", "nesting depth exceeded")?;
        let initial = take(raw, pos, 1)?[0];
        let major = initial >> 5;
        let ai = initial & 31;
        if major == 7 {
            return match ai {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                31 => Err(VerifyError::new("ERR_CBOR_INDEFINITE_LENGTH", "break marker forbidden")),
                _ => Err(VerifyError::new("ERR_CBOR_UNSUPPORTED_TYPE", format!("unsupported simple ai={ai}"))),
            };
        }
        let n = read_uint(raw, pos, ai)?;
        match major {
            0 => Ok(CborValue::Int(i128::from(n))),
            1 => Ok(CborValue::Int(-1i128 - i128::from(n))),
            2 => {
                let len = usize::try_from(n).map_err(|_| VerifyError::new("ERR_FRAME_TOO_LARGE", "byte len"))?;
                need(len <= max_bytes, "ERR_FRAME_TOO_LARGE", "byte string > max_bytes")?;
                Ok(CborValue::Bytes(take(raw, pos, len)?.to_vec()))
            }
            3 => {
                let len = usize::try_from(n).map_err(|_| VerifyError::new("ERR_FRAME_TOO_LARGE", "text len"))?;
                need(len <= max_bytes, "ERR_FRAME_TOO_LARGE", "text string > max_bytes")?;
                let slice = take(raw, pos, len)?;
                let text = std::str::from_utf8(slice)
                    .map_err(|e| VerifyError::new("ERR_CBOR_INVALID_UTF8", e.to_string()))?;
                Ok(CborValue::Text(text.to_owned()))
            }
            4 => {
                let len = usize::try_from(n).map_err(|_| VerifyError::new("ERR_CBOR_ARRAY_LIMIT", "arr len"))?;
                need(len <= max_array_items, "ERR_CBOR_ARRAY_LIMIT", "array length exceeded")?;
                let mut out = Vec::with_capacity(len);
                for _ in 0..len {
                    out.push(parse_item(
                        raw,
                        pos,
                        depth + 1,
                        allow_tag18,
                        max_bytes,
                        max_array_items,
                        max_map_entries,
                    )?);
                }
                Ok(CborValue::Array(out))
            }
            5 => {
                let len = usize::try_from(n).map_err(|_| VerifyError::new("ERR_CBOR_MAP_LIMIT", "map len"))?;
                need(len <= max_map_entries, "ERR_CBOR_MAP_LIMIT", "map entries exceeded")?;
                let mut out = Vec::with_capacity(len);
                let mut seen: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
                let mut prev_raw: Option<Vec<u8>> = None;
                for _ in 0..len {
                    let k_start = *pos;
                    let k = parse_item(
                        raw,
                        pos,
                        depth + 1,
                        allow_tag18,
                        max_bytes,
                        max_array_items,
                        max_map_entries,
                    )?;
                    let k_raw = raw[k_start..*pos].to_vec();
                    need(
                        matches!(k, CborValue::Int(_) | CborValue::Text(_)),
                        "ERR_CBOR_KEY_TYPE",
                        "map key must be int or text",
                    )?;
                    need(!seen.contains(&k_raw), "ERR_CBOR_DUPLICATE_KEY", "duplicate CBOR map key")?;
                    if let Some(prev) = &prev_raw {
                        need(k_raw > *prev, "ERR_CBOR_UNSORTED_KEYS", "unsorted CBOR map keys")?;
                    }
                    seen.insert(k_raw.clone());
                    prev_raw = Some(k_raw);
                    let v = parse_item(
                        raw,
                        pos,
                        depth + 1,
                        allow_tag18,
                        max_bytes,
                        max_array_items,
                        max_map_entries,
                    )?;
                    out.push((k, v));
                }
                Ok(CborValue::Map(out))
            }
            6 => {
                need(allow_tag18 && n == 18, "ERR_CBOR_UNSUPPORTED_TYPE", format!("unsupported tag {n}"))?;
                let inner = parse_item(
                    raw,
                    pos,
                    depth + 1,
                    allow_tag18,
                    max_bytes,
                    max_array_items,
                    max_map_entries,
                )?;
                Ok(CborValue::Tag18(Box::new(inner)))
            }
            _ => Err(VerifyError::new("ERR_CBOR_UNSUPPORTED_TYPE", "unknown major type")),
        }
    }

    let result = parse_item(
        raw,
        &mut pos,
        0,
        allow_tag18,
        max_bytes,
        max_array_items,
        max_map_entries,
    )?;
    need(pos == raw.len(), "ERR_CBOR_TRAILING_BYTES", "trailing bytes after CBOR root")?;
    Ok(result)
}

pub fn frame_encode(body: &[u8]) -> Result<Vec<u8>> {
    need(!body.is_empty(), "ERR_FRAME_EMPTY", "zero-length frame forbidden")?;
    need(body.len() <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE", "frame length > max")?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

pub fn frame_decode_length(header: &[u8]) -> Result<usize> {
    need(header.len() == 4, "ERR_FRAME_HEADER_TRUNCATED", "expected 4-byte frame header")?;
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    need(len > 0, "ERR_FRAME_EMPTY", "zero-length frame forbidden")?;
    need(len <= MAX_FRAME_BYTES, "ERR_FRAME_TOO_LARGE", "frame length > max")?;
    Ok(len)
}
