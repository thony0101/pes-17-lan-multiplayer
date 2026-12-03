//! MessagePack subset used by the game (port of ncl_proto.packb / unpackb) and a
//! dynamic value type with Python-like helpers.
use std::fmt::Write as _;

#[derive(Clone, Debug, PartialEq)]
pub enum V {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    /// msgpack str (raw bytes; Python decodes them with surrogateescape)
    Str(Vec<u8>),
    /// msgpack bin (Python bytes)
    Bin(Vec<u8>),
    /// a blob received from a client, forwarded byte-for-byte (never coerced); packs as bin
    Raw(Vec<u8>),
    Arr(Vec<V>),
    Map(Vec<(V, V)>),
}

impl Default for V {
    fn default() -> V {
        V::Nil
    }
}

pub fn s(x: &str) -> V {
    V::Str(x.as_bytes().to_vec())
}
pub fn i(x: i64) -> V {
    V::Int(x)
}

/// Build a map from (&str, V) pairs, keeping order.
pub fn map(items: Vec<(&str, V)>) -> V {
    V::Map(items.into_iter().map(|(k, v)| (s(k), v)).collect())
}

impl V {
    pub fn get(&self, key: &str) -> Option<&V> {
        match self {
            V::Map(m) => m.iter().find(|(k, _)| k.key_eq(key)).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        match self {
            V::Map(m) => m.iter_mut().find(|(k, _)| k.key_eq(key)).map(|(_, v)| v),
            _ => None,
        }
    }
    fn key_eq(&self, key: &str) -> bool {
        matches!(self, V::Str(b) if b == key.as_bytes())
    }
    /// dict[key] = v (replaces in place, keeps position; appends when new)
    pub fn set(&mut self, key: &str, v: V) {
        if let V::Map(m) = self {
            if let Some(e) = m.iter_mut().find(|(k, _)| k.key_eq(key)) {
                e.1 = v;
            } else {
                m.push((s(key), v));
            }
        }
    }
    /// dict.setdefault(key, v)
    pub fn setdefault(&mut self, key: &str, v: V) {
        if self.get(key).is_none() {
            self.set(key, v);
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<V> {
        if let V::Map(m) = self {
            if let Some(p) = m.iter().position(|(k, _)| k.key_eq(key)) {
                return Some(m.remove(p).1);
            }
        }
        None
    }
    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    /// Python truthiness
    pub fn truthy(&self) -> bool {
        match self {
            V::Nil => false,
            V::Bool(b) => *b,
            V::Int(x) => *x != 0,
            V::Float(f) => *f != 0.0,
            V::Str(b) | V::Bin(b) | V::Raw(b) => !b.is_empty(),
            V::Arr(a) => !a.is_empty(),
            V::Map(m) => !m.is_empty(),
        }
    }
    pub fn as_str_lossy(&self) -> Option<String> {
        match self {
            V::Str(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        }
    }
    /// Python str(v) for the scalar types that occur
    pub fn py_str(&self) -> String {
        match self {
            V::Nil => "None".into(),
            V::Bool(b) => if *b { "True" } else { "False" }.into(),
            V::Int(x) => x.to_string(),
            V::Float(f) => py_float(*f),
            V::Str(b) => String::from_utf8_lossy(b).into_owned(),
            other => repr(other),
        }
    }
    /// Python `str(x or default)`
    pub fn str_or(v: Option<&V>, default: &str) -> String {
        match v {
            Some(x) if x.truthy() => x.py_str(),
            _ => default.to_string(),
        }
    }
    /// Python `int(x or default)` (ValueError -> None)
    pub fn int_or(v: Option<&V>, default: i64) -> Option<i64> {
        match v {
            Some(x) if x.truthy() => py_int(x),
            _ => Some(default),
        }
    }
}

/// Python int(x): ints, bools, floats, decimal strings.
pub fn py_int(v: &V) -> Option<i64> {
    match v {
        V::Int(x) => Some(*x),
        V::Bool(b) => Some(*b as i64),
        V::Float(f) => Some(f.trunc() as i64),
        V::Str(b) | V::Bin(b) | V::Raw(b) => {
            let t = String::from_utf8_lossy(b);
            let t = t.trim();
            t.replace('_', "").parse::<i64>().ok()
        }
        _ => None,
    }
}

fn py_float(f: f64) -> String {
    if f.is_finite() && f == f.trunc() && f.abs() < 1e16 {
        format!("{:.1}", f)
    } else {
        format!("{}", f)
    }
}

fn repr_bytes(b: &[u8], prefix: &str) -> String {
    let mut o = String::from(prefix);
    let q = if b.contains(&b'\'') && !b.contains(&b'"') { '"' } else { '\'' };
    o.push(q);
    for &c in b {
        match c {
            b'\\' => o.push_str("\\\\"),
            b'\n' => o.push_str("\\n"),
            b'\r' => o.push_str("\\r"),
            b'\t' => o.push_str("\\t"),
            c if c as char == q => {
                o.push('\\');
                o.push(q)
            }
            32..=126 => o.push(c as char),
            _ => {
                let _ = write!(o, "\\x{:02x}", c);
            }
        }
    }
    o.push(q);
    o
}

/// Python-like repr (for logs only).
pub fn repr(v: &V) -> String {
    match v {
        V::Nil => "None".into(),
        V::Bool(b) => if *b { "True" } else { "False" }.into(),
        V::Int(x) => x.to_string(),
        V::Float(f) => py_float(*f),
        V::Str(b) => match std::str::from_utf8(b) {
            Ok(t) => {
                let mut o = String::from("'");
                for ch in t.chars() {
                    match ch {
                        '\\' => o.push_str("\\\\"),
                        '\'' => o.push_str("\\'"),
                        '\n' => o.push_str("\\n"),
                        '\r' => o.push_str("\\r"),
                        '\t' => o.push_str("\\t"),
                        c if (c as u32) < 32 || c as u32 == 127 => {
                            let _ = write!(o, "\\x{:02x}", c as u32);
                        }
                        c => o.push(c),
                    }
                }
                o.push('\'');
                o
            }
            Err(_) => repr_bytes(b, ""),
        },
        V::Bin(b) | V::Raw(b) => repr_bytes(b, "b"),
        V::Arr(a) => format!("[{}]", a.iter().map(repr).collect::<Vec<_>>().join(", ")),
        V::Map(m) => format!(
            "{{{}}}",
            m.iter().map(|(k, v)| format!("{}: {}", repr(k), repr(v))).collect::<Vec<_>>().join(", ")
        ),
    }
}

pub fn packb(v: &V) -> Vec<u8> {
    let mut out = Vec::new();
    pack(v, &mut out);
    out
}

fn pack(o: &V, out: &mut Vec<u8>) {
    match o {
        V::Nil => out.push(0xc0),
        V::Bool(true) => out.push(0xc3),
        V::Bool(false) => out.push(0xc2),
        V::Int(x) => {
            let x = *x;
            if (0..=0x7f).contains(&x) {
                out.push(x as u8)
            } else if (-32..0).contains(&x) {
                out.push((x & 0xff) as u8)
            } else if (0..=0xff).contains(&x) {
                out.push(0xcc);
                out.push(x as u8)
            } else if (0..=0xffff).contains(&x) {
                out.push(0xcd);
                out.extend_from_slice(&(x as u16).to_be_bytes())
            } else if (0..=0xffff_ffff).contains(&x) {
                out.push(0xce);
                out.extend_from_slice(&(x as u32).to_be_bytes())
            } else if x >= 0 {
                out.push(0xcf);
                out.extend_from_slice(&(x as u64).to_be_bytes())
            } else if x >= -0x80 {
                out.push(0xd0);
                out.push(x as i8 as u8)
            } else if x >= -0x8000 {
                out.push(0xd1);
                out.extend_from_slice(&(x as i16).to_be_bytes())
            } else if x >= -0x8000_0000 {
                out.push(0xd2);
                out.extend_from_slice(&(x as i32).to_be_bytes())
            } else {
                out.push(0xd3);
                out.extend_from_slice(&x.to_be_bytes())
            }
        }
        V::Float(f) => {
            out.push(0xcb);
            out.extend_from_slice(&f.to_be_bytes())
        }
        V::Bin(b) | V::Raw(b) => {
            let n = b.len();
            if n <= 0xff {
                out.push(0xc4);
                out.push(n as u8)
            } else if n <= 0xffff {
                out.push(0xc5);
                out.extend_from_slice(&(n as u16).to_be_bytes())
            } else {
                out.push(0xc6);
                out.extend_from_slice(&(n as u32).to_be_bytes())
            }
            out.extend_from_slice(b)
        }
        V::Str(b) => {
            let n = b.len();
            if n <= 31 {
                out.push(0xa0 | n as u8)
            } else if n <= 0xff {
                out.push(0xd9);
                out.push(n as u8)
            } else if n <= 0xffff {
                out.push(0xda);
                out.extend_from_slice(&(n as u16).to_be_bytes())
            } else {
                out.push(0xdb);
                out.extend_from_slice(&(n as u32).to_be_bytes())
            }
            out.extend_from_slice(b)
        }
        V::Arr(a) => {
            let n = a.len();
            if n <= 15 {
                out.push(0x90 | n as u8)
            } else if n <= 0xffff {
                out.push(0xdc);
                out.extend_from_slice(&(n as u16).to_be_bytes())
            } else {
                out.push(0xdd);
                out.extend_from_slice(&(n as u32).to_be_bytes())
            }
            for x in a {
                pack(x, out)
            }
        }
        V::Map(m) => {
            let n = m.len();
            if n <= 15 {
                out.push(0x80 | n as u8)
            } else if n <= 0xffff {
                out.push(0xde);
                out.extend_from_slice(&(n as u16).to_be_bytes())
            } else {
                out.push(0xdf);
                out.extend_from_slice(&(n as u32).to_be_bytes())
            }
            for (k, v) in m {
                pack(k, out);
                pack(v, out)
            }
        }
    }
}

#[derive(Debug)]
pub struct MsgPackError(pub String);

fn take<'a>(d: &'a [u8], off: usize, n: usize) -> Result<&'a [u8], MsgPackError> {
    d.get(off..off + n).ok_or_else(|| MsgPackError("truncated".into()))
}

/// (value, next offset)
pub fn unpackb(d: &[u8], off: usize) -> Result<(V, usize), MsgPackError> {
    let c = *d.get(off).ok_or_else(|| MsgPackError("truncated".into()))?;
    let mut o = off + 1;
    macro_rules! be {
        ($t:ty, $n:expr) => {{
            let b = take(d, o, $n)?;
            o += $n;
            <$t>::from_be_bytes(b.try_into().unwrap())
        }};
    }
    let v = match c {
        0x00..=0x7f => V::Int(c as i64),
        0xe0..=0xff => V::Int(c as i64 - 0x100),
        0x80..=0x8f | 0xde | 0xdf => {
            let n = match c {
                0xde => be!(u16, 2) as usize,
                0xdf => be!(u32, 4) as usize,
                _ => (c & 0x0f) as usize,
            };
            let mut m = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let (k, o2) = unpackb(d, o)?;
                let (v, o3) = unpackb(d, o2)?;
                o = o3;
                // Python dict: a repeated key keeps its first position, last value
                if let Some(e) = m.iter_mut().find(|(kk, _): &&mut (V, V)| *kk == k) {
                    e.1 = v;
                } else {
                    m.push((k, v));
                }
            }
            V::Map(m)
        }
        0x90..=0x9f | 0xdc | 0xdd => {
            let n = match c {
                0xdc => be!(u16, 2) as usize,
                0xdd => be!(u32, 4) as usize,
                _ => (c & 0x0f) as usize,
            };
            let mut a = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let (v, o2) = unpackb(d, o)?;
                o = o2;
                a.push(v);
            }
            V::Arr(a)
        }
        0xa0..=0xbf | 0xd9 | 0xda | 0xdb => {
            let n = match c {
                0xd9 => be!(u8, 1) as usize,
                0xda => be!(u16, 2) as usize,
                0xdb => be!(u32, 4) as usize,
                _ => (c & 0x1f) as usize,
            };
            // Python slices silently (short strings are not an error)
            let end = (o + n).min(d.len());
            let b = d[o.min(d.len())..end].to_vec();
            o += n;
            V::Str(b)
        }
        0xc0 => V::Nil,
        0xc2 => V::Bool(false),
        0xc3 => V::Bool(true),
        0xc4 | 0xc5 | 0xc6 => {
            let n = match c {
                0xc4 => be!(u8, 1) as usize,
                0xc5 => be!(u16, 2) as usize,
                _ => be!(u32, 4) as usize,
            };
            let end = (o + n).min(d.len());
            let b = d[o.min(d.len())..end].to_vec();
            o += n;
            V::Bin(b)
        }
        0xca => V::Float(be!(f32, 4) as f64),
        0xcb => V::Float(be!(f64, 8)),
        0xcc => V::Int(be!(u8, 1) as i64),
        0xcd => V::Int(be!(u16, 2) as i64),
        0xce => V::Int(be!(u32, 4) as i64),
        0xcf => V::Int(be!(u64, 8) as i64),
        0xd0 => V::Int(be!(i8, 1) as i64),
        0xd1 => V::Int(be!(i16, 2) as i64),
        0xd2 => V::Int(be!(i32, 4) as i64),
        0xd3 => V::Int(be!(i64, 8)),
        _ => return Err(MsgPackError(format!("unsupported type 0x{:02x} at 0x{:x}", c, off))),
    };
    Ok((v, o))
}

/// JSON (serde_json) -> V
pub fn from_json(j: &serde_json::Value) -> V {
    match j {
        serde_json::Value::Null => V::Nil,
        serde_json::Value::Bool(b) => V::Bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(x) = n.as_i64() {
                V::Int(x)
            } else {
                V::Float(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(t) => s(t),
        serde_json::Value::Array(a) => V::Arr(a.iter().map(from_json).collect()),
        serde_json::Value::Object(o) => V::Map(o.iter().map(|(k, v)| (s(k), from_json(v))).collect()),
    }
}

/// V -> JSON (strings lossily as UTF-8; blobs as strings)
pub fn to_json(v: &V) -> serde_json::Value {
    match v {
        V::Nil => serde_json::Value::Null,
        V::Bool(b) => serde_json::Value::Bool(*b),
        V::Int(x) => serde_json::Value::from(*x),
        V::Float(f) => serde_json::Value::from(*f),
        V::Str(b) | V::Bin(b) | V::Raw(b) => serde_json::Value::String(String::from_utf8_lossy(b).into_owned()),
        V::Arr(a) => serde_json::Value::Array(a.iter().map(to_json).collect()),
        V::Map(m) => {
            let mut o = serde_json::Map::new();
            for (k, val) in m {
                o.insert(k.py_str(), to_json(val));
            }
            serde_json::Value::Object(o)
        }
    }
}
