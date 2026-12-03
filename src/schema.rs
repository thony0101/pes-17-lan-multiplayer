//! Port of pes17_schema.py: reply field types per command and coerce().
use crate::msgpack::{packb, py_int, repr, unpackb, V};
use std::collections::HashMap;
use std::sync::LazyLock;

pub const SUCCESS: &str = "NOERR";

pub struct Entry {
    pub result: Vec<(String, String)>,
}

static SCHEMA: LazyLock<HashMap<String, Entry>> = LazyLock::new(|| {
    let j: serde_json::Value = serde_json::from_str(include_str!("pes17_schema.json")).unwrap_or_default();
    let mut m = HashMap::new();
    if let Some(o) = j.as_object() {
        for (k, e) in o {
            let mut res = Vec::new();
            if let Some(a) = e.get("result").and_then(|r| r.as_array()) {
                for p in a {
                    if let (Some(n), Some(t)) = (p.get(0).and_then(|x| x.as_str()), p.get(1).and_then(|x| x.as_str())) {
                        res.push((n.to_string(), t.to_string()));
                    }
                }
            }
            m.insert(k.clone(), Entry { result: res });
        }
    }
    m
});

fn key(msgid: &str) -> String {
    msgid.replace('_', "").to_lowercase()
}

pub fn entry(msgid: &str) -> Option<&'static Entry> {
    SCHEMA.get(&key(msgid))
}

/// name -> type ('int','string','blob','array<blob>','?'), first real type wins.
pub fn field_types(msgid: &str) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    if let Some(e) = entry(msgid) {
        for (n, t) in &e.result {
            if out.get(n).map(|x| x == "?").unwrap_or(true) {
                out.insert(n.clone(), t.clone());
            }
        }
    }
    out.insert("msgid".into(), "string".into());
    out.insert("rqid".into(), "int".into());
    out.insert("result".into(), "string".into());
    out
}

fn to_int(v: &V) -> i64 {
    match v {
        V::Bool(b) => *b as i64,
        V::Int(x) => *x,
        V::Float(f) => f.trunc() as i64,
        V::Str(b) | V::Bin(b) | V::Raw(b) => {
            let t = String::from_utf8_lossy(b);
            let t = t.trim();
            let t = if t.is_empty() { "0" } else { t };
            // Python int(x, 0): decimal, 0x.., 0o.., 0b..
            let (neg, body) = match t.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, t.strip_prefix('+').unwrap_or(t)),
            };
            let lower = body.to_lowercase();
            let r = if let Some(h) = lower.strip_prefix("0x") {
                i64::from_str_radix(h, 16).ok()
            } else if let Some(o) = lower.strip_prefix("0o") {
                i64::from_str_radix(o, 8).ok()
            } else if let Some(b) = lower.strip_prefix("0b") {
                i64::from_str_radix(b, 2).ok()
            } else if lower.len() > 1 && lower.starts_with('0') && lower.chars().any(|c| c != '0') {
                None
            } else {
                lower.replace('_', "").parse::<i64>().ok()
            };
            r.map(|x| if neg { -x } else { x }).unwrap_or(0)
        }
        _ => 0,
    }
}

fn to_str(v: &V) -> V {
    match v {
        V::Str(_) => v.clone(),
        V::Bin(b) | V::Raw(b) => V::Str(String::from_utf8_lossy(b).into_owned().into_bytes()),
        V::Bool(b) => V::Str(if *b { b"1".to_vec() } else { b"0".to_vec() }),
        V::Nil => V::Str(Vec::new()),
        other => V::Str(other.py_str().into_bytes()),
    }
}

fn coerce_dict(d: &mut V, types: &HashMap<String, String>, problems: &mut Vec<String>, path: &str) {
    let keys: Vec<V> = match d {
        V::Map(m) => m.iter().map(|(k, _)| k.clone()).collect(),
        _ => return,
    };
    for k in keys {
        let ks = k.py_str();
        let idx = match d {
            V::Map(m) => match m.iter().position(|(kk, _)| *kk == k) {
                Some(i) => i,
                None => continue,
            },
            _ => return,
        };
        let v = match d {
            V::Map(m) => m[idx].1.clone(),
            _ => return,
        };
        if matches!(v, V::Raw(_)) {
            continue;
        }
        let t = types.get(&ks).map(|s| s.as_str());
        let p = if path.is_empty() { ks.clone() } else { format!("{}.{}", path, ks) };
        let set = |d: &mut V, nv: V| {
            if let V::Map(m) = d {
                m[idx].1 = nv;
            }
        };
        let del = |d: &mut V| {
            if let V::Map(m) = d {
                m.remove(idx);
            }
        };
        if t == Some("blob") {
            let mut v = v;
            if let V::Arr(a) = &v {
                problems.push(format!("{}: list sent where ONE blob is expected -> first element", p));
                if a.is_empty() {
                    del(d);
                    continue;
                }
                v = a[0].clone();
            }
            match &v {
                V::Raw(_) => set(d, v),
                V::Map(_) | V::Bin(_) => {
                    let nv = coerce_item(&v, types, problems, &p);
                    set(d, nv)
                }
                _ => {
                    problems.push(format!("{}: {} where a blob is expected -> dropped", p, repr(&v)));
                    del(d);
                }
            }
            continue;
        }
        if let V::Arr(a) = &v {
            let na: Vec<V> =
                a.iter().enumerate().map(|(i, x)| coerce_item(x, types, problems, &format!("{}[{}]", p, i))).collect();
            set(d, V::Arr(na));
            if !matches!(t, None | Some("array<blob>") | Some("?")) {
                problems.push(format!("{}: list sent but parser expects {}", p, t.unwrap()));
            }
            continue;
        }
        match t {
            Some("array<blob>") => {
                set(d, V::Arr(vec![]));
                problems.push(format!("{}: {} where an array is expected -> []", p, repr(&v)));
            }
            Some("int") => {
                if !matches!(v, V::Int(_)) {
                    let nv = V::Int(to_int(&v));
                    problems.push(format!("{}: {} -> int {}", p, repr(&v), repr(&nv)));
                    set(d, nv);
                }
            }
            Some("string") => {
                if !matches!(v, V::Str(_)) {
                    let nv = to_str(&v);
                    problems.push(format!("{}: {} -> str {}", p, repr(&v), repr(&nv)));
                    set(d, nv);
                }
            }
            None => problems.push(format!("{}: field not read by client parser", p)),
            _ => {}
        }
    }
}

/// List elements must be blobs holding a msgpack document (packed as bin).
fn coerce_item(x: &V, types: &HashMap<String, String>, problems: &mut Vec<String>, path: &str) -> V {
    match x {
        V::Raw(b) => V::Bin(b.clone()),
        V::Bin(b) => match unpackb(b, 0) {
            Ok((mut obj @ V::Map(_), _)) => {
                coerce_dict(&mut obj, types, problems, path);
                V::Bin(packb(&obj))
            }
            _ => V::Bin(b.clone()),
        },
        V::Map(_) => {
            let mut o = x.clone();
            coerce_dict(&mut o, types, problems, path);
            V::Bin(packb(&o))
        }
        other => V::Bin(packb(other)),
    }
}

/// Fix the types of a reply in place; returns notes.
pub fn coerce(resp: &mut V) -> Vec<String> {
    let mut problems = Vec::new();
    if !matches!(resp, V::Map(_)) {
        return problems;
    }
    let msgid = resp.get("msgid").map(|m| m.py_str()).unwrap_or_default();
    let types = field_types(&msgid);
    if entry(&msgid).is_none() {
        problems.push(format!("no schema for {} (types left as-is)", repr(&crate::msgpack::s(&msgid))));
    }
    coerce_dict(resp, &types, &mut problems, "");
    problems
}

/// Every int/string field of an HTTP (JSON) reply, defaulted to 0 / "" (sorted for stability).
pub fn http_defaults(msgid: &str) -> Vec<(String, serde_json::Value)> {
    let mut out: Vec<(String, serde_json::Value)> = Vec::new();
    if let Some(e) = entry(msgid) {
        let ft = field_types(msgid);
        let mut seen = std::collections::HashSet::new();
        for (n, _) in &e.result {
            if ["msgid", "rqid", "result"].contains(&n.as_str()) || !seen.insert(n.clone()) {
                continue;
            }
            match ft.get(n).map(|s| s.as_str()) {
                Some("int") => out.push((n.clone(), serde_json::Value::from(0))),
                Some("string") => out.push((n.clone(), serde_json::Value::from(""))),
                _ => {}
            }
        }
    }
    out
}

/// str/bytes field holding a nested msgpack document -> Raw bytes (None if empty).
pub fn raw_blob(v: Option<&V>) -> Option<V> {
    match v {
        Some(V::Str(b)) | Some(V::Bin(b)) | Some(V::Raw(b)) if !b.is_empty() => Some(V::Raw(b.clone())),
        _ => None,
    }
}

/// Nested msgpack blob -> map, else empty map.
pub fn blob_dict(v: Option<&V>) -> V {
    match v {
        Some(V::Str(b)) | Some(V::Bin(b)) | Some(V::Raw(b)) => match unpackb(b, 0) {
            Ok((m @ V::Map(_), _)) => m,
            _ => V::Map(vec![]),
        },
        _ => V::Map(vec![]),
    }
}

pub fn _unused(v: &V) -> Option<i64> {
    py_int(v)
}
