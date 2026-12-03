//! RC4, CBC-RC4 frame cipher, frame builder/decoder, KX key derivation.
//! Port of relay/rc4.py, kps_secure.py, kps_keys.py (byte-identical except the zlib
//! encoder: any valid zlib stream is accepted by the game's inflate).
use std::collections::HashMap;
use std::io::{Read, Write};

pub const KX_KEY: [u8; 16] = [
    0xa9, 0x77, 0xd3, 0x92, 0xdb, 0x0e, 0x55, 0xb9, 0x9d, 0x16, 0x41, 0xc2, 0xd4, 0xf8, 0x27, 0x39,
];
pub const FEEDBACK0: u8 = 0xEA;
pub const KEY_LEN: usize = 4;
pub const SHARE_LEN: usize = 0x100;
const MASK: u64 = 0xFFFF_FFFF;

#[derive(Clone)]
pub struct Arc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Arc4 {
    pub fn new(key: &[u8]) -> Arc4 {
        assert!(!key.is_empty());
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Arc4 { s, i: 0, j: 0 }
    }
    #[inline]
    pub fn byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        self.j = self.j.wrapping_add(self.s[self.i as usize]);
        self.s.swap(self.i as usize, self.j as usize);
        self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize]
    }
    pub fn crypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter().map(|b| b ^ self.byte()).collect()
    }
}

/// Every frame restarts RC4 with the same key: cache the keystream per key.
#[derive(Default)]
pub struct KsCache {
    map: HashMap<Vec<u8>, (Arc4, Vec<u8>)>,
}

impl KsCache {
    pub fn get(&mut self, key: &[u8], n: usize) -> &[u8] {
        if !self.map.contains_key(key) {
            if self.map.len() >= 256 {
                self.map.clear();
            }
            self.map.insert(key.to_vec(), (Arc4::new(key), Vec::new()));
        }
        let e = self.map.get_mut(key).unwrap();
        if e.1.len() < n {
            let want = n.max(2048);
            while e.1.len() < want {
                let b = e.0.byte();
                e.1.push(b);
            }
        }
        &e.1[..n]
    }
}

/// Game 0x4204934: ct[i] = pt[i] ^ ks[i] ^ fb, fb = ct[i].
pub fn cbc_encrypt(ks: &mut KsCache, pt: &[u8], key: &[u8], fb0: u8) -> Vec<u8> {
    let s = ks.get(key, pt.len());
    let mut fb = fb0;
    let mut out = Vec::with_capacity(pt.len());
    for (i, &b) in pt.iter().enumerate() {
        fb = b ^ s[i] ^ fb;
        out.push(fb);
    }
    out
}

/// Game 0x4204AEA: pt[i] = ct[i] ^ ks[i] ^ fb, fb = ct[i] (the input byte).
pub fn cbc_decrypt(ks: &mut KsCache, ct: &[u8], key: &[u8], fb0: u8) -> Vec<u8> {
    let s = ks.get(key, ct.len());
    let mut fb = fb0;
    let mut out = Vec::with_capacity(ct.len());
    for (i, &b) in ct.iter().enumerate() {
        out.push(b ^ s[i] ^ fb);
        fb = b;
    }
    out
}

pub fn xorshift32(x: u32) -> u32 {
    let mut x = x;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 5;
    x
}

fn ms32(clock: u32) -> u32 {
    ((clock as u64 * 1000) & MASK) as u32
}

pub fn byte0(flag: u8, clock: u32) -> u8 {
    (((xorshift32(ms32(clock)) & 0x3F) as u8) | if flag & 1 != 0 { 0x80 } else { 0 }) & 0xBF
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut s: u64 = 0;
    let n = data.len();
    let mut i = 0;
    while i + 1 < n {
        s += ((data[i] as u64) << 8) | data[i + 1] as u64;
        i += 2;
    }
    if n & 1 == 1 {
        s += (data[n - 1] as u64) << 8;
    }
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    (!s & 0xFFFF) as u16
}

fn zlib9(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(9));
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

/// Frame builder 0x420ACA2.  compress_min > 0 (relay): shorter bodies are not compressed.
pub fn py_frame(flag: u8, clock: u32, payload: &[u8], compress_min: usize) -> Vec<u8> {
    let b0 = byte0(flag, clock);
    let mut ckin = Vec::with_capacity(payload.len() + 1);
    ckin.push(b0);
    ckin.extend_from_slice(payload);
    let ck = internet_checksum(&ckin);
    let mut body = Vec::with_capacity(payload.len() + 2);
    body.extend_from_slice(&ck.to_be_bytes());
    body.extend_from_slice(payload);
    let mut out = Vec::with_capacity(body.len() + 1);
    if body.len() < compress_min {
        out.push(b0);
        out.extend_from_slice(&body);
        return out;
    }
    let comp = zlib9(&body);
    if comp.len() <= body.len() {
        out.push(b0 | 0x40);
        out.extend_from_slice(&comp);
    } else {
        out.push(b0);
        out.extend_from_slice(&body);
    }
    out
}

/// Frame decoder 0x420B13C: verify checksum, return the payload.
pub fn py_decode(frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() < 3 {
        return None;
    }
    let mut b0 = frame[0];
    let body = if b0 & 0x40 != 0 {
        let mut d = flate2::read::ZlibDecoder::new(&frame[1..]);
        let mut v = Vec::new();
        d.read_to_end(&mut v).ok()?;
        b0 &= !0x40;
        v
    } else {
        frame[1..].to_vec()
    };
    if body.len() < 2 {
        return None;
    }
    let ck = u16::from_be_bytes([body[0], body[1]]);
    let payload = &body[2..];
    let mut ckin = Vec::with_capacity(payload.len() + 1);
    ckin.push(b0);
    ckin.extend_from_slice(payload);
    if internet_checksum(&ckin) != ck {
        return None;
    }
    Some(payload.to_vec())
}

fn fold(x: u32) -> u8 {
    let hi = (((0x8080_8081u64 * x as u64) >> 39) & 0xFF) as u8;
    hi.wrapping_add((x & 0xFF) as u8)
}

pub fn key_bytes(seed: u32, n: usize) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = xorshift32(x);
            fold(x)
        })
        .collect()
}

/// The full share the passive side (relay) sends back in m2; it is also the session key.
pub fn passive_share(passive_time: u32, inner: &[u8], n: usize) -> Vec<u8> {
    let nonce = u32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]);
    let p = xorshift32(ms32(passive_time));
    key_bytes(nonce.wrapping_add(p), n)
}

pub fn kx_inner_crypt(data: &[u8]) -> Vec<u8> {
    Arc4::new(&KX_KEY).crypt(data)
}

pub fn kx_wrap(ks: &mut KsCache, inner: &[u8], flag: u8, clock: u32, outer: &[u8], fb0: u8) -> Vec<u8> {
    let payload = kx_inner_crypt(inner);
    let frame = py_frame(flag, clock, &payload, 0);
    cbc_encrypt(ks, &frame, outer, fb0)
}

pub fn kx_unwrap(ks: &mut KsCache, wire: &[u8], outer: &[u8], fb0: u8) -> Result<(Vec<u8>, u8), String> {
    let frame = cbc_decrypt(ks, wire, outer, fb0);
    match py_decode(&frame) {
        Some(p) => Ok((kx_inner_crypt(&p), frame[0] & 0x3F)),
        None => Err("KX frame did not decode".into()),
    }
}

pub fn proven_outer_key() -> Vec<u8> {
    hex_decode(include_str!("real_key_emulated.txt").trim()).expect("outer key hex")
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn game_vectors() {
        // rc4.py GAME_KEYSTREAM_16
        let mut c = Arc4::new(&KX_KEY);
        let ks: Vec<u8> = (0..16).map(|_| c.byte()).collect();
        assert_eq!(hex(&ks), "0c9a6d3f7e16ad66b8c9c20d01ca3a87");
        // kps_secure.py GAME_CIPHER
        let mut kc = KsCache::default();
        let ct = cbc_encrypt(&mut kc, &hex_decode("0102030405060708").unwrap(), &hex_decode("41985406").unwrap(), 0xEA);
        assert_eq!(hex(&ct), "586e771de362dc88");
        let pt = cbc_decrypt(&mut kc, &ct, &hex_decode("41985406").unwrap(), 0xEA);
        assert_eq!(hex(&pt), "0102030405060708");
    }
    #[test]
    fn session_keys() {
        // kps_keys.verify cases: session_key(ta, tp) == passive path
        for (ta, tp, exp) in [(0x100000u32, 0x200000u32, "41985406"), (0x123456, 0xABCDEF, "cad002a3"), (0x5, 0x600000, "7ac4638c")] {
            let inner = xorshift32(ms32(ta)).to_be_bytes();
            assert_eq!(hex(&passive_share(tp, &inner, 4)), exp);
        }
    }
    #[test]
    fn frame_roundtrip() {
        for n in [0usize, 1, 5, 63, 64, 200, 1000] {
            let p: Vec<u8> = (0..n).map(|i| (i * 7 % 256) as u8).collect();
            for cm in [0usize, 64] {
                let f = py_frame(0, 0x500000, &p, cm);
                assert_eq!(py_decode(&f).unwrap(), p);
            }
        }
    }
}
