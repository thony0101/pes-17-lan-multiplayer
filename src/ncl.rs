//! Port of ncl_proto.py: frame (XOR + MD5), Blowfish ECB, payload envelope.
use crate::msgpack::{packb, unpackb, MsgPackError, V};
use md5::{Digest, Md5};
use std::io::{Read, Write};
use std::sync::LazyLock;

pub const XOR_KEY: [u8; 4] = [0x5B, 0x9F, 0x2E, 0x64];
pub const MAX_PAYLOAD: usize = 0x400;
const KEY: &str = "d8890af066c96b40d701aefc436ff9fec98998167a74483d3914730c5c01c03ce28e86e589c4a185f8540651d2eca36b5c1a40eec5e9daae";

pub fn cmd_name(cmd: u16) -> String {
    let n = match cmd {
        0x5E => "CmdGetSvrTime",
        0x5F => "CmdGetSvrVersion",
        0x60 => "CmdGetSvrList",
        0x61 => "CmdGetUrlList",
        0x62 => "CmdGetChallengecodeAccount",
        0x63 => "CmdGetChallengecodeMenu",
        0x64 => "CmdLoginAccount",
        0x65 => "CmdLoginMenu",
        0x66 => "CmdSendPsid",
        0x67 => "CmdSetCurrentPlayer",
        0x68 => "CmdGetPlayerList",
        0x69 => "CmdCreatePlayer",
        0x6A => "CmdSetLanguageAccount",
        0x6B => "CmdSetLanguageMenu",
        0x6C => "CmdSendIpAndPortNtl",
        0x6D => "CmdGetMannerWarn",
        0x6E => "CmdGetPlayerinfoMyself",
        0x6F => "CmdGetGameTeamList",
        0x57 => "CmdJoinOnlineMode",
        0x58 => "CmdLeaveOnlineMode",
        0x59 => "CmdCheckCheat",
        0x5B => "CmdAuthNpticket",
        0x5C => "CmdAuthOnlinepass",
        0x5D => "CmdGetDlcFilelist",
        _ => return format!("cmd_{:02x}", cmd),
    };
    n.to_string()
}

pub struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    pub fn new(key: &[u8]) -> Blowfish {
        let raw = include_bytes!("bf_tables.bin");
        let w = |i: usize| u32::from_le_bytes([raw[4 * i], raw[4 * i + 1], raw[4 * i + 2], raw[4 * i + 3]]);
        let mut bf = Blowfish { p: [0; 18], s: [[0; 256]; 4] };
        for i in 0..18 {
            bf.p[i] = w(i);
        }
        for b in 0..4 {
            for k in 0..256 {
                bf.s[b][k] = w(18 + b * 256 + k);
            }
        }
        let key: &[u8] = if key.is_empty() { &[0] } else { key };
        let mut j = 0;
        for i in 0..18 {
            let mut v: u32 = 0;
            for _ in 0..4 {
                v = (v << 8) | key[j % key.len()] as u32;
                j += 1;
            }
            bf.p[i] ^= v;
        }
        let (mut l, mut r) = (0u32, 0u32);
        for i in (0..18).step_by(2) {
            (l, r) = bf.enc(l, r);
            bf.p[i] = l;
            bf.p[i + 1] = r;
        }
        for b in 0..4 {
            for k in (0..256).step_by(2) {
                (l, r) = bf.enc(l, r);
                bf.s[b][k] = l;
                bf.s[b][k + 1] = r;
            }
        }
        bf
    }
    #[inline]
    fn f(&self, x: u32) -> u32 {
        (self.s[0][(x >> 24) as usize].wrapping_add(self.s[1][((x >> 16) & 0xff) as usize]) ^ self.s[2][((x >> 8) & 0xff) as usize])
            .wrapping_add(self.s[3][(x & 0xff) as usize])
    }
    fn enc(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in 0..16 {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[16];
        l ^= self.p[17];
        (l, r)
    }
    fn dec(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        for i in (2..18).rev() {
            l ^= self.p[i];
            r ^= self.f(l);
            std::mem::swap(&mut l, &mut r);
        }
        std::mem::swap(&mut l, &mut r);
        r ^= self.p[1];
        l ^= self.p[0];
        (l, r)
    }
    fn blocks(&self, data: &[u8], encrypt: bool) -> Vec<u8> {
        let mut d = data.to_vec();
        if d.len() % 8 != 0 {
            d.resize(d.len() + 8 - d.len() % 8, 0);
        }
        let mut out = Vec::with_capacity(d.len());
        for c in d.chunks(8) {
            let l = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            let r = u32::from_be_bytes([c[4], c[5], c[6], c[7]]);
            let (l, r) = if encrypt { self.enc(l, r) } else { self.dec(l, r) };
            out.extend_from_slice(&l.to_be_bytes());
            out.extend_from_slice(&r.to_be_bytes());
        }
        out
    }
    pub fn encrypt(&self, d: &[u8]) -> Vec<u8> {
        self.blocks(d, true)
    }
    pub fn decrypt(&self, d: &[u8]) -> Vec<u8> {
        self.blocks(d, false)
    }
}

pub static CIPHER: LazyLock<Blowfish> =
    LazyLock::new(|| Blowfish::new(&crate::secure::hex_decode(KEY).unwrap()));

fn zlib9(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(9));
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

/// Message -> envelope (+ Blowfish).  Large messages are zlib-compressed (flag 1).
pub fn payload_encode(obj: &V, encrypt: bool) -> Vec<u8> {
    let mp = packb(obj);
    let mut body = Vec::with_capacity(mp.len() + 16);
    body.extend_from_slice(&(mp.len() as u32).to_be_bytes());
    body.extend_from_slice(&(mp.len() as u32).to_be_bytes());
    body.push(0);
    body.extend_from_slice(&mp);
    if body.len() + 7 > MAX_PAYLOAD {
        let z = zlib9(&mp);
        body.clear();
        body.extend_from_slice(&(z.len() as u32).to_be_bytes());
        body.extend_from_slice(&(mp.len() as u32).to_be_bytes());
        body.push(1);
        body.extend_from_slice(&z);
    }
    if body.len() % 8 != 0 {
        body.resize(body.len() + 8 - body.len() % 8, 0);
    }
    if encrypt {
        CIPHER.encrypt(&body)
    } else {
        body
    }
}

/// Decrypt + unwrap -> (object, msgpack length)
pub fn payload_decode(payload: &[u8]) -> Result<(V, usize), MsgPackError> {
    let raw = CIPHER.decrypt(payload);
    if raw.len() < 9 {
        return Err(MsgPackError(format!("payload too short ({})", raw.len())));
    }
    let n1 = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let n2 = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if raw[8] != 0 {
        let end = (9 + n1).min(raw.len());
        let mut mp = Vec::new();
        flate2::read::ZlibDecoder::new(&raw[9..end])
            .read_to_end(&mut mp)
            .map_err(|e| MsgPackError(format!("zlib: {}", e)))?;
        if mp.len() != n2 {
            return Err(MsgPackError(format!("inflated {} bytes, header says {}", mp.len(), n2)));
        }
        let (obj, _) = unpackb(&mp, 0)?;
        return Ok((obj, n2));
    }
    if n1 != n2 {
        return Err(MsgPackError(format!("envelope length mismatch {} != {}", n1, n2)));
    }
    if 9 + n1 > raw.len() {
        return Err(MsgPackError(format!("envelope length {} exceeds payload", n1)));
    }
    let (obj, end) = unpackb(&raw, 9)?;
    if end - 9 != n1 {
        return Err(MsgPackError(format!("msgpack consumed {}, header says {}", end - 9, n1)));
    }
    Ok((obj, n1))
}

pub struct Frame {
    pub cmd: u16,
    pub length: usize,
    pub seq: u32,
    pub payload: Vec<u8>,
    pub plain: Vec<u8>,
    pub md5_ok: bool,
    pub md5_wire: String,
    pub md5_calc: String,
}

fn md5(d: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(d);
    h.finalize().into()
}

pub fn frame_decode(wire: &[u8]) -> Result<Frame, String> {
    if wire.len() < 24 {
        return Err(format!("frame too short ({})", wire.len()));
    }
    let plain: Vec<u8> = wire.iter().enumerate().map(|(i, b)| b ^ XOR_KEY[i % 4]).collect();
    let cmd = u16::from_be_bytes([plain[0], plain[1]]);
    let length = u16::from_be_bytes([plain[2], plain[3]]) as usize;
    let seq = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    if length > MAX_PAYLOAD {
        return Err(format!("length {} > {}", length, MAX_PAYLOAD));
    }
    if wire.len() < 24 + length {
        return Err(format!("frame truncated: have {}, need {}", wire.len(), 24 + length));
    }
    let payload = plain[24..24 + length].to_vec();
    let mut h = plain[0..8].to_vec();
    h.extend_from_slice(&payload);
    let calc = md5(&h);
    Ok(Frame {
        cmd,
        length,
        seq,
        md5_ok: calc[..] == plain[8..24],
        md5_wire: crate::secure::hex(&plain[8..24]),
        md5_calc: crate::secure::hex(&calc),
        plain: plain[..24 + length].to_vec(),
        payload,
    })
}

pub fn frame_encode(cmd: u16, seq: u32, payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_PAYLOAD {
        return Err(format!("payload {} > {}", payload.len(), MAX_PAYLOAD));
    }
    let mut hdr = Vec::with_capacity(24 + payload.len());
    hdr.extend_from_slice(&cmd.to_be_bytes());
    hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    hdr.extend_from_slice(&seq.to_be_bytes());
    let mut h = hdr.clone();
    h.extend_from_slice(payload);
    let m = md5(&h);
    hdr.extend_from_slice(&m);
    hdr.extend_from_slice(payload);
    Ok(hdr.iter().enumerate().map(|(i, b)| b ^ XOR_KEY[i % 4]).collect())
}

pub fn peek_length(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 {
        return None;
    }
    Some(u16::from_be_bytes([buf[2] ^ XOR_KEY[2], buf[3] ^ XOR_KEY[3]]) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_capture_roundtrip() {
        let wire = crate::secure::hex_decode(concat!(
            "5bff2ee45b9f2e65ebc056195ccf14d4c949437d632c4e73214b2ac45d8523c3",
            "adef0d0e3eb0f485118e8f13a3b9d1d5aad9728708edf459799541ce3b2761e4",
            "5903ef05799fb23d6c13a6fdc66f3f80b3e9c8a7d18b5cabb5b1b9f90194a3ea",
            "6da22245786a95c3f9e13fc970f38c18c95e37d7da174b924bd671369e1ea1f4",
            "e64cb86bf1c16d94a18bf3b867cb871ad7e11763ee1e4042"
        ))
        .unwrap();
        let f = frame_decode(&wire).unwrap();
        assert!(f.md5_ok);
        assert_eq!(f.cmd, 0x60);
        let (obj, _) = payload_decode(&f.payload).unwrap();
        assert_eq!(obj.get("msgid").unwrap().py_str(), "CMD_GET_SVRLIST");
        let w2 = frame_encode(f.cmd, 1, &payload_encode(&obj, true)).unwrap();
        assert_eq!(w2, wire);
    }
}
