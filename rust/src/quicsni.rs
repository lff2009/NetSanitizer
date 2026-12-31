// QUIC Initial 旁路解析：解出 TLS ClientHello 的 SNI，仅观察，不终止 QUIC。
//
// 对齐 Go 版 internal/quicsni：支持 QUIC v1/v2，按 4 元组 + DCID 重组 CRYPTO，
// 输出 quic-sni.jsonl / quic-sni.json。

use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

const VERSION1: u32 = 0x0000_0001;
const VERSION2: u32 = 0x6b33_43cf;
const MAX_EVENT: u64 = 64 * 1024 * 1024;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    pub packets: u64,
    pub initials: u64,
    pub parsed: u64,
    pub with_sni: u64,
    pub ech: u64,
    pub ignored: u64,
    pub parse_errors: u64,
    pub hosts: usize,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
struct Initial {
    version: u32,
    dcid: Vec<u8>,
    #[allow(dead_code)]
    scid: Vec<u8>,
    crypto_off: u64,
    crypto: Vec<u8>,
    #[allow(dead_code)]
    packet_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    family: u8,
    client: [u8; 16],
    server: [u8; 16],
    sport: u16,
    dport: u16,
    dcid: Vec<u8>,
}

struct Stream {
    data: Vec<u8>,
    emitted: bool,
    seen: SystemTime,
}

struct HostEntry {
    sni: String,
    seen: SystemTime,
}

#[derive(Serialize)]
struct Event {
    time: String,
    client: String,
    server: String,
    src_port: u16,
    dst_port: u16,
    sni: String,
    ech: bool,
    version: u32,
    dcid: String,
}

#[derive(Serialize)]
struct MapDoc {
    updated_at: String,
    hosts: BTreeMap<String, Vec<String>>,
}

pub struct Sniffer {
    dir: PathBuf,
    streams: HashMap<FlowKey, Stream>,
    hosts: HashMap<String, HostEntry>,
    stat: Status,
}

impl Sniffer {
    pub fn new(dir: &str) -> Result<Self, String> {
        let d = if dir.is_empty() { "/tmp/netsanitizer-flow" } else { dir };
        fs::create_dir_all(d).map_err(|e| format!("mkdir {}: {}", d, e))?;
        Ok(Self {
            dir: PathBuf::from(d),
            streams: HashMap::new(),
            hosts: HashMap::new(),
            stat: Status { updated_at: "0001-01-01T00:00:00Z".into(), ..Default::default() },
        })
    }

    pub fn observe(&mut self, p: &crate::flow_core::Packet) {
        if p.payload.is_empty() { return; }
        if p.dst_port != 443 || !p.src_lan || p.dst_lan { return; }
        let init = match parse_initial(&p.payload) {
            Ok(v) => v,
            Err(e) => {
                self.stat.packets += 1;
                if e.not_initial { self.stat.ignored += 1; } else { self.stat.parse_errors += 1; }
                return;
            }
        };
        self.stat.packets += 1;
        self.stat.initials += 1;

        let key = FlowKey {
            family: p.family,
            client: p.src_ip,
            server: p.dst_ip,
            sport: p.src_port,
            dport: p.dst_port,
            dcid: init.dcid.clone(),
        };
        let st = self.streams.entry(key.clone()).or_insert_with(|| Stream {
            data: Vec::new(), emitted: false, seen: p.time,
        });
        st.seen = p.time;
        if init.crypto_off > st.data.len() as u64 { return; }
        let need = init.crypto_off as usize + init.crypto.len();
        if need > 64 * 1024 { return; }
        if need > st.data.len() { st.data.resize(need, 0); }
        let off = init.crypto_off as usize;
        st.data[off..off + init.crypto.len()].copy_from_slice(&init.crypto);
        if st.emitted || st.data.len() < 4 { return; }
        if st.data[0] != 1 { return; }
        let hs_len = 4 + be24(&st.data[1..4]) as usize;
        if hs_len > st.data.len() { return; }
        let info = parse_client_hello(&st.data[..hs_len]);
        st.emitted = true;
        self.stat.parsed += 1;
        if !info.sni.is_empty() { self.stat.with_sni += 1; }
        if info.ech { self.stat.ech += 1; }
        if info.sni.is_empty() && !info.ech { return; }
        let host = info.sni.to_lowercase();
        let host = host.trim_end_matches('.').to_string();
        if !host.is_empty() {
            self.hosts.insert(ip_string_std(p.dst_ip, p.family), HostEntry { sni: host.clone(), seen: p.time });
        }
        let ev = Event {
            time: crate::flow_core::format_rfc3339(p.time),
            client: ip_string_std(p.src_ip, p.family),
            server: ip_string_std(p.dst_ip, p.family),
            src_port: p.src_port,
            dst_port: p.dst_port,
            sni: host,
            ech: info.ech,
            version: init.version,
            dcid: hex(&key.dcid),
        };
        if let Err(e) = self.append_event(&ev) {
            eprintln!("[netsanitizer-flow] quic-sni append: {}", e);
        }
    }

    fn append_event(&self, ev: &Event) -> Result<(), String> {
        let path = self.dir.join("quic-sni.jsonl");
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > MAX_EVENT {
                let old = self.dir.join("quic-sni.jsonl.1");
                let _ = fs::remove_file(&old);
                let _ = fs::rename(&path, old);
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)
            .map_err(|e| format!("open {}: {}", path.display(), e))?;
        let mut buf = serde_json::to_vec(ev).map_err(|e| format!("encode event: {}", e))?;
        buf.push(b'\n');
        f.write_all(&buf).map_err(|e| format!("append event: {}", e))
    }

    pub fn flush(&mut self, now: SystemTime) -> Result<(), String> {
        let cutoff = now.checked_sub(Duration::from_secs(600)).unwrap_or(now);
        self.hosts.retain(|_, h| h.seen >= cutoff);
        if self.hosts.len() > 5000 {
            let mut keys: Vec<String> = self.hosts.keys().cloned().collect();
            keys.sort();
            for k in keys.into_iter().take(self.hosts.len() - 5000) {
                self.hosts.remove(&k);
            }
        }
        let stream_cutoff = now.checked_sub(Duration::from_secs(120)).unwrap_or(now);
        self.streams.retain(|_, st| st.seen >= stream_cutoff && (st.emitted || !st.data.is_empty()));

        let mut doc = MapDoc { updated_at: crate::flow_core::format_rfc3339(now), hosts: BTreeMap::new() };
        for (ip, h) in &self.hosts {
            doc.hosts.insert(ip.clone(), vec![h.sni.clone()]);
        }
        crate::flow_core::write_json_atomic(&self.dir.join("quic-sni.json"), &doc)?;
        self.stat.hosts = self.hosts.len();
        self.stat.updated_at = crate::flow_core::format_rfc3339(now);
        Ok(())
    }

    pub fn status(&self) -> Status {
        let mut st = self.stat.clone();
        st.hosts = self.hosts.len();
        st
    }
}

fn ip_string_std(ip: [u8; 16], family: u8) -> String {
    if family == 4 {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    } else {
        Ipv6Addr::from(ip).to_string()
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b { s.push_str(&format!("{:02x}", x)); }
    s
}

// ---------------------------------------------------------------------------
// QUIC Initial

#[derive(Debug)]
struct QuicErr { not_initial: bool }

fn err(not_initial: bool, _msg: &str) -> QuicErr { QuicErr { not_initial } }

fn read_varint(b: &[u8]) -> Result<(u64, usize), QuicErr> {
    if b.is_empty() { return Err(err(false, "short varint")); }
    let prefix = b[0] >> 6;
    let size = 1usize << prefix;
    if b.len() < size { return Err(err(false, "truncated varint")); }
    let mut v = (b[0] & 0x3f) as u64;
    for x in &b[1..size] { v = (v << 8) | *x as u64; }
    Ok((v, size))
}

fn parse_initial(pkt: &[u8]) -> Result<Initial, QuicErr> {
    if pkt.len() < 7 { return Err(err(false, "short packet")); }
    if pkt[0] & 0x80 == 0 || pkt[0] & 0x40 == 0 { return Err(err(true, "not initial")); }
    if (pkt[0] >> 4) & 0x03 != 0 { return Err(err(true, "not initial")); }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if version != VERSION1 && version != VERSION2 {
        return Err(err(false, "unsupported version"));
    }
    let mut p = 5usize;
    if p >= pkt.len() { return Err(err(false, "short dcid")); }
    let dcid_len = pkt[p] as usize; p += 1;
    if dcid_len == 0 || p + dcid_len > pkt.len() { return Err(err(false, "bad dcid")); }
    let dcid = pkt[p..p + dcid_len].to_vec(); p += dcid_len;
    if p >= pkt.len() { return Err(err(false, "short scid")); }
    let scid_len = pkt[p] as usize; p += 1;
    if p + scid_len > pkt.len() { return Err(err(false, "bad scid")); }
    let scid = pkt[p..p + scid_len].to_vec(); p += scid_len;

    let (token_len, n) = read_varint(&pkt[p..])?; p += n;
    if p + token_len as usize > pkt.len() { return Err(err(false, "bad token")); }
    p += token_len as usize;

    let (length, n) = read_varint(&pkt[p..])?; p += n;
    if length < 1 || length > (pkt.len() - p) as u64 { return Err(err(false, "bad packet length")); }
    let pn_offset = p;
    let packet_end = pn_offset + length as usize;
    if packet_end > pkt.len() { return Err(err(false, "truncated packet")); }
    if packet_end < pn_offset + 4 + 16 { return Err(err(false, "short sample")); }

    let keys = initial_keys(version, &dcid)?;
    let mask = hp_mask(&keys.hp, &pkt[pn_offset + 4..pn_offset + 20])?;
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((first & 0x03) + 1) as usize;
    if pn_offset + pn_len > packet_end { return Err(err(false, "bad pn length")); }
    let mut aad = pkt[..pn_offset + pn_len].to_vec();
    aad[0] = first;
    for i in 0..pn_len { aad[pn_offset + i] ^= mask[1 + i]; }
    let mut pn: u64 = 0;
    for i in 0..pn_len { pn = (pn << 8) | aad[pn_offset + i] as u64; }
    let mut nonce = keys.iv.clone();
    let nonce_len = nonce.len();
    for i in 0..8 { nonce[nonce_len - 1 - i] ^= ((pn >> (8 * i)) & 0xff) as u8; }
    let cipher = Aes128Gcm::new_from_slice(&keys.key).map_err(|_| err(false, "aes key"))?;
    let nonce = Nonce::from_slice(&nonce);
    let plain = cipher.decrypt(nonce, Payload { msg: &pkt[pn_offset + pn_len..packet_end], aad: &aad })
        .map_err(|_| err(false, "decrypt"))?;
    let (crypto_off, crypto) = crypto_frame(&plain)?;
    Ok(Initial { version, dcid, scid, crypto_off, crypto, packet_bytes: packet_end })
}

struct Keys { key: Vec<u8>, iv: Vec<u8>, hp: Vec<u8> }

fn initial_keys(version: u32, dcid: &[u8]) -> Result<Keys, QuicErr> {
    let salt: &[u8] = match version {
        VERSION1 => &SALT_V1,
        VERSION2 => &SALT_V2,
        _ => return Err(err(false, "unsupported version")),
    };
    let prk = hkdf_extract(salt, dcid);
    let client = hkdf_expand_label(&prk, b"client in", 32);
    Ok(Keys {
        key: hkdf_expand_label(&client, b"quic key", 16),
        iv: hkdf_expand_label(&client, b"quic iv", 12),
        hp: hkdf_expand_label(&client, b"quic hp", 16),
    })
}

fn hp_mask(hp_key: &[u8], sample: &[u8]) -> Result<[u8; 5], QuicErr> {
    let cipher = aes::Aes128::new_from_slice(hp_key).map_err(|_| err(false, "hp key"))?;
    let mut block = aes::Block::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    Ok([block[0], block[1], block[2], block[3], block[4]])
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(salt).expect("hmac key");
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut t: Vec<u8> = Vec::new();
    let mut i = 1u8;
    while out.len() < length {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk).expect("hmac key");
        mac.update(&t);
        mac.update(info);
        mac.update(&[i]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        i += 1;
    }
    out.truncate(length);
    out
}

fn hkdf_expand_label(secret: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    let mut info = vec![(length >> 8) as u8, length as u8, label.len() as u8];
    info.extend_from_slice(label);
    info.push(0);
    hkdf_expand(secret, &info, length)
}

fn crypto_frame(payload: &[u8]) -> Result<(u64, Vec<u8>), QuicErr> {
    let mut p = 0usize;
    while p < payload.len() {
        let (typ, n) = read_varint(&payload[p..])?; p += n;
        match typ {
            0x00 | 0x01 => continue,
            0x02 | 0x03 => skip_ack(payload, &mut p)?,
            0x06 => {
                let (off, n) = read_varint(&payload[p..])?; p += n;
                let (l, n) = read_varint(&payload[p..])?; p += n;
                if l > 64 * 1024 || p + l as usize > payload.len() { return Err(err(false, "bad crypto length")); }
                return Ok((off, payload[p..p + l as usize].to_vec()));
            }
            _ => return Err(err(false, "unsupported frame")),
        }
    }
    Err(err(false, "no crypto frame"))
}

fn skip_ack(payload: &[u8], p: &mut usize) -> Result<(), QuicErr> {
    let (_largest, n) = read_varint(&payload[*p..])?; *p += n;
    let (_delay, n) = read_varint(&payload[*p..])?; *p += n;
    let (range_count, n) = read_varint(&payload[*p..])?; *p += n;
    let (_first, n) = read_varint(&payload[*p..])?; *p += n;
    for _ in 0..range_count {
        let (_gap, n) = read_varint(&payload[*p..])?; *p += n;
        let (_len, n) = read_varint(&payload[*p..])?; *p += n;
    }
    Ok(())
}

fn be24(b: &[u8]) -> u32 {
    (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32
}

// ---------------------------------------------------------------------------
// TLS ClientHello（仅 SNI / ECH）

struct HelloInfo { sni: String, ech: bool }

fn parse_client_hello(b: &[u8]) -> HelloInfo {
    let mut info = HelloInfo { sni: String::new(), ech: false };
    if b.len() < 4 || b[0] != 1 { return info; }
    let need = 4 + be24(&b[1..4]) as usize;
    if need > b.len() { return info; }
    parse_hello(&b[4..need], &mut info);
    info
}

fn parse_hello(b: &[u8], info: &mut HelloInfo) {
    if b.len() < 34 { return; }
    let mut p = 34usize;
    if p >= b.len() { return; }
    let sid_len = b[p] as usize; p += 1;
    p += sid_len;
    if p + 2 > b.len() { return; }
    let cs_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize; p += 2;
    if p + cs_len > b.len() { return; }
    p += cs_len;
    if p >= b.len() { return; }
    let comp_len = b[p] as usize; p += 1;
    p += comp_len;
    if p + 2 > b.len() { return; }
    let ext_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize; p += 2;
    let end = (p + ext_len).min(b.len());
    while p + 4 <= end {
        let et = u16::from_be_bytes([b[p], b[p + 1]]) as u16;
        let el = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize; p += 4;
        if p + el > end { break; }
        let d = &b[p..p + el]; p += el;
        match et {
            0 => parse_sni(d, &mut info.sni),
            0xfe0d => info.ech = true,
            _ => {}
        }
    }
}

fn parse_sni(d: &[u8], out: &mut String) {
    if d.len() < 2 { return; }
    let n = u16::from_be_bytes([d[0], d[1]]) as usize;
    let mut p = 2usize;
    while p + 3 <= d.len() && p < 2 + n {
        let typ = d[p];
        let l = u16::from_be_bytes([d[p + 1], d[p + 2]]) as usize; p += 3;
        if p + l > d.len() { return; }
        if typ == 0 {
            let raw = String::from_utf8_lossy(&d[p..p + l]).to_string();
            *out = raw.trim_end_matches('.').to_lowercase();
            return;
        }
        p += l;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_works() {
        assert_eq!(read_varint(&[0x00]).unwrap(), (0, 1));
        assert_eq!(read_varint(&[0x3f]).unwrap(), (63, 1));
        assert_eq!(read_varint(&[0x40, 0x01]).unwrap(), (1, 2));
        assert_eq!(read_varint(&[0x80, 0x00, 0x00, 0x01]).unwrap(), (1, 4));
    }

    #[test]
    fn client_hello_sni() {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.push(1); body.push(0);
        let mut sn = Vec::new();
        sn.extend_from_slice(&[0x00, 0x05]);
        sn.extend_from_slice(&[0x00, 0x00, 0x02, b'a', b'b']);
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x00, 0x00, sn.len() as u8]);
        ext.extend_from_slice(&sn);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut b = vec![1, 0, 0, 0];
        let body_len = body.len() as u32;
        b[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);
        b.extend_from_slice(&body);
        let info = parse_client_hello(&b);
        assert_eq!(info.sni, "ab");
        assert!(!info.ech);
    }
}
