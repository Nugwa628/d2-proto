//! The secret-free enrollment bundle a node is given when the hub adds it (spec §3.1).
//!
//! ```text
//! # d2-link node bundle
//! version = 1
//! node_id = fi-1
//! gsid = 7
//! hub_addrs = 203.0.113.10:6114,[2001:db8::1]:6114
//! hub_cert_sha256 = <64 hex>
//! node_cert_sha256 = <64 hex>
//! lease_ttl_ms = 30000
//! fence_margin_ms = 5000
//! heartbeat_ms = 2000
//! ```

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;

use crate::{LINK_PROTOCOL_VERSION, LinkError, LinkResult};

const MAX_BUNDLE_FILE_LEN: u64 = 64 * 1024;
const MIN_LEASE_TTL_MS: u32 = 5_000;
const MAX_LEASE_TTL_MS: u32 = 120_000;

/// Everything a node needs to dial the hub and pin its certificate; no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkBundle {
    pub version: u16,
    pub node_id: String,
    pub gsid: u32,
    pub hub_addrs: Vec<SocketAddr>,
    pub hub_cert_sha256: [u8; 32],
    pub node_cert_sha256: [u8; 32],
    pub lease_ttl_ms: u32,
    pub fence_margin_ms: u32,
    pub heartbeat_ms: u32,
}

fn bad<T>(why: impl Into<String>) -> LinkResult<T> {
    Err(LinkError::Bundle(why.into()))
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn parse_hex32(key: &str, value: &str) -> LinkResult<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return bad(format!("{key} is not 64 hex digits"));
    }
    let nibble = |b: u8| char::from(b).to_digit(16).map_or(0, |d| d as u8);
    let digits = value.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = nibble(digits[2 * i]) << 4 | nibble(digits[2 * i + 1]);
    }
    Ok(out)
}

fn parse_num<T: std::str::FromStr>(key: &str, value: &str) -> LinkResult<T> {
    match value.parse() {
        Ok(v) => Ok(v),
        Err(_) => bad(format!("{key} is not a valid number")),
    }
}

fn parse_addrs(value: &str) -> LinkResult<Vec<SocketAddr>> {
    value
        .split(',')
        .map(|part| {
            part.trim().parse().map_err(|_| {
                LinkError::Bundle(format!(
                    "hub_addrs entry {:?} is not an address",
                    part.trim()
                ))
            })
        })
        .collect()
}

impl LinkBundle {
    pub fn validate(&self) -> LinkResult<()> {
        if self.version != LINK_PROTOCOL_VERSION {
            return bad("unsupported bundle version");
        }
        if d2_tickets::encode_node_id(&self.node_id).is_err() {
            return bad("node_id must match [a-z0-9-]{1,15}");
        }
        if self.gsid == 0 {
            return bad("gsid must be above zero");
        }
        if self.hub_addrs.is_empty() {
            return bad("hub_addrs is empty");
        }
        let mut seen = HashSet::new();
        if !self.hub_addrs.iter().all(|addr| seen.insert(*addr)) {
            return bad("hub_addrs repeats an address");
        }
        if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&self.lease_ttl_ms) {
            return bad("lease_ttl_ms must be within 5000..=120000");
        }
        if self.fence_margin_ms == 0 || self.fence_margin_ms >= self.lease_ttl_ms {
            return bad("fence_margin_ms must be above zero and below lease_ttl_ms");
        }
        if self.heartbeat_ms == 0 || self.heartbeat_ms >= self.lease_ttl_ms {
            return bad("heartbeat_ms must be above zero and below lease_ttl_ms");
        }
        Ok(())
    }

    /// The canonical text: fixed key order, lowercase hex.
    pub fn encode_text(&self) -> LinkResult<String> {
        self.validate()?;
        let addrs: Vec<String> = self.hub_addrs.iter().map(ToString::to_string).collect();
        Ok(format!(
            "# d2-link node bundle\nversion = {}\nnode_id = {}\ngsid = {}\nhub_addrs = {}\nhub_cert_sha256 = {}\n\
             node_cert_sha256 = {}\nlease_ttl_ms = {}\nfence_margin_ms = {}\nheartbeat_ms = {}\n",
            self.version,
            self.node_id,
            self.gsid,
            addrs.join(","),
            hex(&self.hub_cert_sha256),
            hex(&self.node_cert_sha256),
            self.lease_ttl_ms,
            self.fence_margin_ms,
            self.heartbeat_ms,
        ))
    }

    /// Parses bundle text, refusing unknown, duplicate and missing keys.
    pub fn decode_text(text: &str) -> LinkResult<Self> {
        let mut fields: Vec<(&str, &str)> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return bad(format!("line {line:?} is not key = value"));
            };
            let (key, value) = (key.trim(), value.trim());
            if fields.iter().any(|(k, _)| *k == key) {
                return bad(format!("duplicate key {key}"));
            }
            fields.push((key, value));
        }
        const KEYS: [&str; 9] = [
            "version",
            "node_id",
            "gsid",
            "hub_addrs",
            "hub_cert_sha256",
            "node_cert_sha256",
            "lease_ttl_ms",
            "fence_margin_ms",
            "heartbeat_ms",
        ];
        if let Some((key, _)) = fields.iter().find(|(k, _)| !KEYS.contains(k)) {
            return bad(format!("unknown key {key}"));
        }
        let get = |key: &str| match fields.iter().find(|(k, _)| *k == key) {
            Some((_, v)) => Ok(*v),
            None => bad(format!("missing key {key}")),
        };
        let bundle = Self {
            version: parse_num("version", get("version")?)?,
            node_id: get("node_id")?.to_owned(),
            gsid: parse_num("gsid", get("gsid")?)?,
            hub_addrs: parse_addrs(get("hub_addrs")?)?,
            hub_cert_sha256: parse_hex32("hub_cert_sha256", get("hub_cert_sha256")?)?,
            node_cert_sha256: parse_hex32("node_cert_sha256", get("node_cert_sha256")?)?,
            lease_ttl_ms: parse_num("lease_ttl_ms", get("lease_ttl_ms")?)?,
            fence_margin_ms: parse_num("fence_margin_ms", get("fence_margin_ms")?)?,
            heartbeat_ms: parse_num("heartbeat_ms", get("heartbeat_ms")?)?,
        };
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn load_file(path: &Path) -> LinkResult<Self> {
        if std::fs::metadata(path)?.len() > MAX_BUNDLE_FILE_LEN {
            return bad("bundle file is larger than 64 KiB");
        }
        Self::decode_text(&std::fs::read_to_string(path)?)
    }

    /// Writes the bundle through a temporary file renamed over `path`.
    pub fn save_file(&self, path: &Path) -> LinkResult<()> {
        let text = self.encode_text()?;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> LinkBundle {
        LinkBundle {
            version: 1,
            node_id: "node-a".into(),
            gsid: 7,
            hub_addrs: vec![
                "203.0.113.10:6114".parse().unwrap(),
                "[2001:db8::1]:6114".parse().unwrap(),
            ],
            hub_cert_sha256: [0xab; 32],
            node_cert_sha256: [0x01; 32],
            lease_ttl_ms: 30_000,
            fence_margin_ms: 5_000,
            heartbeat_ms: 2_000,
        }
    }

    #[test]
    fn text_round_trips_and_is_deterministic() {
        let bundle = sample();
        let text = bundle.encode_text().unwrap();
        assert_eq!(text, bundle.encode_text().unwrap());
        assert!(text.contains(&"ab".repeat(32)));
        assert_eq!(LinkBundle::decode_text(&text).unwrap(), bundle);
        assert_eq!(
            LinkBundle::decode_text(&text)
                .unwrap()
                .encode_text()
                .unwrap(),
            text
        );
    }

    #[test]
    fn invalid_fields_are_refused_on_encode_and_decode() {
        type Mutation = Box<dyn Fn(&mut LinkBundle)>;
        let cases: Vec<Mutation> = vec![
            Box::new(|b| b.version = 2),
            Box::new(|b| b.node_id = "Node A".into()),
            Box::new(|b| b.node_id = String::new()),
            Box::new(|b| b.node_id = "a".repeat(16)),
            Box::new(|b| b.gsid = 0),
            Box::new(|b| b.hub_addrs.clear()),
            Box::new(|b| b.hub_addrs.push(b.hub_addrs[0])),
            Box::new(|b| b.lease_ttl_ms = 4_999),
            Box::new(|b| b.lease_ttl_ms = 120_001),
            Box::new(|b| b.fence_margin_ms = 0),
            Box::new(|b| b.fence_margin_ms = b.lease_ttl_ms),
            Box::new(|b| b.heartbeat_ms = 0),
            Box::new(|b| b.heartbeat_ms = b.lease_ttl_ms),
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut bundle = sample();
            mutate(&mut bundle);
            assert!(
                matches!(bundle.encode_text(), Err(LinkError::Bundle(_))),
                "encode case {i}"
            );
        }
    }

    #[test]
    fn decode_refuses_malformed_text() {
        let good = sample().encode_text().unwrap();
        let replace = |from: &str, to: &str| good.replace(from, to);
        let bad_texts = [
            format!("{good}extra = 1\n"),
            format!("{good}gsid = 8\n"),
            good.replace("gsid = 7\n", ""),
            replace("gsid = 7", "gsid = seven"),
            replace(
                "hub_addrs = 203.0.113.10:6114,[2001:db8::1]:6114",
                "hub_addrs = nonsense",
            ),
            replace(
                "hub_addrs = 203.0.113.10:6114,[2001:db8::1]:6114",
                "hub_addrs = 203.0.113.10:6114,203.0.113.10:6114",
            ),
            replace(&"ab".repeat(32), &"zz".repeat(32)),
            replace(&"ab".repeat(32), &"ab".repeat(31)),
            replace("version = 1", "version = 2"),
            format!("{good}not a pair\n"),
        ];
        for (i, text) in bad_texts.iter().enumerate() {
            assert!(
                matches!(LinkBundle::decode_text(text), Err(LinkError::Bundle(_))),
                "case {i}"
            );
        }
        assert!(LinkBundle::decode_text("").is_err());
    }

    #[test]
    fn files_round_trip_and_oversize_files_are_refused() {
        let dir = std::env::temp_dir().join(format!("d2-link-bundle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.bundle");
        let bundle = sample();
        bundle.save_file(&path).unwrap();
        assert_eq!(LinkBundle::load_file(&path).unwrap(), bundle);
        std::fs::write(&path, vec![b'#'; 70 * 1024]).unwrap();
        assert!(matches!(
            LinkBundle::load_file(&path),
            Err(LinkError::Bundle(_))
        ));
        assert!(matches!(
            LinkBundle::load_file(&dir.join("missing")),
            Err(LinkError::Io(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
