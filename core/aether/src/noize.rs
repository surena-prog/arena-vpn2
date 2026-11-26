use std::net::SocketAddr;
use std::time::Duration;

use rand::Rng;
use rand::RngExt;
use tokio::net::UdpSocket;

#[derive(Debug, Clone)]
pub struct NoizeConfig {
    pub jc_before_hs: usize,
    pub jc_after_i1: usize,
    pub jmin: usize,
    pub jmax: usize,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub junk_interval: Duration,
}

impl NoizeConfig {
    pub fn off() -> Self {
        Self {
            jc_before_hs: 0,
            jc_after_i1: 0,
            jmin: 0,
            jmax: 0,
            i1: None,
            i2: None,
            junk_interval: Duration::ZERO,
        }
    }

    pub fn firewall() -> Self {
        Self {
            jc_before_hs: 2,
            jc_after_i1: 2,
            jmin: 48,
            jmax: 190,
            i1: Some("<b 0d0a0d0a><t><r 24>".to_string()),
            i2: Some("<r 48>".to_string()),
            junk_interval: Duration::from_millis(4),
        }
    }

    pub fn light() -> Self {
        Self {
            jc_before_hs: 1,
            jc_after_i1: 0,
            jmin: 32,
            jmax: 96,
            i1: Some("<b 0d0a0d0a><t><r 16>".to_string()),
            i2: None,
            junk_interval: Duration::from_millis(3),
        }
    }

    pub fn gfw() -> Self {
        Self {
            jc_before_hs: 2,
            jc_after_i1: 1,
            jmin: 64,
            jmax: 256,
            i1: Some("<b 0d0a0d0a><t><r 24>".to_string()),
            i2: Some("<r 32>".to_string()),
            junk_interval: Duration::from_millis(5),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.jc_before_hs > 0 || self.jc_after_i1 > 0 || self.i1.is_some()
    }
}

pub fn from_profile(name: &str) -> NoizeConfig {
    match name {
        "off" | "none" => NoizeConfig::off(),
        "light" => NoizeConfig::light(),
        "gfw" | "aggressive" | "heavy" => NoizeConfig::gfw(),
        _ => NoizeConfig::firewall(),
    }
}

const QDPI_SHAPER_WINDOW: usize = 256;

/// LN-26: Shapes `buf[mutable_from .. buf.len().min(256)]` so the first 256 bytes
/// mimic structured application framing (~80% printable ASCII `0x20..=0x7e` + ~20%
/// binary framing fields) and strictly satisfy a `12%..=28%` MSB (`bit 7`) ratio
/// against `Qosmos ixEngine` / `Geedge TSG` 4-metric high-entropy UDP classifiers.
pub(crate) fn shape_qdpi_prefix_from(buf: &mut [u8], mutable_from: usize) {
    let cap = buf.len().min(QDPI_SHAPER_WINDOW);
    if cap < 8 || mutable_from >= cap {
        return;
    }

    for (idx, b) in buf[mutable_from..cap].iter_mut().enumerate() {
        let raw = *b;
        if (idx % 5) == 2 {
            *b = 0x80 | (raw & 0x7e);
        } else {
            *b = 0x20 + (raw % 95);
        }
    }

    let min_msb = (cap * 12 + 99) / 100;
    let max_msb = (cap * 28) / 100;
    let mut msb = buf[..cap].iter().filter(|&&b| (b & 0x80) != 0).count();

    if msb > max_msb {
        for b in &mut buf[mutable_from..cap] {
            if msb <= max_msb {
                break;
            }
            if (*b & 0x80) != 0 {
                *b = 0x21 + (*b & 0x3f);
                msb -= 1;
            }
        }
    } else if msb < min_msb {
        for b in &mut buf[mutable_from..cap] {
            if msb >= min_msb {
                break;
            }
            if (*b & 0x80) == 0 {
                *b |= 0x80;
                msb += 1;
            }
        }
    }
}

pub(crate) fn shape_qdpi_prefix(buf: &mut [u8]) {
    shape_qdpi_prefix_from(buf, 0);
}

fn junk_packet(cfg: &NoizeConfig) -> Vec<u8> {
    let mut rng = rand::rng();
    let (lo, hi) = if cfg.jmax > cfg.jmin && cfg.jmin > 0 {
        (cfg.jmin, cfg.jmax)
    } else {
        (40, 90)
    };
    let size = rng.random_range(lo..=hi);
    let mut buf = vec![0u8; size];
    rand::rng().fill_bytes(&mut buf);
    shape_qdpi_prefix(&mut buf);
    buf
}

fn parse_cps(spec: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let bytes = spec.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let end = match spec[i..].find('>') {
            Some(e) => i + e,
            None => break,
        };
        let inner = spec[i + 1..end].trim();
        let mut parts = inner.splitn(2, char::is_whitespace);
        let tag = parts.next().unwrap_or("");
        let data = parts.next().unwrap_or("").trim();

        match tag {
            "b" => {
                let hexstr: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(decoded) = hex::decode(&hexstr) {
                    out.extend_from_slice(&decoded);
                }
            }
            "t" => {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&ts.to_be_bytes());
            }
            "n" => {
                let nonce: u64 = rand::random();
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            "r" => {
                let len: usize = data.parse().unwrap_or(0).min(1024);
                if len > 0 {
                    let start = out.len();
                    let mut r = vec![0u8; len];
                    rand::rng().fill_bytes(&mut r);
                    out.extend_from_slice(&r);
                    if start < 256 {
                        shape_qdpi_prefix_from(&mut out, start);
                    }
                }
            }
            _ => {}
        }

        i = end + 1;
    }
    out
}

async fn send_junk(sock: &UdpSocket, peer: SocketAddr, pkt: &[u8]) -> std::io::Result<usize> {
    if sock.peer_addr().is_ok() {
        return sock.send(pkt).await;
    }
    let target = match sock.local_addr() {
        Ok(local) => crate::upstream::relay_target(local, peer),
        Err(_) => peer,
    };
    sock.send_to(pkt, target).await
}

pub async fn pre_handshake(sock: &UdpSocket, peer: SocketAddr, cfg: &NoizeConfig) {
    if !cfg.is_enabled() {
        return;
    }

    log::trace!("sending {} junk packets before handshake", cfg.jc_before_hs);

    for i in 0..cfg.jc_before_hs {
        let pkt = junk_packet(cfg);
        match send_junk(sock, peer, &pkt).await {
            Ok(n) => log::trace!("junk[{i}] sent {n} bytes"),
            Err(e) => log::debug!("junk[{i}] send failed: {e}"),
        }
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    if let Some(i1) = &cfg.i1 {
        let pkt = parse_cps(i1);
        if !pkt.is_empty() {
            match send_junk(sock, peer, &pkt).await {
                Ok(n) => log::trace!("signature i1 sent {n} bytes"),
                Err(e) => log::debug!("signature i1 send failed: {e}"),
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    for i in 0..cfg.jc_after_i1 {
        let pkt = junk_packet(cfg);
        match send_junk(sock, peer, &pkt).await {
            Ok(n) => log::trace!("junk_after[{i}] sent {n} bytes"),
            Err(e) => log::debug!("junk_after[{i}] send failed: {e}"),
        }
        if !cfg.junk_interval.is_zero() {
            tokio::time::sleep(cfg.junk_interval).await;
        }
    }

    if let Some(i2) = &cfg.i2 {
        let pkt = parse_cps(i2);
        if !pkt.is_empty() {
            match send_junk(sock, peer, &pkt).await {
                Ok(n) => log::trace!("signature i2 sent {n} bytes"),
                Err(e) => log::debug!("signature i2 send failed: {e}"),
            }
        }
    }

    log::trace!("obfuscation pre-handshake complete");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_the_app_offers_maps_to_a_distinct_config() {
        let off = from_profile("off");
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(!off.is_enabled());
        assert!(light.is_enabled());
        assert!(balanced.is_enabled());
        assert!(aggressive.is_enabled());

        assert_ne!(light.jmax, balanced.jmax);
        assert_ne!(balanced.jmax, aggressive.jmax);
    }

    #[test]
    fn noise_grows_with_the_profile_level() {
        let light = from_profile("light");
        let balanced = from_profile("balanced");
        let aggressive = from_profile("aggressive");

        assert!(light.jmax < balanced.jmax);
        assert!(balanced.jmax < aggressive.jmax);
    }

    #[test]
    fn the_legacy_profile_names_still_work() {
        assert_eq!(from_profile("firewall").jmax, from_profile("balanced").jmax);
        assert_eq!(from_profile("gfw").jmax, from_profile("aggressive").jmax);
        assert!(!from_profile("none").is_enabled());
    }

    #[test]
    fn an_unknown_profile_falls_back_to_the_balanced_default() {
        assert_eq!(
            from_profile("something-else").jmax,
            from_profile("balanced").jmax
        );
    }

    #[test]
    fn ln26_junk_and_cps_packets_keep_first_256_bytes_msb_within_12_to_28_percent() {
        for profile in ["light", "balanced", "aggressive", "gfw"] {
            let cfg = from_profile(profile);
            for _ in 0..32 {
                let pkt = junk_packet(&cfg);
                let win = &pkt[..pkt.len().min(256)];
                let msb = win.iter().filter(|&&b| (b & 0x80) != 0).count();
                let ratio = (msb as f64) / (win.len() as f64);
                assert!(
                    (0.12..=0.28).contains(&ratio),
                    "{profile}: MSB ratio {ratio:.3} ({msb}/{}) outside [0.12, 0.28]",
                    win.len()
                );
            }
            if let Some(ref i1) = cfg.i1 {
                let pkt = parse_cps(i1);
                let win = &pkt[..pkt.len().min(256)];
                let msb = win.iter().filter(|&&b| (b & 0x80) != 0).count();
                let ratio = (msb as f64) / (win.len() as f64);
                assert!(
                    (0.12..=0.28).contains(&ratio),
                    "{profile} i1: MSB ratio {ratio:.3} ({msb}/{}) outside [0.12, 0.28]",
                    win.len()
                );
            }
        }
    }

    #[test]
    fn ln26_qdpi_shaper_holds_for_all_lengths_and_pathological_inputs() {
        for len in 8..=512usize {
            for fill in [0x00u8, 0xffu8] {
                let mut pkt = vec![fill; len];
                // Preserve an explicit 6-byte header on >= 24-byte frames (like Fake QUIC Initial).
                let mutable_start = if len >= 24 { 6 } else { 0 };
                shape_qdpi_prefix_from(&mut pkt, mutable_start);

                // Prefix immutable bytes [0..mutable_start] and suffix [256..len] must not be mutated.
                assert!(pkt[..mutable_start].iter().all(|&b| b == fill));
                if len > QDPI_SHAPER_WINDOW {
                    assert!(pkt[QDPI_SHAPER_WINDOW..].iter().all(|&b| b == fill));
                }

                let win = &pkt[..len.min(QDPI_SHAPER_WINDOW)];
                let msb = win.iter().filter(|&&b| (b & 0x80) != 0).count();
                let lo = (win.len() * 12).div_ceil(100);
                let hi = (win.len() * 28) / 100;
                assert!(
                    (lo..=hi).contains(&msb),
                    "len={len} fill=0x{fill:02x}: msb={msb} outside [{lo}, {hi}]"
                );
            }
        }
    }
}
