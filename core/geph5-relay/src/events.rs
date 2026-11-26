use std::io::{self, Write};
use std::net::SocketAddr;

use parking_lot::Mutex;
use serde::Serialize;

static STDOUT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RelayEvent<'a> {
    Stage {
        phase: &'a str,
        detail: &'a str,
    },
    Pow {
        difficulty: u16,
        progress: f64,
        elapsed_ms: u64,
    },
    Connected {
        socks5: SocketAddr,
        #[serde(skip_serializing_if = "Option::is_none")]
        http: Option<SocketAddr>,
        exit_country: &'a str,
        exit_city: &'a str,
        tier: &'a str,
        bridge_proto: &'a str,
        bridge_addr: &'a str,
    },
    Stats {
        tx_bytes: u64,
        rx_bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        ping_ms: Option<u64>,
        active_sessions: usize,
        tier: &'a str,
    },
    Warn {
        code: &'a str,
        msg: &'a str,
    },
    Error {
        code: &'a str,
        msg: &'a str,
    },
}

pub fn emit_event(ev: &RelayEvent<'_>) {
    if let Ok(line) = serde_json::to_string(ev) {
        let _guard = STDOUT_LOCK.lock();
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

pub fn emit_stage(phase: &str, detail: &str) {
    emit_event(&RelayEvent::Stage { phase, detail });
}

pub fn emit_warn(code: &str, msg: &str) {
    emit_event(&RelayEvent::Warn { code, msg });
}

pub fn emit_error(code: &str, msg: &str) {
    emit_event(&RelayEvent::Error { code, msg });
}

pub fn log_info(msg: impl AsRef<str>) {
    eprintln!("[geph5-relay] {}", msg.as_ref());
}

pub fn log_warn(msg: impl AsRef<str>) {
    eprintln!("[geph5-relay][warn] {}", msg.as_ref());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_connected_and_pow_events_cleanly() {
        let pow = RelayEvent::Pow {
            difficulty: 18,
            progress: 0.42,
            elapsed_ms: 615,
        };
        let pow_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&pow).unwrap()).unwrap();
        assert_eq!(pow_json["event"], "pow");
        assert_eq!(pow_json["difficulty"], 18);

        let conn = RelayEvent::Connected {
            socks5: "127.0.0.1:1824".parse().unwrap(),
            http: None,
            exit_country: "NL",
            exit_city: "Amsterdam",
            tier: "free",
            bridge_proto: "sosistab3",
            bridge_addr: "198.51.100.12:443",
        };
        let conn_json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&conn).unwrap()).unwrap();
        assert_eq!(conn_json["event"], "connected");
        assert_eq!(conn_json["exit_country"], "NL");
        assert!(conn_json.get("http").is_none());
    }
}
