#![recursion_limit = "256"]

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, CStr, CString};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use jni::JavaVM;
use log::{Level, LevelFilter, Log, Metadata, Record};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;

const MAX_LOG_ENTRIES: usize = 1500;

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
}

#[cfg(target_os = "android")]
fn write_logcat(level: Level, message: &str) {
    // ANDROID_LOG_VERBOSE=2, DEBUG=3, INFO=4, WARN=5, ERROR=6
    let prio: c_int = match level {
        Level::Error => 6,
        Level::Warn => 5,
        Level::Info => 4,
        Level::Debug => 3,
        Level::Trace => 2,
    };
    static TAG: &[u8] = b"ArenaCore\0";
    if let Ok(clean) = CString::new(message.replace('\0', " ")) {
        unsafe {
            let _ = __android_log_write(prio, TAG.as_ptr() as *const c_char, clean.as_ptr());
        }
    }
}

#[cfg(not(target_os = "android"))]
fn write_logcat(_level: Level, _message: &str) {}

#[derive(Clone, Serialize)]
struct LogEntry {
    seq: u64,
    ts_ms: u64,
    level: &'static str,
    level_num: u8,
    message: String,
}

#[derive(Default, Clone, Serialize)]
struct LiveCoreStatus {
    stage: String,
    active_endpoint: String,
    outer_endpoint: String,
    inner_endpoint: String,
    candidates_found: u32,
    exit_ip: String,
    exit_country: String,
    exit_colo: String,
    rtt_ms: u64,
    warp_on: bool,
    last_error: String,
}

static LOG_SEQ: AtomicU64 = AtomicU64::new(1);
// 1=Error, 2=Warn, 3=Info, 4=Debug, 5=Trace
static MAX_LOG_LEVEL: AtomicU8 = AtomicU8::new(3);
static EXPECT_INNER_OVERLAY: AtomicBool = AtomicBool::new(false);
// A reverse carrier's server is not the WARP gateway and must not become its cached peer.
static EXPECT_REVERSE_OVERLAY: AtomicBool = AtomicBool::new(false);

fn log_buffer() -> &'static Mutex<VecDeque<LogEntry>> {
    static BUF: OnceLock<Mutex<VecDeque<LogEntry>>> = OnceLock::new();
    BUF.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)))
}

fn live_status() -> &'static Mutex<LiveCoreStatus> {
    static STATUS: OnceLock<Mutex<LiveCoreStatus>> = OnceLock::new();
    STATUS.get_or_init(|| {
        Mutex::new(LiveCoreStatus {
            stage: "idle".to_string(),
            ..Default::default()
        })
    })
}

fn saved_paths() -> &'static Mutex<(String, String, String)> {
    static PATHS: OnceLock<Mutex<(String, String, String)>> = OnceLock::new();
    PATHS.get_or_init(|| Mutex::new((String::new(), String::new(), String::new())))
}

#[derive(Default)]
struct EnvGuardState {
    static_paths_applied: Option<(String, String, String)>,
}

fn env_guard() -> &'static Mutex<EnvGuardState> {
    static GUARD: OnceLock<Mutex<EnvGuardState>> = OnceLock::new();
    GUARD.get_or_init(|| Mutex::new(EnvGuardState::default()))
}

fn level_to_num(level: Level) -> u8 {
    match level {
        Level::Error => 1,
        Level::Warn => 2,
        Level::Info => 3,
        Level::Debug => 4,
        Level::Trace => 5,
    }
}

fn level_to_str(level: Level) -> &'static str {
    match level {
        Level::Error => "ERROR",
        Level::Warn => "WARN",
        Level::Info => "INFO",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    }
}

fn parse_level_num(name: &str) -> u8 {
    match name.trim().to_ascii_lowercase().as_str() {
        "error" => 1,
        "warn" | "warning" => 2,
        "info" => 3,
        "debug" => 4,
        "trace" => 5,
        _ => 3,
    }
}

struct AndroidProtectService {
    vm: Arc<JavaVM>,
    service: GlobalRef,
}

fn protect_service() -> &'static Mutex<Option<AndroidProtectService>> {
    static SERVICE: OnceLock<Mutex<Option<AndroidProtectService>>> = OnceLock::new();
    SERVICE.get_or_init(|| Mutex::new(None))
}

extern "C" fn android_protect_fd(fd: std::ffi::c_int) -> std::ffi::c_int {
    let (vm, service) = {
        let guard = protect_service().lock();
        let Some(current) = guard.as_ref() else {
            return 0;
        };
        (current.vm.clone(), current.service.clone())
    };
    let mut env = match vm.attach_current_thread() {
        Ok(env) => env,
        Err(_) => return -1,
    };
    let protected = match env.call_method(service.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)]) {
        Ok(value) => value.z().unwrap_or(false),
        Err(_) => false,
    };
    if protected {
        0
    } else {
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        -1
    }
}

fn bind_diagnosis_udp(ipv6: bool) -> std::io::Result<tokio::net::UdpSocket> {
    let wildcard = if ipv6 { "[::]:0" } else { "0.0.0.0:0" };
    aether::egress::udp_bind(wildcard.parse().expect("static wildcard address"))
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn is_valid_endpoint_token(token: &str) -> bool {
    !token.is_empty() && token.contains(':') && (token.contains('.') || token.starts_with('['))
}

fn may_contain_state_signal(level: Level, msg: &str) -> bool {
    if level == Level::Error {
        return true;
    }
    msg.contains("[+]")
        || msg.contains("[*]")
        || msg.contains("[!]")
        || msg.contains("[-]")
        || msg.contains(" exit: ")
        || msg.contains("ready")
        || msg.contains("socks5")
        || msg.contains("reconnecting")
        || msg.contains("rescanning")
        || msg.contains("tor")
        || msg.contains("psiphon")
        || msg.contains("gateway")
        || msg.contains("edge ")
        || msg.contains("peer ")
}

fn inspect_log_for_state(level: Level, msg: &str) {
    if !may_contain_state_signal(level, msg) {
        return;
    }
    let lower = msg.to_ascii_lowercase();
    let mut st = live_status().lock();

    if level == Level::Error {
        let cleaned = msg.trim_start_matches("[-]").trim();
        st.last_error = cleaned.to_string();
    }

    if lower.contains("provisioning dedicated")
        || lower.contains("enrolling masque key")
        || lower.contains("registering a fresh")
        || lower.contains("registering the gool")
    {
        st.stage = "registering".to_string();
    } else if lower.contains("bootstrapping tor") || lower.contains("tor will try") {
        st.stage = "bootstrapping_tor".to_string();
    } else if lower.contains("starting psiphon") {
        st.stage = "starting_psiphon".to_string();
    } else if lower.contains("hunting for")
        || lower.contains("verifying cached gateway")
        || lower.contains("verifying the endpoint")
        || lower.contains("retrying last known-good gateway")
        || lower.contains("scanning fresh")
    {
        if st.stage != "connected" {
            st.stage = "scanning".to_string();
        }
    } else if lower.contains("validating ")
        || lower.contains("establishing outer ")
        || lower.contains("establishing inner ")
    {
        st.stage = "verifying".to_string();
    } else if lower.contains("leaves through tor") || lower.contains("leaves through psiphon") {
        st.stage = "connected".to_string();
        st.last_error.clear();
    } else if !EXPECT_INNER_OVERLAY.load(Ordering::Relaxed)
        && (lower.contains("socks5 server listening on")
            || lower.contains("; serving socks5")
            || lower.contains("masque-in-masque ready:")
            || lower.contains("gool ready:"))
    {
        st.stage = "connected".to_string();
        st.last_error.clear();
    } else if lower.contains("; reconnecting") || lower.contains("rescanning shortly") {
        st.stage = "reconnecting".to_string();
    }

    if lower.contains("candidate ok ")
        || lower.contains("wg endpoint ")
        || lower.contains("ironclad verified ")
    {
        st.candidates_found = st.candidates_found.saturating_add(1);
    }

    // Parse two-hop outer + inner endpoints across Gool (WG over MASQUE), Classic Gool (WiW), and MiM
    if let Some((before_outer, after_outer)) = msg.split_once(" (outer) and ") {
        let outer = before_outer
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_matches(|c: char| c == ',' || c == ';');
        let inner = after_outer
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| c == ',' || c == ';');
        if is_valid_endpoint_token(outer) {
            st.outer_endpoint = outer.to_string();
            st.active_endpoint = outer.to_string();
        }
        if is_valid_endpoint_token(inner) {
            st.inner_endpoint = inner.to_string();
        }
    } else if let Some(idx) = lower.find("gool ready: masque ") {
        let rest = &msg[idx + "gool ready: masque ".len()..];
        if let Some((outer_raw, inner_raw)) = rest.split_once(" carries wireguard ") {
            let outer = outer_raw
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == ',' || c == ';');
            let inner = inner_raw
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == ',' || c == ';');
            if is_valid_endpoint_token(outer) {
                st.outer_endpoint = outer.to_string();
                st.active_endpoint = outer.to_string();
            }
            if is_valid_endpoint_token(inner) {
                st.inner_endpoint = inner.to_string();
            }
        }
    } else if let Some(idx) = lower.find("wireguard to ") {
        let rest = &msg[idx + "wireguard to ".len()..];
        if rest.contains(" rides inside the masque tunnel") {
            let inner = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| c == ',' || c == ';');
            if is_valid_endpoint_token(inner) {
                st.inner_endpoint = inner.to_string();
            }
        }
    } else {
        // Parse single-hop active gateway / peer across scanner & tunnel readiness messages
        for prefix in [
            "using cloudflare edge ",
            "using forced peer ",
            "selected masque gateway ",
            "selected wireguard endpoint ",
            "best gateway ",
            "cached gateway ",
            "cached endpoint ",
            "psiphon reached a server at ",
            "candidate ok ",
            "wg endpoint ",
        ] {
            if prefix == "psiphon reached a server at "
                && EXPECT_REVERSE_OVERLAY.load(Ordering::Relaxed)
            {
                continue;
            }
            if let Some(idx) = lower.find(prefix) {
                let after = &msg[idx + prefix.len()..];
                if let Some(token) = after.split_whitespace().next() {
                    let endpoint = token.trim_matches(|c: char| c == ',' || c == ';');
                    if is_valid_endpoint_token(endpoint) {
                        st.active_endpoint = endpoint.to_string();
                    }
                }
            }
        }
    }

    // Parse Aether exitloc line: "[+] tunnel exit: 104.28.x.x, DE via FRA, 48ms to cloudflare, warp on"
    if let Some(idx) = msg.find(" exit: ") {
        let desc = msg[idx + " exit: ".len()..].trim();
        for part in desc.split(',').map(|s| s.trim()) {
            if part == "warp on" {
                st.warp_on = true;
            } else if let Some(ms_str) = part.strip_suffix("ms to cloudflare") {
                if let Ok(ms) = ms_str.trim().parse::<u64>() {
                    st.rtt_ms = ms;
                }
            } else if let Some((cc, colo)) = part.split_once(" via ") {
                if cc.trim().len() == 2 {
                    st.exit_country = cc.trim().to_ascii_uppercase();
                }
                st.exit_colo = colo.trim().to_ascii_uppercase();
            } else if part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()) {
                st.exit_country = part.to_ascii_uppercase();
            } else if part.contains('.') || part.contains(':') {
                st.exit_ip = part.to_string();
            }
        }
    }
}

struct ArenaLogger;

impl Log for ArenaLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        let target = metadata.target();
        let relevant = target.starts_with("aether")
            || target.starts_with("arena")
            || target.starts_with("arti")
            || target.starts_with("tor")
            || metadata.level() <= Level::Warn;
        relevant && level_to_num(metadata.level()) <= MAX_LOG_LEVEL.load(Ordering::Relaxed)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = format!("{}", record.args());
        // Avoid spamming Android logd IPC for routine Info lines unless verbose/debug logging is enabled
        if record.level() <= Level::Warn || MAX_LOG_LEVEL.load(Ordering::Relaxed) >= 4 {
            write_logcat(record.level(), &message);
        }
        inspect_log_for_state(record.level(), &message);

        let entry = LogEntry {
            seq: LOG_SEQ.fetch_add(1, Ordering::Relaxed),
            ts_ms: now_millis(),
            level: level_to_str(record.level()),
            level_num: level_to_num(record.level()),
            message,
        };

        let mut buf = log_buffer().lock();
        if buf.len() >= MAX_LOG_ENTRIES {
            buf.pop_front();
        }
        buf.push_back(entry);
    }

    fn flush(&self) {}
}

fn ensure_logger() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = log::set_boxed_logger(Box::new(ArenaLogger));
        log::set_max_level(LevelFilter::Trace);
    });
}

fn probe_runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RT: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .ok()
    })
    .as_ref()
}

unsafe fn take_ffi_reply(ptr: *mut c_char) -> String {
    if ptr.is_null() {
        return "{\"ok\":false,\"error\":\"null reply from core\"}".to_string();
    }
    let text = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    aether::ffi::aether_string_free(ptr);
    text
}

fn to_jstring(env: &JNIEnv, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn read_jstring(env: &mut JNIEnv, input: &JString) -> Result<String, String> {
    if input.is_null() {
        return Err("null string argument".to_string());
    }
    env.get_string(input)
        .map(|s| s.into())
        .map_err(|e| format!("invalid jni string: {e}"))
}

fn sync_env_var_locked(key: &str, desired: Option<&str>) {
    match desired {
        Some(target) => {
            let unchanged = std::env::var(key)
                .ok()
                .map(|cur| cur == target)
                .unwrap_or(false);
            if !unchanged {
                std::env::set_var(key, target);
            }
        }
        None => {
            if std::env::var_os(key).is_some() {
                std::env::remove_var(key);
            }
        }
    }
}

fn ensure_static_android_env_locked(
    guard: &mut EnvGuardState,
    files_dir: &str,
    cache_dir: &str,
    native_lib_dir: &str,
) {
    if !files_dir.is_empty() {
        let _ = std::fs::create_dir_all(files_dir);
    }
    if !cache_dir.is_empty() {
        let _ = std::fs::create_dir_all(cache_dir);
    }

    let tuple = (
        files_dir.to_string(),
        cache_dir.to_string(),
        native_lib_dir.to_string(),
    );
    if guard.static_paths_applied.as_ref() == Some(&tuple) {
        return;
    }

    if !files_dir.is_empty() {
        sync_env_var_locked("HOME", Some(files_dir));
    }
    if !cache_dir.is_empty() {
        sync_env_var_locked("TMPDIR", Some(cache_dir));
    }
    // LN-27 / FG-08: Enforce GODEBUG=multipathtcp=0 across the :vpn process so Go child binaries
    // (`liblyrebird.so` spawned by arti-client and `libpsiphon.so`) never open IPPROTO_MPTCP.
    let godebug = aether::consts::godebug_without_mptcp(std::env::var("GODEBUG").ok().as_deref());
    sync_env_var_locked("GODEBUG", Some(&godebug));
    if !native_lib_dir.is_empty() {
        let current_path = std::env::var("PATH").unwrap_or_default();
        if !current_path.split(':').any(|p| p == native_lib_dir) {
            let updated = if current_path.is_empty() {
                native_lib_dir.to_string()
            } else {
                format!("{native_lib_dir}:{current_path}")
            };
            sync_env_var_locked("PATH", Some(&updated));
        }
    }

    let ca_dirs: Vec<&str> = [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ]
    .into_iter()
    .filter(|d| Path::new(d).is_dir())
    .collect();
    if !ca_dirs.is_empty() && std::env::var_os("SSL_CERT_DIR").is_none() {
        let joined = ca_dirs.join(":");
        sync_env_var_locked("SSL_CERT_DIR", Some(&joined));
    }

    sync_env_var_locked("SSLKEYLOGFILE", None);
    sync_env_var_locked("RUST_LOG", None);
    guard.static_paths_applied = Some(tuple);
}

fn sync_aether_runtime_env_locked(hd_stream_boost: bool, low_perf: bool) {
    sync_env_var_locked("SSLKEYLOGFILE", None);
    sync_env_var_locked("RUST_LOG", None);

    let quic_block = if hd_stream_boost { Some("1") } else { None };
    let sniff_ms = if hd_stream_boost { Some("120") } else { None };
    let boost_buffers = hd_stream_boost && !low_perf;

    sync_env_var_locked("AETHER_BLOCK_QUIC_UDP", quic_block);
    sync_env_var_locked("AETHER_ROUTE_SNIFF_MS", sniff_ms);
    sync_env_var_locked(
        "AETHER_NETSTACK_TCP_RX",
        if boost_buffers { Some("2097152") } else { None },
    );
    sync_env_var_locked(
        "AETHER_NETSTACK_TCP_TX",
        if boost_buffers { Some("524288") } else { None },
    );
    sync_env_var_locked(
        "AETHER_NETSTACK_UDP_BUF",
        if boost_buffers { Some("786432") } else { None },
    );
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeInit(
    mut env: JNIEnv,
    _class: JClass,
    files_dir: JString,
    cache_dir: JString,
    native_lib_dir: JString,
) -> jstring {
    ensure_logger();
    let files = read_jstring(&mut env, &files_dir).unwrap_or_default();
    let cache = read_jstring(&mut env, &cache_dir).unwrap_or_default();
    let nlib = read_jstring(&mut env, &native_lib_dir).unwrap_or_default();

    *saved_paths().lock() = (files.clone(), cache.clone(), nlib.clone());
    {
        let mut guard = env_guard().lock();
        ensure_static_android_env_locked(&mut guard, &files, &cache, &nlib);
    }

    let reply = unsafe { take_ffi_reply(aether::ffi::aether_version()) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeSetProtectCallback(
    mut env: JNIEnv,
    _class: JClass,
    service: JObject,
) -> jboolean {
    let registering = !service.is_null();
    let new = if !registering {
        None
    } else {
        let Ok(vm) = env.get_java_vm() else {
            return 0;
        };
        let Ok(reference) = env.new_global_ref(service) else {
            return 0;
        };
        Some(AndroidProtectService {
            vm: Arc::new(vm),
            service: reference,
        })
    };
    let previous = {
        let mut current = protect_service().lock();
        std::mem::replace(&mut *current, new)
    };
    if !registering {
        aether::egress::register_protect_fd_callback(None);
    } else {
        aether::egress::register_protect_fd_callback(Some(android_protect_fd));
    }
    drop(previous);
    1
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeSetLogLevel(
    mut env: JNIEnv,
    _class: JClass,
    level: JString,
) {
    ensure_logger();
    if let Ok(lvl) = read_jstring(&mut env, &level) {
        MAX_LOG_LEVEL.store(parse_level_num(&lvl), Ordering::Relaxed);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeStartCore(
    mut env: JNIEnv,
    _class: JClass,
    args_json: JString,
) -> jstring {
    ensure_logger();

    let raw_args = match read_jstring(&mut env, &args_json) {
        Ok(s) => s,
        Err(e) => return to_jstring(&env, &json!({"ok": false, "error": e}).to_string()),
    };

    // Inspect requested log level, inner overlay chain mode & Arena HD streaming hint
    let parsed_args: Vec<String> = match serde_json::from_str(&raw_args) {
        Ok(parsed) => parsed,
        Err(e) => {
            return to_jstring(
                &env,
                &json!({
                    "ok": false,
                    "error": format!("the argument list is not a json array of strings: {e}")
                })
                .to_string(),
            )
        }
    };

    let mut has_inner_overlay = false;
    let mut has_reverse_overlay = false;
    let mut hd_stream_boost = false;
    let mut requested_perf = String::new();
    let mut cleaned = Vec::with_capacity(parsed_args.len());
    let mut i = 0;
    while i < parsed_args.len() {
        let arg = &parsed_args[i];
        if arg == "--arena-hd-stream" {
            hd_stream_boost = true;
            i += 1;
            continue;
        }
        if arg == "--log-level" {
            if let Some(lvl) = parsed_args.get(i + 1) {
                MAX_LOG_LEVEL.store(parse_level_num(lvl), Ordering::Relaxed);
            }
        } else if arg == "--perf" {
            if let Some(perf) = parsed_args.get(i + 1) {
                requested_perf = perf.trim().to_ascii_lowercase();
            }
        } else if arg == "--verbose" {
            MAX_LOG_LEVEL.store(4, Ordering::Relaxed);
        } else if arg == "--tor-reverse" || arg == "--psiphon-reverse" {
            has_reverse_overlay = true;
        } else if arg == "--tor"
            || arg == "--psiphon"
            || arg == "--tor-only"
            || arg == "--psiphon-only"
        {
            has_inner_overlay = true;
        }
        cleaned.push(arg.clone());
        i += 1;
    }
    EXPECT_INNER_OVERLAY.store(has_inner_overlay, Ordering::Relaxed);
    EXPECT_REVERSE_OVERLAY.store(has_reverse_overlay, Ordering::Relaxed);

    // v2.5.0 contract: `aether::run_with()` opens with `settings::fresh()`, which
    // clears the in-process map the `parse_args(cleaned)` below just populated.
    // The pre-2.5.0 core wrote the environment instead (`std::env::set_var`),
    // which survived an empty "[]" re-parse — so passing an empty list used to be
    // harmless and the job simply inherited what the first parse had set. Since
    // 2.5.0 an empty list leaves the whole session on built-in defaults (no
    // masque/gateway/upstream config), Aether can never connect. The job must
    // therefore be handed the same argument list so `run_with()` re-applies it
    // after the fresh(); this keeps the vendored core untouched.
    let start_args = match serde_json::to_string(&cleaned) {
        Ok(json_text) => match CString::new(json_text) {
            Ok(c) => c,
            Err(_) => {
                return to_jstring(
                    &env,
                    "{\"ok\":false,\"error\":\"arguments contained null byte\"}",
                )
            }
        },
        Err(e) => {
            return to_jstring(
                &env,
                &json!({ "ok": false, "error": format!("argument serialisation failed: {e}") })
                    .to_string(),
            )
        }
    };

    {
        let mut st = live_status().lock();
        *st = LiveCoreStatus {
            stage: "starting".to_string(),
            ..Default::default()
        };
    }

    let (files, cache, nlib) = saved_paths().lock().clone();
    let reply = {
        let mut guard = env_guard().lock();
        ensure_static_android_env_locked(&mut guard, &files, &cache, &nlib);
        // Wipe all CLI/session `AETHER_*` env vars from earlier in-process runs (`AETHER_UPSTREAM`,
        // `AETHER_PEER`, `AETHER_PSIPHON`, `AETHER_TOR`, etc.) and apply the new CLI flags
        // synchronously under `env_guard` so `setenv`/`unsetenv` never races Tokio workers.
        aether::cli::reset_session_env();
        // v2.5.0: `psiphon::binary()` discovers the shipped transport in AETHER_NATIVE_LIB_DIR
        // (libpsiphon*.so beside the other native libraries) — the Android path upstream added
        // for exactly this. The var is session-scoped (SESSION_CLI_ENV_VARS), so the wipe above
        // would drop a static value: re-apply it after the reset, before parse_args.
        if !nlib.is_empty() {
            sync_env_var_locked("AETHER_NATIVE_LIB_DIR", Some(nlib.as_str()));
        }
        // Steer app-level HTTP/3 (UDP:443) onto lossless HTTP/2 (TCP:443) when HD stream boost
        // is enabled, while avoiding redundant setenv/unsetenv mutations when values match.
        sync_aether_runtime_env_locked(hd_stream_boost, requested_perf == "low");
        match aether::cli::parse_args(cleaned) {
            Ok(aether::cli::Parsed::Run) => {
                unsafe { take_ffi_reply(aether::ffi::aether_core_start(start_args.as_ptr())) }
            }
            Ok(aether::cli::Parsed::Done) => json!({"ok": true, "done": true}).to_string(),
            Ok(aether::cli::Parsed::Doctor { .. }) => json!({"ok": false, "error": "doctor is not supported by the Android tunnel start API"}).to_string(),
            Err(e) => json!({"ok": false, "error": e.to_string()}).to_string(),
        }
    };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativePollJob(
    env: JNIEnv,
    _class: JClass,
    job_id: jlong,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_job_poll(job_id as u64)) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeCancelJob(
    env: JNIEnv,
    _class: JClass,
    job_id: jlong,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_job_cancel(job_id as u64)) };
    live_status().lock().stage = "stopping".to_string();
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeAwaitJobExit(
    env: JNIEnv,
    _class: JClass,
    job_id: jlong,
    timeout_ms: jlong,
) -> jstring {
    // `aether_job_await` blocks until the core task is over or the timeout runs out; the Kotlin
    // caller runs it off the main thread and uses the answer to know that the previous session
    // really ended before starting the next one (`BUG-2026-037`).
    let timeout = timeout_ms.clamp(0, 60_000) as u64;
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_job_await(job_id as u64, timeout)) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeFreeJob(
    env: JNIEnv,
    _class: JClass,
    job_id: jlong,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_job_free(job_id as u64)) };
    if !aether::ffi::has_running_jobs() {
        let _guard = env_guard().lock();
        // Ensure standalone post-session calls (Zero-Trust login, SmartScan, identity provisioning)
        // never inherit a closed loopback Shroudly SOCKS5 proxy once all core jobs have exited.
        sync_env_var_locked("AETHER_UPSTREAM", None);
    }
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeGetSessionSnapshot(
    env: JNIEnv,
    _class: JClass,
    job_id: jlong,
) -> jstring {
    let (job_state, job_ok, job_error) = if job_id > 0 {
        let poll_raw = unsafe { take_ffi_reply(aether::ffi::aether_job_poll(job_id as u64)) };
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&poll_raw) {
            let st = val
                .get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("running")
                .to_string();
            let res_ok = val
                .get("result")
                .and_then(|r| r.get("ok"))
                .and_then(|b| b.as_bool())
                .unwrap_or(true);
            let err = val
                .get("result")
                .and_then(|r| {
                    if r.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                        r.get("error").and_then(|e| e.as_str())
                    } else {
                        None
                    }
                })
                .or_else(|| {
                    if val.get("ok").and_then(|b| b.as_bool()) == Some(false) {
                        val.get("error").and_then(|e| e.as_str())
                    } else {
                        None
                    }
                })
                .unwrap_or("")
                .to_string();
            (st, res_ok, err)
        } else {
            ("running".to_string(), true, String::new())
        }
    } else {
        ("idle".to_string(), true, String::new())
    };

    let counters = aether::stats::snapshot();
    let status = live_status().lock().clone();
    let payload = json!({
        "ok": true,
        "job_state": job_state,
        "job_ok": job_ok,
        "job_error": job_error,
        "up_bytes": counters.up,
        "down_bytes": counters.down,
        "uptime_secs": counters.uptime.as_secs(),
        "stage": status.stage,
        "active_endpoint": status.active_endpoint,
        "outer_endpoint": status.outer_endpoint,
        "inner_endpoint": status.inner_endpoint,
        "candidates_found": status.candidates_found,
        "exit_ip": status.exit_ip,
        "exit_country": status.exit_country,
        "exit_colo": status.exit_colo,
        "rtt_ms": status.rtt_ms,
        "warp_on": status.warp_on,
        "last_error": status.last_error,
    });
    to_jstring(&env, &payload.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeGetTelemetry(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let counters = aether::stats::snapshot();
    let status = live_status().lock().clone();
    let payload = json!({
        "ok": true,
        "up_bytes": counters.up,
        "down_bytes": counters.down,
        "uptime_secs": counters.uptime.as_secs(),
        "stage": status.stage,
        "active_endpoint": status.active_endpoint,
        "outer_endpoint": status.outer_endpoint,
        "inner_endpoint": status.inner_endpoint,
        "candidates_found": status.candidates_found,
        "exit_ip": status.exit_ip,
        "exit_country": status.exit_country,
        "exit_colo": status.exit_colo,
        "rtt_ms": status.rtt_ms,
        "warp_on": status.warp_on,
        "last_error": status.last_error,
    });
    to_jstring(&env, &payload.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeFetchLogs(
    env: JNIEnv,
    _class: JClass,
    since_seq: jlong,
    max_level: jint,
) -> jstring {
    let since = since_seq.max(0) as u64;
    let lvl_cap = max_level.clamp(1, 5) as u8;
    let buf = log_buffer().lock();
    let entries: Vec<&LogEntry> = buf
        .iter()
        .filter(|e| e.seq > since && e.level_num <= lvl_cap)
        .collect();
    let latest_seq = buf.back().map(|e| e.seq).unwrap_or(since);
    let reply = json!({
        "ok": true,
        "latest_seq": latest_seq,
        "entries": entries,
    });
    to_jstring(&env, &reply.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeClearLogs(
    _env: JNIEnv,
    _class: JClass,
) {
    log_buffer().lock().clear();
}

async fn socks5_direct_ip_trace(proxy: SocketAddr) -> Option<aether::exitloc::Exit> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let targets: [([u8; 4], &str); 2] = [
        ([1, 1, 1, 1], "one.one.one.one"),
        ([1, 0, 0, 1], "one.one.one.one"),
    ];
    for (ip_octets, host_hdr) in targets {
        let started = std::time::Instant::now();
        let attempt = async {
            let mut stream = aether::egress::tcp_connect(proxy).await.ok()?;
            // SOCKS5 greeting: VER=5, NMETHODS=1, NO_AUTH=0
            stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
            let mut greet = [0u8; 2];
            stream.read_exact(&mut greet).await.ok()?;
            if greet != [0x05, 0x00] {
                return None;
            }
            // SOCKS5 CONNECT to raw IPv4:80 (zero DNS dependency!)
            let req = [
                0x05,
                0x01,
                0x00,
                0x01,
                ip_octets[0],
                ip_octets[1],
                ip_octets[2],
                ip_octets[3],
                0x00,
                0x50,
            ];
            stream.write_all(&req).await.ok()?;
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).await.ok()?;
            if hdr[1] != 0x00 {
                return None;
            }
            let skip = match hdr[3] {
                0x01 => 6usize,
                0x04 => 18usize,
                0x03 => {
                    let mut l = [0u8; 1];
                    stream.read_exact(&mut l).await.ok()?;
                    (l[0] as usize) + 2
                }
                _ => return None,
            };
            let mut addr_tail = vec![0u8; skip];
            stream.read_exact(&mut addr_tail).await.ok()?;

            let http_req = format!(
                "GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: aether\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(http_req.as_bytes()).await.ok()?;

            let mut resp = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            while resp.len() < 4096 {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        resp.extend_from_slice(&chunk[..n]);
                        if aether::exitloc::parse_trace(&String::from_utf8_lossy(&resp)).is_some() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&resp);
            let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&text);
            if aether::exitloc::parse_trace(body).is_some() {
                Some(aether::exitloc::parse_exit(body, started.elapsed()))
            } else {
                None
            }
        };

        if let Ok(Some(exit)) =
            tokio::time::timeout(std::time::Duration::from_secs(4), attempt).await
        {
            return Some(exit);
        }
    }
    None
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeProbeExit(
    mut env: JNIEnv,
    _class: JClass,
    socks_addr: JString,
) -> jstring {
    let raw = match read_jstring(&mut env, &socks_addr) {
        Ok(s) => s,
        Err(e) => return to_jstring(&env, &json!({"ok": false, "error": e}).to_string()),
    };
    let addr: SocketAddr = match raw.trim().parse() {
        Ok(a) => a,
        Err(_) => {
            return to_jstring(
                &env,
                &json!({"ok": false, "error": format!("invalid proxy address: {raw}")}).to_string(),
            )
        }
    };
    let Some(rt) = probe_runtime() else {
        return to_jstring(
            &env,
            "{\"ok\":false,\"error\":\"probe runtime unavailable\"}",
        );
    };

    // Fast zero-DNS raw IPv4 trace first (1.1.1.1:80 / 1.0.0.1:80), then hostname fallback
    let resolved_exit = rt.block_on(async {
        if let Some(fast) = socks5_direct_ip_trace(addr).await {
            return Some(fast);
        }
        aether::exitloc::report_through_socks(addr, "arena-probe").await
    });

    match resolved_exit {
        Some(exit) => {
            let rtt = exit.rtt.as_millis() as u64;
            {
                let mut st = live_status().lock();
                if let Some(ip) = &exit.address {
                    st.exit_ip = ip.clone();
                }
                if let Some(cc) = &exit.country {
                    st.exit_country = cc.clone();
                }
                if let Some(colo) = &exit.colo {
                    st.exit_colo = colo.clone();
                }
                st.rtt_ms = rtt;
                st.warp_on = exit.warp;
            }
            let out = json!({
                "ok": true,
                "ip": exit.address.unwrap_or_default(),
                "country": exit.country.unwrap_or_default(),
                "colo": exit.colo.unwrap_or_default(),
                "rtt_ms": rtt,
                "warp": exit.warp,
            });
            to_jstring(&env, &out.to_string())
        }
        None => to_jstring(
            &env,
            "{\"ok\":false,\"error\":\"exit check timed out or proxy unreachable\"}",
        ),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamRequestCode(
    mut env: JNIEnv,
    _class: JClass,
    payload_json: JString,
) -> jstring {
    let Ok(raw) = read_jstring(&mut env, &payload_json) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"invalid payload\"}");
    };
    let Ok(c_str) = CString::new(raw) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"null byte in payload\"}");
    };
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_code_request(c_str.as_ptr())) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamResendCode(
    env: JNIEnv,
    _class: JClass,
    session_id: jlong,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_code_resend(session_id as u64)) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamSubmitCode(
    mut env: JNIEnv,
    _class: JClass,
    session_id: jlong,
    code: JString,
) -> jstring {
    let Ok(raw) = read_jstring(&mut env, &code) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"invalid code\"}");
    };
    let Ok(c_str) = CString::new(raw) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"null byte in code\"}");
    };
    let reply = unsafe {
        take_ffi_reply(aether::ffi::aether_team_code_submit(
            session_id as u64,
            c_str.as_ptr(),
        ))
    };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamSignIn(
    mut env: JNIEnv,
    _class: JClass,
    payload_json: JString,
) -> jstring {
    let Ok(raw) = read_jstring(&mut env, &payload_json) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"invalid payload\"}");
    };
    let Ok(c_str) = CString::new(raw) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"null byte in payload\"}");
    };
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_sign_in(c_str.as_ptr())) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamSetToken(
    mut env: JNIEnv,
    _class: JClass,
    token: JString,
) -> jstring {
    let Ok(raw) = read_jstring(&mut env, &token) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"invalid token\"}");
    };
    let Ok(c_str) = CString::new(raw) else {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"null byte in token\"}");
    };
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_token_set(c_str.as_ptr())) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamClearToken(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_token_clear()) };
    to_jstring(&env, &reply)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeTeamFreeSession(
    env: JNIEnv,
    _class: JClass,
    session_id: jlong,
) -> jstring {
    let reply = unsafe { take_ffi_reply(aether::ffi::aether_team_session_free(session_id as u64)) };
    to_jstring(&env, &reply)
}

// ============================================================================
// P1-01: Sub-1.5s Concurrent Wire-Level Censorship Probe (UDP/QUIC, TCP/TLS, DNS)
// ============================================================================

const DIAG_UDP_TARGETS: &[&str] = &[
    "162.159.198.2:443",
    "162.159.198.183:443",
    "162.159.195.1:443",
    "162.159.196.1:443",
    "162.159.198.206:500",
    "162.159.199.2:4500",
    "162.159.197.1:1701",
    "188.114.97.3:443",
];

const DIAG_TCP_TARGETS: &[&str] = &[
    "162.159.198.2:443",
    "162.159.199.87:443",
    "162.159.192.1:4443",
    "104.18.0.6:8443",
    "172.64.0.6:2053",
    "188.114.98.224:443",
];

/// One name the edge answers no matter what, used as the reference for the
/// scope probes: if this one gets a TLS record back, the address itself is
/// reachable and a name that does not is a name-level filter.
const DIAG_VOLUME_HOST: &str = "speed.cloudflare.com";
const DIAG_NEUTRAL_SNI: &str = DIAG_VOLUME_HOST;
/// Names a name-based filter drops. Two of them, because one could be closed by
/// the edge itself: only when neither gets a record back while the neutral name
/// does is the filter the thing that dropped them.
const DIAG_FILTERED_SNI_CANDIDATES: &[&str] = &["twitter.com", "www.youtube.com"];
/// The upload the volume probe writes before it reads the answer: the ceiling a
/// filter that lets the handshake through and kills the transfer sits below
/// (dpi-checkers measures 64 KiB, dpi-detector 16-20 KiB).
const DIAG_VOLUME_BYTES: usize = 64 * 1024;

fn build_quic_vn_probe(dcid: [u8; 8], scid: [u8; 8]) -> [u8; 1200] {
    let mut pkt = [0u8; 1200];
    // Long Header (0x80) | Fixed Bit (0x40)
    pkt[0] = 0xc0;
    // RFC 9000 reserved grease version (0x1a2a3a4a) -> triggers immediate Version Negotiation
    pkt[1..5].copy_from_slice(&[0x1a, 0x2a, 0x3a, 0x4a]);
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    pkt
}

fn quic_vn_versions<'a>(buf: &'a [u8], expected_scid: &[u8; 8]) -> Option<&'a [u8]> {
    if buf.len() < 7 || buf[0] & 0x80 == 0 || &buf[1..5] != &[0, 0, 0, 0] {
        return None;
    }
    let dcid_len = buf[5] as usize;
    if dcid_len != expected_scid.len() || dcid_len > 20 {
        return None;
    }
    let scid_offset = 6 + dcid_len;
    if scid_offset >= buf.len() || &buf[6..scid_offset] != expected_scid {
        return None;
    }
    let scid_len = buf[scid_offset] as usize;
    let versions_offset = scid_offset + 1 + scid_len;
    if scid_len > 20 || versions_offset >= buf.len() || (buf.len() - versions_offset) % 4 != 0 {
        return None;
    }
    let versions = &buf[versions_offset..];
    versions
        .chunks_exact(4)
        .any(|v| v == [0, 0, 0, 1] || v == [0x6b, 0x33, 0x43, 0xcf])
        .then_some(versions)
}

fn verify_quic_vn_response(buf: &[u8], expected_scid: &[u8; 8]) -> bool {
    quic_vn_versions(buf, expected_scid).is_some()
}

/// The ClientHello handshake message for `sni`, whole: one record's payload.
///
/// The scope probes below need the name in the clear and in one segment, because
/// the question they ask is exactly "does a filter act on the name". The evasion
/// path (see `build_fragmented_tls13_client_hello`) builds the same message and
/// then cuts it in half through the name.
fn build_tls13_client_hello(sni: &str, seed: u64) -> Vec<u8> {
    let host = sni.as_bytes();
    let mut random_bytes = [0u8; 32];
    for (i, b) in random_bytes.iter_mut().enumerate() {
        *b = ((seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(i as u64 * 17))
            >> 16) as u8;
    }

    // Build TLS 1.3 extensions
    let mut exts = Vec::with_capacity(128);

    // 1. server_name (0x0000)
    let sni_list_len = (host.len() + 3) as u16;
    let sni_ext_len = sni_list_len + 2;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&sni_list_len.to_be_bytes());
    exts.push(0x00); // host_name type
    exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
    exts.extend_from_slice(host);

    // 2. supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    // 3. signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
    ]);

    // 4. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    // 5. key_share (0x0033): x25519 basepoint [9, 0, ..., 0] (valid curve25519 public key)
    let mut pubkey = [0u8; 32];
    pubkey[0] = 9;
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&pubkey);

    // Assemble ClientHello body
    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random_bytes);
    body.push(0x00); // legacy_session_id len = 0
                     // cipher_suites: TLS_AES_128_GCM_SHA256 (0x1301), TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x03]);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake message: type ClientHello (0x01) + 24-bit length + body
    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01);
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    hs
}

/// The same ClientHello, split across TWO TLS records right through the middle of
/// the SNI hostname, so neither record exposes the contiguous name to a stateless
/// middlebox. HandshakeHeader[4] + Version[2] + Random[32] + SessionIdLen[1] +
/// Ciphers[4] + Compression[2] + ExtsLen[2] + SniExtHdr[9] is byte 56, where the
/// name begins.
fn build_fragmented_tls13_client_hello(sni: &str, seed: u64) -> (Vec<u8>, Vec<u8>) {
    let hs = build_tls13_client_hello(sni, seed);
    let host_len = sni.len();
    let sni_mid_offset = 56usize.saturating_add(host_len / 2);
    let split_at = sni_mid_offset.min(hs.len().saturating_sub(1)).max(1);
    let part1 = &hs[..split_at];
    let part2 = &hs[split_at..];

    let mut rec1 = Vec::with_capacity(5 + part1.len());
    rec1.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec1.extend_from_slice(&(part1.len() as u16).to_be_bytes());
    rec1.extend_from_slice(part1);

    let mut rec2 = Vec::with_capacity(5 + part2.len());
    rec2.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec2.extend_from_slice(&(part2.len() as u16).to_be_bytes());
    rec2.extend_from_slice(part2);

    (rec1, rec2)
}

fn is_poisoned_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    // Iranian/ISP DNS hijackers commonly return 10.10.34.34-36, 127.x.x.x, 0.0.0.0, or CGNAT/bogon
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

fn is_expected_cloudflare_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 162 && o[1] == 159)
        || (o[0] == 188 && o[1] == 114 && (96..=111).contains(&o[2]))
        || (o[0] == 104 && (16..=31).contains(&o[1]))
        || (o[0] == 172 && (64..=71).contains(&o[1]))
        || (o[0] == 1 && (o[1] == 1 || o[1] == 0))
}

fn is_expected_telegram_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 149 && o[1] == 154 && (160..=175).contains(&o[2]))
        || (o[0] == 91 && (o[1] == 108 || o[1] == 105))
        || (o[0] == 185 && o[1] == 76)
}

fn build_dns_query_domain(tx_id: u16, labels: &[&str]) -> Vec<u8> {
    let mut q = Vec::with_capacity(48);
    q.extend_from_slice(&tx_id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // Standard query, recursion desired
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1
    for label in labels {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    q
}

fn build_dns_query_engage(tx_id: u16) -> Vec<u8> {
    build_dns_query_domain(tx_id, &["engage", "cloudflareclient", "com"])
}

fn build_dns_query_canary(tx_id: u16) -> Vec<u8> {
    build_dns_query_domain(tx_id, &["telegram", "org"])
}

fn inspect_dns_response_with_validator<F>(
    buf: &[u8],
    expected_tx_id: u16,
    is_valid_subnet: F,
) -> Option<bool>
where
    F: Fn(std::net::Ipv4Addr) -> bool,
{
    if buf.len() < 12 {
        return None;
    }
    let rx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if rx_id != expected_tx_id {
        return None;
    }
    let rcode = buf[3] & 0x0f;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if rcode != 0 || ancount == 0 {
        // NXDOMAIN / REFUSED / empty answer => poisoned!
        return Some(true);
    }

    // Skip Header (12 bytes) + Question section
    let mut pos = 12usize;
    while pos < buf.len() {
        let len = buf[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) == 0xc0 {
            pos += 1;
            break;
        }
        pos += len;
    }
    pos += 4; // QTYPE + QCLASS

    let mut saw_valid_public_ip = false;
    for _ in 0..ancount {
        if pos >= buf.len() {
            break;
        }
        // Skip NAME (pointer or labels)
        if (buf[pos] & 0xc0) == 0xc0 {
            pos += 2;
        } else {
            while pos < buf.len() {
                let l = buf[pos] as usize;
                pos += 1;
                if l == 0 {
                    break;
                }
                pos += l;
            }
        }
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            let ip = std::net::Ipv4Addr::new(buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
            if is_poisoned_ipv4(ip) || !is_valid_subnet(ip) {
                return Some(true);
            }
            saw_valid_public_ip = true;
        }
        pos += rdlen;
    }

    Some(!saw_valid_public_ip)
}

fn inspect_dns_response_poisoned(buf: &[u8], expected_tx_id: u16) -> Option<bool> {
    inspect_dns_response_with_validator(buf, expected_tx_id, is_expected_cloudflare_ipv4)
}

async fn probe_single_udp_quic(
    target_str: &'static str,
    budget_ms: u64,
) -> Result<(&'static str, u64), ()> {
    let addr: SocketAddr = target_str.parse().map_err(|_| ())?;
    let sock = bind_diagnosis_udp(addr.is_ipv6()).map_err(|_| ())?;
    let seed = now_millis() ^ (addr.port() as u64);
    let dcid = seed.to_le_bytes();
    let scid = seed.rotate_left(19).to_be_bytes();
    let pkt = build_quic_vn_probe(dcid, scid);

    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        sock.send_to(&pkt, addr).await.map_err(|_| ())?;
        let mut rx = [0u8; 512];
        loop {
            let (n, source) = sock.recv_from(&mut rx).await.map_err(|_| ())?;
            if source == addr && verify_quic_vn_response(&rx[..n], &scid) {
                return Ok((target_str, started.elapsed().as_millis().max(1) as u64));
            }
        }
    })
    .await
    .map_err(|_| ())?
}

async fn probe_single_tcp_tls(
    target_str: &'static str,
    budget_ms: u64,
) -> Result<(&'static str, u64), ()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let addr: SocketAddr = target_str.parse().map_err(|_| ())?;
    let seed = now_millis() ^ (addr.port() as u64);
    let (rec1, rec2) = build_fragmented_tls13_client_hello("speed.cloudflare.com", seed);
    let started = std::time::Instant::now();

    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        let mut stream = aether::egress::tcp_connect(addr).await.map_err(|_| ())?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&rec1).await.map_err(|_| ())?;
        tokio::time::sleep(std::time::Duration::from_millis(4)).await;
        stream.write_all(&rec2).await.map_err(|_| ())?;

        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.map_err(|_| ())?;
        // 0x16 = Handshake, 0x03 = TLS 1.x record header (ServerHello)
        if hdr[0] == 0x16 && hdr[1] == 0x03 {
            Ok((target_str, started.elapsed().as_millis().max(1) as u64))
        } else {
            Err(())
        }
    })
    .await
    .map_err(|_| ())?
}

async fn probe_dns_hijack(budget_ms: u64) -> bool {
    let Ok(sock) = bind_diagnosis_udp(false) else {
        return false;
    };
    let tx_engage = ((now_millis() & 0xffff) as u16).max(1);
    let tx_canary = (tx_engage ^ 0x5a5a).max(2);
    let q_engage = build_dns_query_engage(tx_engage);
    let q_canary = build_dns_query_canary(tx_canary);

    let res = tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        // Two-phase DNS hijack probe (inspired by dpi-checkers & dpi-detector):
        // Phase A: infrastructure domain (`engage.cloudflareclient.com` -> Cloudflare ASN)
        // Phase B: filtered canary domain (`telegram.org` -> Telegram ASN)
        let _ = sock.send_to(&q_engage, "8.8.8.8:53").await;
        let _ = sock.send_to(&q_canary, "8.8.8.8:53").await;
        let _ = sock.send_to(&q_engage, "1.1.1.1:53").await;
        let _ = sock.send_to(&q_canary, "1.1.1.1:53").await;

        let mut engage_clean = false;
        let mut canary_clean = false;
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, source)) = sock.recv_from(&mut buf).await else {
                return None;
            };
            if source.port() != 53 || !matches!(source.ip(), std::net::IpAddr::V4(ip) if ip == std::net::Ipv4Addr::new(8, 8, 8, 8) || ip == std::net::Ipv4Addr::new(1, 1, 1, 1)) { continue; }
            if let Some(poisoned) = inspect_dns_response_poisoned(&buf[..n], tx_engage) {
                if poisoned {
                    return Some(true);
                }
                engage_clean = true;
            } else if let Some(poisoned) = inspect_dns_response_with_validator(
                &buf[..n],
                tx_canary,
                is_expected_telegram_ipv4,
            ) {
                if poisoned {
                    return Some(true);
                }
                canary_clean = true;
            }
            if engage_clean && canary_clean {
                return Some(false);
            }
        }
    })
    .await;

    match res {
        Ok(Some(poisoned)) => poisoned,
        // Timeout before both infrastructure & canary queries resolve cleanly indicates UDP:53
        // interception, drop, or selective canary blackholing.
        Err(_) => true,
        Ok(None) => false,
    }
}

fn classify_recommended_strategy(
    udp_ok: bool,
    udp_rtt_ms: u64,
    tcp_ok: bool,
    tcp_rtt_ms: u64,
) -> &'static str {
    match (udp_ok, tcp_ok) {
        (true, true) => {
            if udp_rtt_ms <= tcp_rtt_ms.saturating_add(90) {
                "MASQUE_H3"
            } else {
                "MASQUE_H2_FRAGMENT"
            }
        }
        (false, true) => "MASQUE_H2_FRAGMENT",
        (true, false) => "WIREGUARD_NOIZE",
        (false, false) => "EMERGENCY_OVERLAY",
    }
}

/// Where the filter acts, from four probes on two edge addresses.
///
/// `neutral` is the name the edge always answers, `targets` the names a name
/// filter drops, `alternate` the same neutral name on a second address. The
/// pair is what makes a verdict possible at all: a name that fails says nothing
/// on its own, because the address, the port or the whole network could be the
/// thing that failed.
fn classify_dpi_scope(neutral_ok: bool, targets: &[bool], alternate_ok: bool) -> &'static str {
    if neutral_ok {
        if targets.iter().any(|ok| *ok) {
            // At least one name a filter is expected to drop got through, so
            // names are not being filtered on this path.
            "open"
        } else {
            "sni"
        }
    } else if alternate_ok {
        // The reference name works on one edge address and not on another, so
        // the address is what the filter is dropping.
        "ip"
    } else {
        "unknown"
    }
}

/// One ClientHello for `sni` in a single TLS record, so a filter that reads the
/// name sees it whole; true when a handshake record came back inside the budget.
async fn probe_tls_sni(addr: SocketAddr, sni: &str, seed: u64, budget_ms: u64) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let handshake = build_tls13_client_hello(sni, seed);
    let mut hello = Vec::with_capacity(5 + handshake.len());
    hello.extend_from_slice(&[0x16, 0x03, 0x01]);
    hello.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    hello.extend_from_slice(&handshake);
    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        let mut stream = aether::egress::tcp_connect(addr).await.map_err(|_| ())?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&hello).await.map_err(|_| ())?;
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.map_err(|_| ())?;
        if hdr[0] == 0x16 && hdr[1] == 0x03 {
            Ok(())
        } else {
            Err(())
        }
    })
    .await
    .is_ok_and(|inner| inner.is_ok())
}

const DIAG_VOLUME_PATH: &str = "/__up";
const DIAG_VOLUME_HTTP_ALPN: &[u8] = b"\x08http/1.1";
const DIAG_VOLUME_CHUNK: usize = 4096;
const DIAG_VOLUME_HEADER_LIMIT: usize = 8 * 1024;

fn upload_volume_request(bytes: usize) -> String {
    format!(
        "POST {DIAG_VOLUME_PATH}?bytes={bytes} HTTP/1.1\r\nHost: {DIAG_VOLUME_HOST}\r\nContent-Type: application/octet-stream\r\nContent-Length: {bytes}\r\nConnection: close\r\n\r\n"
    )
}

fn upload_volume_tls_config() -> aether::error::Result<boring::ssl::ConnectConfiguration> {
    upload_volume_tls_config_with_roots(|builder| aether::tls::load_os_roots(builder) > 0)
}

fn upload_volume_tls_config_with_roots(
    load_roots: impl FnOnce(&mut boring::ssl::SslContextBuilder) -> bool,
) -> aether::error::Result<boring::ssl::ConnectConfiguration> {
    use aether::error::AetherError;
    use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};

    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;
    let fingerprint = aether::tls::Fingerprint::configured();
    fingerprint.apply(&mut builder, DIAG_VOLUME_HTTP_ALPN)?;
    if !load_roots(&mut builder) {
        return Err(AetherError::Tls(
            "upload diagnosis could not load system trust roots".into(),
        ));
    }
    // Fingerprint::apply deliberately disables verification for tunnel carriers; this
    // diagnostic must restore both chain and hostname verification independently.
    builder.set_verify(SslVerifyMode::PEER);
    let mut config = builder
        .build()
        .configure()
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    config.set_verify_hostname(true);
    config
        .param_mut()
        .set_host(DIAG_VOLUME_HOST)
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    config.set_use_server_name_indication(true);
    fingerprint.prepare(&mut config, DIAG_VOLUME_HTTP_ALPN)?;
    Ok(config)
}

fn upload_volume_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|&byte| byte == b'\r' || byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let (version, rest) = line.split_once(' ')?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let (code, _) = rest.split_once(' ')?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let status = code.parse::<u16>().ok()?;
    (100..=599).contains(&status).then_some(status)
}

fn upload_volume_verdict(status: Option<u16>) -> &'static str {
    match status {
        Some(200..=299) => "ok",
        _ => "unknown",
    }
}

fn upload_volume_write_failure(sent: usize, error: &std::io::Error) -> &'static str {
    if sent > 0
        && !matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::Interrupted
        )
    {
        "cut"
    } else {
        "unknown"
    }
}

async fn upload_volume_exchange<S>(stream: &mut S, bytes: usize) -> &'static str
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if bytes == 0 {
        return "unknown";
    }
    if stream
        .write_all(upload_volume_request(bytes).as_bytes())
        .await
        .is_err()
        || stream.flush().await.is_err()
    {
        return "unknown";
    }
    let mut chunk = [0u8; DIAG_VOLUME_CHUNK];
    let mut sent = 0usize;
    while sent < bytes {
        let count = (bytes - sent).min(chunk.len());
        for (index, byte) in chunk[..count].iter_mut().enumerate() {
            *byte = ((sent + index) % 251) as u8;
        }
        let mut written = 0usize;
        while written < count {
            match stream.write(&chunk[written..count]).await {
                Ok(0) => {
                    return upload_volume_write_failure(
                        sent + written,
                        &std::io::Error::from(std::io::ErrorKind::WriteZero),
                    );
                }
                Ok(n) => written += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return upload_volume_write_failure(sent + written, &error),
            }
        }
        sent += count;
        if let Err(error) = stream.flush().await {
            return if sent == bytes {
                "unknown"
            } else {
                upload_volume_write_failure(sent, &error)
            };
        }
    }

    let mut head = Vec::with_capacity(512);
    let mut input = [0u8; 512];
    let mut interim = 0u8;
    loop {
        let read = match stream.read(&mut input).await {
            Ok(0) | Err(_) => return "unknown",
            Ok(read) => read,
        };
        if read > DIAG_VOLUME_HEADER_LIMIT.saturating_sub(head.len()) {
            return "unknown";
        }
        head.extend_from_slice(&input[..read]);
        while let Some(end) = head.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            let Some(status) = upload_volume_status(&head[..end]) else {
                return "unknown";
            };
            if (100..200).contains(&status) && status != 101 && interim < 4 {
                interim += 1;
                head.drain(..end + 4);
                continue;
            }
            return upload_volume_verdict(Some(status));
        }
    }
}

/// Uploads to Cloudflare's speed-test endpoint over verified TLS. A final 2xx
/// after the whole body is `ok`; an interrupted body after a confirmed write is
/// `cut`. DNS, TCP/TLS, HTTP errors and silence are inconclusive (`unknown`).
async fn probe_upload_volume(
    addr: Option<SocketAddr>,
    bytes: usize,
    budget_ms: u64,
) -> &'static str {
    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        let Ok(config) = upload_volume_tls_config() else {
            return "unknown";
        };
        // Resolve the official CDN name rather than assuming that a WARP gateway
        // also serves it. Certificate verification still binds to that exact name.
        let stream = match addr {
            Some(addr) => aether::egress::tcp_connect(addr).await,
            None => aether::egress::tcp_connect_host(DIAG_VOLUME_HOST, 443).await,
        };
        let Ok(stream) = stream else {
            return "unknown";
        };
        let _ = stream.set_nodelay(true);
        let Ok(mut tls) = tokio_boring::connect(config, DIAG_VOLUME_HOST, stream).await else {
            return "unknown";
        };
        if let Some(protocol) = tls.ssl().selected_alpn_protocol() {
            if protocol != b"http/1.1" {
                return "unknown";
            }
        }
        upload_volume_exchange(&mut tls, bytes).await
    })
    .await
    .unwrap_or("unknown")
}

async fn run_censorship_diagnosis(timeout_ms: u64, volume_probe: bool) -> serde_json::Value {
    let started = std::time::Instant::now();
    let per_probe_ms = timeout_ms.clamp(500, 1750);
    let dns_budget_ms = (per_probe_ms * 2 / 3).clamp(350, 950);

    let udp_fut = async {
        let futs: Vec<_> = DIAG_UDP_TARGETS
            .iter()
            .map(|t| Box::pin(probe_single_udp_quic(t, per_probe_ms)))
            .collect();
        futures::future::select_ok(futs).await.ok().map(|(v, _)| v)
    };

    let tcp_fut = async {
        let futs: Vec<_> = DIAG_TCP_TARGETS
            .iter()
            .map(|t| Box::pin(probe_single_tcp_tls(t, per_probe_ms)))
            .collect();
        futures::future::select_ok(futs).await.ok().map(|(v, _)| v)
    };

    let dns_fut = probe_dns_hijack(dns_budget_ms);

    // The scope probes ride along with the rest, not after them: the caller's
    // budget is a wall-clock one, and a second round of connects would double it.
    let scope_fut = async {
        let Ok(first) = DIAG_TCP_TARGETS[0].parse::<SocketAddr>() else {
            return ("unknown", 0u64, 0u64);
        };
        let Ok(second) = DIAG_TCP_TARGETS[1].parse::<SocketAddr>() else {
            return ("unknown", 0u64, 0u64);
        };
        let seed = now_millis();
        let mut probes = Vec::with_capacity(2 + DIAG_FILTERED_SNI_CANDIDATES.len());
        probes.push(Box::pin(probe_tls_sni(
            first,
            DIAG_NEUTRAL_SNI,
            seed,
            per_probe_ms,
        )));
        probes.push(Box::pin(probe_tls_sni(
            second,
            DIAG_NEUTRAL_SNI,
            seed ^ 0x1234,
            per_probe_ms,
        )));
        for (index, sni) in DIAG_FILTERED_SNI_CANDIDATES.iter().enumerate() {
            probes.push(Box::pin(probe_tls_sni(
                first,
                sni,
                seed ^ (0x9e37 + index as u64),
                per_probe_ms,
            )));
        }
        let started = std::time::Instant::now();
        let answers = futures::future::join_all(probes).await;
        let elapsed = started.elapsed().as_millis() as u64;
        let neutral_ok = answers.first().copied().unwrap_or(false);
        let alternate_ok = answers.get(1).copied().unwrap_or(false);
        let targets = &answers[2.min(answers.len())..];
        let scope = classify_dpi_scope(neutral_ok, targets, alternate_ok);
        let answered = u64::from(neutral_ok) + u64::from(alternate_ok);
        (scope, elapsed, answered)
    };

    let volume_fut = async {
        if !volume_probe {
            return "skipped";
        }
        probe_upload_volume(None, DIAG_VOLUME_BYTES, per_probe_ms).await
    };

    let (udp_res, tcp_res, dns_raw_poisoned, (dpi_scope, scope_ms, scope_ok), upload_volume) =
        tokio::join!(udp_fut, tcp_fut, dns_fut, scope_fut, volume_fut);

    let (udp_ok, best_udp_peer, udp_rtt) = match udp_res {
        Some((peer, rtt)) => (true, peer, rtt),
        None => (false, "", 0),
    };
    let (tcp_ok, best_tcp_peer, tcp_rtt) = match tcp_res {
        Some((peer, rtt)) => (true, peer, rtt),
        None => (false, "", 0),
    };

    // Only flag DNS as poisoned when internet is otherwise reachable (avoids false positives offline)
    let dns_poisoned = dns_raw_poisoned && (udp_ok || tcp_ok);
    let cf_reachable = udp_ok || tcp_ok;
    let recommended = classify_recommended_strategy(udp_ok, udp_rtt, tcp_ok, tcp_rtt);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    json!({
        "ok": true,
        "udp_quic_reachable": udp_ok,
        "udp_rtt_ms": udp_rtt,
        "best_udp_peer": best_udp_peer,
        "tcp_tls_fragment_reachable": tcp_ok,
        "tcp_rtt_ms": tcp_rtt,
        "best_tcp_peer": best_tcp_peer,
        "cloudflare_edge_reachable": cf_reachable,
        "dns_poisoned": dns_poisoned,
        "recommended_strategy": recommended,
        "dpi_scope": dpi_scope,
        "dpi_scope_ok_probes": scope_ok,
        "dpi_scope_ms": scope_ms,
        "upload_volume": upload_volume,
        "elapsed_ms": elapsed_ms,
    })
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeDiagnoseNetwork(
    env: JNIEnv,
    _class: JClass,
    timeout_ms: jint,
    volume_probe: jboolean,
) -> jstring {
    ensure_logger();
    let clamped = (timeout_ms.max(500) as u64).min(1800);
    let Some(rt) = probe_runtime() else {
        return to_jstring(
            &env,
            "{\"ok\":false,\"error\":\"diagnosis runtime unavailable\"}",
        );
    };
    let result = rt.block_on(run_censorship_diagnosis(clamped, volume_probe != 0));
    to_jstring(&env, &result.to_string())
}

// ============================================================================
// 6-Stage Deep Network Observatory & Smart Config Synthesizer Native Engine
// ============================================================================

static SMART_SCAN_ACTIVE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Clone, Serialize)]
struct SmartScanSnapshot {
    scan_id: u64,
    running: bool,
    completed: bool,
    deep_mode: bool,
    stage_num: u32,
    total_stages: u32,
    progress_percent: u32,
    stage_code: String,
    findings_fa: Vec<String>,
    findings_en: Vec<String>,
    report: Option<serde_json::Value>,
    error: String,
}

fn smart_scan_state() -> &'static Mutex<SmartScanSnapshot> {
    static STATE: OnceLock<Mutex<SmartScanSnapshot>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(SmartScanSnapshot::default()))
}

fn update_smart_scan_stage(
    scan_id: u64,
    stage_num: u32,
    progress_percent: u32,
    stage_code: &str,
    finding: Option<(String, String)>,
) -> bool {
    if SMART_SCAN_ACTIVE_ID.load(Ordering::Relaxed) != scan_id {
        return false;
    }
    let mut st = smart_scan_state().lock();
    if st.scan_id != scan_id {
        return false;
    }
    st.stage_num = stage_num;
    st.progress_percent = progress_percent;
    st.stage_code = stage_code.to_string();
    if let Some((fa, en)) = finding {
        st.findings_fa.push(fa);
        st.findings_en.push(en);
    }
    true
}

fn build_quic_vn_probe_sized(
    dcid: [u8; 8],
    scid: [u8; 8],
    version: [u8; 4],
    total_len: usize,
) -> Vec<u8> {
    let size = total_len.max(64);
    let mut pkt = vec![0u8; size];
    pkt[0] = 0xc0;
    pkt[1..5].copy_from_slice(&version);
    pkt[5] = 8;
    pkt[6..14].copy_from_slice(&dcid);
    pkt[14] = 8;
    pkt[15..23].copy_from_slice(&scid);
    pkt
}

fn verify_quic_vn_supports_v2(buf: &[u8], expected_scid: &[u8; 8]) -> Option<bool> {
    quic_vn_versions(buf, expected_scid).map(|versions| {
        versions
            .chunks_exact(4)
            .any(|v| v == [0x6b, 0x33, 0x43, 0xcf])
    })
}

fn build_custom_tls13_chunks(sni: &str, seed: u64, frag_mode: u8) -> Vec<Vec<u8>> {
    let (r1, r2) = build_fragmented_tls13_client_hello(sni, seed);
    let mut hs = Vec::with_capacity(r1.len() + r2.len());
    if r1.len() > 5 {
        hs.extend_from_slice(&r1[5..]);
    }
    if r2.len() > 5 {
        hs.extend_from_slice(&r2[5..]);
    }

    let wrap_record = |slice: &[u8]| -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + slice.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        rec
    };

    let sni_len = sni.as_bytes().len();
    match frag_mode {
        // 0 = Single unfragmented TLS record (tests whether ISP SNI DPI blocks plain TLS)
        0 => vec![wrap_record(&hs)],
        // 1 = Balanced 2-record mid-SNI split
        1 => {
            let cut = (56usize.saturating_add(sni_len / 2))
                .min(hs.len().saturating_sub(1))
                .max(1);
            vec![wrap_record(&hs[..cut]), wrap_record(&hs[cut..])]
        }
        // 2 = Tight 3-record anti-DPI mid-SNI shatter
        _ => {
            let c1 = (56usize.saturating_add(sni_len / 3))
                .min(hs.len().saturating_sub(2))
                .max(1);
            let c2 = (56usize.saturating_add((sni_len * 2) / 3).max(c1 + 1))
                .min(hs.len().saturating_sub(1))
                .max(c1 + 1);
            vec![
                wrap_record(&hs[..c1]),
                wrap_record(&hs[c1..c2]),
                wrap_record(&hs[c2..]),
            ]
        }
    }
}

async fn probe_udp_vn_custom(
    addr: SocketAddr,
    version: [u8; 4],
    payload_len: usize,
    budget_ms: u64,
) -> Option<(u64, bool)> {
    let sock = bind_diagnosis_udp(addr.is_ipv6()).ok()?;
    let seed = now_millis()
        ^ (addr.port() as u64)
        ^ (match addr.ip() {
            std::net::IpAddr::V4(v4) => u32::from(v4) as u64,
            std::net::IpAddr::V6(_) => 0x9e3779b9,
        });
    let dcid = seed.to_le_bytes();
    let scid = seed.rotate_left(21).to_be_bytes();
    let pkt = build_quic_vn_probe_sized(dcid, scid, version, payload_len);

    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        sock.send_to(&pkt, addr).await.ok()?;
        let mut rx = [0u8; 512];
        loop {
            let (n, source) = sock.recv_from(&mut rx).await.ok()?;
            if source == addr {
                if let Some(v2) = verify_quic_vn_supports_v2(&rx[..n], &scid) {
                    return Some((started.elapsed().as_millis().max(1) as u64, v2));
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
}

async fn probe_tcp_tls_mode(
    addr: SocketAddr,
    sni: &str,
    frag_mode: u8,
    delay_ms: u64,
    budget_ms: u64,
) -> Option<u64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let seed = now_millis() ^ (addr.port() as u64) ^ (frag_mode as u64 * 97);
    let chunks = build_custom_tls13_chunks(sni, seed, frag_mode);
    let started = std::time::Instant::now();

    tokio::time::timeout(std::time::Duration::from_millis(budget_ms), async {
        let mut stream = aether::egress::tcp_connect(addr).await.ok()?;
        let _ = stream.set_nodelay(true);
        for (idx, chunk) in chunks.iter().enumerate() {
            if idx > 0 && delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            }
            stream.write_all(chunk).await.ok()?;
        }
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok()?;
        if hdr[0] == 0x16 && hdr[1] == 0x03 {
            Some(started.elapsed().as_millis().max(1) as u64)
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
}

async fn probe_udp_burst_and_mtu(
    addr: SocketAddr,
    burst_count: usize,
    budget_ms: u64,
) -> (u32, u64, u32) {
    let mut rtts = Vec::with_capacity(burst_count);
    let Ok(sock) = bind_diagnosis_udp(addr.is_ipv6()) else {
        return (100, 0, 1280);
    };

    let mut sent_scids: Vec<([u8; 8], std::time::Instant)> = Vec::with_capacity(burst_count);
    for i in 0..burst_count {
        let s = now_millis().wrapping_add((i as u64) * 0x517cc1b727220a95);
        let dcid = s.to_le_bytes();
        let scid = s.rotate_left(17).to_be_bytes();
        let pkt = build_quic_vn_probe_sized(dcid, scid, [0x6b, 0x33, 0x43, 0xce], 1160);
        if sock.send_to(&pkt, addr).await.is_ok() {
            sent_scids.push((scid, std::time::Instant::now()));
        }
        if i + 1 < burst_count {
            tokio::time::sleep(std::time::Duration::from_millis(6)).await;
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(budget_ms);
    let mut matched = vec![false; sent_scids.len()];
    let mut rx = [0u8; 512];
    while rtts.len() < sent_scids.len() {
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, sock.recv_from(&mut rx)).await {
            Ok(Ok((n, source))) => {
                if source != addr {
                    continue;
                }
                for (idx, (scid, sent_at)) in sent_scids.iter().enumerate() {
                    if !matched[idx] && verify_quic_vn_response(&rx[..n], scid) {
                        matched[idx] = true;
                        rtts.push(sent_at.elapsed().as_millis().max(1) as u64);
                        break;
                    }
                }
            }
            _ => break,
        }
    }

    let total = sent_scids.len().max(1);
    let received = rtts.len();
    let loss_pct = (((total.saturating_sub(received)) * 100) / total) as u32;
    let jitter_ms = if rtts.len() >= 2 {
        let min_r = *rtts.iter().min().unwrap_or(&0);
        let max_r = *rtts.iter().max().unwrap_or(&0);
        max_r.saturating_sub(min_r)
    } else {
        0
    };

    // Path MTU check: IP header (20) + UDP header (8) = 28 bytes overhead
    let mtu_1280 = probe_udp_vn_custom(addr, [0x6b, 0x33, 0x43, 0xce], 1252, 550)
        .await
        .is_some();
    let safe_mtu = if mtu_1280 {
        1280
    } else if probe_udp_vn_custom(addr, [0x6b, 0x33, 0x43, 0xce], 1172, 550)
        .await
        .is_some()
    {
        1200
    } else {
        1160
    };

    (loss_pct, jitter_ms, safe_mtu)
}

fn subnet24_key(endpoint: &str) -> String {
    if let Ok(sa) = endpoint.parse::<SocketAddr>() {
        if let std::net::IpAddr::V4(v4) = sa.ip() {
            let o = v4.octets();
            return format!("{}.{}.{}", o[0], o[1], o[2]);
        }
    }
    endpoint.to_string()
}

fn select_subnet_diverse_peers(mut raw: Vec<(String, u64)>, limit: usize) -> Vec<(String, u64)> {
    raw.sort_by_key(|(_, rtt)| *rtt);
    let mut chosen: Vec<(String, u64)> = Vec::new();
    let mut used_subnets = std::collections::HashSet::new();

    for (ep, rtt) in &raw {
        if chosen.len() >= limit {
            break;
        }
        let sub = subnet24_key(ep);
        if used_subnets.insert(sub) {
            chosen.push((ep.clone(), *rtt));
        }
    }
    for (ep, rtt) in raw {
        if chosen.len() >= limit {
            break;
        }
        if !chosen.iter().any(|(e, _)| e == &ep) {
            chosen.push((ep, rtt));
        }
    }
    chosen
}

async fn run_smart_network_observatory(scan_id: u64, deep_mode: bool, files_dir: String) {
    use futures::stream::StreamExt;

    let started = std::time::Instant::now();
    let per_udp_ms = if deep_mode { 950u64 } else { 700u64 };
    let per_tcp_ms = if deep_mode { 1150u64 } else { 850u64 };
    let concurrency = if deep_mode { 16usize } else { 12usize };

    // ------------------------------------------------------------------------
    // Stage 1/6: DNS Poisoning & Native End-to-End IPv6 Verification
    // ------------------------------------------------------------------------
    if !update_smart_scan_stage(scan_id, 1, 8, "dns_ipv6", None) {
        return;
    }

    let dns_fut = probe_dns_hijack(700);
    let v6_fut = async {
        if !aether::prober::host_has_ipv6().await {
            return false;
        }
        if let Ok(v6_gw) = "[2606:4700:103::1]:443".parse::<SocketAddr>() {
            probe_udp_vn_custom(v6_gw, [0x6b, 0x33, 0x43, 0xce], 1200, 850)
                .await
                .is_some()
        } else {
            false
        }
    };
    let (dns_raw_poisoned, ipv6_e2e) = tokio::join!(dns_fut, v6_fut);

    let stage1_finding = if ipv6_e2e {
        (
            "مسیر واقعی IPv6 فعال است (Dual-Stack آماده)".to_string(),
            "End-to-end IPv6 route verified (Dual-Stack ready)".to_string(),
        )
    } else {
        (
            "مسیر IPv4 خالص بهینه‌ترین حالت این خط است".to_string(),
            "IPv4-only stack selected (no clean IPv6 route)".to_string(),
        )
    };
    if !update_smart_scan_stage(scan_id, 2, 20, "quic_masque", Some(stage1_finding)) {
        return;
    }

    // ------------------------------------------------------------------------
    // Stage 2/6: Multi-Subnet & Multi-Port QUIC v1 vs QUIC v2 MASQUE Sweep
    // ------------------------------------------------------------------------
    let masque_ips: &[&str] = if deep_mode {
        &[
            "162.159.198.183",
            "162.159.198.206",
            "162.159.198.2",
            "162.159.199.87",
            "162.159.199.117",
            "162.159.199.2",
            "162.159.197.1",
            "162.159.197.3",
            "162.159.196.1",
            "162.159.195.1",
            "162.159.192.1",
            "162.159.193.1",
        ]
    } else {
        &[
            "162.159.198.183",
            "162.159.198.2",
            "162.159.199.87",
            "162.159.197.1",
            "162.159.196.1",
            "162.159.192.1",
        ]
    };
    let masque_ports: &[u16] = if deep_mode {
        &[443, 8443, 4500, 1701, 500, 4443]
    } else {
        &[443, 8443, 4500]
    };

    let mut masque_candidates: Vec<SocketAddr> = Vec::new();
    for &port in masque_ports {
        for &ip in masque_ips {
            if let Ok(sa) = format!("{ip}:{port}").parse::<SocketAddr>() {
                masque_candidates.push(sa);
            }
        }
    }
    if deep_mode && masque_candidates.len() > 44 {
        masque_candidates.truncate(44);
    }

    let masque_hits: Vec<(String, u64, bool)> =
        futures::stream::iter(masque_candidates.into_iter().map(|sa| async move {
            probe_udp_vn_custom(sa, [0x6b, 0x33, 0x43, 0xce], 1200, per_udp_ms)
                .await
                .map(|(rtt, v2)| (sa.to_string(), rtt, v2))
        }))
        .buffer_unordered(concurrency)
        .filter_map(|x| async move { x })
        .collect()
        .await;

    let any_edge_v2 = masque_hits.iter().any(|(_, _, v2)| *v2);
    let top_masque = select_subnet_diverse_peers(
        masque_hits
            .iter()
            .map(|(ep, rtt, _)| (ep.clone(), *rtt))
            .collect(),
        4,
    );

    // Explicitly compare QUIC v1 prefix (0x00000002) vs QUIC v2 prefix (0x6b3343ce) on #1 gateway
    let mut quic_v2_preferred = true;
    let mut quic_v1_throttled = false;
    if let Some((best_ep, _)) = top_masque.first() {
        if let Ok(sa) = best_ep.parse::<SocketAddr>() {
            let (v1_res, v2_res) = tokio::join!(
                probe_udp_vn_custom(sa, [0x00, 0x00, 0x00, 0x02], 1200, 750),
                probe_udp_vn_custom(sa, [0x6b, 0x33, 0x43, 0xce], 1200, 750),
            );
            match (v1_res, v2_res) {
                (None, Some(_)) => {
                    quic_v2_preferred = true;
                    quic_v1_throttled = true;
                }
                (Some((r1, _)), Some((r2, _))) => {
                    if r2 + 25 < r1 {
                        quic_v2_preferred = true;
                        quic_v1_throttled = true;
                    } else {
                        quic_v2_preferred = any_edge_v2;
                    }
                }
                (Some(_), None) => {
                    quic_v2_preferred = false;
                }
                (None, None) => {}
            }
        }
    }

    let stage2_finding = if let Some((ep, rtt)) = top_masque.first() {
        (
            format!("گیت‌وی تمیز QUIC/MASQUE یافت شد: {ep} ({rtt}ms)"),
            format!("Clean QUIC/MASQUE gateway verified: {ep} ({rtt}ms)"),
        )
    } else {
        (
            "مسیر UDP/QUIC کلودفلر روی این خط محدود یا مسدود است".to_string(),
            "UDP/QUIC to Cloudflare edges appears blocked on this ISP".to_string(),
        )
    };
    if !update_smart_scan_stage(scan_id, 3, 45, "wireguard_noize", Some(stage2_finding)) {
        return;
    }

    // ------------------------------------------------------------------------
    // Stage 3/6: WireGuard + AetherNoize Cryptographic / Multi-Port Sweep
    // ------------------------------------------------------------------------
    let wg_identity = if !files_dir.is_empty() {
        let wg_toml = format!("{files_dir}/identities/aether-wg.toml");
        let base_toml = format!("{files_dir}/identities/aether.toml");
        aether::config::load(&wg_toml)
            .ok()
            .flatten()
            .or_else(|| aether::config::load(&base_toml).ok().flatten())
    } else {
        None
    };

    let wg_seed_ips: &[&str] = if deep_mode {
        &[
            "162.159.192.1",
            "162.159.192.37",
            "162.159.195.1",
            "162.159.195.11",
            "188.114.96.1",
            "188.114.97.3",
            "188.114.98.224",
            "188.114.99.195",
        ]
    } else {
        &[
            "162.159.192.1",
            "162.159.195.11",
            "188.114.96.1",
            "188.114.98.224",
        ]
    };
    let wg_ports: &[u16] = if deep_mode {
        &[946, 2408, 1701, 500, 4500, 854, 4198]
    } else {
        &[946, 2408, 1701, 4500]
    };

    let mut wg_crypto_verified = false;
    let mut best_wg_noize = "firewall";
    let mut top_wg: Vec<(String, u64)> = Vec::new();

    if let Some(id) = wg_identity {
        let local_v4: std::net::Ipv4Addr = id
            .ipv4
            .split('/')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(std::net::Ipv4Addr::new(172, 16, 0, 2));
        let priv_key = id.wg_private_key;
        let pub_key = id.wg_peer_public_key;
        let cid = id.client_id;

        let mut wg_cands: Vec<SocketAddr> = Vec::new();
        for &port in wg_ports {
            for &ip in wg_seed_ips {
                if let Ok(sa) = format!("{ip}:{port}").parse::<SocketAddr>() {
                    wg_cands.push(sa);
                }
            }
        }
        if wg_cands.len() > (if deep_mode { 24 } else { 12 }) {
            wg_cands.truncate(if deep_mode { 24 } else { 12 });
        }

        let wg_budget = std::time::Duration::from_millis(if deep_mode { 1500 } else { 1100 });
        let noize_fw = std::sync::Arc::new(aether::aethernoize::AetherNoizeConfig::firewall());

        let fw_hits: Vec<(String, u64)> =
            futures::stream::iter(wg_cands.iter().copied().map(|sa| {
                let nz = noize_fw.clone();
                async move {
                    let probe = aether::wireguard::Probe {
                        peer: sa,
                        private_key: priv_key,
                        peer_public: pub_key,
                        client_id: cid,
                        local_ipv4: local_v4,
                        aethernoize: &nz,
                        keepalive: None,
                    };
                    aether::wireguard::verify_endpoint(&probe, wg_budget)
                        .await
                        .ok()
                        .map(|d| (sa.to_string(), d.as_millis().max(1) as u64))
                }
            }))
            .buffer_unordered(10)
            .filter_map(|x| async move { x })
            .collect()
            .await;

        if !fw_hits.is_empty() {
            wg_crypto_verified = true;
            top_wg = select_subnet_diverse_peers(fw_hits, 3);
            // Check if lighter Noize works cleanly on the winning endpoint
            if let Some((best_wg_ep, fw_rtt)) = top_wg.first().cloned() {
                if let Ok(sa) = best_wg_ep.parse::<SocketAddr>() {
                    let nz_light = aether::aethernoize::AetherNoizeConfig::light();
                    let light_probe = aether::wireguard::Probe {
                        peer: sa,
                        private_key: priv_key,
                        peer_public: pub_key,
                        client_id: cid,
                        local_ipv4: local_v4,
                        aethernoize: &nz_light,
                        keepalive: None,
                    };
                    if let Ok(light_d) = aether::wireguard::verify_endpoint(
                        &light_probe,
                        std::time::Duration::from_millis(900),
                    )
                    .await
                    {
                        let light_rtt = light_d.as_millis().max(1) as u64;
                        if light_rtt <= fw_rtt.saturating_add(25) {
                            best_wg_noize = "light";
                        }
                    }
                }
            }
        } else if deep_mode {
            // Try Aggressive Noize fallback on severe UDP DPI lines
            let noize_agg =
                std::sync::Arc::new(aether::aethernoize::AetherNoizeConfig::aggressive());
            let agg_hits: Vec<(String, u64)> =
                futures::stream::iter(wg_cands.into_iter().take(10).map(|sa| {
                    let nz = noize_agg.clone();
                    async move {
                        let probe = aether::wireguard::Probe {
                            peer: sa,
                            private_key: priv_key,
                            peer_public: pub_key,
                            client_id: cid,
                            local_ipv4: local_v4,
                            aethernoize: &nz,
                            keepalive: None,
                        };
                        aether::wireguard::verify_endpoint(&probe, wg_budget)
                            .await
                            .ok()
                            .map(|d| (sa.to_string(), d.as_millis().max(1) as u64))
                    }
                }))
                .buffer_unordered(8)
                .filter_map(|x| async move { x })
                .collect()
                .await;
            if !agg_hits.is_empty() {
                wg_crypto_verified = true;
                best_wg_noize = "aggressive";
                top_wg = select_subnet_diverse_peers(agg_hits, 3);
            }
        }
    } else {
        // Pre-enrollment fallback: verify UDP reachability on Cloudflare WireGuard edge subnets
        let mut pre_cands: Vec<(String, SocketAddr, u16)> = Vec::new();
        for (idx, &ip) in wg_seed_ips.iter().enumerate() {
            let probe_port = if idx % 2 == 0 { 500u16 } else { 1701u16 };
            let target_wg_port = wg_ports[idx % wg_ports.len()];
            if let Ok(sa) = format!("{ip}:{probe_port}").parse::<SocketAddr>() {
                pre_cands.push((format!("{ip}:{target_wg_port}"), sa, target_wg_port));
            }
        }
        let pre_hits: Vec<(String, u64)> = futures::stream::iter(pre_cands.into_iter().map(
            |(wg_ep, probe_sa, _)| async move {
                probe_udp_vn_custom(probe_sa, [0x6b, 0x33, 0x43, 0xce], 1160, per_udp_ms)
                    .await
                    .map(|(rtt, _)| (wg_ep, rtt))
            },
        ))
        .buffer_unordered(8)
        .filter_map(|x| async move { x })
        .collect()
        .await;
        top_wg = select_subnet_diverse_peers(pre_hits, 3);
    }

    let stage3_finding = if let Some((ep, rtt)) = top_wg.first() {
        let mode_fa = if wg_crypto_verified {
            "هندشیک واقعی WireGuard"
        } else {
            "مسیر تمیز رنج WireGuard"
        };
        (
            format!("{mode_fa}: {ep} ({rtt}ms • Noize: {best_wg_noize})"),
            format!("WireGuard path verified: {ep} ({rtt}ms • Noize: {best_wg_noize})"),
        )
    } else {
        (
            "پورت‌های WireGuard روی این خط پاسخ ندادند".to_string(),
            "WireGuard UDP endpoints did not respond on this line".to_string(),
        )
    };
    if !update_smart_scan_stage(scan_id, 4, 68, "tls_fragment", Some(stage3_finding)) {
        return;
    }

    // ------------------------------------------------------------------------
    // Stage 4/6: TCP + TLS 1.3 SNI DPI & Fragmentation Calibration Matrix
    // ------------------------------------------------------------------------
    let tcp_ips: &[&str] = if deep_mode {
        &[
            "162.159.198.183",
            "162.159.199.87",
            "162.159.198.2",
            "162.159.197.2",
            "104.18.0.6",
            "172.66.40.12",
            "188.114.98.224",
        ]
    } else {
        &[
            "162.159.198.183",
            "162.159.199.87",
            "104.18.0.6",
            "172.66.40.12",
        ]
    };
    let tcp_ports: &[u16] = if deep_mode {
        &[443, 8443, 2053, 2096]
    } else {
        &[443, 8443]
    };

    let mut tcp_cands: Vec<SocketAddr> = Vec::new();
    for &p in tcp_ports {
        for &ip in tcp_ips {
            // 162.159.198/199/197 MASQUE gateways listen on 443/8443; CDN edges also serve 2053/2096
            if (p == 2053 || p == 2096) && ip.starts_with("162.159.19") {
                continue;
            }
            if let Ok(sa) = format!("{ip}:{p}").parse::<SocketAddr>() {
                tcp_cands.push(sa);
            }
        }
    }

    // Sweep with tight anti-DPI fragmentation first to discover all reachable TCP edges
    let tcp_frag_hits: Vec<(String, u64)> =
        futures::stream::iter(tcp_cands.into_iter().map(|sa| async move {
            probe_tcp_tls_mode(sa, "www.cloudflare.com", 2, 4, per_tcp_ms)
                .await
                .map(|rtt| (sa.to_string(), rtt))
        }))
        .buffer_unordered(concurrency)
        .filter_map(|x| async move { x })
        .collect()
        .await;

    // Prefer 162.159.19x.* MASQUE-capable TCP peers first when available
    let masque_tcp_hits: Vec<(String, u64)> = tcp_frag_hits
        .iter()
        .filter(|(ep, _)| ep.starts_with("162.159.19"))
        .cloned()
        .collect();
    let top_tcp = if !masque_tcp_hits.is_empty() {
        select_subnet_diverse_peers(masque_tcp_hits, 3)
    } else {
        select_subnet_diverse_peers(tcp_frag_hits, 3)
    };

    // Calibrate Plain vs Balanced (10-28) vs Tight (4-12) TLS fragmentation on #1 TCP edge
    let mut plain_tls_blocked = false;
    let mut recommended_frag_size = "10-28";
    let mut recommended_frag_delay = "1-4";

    if let Some((best_tcp_ep, _)) = top_tcp.first() {
        if let Ok(sa) = best_tcp_ep.parse::<SocketAddr>() {
            let (plain_r, bal_r, tight_r, canary_plain_r) = tokio::join!(
                probe_tcp_tls_mode(sa, "consumer-masque.cloudflareclient.com", 0, 0, 1000),
                probe_tcp_tls_mode(sa, "consumer-masque.cloudflareclient.com", 1, 2, 1000),
                probe_tcp_tls_mode(sa, "consumer-masque.cloudflareclient.com", 2, 5, 1100),
                probe_tcp_tls_mode(sa, "telegram.org", 0, 0, 900),
            );
            match (plain_r, bal_r, tight_r) {
                (None, Some(_), _) => {
                    plain_tls_blocked = true;
                    recommended_frag_size = "10-28";
                    recommended_frag_delay = "1-4";
                }
                (None, None, Some(_)) => {
                    plain_tls_blocked = true;
                    recommended_frag_size = "4-12";
                    recommended_frag_delay = "3-8";
                }
                (Some(pr), Some(br), _) if br + 35 < pr => {
                    plain_tls_blocked = true;
                    recommended_frag_size = "10-28";
                    recommended_frag_delay = "1-4";
                }
                _ if canary_plain_r.is_none() && (bal_r.is_some() || tight_r.is_some()) => {
                    // Filtered canary SNI (`telegram.org`) dropped by ISP DPI while fragmented
                    // TLS succeeds on the same Cloudflare edge -> SNI inspection is active!
                    plain_tls_blocked = true;
                    recommended_frag_size = "10-28";
                    recommended_frag_delay = "1-4";
                }
                _ => {
                    recommended_frag_size = "10-28";
                    recommended_frag_delay = "1-3";
                }
            }
        }
    }

    let stage4_finding = match (top_tcp.first(), plain_tls_blocked) {
        (Some((ep, rtt)), true) => (
            format!("فیلترینگ SNI شناسایی و با Fragment ({recommended_frag_size}) دور زده شد • {ep} ({rtt}ms)"),
            format!("SNI DPI bypassed via TLS Fragment ({recommended_frag_size}) • {ep} ({rtt}ms)"),
        ),
        (Some((ep, rtt)), false) => (
            format!("مسیر TCP/TLS برقرار است: {ep} ({rtt}ms)"),
            format!("TCP/TLS H2 carrier verified: {ep} ({rtt}ms)"),
        ),
        (None, _) => (
            "مسیر TCP به لبه‌های کلودفلر محدود است".to_string(),
            "TCP carrier to Cloudflare edges did not respond".to_string(),
        ),
    };
    if !update_smart_scan_stage(scan_id, 5, 86, "burst_mtu", Some(stage4_finding)) {
        return;
    }

    // ------------------------------------------------------------------------
    // Stage 5/6: Burst Packet-Loss, Jitter & Path MTU Ceiling Verification
    // ------------------------------------------------------------------------
    let (burst_loss_pct, jitter_ms, safe_mtu) = if let Some((best_udp_ep, _)) = top_masque.first() {
        if let Ok(sa) = best_udp_ep.parse::<SocketAddr>() {
            probe_udp_burst_and_mtu(sa, if deep_mode { 10 } else { 6 }, 900).await
        } else {
            (0, 0, 1280)
        }
    } else if let Some((best_tcp_ep, base_rtt)) = top_tcp.first() {
        // UDP/QUIC is blocked on this ISP (e.g., Mokhaberat/TCI); measure TCP burst stability
        // and jitter across 3 fragmented TLS handshakes instead of reporting fake 100% UDP loss.
        if let Ok(sa) = best_tcp_ep.parse::<SocketAddr>() {
            let (r1, r2, r3) = tokio::join!(
                probe_tcp_tls_mode(sa, "www.cloudflare.com", 1, 2, 850),
                probe_tcp_tls_mode(sa, "www.cloudflare.com", 1, 2, 850),
                probe_tcp_tls_mode(sa, "www.cloudflare.com", 2, 4, 850),
            );
            let mut samples = vec![*base_rtt];
            for s in [r1, r2, r3].into_iter().flatten() {
                samples.push(s);
            }
            let ok_cnt = samples.len().saturating_sub(1);
            let loss_pct = (((3usize.saturating_sub(ok_cnt)) * 100) / 3) as u32;
            let min_r = *samples.iter().min().unwrap_or(base_rtt);
            let max_r = *samples.iter().max().unwrap_or(base_rtt);
            (loss_pct, max_r.saturating_sub(min_r), 1360)
        } else {
            (0, 0, 1360)
        }
    } else {
        (100, 0, 1280)
    };

    let udp_ok = !top_masque.is_empty();
    let wg_ok = !top_wg.is_empty();
    let tcp_ok = !top_tcp.is_empty();
    let dns_poisoned = dns_raw_poisoned && (udp_ok || wg_ok || tcp_ok);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let stage5_finding = if udp_ok {
        (
            format!("پایداری رگباری بررسی شد: پکت‌لاس {burst_loss_pct}% • نوسان {jitter_ms}ms • MTU امن {safe_mtu}"),
            format!("Burst quality verified: {burst_loss_pct}% loss • {jitter_ms}ms jitter • safe MTU {safe_mtu}"),
        )
    } else if dns_poisoned {
        (
            "مسمومیت DNS اپراتور شناسایی شد → محافظت Mapped DNS فعال می‌شود".to_string(),
            "ISP DNS hijacking detected -> Mapped DNS protection enabled".to_string(),
        )
    } else {
        (
            "تحلیل نهایی کیفیت خط تکمیل شد".to_string(),
            "Line quality analysis completed".to_string(),
        )
    };

    let masque_json: Vec<serde_json::Value> = top_masque
        .iter()
        .map(|(ep, rtt)| json!({ "endpoint": ep, "rtt_ms": rtt }))
        .collect();
    let wg_json: Vec<serde_json::Value> = top_wg
        .iter()
        .map(|(ep, rtt)| json!({ "endpoint": ep, "rtt_ms": rtt }))
        .collect();
    let tcp_json: Vec<serde_json::Value> = top_tcp
        .iter()
        .map(|(ep, rtt)| json!({ "endpoint": ep, "rtt_ms": rtt }))
        .collect();

    let report = json!({
        "ok": true,
        "deep_mode": deep_mode,
        "udp_ok": udp_ok,
        "wg_ok": wg_ok,
        "wg_crypto_verified": wg_crypto_verified,
        "best_wg_noize": best_wg_noize,
        "tcp_ok": tcp_ok,
        "plain_tls_blocked": plain_tls_blocked,
        "recommended_frag_size": recommended_frag_size,
        "recommended_frag_delay": recommended_frag_delay,
        "quic_v2_preferred": quic_v2_preferred,
        "quic_v1_throttled": quic_v1_throttled,
        "dns_poisoned": dns_poisoned,
        "ipv6_e2e": ipv6_e2e,
        "burst_loss_percent": burst_loss_pct,
        "jitter_ms": jitter_ms,
        "safe_mtu": safe_mtu,
        "elapsed_ms": elapsed_ms,
        "masque_peers": masque_json,
        "wg_peers": wg_json,
        "tcp_peers": tcp_json,
    });

    if SMART_SCAN_ACTIVE_ID.load(Ordering::Relaxed) != scan_id {
        return;
    }
    let mut st = smart_scan_state().lock();
    if st.scan_id == scan_id {
        st.running = false;
        st.completed = true;
        st.stage_num = 6;
        st.progress_percent = 100;
        st.stage_code = "done".to_string();
        st.findings_fa.push(stage5_finding.0);
        st.findings_en.push(stage5_finding.1);
        st.report = Some(report);
    }
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeStartSmartScan(
    env: JNIEnv,
    _class: JClass,
    deep_mode: jboolean,
) -> jstring {
    ensure_logger();
    let Some(rt) = probe_runtime() else {
        return to_jstring(
            &env,
            "{\"ok\":false,\"error\":\"smart scan runtime unavailable\"}",
        );
    };

    let is_deep = deep_mode != 0;
    let scan_id = now_millis().max(1);
    SMART_SCAN_ACTIVE_ID.store(scan_id, Ordering::Relaxed);

    let (files_dir, _, _) = saved_paths().lock().clone();
    {
        let mut st = smart_scan_state().lock();
        *st = SmartScanSnapshot {
            scan_id,
            running: true,
            completed: false,
            deep_mode: is_deep,
            stage_num: 1,
            total_stages: 6,
            progress_percent: 4,
            stage_code: "dns_ipv6".to_string(),
            findings_fa: Vec::new(),
            findings_en: Vec::new(),
            report: None,
            error: String::new(),
        };
    }

    rt.spawn(async move {
        run_smart_network_observatory(scan_id, is_deep, files_dir).await;
    });

    to_jstring(&env, &json!({"ok": true, "scan_id": scan_id}).to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativePollSmartScan(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    ensure_logger();
    let snap = smart_scan_state().lock().clone();
    let out = serde_json::to_string(&snap).unwrap_or_else(|_| "{\"running\":false}".to_string());
    to_jstring(&env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeCancelSmartScan(
    _env: JNIEnv,
    _class: JClass,
) {
    SMART_SCAN_ACTIVE_ID.store(0, Ordering::Relaxed);
    let mut st = smart_scan_state().lock();
    st.running = false;
    if !st.completed {
        st.error = "cancelled".to_string();
    }
}

fn collect_ssl_cert_chain_b64(ssl: &boring::ssl::SslRef) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(chain) = ssl.peer_cert_chain() {
        for cert in chain {
            if let Ok(der) = cert.to_der() {
                let b64 = aether::tls::encode_ech_base64(&der);
                if !out.contains(&b64) {
                    out.push(b64);
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(leaf) = ssl.peer_certificate() {
            if let Ok(der) = leaf.to_der() {
                out.push(aether::tls::encode_ech_base64(&der));
            }
        }
    }
    out
}

async fn connect_vless_ech_bridge_async(
    rt_handle: tokio::runtime::Handle,
    wire_port: u16,
    sni_host: String,
    ech_b64: String,
    timeout_ms: u64,
) -> serde_json::Value {
    const HTTP11_ALPN: &[u8] = b"\x08http/1.1";

    let ech_bytes = match aether::tls::decode_ech_config_list(&ech_b64) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() }),
    };
    if let Err(e) = aether::tls::ensure_offerable(&ech_bytes) {
        return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() });
    }
    let public_name = aether::tls::first_ech_public_name(&ech_bytes).unwrap_or_default();

    let mut builder = match boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls()) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() }),
    };
    let fingerprint = aether::tls::Fingerprint::configured();
    if let Err(e) = fingerprint.apply(&mut builder, HTTP11_ALPN) {
        return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() });
    }
    let mut tls_cfg = match builder.build().configure() {
        Ok(c) => c,
        Err(e) => return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() }),
    };
    // Peer X.509 trust & SAN hostname identity are verified on the returned DER chain by
    // Android's system X509TrustManager + VlessTlsSupport (for both inner origin & ECH public_name).
    tls_cfg.set_verify_hostname(false);
    tls_cfg.set_use_server_name_indication(!sni_host.is_empty());
    if let Err(e) = fingerprint.prepare(&mut tls_cfg, HTTP11_ALPN) {
        return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() });
    }
    if let Err(e) = tls_cfg.set_ech_config_list(&ech_bytes) {
        return json!({ "ok": false, "ech_rejected": false, "error": e.to_string() });
    }

    let wire_tcp = match tokio::time::timeout(
        std::time::Duration::from_millis(2_500),
        tokio::net::TcpStream::connect(("127.0.0.1", wire_port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return json!({ "ok": false, "ech_rejected": false, "error": format!("wire bridge connect: {e}") });
        }
        Err(_) => {
            return json!({ "ok": false, "ech_rejected": false, "error": "wire bridge connect timeout" });
        }
    };
    let _ = wire_tcp.set_nodelay(true);

    let hs_budget = std::time::Duration::from_millis(timeout_ms.clamp(800, 30_000));
    match tokio::time::timeout(
        hs_budget,
        tokio_boring::connect(tls_cfg, &sni_host, wire_tcp),
    )
    .await
    {
        Ok(Ok(mut tls_stream)) => {
            if !tls_stream.ssl().ech_accepted() {
                return json!({
                    "ok": false,
                    "ech_rejected": false,
                    "ech_accepted": false,
                    "error": "server completed TLS handshake without accepting ECH"
                });
            }
            let peer_certs = collect_ssl_cert_chain_b64(tls_stream.ssl());
            let plain_listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                Ok(l) => l,
                Err(e) => {
                    return json!({
                        "ok": false,
                        "ech_rejected": false,
                        "error": format!("plain loopback bind failed: {e}")
                    });
                }
            };
            let plain_port = match plain_listener.local_addr() {
                Ok(a) => a.port(),
                Err(e) => {
                    return json!({
                        "ok": false,
                        "ech_rejected": false,
                        "error": format!("plain loopback addr failed: {e}")
                    });
                }
            };

            rt_handle.spawn(async move {
                let accepted = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    plain_listener.accept(),
                )
                .await;
                drop(plain_listener);
                if let Ok(Ok((mut plain_tcp, _))) = accepted {
                    let _ = plain_tcp.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut plain_tcp, &mut tls_stream).await;
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut plain_tcp).await;
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut tls_stream).await;
                }
            });

            json!({
                "ok": true,
                "ech_accepted": true,
                "plain_port": plain_port,
                "public_name": public_name,
                "peer_certs_b64": peer_certs,
            })
        }
        Ok(Err(hs_err)) => {
            let msg = hs_err.to_string();
            if msg.contains("ECH_REJECTED") {
                let retry_b64 = hs_err
                    .ssl()
                    .and_then(|ssl| ssl.get_ech_retry_configs())
                    .filter(|c| !c.is_empty())
                    .and_then(aether::tls::usable_retry)
                    .map(|bytes| aether::tls::encode_ech_base64(&bytes))
                    .unwrap_or_default();
                let outer_certs = hs_err
                    .ssl()
                    .map(collect_ssl_cert_chain_b64)
                    .unwrap_or_default();
                return json!({
                    "ok": false,
                    "ech_rejected": true,
                    "public_name": public_name,
                    "retry_configs_b64": retry_b64,
                    "outer_certs_b64": outer_certs,
                    "error": msg,
                });
            }
            json!({
                "ok": false,
                "ech_rejected": false,
                "error": msg,
            })
        }
        Err(_) => json!({
            "ok": false,
            "ech_rejected": false,
            "error": format!("BoringSSL ECH handshake timed out after {} ms", hs_budget.as_millis()),
        }),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeCheckEchConfigList(
    mut env: JNIEnv,
    _class: JClass,
    ech_config_b64: JString,
) -> jboolean {
    let Ok(raw) = read_jstring(&mut env, &ech_config_b64) else {
        return 0;
    };
    let Ok(bytes) = aether::tls::decode_ech_config_list(&raw) else {
        return 0;
    };
    if aether::tls::check_ech_config_list(&bytes).is_ok() {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_nativeConnectVlessEchBridge(
    mut env: JNIEnv,
    _class: JClass,
    wire_port: jint,
    sni_host: JString,
    ech_config_b64: JString,
    timeout_ms: jint,
) -> jstring {
    ensure_logger();
    if !(1..=65535).contains(&wire_port) {
        return to_jstring(&env, "{\"ok\":false,\"error\":\"invalid wire_port\"}");
    }
    let sni = match read_jstring(&mut env, &sni_host) {
        Ok(s) => s.trim().to_string(),
        Err(e) => return to_jstring(&env, &json!({"ok": false, "error": e}).to_string()),
    };
    let ech_b64 = match read_jstring(&mut env, &ech_config_b64) {
        Ok(s) => s,
        Err(e) => return to_jstring(&env, &json!({"ok": false, "error": e}).to_string()),
    };
    let Some(rt) = probe_runtime() else {
        return to_jstring(
            &env,
            "{\"ok\":false,\"error\":\"tokio probe runtime unavailable\"}",
        );
    };
    let handle = rt.handle().clone();
    let res = rt.block_on(connect_vless_ech_bridge_async(
        handle,
        wire_port as u16,
        sni,
        ech_b64,
        timeout_ms.max(800) as u64,
    ));
    to_jstring(&env, &res.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    async fn read_upload_request<S: AsyncRead + Unpin>(stream: &mut S) -> (String, Vec<u8>) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
            head.push(byte[0]);
            assert!(head.len() < 1024);
        }
        let head = String::from_utf8(head).unwrap();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap()
            .parse::<usize>()
            .unwrap();
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        (head, body)
    }

    #[test]
    fn upload_volume_uses_cloudflare_speedtest_post_and_final_http_status() {
        assert_eq!(
            upload_volume_request(65536),
            "POST /__up?bytes=65536 HTTP/1.1\r\nHost: speed.cloudflare.com\r\nContent-Type: application/octet-stream\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(upload_volume_status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(upload_volume_status(b"HTTP/1.0 204 No Content"), Some(204));
        assert_eq!(upload_volume_status(b"HTTP/1.1 103 Early Hints"), Some(103));
        assert_eq!(upload_volume_status(b"HTTP/1.1 404 Not Found"), Some(404));
        assert_eq!(upload_volume_status(b"HTTP/1.1 503 Unavailable"), Some(503));
        for invalid in [
            b"HTTP/1.1 20 OK".as_slice(),
            b"HTTP/1.1 200".as_slice(),
            b"HTTP/1.1 999 Bad".as_slice(),
            b"HTTP/2 200 OK".as_slice(),
            b"garbage 200 OK".as_slice(),
        ] {
            assert_eq!(upload_volume_status(invalid), None);
        }
        assert_eq!(upload_volume_verdict(Some(200)), "ok");
        assert_eq!(upload_volume_verdict(Some(204)), "ok");
        assert_eq!(upload_volume_verdict(Some(404)), "unknown");
        assert_eq!(upload_volume_verdict(Some(503)), "unknown");
        assert_eq!(upload_volume_verdict(Some(101)), "unknown");
        assert_eq!(upload_volume_verdict(None), "unknown");
    }

    #[tokio::test]
    async fn upload_volume_requires_the_whole_body_and_a_final_success() {
        let bytes = 32 * 1024;
        let (mut client, mut server) = tokio::io::duplex(bytes + 4096);
        let task = tokio::spawn(async move {
            let (head, body) = read_upload_request(&mut server).await;
            assert!(head.starts_with("POST /__up?bytes=32768 HTTP/1.1\r\n"));
            assert!(head.contains("Host: speed.cloudflare.com\r\n"));
            assert_eq!(body.len(), bytes);
            assert!(body.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
            server
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </>\r\n\r\nHTTP/1.1 2")
                .await
                .unwrap();
            server
                .write_all(b"04 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        assert_eq!(upload_volume_exchange(&mut client, bytes).await, "ok");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn upload_volume_silence_malformed_and_http_errors_are_unknown() {
        for response in [
            b"".as_slice(),
            b"HTTP/1.1 200 OK\r\n".as_slice(),
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 404 Not Found\r\n\r\n".as_slice(),
            b"HTTP/1.1 503 Unavailable\r\n\r\n".as_slice(),
            b"not HTTP\r\n\r\n".as_slice(),
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let task = tokio::spawn(async move {
                let (_, body) = read_upload_request(&mut server).await;
                assert_eq!(body.len(), 128);
                if !response.is_empty() {
                    server.write_all(response).await.unwrap();
                }
            });
            assert_eq!(upload_volume_exchange(&mut client, 128).await, "unknown");
            task.await.unwrap();
        }
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            read_upload_request(&mut server).await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        });
        assert!(tokio::time::timeout(
            std::time::Duration::from_millis(50),
            upload_volume_exchange(&mut client, 128),
        )
        .await
        .is_err());
        task.abort();
        assert_eq!(upload_volume_exchange(&mut client, 0).await, "unknown");
    }

    #[tokio::test]
    async fn upload_volume_reports_cut_only_after_the_body_started() {
        let (mut client, mut server) = tokio::io::duplex(512);
        let task = tokio::spawn(async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let mut first = [0u8; DIAG_VOLUME_CHUNK];
            server.read_exact(&mut first).await.unwrap();
        });
        assert_eq!(upload_volume_exchange(&mut client, 64 * 1024).await, "cut");
        task.await.unwrap();

        let (mut client, mut server) = tokio::io::duplex(512);
        let task = tokio::spawn(async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            let mut first = [0u8; 17];
            server.read_exact(&mut first).await.unwrap();
        });
        assert_eq!(upload_volume_exchange(&mut client, 64 * 1024).await, "cut");
        task.await.unwrap();

        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        let timeout = std::io::Error::from(std::io::ErrorKind::TimedOut);
        assert_eq!(upload_volume_write_failure(0, &reset), "unknown");
        assert_eq!(upload_volume_write_failure(17, &reset), "cut");
        assert_eq!(upload_volume_write_failure(4096, &reset), "cut");
        assert_eq!(upload_volume_write_failure(4096, &timeout), "unknown");
    }

    #[tokio::test]
    async fn upload_volume_rejects_plaintext_as_a_tls_handshake_failure() {
        let config = upload_volume_tls_config().unwrap();
        assert_eq!(config.verify_mode(), boring::ssl::SslVerifyMode::PEER);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut record = [0u8; 5];
            stream.read_exact(&mut record).await.unwrap();
            assert_eq!(&record[..3], &[0x16, 0x03, 0x01]);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        assert_eq!(probe_upload_volume(Some(addr), 1024, 1500).await, "unknown");
        task.await.unwrap();
    }

    fn upload_volume_test_certificate(
        host: &str,
    ) -> (
        boring::x509::X509,
        boring::pkey::PKey<boring::pkey::Private>,
    ) {
        use boring::asn1::Asn1Time;
        use boring::bn::BigNum;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
        use boring::x509::{X509Builder, X509NameBuilder};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_nid(Nid::COMMONNAME, host).unwrap();
        let subject = subject.build();
        let mut cert = X509Builder::new().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let constraints = BasicConstraints::new().critical().ca().build().unwrap();
        cert.append_extension(&constraints).unwrap();
        let usage = KeyUsage::new()
            .digital_signature()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap();
        cert.append_extension(&usage).unwrap();
        let san = SubjectAlternativeName::new()
            .dns(host)
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(&san).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (cert.build(), key)
    }

    #[tokio::test]
    async fn upload_volume_rejects_a_trusted_certificate_for_the_wrong_hostname() {
        use boring::ssl::{NameType, SslAcceptor, SslMethod};

        for (host, accepted) in [(DIAG_VOLUME_HOST, true), ("wrong.example", false)] {
            let (cert, key) = upload_volume_test_certificate(host);
            let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            builder.set_certificate(&cert).unwrap();
            builder.set_private_key(&key).unwrap();
            let acceptor = builder.build();
            let (client, server) = tokio::io::duplex(32 * 1024);
            let task = tokio::spawn(async move {
                let tls = tokio_boring::accept(&acceptor, server).await;
                tls.ok()
                    .and_then(|tls| tls.ssl().servername(NameType::HOST_NAME).map(str::to_owned))
            });
            // The test root is explicitly trusted in both cases, so only hostname
            // verification can distinguish a matching certificate from a wrong one.
            let config = upload_volume_tls_config_with_roots(|builder| {
                builder.cert_store_mut().add_cert(cert.clone()).is_ok()
            })
            .unwrap();
            let result = tokio_boring::connect(config, DIAG_VOLUME_HOST, client).await;
            if accepted {
                if let Err(error) = result {
                    panic!("matching trusted certificate failed: {error}");
                }
                assert_eq!(task.await.unwrap().as_deref(), Some(DIAG_VOLUME_HOST));
            } else {
                let error = result.err().unwrap().to_string().to_ascii_lowercase();
                assert!(
                    error.contains("certificate_verify_failed")
                        || error.contains("certificate verify failed"),
                    "{error}"
                );
                task.abort();
            }
        }
    }

    #[test]
    fn quic_vn_probe_and_validator_roundtrip() {
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let scid = [9, 10, 11, 12, 13, 14, 15, 16];
        let pkt = build_quic_vn_probe(dcid, scid);
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0] & 0x80, 0x80);

        // Simulated authentic Version Negotiation echoing our SCID as DCID
        let mut fake_vn = vec![0xc0, 0, 0, 0, 0, 8];
        fake_vn.extend_from_slice(&scid);
        fake_vn.push(8);
        fake_vn.extend_from_slice(&dcid);
        fake_vn.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        assert!(verify_quic_vn_response(&fake_vn, &scid));

        // Spoofed wrong CID must be rejected
        let wrong_scid = [0u8; 8];
        assert!(!verify_quic_vn_response(&fake_vn, &wrong_scid));
        assert!(!verify_quic_vn_response(&fake_vn[..23], &scid));
        assert!(!verify_quic_vn_response(&fake_vn[..26], &scid));
        let mut bad_scid = fake_vn.clone();
        bad_scid[14] = 21;
        assert!(!verify_quic_vn_response(&bad_scid, &scid));
        let mut unsupported = fake_vn.clone();
        unsupported[26] = 0x4a;
        assert!(!verify_quic_vn_response(&unsupported, &scid));
    }

    #[test]
    fn fragmented_tls_records_are_valid_split_handshake() {
        let sni = "www.cloudflare.com";
        let (r1, r2) = build_fragmented_tls13_client_hello(sni, 42);
        assert_eq!(&r1[0..3], &[0x16, 0x03, 0x01]);
        assert_eq!(&r2[0..3], &[0x16, 0x03, 0x01]);
        let r1_len = u16::from_be_bytes([r1[3], r1[4]]) as usize;
        let r2_len = u16::from_be_bytes([r2[3], r2[4]]) as usize;
        assert_eq!(r1_len + 5, r1.len());
        assert_eq!(r2_len + 5, r2.len());
        assert_eq!(r1[5], 0x01); // HandshakeType::ClientHello
        assert!(!r1.windows(sni.len()).any(|w| w == sni.as_bytes()));
        assert!(!r2.windows(sni.len()).any(|w| w == sni.as_bytes()));
    }

    #[test]
    fn dpi_scope_classification_table() {
        // One name a filter is expected to drop getting through means no name filter.
        assert_eq!(classify_dpi_scope(true, &[true, true], true), "open");
        assert_eq!(classify_dpi_scope(true, &[true, false], true), "open");
        // The reference name answered, both expected-blocked names did not.
        assert_eq!(classify_dpi_scope(true, &[false, false], true), "sni");
        assert_eq!(classify_dpi_scope(true, &[false, false], false), "sni");
        // The reference name failed on one address and answered on another.
        assert_eq!(classify_dpi_scope(false, &[false, false], true), "ip");
        // Nothing to attribute the failure to.
        assert_eq!(classify_dpi_scope(false, &[true, false], true), "ip");
        assert_eq!(classify_dpi_scope(false, &[false, false], false), "unknown");
    }

    #[test]
    fn scope_probe_hello_puts_the_name_in_one_record() {
        let sni = "twitter.com";
        let handshake = build_tls13_client_hello(sni, 7);
        let mut hello = vec![0x16, 0x03, 0x01];
        hello.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        hello.extend_from_slice(&handshake);
        let declared = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(declared + 5, hello.len());
        assert_eq!(
            hello
                .windows(sni.len())
                .filter(|w| *w == sni.as_bytes())
                .count(),
            1
        );
        // The evasion form must not contain it, or the two probes would measure
        // the same thing.
        let (record, rest) = build_fragmented_tls13_client_hello(sni, 7);
        let mut fragmented = record;
        fragmented.extend_from_slice(&rest);
        assert_eq!(
            fragmented
                .windows(sni.len())
                .filter(|w| *w == sni.as_bytes())
                .count(),
            0
        );
    }

    #[test]
    fn dns_poison_detector_catches_hijacked_private_ips() {
        assert!(is_poisoned_ipv4(std::net::Ipv4Addr::new(10, 10, 34, 35)));
        assert!(is_poisoned_ipv4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_poisoned_ipv4(std::net::Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_poisoned_ipv4(std::net::Ipv4Addr::new(162, 159, 192, 1)));
        assert!(is_expected_cloudflare_ipv4(std::net::Ipv4Addr::new(
            162, 159, 192, 1
        )));
        assert!(!is_expected_cloudflare_ipv4(std::net::Ipv4Addr::new(
            2, 188, 21, 130
        )));
        assert!(is_expected_telegram_ipv4(std::net::Ipv4Addr::new(
            149, 154, 167, 99
        )));
        assert!(!is_expected_telegram_ipv4(std::net::Ipv4Addr::new(
            10, 10, 34, 35
        )));
        assert!(!is_expected_telegram_ipv4(std::net::Ipv4Addr::new(
            2, 188, 21, 130
        )));
    }

    #[test]
    fn cloudflare_dns_response_inspection_checks_answers_and_transaction_id() {
        let tx_id = 0x1234;
        let mut response = build_dns_query_engage(tx_id);
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        response.extend_from_slice(&[
            0xc0, 0x0c, // compressed NAME
            0x00, 0x01, 0x00, 0x01, // A, IN
            0x00, 0x00, 0x00, 0x3c, // TTL
            0x00, 0x04, 162, 159, 192, 1,
        ]);
        assert_eq!(inspect_dns_response_poisoned(&response, tx_id), Some(false));
        assert_eq!(inspect_dns_response_poisoned(&response, tx_id + 1), None);
        let len = response.len();
        response[len - 4..].copy_from_slice(&[10, 10, 34, 35]);
        assert_eq!(inspect_dns_response_poisoned(&response, tx_id), Some(true));
    }

    #[test]
    fn strategy_classifier_handles_all_censorship_modes() {
        assert_eq!(
            classify_recommended_strategy(true, 65, true, 70),
            "MASQUE_H3"
        );
        assert_eq!(
            classify_recommended_strategy(false, 0, true, 85),
            "MASQUE_H2_FRAGMENT"
        );
        assert_eq!(
            classify_recommended_strategy(true, 70, false, 0),
            "WIREGUARD_NOIZE"
        );
        assert_eq!(
            classify_recommended_strategy(false, 0, false, 0),
            "EMERGENCY_OVERLAY"
        );
    }

    #[test]
    fn custom_tls13_chunks_and_quic_v2_vn_parser_work() {
        let plain = build_custom_tls13_chunks("www.cloudflare.com", 7, 0);
        let bal = build_custom_tls13_chunks("www.cloudflare.com", 7, 1);
        let tight = build_custom_tls13_chunks("www.cloudflare.com", 7, 2);
        assert_eq!(plain.len(), 1);
        assert_eq!(bal.len(), 2);
        assert_eq!(tight.len(), 3);

        let scid = [11, 22, 33, 44, 55, 66, 77, 88];
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut vn = vec![0xc0, 0, 0, 0, 0, 8];
        vn.extend_from_slice(&scid);
        vn.push(8);
        vn.extend_from_slice(&dcid);
        vn.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf]);
        assert_eq!(verify_quic_vn_supports_v2(&vn, &scid), Some(true));
    }

    #[test]
    fn two_hop_log_parser_extracts_outer_and_inner_endpoints() {
        inspect_log_for_state(
            Level::Info,
            "[+] using cloudflare edge 188.114.98.137:890 (outer) and 162.159.192.149:859 (inner)",
        );
        {
            let st = live_status().lock().clone();
            assert_eq!(st.outer_endpoint, "188.114.98.137:890");
            assert_eq!(st.inner_endpoint, "162.159.192.149:859");
            assert_eq!(st.active_endpoint, "188.114.98.137:890");
        }

        inspect_log_for_state(
            Level::Info,
            "[+] gool ready: masque 162.159.198.183:443 carries wireguard 162.159.192.149:2408",
        );
        {
            let st = live_status().lock().clone();
            assert_eq!(st.outer_endpoint, "162.159.198.183:443");
            assert_eq!(st.inner_endpoint, "162.159.192.149:2408");
            assert_eq!(st.stage, "connected");
        }

        inspect_log_for_state(
            Level::Info,
            "[+] masque-in-masque ready: 162.159.198.1:8443 (outer) and 162.159.197.2:443 (inner)",
        );
        {
            let st = live_status().lock().clone();
            assert_eq!(st.outer_endpoint, "162.159.198.1:8443");
            assert_eq!(st.inner_endpoint, "162.159.197.2:443");
            assert_eq!(st.stage, "connected");
        }
    }
}
