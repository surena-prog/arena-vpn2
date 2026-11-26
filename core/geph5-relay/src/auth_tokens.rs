use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use blind_rsa_signatures as brs;
use futures_concurrency::future::Race;
use geph5_broker_protocol::puzzle::{solve_puzzle, verify_puzzle_solution};
use geph5_broker_protocol::{AccountLevel, AuthError, BrokerClient, Credential, GenericError};
use mizaru2::{ClientToken, SingleUnblindedSignature, UnblindedSignature};
use stdcode::StdcodeSerializeExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::broker_front::BrokerKeys;
use crate::events::{RelayEvent, emit_event, emit_stage, log_info, log_warn};
use crate::state_store::{PendingMelPow, StateStore};

#[derive(Clone)]
pub struct AuthManager {
    broker: Arc<BrokerClient>,
    keys: BrokerKeys,
    store: StateStore,
    explicit_secret: Option<String>,
    /// Singleflight guard ensuring concurrent session workers never solve `MelPoW`
    /// or register/authenticate duplicate secrets in parallel (`BUG-2026-022`).
    secret_lock: Arc<AsyncMutex<()>>,
    /// Singleflight guard ensuring concurrent callers never double-mint Mizaru2
    /// epoch connect tokens (respecting broker's <=20/day per-account limit).
    token_lock: Arc<AsyncMutex<()>>,
    bw_notify: Arc<Notify>,
    bw_refiller_started: Arc<AtomicBool>,
}

impl AuthManager {
    pub fn new(
        broker: Arc<BrokerClient>,
        keys: BrokerKeys,
        store: StateStore,
        explicit_secret: Option<String>,
    ) -> Self {
        Self {
            broker,
            keys,
            store,
            explicit_secret,
            secret_lock: Arc::new(AsyncMutex::new(())),
            token_lock: Arc::new(AsyncMutex::new(())),
            bw_notify: Arc::new(Notify::new()),
            bw_refiller_started: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn ensure_bw_refiller_started(&self) {
        if !self.bw_refiller_started.swap(true, Ordering::AcqRel) {
            let mgr = self.clone();
            geph5_rt::spawn(async move {
                let _ = mgr.run_bw_token_refiller().await;
            })
            .detach();
        }
    }

    /// Pre-warms and persists the account secret (`free_secret` via `MelPoW` if needed),
    /// `auth_token`, and today's + tomorrow's blind `Mizaru2` connect tokens so the very
    /// next tunnel connect completes authentication in `0 ms`.
    pub async fn prewarm_account(&self) -> anyhow::Result<AccountLevel> {
        let (secret, _) = self.resolve_secret_and_auth_token().await?;
        let epoch = mizaru2::current_epoch();
        let (level, _, _) = self.obtain_connect_token_for_epoch(&secret, epoch).await?;
        let _ = self
            .obtain_connect_token_for_epoch(&secret, epoch + 1)
            .await;
        Ok(level)
    }

    /// Resolves an authenticated `(secret, auth_token)`. If no explicit `--secret` was
    /// provided and no cached `free_secret` exists (or a stale cached `free_secret` was
    /// retired), solves a `MelPoW` puzzle automatically with zero user interaction.
    pub async fn resolve_secret_and_auth_token(&self) -> anyhow::Result<(String, String)> {
        let _guard = self.secret_lock.lock().await;

        if let Some(secret) = &self.explicit_secret {
            if let Some(cached_tok) = self.store.auth_token(secret) {
                return Ok((secret.clone(), cached_tok));
            }
            emit_stage("broker_auth", "Authenticating account secret");
            let tok = self
                .broker
                .get_auth_token(Credential::Secret(secret.clone()))
                .await
                .context("broker transport failed during get_auth_token")?
                .map_err(|e| anyhow::anyhow!("account secret authentication failed: {e}"))?;
            self.store.set_auth_token(secret, tok.clone())?;
            return Ok((secret.clone(), tok));
        }

        if let Some(free_secret) = self.store.free_secret() {
            if let Some(cached_tok) = self.store.auth_token(&free_secret) {
                return Ok((free_secret, cached_tok));
            }
            emit_stage("broker_auth", "Authenticating cached free account");
            match self
                .broker
                .get_auth_token(Credential::Secret(free_secret.clone()))
                .await
                .context("broker transport failed during get_auth_token")?
            {
                Ok(tok) => {
                    self.store.set_auth_token(&free_secret, tok.clone())?;
                    return Ok((free_secret, tok));
                }
                Err(AuthError::Forbidden) => {
                    log_warn("cached free_secret rejected by broker; minting fresh MelPoW account");
                }
                Err(other) => return Err(anyhow::anyhow!("free account auth error: {other}")),
            }
        }

        let fresh_secret = self.mint_melpow_free_secret().await?;
        emit_stage("broker_auth", "Exchanging MelPoW secret for auth token");
        let tok = self
            .broker
            .get_auth_token(Credential::Secret(fresh_secret.clone()))
            .await
            .context("broker transport failed during get_auth_token")?
            .map_err(|e| anyhow::anyhow!("fresh MelPoW secret rejected: {e}"))?;
        self.store.set_auth_token(&fresh_secret, tok.clone())?;
        Ok((fresh_secret, tok))
    }

    async fn mint_melpow_free_secret(&self) -> anyhow::Result<String> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Check if we already solved a MelPoW puzzle within the last 10 minutes whose
        // `register_user_secret` RPC was interrupted by ISP NAT/DPI timeout or process restart.
        if let Some(pending) = self.store.pending_melpow(now_unix, 600) {
            if verify_puzzle_solution(&pending.puzzle, pending.difficulty, &pending.solution).is_ok() {
                log_info(format!(
                    "resuming cached solved MelPoW puzzle (difficulty={}) without re-computing",
                    pending.difficulty
                ));
                emit_stage("pow", "Registering pre-solved MelPoW puzzle");
                emit_event(&RelayEvent::Pow {
                    difficulty: pending.difficulty,
                    progress: 1.0,
                    elapsed_ms: 0,
                });
                match self
                    .register_solved_melpow_with_retries(
                        &pending.puzzle,
                        pending.difficulty,
                        &pending.solution,
                        Instant::now(),
                    )
                    .await
                {
                    Ok(Ok(new_secret)) => {
                        self.store.set_free_secret(new_secret.clone())?;
                        log_info(
                            "minted and saved permanent anonymous Geph5 account from cached MelPoW",
                        );
                        return Ok(new_secret);
                    }
                    Ok(Err(rejected_err)) => {
                        log_warn(format!(
                            "cached MelPoW puzzle rejected by broker ({rejected_err}); solving fresh puzzle"
                        ));
                        let _ = self.store.clear_pending_melpow();
                    }
                    Err(transport_err) => {
                        return Err(transport_err);
                    }
                }
            } else {
                let _ = self.store.clear_pending_melpow();
            }
        }

        emit_stage("pow", "Requesting MelPoW zero-CAPTCHA puzzle");
        let (puzzle, difficulty) = self
            .broker
            .get_puzzle()
            .await
            .context("failed fetching MelPoW puzzle from broker")?;
        log_info(format!(
            "solving MelPoW puzzle (difficulty={difficulty})..."
        ));

        let started = Instant::now();
        emit_event(&RelayEvent::Pow {
            difficulty,
            progress: 0.02,
            elapsed_ms: 0,
        });

        let puzzle_for_worker = puzzle.clone();
        let last_emit = parking_lot::Mutex::new(Instant::now() - Duration::from_secs(1));
        let solution = geph5_rt::spawn_blocking(move || {
            solve_puzzle(&puzzle_for_worker, difficulty, |prog| {
                let mut guard = last_emit.lock();
                if guard.elapsed() >= Duration::from_millis(250) {
                    *guard = Instant::now();
                    emit_event(&RelayEvent::Pow {
                        difficulty,
                        progress: (prog.clamp(0.0, 0.99) * 100.0).round() / 100.0,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    });
                }
            })
        })
        .await;

        verify_puzzle_solution(&puzzle, difficulty, &solution)
            .context("internal MelPoW verification failed")?;

        let solved_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let _ = self.store.set_pending_melpow(PendingMelPow {
            puzzle: puzzle.clone(),
            difficulty,
            solution: solution.clone(),
            solved_unix,
        });

        emit_event(&RelayEvent::Pow {
            difficulty,
            progress: 1.0,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });

        let reg_res = self
            .register_solved_melpow_with_retries(&puzzle, difficulty, &solution, started)
            .await?;
        let new_secret = match reg_res {
            Ok(secret) => secret,
            Err(e) => {
                let _ = self.store.clear_pending_melpow();
                anyhow::bail!("broker rejected MelPoW registration: {e}");
            }
        };

        // Persist `free_secret` IMMEDIATELY after registration (`BUG-2026-024`) so that
        // even if a subsequent RPC (`get_auth_token`) encounters transient packet loss,
        // the minted 24-digit account is permanently saved on disk and MelPoW never repeats.
        self.store.set_free_secret(new_secret.clone())?;
        log_info("minted and saved permanent anonymous Geph5 account via MelPoW");
        Ok(new_secret)
    }

    async fn register_solved_melpow_with_retries(
        &self,
        puzzle: &str,
        difficulty: u16,
        solution: &str,
        started: Instant,
    ) -> anyhow::Result<Result<String, GenericError>> {
        let mut last_transport_err = None;
        emit_stage("broker_auth", "Registering solved MelPoW puzzle with broker");
        for attempt in 1..=3usize {
            log_info(format!(
                "registering solved MelPoW puzzle (difficulty={difficulty}, attempt={attempt}/3, elapsed={}s)",
                started.elapsed().as_secs()
            ));
            match self
                .broker
                .register_user_secret(puzzle.to_string(), solution.to_string())
                .await
            {
                Ok(res) => return Ok(res),
                Err(err) => {
                    log_warn(format!(
                        "register_user_secret transport attempt {attempt}/3 failed: {err}"
                    ));
                    last_transport_err = Some(err);
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(350 * attempt as u64)).await;
                    }
                }
            }
        }
        Err(anyhow::anyhow!(
            "broker transport failed during register_user_secret after 3 attempts: {}",
            last_transport_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ))
    }

    /// Obtains `(AccountLevel, ClientToken, UnblindedSignature)` for the current Mizaru epoch,
    /// caching tokens in `state.json` and pre-warming `epoch + 1` in the background.
    pub async fn get_connect_token(
        &self,
    ) -> anyhow::Result<(AccountLevel, ClientToken, UnblindedSignature)> {
        let (secret, _) = self.resolve_secret_and_auth_token().await?;
        let epoch = mizaru2::current_epoch();

        // Pre-warm next epoch asynchronously so midnight UTC rollovers never stall
        let bg = self.clone();
        let bg_secret = secret.clone();
        geph5_rt::spawn(async move {
            let _ = bg.obtain_connect_token_for_epoch(&bg_secret, epoch + 1).await;
        })
        .detach();

        self.obtain_connect_token_for_epoch(&secret, epoch).await
    }

    async fn obtain_connect_token_for_epoch(
        &self,
        secret: &str,
        epoch: u16,
    ) -> anyhow::Result<(AccountLevel, ClientToken, UnblindedSignature)> {
        if let Some(cached) = self.store.conn_token(secret, epoch) {
            return Ok(cached);
        }

        let _guard = self.token_lock.lock().await;
        if let Some(cached) = self.store.conn_token(secret, epoch) {
            return Ok(cached);
        }

        emit_stage("minting_token", "Minting blind Mizaru2 connect token");
        let auth_token = self.fresh_or_cached_auth_token(secret).await?;

        let user_info = match self.broker.get_user_info(auth_token.clone()).await? {
            Ok(info) => info,
            Err(AuthError::Forbidden) => {
                // Cached auth_token expired; refresh once
                self.store.clear_auth_token(secret)?;
                let refreshed = self.fresh_or_cached_auth_token(secret).await?;
                self.broker
                    .get_user_info(refreshed)
                    .await?
                    .map_err(|e| anyhow::anyhow!("get_user_info failed after refresh: {e}"))?
            }
            Err(other) => return Err(anyhow::anyhow!("get_user_info failed: {other}")),
        };
        let auth_token = self.fresh_or_cached_auth_token(secret).await?;

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let level = match user_info {
            Some(info) if info.plus_expires_unix.unwrap_or(0) > now_unix => AccountLevel::Plus,
            _ => AccountLevel::Free,
        };

        for attempt in [level, AccountLevel::Free] {
            let root = match attempt {
                AccountLevel::Free => self.keys.mizaru_free_key()?,
                AccountLevel::Plus => self.keys.mizaru_plus_key()?,
            };
            // Note (`BUG-2026-026`): `get_mizaru_subkey` returns SPKI DER (`.to_der()`),
            // whereas `BlindedSignature.used_key` and Mizaru's Merkle tree leaves are
            // PKCS#1 DER (`.to_pkcs1_der()`). Verify Merkle membership on `&blinded_sig.used_key`,
            // unblind against `unblind_secret` (derived from `subkey_rsa`), and run full
            // `root.blind_verify(...)` matching `geph5-exit` server verification.
            let subkey_der = self.broker.get_mizaru_subkey(attempt, epoch).await?;
            let subkey_rsa =
                brs::PublicKey::from_der(&subkey_der).context("invalid Mizaru subkey RSA DER")?;
            let random_token = ClientToken::random();
            let (blinded_token, unblind_secret) = random_token.blind(&subkey_rsa);

            match self
                .broker
                .get_connect_token(auth_token.clone(), attempt, epoch, blinded_token)
                .await?
            {
                Ok(blinded_sig) => {
                    if blinded_sig.epoch != epoch {
                        anyhow::bail!(
                            "Mizaru epoch mismatch in broker signature: expected {epoch}, got {}",
                            blinded_sig.epoch
                        );
                    }
                    root.verify_member(epoch, &blinded_sig.used_key, &blinded_sig.merkle_branch)
                        .context("Mizaru Merkle inclusion proof failed")?;
                    let unblinded_sig = blinded_sig
                        .unblind(&unblind_secret, random_token)
                        .context("Mizaru RSA unblinding failed")?;
                    root.blind_verify(random_token, &unblinded_sig)
                        .context("Mizaru blind signature verification failed")?;
                    let tuple = (attempt, random_token, unblinded_sig);
                    self.store.set_conn_token(secret, epoch, &tuple)?;
                    return Ok(tuple);
                }
                Err(AuthError::WrongLevel) if attempt == AccountLevel::Plus => {
                    log_warn("Plus subscription expired at broker; falling back to Free token");
                    continue;
                }
                Err(err) => {
                    return Err(anyhow::anyhow!("get_connect_token failed: {err}"));
                }
            }
        }

        anyhow::bail!("unable to mint connect token for epoch {epoch}")
    }

    async fn fresh_or_cached_auth_token(&self, secret: &str) -> anyhow::Result<String> {
        if let Some(tok) = self.store.auth_token(secret) {
            return Ok(tok);
        }
        let tok = self
            .broker
            .get_auth_token(Credential::Secret(secret.to_string()))
            .await?
            .map_err(|e| anyhow::anyhow!("get_auth_token failed: {e}"))?;
        self.store.set_auth_token(secret, tok.clone())?;
        Ok(tok)
    }

    /// Background refiller keeping up to 6 Plus bandwidth tokens ready in `state.json`.
    pub async fn run_bw_token_refiller(&self) -> std::convert::Infallible {
        loop {
            while self.store.bw_token_count() < 6 {
                match self.mint_one_bw_token().await {
                    Ok(()) => {}
                    Err(err) => {
                        log_warn(format!("Plus bw_token mint deferred: {err}"));
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        break;
                    }
                }
            }
            self.bw_notify.notify_waiters();
            tokio::time::sleep(Duration::from_millis(800)).await;
        }
    }

    async fn mint_one_bw_token(&self) -> anyhow::Result<()> {
        let (_, auth_token) = self.resolve_secret_and_auth_token().await?;
        let bw_pub = self.keys.mizaru_bw_key()?;
        let rsa_pub = bw_pub.inner()?;
        let token = ClientToken::random();
        let (blinded, secret) = token.blind(&rsa_pub);
        let sig = self
            .broker
            .get_bw_token(auth_token, blinded)
            .await?
            .map_err(|e| anyhow::anyhow!("get_bw_token failed: {e}"))?;
        let unblinded = sig.unblind(&secret, token)?;
        bw_pub
            .blind_verify(token, &unblinded)
            .context("Mizaru Plus bw_token blind verification failed")?;
        self.store.push_bw_token(token, unblinded)?;
        Ok(())
    }

    async fn pop_or_wait_bw_token(&self) -> anyhow::Result<(ClientToken, SingleUnblindedSignature)> {
        loop {
            if let Some(pair) = self.store.pop_bw_token() {
                return Ok(pair);
            }
            let notified = self.bw_notify.notified();
            if self.mint_one_bw_token().await.is_ok() {
                if let Some(pair) = self.store.pop_bw_token() {
                    return Ok(pair);
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
        }
    }

    /// Runs the `!bw-accounting-2` stream on a Plus `PicoMux` session so Plus exits
    /// never throttle after initial byte allowance.
    pub async fn run_session_bw_accounting(&self, mux: &picomux::PicoMux) -> anyhow::Result<()> {
        let mut stream = mux.open(b"!bw-accounting-2").await?;
        let (mut read_half, mut write_half) = tokio::io::split(&mut stream);
        let (tx_rem, rx_rem) = async_channel::unbounded::<u64>();

        let reader = async move {
            let mut buf = [0u8; 8];
            loop {
                read_half.read_exact(&mut buf).await?;
                let rem = u64::from_be_bytes(buf);
                let _ = tx_rem.send(rem).await;
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };

        let writer = async {
            let mut force_initial = true;
            let mut last_rem = 0u64;
            loop {
                if force_initial || last_rem < 5_000_000 {
                    force_initial = false;
                    let (tok, sig) = self.pop_or_wait_bw_token().await?;
                    let encoded = (tok, sig).stdcode();
                    let len_be = (encoded.len() as u16).to_be_bytes();
                    write_half.write_all(&len_be).await?;
                    write_half.write_all(&encoded).await?;
                    write_half.flush().await?;
                }
                last_rem = rx_rem
                    .recv()
                    .await
                    .context("bw-accounting-2 channel closed")?;
            }
            #[allow(unreachable_code)]
            anyhow::Ok(())
        };

        (reader, writer).race().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn melpow_solves_and_verifies_low_difficulty_puzzle() {
        let puzzle = "arena-geph5-selftest-seed";
        let difficulty = 8;
        let sol = solve_puzzle(puzzle, difficulty, |_| {});
        verify_puzzle_solution(puzzle, difficulty, &sol).unwrap();
    }

    #[test]
    fn mizaru_spki_subkey_and_pkcs1_blind_sig_roundtrip_verifies() {
        // Reproduces exact broker wire behavior (`BUG-2026-026`) in <50ms (1 RSA keypair):
        // - `get_mizaru_subkey` encodes SPKI DER via `brs::PublicKey::to_der()`
        // - `SecretKey::blind_sign` sets `used_key` & Merkle leaf to PKCS#1 DER
        let sk = mizaru2::SingleSecretKey::generate("arena-mizaru-spki-pkcs1-test");
        let pk = sk.to_public_key();
        let broker_spki_der = sk.get_key().public_key().unwrap().to_der().unwrap();
        assert_ne!(
            broker_spki_der.as_slice(),
            pk.to_der(),
            "SPKI DER and PKCS#1 DER have distinct ASN.1 headers"
        );

        let subkey_rsa = brs::PublicKey::from_der(&broker_spki_der).unwrap();
        let token = ClientToken::random();
        let (blinded_tok, unblind_secret) = token.blind(&subkey_rsa);
        let single_sig = sk.blind_sign(&blinded_tok);
        assert_eq!(single_sig.used_key.as_slice(), pk.to_der());

        // Build a valid 2-leaf Mizaru Merkle tree for epoch 0 matching `mizaru2::SecretKey`
        let leaf0 = blake3::hash(&single_sig.used_key);
        let leaf1 = blake3::hash(b"epoch-1-sibling");
        let root_hash = blake3::keyed_hash(leaf0.as_bytes(), leaf1.as_bytes());
        let root = mizaru2::PublicKey::from_bytes(*root_hash.as_bytes());
        let blinded_sig = mizaru2::BlindedSignature {
            epoch: 0,
            used_key: single_sig.used_key,
            merkle_branch: vec![leaf1],
            blinded_sig: single_sig.blinded_sig,
        };

        root.verify_member(0, &blinded_sig.used_key, &blinded_sig.merkle_branch)
            .unwrap();
        let unblinded_sig = blinded_sig.unblind(&unblind_secret, token).unwrap();
        root.blind_verify(token, &unblinded_sig).unwrap();
    }
}
