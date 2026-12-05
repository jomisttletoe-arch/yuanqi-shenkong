//! TLS trust plumbing between the core, the backend thread and
//! the egui front end.
//!
//! The core asks for a first-use decision through an async
//! callback (`tls::TrustPrompt`) while a connect task is parked
//! with no unauthenticated connection held and no token sent. This
//! module turns that callback into one modal dialog:
//!
//! * Simultaneous prompts for the same server + fingerprint (the
//!   operator and this-machine client connecting together) are
//!   deduplicated into a single modal; one decision resolves both
//!   waiters.
//! * Prompts for different servers/fingerprints are queued and
//!   presented one at a time, in arrival order.
//! * A presented prompt that nobody answers within
//!   [`TRUST_PROMPT_TIMEOUT`] is rejected, as is a prompt whose
//!   role is disconnected/stopped while it is open. Rejecting is
//!   always the safe direction: the core then refuses the
//!   connection before authentication.
//! * There is deliberately no "trust anyway" path for a
//!   fingerprint mismatch: [`parse_mismatch`] only extracts the
//!   two fingerprints so the UI can explain, and the only button
//!   offered is close.

use crate::backend::BackendEvent;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use yuanqi_shenkong::tls::{
    default_known_hosts_path, forget_known_host, known_host_fingerprint, normalize_endpoint,
    trust_prompt, Fingerprint, TrustDecision, TrustMethod, TrustPrompt, TrustPromptRequest,
};

/// How long a presented first-use prompt waits for the user
/// before it is rejected automatically. Long enough to walk to
/// the server console and compare fingerprints; finite so a
/// forgotten dialog never parks a connect forever.
pub const TRUST_PROMPT_TIMEOUT: Duration = Duration::from_secs(180);

/// Which GUI role a connection (and therefore a trust prompt)
/// belongs to. Shown in the modal so the user knows what is
/// asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Operator,
    Client,
}

impl Role {
    pub fn label_zh(self) -> &'static str {
        match self {
            Role::Operator => "操作端",
            Role::Client => "本机客户端",
        }
    }
    pub fn label_en(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Client => "this-machine client",
        }
    }
}

/// One presented first-use prompt, as sent to the UI. Re-sent with
/// the same `id` when a second role joins the same prompt or the
/// queue behind it changes; the UI replaces its modal contents.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustPromptInfo {
    pub id: u64,
    pub roles: Vec<Role>,
    pub server: String,
    pub fingerprint: Fingerprint,
    pub ca_error: Option<String>,
    /// Different prompts waiting behind this one.
    pub queued: usize,
}

struct Waiter {
    id: u64,
    role: Role,
    cancelled: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum EntryState {
    Queued,
    Active { deadline: tokio::time::Instant },
    Decided(TrustDecision),
}

struct Entry {
    id: u64,
    /// Dedup key: normalized endpoint + fingerprint.
    key: (String, Fingerprint),
    server: String,
    fingerprint: Fingerprint,
    ca_error: Option<String>,
    waiters: Vec<Waiter>,
    state: EntryState,
}

impl Entry {
    fn info(&self, queued: usize) -> TrustPromptInfo {
        // Stable role order (operator first) regardless of which
        // connection happened to ask first.
        let mut roles = Vec::new();
        for role in [Role::Operator, Role::Client] {
            if self.waiters.iter().any(|w| w.role == role && !w.cancelled) {
                roles.push(role);
            }
        }
        TrustPromptInfo {
            id: self.id,
            roles,
            server: self.server.clone(),
            fingerprint: self.fingerprint,
            ca_error: self.ca_error.clone(),
            queued,
        }
    }
}

#[derive(Default)]
struct RegistryState {
    next_id: u64,
    next_waiter: u64,
    entries: Vec<Entry>,
}

impl RegistryState {
    fn queued_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.state == EntryState::Queued)
            .count()
    }

    fn active_index(&self) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| matches!(e.state, EntryState::Active { .. }))
    }

    /// Promote the oldest queued entry to active (if none is) and
    /// return the event that presents it.
    fn promote(&mut self, timeout: Duration) -> Option<BackendEvent> {
        if self.active_index().is_some() {
            return None;
        }
        let idx = self
            .entries
            .iter()
            .position(|e| e.state == EntryState::Queued)?;
        self.entries[idx].state = EntryState::Active {
            deadline: tokio::time::Instant::now() + timeout,
        };
        let queued = self.queued_count();
        Some(BackendEvent::TrustPrompt(self.entries[idx].info(queued)))
    }

    /// Decide one entry; returns events to emit (close the modal
    /// if it was presented, present the next queued prompt).
    fn decide(&mut self, id: u64, decision: TrustDecision, timeout: Duration) -> Vec<BackendEvent> {
        let mut events = Vec::new();
        let Some(idx) = self.entries.iter().position(|e| e.id == id) else {
            return events;
        };
        if matches!(self.entries[idx].state, EntryState::Decided(_)) {
            return events;
        }
        let was_active = matches!(self.entries[idx].state, EntryState::Active { .. });
        self.entries[idx].state = EntryState::Decided(decision);
        if was_active {
            events.push(BackendEvent::TrustPromptClosed { id });
            if let Some(ev) = self.promote(timeout) {
                events.push(ev);
            }
        } else if let Some(idx) = self.active_index() {
            // A queued prompt went away; refresh the presented
            // modal's queue count.
            let queued = self.queued_count();
            events.push(BackendEvent::TrustPrompt(self.entries[idx].info(queued)));
        }
        events
    }
}

/// Shared registry behind both roles' prompt callbacks and the
/// backend command loop (decisions, disconnect/stop cancels).
pub struct TrustPromptRegistry {
    state: Mutex<RegistryState>,
    notify: Notify,
    event_tx: mpsc::Sender<BackendEvent>,
    timeout: Duration,
    /// Wakes the UI when a prompt event is queued (None in tests).
    repaint_ctx: Option<egui::Context>,
}

impl TrustPromptRegistry {
    pub fn new(event_tx: mpsc::Sender<BackendEvent>, ctx: egui::Context) -> Arc<Self> {
        Self::with_ctx(event_tx, TRUST_PROMPT_TIMEOUT, Some(ctx))
    }

    #[cfg(test)]
    fn with_timeout(event_tx: mpsc::Sender<BackendEvent>, timeout: Duration) -> Arc<Self> {
        Self::with_ctx(event_tx, timeout, None)
    }

    fn with_ctx(
        event_tx: mpsc::Sender<BackendEvent>,
        timeout: Duration,
        repaint_ctx: Option<egui::Context>,
    ) -> Arc<Self> {
        Arc::new(TrustPromptRegistry {
            state: Mutex::new(RegistryState::default()),
            notify: Notify::new(),
            event_tx,
            timeout,
            repaint_ctx,
        })
    }

    fn request_repaint(&self) {
        if let Some(ctx) = &self.repaint_ctx {
            ctx.request_repaint();
        }
    }

    /// Build the core prompt callback for one role.
    pub fn prompt_callback(self: &Arc<Self>, role: Role) -> TrustPrompt {
        let registry = self.clone();
        trust_prompt(move |req| {
            let registry = registry.clone();
            async move { registry.prompt(role, req).await }
        })
    }

    /// Present (or join/queue) a first-use prompt and wait for the
    /// user's decision. Timeout, cancellation and a dead UI all
    /// resolve to `Reject`.
    pub async fn prompt(&self, role: Role, req: TrustPromptRequest) -> TrustDecision {
        let key = (
            normalize_endpoint(&req.server).unwrap_or_else(|_| req.server.trim().to_lowercase()),
            req.fingerprint,
        );
        let (entry_id, waiter_id, events) = {
            let mut state = self.state.lock().unwrap();
            state.next_waiter += 1;
            let waiter_id = state.next_waiter;
            let mut events = Vec::new();
            if let Some(idx) = state
                .entries
                .iter()
                .position(|e| e.key == key && !matches!(e.state, EntryState::Decided(_)))
            {
                // Same server + fingerprint already being asked:
                // join it instead of stacking a second modal.
                state.entries[idx].waiters.push(Waiter {
                    id: waiter_id,
                    role,
                    cancelled: false,
                });
                let entry_id = state.entries[idx].id;
                if matches!(state.entries[idx].state, EntryState::Active { .. }) {
                    // Refresh the modal so it names both roles.
                    let queued = state.queued_count();
                    events.push(BackendEvent::TrustPrompt(state.entries[idx].info(queued)));
                }
                (entry_id, waiter_id, events)
            } else {
                state.next_id += 1;
                let entry_id = state.next_id;
                let active = state.active_index().is_some();
                state.entries.push(Entry {
                    id: entry_id,
                    key,
                    server: req.server.clone(),
                    fingerprint: req.fingerprint,
                    ca_error: req.ca_error.clone(),
                    waiters: vec![Waiter {
                        id: waiter_id,
                        role,
                        cancelled: false,
                    }],
                    state: if active {
                        EntryState::Queued
                    } else {
                        EntryState::Active {
                            deadline: tokio::time::Instant::now() + self.timeout,
                        }
                    },
                });
                if active {
                    // Tell the presented modal something is queued
                    // behind it, so the queue is visible, not a
                    // surprise second dialog.
                    let idx = state.active_index().unwrap();
                    let queued = state.queued_count();
                    events.push(BackendEvent::TrustPrompt(state.entries[idx].info(queued)));
                } else {
                    let idx = state.entries.len() - 1;
                    events.push(BackendEvent::TrustPrompt(state.entries[idx].info(0)));
                }
                (entry_id, waiter_id, events)
            }
        };
        for ev in events {
            if !self.emit(ev).await {
                // The UI cannot be told (dead or wedged): reject
                // this waiter rather than park the connect.
                self.cancel_waiter(entry_id, waiter_id).await;
                break;
            }
        }
        self.wait_decision(entry_id, waiter_id).await
    }

    async fn wait_decision(&self, entry_id: u64, waiter_id: u64) -> TrustDecision {
        loop {
            // Register for wakeups before inspecting state, so a
            // decision landing between the check and the sleep is
            // not missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();

            enum Wait {
                Done(TrustDecision),
                Until(tokio::time::Instant),
                Forever,
                Expired,
            }
            let wait = {
                let mut state = self.state.lock().unwrap();
                let Some(idx) = state.entries.iter().position(|e| e.id == entry_id) else {
                    // Entry vanished (shutdown cleared the registry).
                    return TrustDecision::Reject;
                };
                let waiter_cancelled = state.entries[idx]
                    .waiters
                    .iter()
                    .find(|w| w.id == waiter_id)
                    .map(|w| w.cancelled)
                    .unwrap_or(true);
                if waiter_cancelled {
                    state.entries[idx].waiters.retain(|w| w.id != waiter_id);
                    Wait::Done(TrustDecision::Reject)
                } else {
                    match state.entries[idx].state {
                        EntryState::Decided(decision) => {
                            state.entries[idx].waiters.retain(|w| w.id != waiter_id);
                            Wait::Done(decision)
                        }
                        EntryState::Active { deadline } => {
                            if tokio::time::Instant::now() >= deadline {
                                Wait::Expired
                            } else {
                                Wait::Until(deadline)
                            }
                        }
                        EntryState::Queued => Wait::Forever,
                    }
                }
            };
            match wait {
                Wait::Done(decision) => return decision,
                Wait::Expired => {
                    // Nobody answered in time: reject, close the
                    // modal, present whatever was queued next.
                    let events = {
                        let mut state = self.state.lock().unwrap();
                        let still_expired = state
                            .entries
                            .iter()
                            .find(|e| e.id == entry_id)
                            .map(|e| match e.state {
                                EntryState::Active { deadline } => {
                                    tokio::time::Instant::now() >= deadline
                                }
                                _ => false,
                            })
                            .unwrap_or(false);
                        if still_expired {
                            state.decide(entry_id, TrustDecision::Reject, self.timeout)
                        } else {
                            Vec::new()
                        }
                    };
                    self.notify.notify_waiters();
                    for ev in events {
                        self.emit(ev).await;
                    }
                }
                Wait::Until(deadline) => {
                    tokio::select! {
                        _ = notified => {}
                        _ = tokio::time::sleep_until(deadline) => {}
                    }
                }
                Wait::Forever => {
                    notified.await;
                }
            }
        }
    }

    /// The user answered the presented modal.
    pub async fn decide(&self, id: u64, trust: bool) {
        let decision = if trust {
            TrustDecision::Trust
        } else {
            TrustDecision::Reject
        };
        let events = {
            let mut state = self.state.lock().unwrap();
            state.decide(id, decision, self.timeout)
        };
        self.notify.notify_waiters();
        for ev in events {
            self.emit(ev).await;
        }
    }

    /// Disconnect/stop for one role: its waiters reject at once.
    /// A prompt shared with the other role stays open for that
    /// role (modal refreshed); a prompt only this role was waiting
    /// on closes and the next queued prompt is presented.
    pub async fn cancel_role(&self, role: Role) {
        let events = {
            let mut state = self.state.lock().unwrap();
            let mut events = Vec::new();
            let ids: Vec<u64> = state
                .entries
                .iter()
                .filter(|e| !matches!(e.state, EntryState::Decided(_)))
                .filter(|e| e.waiters.iter().any(|w| w.role == role && !w.cancelled))
                .map(|e| e.id)
                .collect();
            for id in ids {
                let idx = state.entries.iter().position(|e| e.id == id).unwrap();
                for waiter in &mut state.entries[idx].waiters {
                    if waiter.role == role {
                        waiter.cancelled = true;
                    }
                }
                let anyone_left = state.entries[idx].waiters.iter().any(|w| !w.cancelled);
                if anyone_left {
                    if matches!(state.entries[idx].state, EntryState::Active { .. }) {
                        let queued = state.queued_count();
                        events.push(BackendEvent::TrustPrompt(state.entries[idx].info(queued)));
                    }
                } else {
                    events.extend(state.decide(id, TrustDecision::Reject, self.timeout));
                }
            }
            events
        };
        self.notify.notify_waiters();
        for ev in events {
            self.emit(ev).await;
        }
    }

    async fn cancel_waiter(&self, entry_id: u64, waiter_id: u64) {
        let events = {
            let mut state = self.state.lock().unwrap();
            let mut events = Vec::new();
            if let Some(idx) = state.entries.iter().position(|e| e.id == entry_id) {
                if let Some(waiter) = state.entries[idx]
                    .waiters
                    .iter_mut()
                    .find(|w| w.id == waiter_id)
                {
                    waiter.cancelled = true;
                }
                let anyone_left = state.entries[idx].waiters.iter().any(|w| !w.cancelled);
                if !anyone_left && !matches!(state.entries[idx].state, EntryState::Decided(_)) {
                    events.extend(state.decide(entry_id, TrustDecision::Reject, self.timeout));
                }
            }
            events
        };
        self.notify.notify_waiters();
        for ev in events {
            // Best effort: the UI is already unreachable.
            let _ = self.event_tx.try_send(ev);
        }
        self.request_repaint();
    }

    /// Backend shutdown: every open prompt rejects.
    pub async fn cancel_all(&self) {
        let events = {
            let mut state = self.state.lock().unwrap();
            let ids: Vec<u64> = state
                .entries
                .iter()
                .filter(|e| !matches!(e.state, EntryState::Decided(_)))
                .map(|e| e.id)
                .collect();
            let mut events = Vec::new();
            for id in ids {
                events.extend(state.decide(id, TrustDecision::Reject, self.timeout));
            }
            events
        };
        self.notify.notify_waiters();
        for ev in events {
            let _ = self.event_tx.try_send(ev);
        }
        self.request_repaint();
    }

    /// Send a prompt event to the UI, waiting briefly for room in
    /// the bounded channel. False means the UI is gone or wedged;
    /// callers then reject rather than wait forever.
    async fn emit(&self, ev: BackendEvent) -> bool {
        let sent = tokio::time::timeout(Duration::from_secs(2), self.event_tx.send(ev))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
        if sent {
            self.request_repaint();
        }
        sent
    }
}

// ---------------------------------------------------------------------------
// Display / explanation helpers
// ---------------------------------------------------------------------------

/// Short fingerprint for status pills: `SHA256:AA:BB:…:99`. The
/// full value is always shown (selectable) in the connection card
/// and the trust modal; the short form is only a glanceable tag.
pub fn short_fingerprint(fp: &Fingerprint) -> String {
    let bytes = fp.as_bytes();
    format!(
        "SHA256:{:02X}:{:02X}:…:{:02X}",
        bytes[0], bytes[1], bytes[31]
    )
}

/// Bilingual trust-method label for the connection card.
pub fn trust_method_label(method: TrustMethod) -> &'static str {
    match method {
        TrustMethod::Pinned => "已保存指纹核对通过 pinned fingerprint",
        TrustMethod::ConfirmedFirstUse => "首次连接时已确认并保存 confirmed on first use",
        TrustMethod::CaVerified => "CA 证书验证通过 CA verified",
    }
}

/// Which pin conflict a failure message describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MismatchKind {
    /// Server presented a fingerprint different from the pin.
    FingerprintMismatch,
    /// The configured fingerprint disagrees with the stored pin
    /// (detected before connecting).
    PinConflict,
}

/// The two fingerprints from a mismatch failure, for the
/// explanation modal. For `FingerprintMismatch`, `expected` is
/// the pin and `actual` is what the server presented. For
/// `PinConflict`, `expected` is the stored pin and `actual` is
/// the fingerprint typed into settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MismatchInfo {
    pub kind: MismatchKind,
    pub expected: Fingerprint,
    pub actual: Fingerprint,
}

/// Extract mismatch details from a core error message, when it is
/// one. Returns `None` for every other failure (including a
/// user-rejected first-use prompt, which needs no alarm modal).
pub fn parse_mismatch(message: &str) -> Option<MismatchInfo> {
    let fps = extract_fingerprints(message);
    if fps.len() < 2 {
        return None;
    }
    if message.contains("fingerprint mismatch") {
        Some(MismatchInfo {
            kind: MismatchKind::FingerprintMismatch,
            expected: fps[0],
            actual: fps[1],
        })
    } else if message.contains("disagrees with the stored known-hosts pin") {
        // Core wording: "configured TLS fingerprint <explicit>
        // for <server> disagrees with the stored known-hosts pin
        // <stored>".
        Some(MismatchInfo {
            kind: MismatchKind::PinConflict,
            expected: fps[1],
            actual: fps[0],
        })
    } else {
        None
    }
}

/// All `SHA256:AA:BB:...` fingerprints in a message, in order,
/// duplicates removed.
fn extract_fingerprints(message: &str) -> Vec<Fingerprint> {
    let mut out: Vec<Fingerprint> = Vec::new();
    let mut rest = message;
    while let Some(pos) = rest.find("SHA256:") {
        let candidate: String = rest[pos..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == ':')
            .collect();
        let candidate = candidate.trim_end_matches(':');
        if let Ok(fp) = candidate.parse::<Fingerprint>() {
            if !out.contains(&fp) {
                out.push(fp);
            }
        }
        rest = &rest[pos + "SHA256:".len()..];
    }
    out
}

/// Effective known-hosts path: the configured one, else the core
/// default. `None` only when no config directory exists.
pub fn effective_known_hosts_path(configured: Option<&Path>) -> Option<PathBuf> {
    match configured {
        Some(path) => Some(path.to_path_buf()),
        None => default_known_hosts_path(),
    }
}

/// Saved pin for `server`, for display in the connection card.
pub fn saved_pin(server: &str, known_hosts: Option<&Path>) -> Result<Option<Fingerprint>, String> {
    known_host_fingerprint(server, known_hosts).map_err(|e| e.to_string())
}

/// Forget the saved pin for `server` (core helper; a corrupt
/// known-hosts file is an error and is left untouched). True when
/// an entry was actually removed.
pub fn forget_saved_pin(server: &str, known_hosts: Option<&Path>) -> Result<bool, String> {
    forget_known_host(server, known_hosts).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use yuanqi_shenkong::tls::TlsError;

    fn fp(byte: u8) -> Fingerprint {
        Fingerprint::from_bytes([byte; 32])
    }

    fn req(server: &str, byte: u8) -> TrustPromptRequest {
        TrustPromptRequest {
            server: server.to_string(),
            fingerprint: fp(byte),
            ca_error: Some("self-signed".to_string()),
        }
    }

    fn registry() -> (Arc<TrustPromptRegistry>, mpsc::Receiver<BackendEvent>) {
        let (tx, rx) = mpsc::channel(64);
        (
            TrustPromptRegistry::with_timeout(tx, Duration::from_millis(300)),
            rx,
        )
    }

    async fn next_prompt(rx: &mut mpsc::Receiver<BackendEvent>) -> TrustPromptInfo {
        match tokio::time::timeout(Duration::from_secs(2), rx.recv()).await {
            Ok(Some(BackendEvent::TrustPrompt(info))) => info,
            other => panic!("expected TrustPrompt event, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn same_server_and_fingerprint_share_one_prompt() {
        let (reg, mut rx) = registry();
        let op = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Operator, req("Example.COM.:7000", 0xAA))
                    .await
            }
        });
        let info = next_prompt(&mut rx).await;
        assert_eq!(info.roles, vec![Role::Operator]);
        // Same endpoint (normalized) + same fingerprint, other role.
        let cl = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Client, req("example.com:7000", 0xAA))
                    .await
            }
        });
        let updated = next_prompt(&mut rx).await;
        assert_eq!(updated.id, info.id);
        assert_eq!(updated.roles, vec![Role::Operator, Role::Client]);
        reg.decide(info.id, true).await;
        assert_eq!(op.await.unwrap(), TrustDecision::Trust);
        assert_eq!(cl.await.unwrap(), TrustDecision::Trust);
        // Closed event for the modal.
        match rx.recv().await {
            Some(BackendEvent::TrustPromptClosed { id }) => assert_eq!(id, info.id),
            other => panic!("expected closed, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn different_prompts_queue_and_present_in_order() {
        let (reg, mut rx) = registry();
        let first = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Operator, req("a.example:7000", 0x01))
                    .await
            }
        });
        let info1 = next_prompt(&mut rx).await;
        let second = tokio::spawn({
            let reg = reg.clone();
            async move { reg.prompt(Role::Client, req("b.example:7000", 0x02)).await }
        });
        // The presented modal is refreshed with the queue length;
        // the second prompt itself is not presented yet.
        let refreshed = next_prompt(&mut rx).await;
        assert_eq!(refreshed.id, info1.id);
        assert_eq!(refreshed.queued, 1);
        reg.decide(info1.id, false).await;
        assert_eq!(first.await.unwrap(), TrustDecision::Reject);
        // Closed, then the queued prompt presented.
        match rx.recv().await {
            Some(BackendEvent::TrustPromptClosed { id }) => assert_eq!(id, info1.id),
            other => panic!("expected closed, got {:?}", other),
        }
        let info2 = next_prompt(&mut rx).await;
        assert_ne!(info2.id, info1.id);
        assert_eq!(info2.server, "b.example:7000");
        assert_eq!(info2.queued, 0);
        reg.decide(info2.id, true).await;
        assert_eq!(second.await.unwrap(), TrustDecision::Trust);
    }

    #[tokio::test]
    async fn unanswered_prompt_times_out_as_reject() {
        let (reg, mut rx) = registry();
        let waiter = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Operator, req("a.example:7000", 0x03))
                    .await
            }
        });
        let info = next_prompt(&mut rx).await;
        assert_eq!(waiter.await.unwrap(), TrustDecision::Reject);
        match rx.recv().await {
            Some(BackendEvent::TrustPromptClosed { id }) => assert_eq!(id, info.id),
            other => panic!("expected closed, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn cancelling_one_role_leaves_shared_prompt_open() {
        let (reg, mut rx) = registry();
        let op = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Operator, req("a.example:7000", 0x04))
                    .await
            }
        });
        let info = next_prompt(&mut rx).await;
        let cl = tokio::spawn({
            let reg = reg.clone();
            async move { reg.prompt(Role::Client, req("a.example:7000", 0x04)).await }
        });
        let _ = next_prompt(&mut rx).await; // both-roles refresh
        reg.cancel_role(Role::Operator).await;
        assert_eq!(op.await.unwrap(), TrustDecision::Reject);
        // Modal stays, now naming only the client.
        let refreshed = next_prompt(&mut rx).await;
        assert_eq!(refreshed.id, info.id);
        assert_eq!(refreshed.roles, vec![Role::Client]);
        reg.decide(info.id, true).await;
        assert_eq!(cl.await.unwrap(), TrustDecision::Trust);
    }

    #[tokio::test]
    async fn cancelling_sole_role_closes_and_promotes_queue() {
        let (reg, mut rx) = registry();
        let op = tokio::spawn({
            let reg = reg.clone();
            async move {
                reg.prompt(Role::Operator, req("a.example:7000", 0x05))
                    .await
            }
        });
        let info1 = next_prompt(&mut rx).await;
        let cl = tokio::spawn({
            let reg = reg.clone();
            async move { reg.prompt(Role::Client, req("b.example:7000", 0x06)).await }
        });
        let _ = next_prompt(&mut rx).await; // queued refresh
        reg.cancel_role(Role::Operator).await;
        assert_eq!(op.await.unwrap(), TrustDecision::Reject);
        match rx.recv().await {
            Some(BackendEvent::TrustPromptClosed { id }) => assert_eq!(id, info1.id),
            other => panic!("expected closed, got {:?}", other),
        }
        let info2 = next_prompt(&mut rx).await;
        assert_eq!(info2.roles, vec![Role::Client]);
        reg.cancel_all().await;
        assert_eq!(cl.await.unwrap(), TrustDecision::Reject);
    }

    #[test]
    fn mismatch_messages_parse_expected_and_actual() {
        let err = TlsError::FingerprintMismatch {
            server: "example.invalid:7000".to_string(),
            expected: fp(0x11),
            actual: fp(0x22),
        };
        // As wrapped by the backend connect path.
        let wrapped = format!("cannot connect to example.invalid:7000: {}", err);
        let info = parse_mismatch(&wrapped).unwrap();
        assert_eq!(info.kind, MismatchKind::FingerprintMismatch);
        assert_eq!(info.expected, fp(0x11));
        assert_eq!(info.actual, fp(0x22));

        let err = TlsError::PinConflict {
            server: "example.invalid:7000".to_string(),
            explicit: fp(0x33),
            stored: fp(0x44),
        };
        let info = parse_mismatch(&err.to_string()).unwrap();
        assert_eq!(info.kind, MismatchKind::PinConflict);
        assert_eq!(info.expected, fp(0x44)); // stored pin
        assert_eq!(info.actual, fp(0x33)); // typed into settings
    }

    #[test]
    fn other_failures_are_not_mismatches() {
        let rejected = TlsError::TrustRejected {
            server: "example.invalid:7000".to_string(),
            fingerprint: fp(0x55),
        };
        assert_eq!(parse_mismatch(&rejected.to_string()), None);
        assert_eq!(parse_mismatch("connection refused"), None);
        assert_eq!(parse_mismatch(""), None);
    }

    #[test]
    fn short_fingerprint_and_labels() {
        assert_eq!(short_fingerprint(&fp(0xAB)), "SHA256:AB:AB:…:AB");
        assert!(trust_method_label(TrustMethod::Pinned).contains("pinned"));
        assert!(trust_method_label(TrustMethod::CaVerified).contains("CA"));
    }

    #[test]
    fn saved_pin_display_and_forget_use_temp_known_hosts() {
        let dir = std::env::temp_dir().join(format!(
            "yuanqi-gui-tls-test-{}-known-hosts",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_hosts.toml");
        std::fs::write(
            &path,
            format!("[hosts]\n\"127.0.0.1:7000\" = \"{}\"\n", fp(0x66)),
        )
        .unwrap();
        assert_eq!(
            saved_pin("127.0.0.1:7000", Some(&path)).unwrap(),
            Some(fp(0x66))
        );
        assert_eq!(saved_pin("127.0.0.1:7001", Some(&path)).unwrap(), None);
        assert!(forget_saved_pin("127.0.0.1:7000", Some(&path)).unwrap());
        assert_eq!(saved_pin("127.0.0.1:7000", Some(&path)).unwrap(), None);
        assert!(!forget_saved_pin("127.0.0.1:7000", Some(&path)).unwrap());
        // Effective path: configured wins, empty means core default.
        assert_eq!(effective_known_hosts_path(Some(&path)), Some(path.clone()));
        assert_eq!(effective_known_hosts_path(None), default_known_hosts_path());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
