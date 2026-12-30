// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! In-process Scoped Token lifecycle (spec section 6.2).
//!
//! This module owns generation, validation and state-driven revocation only. It does not
//! implement persistence, an MCP server or tool permission decisions; those adapters must later
//! supply durable revocation state and combine this check with registry, track and permission
//! checks.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::time::{Duration, Instant};

use getrandom::fill;
use thiserror::Error;

use crate::contracts::models::{TaskId, TaskStatus, Track};

const TOKEN_BYTES: usize = 32;
const AUTH_PREFIX: &str = "octog_scoped_";
const HEX: [&str; 16] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "a", "b", "c", "d", "e", "f",
];

/// Opaque Bearer Token.
///
/// `Debug` intentionally exposes only authentication state so logs and error dumps cannot leak
/// the credential.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ScopedTokenValue(String);

impl ScopedTokenValue {
    /// Opaque string sent to clients and persisted by revocation adapters.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parses a token returned by [`ScopedTokenManager::issue_chat`] or
    /// [`ScopedTokenManager::issue_task`].
    pub fn parse(raw: &str) -> Option<Self> {
        let encoded = raw.strip_prefix(AUTH_PREFIX)?;
        let mut bytes = [0_u8; TOKEN_BYTES];
        for (index, pair) in encoded.as_bytes().chunks_exact(2).enumerate() {
            let high = decode_hex_digit(pair[0])?;
            let low = decode_hex_digit(pair[1])?;
            bytes[index] = (high << 4) | low;
        }
        (encoded.len() == TOKEN_BYTES * 2).then_some(Self(raw.to_string()))
    }

    fn generate() -> Self {
        let mut bytes = [0_u8; TOKEN_BYTES];
        fill(&mut bytes).expect("operating-system CSPRNG is unavailable");
        let mut encoded = String::with_capacity(AUTH_PREFIX.len() + TOKEN_BYTES * 2);
        encoded.push_str(AUTH_PREFIX);
        for byte in bytes {
            encoded.push_str(HEX[usize::from(byte >> 4)]);
            encoded.push_str(HEX[usize::from(byte & 0x0f)]);
        }
        Self(encoded)
    }
}

const fn decode_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

impl fmt::Debug for ScopedTokenValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScopedTokenValue")
            .finish_non_exhaustive()
    }
}

/// Immutable binding established when a token is issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedToken {
    task_id: Option<TaskId>,
    track: Track,
    allowed_scopes: BTreeSet<String>,
    expires_at: Instant,
}

impl ScopedToken {
    /// Owning Task; Chat tokens have no owner.
    pub fn task_id(&self) -> Option<&TaskId> {
        self.task_id.as_ref()
    }

    /// Track admitted by this token.
    pub const fn track(&self) -> Track {
        self.track
    }

    /// Exact scope set admitted by this token.
    pub fn allowed_scopes(&self) -> &BTreeSet<String> {
        &self.allowed_scopes
    }

    /// Monotonic expiry relative to [`MonotonicClock::now`].
    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }
}

/// Scope admitted by Chat tokens.
pub const CHAT_SCOPE: &str = "chat:execute";

/// Why a token cannot authorize a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ScopedTokenError {
    /// Token is malformed or was not issued by this process.
    #[error("invalid or unknown scoped token")]
    InvalidToken,
    /// Token has passed its expiry.
    #[error("scoped token is expired")]
    Expired,
    /// Token was revoked explicitly or by a lifecycle state change.
    #[error("scoped token is revoked")]
    Revoked,
    /// Token owner does not match the call context.
    #[error("scoped token is bound to another task")]
    TaskMismatch,
    /// Token Track does not match the call context.
    #[error("scoped token is bound to another track")]
    TrackMismatch,
    /// Token lacks one required scope.
    #[error("scoped token is missing required scope")]
    ScopeDenied,
}

/// Pluggable durable revocation boundary for later persistence work.
///
/// Once persistence exists, the runtime must query this state on every validation call rather
/// than relying only on the in-process map.
pub trait RevocationState: fmt::Debug {
    /// Returns whether the exact token has been persisted as revoked.
    fn is_revoked(&self, token: &ScopedTokenValue) -> bool;
    /// Stable serialized identity queried by durable state.
    fn token_id(&self, token: &ScopedTokenValue) -> String {
        token.as_str().to_string()
    }
}

/// No-op implementation for the current in-process phase.
#[derive(Debug, Default)]
pub struct NoPersistentRevocationState;

impl RevocationState for NoPersistentRevocationState {
    fn is_revoked(&self, _token: &ScopedTokenValue) -> bool {
        false
    }
}

/// Injectable monotonic clock for deterministic expiry tests.
pub trait MonotonicClock: fmt::Debug {
    /// Current monotonic instant.
    fn now(&self) -> Instant;
}

#[derive(Debug)]
struct SystemClock;

impl MonotonicClock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Issues, validates and revokes in-process Scoped Tokens.
#[derive(Debug)]
pub struct ScopedTokenManager {
    tokens: HashMap<ScopedTokenValue, ScopedToken>,
    revoked: BTreeMap<ScopedTokenValue, ()>,
    revocation_state: Box<dyn RevocationState + Send + Sync>,
    clock: Box<dyn MonotonicClock + Send + Sync>,
}

impl Default for ScopedTokenManager {
    fn default() -> Self {
        Self {
            tokens: HashMap::new(),
            revoked: BTreeMap::new(),
            revocation_state: Box::<NoPersistentRevocationState>::default(),
            clock: Box::new(SystemClock),
        }
    }
}

impl ScopedTokenManager {
    /// Creates a manager with no persistent revocation state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs a durable revocation-state adapter.
    pub fn with_revocation_state(mut self, state: Box<dyn RevocationState + Send + Sync>) -> Self {
        self.revocation_state = state;
        self
    }

    /// Replaces the clock without discarding issued tokens or durable revocation state.
    pub fn replace_clock(&mut self, clock: Box<dyn MonotonicClock + Send + Sync>) -> &mut Self {
        self.clock = clock;
        self
    }

    /// Issues an isolated Interactive Track token with an explicit TTL.
    pub fn issue_chat(&mut self, ttl: Duration) -> ScopedTokenValue {
        self.issue_internal(
            None,
            Track::Chat,
            BTreeSet::from([CHAT_SCOPE.to_string()]),
            ttl,
        )
    }

    /// Issues an isolated Background Track token bound to one Task and explicit scope set.
    pub fn issue_task(
        &mut self,
        task_id: TaskId,
        allowed_scopes: BTreeSet<String>,
        ttl: Duration,
    ) -> ScopedTokenValue {
        self.issue_internal(Some(task_id), Track::Task, allowed_scopes, ttl)
    }

    /// Validates existence, expiry, revocation, binding and required scopes.
    ///
    /// Revocation is checked from durable state on every call. Binding checks use the immutable
    /// token record, never caller-supplied identity. Callers must still perform registry
    /// track-scope and permission-handler checks before execution.
    pub fn validate(
        &self,
        token: &ScopedTokenValue,
        task_id: Option<&TaskId>,
        track: Track,
        required_scopes: &BTreeSet<String>,
    ) -> Result<&ScopedToken, ScopedTokenError> {
        let issued = self
            .tokens
            .get(token)
            .ok_or(ScopedTokenError::InvalidToken)?;

        if self.revoked.contains_key(token) || self.revocation_state.is_revoked(token) {
            return Err(ScopedTokenError::Revoked);
        }
        if self.clock.now() >= issued.expires_at {
            return Err(ScopedTokenError::Expired);
        }
        if issued.task_id.as_ref() != task_id {
            return Err(ScopedTokenError::TaskMismatch);
        }
        if issued.track != track {
            return Err(ScopedTokenError::TrackMismatch);
        }
        if !required_scopes.is_subset(&issued.allowed_scopes) {
            return Err(ScopedTokenError::ScopeDenied);
        }
        Ok(issued)
    }

    /// Revokes one token; revoking an already-revoked token remains successful.
    pub fn revoke(&mut self, token: &ScopedTokenValue) {
        self.revoked.insert(token.clone(), ());
    }

    /// Revokes the token whose SHA-256 (over the canonical JSON of its text) is `hash`;
    /// teardown paths that hold only the hash (never the plaintext) use this. An unknown
    /// hash is a no-op.
    pub fn revoke_hash(&mut self, hash: &str) {
        let token = self
            .tokens
            .iter()
            .find(|(token, _)| {
                crate::kernel::json_digest::canonical_sha256(&serde_json::json!(token.as_str()))
                    == hash
            })
            .map(|(token, _)| token.clone());
        if let Some(token) = token {
            self.revoke(&token);
        }
    }

    /// Returns a token's issued binding without validating expiry or revocation.
    pub fn binding(&self, token: &ScopedTokenValue) -> Option<&ScopedToken> {
        self.tokens.get(token)
    }

    /// Revokes all in-process tokens for a Task.
    pub fn revoke_task(&mut self, task_id: &TaskId) {
        let tokens = self
            .tokens
            .iter()
            .filter(|(_, binding)| binding.task_id.as_ref() == Some(task_id))
            .map(|(token, _)| token.clone())
            .collect::<Vec<_>>();
        for token in tokens {
            self.revoke(&token);
        }
    }

    /// Revokes all in-process Chat tokens.
    pub fn revoke_chat(&mut self) {
        let tokens = self
            .tokens
            .iter()
            .filter(|(_, binding)| binding.task_id.is_none() && binding.track == Track::Chat)
            .map(|(token, _)| token.clone())
            .collect::<Vec<_>>();
        for token in tokens {
            self.revoke(&token);
        }
    }

    /// Applies Task lifecycle rules for approval, suspension and terminal statuses.
    pub fn apply_task_status(&mut self, task_id: &TaskId, status: TaskStatus) {
        if matches!(
            status,
            TaskStatus::WaitingApproval
                | TaskStatus::Completed
                | TaskStatus::Failed
                | TaskStatus::Cancelled
                | TaskStatus::NeedsHumanCheck
        ) {
            self.revoke_task(task_id);
        }
    }

    fn issue_internal(
        &mut self,
        task_id: Option<TaskId>,
        track: Track,
        allowed_scopes: BTreeSet<String>,
        ttl: Duration,
    ) -> ScopedTokenValue {
        let token = ScopedTokenValue::generate();
        self.tokens.insert(
            token.clone(),
            ScopedToken {
                task_id,
                track,
                allowed_scopes,
                expires_at: self
                    .clock
                    .now()
                    .checked_add(ttl)
                    .expect("TTL overflows Instant"),
            },
        );
        token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FixedClock(Instant);

    impl MonotonicClock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }
    }

    #[derive(Debug)]
    struct PersistedRevocation {
        revoked: bool,
    }

    impl RevocationState for PersistedRevocation {
        fn is_revoked(&self, _token: &ScopedTokenValue) -> bool {
            self.revoked
        }
    }

    fn task_id(value: &str) -> TaskId {
        TaskId::new(value)
    }

    fn scopes(value: &str) -> BTreeSet<String> {
        BTreeSet::from([value.to_string()])
    }

    #[test]
    fn issues_unique_bound_tokens_and_redacts_debug() {
        let mut manager = ScopedTokenManager::new();
        let first = manager.issue_task(
            task_id("task-a"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );
        let second = manager.issue_task(
            task_id("task-b"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );

        assert_ne!(first, second);
        assert!(ScopedTokenValue::parse(first.0.as_str()).is_some());
        assert!(!format!("{first:?}").contains(first.0.as_str()));

        let binding = manager
            .validate(
                &first,
                Some(&task_id("task-a")),
                Track::Task,
                &scopes("workspace:read"),
            )
            .unwrap();
        assert_eq!(binding.task_id(), Some(&task_id("task-a")));
        assert_eq!(binding.track(), Track::Task);
        assert_eq!(binding.allowed_scopes(), &scopes("workspace:read"));
    }

    #[test]
    fn rejects_expired_tokens() {
        let start = Instant::now();
        let mut manager = ScopedTokenManager::new();
        manager.replace_clock(Box::new(FixedClock(start)));
        let token = manager.issue_task(
            task_id("task"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );
        manager.replace_clock(Box::new(FixedClock(start + Duration::from_secs(60))));

        assert_eq!(
            manager
                .validate(
                    &token,
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new(),
                )
                .unwrap_err(),
            ScopedTokenError::Expired
        );
    }

    #[test]
    fn rejects_unknown_malformed_and_revoked_tokens() {
        let mut manager = ScopedTokenManager::new();
        let token = manager.issue_task(
            task_id("task"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );

        assert_eq!(
            manager
                .validate(
                    &ScopedTokenValue("octog_scoped_not_a_token".to_string()),
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new(),
                )
                .unwrap_err(),
            ScopedTokenError::InvalidToken
        );
        assert_eq!(
            manager
                .validate(
                    &token,
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new()
                )
                .unwrap(),
            manager.tokens.get(&token).unwrap(),
        );

        manager.revoke(&token);
        assert_eq!(
            manager
                .validate(
                    &token,
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new()
                )
                .unwrap_err(),
            ScopedTokenError::Revoked
        );
    }

    #[test]
    fn enforces_task_chat_and_scope_isolation() {
        let mut manager = ScopedTokenManager::new();
        let task_token = manager.issue_task(
            task_id("task-a"),
            scopes("task:read"),
            Duration::from_secs(60),
        );
        let chat_token = manager.issue_chat(Duration::from_secs(60));

        assert_eq!(
            manager
                .validate(
                    &task_token,
                    Some(&task_id("task-b")),
                    Track::Task,
                    &BTreeSet::new(),
                )
                .unwrap_err(),
            ScopedTokenError::TaskMismatch
        );
        assert_eq!(
            manager
                .validate(&chat_token, None, Track::Task, &BTreeSet::new())
                .unwrap_err(),
            ScopedTokenError::TrackMismatch
        );
        assert_eq!(
            manager
                .validate(&chat_token, None, Track::Chat, &scopes("task:execute"),)
                .unwrap_err(),
            ScopedTokenError::ScopeDenied
        );
    }

    #[test]
    fn lifecycle_statuses_revoke_tokens_immediately() {
        for status in [
            TaskStatus::WaitingApproval,
            TaskStatus::Completed,
            TaskStatus::Failed,
            TaskStatus::Cancelled,
            TaskStatus::NeedsHumanCheck,
        ] {
            let mut manager = ScopedTokenManager::new();
            let token = manager.issue_task(
                task_id("task"),
                scopes("workspace:read"),
                Duration::from_secs(60),
            );
            manager.apply_task_status(&task_id("task"), status);

            assert_eq!(
                manager
                    .validate(
                        &token,
                        Some(&task_id("task")),
                        Track::Task,
                        &BTreeSet::new()
                    )
                    .unwrap_err(),
                ScopedTokenError::Revoked,
                "status {status:?} did not revoke"
            );
        }
    }

    #[test]
    fn durable_revocation_is_checked_on_every_validation() {
        let start = Instant::now();
        let mut manager = ScopedTokenManager::new()
            .with_revocation_state(Box::new(PersistedRevocation { revoked: true }));
        manager.replace_clock(Box::new(FixedClock(start)));
        let token = manager.issue_task(
            task_id("task"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );

        assert_eq!(
            manager
                .validate(
                    &token,
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new()
                )
                .unwrap_err(),
            ScopedTokenError::Revoked
        );
    }

    #[test]
    fn expiring_after_durable_revocation_reports_revocation() {
        let start = Instant::now();
        let mut manager = ScopedTokenManager::new()
            .with_revocation_state(Box::new(PersistedRevocation { revoked: true }));
        manager.replace_clock(Box::new(FixedClock(start)));
        let token = manager.issue_task(
            task_id("task"),
            scopes("workspace:read"),
            Duration::from_secs(60),
        );
        manager.replace_clock(Box::new(FixedClock(start + Duration::from_secs(61))));

        assert_eq!(
            manager
                .validate(
                    &token,
                    Some(&task_id("task")),
                    Track::Task,
                    &BTreeSet::new()
                )
                .unwrap_err(),
            ScopedTokenError::Revoked
        );
    }
}
