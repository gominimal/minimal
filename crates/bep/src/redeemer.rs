//! The redeemer `bep serve` installs: the I/O shell around [`redeem::decide`].
//!
//! The redeemer never logs or returns the credential except in [`Verdict::Admit`], which the
//! forwarder substitutes and zeroes. A revoked value is refused before any sign-in reference is
//! resolved.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::audit::Mapping;
use crate::boxes::BoxRegistry;
use crate::control::Registry;
use crate::forward::{
    Ran, Redeemed, Redeemer, SEALED_HEADER_MISPLACED, SingleFlight, StoreAdmit, Verdict,
};
use crate::handle::{self, Handle, Rules, StoreRule};
use crate::keys::HeldKey;
use crate::listener;
use crate::module::Module;
use crate::redeem::{
    self, Attribution, Authority, Decision, Redemption, RequestAuthority, Unsealed,
};
use crate::seal::{self, Binding, Breadth, MemberKind, OpenError, Opened};
use crate::signin::{self, Keychain, NoTokenEndpoint, RenewError, Resolved, TokenEndpoint};
use client_config::github_scope::Narrowing;

/// The audit marker of an admitted redemption whose sign-in reference resolves to no live
/// sign-in.
pub const SIGN_IN_REQUIRED: &str = "github_sign_in_required";

/// The audit marker of a sign-in reference whose breadth and signed handle
/// disagree: a `narrow` member whose handle names no narrowing, or a `full`
/// member whose handle names one.
pub const BREADTH_MISMATCH: &str = "github_breadth_mismatch";

/// The audit marker of a `narrow` sign-in reference for which GitHub gave
/// no narrowed token, or gave one with other permissions than the handle
/// names.
pub const NARROWING_FAILED: &str = "github_narrowing_failed";

/// The audit marker of a request on a `host_ip` cohort delivery whose sealed value names no live
/// `host_ip` box of this host.
pub const COHORT_MISATTRIBUTED: &str = "cohort_misattributed";

/// The box ids that the revocations in force name.
pub type Revocations = Arc<RwLock<Vec<String>>>;

/// The source of the current `[secret-store-rules]`, asked at each request.
pub type StoreRules = Arc<dyn Rules + Send + Sync>;

/// The clock, in seconds since the Unix epoch.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

/// The redemption decision over this host's proxy key, the registered
/// client keys, the box registry and the sign-in item.
pub struct BoxRedeemer<K, C> {
    key: K,
    node: String,
    module: Module,
    clients: Registry,
    boxes: BoxRegistry,
    keychain: C,
    revocations: Revocations,
    rules: StoreRules,
    clock: Clock,
    endpoint: Arc<dyn TokenEndpoint>,
    renewals: SingleFlight<Result<Resolved, RenewError>>,
    /// When the last renewal of each item failed, by instance. Within
    /// [`RENEW_RETRY_AFTER_SECS`] of it, no request calls GitHub again.
    failed_renewals: Mutex<HashMap<String, u64>>,
    /// The narrowed tokens GitHub gave, by the sign-in reference's
    /// identifier and the narrowing.
    narrowed: Mutex<HashMap<NarrowedKey, HeldNarrowed>>,
    /// One request at a time asks GitHub for a narrowed token.
    narrowings: SingleFlight<Option<Zeroizing<String>>>,
    /// When GitHub last gave no narrowed token, for each key and the
    /// SHA-256 of the sign-in token it was asked with. Within
    /// [`NARROW_RETRY_AFTER_SECS`] of it, no request with that sign-in
    /// token asks GitHub again.
    failed_narrowings: Mutex<HashMap<(NarrowedKey, String), u64>>,
}

/// A held narrowed token's key: the sign-in reference's identifier and the
/// narrowing.
type NarrowedKey = (String, Narrowing);

/// A narrowed token GitHub gave.
struct HeldNarrowed {
    token: Zeroizing<String>,
    /// The SHA-256 of the sign-in token it was narrowed from. A request
    /// that holds another sign-in token does not get it.
    parent: String,
    /// The time the token is used until.
    until: u64,
}

/// How long a narrowed token is used when GitHub gives no expiry for it.
pub const NARROWED_TTL_SECS: u64 = 10 * 60;

/// How long the proxy waits after GitHub gave no narrowed token before it
/// asks again for the same sign-in token and narrowing. A permission the
/// App's installation has not accepted stays refused, and each attempt can
/// take up to 30 seconds, so a request in this window does not retry.
pub const NARROW_RETRY_AFTER_SECS: u64 = 60;

/// How long the proxy waits after a failed renewal of an item before it asks
/// GitHub again. A refused refresh token stays refused, and each attempt
/// can take up to 30 seconds, so a request in this window does not retry.
pub const RENEW_RETRY_AFTER_SECS: u64 = 60;

impl<K, C> std::fmt::Debug for BoxRedeemer<K, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoxRedeemer")
            .field("node", &self.node)
            .field("module", &self.module.id)
            .finish_non_exhaustive()
    }
}

struct Facts {
    redemption: Redemption<String, String>,
    identifier: Option<String>,
    kind: Option<MemberKind>,
    /// The opened member's breadth, or `None` when the value did not open.
    breadth: Option<Breadth>,
    /// The narrowing the member's verified handle names, if any.
    narrowing: Option<Narrowing>,
    /// The handle's `jti` for the audit record, or empty when the value did
    /// not open or the handle does not parse.
    jti: String,
    misattributed: bool,
    /// The box the audit record names: the flow's own box, or for a cohort delivery the live
    /// `host_ip` box the value names, else the cohort id. It is read from the same cohort
    /// snapshot as `misattributed`.
    subject: String,
}

impl<K: HeldKey, C: Keychain> BoxRedeemer<K, C> {
    /// A redeemer that opens values under `key` for Box Host `node` and `module`. It verifies
    /// handles under `clients`, reads each box from `boxes`, and resolves sign-in references from
    /// `keychain`. The clock is the system clock.
    #[must_use]
    pub fn new(
        key: K,
        node: impl Into<String>,
        module: Module,
        clients: Registry,
        boxes: BoxRegistry,
        keychain: C,
    ) -> Self {
        Self {
            key,
            node: node.into(),
            module,
            clients,
            boxes,
            keychain,
            revocations: Revocations::default(),
            rules: Arc::new(Vec::<StoreRule>::new()),
            clock: system_clock(),
            endpoint: Arc::new(NoTokenEndpoint),
            renewals: SingleFlight::default(),
            failed_renewals: Mutex::new(HashMap::new()),
            narrowed: Mutex::new(HashMap::new()),
            narrowings: SingleFlight::default(),
            failed_narrowings: Mutex::new(HashMap::new()),
        }
    }

    /// This redeemer, with `endpoint` as GitHub's token endpoint, which
    /// renews an expiring sign-in. With none, an expired token is
    /// refused.
    #[must_use]
    pub fn with_token_endpoint(mut self, endpoint: Arc<dyn TokenEndpoint>) -> Self {
        self.endpoint = endpoint;
        self
    }

    /// This redeemer, with `revocations` as the revocations in force.
    #[must_use]
    pub fn with_revocations(mut self, revocations: Revocations) -> Self {
        self.revocations = revocations;
        self
    }

    /// This redeemer, with `rules` as the current `[secret-store-rules]`.
    /// With none, no store member is admitted.
    #[must_use]
    pub fn with_rules(mut self, rules: StoreRules) -> Self {
        self.rules = rules;
        self
    }

    /// This redeemer, with `clock` as its clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    fn open(&self, box_id: &str, sealed: &str, now: u64) -> Result<Opened, OpenError> {
        seal::open_held(
            &self.key,
            sealed,
            &Binding {
                box_id: box_id.to_owned(),
                host: self.node.clone(),
                module: self.module.id.to_owned(),
                now,
            },
        )
    }

    /// The cohort box to bind the one open of `sealed` to.
    ///
    /// The header's `sub` is not authenticated here, but the open authenticates it: an open bound
    /// to a box that the value does not carry fails as [`Unsealed::OtherBox`]. When `sub` names no
    /// cohort box, or the header does not parse, the target is the first cohort box. `None` means
    /// the cohort is empty.
    fn cohort_target(cohort: &[String], sealed: &str) -> Option<String> {
        let carried = Self::carried_box(sealed);
        carried
            .filter(|id| cohort.contains(id))
            .or_else(|| cohort.first().cloned())
    }

    /// The box a request on a `host_ip` cohort delivery is for: the box the value's `sub` names,
    /// when that is a live `host_ip` box of this host. The open bound to the box authenticates
    /// the `sub`.
    fn cohort_member(&self, sealed: &str) -> Option<String> {
        Self::carried_box(sealed).filter(|id| self.boxes.cohort().contains(id))
    }

    /// The `sub` member of the protected header of `sealed`, read with no key and no check.
    fn carried_box(sealed: &str) -> Option<String> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        #[derive(serde::Deserialize)]
        struct Sub {
            sub: String,
        }
        if sealed.len() > seal::MAX_SEALED_LEN {
            return None;
        }
        let header = URL_SAFE_NO_PAD.decode(sealed.split('.').next()?).ok()?;
        serde_json::from_slice::<Sub>(&header).ok().map(|h| h.sub)
    }

    /// An open error that no check of [`redeem::decide`] names is refused as undecryptable.
    fn unsealed(result: Result<Opened, OpenError>) -> (Unsealed<String>, Option<Opened>) {
        let opened = result.as_ref().ok().cloned();
        match Unsealed::from_open(result) {
            Ok(unsealed) => (unsealed, opened),
            Err(error) => {
                tracing::debug!(%error, "the sealed value did not open");
                (Unsealed::Undecryptable, None)
            }
        }
    }

    /// Gathers the facts [`redeem::decide`] reads for one request.
    ///
    /// The revoked set is the revocations in force that cover the box id the value names
    /// ([`crate::revoke::in_force_for`]). For a store member, the bound set is the handle's
    /// `upstream` and the current set is the current rule's authorities, so the checks that read a
    /// module's host sets read those.
    fn facts(
        &self,
        box_id: &str,
        authority: &Authority<String>,
        request: &RequestAuthority<String>,
        sealed: &str,
        now: u64,
    ) -> Facts {
        // A cohort delivery names no box. The request is attributed to the cohort, and its egress
        // re-check and audit subject are the box the value names, which must be a live `host_ip`
        // box of this host.
        let cohort_delivery = listener::is_cohort_box_id(box_id);
        let member = if cohort_delivery {
            self.cohort_member(sealed)
        } else {
            None
        };
        let misattributed = cohort_delivery && member.is_none();
        let attribution = if cohort_delivery {
            Attribution::HostIpCohort
        } else {
            self.boxes.attribution(box_id)
        };
        let subject = member.as_deref().unwrap_or(box_id).to_owned();
        let egress = self.boxes.egress(&subject);
        tracing::debug!(
            attribution = if matches!(attribution, Attribution::HostIpCohort) {
                "cohort"
            } else {
                "box"
            },
            subject = subject.as_str(),
            misattributed,
            "attributed a sealed value"
        );
        let (unsealed, opened, named_box_in_cohort) = match &attribution {
            _ if misattributed => (Unsealed::OtherBox, None, false),
            Attribution::HostIpCohort if cohort_delivery => {
                let member = member.as_deref().unwrap_or_default();
                let (unsealed, opened) = Self::unsealed(self.open(member, sealed, now));
                let named = unsealed != Unsealed::OtherBox;
                (unsealed, opened, named)
            }
            Attribution::OwnIp(sender) => {
                let (unsealed, opened) = Self::unsealed(self.open(sender, sealed, now));
                (unsealed, opened, false)
            }
            // The open is bound once, to the cohort box the value's header names, so a request
            // costs one key agreement whatever the cohort's size.
            Attribution::HostIpCohort => match Self::cohort_target(&self.boxes.cohort(), sealed) {
                None => (Unsealed::OtherBox, None, false),
                Some(member) => {
                    let (unsealed, opened) = Self::unsealed(self.open(&member, sealed, now));
                    let named = unsealed != Unsealed::OtherBox;
                    (unsealed, opened, named)
                }
            },
            Attribution::NoLiveBox => {
                let (unsealed, opened) = Self::unsealed(self.open(box_id, sealed, now));
                (unsealed, opened, false)
            }
        };
        let current_set: Vec<Authority<String>> = self
            .module
            .hosts
            .iter()
            .map(|a| Authority {
                host: a.host.to_owned(),
                port: a.port,
            })
            .collect();
        let kind = opened.as_ref().map(|opened| opened.member.kind);
        let breadth = opened.as_ref().map(|opened| opened.member.breadth);
        let (bound_set, current_set, handle, identifier, jti, narrowing) = match &opened {
            Some(opened) => {
                let read = {
                    let clients = self.clients.read().unwrap_or_else(PoisonError::into_inner);
                    handle::read_opened(opened, &clients, &*self.rules, &self.module, now)
                };
                let (bound_set, current_set) = match opened.member.kind {
                    MemberKind::Store => (
                        read.handle.authorities.clone(),
                        read.handle
                            .rule
                            .as_ref()
                            .map(|rule| rule.authorities.clone())
                            .unwrap_or_default(),
                    ),
                    // Only the module's current host-set version is known, so a value sealed under
                    // another version has an empty bound set.
                    MemberKind::SignIn => {
                        let bound_set =
                            if opened.context.host_set_version == self.module.host_set_version {
                                current_set.clone()
                            } else {
                                Vec::new()
                            };
                        (bound_set, current_set)
                    }
                };
                // The audit record carries the handle's `jti` as its correlation id. The `jti` is
                // the claim even when the signature does not verify, so a refusal of a forged
                // handle still correlates. `decide` admits only a verified handle.
                (
                    bound_set,
                    current_set,
                    read.handle,
                    read.identifier,
                    read.jti.unwrap_or_default(),
                    read.narrowing,
                )
            }
            None => (
                Vec::new(),
                current_set,
                Handle {
                    verified: false,
                    bound: false,
                    exp: 0,
                    authorities: Vec::new(),
                    inject: None,
                    rule: None,
                },
                None,
                String::new(),
                None,
            ),
        };
        let revoked = {
            let set = self
                .revocations
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            // The value's own box id, which differs from the source's for a cohort member. A value
            // that did not open names no box, and `decide` refuses it before it reads this set.
            match &unsealed {
                Unsealed::Opened { box_id: named, .. } => crate::revoke::in_force_for(&set, named)
                    .into_iter()
                    .cloned()
                    .collect::<Vec<String>>(),
                _ => Vec::new(),
            }
        };
        Facts {
            redemption: Redemption {
                unsealed,
                attribution,
                named_box_in_cohort,
                now,
                revoked,
                authority: authority.clone(),
                bound_set,
                current_set,
                request: request.clone(),
                egress,
                handle,
            },
            identifier,
            kind,
            breadth,
            narrowing,
            jti,
            misattributed,
            subject,
        }
    }

    fn sign_in_verdict(&self, box_id: &str, facts: Facts, now: u64) -> Verdict {
        if facts.misattributed {
            tracing::debug!(box_id, "sealed value refused: it names no live host_ip box");
            return Verdict::Refuse(COHORT_MISATTRIBUTED);
        }
        let verdict = match redeem::decide(&facts.redemption) {
            Decision::Refuse(check) => Verdict::Refuse(check.marker()),
            decision @ Decision::Admit { .. } => {
                let identifier = facts.identifier.unwrap_or_default();
                // The member's breadth says whether its handle names a
                // narrowing, and the handle says which.
                let narrowing = match (facts.breadth, facts.narrowing) {
                    (Some(Breadth::Full), None) => None,
                    (Some(Breadth::Narrow), Some(narrowing)) => Some(narrowing),
                    _ => {
                        tracing::debug!(box_id, "the member's breadth and its handle disagree");
                        return Verdict::Refuse(BREADTH_MISMATCH);
                    }
                };
                let Some((token, renewed)) = self.credential(&identifier, now) else {
                    return Verdict::Refuse(SIGN_IN_REQUIRED);
                };
                let credential = match &narrowing {
                    None => token,
                    Some(narrowing) => {
                        match self.narrow(&identifier, &token, narrowing, now) {
                            Some(narrowed) => narrowed,
                            // The renewal happened, so it is still audited.
                            None if renewed => {
                                return Verdict::RefuseRenewed {
                                    marker: NARROWING_FAILED,
                                    identifier,
                                };
                            }
                            None => return Verdict::Refuse(NARROWING_FAILED),
                        }
                    }
                };
                Verdict::Admit {
                    credential,
                    identifier,
                    mapping: Mapping::ModuleUnmapped,
                    renewed,
                    marker: decision.marker(),
                    cohort_attributed: decision.cohort_attributed(),
                }
            }
        };
        tracing::debug!(box_id, ?verdict, jti = ?facts.jti, "sealed value decided");
        verdict
    }

    /// The token narrowed to `narrowing` for the sign-in reference
    /// `identifier`, from its whole-sign-in `token`. A narrowed token that
    /// GitHub gave earlier for the same `token` is used until
    /// [`signin::RENEW_WITHIN_SECS`] before its expiry, or for
    /// [`NARROWED_TTL_SECS`] when GitHub gave no expiry. One narrowed from
    /// another token is never given: the sign-in has renewed since. Gives
    /// `None` when GitHub gives no narrowed token, or one whose permissions
    /// are not the ones asked for, and for [`NARROW_RETRY_AFTER_SECS`]
    /// after that without asking GitHub again with the same `token`.
    ///
    /// One request at a time asks GitHub for a key. A request that finds
    /// one asking waits for its outcome and does not ask again.
    fn narrow(
        &self,
        identifier: &str,
        token: &str,
        narrowing: &Narrowing,
        now: u64,
    ) -> Option<Zeroizing<String>> {
        let key = (identifier.to_owned(), narrowing.clone());
        let parent = crate::audit::line_hash(token);
        if let Some(held) = self.held_narrowed(&key, &parent, now) {
            return Some(held);
        }
        let flight = format!("{identifier} {parent} {narrowing:?}");
        let ran = self.narrowings.run(&flight, || {
            // A run that ended after this request looked left its token,
            // or its failure.
            if let Some(held) = self.held_narrowed(&key, &parent, now) {
                return Some(held);
            }
            let backed_off = self
                .failed_narrowings
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(key.clone(), parent.clone()))
                .is_some_and(|failed| now < failed.saturating_add(NARROW_RETRY_AFTER_SECS));
            if backed_off {
                return None;
            }
            self.ask_narrowed(&key, token, parent.clone(), now)
        });
        match ran {
            Ran::Led(narrowed) | Ran::Waited(narrowed) => narrowed,
            Ran::Abandoned => None,
            Ran::TimedOut => {
                tracing::warn!(
                    "the GitHub narrowing in flight did not end in time; the request is refused"
                );
                None
            }
        }
    }

    /// The held narrowed token for `key` that was narrowed from the sign-in
    /// token whose SHA-256 is `parent`. Drops each token that is past its
    /// time.
    fn held_narrowed(
        &self,
        key: &NarrowedKey,
        parent: &str,
        now: u64,
    ) -> Option<Zeroizing<String>> {
        let mut held = self.narrowed.lock().unwrap_or_else(PoisonError::into_inner);
        held.retain(|_, narrowed| now < narrowed.until);
        held.get(key)
            .filter(|narrowed| narrowed.parent == parent)
            .map(|narrowed| narrowed.token.clone())
    }

    /// True when the held sign-in token is the one whose SHA-256 is
    /// `parent`.
    fn holds_sign_in(&self, parent: &str) -> bool {
        matches!(
            self.keychain.material(),
            Ok(Some(material)) if crate::audit::line_hash(&material.access_token) == parent
        )
    }

    /// Drop the narrowed tokens of the sign-in reference `identifier` that
    /// were not narrowed from `token`.
    fn drop_narrowed_from_others(&self, identifier: &str, token: &str) {
        let parent = crate::audit::line_hash(token);
        self.narrowed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(held, _), narrowed| held != identifier || narrowed.parent == parent);
    }

    /// Ask GitHub for the token of `key`, narrowed from `token`, whose
    /// SHA-256 is `parent`. Records when GitHub gives none. Holds the token
    /// GitHub gives when `token` is still the held sign-in token after the
    /// call, and then drops the sign-in reference's tokens that were
    /// narrowed from another one. A sign-in that renewed during the call
    /// leaves nothing held.
    fn ask_narrowed(
        &self,
        key: &NarrowedKey,
        token: &str,
        parent: String,
        now: u64,
    ) -> Option<Zeroizing<String>> {
        let narrowing = &key.1;
        match self.endpoint.narrow(token, narrowing) {
            Ok(narrowed) => {
                self.failed_narrowings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(key.clone(), parent.clone()));
                let until = narrowed.expires_at.map_or(now + NARROWED_TTL_SECS, |at| {
                    at.saturating_sub(signin::RENEW_WITHIN_SECS)
                });
                let token = Zeroizing::new(narrowed.token.clone());
                // The lock is taken before the sign-in is read, so a renewal
                // either wrote its token before the read or drops this
                // token after the insert.
                let mut held = self.narrowed.lock().unwrap_or_else(PoisonError::into_inner);
                if now < until && self.holds_sign_in(&parent) {
                    held.retain(|(identifier, _), narrowed| {
                        *identifier != key.0 || narrowed.parent == parent
                    });
                    held.insert(
                        key.clone(),
                        HeldNarrowed {
                            token: token.clone(),
                            parent,
                            until,
                        },
                    );
                }
                drop(held);
                tracing::info!(
                    owner = %narrowing.owner,
                    repositories = narrowing.repositories.len(),
                    "GitHub gave a narrowed token"
                );
                Some(token)
            }
            Err(error) => {
                // The call can take 30 seconds, and the back-off starts
                // when it ends.
                let failed = (self.clock)();
                let mut failures = self
                    .failed_narrowings
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                failures.retain(|_, at| failed < at.saturating_add(NARROW_RETRY_AFTER_SECS));
                failures.insert((key.clone(), parent), failed);
                drop(failures);
                tracing::warn!(%error, owner = %narrowing.owner, "GitHub gave no narrowed token");
                None
            }
        }
    }

    /// Nothing is read here: an admitted member names the store, the identifier and the injection
    /// form, and the forwarder reads the value.
    fn store_decision(box_id: &str, facts: Facts) -> Redeemed {
        let decided = match redeem::decide(&facts.redemption) {
            Decision::Refuse(check) => Redeemed::Verdict(Verdict::Refuse(check.marker())),
            decision @ Decision::Admit { .. } => {
                let reference = facts
                    .identifier
                    .as_deref()
                    .and_then(|identifier| identifier.split_once(':'));
                match (reference, facts.redemption.handle.inject) {
                    (Some((store, id)), Some(inject)) => Redeemed::Store(StoreAdmit {
                        store: store.to_owned(),
                        id: id.to_owned(),
                        inject,
                        mapping: Mapping::ModuleUnmapped,
                        marker: decision.marker(),
                        cohort_attributed: decision.cohort_attributed(),
                    }),
                    // A checked store handle names both, so this is not
                    // reached. It refuses rather than inject nothing.
                    _ => Redeemed::Verdict(Verdict::Refuse(
                        redeem::Check::StoreHandleInvalid.marker(),
                    )),
                }
            }
        };
        match &decided {
            Redeemed::Store(admit) => tracing::debug!(
                box_id,
                store = %admit.store,
                id = %admit.id,
                "store reference admitted"
            ),
            Redeemed::Verdict(verdict) => {
                tracing::debug!(box_id, ?verdict, "store reference decided")
            }
        }
        decided
    }

    /// The credential the sign-in reference `identifier` names, when the held sign-in is that one,
    /// and whether this request renewed it. A token that has expired or expires within 5 minutes
    /// is renewed first, one renewal in flight per item.
    fn credential(&self, identifier: &str, now: u64) -> Option<(Zeroizing<String>, bool)> {
        let instance = identifier
            .strip_prefix(self.module.id)
            .and_then(|rest| rest.strip_prefix(':'))?;
        let metadata = match self.keychain.metadata() {
            Ok(Some(metadata)) => metadata,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(%error, "the sign-in item was not read");
                return None;
            }
        };
        if metadata.instance != instance {
            return None;
        }
        if metadata.needs_renewal(now) && !self.renewal_backed_off(instance, now) {
            let ran = self.renewals.run(instance, || {
                let outcome = signin::renew(&self.keychain, self.endpoint.as_ref(), instance, now);
                self.record_renewal(instance, &outcome, now);
                if let Ok(resolved) = &outcome {
                    self.drop_narrowed_from_others(identifier, &resolved.token);
                }
                outcome
            });
            return match ran {
                Ran::Led(Ok(resolved)) => Some((resolved.token, resolved.renewed)),
                Ran::Waited(Ok(resolved)) => Some((resolved.token, false)),
                Ran::Led(Err(error)) | Ran::Waited(Err(error)) => {
                    tracing::debug!(%error, "the sign-in reference resolved to no token");
                    None
                }
                Ran::Abandoned => None,
                Ran::TimedOut => {
                    tracing::warn!(
                        "the sign-in renewal in flight did not end in time; the request is refused"
                    );
                    None
                }
            };
        }
        if now >= metadata.token_expires_at {
            // A renewal failed within the back-off, and the token expired.
            tracing::debug!("the sign-in reference resolved to an expired token");
            return None;
        }
        match self.keychain.material() {
            Ok(Some(material)) if material.instance == instance => {
                Some((Zeroizing::new(material.access_token.clone()), false))
            }
            Ok(_) => None,
            Err(error) => {
                tracing::warn!(%error, "the sign-in item was not read");
                None
            }
        }
    }
}

impl<K, C> BoxRedeemer<K, C> {
    fn renewal_backed_off(&self, instance: &str, now: u64) -> bool {
        self.failed_renewals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(instance)
            .is_some_and(|&failed| now < failed.saturating_add(RENEW_RETRY_AFTER_SECS))
    }

    fn record_renewal(&self, instance: &str, outcome: &Result<Resolved, RenewError>, now: u64) {
        let mut failed = self
            .failed_renewals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match outcome {
            // A renewed token, or a token that another renewal already wrote
            // with time to live. Nothing failed.
            Ok(resolved) if !resolved.failed => {
                failed.remove(instance);
            }
            _ => {
                failed.insert(instance.to_owned(), now);
            }
        }
    }
}

impl<K, C> Redeemer for BoxRedeemer<K, C>
where
    K: HeldKey + Send + Sync,
    C: Keychain + Send + Sync,
{
    /// The declared egress of `box_id`. For a cohort delivery, which names no box, this is the
    /// union of the live `host_ip` boxes' egress, the reach of the shared address, so the proxy
    /// admits nothing the cohort cannot reach directly. A request that carries a sealed value is
    /// checked again against the egress of the box the value names.
    fn egress(&self, box_id: &str) -> Vec<Authority<String>> {
        if !listener::is_cohort_box_id(box_id) {
            return self.boxes.egress(box_id);
        }
        let mut union: Vec<Authority<String>> = Vec::new();
        for member in self.boxes.cohort() {
            for authority in self.boxes.egress(&member) {
                if !union.contains(&authority) {
                    union.push(authority);
                }
            }
        }
        union
    }

    fn redeem(
        &self,
        box_id: &str,
        authority: &Authority<String>,
        request: &RequestAuthority<String>,
        sealed: &str,
    ) -> Verdict {
        self.redeem_with_jti(box_id, authority, request, sealed).0
    }

    fn redeem_with_jti(
        &self,
        box_id: &str,
        authority: &Authority<String>,
        request: &RequestAuthority<String>,
        sealed: &str,
    ) -> (Verdict, String) {
        let now = (self.clock)();
        let facts = self.facts(box_id, authority, request, sealed, now);
        let jti = facts.jti.clone();
        (self.sign_in_verdict(box_id, facts, now), jti)
    }

    /// An admitted store member is [`Redeemed::Store`], and the forwarder checks that `header` is
    /// where the rule's injection form puts the value. Any other value in a header other than
    /// `Authorization` is refused as [`SEALED_HEADER_MISPLACED`] before it is decided, so no
    /// sign-in is read or renewed for it.
    fn redeem_reference(
        &self,
        box_id: &str,
        authority: &Authority<String>,
        request: &RequestAuthority<String>,
        sealed: &str,
        header: &str,
    ) -> (Redeemed, String) {
        let (redeemed, jti, _subject) =
            self.redeem_attributed(box_id, authority, request, sealed, header);
        (redeemed, jti)
    }

    /// Decides as [`Self::redeem_reference`] does. The subject comes from the same
    /// [`Self::facts`] as the verdict, so one cohort read decides both.
    fn redeem_attributed(
        &self,
        box_id: &str,
        authority: &Authority<String>,
        request: &RequestAuthority<String>,
        sealed: &str,
        header: &str,
    ) -> (Redeemed, String, String) {
        let now = (self.clock)();
        let facts = self.facts(box_id, authority, request, sealed, now);
        let jti = facts.jti.clone();
        let subject = facts.subject.clone();
        if facts.misattributed {
            return (
                Redeemed::Verdict(self.sign_in_verdict(box_id, facts, now)),
                jti,
                subject,
            );
        }
        if facts.kind == Some(MemberKind::Store) {
            return (Self::store_decision(box_id, facts), jti, subject);
        }
        if !header.eq_ignore_ascii_case("authorization") {
            return (
                Redeemed::Verdict(Verdict::Refuse(SEALED_HEADER_MISPLACED)),
                String::new(),
                subject,
            );
        }
        (
            Redeemed::Verdict(self.sign_in_verdict(box_id, facts, now)),
            jti,
            subject,
        )
    }
}

#[cfg(test)]
fn marker(decision: Decision) -> Option<&'static str> {
    match decision {
        Decision::Admit { .. } => None,
        Decision::Refuse(check) => Some(check.marker()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use p256::ecdsa::SigningKey;
    use proptest::prelude::*;

    use super::*;
    use crate::audit::{Decision as Record, Outcome};
    use crate::boxes::{Boxes, Stance};
    use crate::forward::{Flow, HalfEnd, Validated, forward_requests};
    use crate::handle::{Claims, ClientKeys, Inject};
    use crate::keys::memory::{MemoryKey, MemoryStore};
    use crate::keys::{KeyStore, Role};
    use crate::module::GITHUB;
    use crate::proxy::AuditWriter;
    use crate::redeem::Check;
    use crate::seal::{Breadth, Context, Member, MemberKind, MemberList, Mode};
    use crate::signin::{Flow as SignInFlow, Material, MemoryKeychain, Metadata};

    const NOW: u64 = 1_800_000_000;
    const NODE: &str = "node-1";
    const INSTANCE: &str = "0123456789abcdef0123456789abcdef";
    const TOKEN: &str = "ghu_the_real_token";
    const REFRESH: &str = "ghr_refresh";

    struct World<K = MemoryKey, C = MemoryKeychain> {
        redeemer: Arc<BoxRedeemer<K, C>>,
        boxes: BoxRegistry,
        revocations: Revocations,
        sealing: seal::ProxyPublicKey,
        client: SigningKey,
    }

    fn github() -> Vec<Authority<String>> {
        GITHUB
            .hosts
            .iter()
            .map(|a| Authority {
                host: a.host.to_owned(),
                port: a.port,
            })
            .collect()
    }

    fn api() -> Authority<String> {
        Authority {
            host: "api.github.com".into(),
            port: 443,
        }
    }

    fn new_world() -> World {
        new_world_with(|key| key)
    }

    fn new_world_with<K: HeldKey>(wrap: impl FnOnce(MemoryKey) -> K) -> World<K> {
        let store = MemoryStore::default();
        let key = wrap(store.generate(Role::Sealing).unwrap());
        let keychain = MemoryKeychain::default();
        seed(&keychain, NOW + 3600, NOW + 7200);
        world_over(key, keychain, |redeemer| redeemer)
    }

    fn seed(keychain: &dyn Keychain, token_expires_at: u64, refresh_expires_at: u64) {
        keychain
            .write(
                &Metadata {
                    account: "octocat".into(),
                    instance: INSTANCE.into(),
                    flow: SignInFlow::Device,
                    token_expires_at,
                    refresh_expires_at,
                },
                &Material {
                    instance: INSTANCE.into(),
                    access_token: TOKEN.into(),
                    refresh_token: REFRESH.into(),
                },
            )
            .unwrap();
    }

    fn world_over<K: HeldKey, C: Keychain>(
        key: K,
        keychain: C,
        configure: impl FnOnce(BoxRedeemer<K, C>) -> BoxRedeemer<K, C>,
    ) -> World<K, C> {
        let sealing = key.public();
        let client = SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
        let mut keys = ClientKeys::new();
        keys.register(&client.verifying_key().to_sec1_bytes())
            .unwrap();
        let boxes: BoxRegistry = Arc::new(Boxes::new());
        let revocations = Revocations::default();
        let redeemer = BoxRedeemer::new(
            key,
            NODE,
            GITHUB,
            Arc::new(RwLock::new(keys)),
            Arc::clone(&boxes),
            keychain,
        )
        .with_revocations(Arc::clone(&revocations))
        .with_clock(Arc::new(|| NOW));
        World {
            redeemer: Arc::new(configure(redeemer)),
            boxes,
            revocations,
            sealing,
            client,
        }
    }

    fn sealed_for<K, C>(world: &World<K, C>, box_id: &str, expiry: u64, version: u32) -> String {
        sealed_on(world, NODE, box_id, expiry, version)
    }

    fn sealed_on<K, C>(
        world: &World<K, C>,
        node: &str,
        box_id: &str,
        expiry: u64,
        version: u32,
    ) -> String {
        let jws = handle::sign(
            &world.client,
            &Claims {
                sub: box_id.into(),
                node_id: node.into(),
                store: GITHUB.id.into(),
                id: INSTANCE.into(),
                authorities: GITHUB.hosts.iter().map(|a| a.host.to_owned()).collect(),
                inject: None::<Inject>,
                iat: NOW - 10,
                exp: NOW + 3600,
                jti: "jti-1".into(),
                github: None,
            },
        );
        seal::seal(
            &world.sealing,
            &Context {
                box_id: box_id.into(),
                host: node.into(),
                module: GITHUB.id.into(),
                host_set_version: version,
                mode: Mode::User,
                iat: NOW - 10,
                expiry,
                kid: world.sealing.kid(),
            },
            &MemberList {
                members: vec![Member {
                    kind: MemberKind::SignIn,
                    breadth: Breadth::Full,
                    jws: Zeroizing::new(jws),
                    exp: None,
                }],
                default_owner: None,
            },
        )
        .unwrap()
    }

    fn send<C: Keychain + Send + Sync + 'static>(
        world: &World<MemoryKey, C>,
        box_id: &str,
        authority: &Authority<String>,
        host: &str,
        sealed: &str,
    ) -> (String, HalfEnd, Vec<Record>) {
        let records = Arc::new(std::sync::Mutex::new(Vec::<Record>::new()));
        let audit: Arc<dyn AuditWriter> = records.clone();
        let redeemer: Arc<dyn Redeemer> = world.redeemer.clone();
        let flow = Flow::new(
            box_id,
            authority.clone(),
            audit,
            redeemer,
            Validated::unchecked(()).proof(),
        );
        let request =
            format!("GET /user HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {sealed}\r\n\r\n");
        let mut client = Cursor::new(request.into_bytes());
        let mut upstream = Vec::new();
        let end = forward_requests(&flow, &mut client, &mut upstream);
        let records = records.lock().unwrap().clone();
        (String::from_utf8(upstream).unwrap(), end, records)
    }

    fn refused(end: &HalfEnd) -> Option<&'static str> {
        match end {
            HalfEnd::Refused(refusal) => Some(refusal.marker),
            HalfEnd::Closed(_) => None,
        }
    }

    #[test]
    fn sealed_member_is_redeemed_within_declared_egress() {
        let world = new_world();
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(
            upstream.contains(&format!("Bearer {TOKEN}")),
            "the credential reaches the upstream: {upstream}"
        );
        assert!(!upstream.contains(&sealed), "the sealed value is replaced");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(
            records[0].identifier.as_deref(),
            Some(format!("github:{INSTANCE}").as_str())
        );
        assert!(!format!("{records:?}").contains(TOKEN));

        let github = Authority {
            host: "github.com".to_owned(),
            port: 443,
        };
        let (upstream, end, records) = send(&world, "b1", &github, "github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::OutsideDeclaredEgress.marker()));
        assert!(upstream.is_empty());
        assert_eq!(
            records[0].marker.as_deref(),
            Some(Check::OutsideDeclaredEgress.marker())
        );

        let (upstream, end, _) = send(&world, "b9", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::OutsideDeclaredEgress.marker()));
        assert!(upstream.is_empty());

        world.revocations.write().unwrap().push("b1".into());
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::Revoked.marker()));
        assert!(upstream.is_empty());
        world.revocations.write().unwrap().clear();

        world.redeemer.keychain.clear();
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty());
    }

    #[test]
    fn cross_box_value_is_refused_cross_box() {
        let world = new_world();
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        world.boxes.register("b2", vec![api()], Stance::OwnIp);
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b2", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::CrossBox.marker()));
        assert!(upstream.is_empty());
        assert_eq!(records[0].outcome, Outcome::Refuse);
        assert_eq!(records[0].marker.as_deref(), Some("cross_box"));

        let other = new_world();
        other.boxes.register("b1", vec![api()], Stance::OwnIp);
        let (upstream, end, _) = send(&other, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::Undecryptable.marker()));
        assert!(upstream.is_empty());

        let (upstream, end, _) = send(&world, "b1", &api(), "github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::HostMismatch.marker()));
        assert!(upstream.is_empty());

        world.boxes.forget("b1");
        let request = RequestAuthority {
            host: Some(api()),
            target: None,
        };
        assert!(matches!(
            world.redeemer.redeem("b1", &api(), &request, &sealed),
            Verdict::Refuse("no_live_box")
        ));
    }

    fn sealed_store_for<K, C>(world: &World<K, C>, box_id: &str, jti: &str) -> String {
        let jws = handle::sign(
            &world.client,
            &Claims {
                sub: box_id.into(),
                node_id: NODE.into(),
                store: "keychain".into(),
                id: "anthropic".into(),
                authorities: vec!["api.github.com".into()],
                inject: Some(Inject::Header {
                    name: "authorization".into(),
                    prefix: Some("Bearer ".into()),
                }),
                iat: NOW - 10,
                exp: NOW + 3600,
                jti: jti.into(),
                github: None,
            },
        );
        seal::seal(
            &world.sealing,
            &Context {
                box_id: box_id.into(),
                host: NODE.into(),
                module: GITHUB.id.into(),
                host_set_version: GITHUB.host_set_version,
                mode: Mode::User,
                iat: NOW - 10,
                expiry: NOW + 600,
                kid: world.sealing.kid(),
            },
            &MemberList {
                members: vec![Member {
                    kind: MemberKind::Store,
                    breadth: Breadth::Full,
                    jws: Zeroizing::new(jws),
                    exp: None,
                }],
                default_owner: None,
            },
        )
        .unwrap()
    }

    #[test]
    fn a_store_handle_audit_record_carries_its_jti() {
        let world = new_world();
        world.boxes.register("b1", vec![api()], Stance::OwnIp);

        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (_, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(records[0].jti, "jti-1");
        let line = crate::audit::Record::from_decision(&records[0], crate::audit::ZERO_HASH);
        assert_eq!(line.jti, "jti-1");

        let sealed = sealed_store_for(&world, "b1", "jti-store-7");
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::StoreHandleInvalid.marker()));
        assert!(upstream.is_empty());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Refuse);
        assert_eq!(records[0].marker.as_deref(), Some("store_handle_invalid"));
        assert_eq!(records[0].jti, "jti-store-7");
        let line = crate::audit::Record::from_decision(&records[0], crate::audit::ZERO_HASH);
        assert_eq!(line.jti, "jti-store-7");

        let other = new_world();
        other.boxes.register("b1", vec![api()], Stance::OwnIp);
        let (_, end, records) = send(&other, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(Check::Undecryptable.marker()));
        assert_eq!(records[0].jti, "");
    }

    struct Counting {
        inner: MemoryKey,
        agreements: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl HeldKey for Counting {
        fn role(&self) -> Role {
            self.inner.role()
        }
        fn public(&self) -> seal::ProxyPublicKey {
            self.inner.public()
        }
        fn exportable(&self) -> bool {
            self.inner.exportable()
        }
        fn agree(
            &self,
            peer: &seal::ProxyPublicKey,
        ) -> Result<Zeroizing<Vec<u8>>, crate::keys::KeyError> {
            self.agreements
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.agree(peer)
        }
        fn probe(&self) -> Result<(), crate::keys::KeyError> {
            self.inner.probe()
        }
    }

    #[test]
    fn host_ip_cohort_value_is_opened_once() {
        let agreements = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&agreements);
        let world = new_world_with(move |inner| Counting {
            inner,
            agreements: counter,
        });
        for id in ["c0", "c1", "c2", "c3", "c4"] {
            world.boxes.register(id, github(), Stance::HostIp);
        }
        let request = RequestAuthority {
            host: Some(api()),
            target: None,
        };
        let count = || agreements.swap(0, std::sync::atomic::Ordering::SeqCst);

        let sealed = sealed_for(&world, "c4", NOW + 600, GITHUB.host_set_version);
        let verdict = world.redeemer.redeem("c0", &api(), &request, &sealed);
        assert!(matches!(verdict, Verdict::Admit { .. }));
        assert_eq!(count(), 1);

        let sealed = sealed_for(&world, "other", NOW + 600, GITHUB.host_set_version);
        let verdict = world.redeemer.redeem("c0", &api(), &request, &sealed);
        assert!(matches!(verdict, Verdict::Refuse(m) if m == Check::CrossBox.marker()));
        assert_eq!(count(), 1);
    }

    #[test]
    fn host_ip_redemption_is_cohort_attributed_in_the_audit_record() {
        let world = new_world();
        world.boxes.register("c1", github(), Stance::HostIp);
        world.boxes.register("c2", github(), Stance::HostIp);
        let sealed = sealed_for(&world, "c2", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, records) = send(&world, "c1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(records[0].marker.as_deref(), Some("cohort_attributed"));

        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (_, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(records[0].marker, None);
    }

    #[test]
    fn cohort_redemption_uses_named_box_egress_and_subject() {
        assert_eq!(
            listener::box_id_text(&listener::COHORT_BOX_ID),
            listener::COHORT_BOX_ID_TEXT,
            "the cohort id has one text form"
        );
        let cohort = listener::COHORT_BOX_ID_TEXT;
        let world = new_world();
        let github_com = Authority {
            host: "github.com".to_owned(),
            port: 443,
        };
        world.boxes.register("c1", vec![api()], Stance::HostIp);
        world
            .boxes
            .register("c2", vec![github_com.clone()], Stance::HostIp);

        let sealed = sealed_for(&world, "c1", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, records) = send(&world, cohort, &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")));
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(records[0].box_id, "c1", "the subject is the named box");
        assert_eq!(records[0].marker.as_deref(), Some("cohort_attributed"));

        let sealed = sealed_for(&world, "c2", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, records) = send(&world, cohort, &api(), "api.github.com", &sealed);
        assert_eq!(
            refused(&end),
            Some(Check::OutsideDeclaredEgress.marker()),
            "{end:?}"
        );
        assert!(upstream.is_empty());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Refuse);
        assert_eq!(records[0].box_id, "c2", "the subject is the named box");

        let (upstream, end, records) = send(&world, cohort, &github_com, "github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")));
        assert_eq!(records[0].box_id, "c2");
        assert_eq!(records[0].marker.as_deref(), Some("cohort_attributed"));
    }

    #[test]
    fn cohort_value_naming_no_live_host_ip_box_is_refused() {
        let cohort = listener::COHORT_BOX_ID_TEXT;
        let world = new_world();
        world.boxes.register("c1", github(), Stance::HostIp);
        world.boxes.register("b1", github(), Stance::OwnIp);
        world.boxes.register("ended", github(), Stance::HostIp);
        let own_ip = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let ended = sealed_for(&world, "ended", NOW + 600, GITHUB.host_set_version);
        assert!(world.boxes.forget("ended"));
        let elsewhere = sealed_on(
            &world,
            "node-2",
            "elsewhere",
            NOW + 600,
            GITHUB.host_set_version,
        );
        for (case, sealed) in [
            ("own_ip box", own_ip),
            ("ended box", ended),
            ("another host's box", elsewhere),
        ] {
            let (upstream, end, records) = send(&world, cohort, &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), Some(COHORT_MISATTRIBUTED), "{case}: {end:?}");
            assert!(upstream.is_empty(), "{case}: nothing reaches the upstream");
            assert_eq!(records.len(), 1, "{case}");
            assert_eq!(records[0].outcome, Outcome::Refuse, "{case}");
            assert_eq!(
                records[0].marker.as_deref(),
                Some(COHORT_MISATTRIBUTED),
                "{case}"
            );
            assert_eq!(
                records[0].box_id, cohort,
                "{case}: the subject is the cohort"
            );
        }

        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
    }

    #[derive(Debug, Clone)]
    struct Scenario {
        sender: usize,
        named: usize,
        stances: [Option<Stance>; 3],
        egress_api: [bool; 3],
        authority: usize,
        host_matches: bool,
        expired: bool,
        revoked: bool,
        old_version: bool,
        foreign_key: bool,
    }

    fn scenario() -> impl Strategy<Value = Scenario> {
        let stance = prop_oneof![
            Just(None),
            Just(Some(Stance::OwnIp)),
            Just(Some(Stance::HostIp))
        ];
        (
            (0usize..3, 0usize..3),
            [stance.clone(), stance.clone(), stance],
            any::<[bool; 3]>(),
            0usize..3,
            (
                prop::bool::weighted(0.85),
                prop::bool::weighted(0.15),
                prop::bool::weighted(0.15),
                prop::bool::weighted(0.15),
                prop::bool::weighted(0.15),
            ),
        )
            .prop_map(
                |(
                    (sender, named),
                    stances,
                    egress_api,
                    authority,
                    (host_matches, expired, revoked, old_version, foreign_key),
                )| Scenario {
                    sender,
                    named,
                    stances,
                    egress_api,
                    authority,
                    host_matches,
                    expired,
                    revoked,
                    old_version,
                    foreign_key,
                },
            )
    }

    const IDS: [&str; 3] = ["b0", "b1", "b2"];

    fn authority_of(i: usize) -> Authority<String> {
        match i {
            0 => api(),
            1 => Authority {
                host: "github.com".into(),
                port: 443,
            },
            _ => Authority {
                host: "example.com".into(),
                port: 443,
            },
        }
    }

    fn expected(s: &Scenario) -> Option<&'static str> {
        let authority = authority_of(s.authority);
        let egress_of = |i: usize| -> Vec<Authority<String>> {
            match s.stances[i] {
                None => Vec::new(),
                Some(_) if s.egress_api[i] => vec![api(), authority_of(1)],
                Some(_) => vec![authority_of(1)],
            }
        };
        let request = RequestAuthority {
            host: Some(if s.host_matches {
                authority.clone()
            } else {
                authority_of((s.authority + 1) % 3)
            }),
            target: None,
        };
        let egress = egress_of(s.sender);
        if let Err(check) = redeem::decide_plain(&redeem::Plain {
            authority: authority.clone(),
            request: request.clone(),
            egress: egress.clone(),
        }) {
            return Some(check.marker());
        }
        let attribution = match s.stances[s.sender] {
            None => Attribution::NoLiveBox,
            Some(Stance::OwnIp) => Attribution::OwnIp(IDS[s.sender].to_owned()),
            Some(Stance::HostIp) => Attribution::HostIpCohort,
        };
        let in_cohort = s.stances[s.named] == Some(Stance::HostIp);
        let opens_for_sender = match s.stances[s.sender] {
            None | Some(Stance::OwnIp) => s.named == s.sender,
            Some(Stance::HostIp) => in_cohort,
        };
        let unsealed = if s.foreign_key {
            Unsealed::Undecryptable
        } else if !opens_for_sender {
            Unsealed::OtherBox
        } else if s.expired {
            Unsealed::Expired
        } else {
            Unsealed::Opened {
                box_id: IDS[s.named].to_owned(),
                bounds: redeem::Bounds {
                    mode: Some(Mode::User),
                    breadth: Some(Breadth::Full),
                },
                expiry: NOW + 600,
            }
        };
        let current = github();
        let decision = redeem::decide(&Redemption {
            unsealed,
            attribution: attribution.clone(),
            named_box_in_cohort: matches!(attribution, Attribution::HostIpCohort)
                && in_cohort
                && opens_for_sender,
            now: NOW,
            revoked: if s.revoked {
                vec![IDS[s.named].to_owned()]
            } else {
                Vec::new()
            },
            authority,
            bound_set: if s.old_version {
                Vec::new()
            } else {
                current.clone()
            },
            current_set: current.clone(),
            request,
            egress,
            handle: Handle {
                verified: true,
                bound: true,
                exp: NOW + 3600,
                authorities: current.clone(),
                inject: None::<Inject>,
                rule: Some(handle::Rule {
                    authorities: current,
                    inject: None,
                }),
            },
        });
        marker(decision)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn prop_serve_redeems_iff_decide_admits(s in scenario()) {
            let world = new_world();
            for (i, stance) in s.stances.iter().enumerate() {
                if let Some(stance) = stance {
                    let egress = if s.egress_api[i] {
                        vec![api(), authority_of(1)]
                    } else {
                        vec![authority_of(1)]
                    };
                    world.boxes.register(IDS[i], egress, *stance);
                }
            }
            if s.revoked {
                world.revocations.write().unwrap().push(IDS[s.named].into());
            }
            let sealer = if s.foreign_key { new_world() } else { world_ref(&world) };
            let expiry = if s.expired { NOW } else { NOW + 600 };
            let version = if s.old_version { GITHUB.host_set_version + 1 } else { GITHUB.host_set_version };
            let sealed = sealed_for(&sealer, IDS[s.named], expiry, version);
            let authority = authority_of(s.authority);
            let host = if s.host_matches {
                authority.host.clone()
            } else {
                authority_of((s.authority + 1) % 3).host
            };
            let (upstream, end, _) = send(&world, IDS[s.sender], &authority, &host, &sealed);
            let want = expected(&s);
            prop_assert_eq!(refused(&end), want, "{:?}", s);
            prop_assert_eq!(upstream.contains(TOKEN), want.is_none());
            prop_assert_eq!(upstream.is_empty(), want.is_some());
        }
    }

    fn world_ref(world: &World) -> World {
        World {
            redeemer: Arc::clone(&world.redeemer),
            boxes: Arc::clone(&world.boxes),
            revocations: Arc::clone(&world.revocations),
            sealing: world.sealing,
            client: world.client.clone(),
        }
    }

    const RENEWED: &str = "ghu_the_renewed_token";
    const RENEWED_REFRESH: &str = "ghr_renewed";

    /// A stand-in for GitHub's token endpoint. It counts the refreshes,
    /// records the refresh tokens it got, and runs `during` before it
    /// answers.
    #[derive(Default)]
    struct FakeEndpoint {
        calls: std::sync::atomic::AtomicUsize,
        got: std::sync::Mutex<Vec<String>>,
        refuse: bool,
        during: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl FakeEndpoint {
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl TokenEndpoint for FakeEndpoint {
        fn refresh(
            &self,
            flow: SignInFlow,
            refresh_token: &str,
        ) -> Result<signin::Refreshed, signin::RefreshError> {
            assert_eq!(flow, SignInFlow::Device);
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.got.lock().unwrap().push(refresh_token.to_owned());
            if let Some(during) = &self.during {
                during();
            }
            if self.refuse {
                return Err(signin::RefreshError::Refused("bad_refresh_token".into()));
            }
            Ok(signin::Refreshed {
                access_token: RENEWED.into(),
                refresh_token: RENEWED_REFRESH.into(),
                expires_in: 28_800,
                refresh_token_expires_in: 15_897_600,
            })
        }
    }

    fn renewal_world<C: Keychain>(
        keychain: C,
        token_expires_at: u64,
        refresh_expires_at: u64,
        endpoint: Arc<FakeEndpoint>,
    ) -> World<MemoryKey, C> {
        seed(&keychain, token_expires_at, refresh_expires_at);
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_token_endpoint(endpoint)
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        world
    }

    fn renewal_records(records: &[Record]) -> usize {
        records
            .iter()
            .filter(|r| r.marker.as_deref() == Some(crate::forward::SIGN_IN_RENEWED))
            .count()
    }

    #[test]
    fn an_expiring_sign_in_is_renewed_at_the_proxy() {
        for token_expires_at in [NOW - 1, NOW + signin::RENEW_WITHIN_SECS] {
            let endpoint = Arc::new(FakeEndpoint::default());
            let world = renewal_world(
                MemoryKeychain::default(),
                token_expires_at,
                NOW + 86_400,
                Arc::clone(&endpoint),
            );
            let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

            let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), None, "{end:?}");
            assert!(
                upstream.contains(&format!("Bearer {RENEWED}")),
                "{upstream}"
            );
            assert!(!upstream.contains(TOKEN));
            assert_eq!(endpoint.calls(), 1);
            assert_eq!(*endpoint.got.lock().unwrap(), vec![REFRESH.to_owned()]);

            let keychain = &world.redeemer.keychain;
            let metadata = keychain.metadata().unwrap().unwrap();
            assert_eq!(metadata.instance, INSTANCE);
            assert_eq!(metadata.token_expires_at, NOW + 28_800);
            assert_eq!(metadata.refresh_expires_at, NOW + 15_897_600);
            let material = keychain.material().unwrap().unwrap();
            assert_eq!(material.access_token, RENEWED);
            assert_eq!(material.refresh_token, RENEWED_REFRESH);

            assert_eq!(records.len(), 2, "{records:?}");
            assert_eq!(
                records[0].marker.as_deref(),
                Some(crate::forward::SIGN_IN_RENEWED)
            );
            assert_eq!(
                records[0].identifier.as_deref(),
                Some(format!("github:{INSTANCE}").as_str())
            );
            assert_eq!(records[1].outcome, Outcome::Admit);
            assert_eq!(records[1].marker, None);
            assert!(!format!("{records:?}").contains(RENEWED));

            let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), None, "{end:?}");
            assert!(upstream.contains(&format!("Bearer {RENEWED}")));
            assert_eq!(endpoint.calls(), 1);
            assert_eq!(renewal_records(&records), 0);
        }
    }

    #[test]
    fn concurrent_redemptions_share_one_renewal() {
        let endpoint = Arc::new(FakeEndpoint {
            during: Some(Box::new(|| {
                std::thread::sleep(std::time::Duration::from_millis(300));
            })),
            ..FakeEndpoint::default()
        });
        let world = renewal_world(
            MemoryKeychain::default(),
            NOW - 1,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let requests = 8;
        let barrier = std::sync::Barrier::new(requests);
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..requests)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        send(&world, "b1", &api(), "api.github.com", &sealed)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(endpoint.calls(), 1, "one renewal for every request");
        let mut renewals = 0;
        for (upstream, end, records) in &results {
            assert_eq!(refused(end), None, "{end:?}");
            assert!(
                upstream.contains(&format!("Bearer {RENEWED}")),
                "{upstream}"
            );
            renewals += renewal_records(records);
        }
        assert_eq!(renewals, 1, "the one renewal is audited once");
    }

    struct RefusingWrites(MemoryKeychain);

    impl Keychain for RefusingWrites {
        fn metadata(&self) -> Result<Option<Metadata>, signin::SignInError> {
            self.0.metadata()
        }
        fn material(&self) -> Result<Option<Material>, signin::SignInError> {
            self.0.material()
        }
        fn write(
            &self,
            metadata: &Metadata,
            material: &Material,
        ) -> Result<(), signin::SignInError> {
            if self.0.metadata()?.is_none() {
                return self.0.write(metadata, material);
            }
            Err(signin::SignInError::Keychain {
                action: "write the sign-in",
                detail: "locked".into(),
            })
        }
    }

    #[test]
    fn renewal_not_persisted_is_refused() {
        let endpoint = Arc::new(FakeEndpoint::default());
        let world = renewal_world(
            RefusingWrites(MemoryKeychain::default()),
            NOW - 1,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(endpoint.calls(), 1);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty(), "{upstream}");
        assert_eq!(renewal_records(&records), 0);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Refuse);
        let material = world.redeemer.keychain.material().unwrap().unwrap();
        assert_eq!(material.access_token, TOKEN, "the item is unchanged");
    }

    struct SwitchedWrites {
        inner: MemoryKeychain,
        refuse: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Keychain for SwitchedWrites {
        fn metadata(&self) -> Result<Option<Metadata>, signin::SignInError> {
            self.inner.metadata()
        }
        fn material(&self) -> Result<Option<Material>, signin::SignInError> {
            self.inner.material()
        }
        fn write(
            &self,
            metadata: &Metadata,
            material: &Material,
        ) -> Result<(), signin::SignInError> {
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(signin::SignInError::Keychain {
                    action: "write the sign-in",
                    detail: "locked".into(),
                });
            }
            self.inner.write(metadata, material)
        }
    }

    #[test]
    fn an_unsaved_renewal_is_discarded_and_renewed_from_the_item() {
        let endpoint = Arc::new(FakeEndpoint::default());
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let now = Arc::clone(&clock);
        let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let keychain = SwitchedWrites {
            inner: MemoryKeychain::default(),
            refuse: Arc::clone(&refuse),
        };
        seed(&keychain, NOW - 1, NOW + 86_400);
        refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer
                .with_token_endpoint(Arc::clone(&endpoint) as Arc<dyn TokenEndpoint>)
                .with_clock(Arc::new(move || {
                    now.load(std::sync::atomic::Ordering::SeqCst)
                }))
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty(), "{upstream}");
        assert_eq!(renewal_records(&records), 0);
        assert_eq!(endpoint.calls(), 1);

        clock.store(
            NOW + RENEW_RETRY_AFTER_SECS,
            std::sync::atomic::Ordering::SeqCst,
        );
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty(), "{upstream}");
        assert_eq!(renewal_records(&records), 0);
        assert_eq!(endpoint.calls(), 2, "GitHub is asked again");
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![REFRESH.to_owned(), REFRESH.to_owned()],
            "each renewal presents the item's refresh token"
        );
        let material = world.redeemer.keychain.material().unwrap().unwrap();
        assert_eq!(material.access_token, TOKEN, "the item is unchanged");
        assert_eq!(material.refresh_token, REFRESH, "the item is unchanged");
    }

    #[test]
    fn renewal_finding_item_deleted_refuses_and_creates_nothing() {
        let keychain = Arc::new(MemoryKeychain::default());
        let logout = Arc::clone(&keychain);
        let endpoint = Arc::new(FakeEndpoint {
            during: Some(Box::new(move || logout.clear())),
            ..FakeEndpoint::default()
        });
        let world = renewal_world(
            Arc::clone(&keychain),
            NOW - 1,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(endpoint.calls(), 1);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty(), "{upstream}");
        assert_eq!(renewal_records(&records), 0);
        assert_eq!(keychain.item(signin::SERVICE), None, "no item is created");
        assert_eq!(
            keychain.item(signin::META_SERVICE),
            None,
            "no item is created"
        );
    }

    #[test]
    fn a_sign_in_with_time_to_live_is_not_renewed() {
        let endpoint = Arc::new(FakeEndpoint::default());
        let world = renewal_world(
            MemoryKeychain::default(),
            NOW + signin::RENEW_WITHIN_SECS + 1,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")), "{upstream}");
        assert_eq!(endpoint.calls(), 0);
        assert_eq!(records.len(), 1);
        assert_eq!(renewal_records(&records), 0);
    }

    #[test]
    fn unrenewable_sign_in_refuses_with_sign_in_required() {
        let endpoint = Arc::new(FakeEndpoint {
            refuse: true,
            ..FakeEndpoint::default()
        });
        let world = renewal_world(
            MemoryKeychain::default(),
            NOW - 1,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(endpoint.calls(), 1);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Refuse);
        assert_eq!(records[0].marker.as_deref(), Some(SIGN_IN_REQUIRED));
        let material = world.redeemer.keychain.material().unwrap().unwrap();
        assert_eq!(material.access_token, TOKEN, "the item is unchanged");

        let endpoint = Arc::new(FakeEndpoint::default());
        let world = renewal_world(
            MemoryKeychain::default(),
            NOW - 7200,
            NOW - 1,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(endpoint.calls(), 0);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty());
        assert_eq!(records[0].marker.as_deref(), Some(SIGN_IN_REQUIRED));

        let endpoint = Arc::new(FakeEndpoint {
            refuse: true,
            ..FakeEndpoint::default()
        });
        let world = renewal_world(
            MemoryKeychain::default(),
            NOW + 60,
            NOW + 86_400,
            Arc::clone(&endpoint),
        );
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(endpoint.calls(), 1);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")));
    }

    #[test]
    fn a_failed_renewal_is_not_retried_within_the_back_off() {
        let endpoint = Arc::new(FakeEndpoint {
            refuse: true,
            ..FakeEndpoint::default()
        });
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let now = Arc::clone(&clock);
        let keychain = MemoryKeychain::default();
        seed(&keychain, NOW + 100, NOW + 86_400);
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer
                .with_token_endpoint(Arc::clone(&endpoint) as Arc<dyn TokenEndpoint>)
                .with_clock(Arc::new(move || {
                    now.load(std::sync::atomic::Ordering::SeqCst)
                }))
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);

        for _ in 0..3 {
            let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), None, "{end:?}");
            assert!(upstream.contains(&format!("Bearer {TOKEN}")));
        }
        assert_eq!(endpoint.calls(), 1, "one call to GitHub in the back-off");

        clock.store(
            NOW + RENEW_RETRY_AFTER_SECS,
            std::sync::atomic::Ordering::SeqCst,
        );
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(upstream.contains(&format!("Bearer {TOKEN}")));
        assert_eq!(endpoint.calls(), 2, "the back-off ended");

        clock.store(NOW + 101, std::sync::atomic::Ordering::SeqCst);
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(SIGN_IN_REQUIRED));
        assert!(upstream.is_empty());
        assert_eq!(endpoint.calls(), 2);
    }

    const STORE_ID: &str = "openai";
    const STORED_KEY: &str = "sk-stored-key";

    fn openai() -> Authority<String> {
        Authority {
            host: "api.openai.com".into(),
            port: 443,
        }
    }

    fn bearer() -> Inject {
        Inject::Header {
            name: "Authorization".into(),
            prefix: Some("Bearer ".into()),
        }
    }

    fn openai_rule() -> StoreRule {
        StoreRule {
            store: crate::store::NATIVE_STORE.into(),
            id: STORE_ID.into(),
            authorities: vec!["api.openai.com".into()],
            inject: bearer(),
        }
    }

    fn store_sealed_for<K, C>(world: &World<K, C>, box_id: &str) -> String {
        let jws = handle::sign(
            &world.client,
            &Claims {
                sub: box_id.into(),
                node_id: NODE.into(),
                store: crate::store::NATIVE_STORE.into(),
                id: STORE_ID.into(),
                authorities: vec!["api.openai.com".into()],
                inject: Some(bearer()),
                iat: NOW - 10,
                exp: NOW + 3600,
                jti: "jti-store".into(),
                github: None,
            },
        );
        seal::seal(
            &world.sealing,
            &Context {
                box_id: box_id.into(),
                host: NODE.into(),
                module: GITHUB.id.into(),
                host_set_version: GITHUB.host_set_version,
                mode: Mode::User,
                iat: NOW - 10,
                expiry: NOW + 600,
                kid: world.sealing.kid(),
            },
            &MemberList {
                members: vec![Member {
                    kind: MemberKind::Store,
                    breadth: Breadth::Full,
                    jws: Zeroizing::new(jws),
                    exp: None,
                }],
                default_owner: None,
            },
        )
        .unwrap()
    }

    fn send_to_store(
        world: &World,
        box_id: &str,
        store: Arc<dyn crate::store::ValueReader>,
        sealed_header: &str,
    ) -> (String, HalfEnd, Vec<Record>) {
        let records = Arc::new(std::sync::Mutex::new(Vec::<Record>::new()));
        let audit: Arc<dyn AuditWriter> = records.clone();
        let redeemer: Arc<dyn Redeemer> = world.redeemer.clone();
        let flow = Flow::new(
            box_id,
            openai(),
            audit,
            redeemer,
            Validated::unchecked(()).proof(),
        )
        .with_store(store);
        let request =
            format!("GET /v1/models HTTP/1.1\r\nHost: api.openai.com\r\n{sealed_header}\r\n\r\n");
        let mut client = Cursor::new(request.into_bytes());
        let mut upstream = Vec::new();
        let end = forward_requests(&flow, &mut client, &mut upstream);
        let records = records.lock().unwrap().clone();
        (String::from_utf8(upstream).unwrap(), end, records)
    }

    #[test]
    fn serve_injects_a_stored_key_for_an_admitted_store_member() {
        use crate::store::{MemoryReader, MemorySecretStore, SecretStore as _};

        let keychain = MemoryKeychain::default();
        seed(&keychain, NOW + 3600, NOW + 7200);
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_rules(Arc::new(vec![openai_rule()]))
        });
        world.boxes.register("b1", vec![openai()], Stance::OwnIp);
        let program = std::path::PathBuf::from("/opt/minimal/bin/bep");
        let store = Arc::new(MemorySecretStore::default());
        store
            .set(STORE_ID, STORED_KEY.as_bytes(), &program)
            .unwrap();
        let reader: Arc<dyn crate::store::ValueReader> = Arc::new(MemoryReader {
            store: Arc::clone(&store),
            app: program,
        });
        let sealed = store_sealed_for(&world, "b1");
        assert!(!sealed.contains(STORED_KEY), "the box never holds the key");

        let bearer_header = format!("Authorization: Bearer {sealed}");
        let (upstream, end, records) =
            send_to_store(&world, "b1", Arc::clone(&reader), &bearer_header);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(
            upstream.contains(&format!("\r\nauthorization: Bearer {STORED_KEY}\r\n")),
            "{upstream}"
        );
        assert!(!upstream.contains(&sealed), "the sealed value is replaced");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outcome, Outcome::Admit);
        assert_eq!(records[0].identifier.as_deref(), Some("keychain:openai"));
        assert!(!format!("{records:?}").contains(STORED_KEY));

        world.boxes.register("b2", vec![openai()], Stance::OwnIp);
        let (upstream, end, _) = send_to_store(&world, "b2", Arc::clone(&reader), &bearer_header);
        assert_eq!(refused(&end), Some(Check::CrossBox.marker()));
        assert!(upstream.is_empty());

        let (upstream, end, _) = send_to_store(
            &world,
            "b1",
            Arc::clone(&reader),
            &format!("x-api-key: {sealed}"),
        );
        assert_eq!(refused(&end), Some(SEALED_HEADER_MISPLACED));
        assert!(upstream.is_empty());

        let sign_in = sealed_for(&world, "b1", NOW + 600, GITHUB.host_set_version);
        let (upstream, end, _) = send_to_store(
            &world,
            "b1",
            Arc::clone(&reader),
            &format!("x-api-key: {sign_in}"),
        );
        assert_eq!(refused(&end), Some(SEALED_HEADER_MISPLACED));
        assert!(upstream.is_empty());

        let keychain = MemoryKeychain::default();
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let bare = world_over(key, keychain, |redeemer| redeemer);
        bare.boxes.register("b1", vec![openai()], Stance::OwnIp);
        let sealed = store_sealed_for(&bare, "b1");
        let (upstream, end, _) = send_to_store(
            &bare,
            "b1",
            Arc::clone(&reader),
            &format!("Authorization: Bearer {sealed}"),
        );
        assert_eq!(refused(&end), Some(Check::StoreHandleInvalid.marker()));
        assert!(upstream.is_empty());
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn serve_refuses_an_unreadable_store_member() {
        let keychain = MemoryKeychain::default();
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_rules(Arc::new(vec![openai_rule()]))
        });
        world.boxes.register("b1", vec![openai()], Stance::OwnIp);
        let sealed = store_sealed_for(&world, "b1");
        let (upstream, end, records) = send_to_store(
            &world,
            "b1",
            Arc::new(crate::store::UnreachableHostStore),
            &format!("Authorization: Bearer {sealed}"),
        );
        assert_eq!(refused(&end), Some(crate::forward::STORE_ITEM_UNREADABLE));
        assert!(upstream.is_empty());
        assert_eq!(records[0].outcome, Outcome::Refuse);
        assert_eq!(
            records[0].marker.as_deref(),
            Some(crate::forward::STORE_ITEM_UNREADABLE)
        );
    }

    #[cfg(all(target_os = "linux", feature = "secret-service"))]
    #[test]
    fn serve_refuses_a_store_member_that_secret_service_does_not_answer() {
        let keychain = MemoryKeychain::default();
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_rules(Arc::new(vec![openai_rule()]))
        });
        world.boxes.register("b1", vec![openai()], Stance::OwnIp);
        let sealed = store_sealed_for(&world, "b1");
        let (upstream, end, records) = send_to_store(
            &world,
            "b1",
            Arc::new(crate::store::UnansweredHostStore),
            &format!("Authorization: Bearer {sealed}"),
        );
        assert_eq!(refused(&end), Some(crate::forward::STORE_ITEM_UNREADABLE));
        assert!(upstream.is_empty());
        assert_eq!(records[0].outcome, Outcome::Refuse);
    }

    const NARROWED: &str = "ghu_the_narrowed_token";

    /// The token [`NarrowEndpoint`] gives for `narrowing`, another for each.
    fn narrowed_token(narrowing: &Narrowing) -> String {
        format!(
            "{NARROWED}_{}",
            crate::audit::line_hash(narrowing.to_string())
        )
    }

    fn acme_app() -> Narrowing {
        client_config::github_scope::narrowing(&["github:repo:acme/app:workflows:rw".to_owned()])
            .unwrap()
            .unwrap()
    }

    /// A stand-in for GitHub's scoped-token endpoint. It records each
    /// token and narrowing it got, runs `during` before it answers, and
    /// refuses when `refuse` is set, or for the sign-in token `refuse_for`. It
    /// gives the narrowed token no expiry when `no_expiry` is set, and renews
    /// the sign-in when `renews` is.
    #[derive(Default)]
    struct NarrowEndpoint {
        got: std::sync::Mutex<Vec<(String, Narrowing)>>,
        refuse: bool,
        refuse_for: Option<&'static str>,
        no_expiry: bool,
        renews: bool,
        during: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl TokenEndpoint for NarrowEndpoint {
        fn refresh(
            &self,
            _flow: SignInFlow,
            _refresh_token: &str,
        ) -> Result<signin::Refreshed, signin::RefreshError> {
            if !self.renews {
                return Err(signin::RefreshError::Failed("no renewal here".into()));
            }
            Ok(signin::Refreshed {
                access_token: RENEWED.into(),
                refresh_token: RENEWED_REFRESH.into(),
                expires_in: 28_800,
                refresh_token_expires_in: 15_897_600,
            })
        }

        fn narrow(
            &self,
            token: &str,
            narrowing: &Narrowing,
        ) -> Result<signin::Narrowed, signin::RefreshError> {
            self.got
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((token.to_owned(), narrowing.clone()));
            if let Some(during) = &self.during {
                during();
            }
            if self.refuse || self.refuse_for == Some(token) {
                return Err(signin::RefreshError::Refused("422".into()));
            }
            Ok(signin::Narrowed {
                token: narrowed_token(narrowing),
                expires_at: (!self.no_expiry).then_some(NOW + 3600),
            })
        }
    }

    /// A world that narrows through `endpoint`, with box `b1` registered.
    fn narrow_world(endpoint: Arc<NarrowEndpoint>) -> World {
        narrow_world_at(endpoint, NOW + 3600, Arc::new(|| NOW))
    }

    /// [`narrow_world`] with a sign-in token that expires at
    /// `token_expires_at`, and `clock` as the redeemer's clock.
    fn narrow_world_at(
        endpoint: Arc<NarrowEndpoint>,
        token_expires_at: u64,
        clock: Clock,
    ) -> World {
        let keychain = MemoryKeychain::default();
        seed(&keychain, token_expires_at, NOW + 7200);
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_token_endpoint(endpoint).with_clock(clock)
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        world
    }

    /// A clock that reads `NOW` until the test sets it.
    fn set_clock() -> (Arc<std::sync::atomic::AtomicU64>, Clock) {
        let now = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
        let read = Arc::clone(&now);
        (
            now,
            Arc::new(move || read.load(std::sync::atomic::Ordering::SeqCst)),
        )
    }

    /// A sign-in member for `b1` of `breadth`, whose handle names `github`.
    fn sealed_with<K, C>(
        world: &World<K, C>,
        breadth: Breadth,
        github: Option<Narrowing>,
    ) -> String {
        let jws = handle::sign(
            &world.client,
            &Claims {
                sub: "b1".into(),
                node_id: NODE.into(),
                store: GITHUB.id.into(),
                id: INSTANCE.into(),
                authorities: GITHUB.hosts.iter().map(|a| a.host.to_owned()).collect(),
                inject: None::<Inject>,
                iat: NOW - 10,
                exp: NOW + 3600,
                jti: "jti-narrow".into(),
                github,
            },
        );
        seal::seal(
            &world.sealing,
            &Context {
                box_id: "b1".into(),
                host: NODE.into(),
                module: GITHUB.id.into(),
                host_set_version: GITHUB.host_set_version,
                mode: Mode::User,
                iat: NOW - 10,
                expiry: NOW + 600,
                kid: world.sealing.kid(),
            },
            &MemberList {
                members: vec![Member {
                    kind: MemberKind::SignIn,
                    breadth,
                    jws: Zeroizing::new(jws),
                    exp: None,
                }],
                default_owner: None,
            },
        )
        .unwrap()
    }

    // A `narrow` member reaches the upstream with the token GitHub narrowed
    // from the sign-in's, never the sign-in's own. The proxy asks GitHub
    // once and uses the narrowed token until it nears its expiry.
    #[test]
    fn a_narrow_member_carries_the_narrowed_token() {
        let endpoint = Arc::new(NarrowEndpoint::default());
        let world = narrow_world(Arc::clone(&endpoint));
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));

        for _ in 0..2 {
            let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), None, "{end:?}");
            assert!(
                upstream.contains(&format!("Bearer {NARROWED}")),
                "{upstream}"
            );
            assert!(!upstream.contains(TOKEN));
        }
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![(TOKEN.to_owned(), acme_app())]
        );
    }

    // Members of one sign-in with other repositories or other permissions
    // each carry the token of their own narrowing, also when the tokens of the
    // others are held.
    #[test]
    fn each_narrowing_carries_its_own_token() {
        let endpoint = Arc::new(NarrowEndpoint::default());
        let world = narrow_world(Arc::clone(&endpoint));
        let narrowings: Vec<Narrowing> = [
            &["github:repo:acme/app:contents:ro"][..],
            &[
                "github:repo:acme/app:contents:ro",
                "github:repo:acme/site:contents:ro",
            ],
            &["github:repo:acme/app:contents:rw"],
        ]
        .iter()
        .map(|scopes| {
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            client_config::github_scope::narrowing(&scopes)
                .unwrap()
                .unwrap()
        })
        .collect();
        for _ in 0..2 {
            for narrowing in &narrowings {
                let sealed = sealed_with(&world, Breadth::Narrow, Some(narrowing.clone()));
                let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
                assert_eq!(refused(&end), None, "{end:?}");
                assert!(
                    upstream.contains(&format!("Bearer {}", narrowed_token(narrowing))),
                    "{upstream}"
                );
            }
        }
        let asked: Vec<Narrowing> = endpoint
            .got
            .lock()
            .unwrap()
            .iter()
            .map(|(_, narrowing)| narrowing.clone())
            .collect();
        assert_eq!(asked, narrowings);
    }

    // A member whose breadth and handle disagree is refused, and no token
    // reaches the upstream.
    #[test]
    fn a_breadth_that_disagrees_with_its_handle_is_refused() {
        let endpoint = Arc::new(NarrowEndpoint::default());
        let world = narrow_world(Arc::clone(&endpoint));
        for sealed in [
            sealed_with(&world, Breadth::Narrow, None),
            sealed_with(&world, Breadth::Full, Some(acme_app())),
        ] {
            let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), Some(BREADTH_MISMATCH));
            assert!(upstream.is_empty());
            assert_eq!(records[0].outcome, Outcome::Refuse);
        }
        assert!(endpoint.got.lock().unwrap().is_empty());
    }

    // When GitHub gives no narrowed token, the request is refused, and the
    // whole sign-in's token is never sent in its place.
    #[test]
    fn a_failed_narrowing_refuses_the_request() {
        let endpoint = Arc::new(NarrowEndpoint {
            refuse: true,
            ..NarrowEndpoint::default()
        });
        let world = narrow_world(endpoint);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(NARROWING_FAILED));
        assert!(upstream.is_empty());
    }

    // A failed narrowing is remembered: until the back-off ends, the next
    // request is refused and GitHub is not asked again.
    #[test]
    fn a_failed_narrowing_is_not_asked_again_within_the_back_off() {
        let endpoint = Arc::new(NarrowEndpoint {
            refuse: true,
            ..NarrowEndpoint::default()
        });
        let (now, clock) = set_clock();
        let world = narrow_world_at(Arc::clone(&endpoint), NOW + 3600, clock);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        for (at, asked) in [
            (NOW, 1),
            (NOW + NARROW_RETRY_AFTER_SECS - 1, 1),
            (NOW + NARROW_RETRY_AFTER_SECS, 2),
        ] {
            now.store(at, std::sync::atomic::Ordering::SeqCst);
            let (upstream, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), Some(NARROWING_FAILED));
            assert!(upstream.is_empty());
            assert_eq!(endpoint.got.lock().unwrap().len(), asked, "at {at}");
        }
    }

    // The back-off starts when the failed call ends, so a call that took
    // 30 seconds still leaves the whole back-off after it.
    #[test]
    fn a_narrowing_back_off_starts_when_the_call_ends() {
        let (now, clock) = set_clock();
        let ends = Arc::clone(&now);
        let endpoint = Arc::new(NarrowEndpoint {
            refuse: true,
            during: Some(Box::new(move || {
                ends.store(NOW + 30, std::sync::atomic::Ordering::SeqCst);
            })),
            ..NarrowEndpoint::default()
        });
        let world = narrow_world_at(Arc::clone(&endpoint), NOW + 3600, clock);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        for at in [NOW, NOW + 30 + NARROW_RETRY_AFTER_SECS - 1] {
            now.store(at, std::sync::atomic::Ordering::SeqCst);
            let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), Some(NARROWING_FAILED));
        }
        assert_eq!(endpoint.got.lock().unwrap().len(), 1);
    }

    // While one request asks GitHub for a narrowed token, the other
    // requests for it wait for that answer and do not ask again.
    #[test]
    fn concurrent_redemptions_share_one_narrowing() {
        let endpoint = Arc::new(NarrowEndpoint {
            during: Some(Box::new(|| {
                std::thread::sleep(std::time::Duration::from_millis(300));
            })),
            ..NarrowEndpoint::default()
        });
        let world = narrow_world(Arc::clone(&endpoint));
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        let requests = 8;
        let barrier = std::sync::Barrier::new(requests);
        let results: Vec<_> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..requests)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        send(&world, "b1", &api(), "api.github.com", &sealed)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (upstream, end, _) in &results {
            assert_eq!(refused(end), None, "{end:?}");
            assert!(
                upstream.contains(&format!("Bearer {NARROWED}")),
                "{upstream}"
            );
        }
        assert_eq!(endpoint.got.lock().unwrap().len(), 1);
    }

    // A narrowed token for which GitHub gave no expiry is used for
    // `NARROWED_TTL_SECS`, with nothing taken off.
    #[test]
    fn a_narrowed_token_with_no_expiry_is_used_for_its_whole_time() {
        let endpoint = Arc::new(NarrowEndpoint {
            no_expiry: true,
            ..NarrowEndpoint::default()
        });
        let (now, clock) = set_clock();
        let world = narrow_world_at(Arc::clone(&endpoint), NOW + 3600, clock);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        for at in [NOW, NOW + NARROWED_TTL_SECS - 1] {
            now.store(at, std::sync::atomic::Ordering::SeqCst);
            let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), None, "{end:?}");
        }
        assert_eq!(endpoint.got.lock().unwrap().len(), 1);
    }

    // A narrowed token is dropped when its sign-in has renewed,
    // also when the request that renewed it narrowed nothing. The next
    // request narrows the renewed token.
    #[test]
    fn a_narrowed_token_is_dropped_when_its_sign_in_has_renewed() {
        let endpoint = Arc::new(NarrowEndpoint::default());
        let world = narrow_world(Arc::clone(&endpoint));
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");

        // What the renewal for a `full` member's request leaves.
        write_renewed(&world.redeemer.keychain);
        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![
                (TOKEN.to_owned(), acme_app()),
                (RENEWED.to_owned(), acme_app())
            ]
        );
        // The token narrowed from the earlier sign-in token is dropped.
        let held = world.redeemer.narrowed.lock().unwrap();
        assert_eq!(held.len(), 1);
        assert!(
            held.values()
                .all(|narrowed| narrowed.parent == crate::audit::line_hash(RENEWED))
        );
    }

    /// Writes the sign-in a renewal leaves to `keychain`.
    fn write_renewed(keychain: &dyn Keychain) {
        keychain
            .write(
                &Metadata {
                    account: "octocat".into(),
                    instance: INSTANCE.into(),
                    flow: SignInFlow::Device,
                    token_expires_at: NOW + 3600,
                    refresh_expires_at: NOW + 7200,
                },
                &Material {
                    instance: INSTANCE.into(),
                    access_token: RENEWED.into(),
                    refresh_token: RENEWED_REFRESH.into(),
                },
            )
            .unwrap();
    }

    // A token that GitHub narrows while the sign-in renews is
    // not held, so no later request gets a token narrowed from the old
    // sign-in token.
    #[test]
    fn a_token_narrowed_while_its_sign_in_renews_is_not_held() {
        let keychain = Arc::new(MemoryKeychain::default());
        seed(&*keychain, NOW + 3600, NOW + 7200);
        let renewing = Arc::clone(&keychain);
        let endpoint = Arc::new(NarrowEndpoint {
            during: Some(Box::new(move || write_renewed(&*renewing))),
            ..NarrowEndpoint::default()
        });
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let narrows = Arc::clone(&endpoint);
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_token_endpoint(narrows)
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));

        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(world.redeemer.narrowed.lock().unwrap().is_empty());
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![(TOKEN.to_owned(), acme_app())]
        );
    }

    // A renewal drops the narrowed tokens of its sign-in, also
    // when the request that renewed it is a `full` member's.
    #[test]
    fn a_renewal_drops_the_narrowed_tokens_of_its_sign_in() {
        let endpoint = Arc::new(NarrowEndpoint {
            no_expiry: true,
            renews: true,
            ..NarrowEndpoint::default()
        });
        let (now, clock) = set_clock();
        let world = narrow_world_at(endpoint, NOW + 400, clock);
        let narrow = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &narrow);
        assert_eq!(refused(&end), None, "{end:?}");
        assert_eq!(world.redeemer.narrowed.lock().unwrap().len(), 1);

        // The sign-in token is within 5 minutes of its expiry. The narrowed
        // token still has time.
        now.store(NOW + 200, std::sync::atomic::Ordering::SeqCst);
        let full = sealed_with(&world, Breadth::Full, None);
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &full);
        assert_eq!(refused(&end), None, "{end:?}");
        assert!(
            upstream.contains(&format!("Bearer {RENEWED}")),
            "{upstream}"
        );
        assert_eq!(renewal_records(&records), 1);
        assert!(world.redeemer.narrowed.lock().unwrap().is_empty());
    }

    /// A keychain over a memory keychain. Its first material read after
    /// `armed` is set sends on `read`, then waits for `resume` or 200 ms
    /// before it gives what it read.
    struct PausedRead {
        inner: MemoryKeychain,
        armed: Arc<std::sync::atomic::AtomicBool>,
        read: std::sync::Mutex<std::sync::mpsc::Sender<()>>,
        resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl PausedRead {
        fn pause(&self) {
            self.read.lock().unwrap().send(()).unwrap();
            // A timeout only ends the pause.
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_millis(200))
                .unwrap_or_default();
        }
    }

    impl Keychain for PausedRead {
        fn metadata(&self) -> Result<Option<Metadata>, signin::SignInError> {
            self.inner.metadata()
        }
        fn material(&self) -> Result<Option<Material>, signin::SignInError> {
            let material = self.inner.material();
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.pause();
            }
            material
        }
        fn write(
            &self,
            metadata: &Metadata,
            material: &Material,
        ) -> Result<(), signin::SignInError> {
            self.inner.write(metadata, material)
        }
    }

    // A sign-in that renews after a narrowing read it as current,
    // and before the narrowed token is held, leaves nothing held.
    #[test]
    fn a_renewal_after_the_sign_in_was_read_drops_the_token_then_held() {
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (read, was_read) = std::sync::mpsc::channel();
        let (resume, resumed) = std::sync::mpsc::channel();
        let keychain = PausedRead {
            inner: MemoryKeychain::default(),
            armed: Arc::clone(&armed),
            read: std::sync::Mutex::new(read),
            resume: std::sync::Mutex::new(resumed),
        };
        seed(&keychain, NOW + 3600, NOW + 7200);
        let endpoint = Arc::new(NarrowEndpoint {
            renews: true,
            during: Some(Box::new(move || {
                armed.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
            ..NarrowEndpoint::default()
        });
        let key = MemoryStore::default().generate(Role::Sealing).unwrap();
        let world = world_over(key, keychain, |redeemer| {
            redeemer.with_token_endpoint(endpoint)
        });
        world.boxes.register("b1", vec![api()], Stance::OwnIp);
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));

        std::thread::scope(|scope| {
            let narrowing = scope.spawn(|| send(&world, "b1", &api(), "api.github.com", &sealed));
            // The narrowing has read the sign-in token as the current one.
            was_read.recv().unwrap();
            let identifier = format!("{}:{INSTANCE}", GITHUB.id);
            let (token, renewed) = world.redeemer.credential(&identifier, NOW + 3600).unwrap();
            assert_eq!((token.as_str(), renewed), (RENEWED, true));
            // The pause may have ended on its own.
            resume.send(()).unwrap_or_default();
            let (_, end, _) = narrowing.join().unwrap();
            assert_eq!(refused(&end), None, "{end:?}");
        });
        assert!(world.redeemer.narrowed.lock().unwrap().is_empty());
    }

    // A failed narrowing backs off its own sign-in token only. A request
    // after the sign-in renewed asks GitHub with the renewed token.
    #[test]
    fn a_failed_narrowing_does_not_back_off_a_renewed_sign_in() {
        let endpoint = Arc::new(NarrowEndpoint {
            refuse: true,
            ..NarrowEndpoint::default()
        });
        let world = narrow_world(Arc::clone(&endpoint));
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        for _ in 0..2 {
            let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
            assert_eq!(refused(&end), Some(NARROWING_FAILED));
        }
        write_renewed(&world.redeemer.keychain);
        let (_, end, _) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(NARROWING_FAILED));
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![
                (TOKEN.to_owned(), acme_app()),
                (RENEWED.to_owned(), acme_app())
            ]
        );
    }

    // A narrowing of the earlier sign-in token that ends after one of the
    // renewed token failed leaves the renewed token's back-off in place,
    // whether it fails or not.
    #[test]
    fn a_late_narrowing_of_an_earlier_sign_in_keeps_the_back_off() {
        for (refuse, refuse_for) in [(true, None), (false, Some(RENEWED))] {
            let endpoint = Arc::new(NarrowEndpoint {
                refuse,
                refuse_for,
                ..NarrowEndpoint::default()
            });
            let world = narrow_world(Arc::clone(&endpoint));
            let narrow = |token: &str| world.redeemer.narrow("github:i", token, &acme_app(), NOW);
            assert!(narrow(RENEWED).is_none());
            assert_eq!(narrow(TOKEN).is_none(), refuse);
            assert!(narrow(RENEWED).is_none());
            let asked: Vec<_> = endpoint
                .got
                .lock()
                .unwrap()
                .iter()
                .map(|(token, _)| token.clone())
                .collect();
            assert_eq!(asked, [RENEWED, TOKEN]);
        }
    }

    // A renewal is audited as its own record when the narrowing
    // that follows it fails and the request is refused.
    #[test]
    fn a_renewal_is_audited_when_its_narrowing_fails() {
        let endpoint = Arc::new(NarrowEndpoint {
            refuse: true,
            renews: true,
            ..NarrowEndpoint::default()
        });
        let world = narrow_world_at(Arc::clone(&endpoint), NOW - 1, Arc::new(|| NOW));
        let sealed = sealed_with(&world, Breadth::Narrow, Some(acme_app()));
        let (upstream, end, records) = send(&world, "b1", &api(), "api.github.com", &sealed);
        assert_eq!(refused(&end), Some(NARROWING_FAILED));
        assert!(upstream.is_empty());
        assert_eq!(renewal_records(&records), 1);
        assert_eq!(records.last().unwrap().outcome, Outcome::Refuse);
        assert_eq!(
            *endpoint.got.lock().unwrap(),
            vec![(RENEWED.to_owned(), acme_app())]
        );
    }
}
