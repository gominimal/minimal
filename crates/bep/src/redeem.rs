//! The redemption decision: [`decide`] admits a sealed value or names the first [`Check`] that
//! refused it.
//!
//! [`decide`] is a pure function over owned values. It reads no clock, socket or key, so a property
//! test and a Kani harness can cover every input. The box ids and the authority hosts are type
//! parameters, and a Kani harness uses `u8` ids so it can exhaust them. A request that carries no
//! sealed value goes to [`decide_plain`], which makes only the egress and request-authority checks.

use std::fmt;

use crate::handle::{Handle, Inject};
use crate::seal::{BoundField, Breadth, Mode, OpenError, Opened};

/// What the shell found when it opened the sealed value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unsealed<B> {
    /// The value does not decrypt under this host's proxy key. This includes
    /// a value sealed to another host's key.
    Undecryptable,
    /// The value decrypted, but its member carries no `breadth` or one this
    /// proxy does not recognise. [`crate::seal::open`] reports this without
    /// the value's context, so no box id comes with it.
    Unbounded,
    /// The value decrypted, but it names a box other than the one the shell
    /// bound the open to. [`crate::seal::open`] reports this as
    /// [`OpenError::ContextMismatch`] with [`BoundField::BoxId`], before it
    /// reads the member, so no bounds come with it. [`decide`] refuses it
    /// at the attribution check.
    OtherBox,
    /// The value decrypted for the box the shell bound the open to, but it
    /// is past its expiry, or its member is past the member's own expiry.
    /// [`crate::seal::open`] reports this as [`OpenError::Expired`] before
    /// it reads the member, so no bounds come with it. [`decide`] refuses
    /// it at the expiry check, after the attribution check.
    Expired,
    /// The value decrypted.
    Opened {
        /// The box the value names.
        box_id: B,
        /// The member's bounds.
        bounds: Bounds,
        /// The earliest expiry of the value and its member, in seconds
        /// since the Unix epoch.
        expiry: u64,
    },
}

impl Unsealed<String> {
    /// Maps the result of [`crate::seal::open`] to the decryption fact.
    ///
    /// The shell binds the open to the box id that the source resolves to. A cohort source resolves
    /// to no single box, and [`crate::seal`] cannot read the value's box id before the open, so the
    /// shell binds the open to each live cohort box in turn and keeps the first result that is not
    /// [`Unsealed::OtherBox`].
    ///
    /// # Errors
    ///
    /// Every [`OpenError`] that is not mapped to a fact comes back unchanged, and the shell refuses
    /// on it. [`OpenError::Unsupported`] is one of these and not [`Unsealed::Undecryptable`],
    /// because it says the header's type, algorithm or key is one this proxy does not read.
    pub fn from_open(result: Result<Opened, OpenError>) -> Result<Self, OpenError> {
        match result {
            Ok(opened) => Ok(Self::Opened {
                expiry: opened
                    .member
                    .exp
                    .map_or(opened.context.expiry, |exp| exp.min(opened.context.expiry)),
                box_id: opened.context.box_id,
                bounds: Bounds {
                    mode: Some(opened.context.mode),
                    breadth: Some(opened.member.breadth),
                },
            }),
            Err(OpenError::NotOpenable) => Ok(Self::Undecryptable),
            Err(OpenError::Expired) => Ok(Self::Expired),
            Err(OpenError::UnknownBreadth) => Ok(Self::Unbounded),
            Err(OpenError::ContextMismatch(BoundField::BoxId)) => Ok(Self::OtherBox),
            Err(other) => Err(other),
        }
    }
}

/// The bounds a sealed member carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bounds {
    /// The mode, or `None` when the value carries none.
    pub mode: Option<Mode>,
    /// The breadth, or `None` when the member carries none or one this
    /// proxy does not recognise.
    pub breadth: Option<Breadth>,
}

/// The box the connection's source address resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution<B> {
    /// The source resolves to no live box.
    NoLiveBox,
    /// The source is the own address of this live `own_ip` box.
    OwnIp(B),
    /// The source is the shared address of this host's live `host_ip` boxes. It does not say which
    /// one. On an un-enrolled node every VM-hosted box and the host shell send from this address
    /// (see [`Redemption::named_box_in_cohort`]).
    HostIpCohort,
}

/// One authority: a hostname, interned as an `H`, and a port.
///
/// A host-set entry written with no port is port 443.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Authority<H> {
    /// The hostname.
    pub host: H,
    /// The port.
    pub port: u16,
}

/// One redemption, as the shell sees it.
///
/// `I` is the injection form of a store handle, and the shell uses [`Inject`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redemption<B, H, I = Inject> {
    /// The decryption fact, with the named box and the member's bounds.
    pub unsealed: Unsealed<B>,
    /// The box the connection's source resolves to.
    pub attribution: Attribution<B>,
    /// Whether the box the value names is a live box of this host behind the cohort's shared
    /// address.
    ///
    /// On an enrolled node, the shell sets this field only when the named box is a live `host_ip`
    /// box, so cross-box redemption between `own_ip` boxes is always refused. On an un-enrolled
    /// node every VM-hosted box, `own_ip` included, and the host shell send from one shared
    /// attachment. The shell gives such a source as [`Attribution::HostIpCohort`] and sets this
    /// field when the named box is any live VM-hosted box of this host. The cross-box and
    /// host-shell refusals do not hold there, and the admission is audited `cohort_attributed`.
    pub named_box_in_cohort: bool,
    /// The clock reading for this request, in seconds since the Unix epoch.
    pub now: u64,
    /// The box ids that the revocations in force name. The shell selects
    /// the revocations in force before it calls [`decide`].
    pub revoked: Vec<B>,
    /// The authority the connection arrived on.
    pub authority: Authority<H>,
    /// The module's host set at the version the value carries.
    pub bound_set: Vec<Authority<H>>,
    /// The module's current host set.
    pub current_set: Vec<Authority<H>>,
    /// The request's `Host` header and request target.
    pub request: RequestAuthority<H>,
    /// The authorities the sending box's declared egress admits.
    pub egress: Vec<Authority<H>>,
    /// The member's handle, as [`crate::handle::read_opened`] found it.
    /// The shell reads it from the same [`Opened`] that gave
    /// [`Self::unsealed`], so it is the sealed member's own `jws`.
    pub handle: Handle<H, I>,
}

/// The authorities a request names, beside the one it arrived on.
///
/// An authority written with no port is port 443.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestAuthority<H> {
    /// The `Host` header, or the HTTP/2 `:authority`. `None` when the
    /// request carries neither, which never equals the connection authority.
    pub host: Option<Authority<H>>,
    /// The authority of an absolute-form request target. `None` for an
    /// origin-form target, which names the connection authority itself.
    pub target: Option<Authority<H>>,
}

impl<H: PartialEq> RequestAuthority<H> {
    /// Whether the request names only `connection`.
    fn pins(&self, connection: &Authority<H>) -> bool {
        self.host.as_ref() == Some(connection)
            && self.target.as_ref().is_none_or(|t| t == connection)
    }
}

/// One request that carries no sealed value, as the shell sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plain<H> {
    /// The authority the connection arrived on.
    pub authority: Authority<H>,
    /// The request's `Host` header and request target.
    pub request: RequestAuthority<H>,
    /// The authorities the sending box's declared egress admits.
    pub egress: Vec<Authority<H>>,
}

/// How an admitted request was attributed to the box the value names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attributed {
    /// The source is the named box's own address.
    OwnBox,
    /// The source is the `host_ip` cohort, and the named box is in it. The
    /// audit records this `cohort_attributed`.
    Cohort,
}

impl Attributed {
    /// The audit record's marker for this attribution, or `None` when the
    /// source is the named box's own address.
    #[must_use]
    pub fn marker(self) -> Option<&'static str> {
        match self {
            Self::OwnBox => None,
            Self::Cohort => Some("cohort_attributed"),
        }
    }
}

/// The check that refused a redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// The value does not decrypt under this host's proxy key.
    Undecryptable,
    /// The member carries no `mode` or no recognised `breadth`.
    UnboundedMember,
    /// The source address resolves to no live box.
    NoLiveBox,
    /// The source is a box other than the one the value names, or the
    /// `host_ip` cohort when the named box is not in it.
    CrossBox,
    /// The clock is at or after the value's expiry.
    Expired,
    /// A revocation in force names the value's box.
    Revoked,
    /// The hostname is in the module's current host set, but not on the
    /// connection's port.
    OffPort,
    /// The authority is not in the value's bound host set.
    OutsideBoundSet,
    /// The authority is not in the module's current host set.
    OutsideCurrentSet,
    /// The sending box's declared egress does not admit the authority.
    OutsideDeclaredEgress,
    /// The `Host` header or the request target names an authority other
    /// than the connection authority.
    HostMismatch,
    /// The member's handle does not verify under a registered client key,
    /// is past its expiry, or disagrees with its current rule.
    StoreHandleInvalid,
}

impl Check {
    /// The audit record's marker for this check.
    #[must_use]
    pub fn marker(self) -> &'static str {
        match self {
            Self::Undecryptable => "undecryptable",
            Self::UnboundedMember => "unbounded_member",
            Self::NoLiveBox => "no_live_box",
            Self::CrossBox => "cross_box",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::OffPort => "off_port",
            Self::OutsideBoundSet => "outside_bound_set",
            Self::OutsideCurrentSet => "outside_current_set",
            Self::OutsideDeclaredEgress => "outside_declared_egress",
            Self::HostMismatch => "host_mismatch",
            Self::StoreHandleInvalid => "store_handle_invalid",
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.marker())
    }
}

/// The redemption decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Every check passed.
    Admit {
        /// How the source was attributed to the named box.
        attributed: Attributed,
        /// The member's mode, for the audit.
        mode: Mode,
        /// The member's breadth.
        breadth: Breadth,
    },
    /// The first check that failed.
    Refuse(Check),
}

impl Decision {
    /// The audit record's marker for this decision: the failed check's
    /// marker for a refusal, and the attribution's marker for an admission.
    /// An admission from the named box's own address carries no marker.
    #[must_use]
    pub fn marker(self) -> Option<&'static str> {
        match self {
            Self::Admit { attributed, .. } => attributed.marker(),
            Self::Refuse(check) => Some(check.marker()),
        }
    }

    /// Whether this decision admits a `host_ip` sender for another live `host_ip` box of this host.
    /// The forwarder records it as `cohort_attributed` on the `box_connection` span.
    #[must_use]
    pub fn cohort_attributed(self) -> bool {
        matches!(
            self,
            Self::Admit {
                attributed: Attributed::Cohort,
                ..
            }
        )
    }
}

/// Decides one redemption. Pure: the result depends only on `redemption`.
#[must_use]
pub fn decide<B: PartialEq, H: PartialEq, I: PartialEq>(
    redemption: &Redemption<B, H, I>,
) -> Decision {
    let (box_id, bounds, expiry) = match &redemption.unsealed {
        Unsealed::Undecryptable => return Decision::Refuse(Check::Undecryptable),
        Unsealed::Unbounded => return Decision::Refuse(Check::UnboundedMember),
        // Open refused the value as bound to another box id. The bounds are unknown, so the
        // attribution check is the first that can fail.
        Unsealed::OtherBox => {
            return Decision::Refuse(match redemption.attribution {
                Attribution::NoLiveBox => Check::NoLiveBox,
                Attribution::OwnIp(_) | Attribution::HostIpCohort => Check::CrossBox,
            });
        }
        // Open refused the value as past its expiry. The open was bound to the box the source
        // resolves to, so only the source or the declared egress can fail first.
        Unsealed::Expired => {
            return Decision::Refuse(match redemption.attribution {
                Attribution::NoLiveBox => Check::NoLiveBox,
                Attribution::HostIpCohort if !redemption.named_box_in_cohort => Check::CrossBox,
                Attribution::OwnIp(_) | Attribution::HostIpCohort
                    if !redemption.egress.contains(&redemption.authority) =>
                {
                    Check::OutsideDeclaredEgress
                }
                Attribution::OwnIp(_) | Attribution::HostIpCohort => Check::Expired,
            });
        }
        Unsealed::Opened {
            box_id,
            bounds,
            expiry,
        } => (box_id, bounds, *expiry),
    };
    let (Some(mode), Some(breadth)) = (bounds.mode, bounds.breadth) else {
        return Decision::Refuse(Check::UnboundedMember);
    };
    let attributed = match &redemption.attribution {
        Attribution::NoLiveBox => return Decision::Refuse(Check::NoLiveBox),
        Attribution::OwnIp(sender) if sender == box_id => Attributed::OwnBox,
        Attribution::HostIpCohort if redemption.named_box_in_cohort => Attributed::Cohort,
        Attribution::OwnIp(_) | Attribution::HostIpCohort => {
            return Decision::Refuse(Check::CrossBox);
        }
    };
    let authority = &redemption.authority;
    if !redemption.egress.contains(authority) {
        return Decision::Refuse(Check::OutsideDeclaredEgress);
    }
    if redemption.now >= expiry {
        return Decision::Refuse(Check::Expired);
    }
    if redemption.revoked.contains(box_id) {
        return Decision::Refuse(Check::Revoked);
    }
    if redemption.handle.check(redemption.now).is_err() {
        return Decision::Refuse(Check::StoreHandleInvalid);
    }
    // A credentialed hostname is reached only on a declared port.
    let current = &redemption.current_set;
    if current.iter().any(|a| a.host == authority.host) && !current.contains(authority) {
        return Decision::Refuse(Check::OffPort);
    }
    // The handle's own authorities bound the bound set too, so a bound set wider than the checked
    // handle sends the value nowhere new.
    if !redemption.bound_set.contains(authority)
        || !redemption.handle.authorities.contains(authority)
    {
        return Decision::Refuse(Check::OutsideBoundSet);
    }
    if !current.contains(authority) {
        return Decision::Refuse(Check::OutsideCurrentSet);
    }
    if !redemption.request.pins(authority) {
        return Decision::Refuse(Check::HostMismatch);
    }
    Decision::Admit {
        attributed,
        mode,
        breadth,
    }
}

/// Decides one request that carries no sealed value. Pure: the result
/// depends only on `plain`. The shell forwards the request with no
/// substitution on `Ok`.
///
/// # Errors
///
/// The first check that failed: [`Check::OutsideDeclaredEgress`] or
/// [`Check::HostMismatch`].
pub fn decide_plain<H: PartialEq>(plain: &Plain<H>) -> Result<(), Check> {
    request_check(&plain.authority, &plain.request, &plain.egress).map_or(Ok(()), Err)
}

/// The checks a request passes with or without a sealed value, in order.
fn request_check<H: PartialEq>(
    authority: &Authority<H>,
    request: &RequestAuthority<H>,
    egress: &[Authority<H>],
) -> Option<Check> {
    if !egress.contains(authority) {
        return Some(Check::OutsideDeclaredEgress);
    }
    if !request.pins(authority) {
        return Some(Check::HostMismatch);
    }
    None
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use zeroize::Zeroizing;

    use super::*;
    use crate::handle::Rule;
    use crate::seal::{Binding, Context, Member, MemberKind, MemberList, ProxyKey, open, seal};

    const BOUNDED: Bounds = Bounds {
        mode: Some(Mode::User),
        breadth: Some(Breadth::Full),
    };

    const API: Authority<u8> = Authority { host: 1, port: 443 };

    /// The facts after attribution, set so that every later check passes.
    fn rest<B>() -> Redemption<B, u8, u8> {
        Redemption {
            unsealed: Unsealed::Undecryptable,
            attribution: Attribution::NoLiveBox,
            named_box_in_cohort: false,
            now: 1_500,
            revoked: Vec::new(),
            authority: API,
            bound_set: vec![API],
            current_set: vec![API],
            request: PINNED,
            egress: vec![API],
            handle: valid_handle(),
        }
    }

    /// A handle that passes the handle check at every clock reading.
    fn valid_handle() -> Handle<u8, u8> {
        Handle {
            verified: true,
            bound: true,
            exp: u64::MAX,
            authorities: vec![API],
            inject: None,
            rule: Some(Rule {
                authorities: vec![API],
                inject: None,
            }),
        }
    }

    #[test]
    fn bound_set_wider_than_handle_upstream_is_refused() {
        let other = Authority { host: 2, port: 443 };
        let wide = Redemption {
            bound_set: vec![API, other],
            current_set: vec![API, other],
            ..own(7)
        };
        assert!(wide.handle.check(wide.now).is_ok());
        assert_eq!(
            decide(&reached_unchanged(other, wide.clone())),
            Decision::Refuse(Check::OutsideBoundSet)
        );
        assert_eq!(decide(&reached_unchanged(API, wide)), ADMITTED);
    }

    fn reached_unchanged(
        authority: Authority<u8>,
        redemption: Redemption<u8, u8, u8>,
    ) -> Redemption<u8, u8, u8> {
        Redemption {
            authority,
            request: pinned(authority),
            egress: vec![authority],
            ..redemption
        }
    }

    const PINNED: RequestAuthority<u8> = RequestAuthority {
        host: Some(API),
        target: None,
    };

    fn own(named: u8) -> Redemption<u8, u8, u8> {
        Redemption {
            unsealed: Unsealed::Opened {
                box_id: named,
                bounds: BOUNDED,
                expiry: 2_000,
            },
            attribution: Attribution::OwnIp(named),
            ..rest()
        }
    }

    fn pinned(authority: Authority<u8>) -> RequestAuthority<u8> {
        RequestAuthority {
            host: Some(authority),
            target: None,
        }
    }

    /// `redemption` sent to `authority` with a pinned request and a declared egress. The handle's
    /// `upstream`, and its rule's, take `authority` too, so the handle's verdict holds.
    fn reached(
        authority: Authority<u8>,
        redemption: Redemption<u8, u8, u8>,
    ) -> Redemption<u8, u8, u8> {
        let mut handle = redemption.handle;
        if !handle.authorities.contains(&authority) {
            handle.authorities.push(authority);
            if let Some(rule) = &mut handle.rule
                && !rule.authorities.contains(&authority)
            {
                rule.authorities.push(authority);
            }
        }
        Redemption {
            authority,
            request: pinned(authority),
            egress: vec![authority],
            handle,
            ..redemption
        }
    }

    fn any_request() -> impl Strategy<Value = RequestAuthority<u8>> {
        (
            prop::option::of(any_authority()),
            prop::option::of(any_authority()),
        )
            .prop_map(|(host, target)| RequestAuthority { host, target })
    }

    fn any_unsealed() -> impl Strategy<Value = Unsealed<u8>> {
        prop_oneof![
            Just(Unsealed::Undecryptable),
            Just(Unsealed::Unbounded),
            Just(Unsealed::OtherBox),
            Just(Unsealed::Expired),
            (
                0u8..3,
                prop::option::of(any::<bool>().prop_map(mode_of)),
                any::<bool>(),
                0u64..4_000,
            )
                .prop_map(|(box_id, mode, breadth, expiry)| Unsealed::Opened {
                    box_id,
                    bounds: Bounds {
                        mode,
                        breadth: breadth.then_some(Breadth::Full),
                    },
                    expiry,
                }),
        ]
    }

    fn any_redemption() -> impl Strategy<Value = Redemption<u8, u8, u8>> {
        (
            any_unsealed(),
            (0u8..3, 0u8..3).prop_map(|(source, sender)| match source {
                0 => Attribution::NoLiveBox,
                1 => Attribution::OwnIp(sender),
                _ => Attribution::HostIpCohort,
            }),
            any::<bool>(),
            0u64..4_000,
            prop::collection::vec(0u8..3, 0..=2),
            any_authority(),
            (
                prop::collection::vec(any_authority(), 0..=4),
                prop::collection::vec(any_authority(), 0..=4),
                prop::collection::vec(any_authority(), 0..=4),
            ),
            any_request(),
            any_handle(),
        )
            .prop_map(
                |(
                    unsealed,
                    attribution,
                    named_box_in_cohort,
                    now,
                    revoked,
                    authority,
                    (bound_set, current_set, egress),
                    request,
                    handle,
                )| Redemption {
                    unsealed,
                    attribution,
                    named_box_in_cohort,
                    now,
                    revoked,
                    authority,
                    bound_set,
                    current_set,
                    request,
                    egress,
                    handle,
                },
            )
    }

    fn any_handle() -> impl Strategy<Value = Handle<u8, u8>> {
        (
            (any::<bool>(), any::<bool>()),
            0u64..4_000,
            prop::collection::vec(any_authority(), 0..=4),
            prop::option::of(0u8..3),
            prop::option::of((
                prop::collection::vec(any_authority(), 0..=4),
                prop::option::of(0u8..3),
            )),
        )
            .prop_map(
                |((verified, bound), exp, authorities, inject, rule)| Handle {
                    verified,
                    bound,
                    exp,
                    authorities,
                    inject,
                    rule: rule.map(|(authorities, inject)| Rule {
                        authorities,
                        inject,
                    }),
                },
            )
    }

    /// The checks written out one by one in their order, apart from [`decide`]. Each entry is a
    /// check and whether it fails.
    fn failures(r: &Redemption<u8, u8, u8>) -> Vec<(Check, bool)> {
        let a = r.authority;
        let (opened, box_id, bounded, expiry) = match &r.unsealed {
            Unsealed::Opened {
                box_id,
                bounds,
                expiry,
            } => (
                true,
                Some(*box_id),
                bounds.mode.is_some() && bounds.breadth.is_some(),
                Some(*expiry),
            ),
            Unsealed::Undecryptable | Unsealed::Unbounded => (false, None, false, None),
            Unsealed::OtherBox | Unsealed::Expired => (false, None, true, None),
        };
        let attributed = match &r.attribution {
            Attribution::NoLiveBox => false,
            Attribution::OwnIp(sender) => {
                opened && Some(*sender) == box_id || matches!(r.unsealed, Unsealed::Expired)
            }
            Attribution::HostIpCohort => {
                r.named_box_in_cohort && !matches!(r.unsealed, Unsealed::OtherBox)
            }
        };
        let credentialed = r.current_set.iter().any(|c| c.host == a.host);
        let host_pinned = r.request.host == Some(a);
        let target_pinned = r.request.target.is_none() || r.request.target == Some(a);
        vec![
            (
                Check::Undecryptable,
                matches!(r.unsealed, Unsealed::Undecryptable),
            ),
            (Check::UnboundedMember, !bounded),
            (
                Check::NoLiveBox,
                matches!(r.attribution, Attribution::NoLiveBox),
            ),
            (Check::CrossBox, !attributed),
            (Check::OutsideDeclaredEgress, !r.egress.contains(&a)),
            (
                Check::Expired,
                matches!(r.unsealed, Unsealed::Expired) || expiry.is_some_and(|e| r.now >= e),
            ),
            (
                Check::Revoked,
                box_id.is_some_and(|b| r.revoked.contains(&b)),
            ),
            (Check::StoreHandleInvalid, !handle_valid(&r.handle, r.now)),
            (Check::OffPort, credentialed && !r.current_set.contains(&a)),
            (
                Check::OutsideBoundSet,
                !r.bound_set.contains(&a) || !r.handle.authorities.contains(&a),
            ),
            (Check::OutsideCurrentSet, !r.current_set.contains(&a)),
            (Check::HostMismatch, !(host_pinned && target_pinned)),
        ]
    }

    /// The handle check, written out apart from [`Handle::check`].
    fn handle_valid(h: &Handle<u8, u8>, now: u64) -> bool {
        h.verified
            && h.bound
            && now < h.exp
            && h.rule.as_ref().is_some_and(|rule| {
                h.authorities.iter().all(|a| rule.authorities.contains(a))
                    && h.inject == rule.inject
            })
    }

    const ADMITTED: Decision = Decision::Admit {
        attributed: Attributed::OwnBox,
        mode: Mode::User,
        breadth: Breadth::Full,
    };

    fn any_authority() -> impl Strategy<Value = Authority<u8>> {
        (0u8..4, prop::sample::select(vec![443u16, 8443, 80]))
            .prop_map(|(host, port)| Authority { host, port })
    }

    fn key(bytes: [u8; 32]) -> Option<ProxyKey> {
        ProxyKey::from_bytes(&bytes)
    }

    fn sealed_to(key: &ProxyKey, box_id: &str, host: &str, mode: Mode) -> String {
        let context = Context {
            box_id: box_id.into(),
            host: host.into(),
            module: "github".into(),
            host_set_version: 1,
            mode,
            iat: 1_000,
            expiry: 2_000,
            kid: key.public().kid(),
        };
        let members = MemberList {
            members: vec![Member {
                kind: MemberKind::SignIn,
                breadth: Breadth::Full,
                jws: Zeroizing::new("h.p.s".into()),
                exp: None,
            }],
            default_owner: None,
        };
        seal(&key.public(), &context, &members).expect("seal")
    }

    fn mode_of(user: bool) -> Mode {
        if user { Mode::User } else { Mode::Installation }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn prop_off_host_sealed_value_is_refused(
            sealer in any::<[u8; 32]>(),
            host_key in any::<[u8; 32]>(),
            box_id in "[a-z0-9]{1,12}",
            user in any::<bool>(),
        ) {
            let (Some(sealer), Some(host_key)) = (key(sealer), key(host_key)) else {
                return Ok(());
            };
            let sealed = sealed_to(&sealer, &box_id, "host-a", mode_of(user));
            let binding = Binding {
                box_id: box_id.clone(),
                host: "host-a".into(),
                module: "github".into(),
                now: 1_500,
            };
            let same_key = sealer.public().kid() == host_key.public().kid();
            let unsealed = Unsealed::from_open(open(&host_key, &sealed, &binding))
                .expect("a decryption fact");
            let decision = decide(&Redemption {
                unsealed,
                attribution: Attribution::OwnIp(box_id.clone()),
                named_box_in_cohort: false,
                ..rest()
            });
            if same_key {
                prop_assert!(matches!(decision, Decision::Admit { .. }), "admitted");
            } else {
                prop_assert_eq!(decision, Decision::Refuse(Check::Undecryptable));
            }

            let own = Unsealed::from_open(open(&sealer, &sealed, &binding))
                .expect("a decryption fact");
            prop_assert_eq!(
                decide(&Redemption {
                    unsealed: own,
                    attribution: Attribution::OwnIp(box_id),
                    named_box_in_cohort: false,
                    ..rest()
                }),
                Decision::Admit {
                    attributed: Attributed::OwnBox,
                    mode: mode_of(user),
                    breadth: Breadth::Full,
                }
            );
        }

        #[test]
        fn prop_cross_box_sealed_value_is_refused(
            named in any::<u8>(),
            sender in any::<u8>(),
            source in 0u8..3,
            in_cohort in any::<bool>(),
        ) {
            let attribution = match source {
                0 => Attribution::NoLiveBox,
                1 => Attribution::OwnIp(sender),
                _ => Attribution::HostIpCohort,
            };
            let decision = decide(&Redemption {
                unsealed: Unsealed::Opened { box_id: named, bounds: BOUNDED, expiry: 2_000 },
                attribution: attribution.clone(),
                named_box_in_cohort: in_cohort,
                ..rest()
            });
            let expected = match attribution {
                Attribution::NoLiveBox => Err(Check::NoLiveBox),
                Attribution::OwnIp(s) if s == named => Ok(Attributed::OwnBox),
                Attribution::HostIpCohort if in_cohort => Ok(Attributed::Cohort),
                _ => Err(Check::CrossBox),
            };
            match expected {
                Ok(attributed) => prop_assert_eq!(decision, Decision::Admit {
                    attributed,
                    mode: Mode::User,
                    breadth: Breadth::Full,
                }),
                Err(check) => prop_assert_eq!(decision, Decision::Refuse(check)),
            }
        }

        #[test]
        fn prop_member_without_bounds_is_refused(
            mode in prop::option::of(any::<bool>().prop_map(mode_of)),
            breadth in any::<bool>(),
            named in any::<u8>(),
        ) {
            let bounds = Bounds { mode, breadth: breadth.then_some(Breadth::Full) };
            let decision = decide(&Redemption {
                unsealed: Unsealed::Opened { box_id: named, bounds, expiry: 2_000 },
                attribution: Attribution::OwnIp(named),
                named_box_in_cohort: false,
                ..rest()
            });
            match (bounds.mode, bounds.breadth) {
                (Some(mode), Some(breadth)) => prop_assert_eq!(decision, Decision::Admit {
                    attributed: Attributed::OwnBox,
                    mode,
                    breadth,
                }),
                _ => prop_assert_eq!(decision, Decision::Refuse(Check::UnboundedMember)),
            }
        }

        #[test]
        fn prop_authority_outside_bound_or_current_set_is_refused(
            bound in prop::collection::vec(any_authority(), 0..=4),
            current in prop::collection::vec(any_authority(), 0..=4),
            authority in any_authority(),
            named in any::<u8>(),
        ) {
            let decision = decide(&Redemption {
                authority,
                bound_set: bound.clone(),
                current_set: current.clone(),
                ..reached(authority, own(named))
            });
            let in_bound = bound.contains(&authority);
            let in_current = current.contains(&authority);
            let credentialed = current.iter().any(|a| a.host == authority.host);
            let expected = if credentialed && !in_current {
                Decision::Refuse(Check::OffPort)
            } else if !in_bound {
                Decision::Refuse(Check::OutsideBoundSet)
            } else if !in_current {
                Decision::Refuse(Check::OutsideCurrentSet)
            } else {
                ADMITTED
            };
            prop_assert_eq!(decision, expected);
            prop_assert_eq!(matches!(decision, Decision::Admit { .. }), in_bound && in_current);
        }

        #[test]
        fn prop_expired_or_revoked_value_is_refused(
            now in 0u64..4_000,
            expiry in 0u64..4_000,
            revoked in prop::collection::vec(0u8..4, 0..=3),
            named in 0u8..4,
        ) {
            let decision = decide(&Redemption {
                unsealed: Unsealed::Opened { box_id: named, bounds: BOUNDED, expiry },
                now,
                revoked: revoked.clone(),
                ..own(named)
            });
            let expected = if now >= expiry {
                Decision::Refuse(Check::Expired)
            } else if revoked.contains(&named) {
                Decision::Refuse(Check::Revoked)
            } else {
                ADMITTED
            };
            prop_assert_eq!(decision, expected);

            prop_assert_eq!(
                decide(&Redemption {
                    unsealed: Unsealed::Expired,
                    revoked,
                    ..own(named)
                }),
                Decision::Refuse(Check::Expired)
            );
        }

        #[test]
        fn prop_off_port_connection_is_refused(
            current in prop::collection::vec(any_authority(), 1..=4),
            pick in any::<prop::sample::Index>(),
            port in any::<u16>(),
            named in any::<u8>(),
        ) {
            let host = pick.get(&current).host;
            let authority = Authority { host, port };
            let decision = decide(&Redemption {
                authority,
                bound_set: current.clone(),
                current_set: current.clone(),
                ..reached(authority, own(named))
            });
            if current.contains(&authority) {
                prop_assert_eq!(decision, ADMITTED);
            } else {
                prop_assert_eq!(decision, Decision::Refuse(Check::OffPort));
            }
        }

        #[test]
        fn prop_undeclared_egress_authority_is_refused(
            egress in prop::collection::vec(any_authority(), 0..=4),
            authority in any_authority(),
            named in any::<u8>(),
            other in any_redemption(),
        ) {
            let declared = egress.contains(&authority);

            let decision = decide(&Redemption {
                bound_set: vec![authority],
                current_set: vec![authority],
                egress: egress.clone(),
                ..reached(authority, own(named))
            });
            if declared {
                prop_assert_eq!(decision, ADMITTED);
            } else {
                prop_assert_eq!(decision, Decision::Refuse(Check::OutsideDeclaredEgress));
            }

            let plain = decide_plain(&Plain {
                authority,
                request: pinned(authority),
                egress: egress.clone(),
            });
            if declared {
                prop_assert_eq!(plain, Ok(()));
            } else {
                prop_assert_eq!(plain, Err(Check::OutsideDeclaredEgress));
            }

            let reach = other.authority;
            let any = decide(&Redemption { egress: egress.clone(), ..other });
            if matches!(any, Decision::Admit { .. }) {
                prop_assert!(egress.contains(&reach));
            }
        }

        #[test]
        fn prop_host_header_mismatch_is_refused(
            authority in any_authority(),
            request in any_request(),
            named in any::<u8>(),
        ) {
            let pinned_request = request.host == Some(authority)
                && request.target.is_none_or(|t| t == authority);

            let decision = decide(&Redemption {
                request,
                ..reached(authority, Redemption {
                    bound_set: vec![authority],
                    current_set: vec![authority],
                    ..own(named)
                })
            });
            if pinned_request {
                prop_assert_eq!(decision, ADMITTED);
            } else {
                prop_assert_eq!(decision, Decision::Refuse(Check::HostMismatch));
            }

            let plain = decide_plain(&Plain {
                authority,
                request,
                egress: vec![authority],
            });
            if pinned_request {
                prop_assert_eq!(plain, Ok(()));
            } else {
                prop_assert_eq!(plain, Err(Check::HostMismatch));
            }
        }

        #[test]
        fn prop_admit_iff_every_check_passes(r in any_redemption()) {
            admits_iff_every_check_passes(&r)?;

            // The same facts, with every authority check passing, so the
            // earlier checks decide alone.
            let a = r.authority;
            let mut reaching = reached(a, r);
            reaching.bound_set.push(a);
            reaching.current_set.push(a);
            admits_iff_every_check_passes(&reaching)?;

            // And sent from the box the value names, so an opened value
            // reaches the expiry, revocation and bounds checks.
            if let Unsealed::Opened { box_id, .. } = reaching.unsealed {
                reaching.attribution = Attribution::OwnIp(box_id);
                admits_iff_every_check_passes(&reaching)?;
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn prop_store_handle_verified_against_current_rule(
            handle in any_handle(),
            now in 0u64..4_000,
        ) {
            // `reached` puts `API` in the handle's upstream, and in its rule's, so the handle's
            // verdict is the same and only the handle check decides.
            let r = reached(API, Redemption {
                now,
                handle: handle.clone(),
                unsealed: Unsealed::Opened {
                    box_id: 1,
                    bounds: BOUNDED,
                    expiry: u64::MAX,
                },
                ..own(1)
            });
            let valid = handle.verified
                && handle.bound
                && now < handle.exp
                && handle.rule.as_ref().is_some_and(|rule| {
                    handle.authorities.iter().all(|a| rule.authorities.contains(a))
                        && handle.inject == rule.inject
                });
            let decision = decide(&r);
            if valid {
                prop_assert_eq!(decision, ADMITTED);
            } else {
                prop_assert_eq!(decision, Decision::Refuse(Check::StoreHandleInvalid));
                prop_assert_eq!(Check::StoreHandleInvalid.marker(), "store_handle_invalid");
            }
            prop_assert_eq!(handle.check(now).is_ok(), valid);
            prop_assert_eq!(r.handle.check(now).is_ok(), valid);
            admits_iff_every_check_passes(&r)?;
        }
    }

    fn admits_iff_every_check_passes(r: &Redemption<u8, u8, u8>) -> Result<(), TestCaseError> {
        let first = failures(r).into_iter().find(|(_, failed)| *failed);
        let decision = decide(r);
        match first {
            Some((check, _)) => prop_assert_eq!(decision, Decision::Refuse(check)),
            None => {
                let Unsealed::Opened { bounds, .. } = r.unsealed else {
                    panic!("every check passed for a value that did not open");
                };
                let attributed = if matches!(r.attribution, Attribution::OwnIp(_)) {
                    Attributed::OwnBox
                } else {
                    Attributed::Cohort
                };
                prop_assert_eq!(
                    decision,
                    Decision::Admit {
                        attributed,
                        mode: bounds.mode.expect("a mode"),
                        breadth: bounds.breadth.expect("a breadth"),
                    }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn from_open_expired_is_refused_as_expired() {
        let Some(key) = key([5; 32]) else {
            panic!("a valid key");
        };
        let sealed = sealed_to(&key, "box-a", "host-a", Mode::User);
        let at = |now| Binding {
            box_id: "box-a".into(),
            host: "host-a".into(),
            module: "github".into(),
            now,
        };
        let late = Unsealed::from_open(open(&key, &sealed, &at(2_000))).expect("a decryption fact");
        assert_eq!(late, Unsealed::Expired);
        let decision = decide(&Redemption {
            unsealed: late,
            attribution: Attribution::OwnIp("box-a".to_owned()),
            ..rest()
        });
        assert_eq!(decision, Decision::Refuse(Check::Expired));
        assert_eq!(Check::Expired.marker(), "expired");

        let early =
            Unsealed::from_open(open(&key, &sealed, &at(1_500))).expect("a decryption fact");
        let Unsealed::Opened { expiry, .. } = early else {
            panic!("an opened value");
        };
        assert_eq!(expiry, 2_000);
    }

    #[test]
    fn from_open_unknown_breadth_is_refused_as_unbounded_member() {
        let unsealed =
            Unsealed::from_open(Err(OpenError::UnknownBreadth)).expect("a decryption fact");
        assert_eq!(unsealed, Unsealed::Unbounded);
        for attribution in [
            Attribution::NoLiveBox,
            Attribution::OwnIp("a".to_owned()),
            Attribution::HostIpCohort,
        ] {
            let decision = decide(&Redemption {
                unsealed: unsealed.clone(),
                attribution,
                named_box_in_cohort: true,
                ..rest()
            });
            assert_eq!(decision, Decision::Refuse(Check::UnboundedMember));
            let Decision::Refuse(check) = decision else {
                unreachable!()
            };
            assert_eq!(check.marker(), "unbounded_member");
        }
    }

    #[test]
    fn from_open_other_box_is_refused_as_cross_box() {
        let Some(key) = key([7; 32]) else {
            panic!("a valid key");
        };
        let sealed = sealed_to(&key, "box-a", "host-a", Mode::User);
        let binding = Binding {
            box_id: "box-b".into(),
            host: "host-a".into(),
            module: "github".into(),
            now: 1_500,
        };
        let unsealed =
            Unsealed::from_open(open(&key, &sealed, &binding)).expect("a decryption fact");
        assert_eq!(unsealed, Unsealed::OtherBox);
        for (attribution, check) in [
            (Attribution::NoLiveBox, Check::NoLiveBox),
            (Attribution::OwnIp("box-b".to_owned()), Check::CrossBox),
            (Attribution::HostIpCohort, Check::CrossBox),
        ] {
            let decision = decide(&Redemption {
                unsealed: unsealed.clone(),
                attribution,
                named_box_in_cohort: true,
                ..rest()
            });
            assert_eq!(decision, Decision::Refuse(check));
        }
        assert_eq!(Check::CrossBox.marker(), "cross_box");
    }

    #[test]
    fn cohort_open_bound_to_named_box_is_admitted_as_cohort() {
        let Some(key) = key([9; 32]) else {
            panic!("a valid key");
        };
        let sealed = sealed_to(&key, "box-a", "host-a", Mode::User);
        let bind = |box_id: &str| Binding {
            box_id: box_id.into(),
            host: "host-a".into(),
            module: "github".into(),
            now: 1_500,
        };
        let mut admitted = None;
        for live in ["box-b", "box-a"] {
            let unsealed =
                Unsealed::from_open(open(&key, &sealed, &bind(live))).expect("a decryption fact");
            if unsealed == Unsealed::OtherBox {
                let decision = decide(&Redemption {
                    unsealed,
                    attribution: Attribution::HostIpCohort,
                    named_box_in_cohort: true,
                    ..rest()
                });
                assert_eq!(decision, Decision::Refuse(Check::CrossBox));
                continue;
            }
            admitted = Some(decide(&Redemption {
                unsealed,
                attribution: Attribution::HostIpCohort,
                named_box_in_cohort: true,
                ..rest()
            }));
            break;
        }
        assert_eq!(
            admitted,
            Some(Decision::Admit {
                attributed: Attributed::Cohort,
                mode: Mode::User,
                breadth: Breadth::Full,
            })
        );
    }

    #[test]
    fn host_ip_redemption_is_cohort_attributed() {
        const NAMED: u8 = 7;
        let cohort = Redemption {
            attribution: Attribution::HostIpCohort,
            named_box_in_cohort: true,
            ..own(NAMED)
        };
        let decision = decide(&cohort);
        assert_eq!(
            decision,
            Decision::Admit {
                attributed: Attributed::Cohort,
                mode: Mode::User,
                breadth: Breadth::Full,
            }
        );
        assert_eq!(decision.marker(), Some("cohort_attributed"));
        assert!(decision.cohort_attributed());

        let own_box = decide(&own(NAMED));
        assert_eq!(own_box.marker(), None);
        assert!(!own_box.cohort_attributed());

        let other_box = decide(&Redemption {
            attribution: Attribution::OwnIp(NAMED + 1),
            ..own(NAMED)
        });
        assert_eq!(other_box, Decision::Refuse(Check::CrossBox));
        assert_eq!(other_box.marker(), Some("cross_box"));
        assert!(!other_box.cohort_attributed());

        let outside = decide(&Redemption {
            named_box_in_cohort: false,
            ..cohort.clone()
        });
        assert_eq!(outside, Decision::Refuse(Check::CrossBox));
        assert_eq!(outside.marker(), Some("cross_box"));
        assert!(!outside.cohort_attributed());

        let expired = decide(&Redemption {
            now: 2_000,
            ..cohort.clone()
        });
        assert_eq!(expired, Decision::Refuse(Check::Expired));
        let revoked = decide(&Redemption {
            revoked: vec![NAMED],
            ..cohort
        });
        assert_eq!(revoked, Decision::Refuse(Check::Revoked));
        assert!(!revoked.cohort_attributed());
    }

    /// An unsupported header is not a value sealed to another key, so the
    /// shell gets the error back and the marker never says `undecryptable`.
    #[test]
    fn from_open_unsupported_comes_back_unchanged() {
        assert_eq!(
            Unsealed::<String>::from_open(Err(OpenError::Unsupported)),
            Err(OpenError::Unsupported)
        );
        assert_eq!(
            Unsealed::<String>::from_open(Err(OpenError::NotOpenable)),
            Ok(Unsealed::Undecryptable)
        );
    }

    #[test]
    fn markers_name_each_check() {
        let markers = [
            Check::Undecryptable,
            Check::UnboundedMember,
            Check::NoLiveBox,
            Check::CrossBox,
            Check::Expired,
            Check::Revoked,
            Check::OffPort,
            Check::OutsideBoundSet,
            Check::OutsideCurrentSet,
            Check::OutsideDeclaredEgress,
            Check::HostMismatch,
            Check::StoreHandleInvalid,
        ]
        .map(Check::marker);
        assert_eq!(
            markers,
            [
                "undecryptable",
                "unbounded_member",
                "no_live_box",
                "cross_box",
                "expired",
                "revoked",
                "off_port",
                "outside_bound_set",
                "outside_current_set",
                "outside_declared_egress",
                "host_mismatch",
                "store_handle_invalid",
            ]
        );
    }

    fn sealed_store_member(seed: u8) -> Opened {
        use crate::handle::{Claims, sign};
        use p256::ecdsa::SigningKey;

        let client = SigningKey::from_slice(&[seed; 32]).expect("a valid scalar");
        let jws = sign(
            &client,
            &Claims {
                sub: "b1".into(),
                node_id: "host".into(),
                store: "keychain".into(),
                id: "anthropic".into(),
                authorities: vec!["api.anthropic.com".into()],
                inject: Some(bearer()),
                iat: 1_000,
                exp: 2_000,
                jti: "jti-store".into(),
                github: None,
            },
        );
        let proxy = key([5; 32]).expect("a proxy key");
        let context = Context {
            box_id: "b1".into(),
            host: "host".into(),
            module: "github".into(),
            host_set_version: 1,
            mode: Mode::User,
            iat: 1_000,
            expiry: 2_000,
            kid: proxy.public().kid(),
        };
        let members = MemberList {
            members: vec![Member {
                kind: MemberKind::Store,
                breadth: Breadth::Full,
                jws: Zeroizing::new(jws),
                exp: None,
            }],
            default_owner: None,
        };
        let sealed = seal(&proxy.public(), &context, &members).expect("seal");
        open(
            &proxy,
            &sealed,
            &Binding {
                box_id: "b1".into(),
                host: "host".into(),
                module: "github".into(),
                now: 1_500,
            },
        )
        .expect("the store member opens")
    }

    fn bearer() -> Inject {
        Inject::Header {
            name: "Authorization".into(),
            prefix: Some("Bearer ".into()),
        }
    }

    /// For a store handle the bound set is the handle's `upstream` and the current set is the
    /// rule's authorities.
    fn store_redemption(
        opened: &Opened,
        keys: &crate::handle::ClientKeys,
    ) -> (crate::handle::Read, Redemption<String, String>) {
        use crate::handle::{StoreRule, read_opened};
        use crate::module::GITHUB;

        let rules = vec![StoreRule {
            store: "keychain".into(),
            id: "anthropic".into(),
            authorities: vec!["api.anthropic.com:443".into()],
            inject: bearer(),
        }];
        let read = read_opened(opened, keys, &rules, &GITHUB, 1_500);
        let api = Authority {
            host: "api.anthropic.com".to_owned(),
            port: 443,
        };
        let redemption = Redemption {
            unsealed: Unsealed::from_open(Ok(opened.clone())).expect("opened"),
            attribution: Attribution::OwnIp("b1".to_owned()),
            named_box_in_cohort: false,
            now: 1_500,
            revoked: Vec::new(),
            authority: api.clone(),
            bound_set: read.handle.authorities.clone(),
            current_set: read
                .handle
                .rule
                .as_ref()
                .map(|rule| rule.authorities.clone())
                .unwrap_or_default(),
            request: RequestAuthority {
                host: Some(api.clone()),
                target: None,
            },
            egress: vec![api],
            handle: read.handle.clone(),
        };
        (read, redemption)
    }

    #[test]
    fn a_store_member_round_trips_sealed() {
        use crate::handle::ClientKeys;
        use p256::ecdsa::SigningKey;

        let opened = sealed_store_member(7);
        assert_eq!(opened.member.kind, MemberKind::Store);
        assert_eq!(opened.member.breadth, Breadth::Full);

        let client = SigningKey::from_slice(&[7; 32]).expect("a valid scalar");
        let mut keys = ClientKeys::new();
        keys.register(&client.verifying_key().to_sec1_bytes())
            .expect("register");
        let (read, redemption) = store_redemption(&opened, &keys);
        assert_eq!(read.identifier.as_deref(), Some("keychain:anthropic"));
        assert_eq!(read.jti.as_deref(), Some("jti-store"));
        assert!(read.handle.verified);
        assert_eq!(read.handle.inject, Some(bearer()));
        assert!(matches!(decide(&redemption), Decision::Admit { .. }));
    }

    #[test]
    fn a_store_handle_with_an_unregistered_key_is_refused() {
        use crate::handle::ClientKeys;
        use p256::ecdsa::SigningKey;

        let opened = sealed_store_member(7);
        let other = SigningKey::from_slice(&[9; 32]).expect("a valid scalar");
        let mut keys = ClientKeys::new();
        keys.register(&other.verifying_key().to_sec1_bytes())
            .expect("register");
        for keys in [ClientKeys::new(), keys] {
            let (read, redemption) = store_redemption(&opened, &keys);
            assert_eq!(read.identifier.as_deref(), Some("keychain:anthropic"));
            assert!(!read.handle.verified);
            assert_eq!(
                decide(&redemption),
                Decision::Refuse(Check::StoreHandleInvalid)
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        Attribution, Authority, Bounds, Check, Decision, Plain, Redemption, RequestAuthority,
        Unsealed, decide, decide_plain,
    };
    use crate::handle::{Handle, Rule};
    use crate::seal::{Breadth, Mode};

    fn any_mode() -> Option<Mode> {
        match kani::any::<u8>() % 3 {
            0 => None,
            1 => Some(Mode::User),
            _ => Some(Mode::Installation),
        }
    }

    fn any_bounds() -> Bounds {
        Bounds {
            mode: any_mode(),
            breadth: if kani::any() {
                Some(Breadth::Full)
            } else {
                None
            },
        }
    }

    fn any_unsealed() -> Unsealed<u8> {
        match kani::any::<u8>() % 5 {
            0 => Unsealed::Undecryptable,
            1 => Unsealed::Unbounded,
            2 => Unsealed::OtherBox,
            3 => Unsealed::Expired,
            _ => Unsealed::Opened {
                box_id: kani::any(),
                bounds: any_bounds(),
                expiry: kani::any(),
            },
        }
    }

    /// An authority, with the host interned as a `u8` id.
    fn any_authority() -> Authority<u8> {
        Authority {
            host: kani::any(),
            port: kani::any(),
        }
    }

    /// A host set of at most four authorities.
    fn any_set() -> Vec<Authority<u8>> {
        let len = kani::any::<u8>() % 5;
        let mut set = Vec::with_capacity(4);
        for _ in 0..len {
            set.push(any_authority());
        }
        set
    }

    /// The box ids of at most two revocations in force.
    fn any_revoked() -> Vec<u8> {
        let len = kani::any::<u8>() % 3;
        let mut revoked = Vec::with_capacity(2);
        for _ in 0..len {
            revoked.push(kani::any());
        }
        revoked
    }

    fn any_option_authority() -> Option<Authority<u8>> {
        if kani::any() {
            Some(any_authority())
        } else {
            None
        }
    }

    fn any_request() -> RequestAuthority<u8> {
        RequestAuthority {
            host: any_option_authority(),
            target: any_option_authority(),
        }
    }

    fn any_attribution() -> Attribution<u8> {
        match kani::any::<u8>() % 3 {
            0 => Attribution::NoLiveBox,
            1 => Attribution::OwnIp(kani::any()),
            _ => Attribution::HostIpCohort,
        }
    }

    /// A handle with at most four authorities, and its current rule or none.
    fn any_handle() -> Handle<u8, u8> {
        let inject = |pick: u8| if pick % 2 == 0 { None } else { Some(pick) };
        Handle {
            verified: kani::any(),
            bound: kani::any(),
            exp: kani::any(),
            authorities: any_set(),
            inject: inject(kani::any::<u8>() % 4),
            rule: if kani::any() {
                Some(Rule {
                    authorities: any_set(),
                    inject: inject(kani::any::<u8>() % 4),
                })
            } else {
                None
            },
        }
    }

    fn any_redemption() -> Redemption<u8, u8, u8> {
        Redemption {
            unsealed: any_unsealed(),
            attribution: any_attribution(),
            named_box_in_cohort: kani::any(),
            now: kani::any(),
            revoked: any_revoked(),
            authority: any_authority(),
            bound_set: any_set(),
            current_set: any_set(),
            request: any_request(),
            egress: any_set(),
            handle: any_handle(),
        }
    }

    /// BEP-019: a value that does not decrypt is never admitted.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_refuses_undecryptable() {
        let r = any_redemption();
        let decision = decide(&r);
        if matches!(r.unsealed, Unsealed::Undecryptable) {
            kani::cover!(true);
            assert_eq!(decision, Decision::Refuse(Check::Undecryptable));
        }
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(matches!(r.unsealed, Unsealed::Opened { .. }));
        }
    }

    /// BEP-020: an admission comes only from the named `own_ip` box, or
    /// from the `host_ip` cohort when the named box is in it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_refuses_misattributed() {
        let r = any_redemption();
        let decision = decide(&r);
        if matches!(r.unsealed, Unsealed::OtherBox) {
            kani::cover!(true);
            let check = if matches!(r.attribution, Attribution::NoLiveBox) {
                Check::NoLiveBox
            } else {
                Check::CrossBox
            };
            assert_eq!(decision, Decision::Refuse(check));
        }
        if let Decision::Admit { .. } = decision {
            let Unsealed::Opened { box_id, .. } = r.unsealed else {
                panic!("admitted an undecryptable value");
            };
            match r.attribution {
                Attribution::NoLiveBox => panic!("admitted from no live box"),
                Attribution::OwnIp(sender) => {
                    kani::cover!(true);
                    assert_eq!(sender, box_id);
                }
                Attribution::HostIpCohort => {
                    kani::cover!(true);
                    assert!(r.named_box_in_cohort);
                }
            }
        }
    }

    /// BEP-058: an admission always has a mode and a recognised breadth.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_refuses_unbounded_member() {
        let r = any_redemption();
        let decision = decide(&r);
        match r.unsealed {
            Unsealed::Unbounded => {
                kani::cover!(true);
                assert_eq!(decision, Decision::Refuse(Check::UnboundedMember));
            }
            Unsealed::Opened { bounds, .. }
                if bounds.mode.is_none() || bounds.breadth.is_none() =>
            {
                kani::cover!(true);
                assert_eq!(decision, Decision::Refuse(Check::UnboundedMember));
            }
            _ => {}
        }
    }

    /// BEP-021: an admission has the connection authority in the bound set
    /// and in the current set.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_requires_authority_in_both_sets() {
        let r = any_redemption();
        let decision = decide(&r);
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(r.bound_set.contains(&r.authority));
            assert!(r.handle.authorities.contains(&r.authority));
            assert!(r.current_set.contains(&r.authority));
        }
        if decision == Decision::Refuse(Check::OutsideBoundSet) {
            kani::cover!(true);
            assert!(
                !r.bound_set.contains(&r.authority) || !r.handle.authorities.contains(&r.authority)
            );
        }
        if decision == Decision::Refuse(Check::OutsideCurrentSet) {
            kani::cover!(true);
            assert!(!r.current_set.contains(&r.authority));
        }
    }

    /// BEP-024: an admission has the clock before the value's expiry, and
    /// no revocation in force names the value's box.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_refuses_expired_or_revoked() {
        let r = any_redemption();
        let decision = decide(&r);
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            let Unsealed::Opened { box_id, expiry, .. } = r.unsealed else {
                panic!("admitted a value that did not open");
            };
            assert!(r.now < expiry);
            assert!(!r.revoked.contains(&box_id));
        }
        if decision == Decision::Refuse(Check::Expired) {
            match r.unsealed {
                Unsealed::Expired => kani::cover!(true),
                Unsealed::Opened { expiry, .. } => {
                    kani::cover!(true);
                    assert!(r.now >= expiry);
                }
                _ => panic!("refused as expired with no expiry"),
            }
        }
        if decision == Decision::Refuse(Check::Revoked) {
            kani::cover!(true);
            let Unsealed::Opened { box_id, .. } = r.unsealed else {
                panic!("refused as revoked with no box id");
            };
            assert!(r.revoked.contains(&box_id));
        }
    }

    /// BEP-031: an admission has the connection's `host:port` declared in
    /// the current set, and a credentialed hostname on another port is
    /// never admitted.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_enforces_port_discipline() {
        let r = any_redemption();
        let decision = decide(&r);
        let credentialed = r.current_set.iter().any(|a| a.host == r.authority.host);
        let declared = r.current_set.contains(&r.authority);
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(declared);
        }
        if decision == Decision::Refuse(Check::OffPort) {
            kani::cover!(true);
            assert!(credentialed && !declared);
        }
    }

    /// BEP-022: an admission, with or without a sealed value, has the
    /// connection authority in the box's declared egress.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_requires_egress_admission() {
        let r = any_redemption();
        let decision = decide(&r);
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(r.egress.contains(&r.authority));
        }
        if decision == Decision::Refuse(Check::OutsideDeclaredEgress) {
            kani::cover!(true);
            assert!(!r.egress.contains(&r.authority));
        }
        let plain = Plain {
            authority: r.authority,
            request: r.request,
            egress: r.egress,
        };
        match decide_plain(&plain) {
            Ok(()) => {
                kani::cover!(true);
                assert!(plain.egress.contains(&plain.authority));
            }
            Err(Check::OutsideDeclaredEgress) => {
                kani::cover!(true);
                assert!(!plain.egress.contains(&plain.authority));
            }
            Err(check) => {
                kani::cover!(true);
                assert_eq!(check, Check::HostMismatch);
            }
        }
    }

    /// BEP-023: an admission, with or without a sealed value, has the
    /// `Host` header and any absolute-form target equal to the connection
    /// authority.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_pins_request_authority() {
        let r = any_redemption();
        let pinned = r.request.host == Some(r.authority)
            && (r.request.target.is_none() || r.request.target == Some(r.authority));
        if matches!(decide(&r), Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(pinned);
        }
        let plain = Plain {
            authority: r.authority,
            request: r.request,
            egress: r.egress,
        };
        if decide_plain(&plain).is_ok() {
            kani::cover!(true);
            assert!(pinned);
        }
    }

    /// BEP-064, written out apart from [`Handle::check`].
    fn handle_valid(h: &Handle<u8, u8>, now: u64) -> bool {
        h.verified
            && h.bound
            && now < h.exp
            && h.rule.as_ref().is_some_and(|rule| {
                h.authorities.iter().all(|a| rule.authorities.contains(a))
                    && h.inject == rule.inject
            })
    }

    /// BEP-064: an admission has a handle whose signature verifies, whose
    /// expiry is after the clock, whose `authorities` are within the current
    /// rule and whose `inject` equals the rule's. A handle that fails any of
    /// these is never admitted.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_refuses_invalid_store_handle() {
        let r = any_redemption();
        let decision = decide(&r);
        let valid = handle_valid(&r.handle, r.now);
        if matches!(decision, Decision::Admit { .. }) {
            kani::cover!(true);
            assert!(valid);
        }
        if decision == Decision::Refuse(Check::StoreHandleInvalid) {
            kani::cover!(true);
            assert!(!valid);
        }
    }

    /// BEP-025: the decision admits exactly when every check passes.
    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_redeem_admits_iff_all_checks_pass() {
        let r = any_redemption();
        let decision = decide(&r);
        let a = r.authority;
        let all_pass = match r.unsealed {
            Unsealed::Opened {
                box_id,
                bounds,
                expiry,
            } => {
                let attributed = match r.attribution {
                    Attribution::NoLiveBox => false,
                    Attribution::OwnIp(sender) => sender == box_id,
                    Attribution::HostIpCohort => r.named_box_in_cohort,
                };
                bounds.mode.is_some()
                    && bounds.breadth.is_some()
                    && attributed
                    && r.now < expiry
                    && !r.revoked.contains(&box_id)
                    && handle_valid(&r.handle, r.now)
                    && r.bound_set.contains(&a)
                    && r.handle.authorities.contains(&a)
                    && r.current_set.contains(&a)
                    && r.egress.contains(&a)
                    && r.request.host == Some(a)
                    && (r.request.target.is_none() || r.request.target == Some(a))
            }
            _ => false,
        };
        kani::cover!(all_pass);
        assert_eq!(matches!(decision, Decision::Admit { .. }), all_pass);
    }
}
