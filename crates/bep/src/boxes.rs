//! The boxes this proxy serves: each box's declared egress and its address
//! stance (BEP-020, BEP-022).
//!
//! The box's creator registers the box over the control socket
//! ([`crate::control`]) when it creates the box, and forgets it when it
//! destroys the box. The proxy reads the registry at each request, so a
//! registration decides the next request. A box id that is not registered
//! has no declared egress, so the proxy refuses every request from it
//! `outside_declared_egress`, and attributes it to no live box.
//!
//! The control socket keeps each registration in a file, so a restart does
//! not take a running box's declared egress away (#4077). The registrations
//! the file held at the start are restored as held, not registered: they
//! decide no request until the box's creator names the box in its
//! `live_boxes` list ([`Boxes::confirm`]). A box that ended while the proxy
//! was down is not in its creator's list, so its registration is dropped and
//! never admits a request. A box another creator owns stays held for that
//! creator's list.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::redeem::{Attribution, Authority};

/// How a box's traffic reaches the proxy: from an address of its own, or
/// from the address this host's `host_ip` boxes share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stance {
    /// The box sends from an address of its own.
    OwnIp,
    /// The box sends from the address this host's `host_ip` boxes share.
    HostIp,
}

/// One registered box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoxEgress {
    /// The authorities the box's declared egress admits.
    pub egress: Vec<Authority<String>>,
    /// The box's address stance.
    pub stance: Stance,
}

/// The registered boxes, by box id. Shared between the control socket and
/// the redeemer.
#[derive(Debug, Default)]
pub struct Boxes {
    boxes: RwLock<HashMap<String, BoxEgress>>,
    /// The registrations restored at the start that no `live_boxes` list
    /// has confirmed yet. They decide no request.
    restored: RwLock<HashMap<String, BoxEgress>>,
}

/// The box registry as the control socket and the redeemer share it.
pub type BoxRegistry = Arc<Boxes>;

impl Boxes {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `box_id` with its declared egress and its stance. A second
    /// registration of the same id replaces the first.
    pub fn register(&self, box_id: &str, egress: Vec<Authority<String>>, stance: Stance) {
        tracing::debug!(
            box_id,
            authorities = egress.len(),
            ?stance,
            "registered a box's declared egress"
        );
        self.restored
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(box_id);
        self.boxes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(box_id.to_owned(), BoxEgress { egress, stance });
    }

    /// Forgets `box_id`, registered or restored. Returns whether it was
    /// either.
    pub fn forget(&self, box_id: &str) -> bool {
        let held = self
            .restored
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(box_id)
            .is_some();
        let removed = self
            .boxes
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(box_id)
            .is_some()
            || held;
        tracing::debug!(box_id, removed, "forgot a box");
        removed
    }

    /// Holds `box_id`'s registration from before this start. It decides no
    /// request until [`Boxes::confirm`] names the box. A box registered
    /// since the start keeps its registration.
    pub fn restore(&self, box_id: &str, egress: Vec<Authority<String>>, stance: Stance) {
        if self
            .boxes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(box_id)
        {
            return;
        }
        self.restored
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(box_id.to_owned(), BoxEgress { egress, stance });
    }

    /// Registers each restored box that `live` names. Of the other restored
    /// boxes, drops each one that `ended` says ended while the proxy was
    /// down, and holds the rest: they belong to another box creator, whose
    /// own list decides them. Returns how many it registered and how many it
    /// dropped.
    pub fn confirm(&self, live: &BTreeSet<String>, ended: impl Fn(&str) -> bool) -> (usize, usize) {
        let mut restored = self
            .restored
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut boxes = self.boxes.write().unwrap_or_else(PoisonError::into_inner);
        let (mut kept, mut dropped) = (0, 0);
        restored.retain(|box_id, registration| {
            if live.contains(box_id) {
                boxes
                    .entry(box_id.clone())
                    .or_insert_with(|| registration.clone());
                kept += 1;
                false
            } else if ended(box_id) {
                tracing::info!(
                    box_id,
                    "dropped the registration of a box that ended while the proxy was down"
                );
                dropped += 1;
                false
            } else {
                true
            }
        });
        (kept, dropped)
    }

    /// Every registration, registered or restored, by box id in order: what
    /// the control socket keeps in its file.
    #[must_use]
    pub fn kept(&self) -> Vec<(String, BoxEgress)> {
        let mut all: HashMap<String, BoxEgress> = self
            .restored
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // A registration replaces a restored one of the same box.
        all.extend(
            self.boxes
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(id, b)| (id.clone(), b.clone())),
        );
        let mut all: Vec<(String, BoxEgress)> = all.into_iter().collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }

    /// The registration of `box_id`, if any.
    #[must_use]
    pub fn get(&self, box_id: &str) -> Option<BoxEgress> {
        self.boxes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(box_id)
            .cloned()
    }

    /// The authorities the declared egress of `box_id` admits. None for a
    /// box that is not registered (BEP-022).
    #[must_use]
    pub fn egress(&self, box_id: &str) -> Vec<Authority<String>> {
        self.get(box_id).map(|b| b.egress).unwrap_or_default()
    }

    /// The box a connection from `box_id` is attributed to (BEP-020).
    #[must_use]
    pub fn attribution(&self, box_id: &str) -> Attribution<String> {
        match self.get(box_id).map(|b| b.stance) {
            None => Attribution::NoLiveBox,
            Some(Stance::OwnIp) => Attribution::OwnIp(box_id.to_owned()),
            Some(Stance::HostIp) => Attribution::HostIpCohort,
        }
    }

    /// The ids of the registered `host_ip` boxes, in a stable order.
    #[must_use]
    pub fn cohort(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .boxes
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, b)| b.stance == Stance::HostIp)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use super::*;
    use crate::control::{self, Request};
    use crate::handle::ClientKeys;

    const BOX: &str = "0190f0e0a1b2c3d4e5f60718293a4b5c";
    const OTHER: &str = "0190f0e0a1b2c3d4e5f60718293a4b5d";

    fn line(request: &Request) -> String {
        serde_json::to_string(request).unwrap()
    }

    fn authority(host: &str, port: u16) -> Authority<String> {
        Authority {
            host: host.to_owned(),
            port,
        }
    }

    #[test]
    fn registered_box_egress_is_read_per_request() {
        let keys = RwLock::new(ClientKeys::new());
        let boxes = Boxes::new();
        let reply = control::handle_line(
            &line(&Request::RegisterBox {
                box_id: BOX.into(),
                egress: vec!["api.github.com".into(), "GitHub.com:8443".into()],
                stance: Stance::OwnIp,
                owner: None,
            }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(
            boxes.egress(BOX),
            vec![
                authority("api.github.com", 443),
                authority("github.com", 8443)
            ]
        );
        assert_eq!(boxes.attribution(BOX), Attribution::OwnIp(BOX.into()));
        assert!(boxes.egress(OTHER).is_empty());

        // A new registration decides the next read.
        let reply = control::handle_line(
            &line(&Request::RegisterBox {
                box_id: BOX.into(),
                egress: vec!["codeload.github.com".into()],
                stance: Stance::HostIp,
                owner: None,
            }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(
            boxes.egress(BOX),
            vec![authority("codeload.github.com", 443)]
        );
        assert_eq!(boxes.attribution(BOX), Attribution::HostIpCohort);
        assert_eq!(boxes.cohort(), vec![BOX.to_owned()]);

        // An authority that does not parse refuses the whole registration.
        let reply = control::handle_line(
            &line(&Request::RegisterBox {
                box_id: BOX.into(),
                egress: vec!["github.com:notaport".into()],
                stance: Stance::OwnIp,
                owner: None,
            }),
            &keys,
            &boxes,
        );
        assert!(!reply.ok);
        assert_eq!(
            boxes.egress(BOX),
            vec![authority("codeload.github.com", 443)]
        );

        // An uppercase or hyphenated id is stored in the listener's form.
        let reply = control::handle_line(
            &line(&Request::RegisterBox {
                box_id: "0190F0E0-A1B2-C3D4-E5F6-0718293A4B5D".into(),
                egress: vec!["github.com".into()],
                stance: Stance::OwnIp,
                owner: None,
            }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(boxes.egress(OTHER), vec![authority("github.com", 443)]);

        // An id that is not 32 hex digits is refused, and registers nothing.
        for bad in [
            "",
            "b1",
            "0190f0e0a1b2c3d4e5f60718293a4b5",
            "0190f0e0a1b2c3d4e5f60718293a4b5g",
        ] {
            let reply = control::handle_line(
                &line(&Request::RegisterBox {
                    box_id: bad.into(),
                    egress: vec!["github.com".into()],
                    stance: Stance::OwnIp,
                    owner: None,
                }),
                &keys,
                &boxes,
            );
            assert!(!reply.ok, "{bad:?} was registered");
            assert!(boxes.get(bad).is_none());
        }
    }

    // #4077: a registration restored at the start decides no request until
    // the live box list names its box. The list registers the boxes it names
    // and drops the rest, and a new registration or a forget of a held box
    // takes effect at once.
    #[test]
    fn a_restored_box_is_registered_when_the_live_box_list_names_it() {
        const ENDED: &str = "0190f0e0a1b2c3d4e5f60718293a4b5e";
        const FORGOTTEN: &str = "0190f0e0a1b2c3d4e5f60718293a4b5f";
        let boxes = Boxes::new();
        let github = vec![authority("github.com", 443)];
        for id in [BOX, OTHER, ENDED, FORGOTTEN] {
            boxes.restore(id, github.clone(), Stance::HostIp);
        }
        assert!(boxes.get(BOX).is_none());
        assert_eq!(boxes.attribution(BOX), Attribution::NoLiveBox);
        assert!(boxes.cohort().is_empty());
        assert_eq!(boxes.kept().len(), 4);

        boxes.register(OTHER, vec![authority("api.github.com", 443)], Stance::OwnIp);
        assert!(boxes.forget(FORGOTTEN));

        let live: BTreeSet<String> = [BOX, OTHER, FORGOTTEN].map(str::to_owned).into();
        assert_eq!(boxes.confirm(&live, |_| true), (1, 1));
        assert_eq!(boxes.egress(BOX), github);
        assert_eq!(boxes.cohort(), vec![BOX.to_owned()]);
        // The registration since the start stays as it was registered.
        assert_eq!(boxes.egress(OTHER), vec![authority("api.github.com", 443)]);
        assert!(boxes.get(ENDED).is_none());
        assert!(boxes.get(FORGOTTEN).is_none());
        let kept: Vec<String> = boxes.kept().into_iter().map(|(id, _)| id).collect();
        assert_eq!(kept, [BOX, OTHER]);
    }

    #[test]
    fn forgotten_box_is_refused_no_live_box() {
        let keys = RwLock::new(ClientKeys::new());
        let boxes = Boxes::new();
        boxes.register(BOX, vec![authority("github.com", 443)], Stance::OwnIp);
        // An id that is not 32 hex digits is refused, and forgets nothing.
        let reply = control::handle_line(
            &line(&Request::ForgetBox {
                box_id: "b1".into(),
            }),
            &keys,
            &boxes,
        );
        assert!(!reply.ok);
        assert_eq!(boxes.egress(BOX), vec![authority("github.com", 443)]);
        // The uppercase form of the id forgets the box.
        let reply = control::handle_line(
            &line(&Request::ForgetBox {
                box_id: BOX.to_ascii_uppercase(),
            }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
        assert_eq!(boxes.attribution(BOX), Attribution::NoLiveBox);
        assert!(boxes.egress(BOX).is_empty());
        assert!(boxes.cohort().is_empty());
        // Forgetting a box that is not registered is not an error.
        let reply = control::handle_line(
            &line(&Request::ForgetBox { box_id: BOX.into() }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
    }
}
