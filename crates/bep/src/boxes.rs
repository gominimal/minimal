//! The boxes this proxy serves: each box's declared egress and its address stance.
//!
//! A box id that is not registered has no declared egress, so the proxy refuses every request from
//! it `outside_declared_egress` and attributes it to no live box.
//!
//! [`Boxes`] is the one table of boxes the proxy reads. Registrations restored from the control
//! socket's file at start are held in it, not registered: they decide no request until the box's
//! creator names the box in its `live_boxes` list ([`Boxes::confirm`]). A box that ended while the
//! proxy was down is dropped, and a box another creator owns stays held for that creator's list.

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

/// One entry of the table: a box's registration, and whether it decides requests.
#[derive(Debug, Clone)]
struct Entry {
    registration: BoxEgress,
    /// Restored at the start and not yet named by a `live_boxes` list. A
    /// held entry decides no request.
    held: bool,
}

/// The one table of boxes, by box id. The control socket writes it, and the
/// redeemer and the forwarder read it. Every answer about a box, registered,
/// held or unknown, comes from the same map under one lock.
#[derive(Debug, Default)]
pub struct Boxes {
    entries: RwLock<HashMap<String, Entry>>,
}

/// The box table as the control socket and the redeemer share it.
pub type BoxRegistry = Arc<Boxes>;

impl Boxes {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Entry>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Entry>> {
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers `box_id` with its declared egress and its stance. A second
    /// registration of the same id replaces the first, and a registration
    /// replaces a held one.
    pub fn register(&self, box_id: &str, egress: Vec<Authority<String>>, stance: Stance) {
        tracing::debug!(
            box_id,
            authorities = egress.len(),
            ?stance,
            "registered a box's declared egress"
        );
        self.write().insert(
            box_id.to_owned(),
            Entry {
                registration: BoxEgress { egress, stance },
                held: false,
            },
        );
    }

    /// Forgets `box_id`, registered or held. Returns whether the table had
    /// it.
    pub fn forget(&self, box_id: &str) -> bool {
        let removed = self.write().remove(box_id).is_some();
        tracing::debug!(box_id, removed, "forgot a box");
        removed
    }

    /// Holds `box_id`'s registration from before this start. It decides no
    /// request until [`Boxes::confirm`] names the box. A box registered
    /// since the start keeps its registration.
    pub fn restore(&self, box_id: &str, egress: Vec<Authority<String>>, stance: Stance) {
        let mut entries = self.write();
        if entries.get(box_id).is_some_and(|entry| !entry.held) {
            return;
        }
        entries.insert(
            box_id.to_owned(),
            Entry {
                registration: BoxEgress { egress, stance },
                held: true,
            },
        );
    }

    /// Registers each held box that `live` names. Of the other held boxes,
    /// drops each one that `ended` says ended while the proxy was down, and
    /// holds the rest: they belong to another box creator, whose own list
    /// decides them. Returns how many it registered and how many it dropped.
    pub fn confirm(&self, live: &BTreeSet<String>, ended: impl Fn(&str) -> bool) -> (usize, usize) {
        let mut entries = self.write();
        let (mut kept, mut dropped) = (0, 0);
        entries.retain(|box_id, entry| {
            if !entry.held {
                true
            } else if live.contains(box_id) {
                entry.held = false;
                kept += 1;
                true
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

    /// Every registration, registered or held, by box id in order: what the
    /// control socket keeps in its file.
    #[must_use]
    pub fn kept(&self) -> Vec<(String, BoxEgress)> {
        let mut all: Vec<(String, BoxEgress)> = self
            .read()
            .iter()
            .map(|(id, entry)| (id.clone(), entry.registration.clone()))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }

    /// The registration of `box_id`, if it is registered. A held box has
    /// none.
    #[must_use]
    pub fn get(&self, box_id: &str) -> Option<BoxEgress> {
        self.read()
            .get(box_id)
            .filter(|entry| !entry.held)
            .map(|entry| entry.registration.clone())
    }

    /// The authorities the declared egress of `box_id` admits. None for a
    /// box that is not registered.
    #[must_use]
    pub fn egress(&self, box_id: &str) -> Vec<Authority<String>> {
        self.get(box_id).map(|b| b.egress).unwrap_or_default()
    }

    /// The box a connection from `box_id` is attributed to.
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
            .read()
            .iter()
            .filter(|(_, entry)| !entry.held && entry.registration.stance == Stance::HostIp)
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
        let reply = control::handle_line(
            &line(&Request::ForgetBox {
                box_id: "b1".into(),
            }),
            &keys,
            &boxes,
        );
        assert!(!reply.ok);
        assert_eq!(boxes.egress(BOX), vec![authority("github.com", 443)]);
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
        let reply = control::handle_line(
            &line(&Request::ForgetBox { box_id: BOX.into() }),
            &keys,
            &boxes,
        );
        assert!(reply.ok, "{reply:?}");
    }

    #[test]
    fn one_table_answers_for_every_box() {
        const HELD: &str = "0190f0e0a1b2c3d4e5f60718293a4b5e";
        const UNKNOWN: &str = "0190f0e0a1b2c3d4e5f60718293a4b5f";
        let boxes = Boxes::new();
        let github = vec![authority("github.com", 443)];
        boxes.register(BOX, github.clone(), Stance::OwnIp);
        boxes.register(OTHER, github.clone(), Stance::HostIp);
        boxes.restore(HELD, github.clone(), Stance::HostIp);
        boxes.restore(BOX, vec![authority("example.com", 443)], Stance::HostIp);

        assert_eq!(boxes.get(BOX).map(|b| b.egress), Some(github.clone()));
        assert_eq!(boxes.attribution(BOX), Attribution::OwnIp(BOX.into()));
        assert_eq!(boxes.attribution(OTHER), Attribution::HostIpCohort);
        for refused in [HELD, UNKNOWN] {
            assert!(boxes.get(refused).is_none(), "{refused} decides a request");
            assert!(boxes.egress(refused).is_empty());
            assert_eq!(boxes.attribution(refused), Attribution::NoLiveBox);
        }
        assert_eq!(boxes.cohort(), vec![OTHER.to_owned()]);
        let kept: Vec<String> = boxes.kept().into_iter().map(|(id, _)| id).collect();
        assert_eq!(kept, [BOX, OTHER, HELD]);

        assert!(boxes.forget(BOX));
        assert!(boxes.forget(HELD));
        assert!(!boxes.forget(UNKNOWN));
        for ended in [BOX, HELD] {
            assert_eq!(boxes.attribution(ended), Attribution::NoLiveBox);
            assert!(boxes.egress(ended).is_empty());
        }
        let kept: Vec<String> = boxes.kept().into_iter().map(|(id, _)| id).collect();
        assert_eq!(kept, [OTHER]);
        assert_eq!(boxes.cohort(), vec![OTHER.to_owned()]);
    }
}
