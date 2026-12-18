use boxes::{
    BoxId, Record,
    box_name::{DerivedAssignment, DerivedName},
    store::{BoxDir, BoxKey, BoxObject, DiskBox, DiskBoxKey, DiskLoader, Loader as _},
};
use paths::DaemonAbsPath;

use std::fmt;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordPredicate {
    Id(BoxId),
    Name(String),
}

impl fmt::Display for RecordPredicate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordPredicate::Id(id) => write!(f, "id={id}"),
            RecordPredicate::Name(name) => write!(f, "name={name}"),
        }
    }
}

enum StoreMessage {
    Handles(oneshot::Sender<Result<Vec<BoxRecordHandle>, std::io::Error>>),
    Create(
        Box<Record>,
        Option<BoxId>,
        oneshot::Sender<Result<BoxRecordHandle, std::io::Error>>,
    ),
    CreateDerived(
        Box<CreateDerived>,
        oneshot::Sender<Result<(BoxRecordHandle, DerivedAssignment), std::io::Error>>,
    ),
    Find(
        RecordPredicate,
        oneshot::Sender<Result<Option<BoxRecordHandle>, std::io::Error>>,
    ),
    BoxGet(DiskBoxKey, oneshot::Sender<Result<Record, std::io::Error>>),
    BoxObject(DiskBoxKey, oneshot::Sender<Result<DiskBox, std::io::Error>>),
    BoxWrite(
        DiskBoxKey,
        Box<Record>,
        oneshot::Sender<Result<(), std::io::Error>>,
    ),
    BoxDelete(DiskBoxKey, oneshot::Sender<Result<(), std::io::Error>>),
    CompositionLoad(
        DiskBoxKey,
        oneshot::Sender<Result<Option<boxes::core::compose::Composition>, std::io::Error>>,
    ),
    CompositionStore(
        DiskBoxKey,
        std::sync::Arc<boxes::core::compose::Composition>,
        oneshot::Sender<Result<(), std::io::Error>>,
    ),
    DeltaBaselineLoad(
        DiskBoxKey,
        oneshot::Sender<Result<Option<Vec<u8>>, std::io::Error>>,
    ),
    DeltaBaselineStore(
        DiskBoxKey,
        Vec<u8>,
        oneshot::Sender<Result<(), std::io::Error>>,
    ),
}

struct CreateDerived {
    record: Record,
    handed: Option<BoxId>,
    derived: DerivedName,
    fresh: bool,
}

pub struct Store {
    receiver: mpsc::Receiver<StoreMessage>,
    weak_self: WeakStoreHandle,
    store: DiskLoader,
    /// Mints the id of each record. A test passes one that repeats an id.
    mint: fn() -> BoxId,
}

impl Store {
    pub async fn init(minimal_state_dir: DaemonAbsPath) -> Result<StoreHandle, std::io::Error> {
        Self::init_with_mint(minimal_state_dir, BoxId::mint).await
    }

    pub(crate) async fn init_with_mint(
        minimal_state_dir: DaemonAbsPath,
        mint: fn() -> BoxId,
    ) -> Result<StoreHandle, std::io::Error> {
        let l = DiskLoader::new(minimal_state_dir.clone())?;

        let (sender, receiver) = mpsc::channel(8);
        let handle = StoreHandle { sender };
        let weak_self = handle.downgrade();
        let store = Self {
            receiver,
            weak_self,
            store: l,
            mint,
        };

        // Lives for the daemon: a root of its own (see `traced::spawn_detached`).
        crate::traced::spawn_detached(tracing::info_span!(parent: None, "store"), store.mainloop());
        Ok(handle)
    }
}

impl Store {
    async fn mainloop(mut self) {
        while let Some(msg) = self.receiver.recv().await {
            self.handle_message(msg).await;
        }
    }

    fn resolve(&self, pred: &RecordPredicate) -> Result<Option<DiskBoxKey>, std::io::Error> {
        match pred {
            RecordPredicate::Id(id) => self.store.find_by_id(id),
            RecordPredicate::Name(name) => self.store.find_by_name(name),
        }
    }

    /// Files `record` under `handed`, else a fresh mint, and overwrites the id the record
    /// carries. An id that a retained record already names refuses the creation.
    fn create(
        &mut self,
        mut record: Record,
        handed: Option<BoxId>,
    ) -> Result<DiskBoxKey, std::io::Error> {
        record.id = self.new_id(handed)?;
        self.store.create_with_id(record)
    }

    /// The loader names the record from `derived` and files it in one step, so no other create,
    /// rename or reap runs between the two.
    fn create_derived(
        &mut self,
        create: CreateDerived,
    ) -> Result<(DiskBoxKey, DerivedAssignment), std::io::Error> {
        let CreateDerived {
            mut record,
            handed,
            derived,
            fresh,
        } = create;
        record.id = self.new_id(handed)?;
        self.store.create_with_derived_name(record, &derived, fresh)
    }

    fn new_id(&mut self, handed: Option<BoxId>) -> Result<BoxId, std::io::Error> {
        let id = handed.unwrap_or_else(self.mint);
        if self.store.find_by_id(&id)?.is_some() {
            tracing::warn!(
                box_id = %id,
                handed = handed.is_some(),
                "refused a create: the minted box id is already held by a retained record"
            );
            // A re-run gets a new id: a fresh mint differs, and the client withdraws the row of a
            // handed id on a failed create and registers a new one.
            return Err(std::io::Error::other(format!(
                "the new session's id {id} is already in use by another session. \
                 No session was created. Run the command again."
            )));
        }
        Ok(id)
    }

    /// The caller awaiting this message holds a strong [`StoreHandle`], so the upgrade succeeds.
    fn handle_for(&self, k: DiskBoxKey) -> BoxRecordHandle {
        BoxRecordHandle {
            h: self
                .weak_self
                .upgrade()
                .expect("store handle is live while its message is being handled"),
            k,
        }
    }

    async fn handle_message(&mut self, msg: StoreMessage) {
        match msg {
            StoreMessage::Handles(r) => {
                let _ = r.send(Ok(self.store.keys().map(|k| self.handle_for(k)).collect()));
            }
            StoreMessage::Create(record, handed, r) => {
                let created = self.create(*record, handed);
                let _ = r.send(created.map(|k| self.handle_for(k)));
            }
            StoreMessage::CreateDerived(create, r) => {
                let created = self.create_derived(*create);
                let _ = r.send(created.map(|(k, assigned)| (self.handle_for(k), assigned)));
            }
            StoreMessage::Find(pred, r) => {
                let _ = r.send(
                    self.resolve(&pred)
                        .map(|opt| opt.map(|k| self.handle_for(k))),
                );
            }
            StoreMessage::BoxGet(k, r) => {
                let _ = r.send(self.store.get(&k).map(|o| o.record().clone()));
            }
            StoreMessage::BoxObject(k, r) => {
                let _ = r.send(self.store.get(&k));
            }
            StoreMessage::BoxWrite(k, v, r) => {
                let _ = r.send(self.store.save(&k, &v));
            }
            StoreMessage::BoxDelete(k, r) => {
                #[cfg(test)]
                if test_faults::take_delete_failure(k.id()) {
                    let _ = r.send(Err(std::io::Error::other(
                        "test fault: the record delete failed",
                    )));
                    return;
                }
                let _ = r.send(self.store.delete(&k));
            }
            StoreMessage::CompositionLoad(k, r) => {
                let _ = r.send(self.store.load_composition(&k));
            }
            StoreMessage::CompositionStore(k, comp, r) => {
                let _ = r.send(self.store.store_composition(&k, &comp));
            }
            StoreMessage::DeltaBaselineLoad(k, r) => {
                let _ = r.send(self.store.load_delta_baseline(&k));
            }
            StoreMessage::DeltaBaselineStore(k, payload, r) => {
                let _ = r.send(self.store.store_delta_baseline(&k, &payload));
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoreHandle {
    sender: mpsc::Sender<StoreMessage>,
}

impl StoreHandle {
    #[must_use]
    pub fn downgrade(&self) -> WeakStoreHandle {
        WeakStoreHandle {
            sender: self.sender.downgrade(),
        }
    }

    pub async fn handles(&self) -> Result<Vec<BoxRecordHandle>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(StoreMessage::Handles(send)).await;
        recv.await.expect("corresponding store is dead")
    }

    /// The record's `id` is ignored. The store mints the real one and refuses the creation when a
    /// retained record already names it.
    pub async fn create(&self, record: Record) -> Result<BoxRecordHandle, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(StoreMessage::Create(Box::new(record), None, send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// [`Self::create`] under `id`, the id the VM host daemon minted, in place of the store's own
    /// mint.
    pub async fn create_under(
        &self,
        record: Record,
        id: BoxId,
    ) -> Result<BoxRecordHandle, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(StoreMessage::Create(Box::new(record), Some(id), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// Gives the record the derived name, else the smallest free `<name>-<n>`, against every
    /// retained record in any state, and files it in the same step. A taken name never refuses
    /// the create. `handed` is as for [`Self::create_under`]. With `fresh`, the walk starts at
    /// `<name>-1`. The answer carries the assigned name and the name not taken, with its holder
    /// or reason.
    pub async fn create_derived(
        &self,
        record: Record,
        handed: Option<BoxId>,
        derived: DerivedName,
        fresh: bool,
    ) -> Result<(BoxRecordHandle, DerivedAssignment), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .sender
            .send(StoreMessage::CreateDerived(
                Box::new(CreateDerived {
                    record,
                    handed,
                    derived,
                    fresh,
                }),
                send,
            ))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    pub async fn find(
        &self,
        record: RecordPredicate,
    ) -> Result<Option<BoxRecordHandle>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self.sender.send(StoreMessage::Find(record, send)).await;
        recv.await.expect("corresponding store is dead")
    }

    /// The directory of the box `id`, for a reader of its log or events.
    /// `None` when no record names `id`.
    ///
    /// # Errors
    ///
    /// An I/O error if the store cannot read the box's record.
    pub async fn box_dir(&self, id: BoxId) -> Result<Option<BoxDir>, std::io::Error> {
        match self.find(RecordPredicate::Id(id)).await? {
            Some(handle) => Ok(Some(handle.object().await?.dir())),
            None => Ok(None),
        }
    }

    /// Whether the box `id` is still retained: a record names it, its
    /// `record.json` is on disk and no delete of its directory has begun.
    /// A check that fails for any reason other than a missing record counts
    /// as retained, so a follower of the box asks again on its next poll.
    pub async fn is_retained(&self, id: BoxId) -> bool {
        let handle = match self.find(RecordPredicate::Id(id)).await {
            Ok(Some(handle)) => handle,
            Ok(None) => return false,
            Err(e) => {
                tracing::debug!(box_id = %id, error = %e, "the retained check could not find the box");
                return true;
            }
        };
        let object = match handle.object().await {
            Ok(object) => object,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(e) => {
                tracing::debug!(box_id = %id, error = %e, "the retained check could not read the box's record");
                return true;
            }
        };
        crate::traced::spawn_blocking(move || object.is_retained())
            .await
            .unwrap_or(true)
    }
}

#[derive(Debug, Clone)]
pub struct BoxRecordHandle {
    h: StoreHandle,
    k: DiskBoxKey,
}

impl BoxRecordHandle {
    pub fn id(&self) -> &BoxId {
        self.k.id()
    }

    pub async fn object(&self) -> Result<DiskBox, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .h
            .sender
            .send(StoreMessage::BoxObject(self.k.clone(), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    pub async fn record(&self) -> Result<Record, std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .h
            .sender
            .send(StoreMessage::BoxGet(self.k.clone(), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    pub async fn write(&self, new: Record) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .h
            .sender
            .send(StoreMessage::BoxWrite(self.k.clone(), Box::new(new), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    pub async fn delete(self) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        // Ignore send errors - the recv will also fail.
        let _ = self
            .h
            .sender
            .send(StoreMessage::BoxDelete(self.k.clone(), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// Returns `Ok(None)` when the sidecar is absent. A corrupt sidecar is an error.
    pub async fn load_composition(
        &self,
    ) -> Result<Option<boxes::core::compose::Composition>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .h
            .sender
            .send(StoreMessage::CompositionLoad(self.k.clone(), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// Persists the composition snapshot atomically, through a tmp file and rename.
    pub async fn store_composition(
        &self,
        composition: &boxes::core::compose::Composition,
    ) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .h
            .sender
            .send(StoreMessage::CompositionStore(
                self.k.clone(),
                std::sync::Arc::new(composition.clone()),
                send,
            ))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// Returns `Ok(None)` when the sidecar is absent. The payload is opaque bytes, and the
    /// box actor owns its format.
    pub async fn load_delta_baseline(&self) -> Result<Option<Vec<u8>>, std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .h
            .sender
            .send(StoreMessage::DeltaBaselineLoad(self.k.clone(), send))
            .await;
        recv.await.expect("corresponding store is dead")
    }

    /// Persists the delta-baseline sidecar atomically, through a tmp file and rename.
    pub async fn store_delta_baseline(&self, payload: Vec<u8>) -> Result<(), std::io::Error> {
        let (send, recv) = oneshot::channel();
        let _ = self
            .h
            .sender
            .send(StoreMessage::DeltaBaselineStore(
                self.k.clone(),
                payload,
                send,
            ))
            .await;
        recv.await.expect("corresponding store is dead")
    }
}

#[derive(Debug, Clone)]
pub struct WeakStoreHandle {
    sender: mpsc::WeakSender<StoreMessage>,
}

impl WeakStoreHandle {
    /// Returns `None` once the actor has shut down.
    #[must_use]
    pub fn upgrade(&self) -> Option<StoreHandle> {
        Some(StoreHandle {
            sender: self.sender.upgrade()?,
        })
    }
}

/// Keyed by box id so parallel tests do not see each other's faults.
#[cfg(test)]
pub(crate) mod test_faults {
    use boxes::BoxId;
    use std::sync::Mutex;

    static FAIL_NEXT_DELETE: Mutex<Vec<BoxId>> = Mutex::new(Vec::new());

    pub(crate) fn fail_next_delete(id: BoxId) {
        FAIL_NEXT_DELETE
            .lock()
            .expect("test fault lock poisoned")
            .push(id);
    }

    pub(crate) fn delete_failure_armed(id: &BoxId) -> bool {
        FAIL_NEXT_DELETE
            .lock()
            .expect("test fault lock poisoned")
            .contains(id)
    }

    pub(super) fn take_delete_failure(id: &BoxId) -> bool {
        let mut armed = FAIL_NEXT_DELETE.lock().expect("test fault lock poisoned");
        match armed.iter().position(|armed_id| armed_id == id) {
            Some(index) => {
                armed.swap_remove(index);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::{BoxState, NetworkMode};
    use paths::HostAbsPath;
    use std::collections::BTreeSet;
    use std::io::ErrorKind;
    use tempfile::TempDir;

    fn daemon_dir(tmp: &TempDir) -> DaemonAbsPath {
        DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap()
    }

    fn record_named(name: &str) -> Record {
        Record {
            id: BoxId::nil(),
            name: Some(name.to_string()),
            username: Some("alice".to_string()),
            project_path: HostAbsPath::try_new("/home/alice/proj").unwrap(),
            network: NetworkMode::default(),
            policy: Default::default(),
            task_addresses: Vec::new(),
            box_addresses: None,
            hooks_enabled: true,
            status: BoxState::default(),
            reason: None,
            exit_code: None,
            signal: None,
            host_ip_enforcement: None,
            box_id: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            ends_with_run: false,
            sealed_deliveries: Vec::new(),
            infrastructure_cas: Vec::new(),
            host_trusted_cas: Vec::new(),
            box_type: None,
            parent: None,
            project_root: None,
            attrs: Default::default(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        }
    }

    async fn store_seeded_with(
        dir: &TempDir,
        records: impl IntoIterator<Item = Record>,
    ) -> (StoreHandle, Vec<BoxId>) {
        let handle = Store::init(daemon_dir(dir)).await.unwrap();
        let mut ids = Vec::new();
        for r in records {
            ids.push(*handle.create(r).await.unwrap().id());
        }
        (handle, ids)
    }

    #[tokio::test]
    async fn colliding_box_id_refuses_creation() {
        static HELD: std::sync::OnceLock<BoxId> = std::sync::OnceLock::new();
        fn mint_the_held_id() -> BoxId {
            *HELD
                .get()
                .expect("the held id is set before the store mints")
        }

        let dir = TempDir::new().unwrap();
        let held = {
            // The seed names its box type, so the migration at the reopen below leaves it as is.
            let seed = Record {
                box_type: Some(boxes::SESSION_BOX_TYPE.to_string()),
                ..record_named("held")
            };
            let (store, ids) = store_seeded_with(&dir, [seed]).await;
            let held = open(&store, RecordPredicate::Id(ids[0]))
                .await
                .record()
                .await
                .unwrap();
            assert_eq!(held.id, ids[0]);
            held
        };
        HELD.set(held.id).unwrap();

        let store = Store::init_with_mint(daemon_dir(&dir), mint_the_held_id)
            .await
            .unwrap();
        // Read after the reopen, so the start-up migration is not part of what the refused create
        // must leave unchanged.
        let before = open(&store, RecordPredicate::Id(held.id))
            .await
            .record()
            .await
            .unwrap();
        let err = store
            .create(record_named("other"))
            .await
            .expect_err("a minted id a retained record names is refused");
        assert!(
            err.to_string().contains("already in use"),
            "the refusal says what happened: {err}"
        );

        assert_eq!(stored_ids(&store).await, BTreeSet::from([held.id]));
        assert!(
            store
                .find(RecordPredicate::Name("other".to_string()))
                .await
                .unwrap()
                .is_none(),
            "the refused record is not filed"
        );
        let after = open(&store, RecordPredicate::Id(held.id))
            .await
            .record()
            .await
            .unwrap();
        assert_eq!(after, before, "the retained record is unchanged");
    }

    async fn open(store: &StoreHandle, pred: RecordPredicate) -> BoxRecordHandle {
        store
            .find(pred)
            .await
            .unwrap()
            .expect("record should resolve")
    }

    async fn stored_ids(store: &StoreHandle) -> BTreeSet<BoxId> {
        store
            .handles()
            .await
            .unwrap()
            .iter()
            .map(|h| *h.id())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handles_is_empty_for_a_fresh_store() {
        let tmp = TempDir::new().unwrap();
        let store = Store::init(daemon_dir(&tmp)).await.unwrap();
        assert!(store.handles().await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn handles_yield_one_per_seeded_box() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) =
            store_seeded_with(&tmp, (0..3).map(|i| record_named(&format!("s{i}")))).await;

        assert_eq!(stored_ids(&store).await, ids.into_iter().collect());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn find_by_id_resolves_a_handle_to_the_record() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("solo")]).await;

        let handle = open(&store, RecordPredicate::Id(ids[0])).await;
        assert_eq!(*handle.id(), ids[0]);
        let record = handle.record().await.unwrap();
        assert_eq!(record.id, ids[0]);
        assert_eq!(record.name.as_deref(), Some("solo"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn find_by_name_resolves_a_handle_to_the_record() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("named")]).await;

        let handle = open(&store, RecordPredicate::Name("named".to_string())).await;
        assert_eq!(*handle.id(), ids[0]);
        assert_eq!(
            handle.record().await.unwrap().name.as_deref(),
            Some("named")
        );

        // Names are unique under ASCII case folding.
        let folded = open(&store, RecordPredicate::Name("NAMED".to_string())).await;
        assert_eq!(*folded.id(), ids[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_is_reflected_when_the_record_is_read_back() {
        let tmp = TempDir::new().unwrap();
        let (store, _ids) = store_seeded_with(&tmp, [record_named("mut")]).await;

        let handle = open(&store, RecordPredicate::Name("mut".to_string())).await;
        let mut record = handle.record().await.unwrap();
        record.username = Some("bob".to_string());
        record.attrs.insert("color".to_string(), "red".to_string());
        handle.write(record).await.unwrap();

        let reread = handle.record().await.unwrap();
        assert_eq!(reread.username.as_deref(), Some("bob"));
        assert_eq!(reread.attrs.get("color").map(String::as_str), Some("red"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_that_renames_remaps_the_name_index() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("before")]).await;

        let handle = open(&store, RecordPredicate::Id(ids[0])).await;
        let mut record = handle.record().await.unwrap();
        record.name = Some("after".to_string());
        handle.write(record).await.unwrap();

        let by_new = open(&store, RecordPredicate::Name("after".to_string())).await;
        assert_eq!(*by_new.id(), ids[0]);

        assert!(
            store
                .find(RecordPredicate::Name("before".to_string()))
                .await
                .unwrap()
                .is_none(),
            "the old name should no longer resolve",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn writes_are_visible_through_an_independently_obtained_handle() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("shared")]).await;

        let writer = open(&store, RecordPredicate::Id(ids[0])).await;
        let reader = open(&store, RecordPredicate::Id(ids[0])).await;

        let mut record = writer.record().await.unwrap();
        record.username = Some("changed".to_string());
        writer.write(record).await.unwrap();

        assert_eq!(
            reader.record().await.unwrap().username.as_deref(),
            Some("changed"),
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_with_a_mismatched_id_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) =
            store_seeded_with(&tmp, [record_named("first"), record_named("second")]).await;

        let handle = open(&store, RecordPredicate::Id(ids[0])).await;
        let mut record = handle.record().await.unwrap();
        record.id = ids[1];

        let err = handle
            .write(record)
            .await
            .expect_err("a record id that doesn't match the key must be refused");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delete_removes_the_record() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("doomed")]).await;

        let handle = open(&store, RecordPredicate::Id(ids[0])).await;
        handle.delete().await.unwrap();

        assert!(store.handles().await.unwrap().is_empty());
        assert!(
            store
                .find(RecordPredicate::Id(ids[0]))
                .await
                .unwrap()
                .is_none(),
            "the id should no longer resolve",
        );
        assert!(
            store
                .find(RecordPredicate::Name("doomed".to_string()))
                .await
                .unwrap()
                .is_none(),
            "the name should no longer resolve",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delete_leaves_other_boxes_intact() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) =
            store_seeded_with(&tmp, [record_named("keep"), record_named("drop")]).await;

        let doomed = open(&store, RecordPredicate::Id(ids[1])).await;
        doomed.delete().await.unwrap();

        assert_eq!(stored_ids(&store).await, BTreeSet::from([ids[0]]));

        let survivor = open(&store, RecordPredicate::Name("keep".to_string())).await;
        assert_eq!(*survivor.id(), ids[0]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reads_through_a_stale_handle_fail_after_delete() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("solo")]).await;

        let deleter = open(&store, RecordPredicate::Id(ids[0])).await;
        let stale = open(&store, RecordPredicate::Id(ids[0])).await;

        deleter.delete().await.unwrap();

        let err = stale
            .record()
            .await
            .expect_err("reading a deleted record through a stale handle must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_allocates_a_record_and_returns_a_working_handle() {
        let tmp = TempDir::new().unwrap();
        let store = Store::init(daemon_dir(&tmp)).await.unwrap();

        let handle = store.create(record_named("fresh")).await.unwrap();
        assert_ne!(*handle.id(), BoxId::nil(), "id must be allocated");

        let record = handle.record().await.unwrap();
        assert_eq!(record.id, *handle.id());
        assert_eq!(record.name.as_deref(), Some("fresh"));
        let by_name = open(&store, RecordPredicate::Name("fresh".to_string())).await;
        assert_eq!(*by_name.id(), *handle.id());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_rejects_a_duplicate_name() {
        let tmp = TempDir::new().unwrap();
        let store = Store::init(daemon_dir(&tmp)).await.unwrap();

        store.create(record_named("dup")).await.unwrap();
        let err = store
            .create(record_named("dup"))
            .await
            .expect_err("a duplicate name must be refused");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn find_resolves_existing_and_is_none_for_unknown() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("here")]).await;

        let hit = store
            .find(RecordPredicate::Id(ids[0]))
            .await
            .unwrap()
            .expect("an existing id should resolve");
        assert_eq!(*hit.id(), ids[0]);

        assert!(
            store
                .find(RecordPredicate::Name("ghost".to_string()))
                .await
                .unwrap()
                .is_none(),
            "an unknown name should resolve to None, not an error",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn object_exposes_paths_and_record() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("laid-out")]).await;

        let handle = open(&store, RecordPredicate::Id(ids[0])).await;
        let obj = handle.object().await.unwrap();

        assert_eq!(obj.record().id, ids[0]);
        let sessions_root = daemon_dir(&tmp).as_utf8_path().join("sessions");
        for path in [obj.workspace_path(), obj.home_path(), obj.cache_path()] {
            assert!(
                path.as_utf8_path().starts_with(&sessions_root),
                "{path:?} should live under {sessions_root:?}",
            );
        }
    }

    /// The daemon reads box records and finds box directories only through
    /// the store. A read made while the store writes the record sees a whole
    /// record, never a partial one, and the box's directory resolves to the
    /// directory that holds that record. No daemon source outside its tests
    /// finds a box directory by reading the index and record on disk itself.
    /// A test can, to reach a file on disk the daemon wrote.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn record_reads_go_through_the_store() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("written")]).await;
        let id = ids[0];
        let handle = open(&store, RecordPredicate::Id(id)).await;
        let expected_dir = handle.object().await.unwrap().dir();

        let writer = {
            let handle = handle.clone();
            crate::traced::spawn(async move {
                for n in 0..200 {
                    let mut record = handle.record().await.unwrap();
                    record
                        .attrs
                        .insert("payload".to_string(), "x".repeat(4096 + n));
                    record.attrs.insert("n".to_string(), n.to_string());
                    handle.write(record).await.unwrap();
                }
            })
        };
        let mut reads = 0;
        while !writer.is_finished() {
            let found = open(&store, RecordPredicate::Id(id)).await;
            let record = found.record().await.unwrap();
            assert_eq!(record.id, id);
            if let Some(n) = record.attrs.get("n") {
                let n: usize = n.parse().unwrap();
                assert_eq!(record.attrs["payload"].len(), 4096 + n, "a whole record");
            }
            let dir = store
                .box_dir(id)
                .await
                .unwrap()
                .expect("the box has a directory");
            assert_eq!(dir, expected_dir);
            reads += 1;
        }
        writer.await.unwrap();
        assert!(reads > 0, "the reads ran while the record was written");
        assert!(
            store.box_dir(BoxId::mint()).await.unwrap().is_none(),
            "an id no record names has no directory"
        );

        let bypass = concat!("BoxDir::", "find(");
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![src];
        let mut found = Vec::new();
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|e| e == "rs")
                    && path.file_name().is_some_and(|name| name != "tests.rs")
                {
                    let text = std::fs::read_to_string(&path).unwrap();
                    let daemon = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
                    if daemon.contains(bypass) {
                        found.push(path);
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "{bypass} reads records around the store in {found:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn is_retained_reads_through_the_store_and_ends_with_the_delete() {
        let tmp = TempDir::new().unwrap();
        let (store, ids) = store_seeded_with(&tmp, [record_named("kept")]).await;
        let id = ids[0];

        assert!(store.is_retained(id).await, "a stored box is retained");
        assert!(
            !store.is_retained(BoxId::mint()).await,
            "an id no record names is not retained"
        );

        open(&store, RecordPredicate::Id(id))
            .await
            .delete()
            .await
            .unwrap();
        assert!(
            !store.is_retained(id).await,
            "a deleted box is not retained"
        );

        let rpc = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rpc.rs");
        let text = std::fs::read_to_string(rpc).unwrap();
        let daemon = text.split("\n#[cfg(test)]\nmod tests").next().unwrap();
        assert!(
            !daemon.contains(".is_retained()"),
            "rpc.rs checks a box's retained flag around the store"
        );
    }
}
