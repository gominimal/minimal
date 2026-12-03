//! Items in Secret Service, over D-Bus.
//!
//! Every Linux use of Secret Service goes through [`Items`]: the proxy's
//! keys ([`secret_service`](crate::secret_service)), the GitHub sign-in
//! ([`signin`](crate::signin)), the store references of `min secret`
//! ([`store`](crate::store)), and the client's signing key in `min`.
//! [`SessionItems`] is the user's Secret Service on the session bus.
//! [`MemoryItems`] holds items in memory, for tests.
//!
//! Those callers construct [`HostItems`]: Secret Service first, and the
//! encrypted file store ([`age_items`](crate::age_items)) where this
//! session has no Secret Service. [`falls_back`] is the whole rule.
//!
//! No call unlocks a keyring or shows a prompt. A search returns the paths
//! of locked and unlocked items apart, a secret is read from an unlocked
//! item only, and a write asks whether the collection is locked first. A
//! locked item or collection is [`Cause::Locked`].
//!
//! A value is bytes: Secret Service keeps what it is given, of any length
//! and in any encoding.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secret_service::{EncryptionType, Error, SecretService};
use zeroize::Zeroizing;

use crate::age_items::AgeItems;

/// The content type of each item's secret, the one `secret-tool store`
/// gives, so items written by either read the same.
const CONTENT_TYPE: &str = "text/plain";

/// How long one call waits for Secret Service unless a caller gives its own
/// time. A provider that D-Bus starts for the call can take seconds.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// Why a call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    /// The item or its collection is locked. Nothing was unlocked.
    Locked(String),
    /// This process reached no session bus.
    Unreachable(String),
    /// The session bus answers, and no Secret Service is on it.
    NoProvider(String),
    /// Secret Service did not answer in this time. No prompt is ever
    /// waiting, so the provider is stuck. A [`store`](Items::store) or a
    /// [`clear`](Items::clear) that ends this way sends nothing more, but
    /// Secret Service can still act on a request it was already sent: the
    /// item is in an unknown state.
    NoAnswer(Duration),
    /// A change was sent, and how much of it Secret Service made is not
    /// known: the answer to it did not arrive, or a later step of the
    /// change failed after an earlier one was made.
    Unsettled(String),
    /// Secret Service answers, and it has no default collection to write
    /// an item to.
    NoCollection(String),
    /// The encrypted file store refused the call or failed it.
    Files(String),
    /// Anything else.
    Other(String),
}

/// What a person does about a locked keyring. No call unlocks one.
pub const UNLOCK_STEP: &str = "Unlock the login keyring, then run the command again";

impl Cause {
    /// The cause in words, and for a locked keyring the step that ends it.
    /// The text has no full stop at its end.
    #[must_use]
    pub fn with_next_step(&self) -> String {
        match self {
            Self::Locked(detail) => format!("{detail}. {UNLOCK_STEP}"),
            cause => cause.to_string(),
        }
    }
}

impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Locked(detail)
            | Self::Unreachable(detail)
            | Self::NoProvider(detail)
            | Self::Unsettled(detail)
            | Self::NoCollection(detail)
            | Self::Files(detail)
            | Self::Other(detail) => f.write_str(detail),
            Self::NoAnswer(timeout) => {
                write!(
                    f,
                    "Secret Service did not answer in {} s",
                    timeout.as_secs()
                )
            }
        }
    }
}

/// The store that holds an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// Secret Service.
    SecretService,
    /// The encrypted file store, in this directory.
    Files(PathBuf),
}

/// The place as a message names it.
impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretService => f.write_str("Secret Service"),
            Self::Files(dir) => write!(f, "the encrypted file store in {}", dir.display()),
        }
    }
}

/// An item's secret with the store that holds it.
pub type Placed = (Place, Zeroizing<Vec<u8>>);

/// The Secret Service operations that this crate and `min` use. Attributes
/// match as Secret Service matches them: an item matches when it carries
/// every given attribute, whatever others it carries.
pub trait Items {
    /// The secret of the first unlocked item under `attributes`, or `None`
    /// when no item matches.
    ///
    /// # Errors
    ///
    /// [`Cause::Locked`] when every matching item is locked.
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause>;

    /// Stores `secret` under `attributes` in the default collection. An
    /// item there that carries every one of these attributes is replaced,
    /// whatever others it carries, and the new item carries these alone.
    ///
    /// # Errors
    ///
    /// [`Cause::Locked`] when the default collection is locked. After
    /// [`Cause::NoAnswer`] or [`Cause::Unsettled`] the item holds the old
    /// secret or the new one.
    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause>;

    /// Removes every item under `attributes`, and gives the count.
    ///
    /// # Errors
    ///
    /// [`Cause::Locked`] when a matching item is locked. Nothing is removed
    /// then. After [`Cause::NoAnswer`] or [`Cause::Unsettled`] any of the
    /// items can be gone.
    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause>;

    /// The value of attribute `key` on each item under `attributes`,
    /// locked items too, in order. Reads no secret.
    ///
    /// # Errors
    ///
    /// When Secret Service does not answer the search.
    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause>;

    /// [`lookup`](Items::lookup), with the store that holds the item.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Items::lookup).
    fn lookup_placed(&self, attributes: &[(&str, &str)]) -> Result<Option<Placed>, Cause> {
        Ok(self
            .lookup(attributes)?
            .map(|secret| (Place::SecretService, secret)))
    }

    /// [`store`](Items::store), with the store that took the item.
    ///
    /// # Errors
    ///
    /// As [`store`](Items::store).
    fn store_placed(
        &self,
        label: &str,
        attributes: &[(&str, &str)],
        secret: &[u8],
    ) -> Result<Place, Cause> {
        self.store(label, attributes, secret)?;
        Ok(Place::SecretService)
    }

    /// [`attribute_values`](Items::attribute_values), each with the store
    /// that holds its item.
    ///
    /// # Errors
    ///
    /// As [`attribute_values`](Items::attribute_values).
    fn attribute_values_placed(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<(String, Place)>, Cause> {
        Ok(self
            .attribute_values(attributes, key)?
            .into_iter()
            .map(|value| (value, Place::SecretService))
            .collect())
    }
}

/// The user's Secret Service, on the session bus. Each call makes its own
/// connection and ends within the timeout.
#[derive(Debug, Clone)]
pub struct SessionItems {
    timeout: Duration,
    /// The bus address in place of the session bus. A test sets it.
    address: Option<String>,
}

impl Default for SessionItems {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionItems {
    /// The items, with [`TIMEOUT`] for each call.
    #[must_use]
    pub fn new() -> Self {
        Self::within(TIMEOUT)
    }

    /// The items, with `timeout` for each call.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self {
            timeout,
            address: None,
        }
    }

    /// The same items on the bus at `address`.
    #[cfg(test)]
    pub(crate) fn at(mut self, address: &str) -> Self {
        self.address = Some(address.to_owned());
        self
    }

    /// Runs `call` against a new connection, and gives it no longer than
    /// the timeout. The one time covers the bus handshake and every D-Bus
    /// method of the call. When it ends, the call is dropped where it
    /// stands and its connection closes: no thread and no socket outlive
    /// it, and it sends nothing more.
    fn run<T, F>(&self, call: F) -> Result<T, Cause>
    where
        F: AsyncFnOnce(&SecretService<'static>) -> Result<T, Cause>,
    {
        let timeout = self.timeout;
        let address = self.address.as_deref();
        zruntime::block_on(async {
            let runtime = zruntime::SharedRuntime::current().map_err(|err| {
                Cause::Other(format!("the Secret Service call did not start: {err}"))
            })?;
            let work = async {
                let ss = connect(timeout, address).await?;
                call(&ss).await
            };
            match runtime.timeout(timeout, work).await {
                // The time of one D-Bus method ran out just before the time
                // of the call did. It is the same time, and the same cause.
                Ok(Err(Cause::NoAnswer(_))) | Err(_) => Err(Cause::NoAnswer(timeout)),
                Ok(result) => result,
            }
        })
    }
}

type Attributes = Vec<(String, String)>;

fn owned(attributes: &[(&str, &str)]) -> Attributes {
    attributes
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn borrowed(attributes: &Attributes) -> HashMap<&str, &str> {
    attributes
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect()
}

impl Items for SessionItems {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        let attributes = owned(attributes);
        self.run(async |ss| {
            let found = ss.search_items(borrowed(&attributes)).await.map_err(sort)?;
            match found.unlocked.first() {
                Some(item) => item
                    .get_secret()
                    .await
                    .map(|secret| Some(Zeroizing::new(secret)))
                    .map_err(sort),
                None if found.locked.is_empty() => Ok(None),
                None => Err(Cause::Locked(
                    "Secret Service lists the item, and it is locked".into(),
                )),
            }
        })
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        let attributes = owned(attributes);
        self.run(async |ss| {
            let collection = ss.get_default_collection().await.map_err(|err| match err {
                Error::NoResult => {
                    Cause::NoCollection("Secret Service has no default collection".into())
                }
                err => sort(err),
            })?;
            // `CreateItem` on a locked collection answers with a prompt to
            // unlock it, so the write asks first and never shows one.
            if collection.is_locked().await.map_err(sort)? {
                return Err(Cause::Locked("the default collection is locked".into()));
            }
            collection
                .create_item(label, borrowed(&attributes), secret, true, CONTENT_TYPE)
                .await
                .map(|_| ())
                .map_err(sort_sent)
        })
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let attributes = owned(attributes);
        let timeout = self.timeout;
        self.run(async |ss| {
            let found = ss.search_items(borrowed(&attributes)).await.map_err(sort)?;
            // A delete of a locked item answers with a prompt to unlock it.
            if !found.locked.is_empty() {
                return Err(Cause::Locked("a matching item is locked".into()));
            }
            let matching = found.unlocked.len();
            for (removed, item) in found.unlocked.iter().enumerate() {
                if let Err(err) = item.delete().await {
                    let cause = match sort_sent(err) {
                        // The time that the method had, for the text below.
                        Cause::NoAnswer(_) => Cause::NoAnswer(timeout),
                        cause => cause,
                    };
                    // A refusal of the first delete removed nothing.
                    return Err(if removed == 0 {
                        cause
                    } else {
                        Cause::Unsettled(format!(
                            "Secret Service removed {removed} of {matching} matching items, and then: {cause}"
                        ))
                    });
                }
            }
            Ok(matching)
        })
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let attributes = owned(attributes);
        self.run(async |ss| {
            let found = ss.search_items(borrowed(&attributes)).await.map_err(sort)?;
            let mut values = Vec::new();
            for item in found.unlocked.iter().chain(&found.locked) {
                let mut held = item.get_attributes().await.map_err(sort)?;
                values.extend(held.remove(key));
            }
            values.sort();
            Ok(values)
        })
    }
}

/// A connection to Secret Service. Each method call on it gives up after
/// `timeout`.
///
/// The session encrypts each secret on the bus (`EncryptionType::Dh`), and
/// a Secret Service that refuses that is refused here. No call falls back
/// to a session that carries secrets in the clear.
async fn connect(
    timeout: Duration,
    address: Option<&str>,
) -> Result<SecretService<'static>, Cause> {
    let bus = open_bus(timeout, address).await?;
    SecretService::connect_with_existing(EncryptionType::Dh, bus)
        .await
        .map_err(sort)
}

/// Opens the session bus at `address`, or at the session's own address.
///
/// An address can list several, with `;` between them, and the bus is the
/// first one that connects. The D-Bus client reads a value as one address,
/// so the list is split here.
async fn open_bus(timeout: Duration, address: Option<&str>) -> Result<zbus::Connection, Cause> {
    let listed = match address {
        Some(address) => Some(address.to_owned()),
        None => std::env::var("DBUS_SESSION_BUS_ADDRESS").ok(),
    };
    let mut failure = None;
    for one in listed.iter().flat_map(|listed| listed.split(';')) {
        if one.is_empty() {
            continue;
        }
        match open(zbus::connection::Builder::address(one), timeout).await {
            Ok(bus) => return Ok(bus),
            Err(cause) => keep_failure(&mut failure, cause),
        }
    }
    match failure {
        Some(cause) => Err(cause),
        // No address is named, so the client works out the session's own.
        None => open(zbus::connection::Builder::session(), timeout).await,
    }
}

/// Keeps in `kept` the failure that tells the most about a list of
/// addresses: the first bus that was there and did not take the connection,
/// or else the first address with no bus. An address with no bus never
/// hides a bus that refused.
fn keep_failure(kept: &mut Option<Cause>, cause: Cause) {
    let replace = match kept {
        None => true,
        Some(Cause::Unreachable(_)) => !matches!(cause, Cause::Unreachable(_)),
        Some(_) => false,
    };
    if replace {
        *kept = Some(cause);
    }
}

/// Builds one connection to a bus.
async fn open(
    builder: zbus::connection::Builder<'_>,
    timeout: Duration,
) -> Result<zbus::Connection, Cause> {
    builder
        .method_timeout(timeout)
        .build()
        .await
        .map_err(|err| sort_connect(&err))
}

/// Sorts the error of a connection that was not made. Only here is a
/// failure [`Cause::Unreachable`]: a socket that is not there, or that
/// nothing listens on, is a session with no bus.
fn sort_connect(err: &zbus::Error) -> Cause {
    use std::io::ErrorKind;
    match err {
        zbus::Error::InputOutput(io) | zbus::Error::Connection(io, _)
            if matches!(
                io.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused | ErrorKind::PermissionDenied
            ) =>
        {
            Cause::Unreachable(format!("no session bus answered: {err}"))
        }
        zbus::Error::FDO(fdo) if matches!(**fdo, zbus::fdo::Error::NoServer(_)) => {
            Cause::Unreachable(format!("no session bus answered: {err}"))
        }
        zbus::Error::MethodError(name, _, _) if name.as_str() == NO_SERVER => {
            Cause::Unreachable(format!("no session bus answered: {err}"))
        }
        // An address that does not parse names no bus to look for, so it
        // does not say that the session has none.
        zbus::Error::Address(_) => {
            Cause::Other(format!("the session bus address is not usable: {err}"))
        }
        // A bus that is there and refuses the connection is not a
        // session with no bus.
        err => match sort_bus(err) {
            Some(cause) => cause,
            None => Cause::Other(format!("the session bus refused the connection: {err}")),
        },
    }
}

/// Sorts an error of the client by cause, from its variant and the D-Bus
/// error name. No message text is read, so the locale changes nothing.
///
/// Every call that this sorts ran on a connection that was made, so no
/// error here says that the session has no bus. A bus that dropped the
/// call, or that says it is disconnected, is a failing store.
fn sort(err: Error) -> Cause {
    let sorted = match &err {
        Error::Locked => Some(Cause::Locked("Secret Service says it is locked".into())),
        // The connection is made before the client has it, so what is
        // not there is Secret Service.
        Error::Unavailable => Some(Cause::NoProvider(
            "the session bus has no Secret Service".into(),
        )),
        Error::Zbus(bus) => sort_bus(bus),
        Error::ZbusFdo(fdo) => sort_fdo(fdo),
        _ => None,
    };
    sorted.unwrap_or_else(|| match err {
        Error::Zbus(bus) => Cause::Other(bus.to_string()),
        Error::ZbusFdo(fdo) => Cause::Other(fdo.to_string()),
        err => Cause::Other(err.to_string()),
    })
}

/// Sorts the error of a method that changes an item. An answer that
/// refuses the change is sorted as [`sort`] sorts it. An answer that did
/// not arrive leaves the change [`Cause::Unsettled`], because Secret
/// Service had the request.
fn sort_sent(err: Error) -> Cause {
    let lost = answer_lost(&err);
    match sort(err) {
        // The deadline of the call says the same, with its time.
        cause @ Cause::NoAnswer(_) => cause,
        cause if lost => Cause::Unsettled(format!(
            "the answer from Secret Service did not arrive: {cause}"
        )),
        cause => cause,
    }
}

/// The D-Bus error names that the bus gives for a method whose answer did
/// not arrive.
const LOST: [&str; 4] = [
    "org.freedesktop.DBus.Error.NoReply",
    "org.freedesktop.DBus.Error.Disconnected",
    "org.freedesktop.DBus.Error.Timeout",
    "org.freedesktop.DBus.Error.TimedOut",
];

/// Whether `err` says that the answer to a method did not arrive, and not
/// what the answer was.
fn answer_lost(err: &Error) -> bool {
    use zbus::fdo::Error as Fdo;
    fn bus(err: &zbus::Error) -> bool {
        match err {
            zbus::Error::InputOutput(_) => true,
            zbus::Error::MethodError(name, _, _) => LOST.contains(&name.as_str()),
            zbus::Error::FDO(fdo) => fdo_lost(fdo),
            _ => false,
        }
    }
    fn fdo_lost(err: &Fdo) -> bool {
        match err {
            Fdo::NoReply(_)
            | Fdo::Disconnected(_)
            | Fdo::Timeout(_)
            | Fdo::TimedOut(_)
            | Fdo::IOError(_) => true,
            Fdo::ZBus(err) => bus(err),
            _ => false,
        }
    }
    match err {
        Error::PromptDisconnected => true,
        Error::Zbus(err) => bus(err),
        Error::ZbusFdo(fdo) => fdo_lost(fdo),
        _ => false,
    }
}

/// The D-Bus error name that says the bus has no Secret Service and can
/// start none.
const NO_PROVIDER: &str = "org.freedesktop.DBus.Error.ServiceUnknown";

/// The D-Bus error name that says no bus answers at the address.
const NO_SERVER: &str = "org.freedesktop.DBus.Error.NoServer";

/// The D-Bus error name that says the object is locked.
const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";

fn sort_bus(err: &zbus::Error) -> Option<Cause> {
    use std::io::ErrorKind;
    match err {
        zbus::Error::MethodError(name, _, _) if name.as_str() == NO_PROVIDER => {
            Some(Cause::NoProvider(err.to_string()))
        }
        zbus::Error::MethodError(name, _, _) if name.as_str() == IS_LOCKED => {
            Some(Cause::Locked(err.to_string()))
        }
        zbus::Error::FDO(fdo) => sort_fdo(fdo),
        // The time of one method ran out. `SessionItems::run` gives the
        // time that the call had.
        zbus::Error::InputOutput(io) | zbus::Error::Connection(io, _)
            if io.kind() == ErrorKind::TimedOut =>
        {
            Some(Cause::NoAnswer(Duration::ZERO))
        }
        _ => None,
    }
}

fn sort_fdo(err: &zbus::fdo::Error) -> Option<Cause> {
    use zbus::fdo::Error as Fdo;
    match err {
        Fdo::ServiceUnknown(_) => Some(Cause::NoProvider(err.to_string())),
        Fdo::ZBus(bus) => sort_bus(bus),
        _ => None,
    }
}

/// A call on the items: one that changes nothing, or one that writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// A lookup, a search or a removal.
    Read,
    /// A store of an item.
    Write,
}

/// Whether a Secret Service call that failed with `cause` goes to the
/// encrypted file store in its place.
///
/// It does when this session has no Secret Service: no session bus, or a
/// bus with no provider on it. A write goes there too when the provider has
/// no default collection, since no item can be written to it.
///
/// Every other failure is of a Secret Service that is there and can hold
/// the item, so it stays an error: a locked keyring, a provider that does
/// not answer, a change that is not settled. An item written to the file
/// store then would hide the one in the keyring, or be hidden by it.
#[must_use]
pub fn falls_back(call: Call, cause: &Cause) -> bool {
    match cause {
        Cause::Unreachable(_) | Cause::NoProvider(_) => true,
        Cause::NoCollection(_) => call == Call::Write,
        Cause::Locked(_)
        | Cause::NoAnswer(_)
        | Cause::Unsettled(_)
        | Cause::Files(_)
        | Cause::Other(_) => false,
    }
}

/// The items of this host: Secret Service, and the encrypted file store
/// where this session has no Secret Service ([`falls_back`]).
///
/// A read looks in both. Secret Service answers first, and its item wins
/// when both hold one. A write goes to Secret Service, and to the file
/// store only when Secret Service is absent. A removal removes from both.
///
/// The two stores are not kept alike. An item written to the file store in
/// a session with no Secret Service stays there when a later session has
/// one, and a newer item in Secret Service is then the one that is read.
#[derive(Debug, Clone)]
pub struct HostItems<S = SessionItems, F = AgeItems> {
    service: S,
    files: F,
}

impl Default for HostItems {
    fn default() -> Self {
        Self::new()
    }
}

impl HostItems {
    /// The items, with [`TIMEOUT`] for each Secret Service call.
    #[must_use]
    pub fn new() -> Self {
        Self::within(TIMEOUT)
    }

    /// The items, with `timeout` for each Secret Service call.
    #[must_use]
    pub fn within(timeout: Duration) -> Self {
        Self::over(SessionItems::within(timeout), AgeItems::at_data_dir())
    }
}

impl<S: Items, F: Items> HostItems<S, F> {
    /// The items over `service`, with `files` where it is absent.
    pub fn over(service: S, files: F) -> Self {
        Self { service, files }
    }

    /// The answer of a Secret Service read, or `None` when this session
    /// has no Secret Service.
    fn read<T>(answer: Result<T, Cause>) -> Result<Option<T>, Cause> {
        match answer {
            Ok(answer) => Ok(Some(answer)),
            Err(cause) if falls_back(Call::Read, &cause) => Ok(None),
            Err(cause) => Err(cause),
        }
    }
}

impl<S: Items, F: Items> Items for HostItems<S, F> {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        Ok(self.lookup_placed(attributes)?.map(|(_, secret)| secret))
    }

    fn store(&self, label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        self.store_placed(label, attributes, secret).map(|_| ())
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        // Secret Service first: a locked keyring stops the removal before
        // the file store loses its item.
        let service = Self::read(self.service.clear(attributes))?.unwrap_or(0);
        match self.files.clear(attributes) {
            Ok(files) => Ok(service + files),
            Err(cause) if service == 0 => Err(cause),
            Err(cause) => Err(Cause::Unsettled(format!(
                "Secret Service removed {service} matching items, and then: {cause}"
            ))),
        }
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        Ok(self
            .attribute_values_placed(attributes, key)?
            .into_iter()
            .map(|(value, _)| value)
            .collect())
    }

    fn lookup_placed(&self, attributes: &[(&str, &str)]) -> Result<Option<Placed>, Cause> {
        match Self::read(self.service.lookup_placed(attributes))?.flatten() {
            Some(held) => Ok(Some(held)),
            None => self.files.lookup_placed(attributes),
        }
    }

    fn store_placed(
        &self,
        label: &str,
        attributes: &[(&str, &str)],
        secret: &[u8],
    ) -> Result<Place, Cause> {
        match self.service.store_placed(label, attributes, secret) {
            Err(cause) if falls_back(Call::Write, &cause) => {
                let place = self.files.store_placed(label, attributes, secret)?;
                tracing::info!(cause = %cause, "stored an item in the encrypted file store, because this session has no Secret Service to hold it");
                Ok(place)
            }
            answer => answer,
        }
    }

    fn attribute_values_placed(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<(String, Place)>, Cause> {
        let mut values =
            Self::read(self.service.attribute_values_placed(attributes, key))?.unwrap_or_default();
        // The item in Secret Service is the one a lookup reads, so a value
        // that both stores hold is listed once, for Secret Service.
        for (value, place) in self.files.attribute_values_placed(attributes, key)? {
            if !values.iter().any(|(held, _)| *held == value) {
                values.push((value, place));
            }
        }
        values.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(values)
    }
}

/// One item of [`MemoryItems`].
struct MemoryItem {
    attributes: BTreeMap<String, String>,
    secret: Zeroizing<Vec<u8>>,
}

// Prints the attributes and never the secret.
impl std::fmt::Debug for MemoryItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryItem")
            .field("attributes", &self.attributes)
            .finish_non_exhaustive()
    }
}

impl MemoryItem {
    fn matches(&self, attributes: &[(&str, &str)]) -> bool {
        attributes
            .iter()
            .all(|(key, value)| self.attributes.get(*key).map(String::as_str) == Some(*value))
    }
}

#[derive(Debug, Default)]
struct Memory {
    items: Vec<MemoryItem>,
    locked: bool,
    no_collection: bool,
    failure: Option<Cause>,
}

/// Items held in memory, for tests. A clone shares the items. It answers
/// as Secret Service does: a locked keyring still lists its items and
/// their attributes, and gives no secret and takes no change. A store
/// replaces the first item that carries every given attribute.
#[derive(Debug, Clone, Default)]
pub struct MemoryItems {
    memory: Arc<Mutex<Memory>>,
}

impl MemoryItems {
    fn memory(&self) -> std::sync::MutexGuard<'_, Memory> {
        self.memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The memory, or the failure that every call gives.
    fn answering(&self) -> Result<std::sync::MutexGuard<'_, Memory>, Cause> {
        let memory = self.memory();
        match &memory.failure {
            Some(cause) => Err(cause.clone()),
            None => Ok(memory),
        }
    }

    /// Locks or unlocks the keyring.
    pub fn set_locked(&self, locked: bool) {
        self.memory().locked = locked;
    }

    /// Takes the default collection away, or gives it back. Without it a
    /// store has nowhere to write, and every other call answers.
    pub fn set_no_collection(&self, none: bool) {
        self.memory().no_collection = none;
    }

    /// Makes every call fail with `failure`, or answer again with `None`.
    pub fn set_failure(&self, failure: Option<Cause>) {
        self.memory().failure = failure;
    }

    /// The count of items held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.memory().items.len()
    }

    /// Whether no item is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Items for MemoryItems {
    fn lookup(&self, attributes: &[(&str, &str)]) -> Result<Option<Zeroizing<Vec<u8>>>, Cause> {
        let memory = self.answering()?;
        match memory.items.iter().find(|item| item.matches(attributes)) {
            None => Ok(None),
            Some(_) if memory.locked => Err(Cause::Locked(
                "Secret Service lists the item, and it is locked".into(),
            )),
            Some(item) => Ok(Some(item.secret.clone())),
        }
    }

    fn store(&self, _label: &str, attributes: &[(&str, &str)], secret: &[u8]) -> Result<(), Cause> {
        let mut memory = self.answering()?;
        if memory.no_collection {
            return Err(Cause::NoCollection(
                "Secret Service has no default collection".into(),
            ));
        }
        if memory.locked {
            return Err(Cause::Locked("the default collection is locked".into()));
        }
        let attributes: BTreeMap<String, String> = owned(attributes).into_iter().collect();
        let held = memory.items.iter().position(|item| {
            attributes
                .iter()
                .all(|(key, value)| item.attributes.get(key) == Some(value))
        });
        let item = MemoryItem {
            attributes,
            secret: Zeroizing::new(secret.to_vec()),
        };
        match held {
            Some(at) => memory.items[at] = item,
            None => memory.items.push(item),
        }
        Ok(())
    }

    fn clear(&self, attributes: &[(&str, &str)]) -> Result<usize, Cause> {
        let mut memory = self.answering()?;
        let before = memory.items.len();
        if memory.locked && memory.items.iter().any(|item| item.matches(attributes)) {
            return Err(Cause::Locked("a matching item is locked".into()));
        }
        memory.items.retain(|item| !item.matches(attributes));
        Ok(before - memory.items.len())
    }

    fn attribute_values(
        &self,
        attributes: &[(&str, &str)],
        key: &str,
    ) -> Result<Vec<String>, Cause> {
        let memory = self.answering()?;
        let mut values: Vec<String> = memory
            .items
            .iter()
            .filter(|item| item.matches(attributes))
            .filter_map(|item| item.attributes.get(key).cloned())
            .collect();
        values.sort();
        Ok(values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const ONE: &[(&str, &str)] = &[("service", "dev.minimal.test"), ("id", "one")];

    // A session with no bus is unreachable, by the error's kind and not by
    // its text.
    #[test]
    fn a_session_with_no_bus_is_unreachable() {
        let items = SessionItems::new().at("unix:path=/nonexistent/bus");
        for answer in [
            items.lookup(ONE).map(|_| ()),
            items.store("label", ONE, b"v"),
            items.clear(ONE).map(|_| ()),
            items.attribute_values(ONE, "id").map(|_| ()),
        ] {
            assert!(matches!(answer, Err(Cause::Unreachable(_))), "{answer:?}");
        }
    }

    /// The next connection to `listener`. Panics when none arrives within
    /// `limit`, so a call that never connected fails the test.
    fn accept_within(
        listener: &std::os::unix::net::UnixListener,
        limit: Duration,
    ) -> std::os::unix::net::UnixStream {
        listener.set_nonblocking(true).unwrap();
        let started = Instant::now();
        loop {
            match listener.accept() {
                Ok((peer, _)) => {
                    peer.set_nonblocking(false).unwrap();
                    return peer;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(started.elapsed() < limit, "the call made no connection");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => panic!("accept failed: {err}"),
            }
        }
    }

    // An address can list several buses. The first one that connects is the
    // bus, so an address that is gone ahead of it changes nothing.
    #[test]
    fn a_listed_address_that_is_gone_gives_way_to_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        let live = dir.path().join("live");
        let listener = std::os::unix::net::UnixListener::bind(&live).unwrap();
        let timeout = Duration::from_millis(300);
        let listed = format!("unix:path={};unix:path={}", gone.display(), live.display());
        // The live bus says nothing, so the call that reached it gets no
        // answer. A call that stopped at the first address says no bus.
        assert_eq!(
            SessionItems::within(timeout).at(&listed).lookup(ONE),
            Err(Cause::NoAnswer(timeout))
        );
        drop(accept_within(&listener, Duration::from_secs(10)));
        let none = format!("unix:path={};unix:path={}", gone.display(), gone.display());
        let answer = SessionItems::within(timeout).at(&none).lookup(ONE);
        assert!(matches!(answer, Err(Cause::Unreachable(_))), "{answer:?}");
    }

    // An address that does not parse is a failing store, not a session
    // with no bus, so a first start stops on it.
    #[test]
    fn a_bus_address_that_does_not_parse_is_not_a_session_with_no_bus() {
        let answer = SessionItems::within(Duration::from_secs(5))
            .at("not an address")
            .lookup(ONE);
        assert!(matches!(answer, Err(Cause::Other(_))), "{answer:?}");
    }

    // A store replaces an item that carries more attributes than it gives,
    // as Secret Service does. An item that `secret-tool` wrote carries a
    // schema attribute, and a write over it leaves one item.
    #[test]
    fn a_store_replaces_an_item_that_carries_more_attributes() {
        let items = MemoryItems::default();
        let written = [
            ("service", "dev.minimal.test"),
            ("id", "one"),
            ("xdg:schema", "org.freedesktop.Secret.Generic"),
        ];
        let two = [("service", "dev.minimal.test"), ("id", "two")];
        items.store("old", &written, b"old").unwrap();
        items.store("other", &two, b"other").unwrap();
        items.store("new", ONE, b"new").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"new");
        assert_eq!(items.lookup(&written).unwrap(), None);
        assert_eq!(items.lookup(&two).unwrap().unwrap().as_slice(), b"other");
        // The secret is in no debug text.
        let text = format!("{items:?}");
        assert!(text.contains("service"), "{text}");
        assert!(!text.contains("[110, 101, 119]"), "{text}");
    }

    // Of the failures of a list of addresses, a bus that refused is kept
    // ahead of an address with no bus, whichever came first.
    #[test]
    fn a_refusal_is_kept_ahead_of_an_address_with_no_bus() {
        let gone = |n: u8| Cause::Unreachable(format!("gone {n}"));
        let refused = |n: u8| Cause::Other(format!("refused {n}"));
        for (failures, expected) in [
            (vec![gone(1), gone(2)], gone(1)),
            (vec![gone(1), refused(2), gone(3)], refused(2)),
            (vec![refused(1), gone(2), refused(3)], refused(1)),
        ] {
            let mut kept = None;
            for cause in failures {
                keep_failure(&mut kept, cause);
            }
            assert_eq!(kept, Some(expected));
        }
    }

    // A bus that accepts the connection and says nothing ends the call at
    // the timeout, as a stuck Secret Service does.
    #[test]
    fn a_bus_that_says_nothing_ends_at_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bus");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let timeout = Duration::from_millis(300);
        let items = SessionItems::within(timeout).at(&format!("unix:path={}", path.display()));
        let started = Instant::now();
        let err = items.lookup(ONE).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(err, Cause::NoAnswer(timeout));
        // Nothing of the call outlives it: its end of the connection is
        // closed, so the bus reads to the end.
        let mut peer = accept_within(&listener, Duration::from_secs(10));
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        std::io::Read::read_to_end(&mut peer, &mut Vec::new())
            .expect("the call closed its connection");
        // A write ends the same way.
        assert_eq!(
            items.store("label", ONE, b"v"),
            Err(Cause::NoAnswer(timeout))
        );
        assert_eq!(err.to_string(), "Secret Service did not answer in 0 s");
        assert_eq!(
            Cause::NoAnswer(Duration::from_secs(10)).to_string(),
            "Secret Service did not answer in 10 s"
        );
    }

    #[test]
    fn errors_are_sorted_by_variant_and_error_name() {
        let method = |name: &'static str| {
            let name = zbus::names::OwnedErrorName::try_from(name).unwrap();
            let message = zbus::message::Message::method_call("/", "M")
                .build(&())
                .unwrap();
            Error::Zbus(zbus::Error::MethodError(
                name,
                Some("words".into()),
                message,
            ))
        };
        assert!(matches!(sort(Error::Locked), Cause::Locked(_)));
        // A bus with no Secret Service is not a session with no bus.
        assert!(matches!(sort(Error::Unavailable), Cause::NoProvider(_)));
        assert!(matches!(sort(method(NO_PROVIDER)), Cause::NoProvider(_)));
        assert!(matches!(
            sort(method("org.freedesktop.Secret.Error.IsLocked")),
            Cause::Locked(_)
        ));
        assert!(matches!(
            sort(Error::ZbusFdo(zbus::fdo::Error::ServiceUnknown("x".into()))),
            Cause::NoProvider(_)
        ));
        let io = |kind| {
            Error::Zbus(zbus::Error::InputOutput(Arc::new(std::io::Error::from(
                kind,
            ))))
        };
        // A call ran on a connection that was made, so none of its errors
        // says that the session has no bus or no Secret Service: a bus that
        // dropped the call (`BrokenPipe` is what the client gives for it),
        // that says it is disconnected, or that names no owner is a store
        // that failed, and a first start stops on it.
        for other in [
            method("org.freedesktop.DBus.Error.Failed"),
            method("org.freedesktop.Secret.Error.NoSuchObject"),
            method("org.freedesktop.DBus.Error.Disconnected"),
            method("org.freedesktop.DBus.Error.NameHasNoOwner"),
            method(NO_SERVER),
            Error::ZbusFdo(zbus::fdo::Error::Disconnected("x".into())),
            Error::ZbusFdo(zbus::fdo::Error::NameHasNoOwner("x".into())),
            Error::Zbus(zbus::Error::Address("x".into())),
            io(std::io::ErrorKind::BrokenPipe),
            io(std::io::ErrorKind::NotFound),
            io(std::io::ErrorKind::ConnectionRefused),
            io(std::io::ErrorKind::PermissionDenied),
            Error::NoResult,
            Error::Prompt,
        ] {
            let cause = sort(other);
            assert!(matches!(cause, Cause::Other(_)), "{cause:?}");
        }

        // A connection that was not made is a session with no bus when the
        // socket is not there or takes no connection. An address that does
        // not parse, and a bus that ended the connection, are not.
        let bus = |kind| zbus::Error::InputOutput(Arc::new(std::io::Error::from(kind)));
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::ConnectionRefused,
            std::io::ErrorKind::PermissionDenied,
        ] {
            let cause = sort_connect(&bus(kind));
            assert!(matches!(cause, Cause::Unreachable(_)), "{kind:?} {cause:?}");
        }
        for other in [
            zbus::Error::Address("x".into()),
            bus(std::io::ErrorKind::BrokenPipe),
            bus(std::io::ErrorKind::UnexpectedEof),
        ] {
            let cause = sort_connect(&other);
            assert!(matches!(cause, Cause::Other(_)), "{cause:?}");
        }
        assert!(matches!(
            sort(io(std::io::ErrorKind::TimedOut)),
            Cause::NoAnswer(_)
        ));

        // For a method that changes an item, an answer that did not arrive
        // leaves the change unsettled, and an answer that refuses does not.
        for lost in [
            io(std::io::ErrorKind::BrokenPipe),
            io(std::io::ErrorKind::ConnectionRefused),
            method("org.freedesktop.DBus.Error.NoReply"),
            method("org.freedesktop.DBus.Error.Disconnected"),
            Error::ZbusFdo(zbus::fdo::Error::NoReply("x".into())),
            Error::PromptDisconnected,
        ] {
            let cause = sort_sent(lost);
            assert!(matches!(cause, Cause::Unsettled(_)), "{cause:?}");
        }
        assert!(matches!(
            sort_sent(io(std::io::ErrorKind::TimedOut)),
            Cause::NoAnswer(_)
        ));
        assert!(matches!(sort_sent(Error::Locked), Cause::Locked(_)));
        assert!(matches!(
            sort_sent(method("org.freedesktop.Secret.Error.IsLocked")),
            Cause::Locked(_)
        ));
        assert!(matches!(
            sort_sent(method("org.freedesktop.DBus.Error.Failed")),
            Cause::Other(_)
        ));
        assert!(matches!(sort_sent(Error::Prompt), Cause::Other(_)));
    }

    // The fake answers as Secret Service does, so a test of a caller pins
    // the caller's behaviour on a real keyring.
    #[test]
    fn memory_items_match_replace_and_lock_as_secret_service_does() {
        let items = MemoryItems::default();
        assert_eq!(items.lookup(ONE).unwrap(), None);
        items.store("one", ONE, b"\xff\x00first").unwrap();
        items
            .store(
                "two",
                &[("service", "dev.minimal.test"), ("id", "two")],
                b"2",
            )
            .unwrap();
        // The exact attributes replace. A subset of them matches.
        items.store("one", ONE, b"\xff\x00second").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items.lookup(ONE).unwrap().unwrap().as_slice(),
            b"\xff\x00second"
        );
        let service = &[("service", "dev.minimal.test")];
        assert_eq!(
            items.attribute_values(service, "id").unwrap(),
            vec!["one", "two"]
        );

        items.set_locked(true);
        assert!(matches!(items.lookup(ONE), Err(Cause::Locked(_))));
        assert!(matches!(
            items.store("one", ONE, b"v"),
            Err(Cause::Locked(_))
        ));
        assert!(matches!(items.clear(ONE), Err(Cause::Locked(_))));
        assert_eq!(items.attribute_values(service, "id").unwrap().len(), 2);
        assert_eq!(items.lookup(&[("id", "absent")]).unwrap(), None);
        assert_eq!(items.clear(&[("id", "absent")]).unwrap(), 0);
        items.set_locked(false);

        items.set_failure(Some(Cause::Unreachable("no bus".into())));
        assert_eq!(items.lookup(ONE), Err(Cause::Unreachable("no bus".into())));
        items.set_failure(None);

        assert_eq!(items.clear(service).unwrap(), 2);
        assert!(items.is_empty());
    }

    // The whole rule for which failures of Secret Service send a call to
    // the encrypted file store.
    #[test]
    fn only_an_absent_secret_service_falls_back() {
        let detail = || "detail".to_owned();
        for (cause, read, write) in [
            (Cause::Unreachable(detail()), true, true),
            (Cause::NoProvider(detail()), true, true),
            (Cause::NoCollection(detail()), false, true),
            (Cause::Locked(detail()), false, false),
            (Cause::NoAnswer(Duration::from_secs(60)), false, false),
            (Cause::Unsettled(detail()), false, false),
            (Cause::Files(detail()), false, false),
            (Cause::Other(detail()), false, false),
        ] {
            assert_eq!(falls_back(Call::Read, &cause), read, "read {cause:?}");
            assert_eq!(falls_back(Call::Write, &cause), write, "write {cause:?}");
        }
    }

    struct Host {
        _root: tempfile::TempDir,
        dir: PathBuf,
        service: MemoryItems,
        items: HostItems<MemoryItems, AgeItems>,
    }

    fn host() -> Host {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("minimal/secrets");
        let files = AgeItems::at(
            dir.clone(),
            root.path().join("minimal/secrets-identity.txt"),
        );
        let service = MemoryItems::default();
        Host {
            items: HostItems::over(service.clone(), files),
            _root: root,
            dir,
            service,
        }
    }

    // With a Secret Service that answers, the file store is never
    // written: no directory and no identity are made.
    #[test]
    fn a_secret_service_that_answers_holds_every_item() {
        let host = host();
        assert_eq!(host.items.lookup(ONE).unwrap(), None);
        assert_eq!(
            host.items.store_placed("one", ONE, b"v").unwrap(),
            Place::SecretService
        );
        let (place, secret) = host.items.lookup_placed(ONE).unwrap().unwrap();
        assert_eq!(
            (place, secret.as_slice()),
            (Place::SecretService, &b"v"[..])
        );
        assert_eq!(host.items.clear(ONE).unwrap(), 1);
        assert!(!host.dir.exists());
    }

    // A session with no bus, and a bus with no Secret Service, keep each
    // item in the file store. A later session that has Secret Service
    // still reads it there.
    #[test]
    fn a_session_with_no_secret_service_uses_the_file_store() {
        for absent in [
            Cause::Unreachable("no session bus answered".into()),
            Cause::NoProvider("the session bus has no Secret Service".into()),
        ] {
            let host = host();
            let files = Place::Files(host.dir.clone());
            host.service.set_failure(Some(absent.clone()));
            assert_eq!(host.items.lookup(ONE).unwrap(), None);
            assert_eq!(host.items.store_placed("one", ONE, b"v").unwrap(), files);
            assert!(host.service.is_empty());
            let (place, secret) = host.items.lookup_placed(ONE).unwrap().unwrap();
            assert_eq!((&place, secret.as_slice()), (&files, &b"v"[..]));
            assert_eq!(
                host.items.attribute_values_placed(ONE, "id").unwrap(),
                vec![("one".to_owned(), files.clone())]
            );

            host.service.set_failure(None);
            assert_eq!(host.items.lookup_placed(ONE).unwrap().unwrap().0, files);
            assert_eq!(host.items.clear(ONE).unwrap(), 1);
            assert_eq!(host.items.lookup(ONE).unwrap(), None);
        }
    }

    // A Secret Service with no default collection answers each read and
    // takes no write, so only the write goes to the file store.
    #[test]
    fn a_secret_service_with_no_default_collection_writes_to_the_file_store() {
        let host = host();
        host.service.set_no_collection(true);
        assert_eq!(
            host.items.store_placed("one", ONE, b"v").unwrap(),
            Place::Files(host.dir.clone())
        );
        assert!(host.service.is_empty());
        assert_eq!(host.items.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
    }

    // Both stores can hold an item under the same attributes. The one in
    // Secret Service is read and listed, and a removal takes both.
    #[test]
    fn secret_service_wins_when_both_stores_hold_an_item() {
        let host = host();
        host.service
            .set_failure(Some(Cause::Unreachable("no bus".into())));
        host.items.store("one", ONE, b"in the file store").unwrap();
        host.service.set_failure(None);
        host.items.store("one", ONE, b"in secret service").unwrap();
        assert_eq!(host.service.len(), 1);

        let (place, secret) = host.items.lookup_placed(ONE).unwrap().unwrap();
        assert_eq!(place, Place::SecretService);
        assert_eq!(secret.as_slice(), b"in secret service");
        assert_eq!(
            host.items.attribute_values_placed(ONE, "id").unwrap(),
            vec![("one".to_owned(), Place::SecretService)]
        );
        assert_eq!(host.items.clear(ONE).unwrap(), 2);
        assert!(host.service.is_empty());
        assert_eq!(host.items.lookup(ONE).unwrap(), None);
    }

    // A Secret Service that is there and does not serve the call stays an
    // error. Nothing is written to the file store, and nothing is removed
    // from it.
    #[test]
    fn a_secret_service_that_is_there_never_falls_back() {
        let host = host();
        host.service
            .set_failure(Some(Cause::Unreachable("no bus".into())));
        host.items.store("one", ONE, b"kept").unwrap();
        let two = [("service", "dev.minimal.test"), ("id", "two")];
        for failure in [
            Cause::Locked("locked".into()),
            Cause::NoAnswer(Duration::from_secs(60)),
            Cause::Unsettled("unsettled".into()),
            Cause::Other("failed".into()),
        ] {
            host.service.set_failure(Some(failure.clone()));
            assert_eq!(host.items.lookup(ONE), Err(failure.clone()));
            assert_eq!(host.items.store("two", &two, b"v"), Err(failure.clone()));
            assert_eq!(host.items.clear(ONE), Err(failure.clone()));
            assert_eq!(host.items.attribute_values(ONE, "id"), Err(failure.clone()));
        }
        host.service.set_failure(None);
        // A locked keyring that lists a matching item stops the removal
        // before the file store loses its own.
        host.items.store("one", ONE, b"in secret service").unwrap();
        host.service.set_locked(true);
        assert!(matches!(host.items.clear(ONE), Err(Cause::Locked(_))));
        host.service.set_locked(false);
        host.service
            .set_failure(Some(Cause::Unreachable("no bus".into())));
        assert_eq!(host.items.lookup(ONE).unwrap().unwrap().as_slice(), b"kept");
        assert_eq!(host.items.lookup(&two).unwrap(), None);
    }

    // The real client in a session with no bus: the item goes to the file
    // store and is read back, with no D-Bus in the test.
    #[test]
    fn a_session_with_no_bus_stores_in_the_file_store() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("secrets");
        let items = HostItems::over(
            SessionItems::new().at("unix:path=/nonexistent/bus"),
            AgeItems::at(dir.clone(), root.path().join("secrets-identity.txt")),
        );
        assert_eq!(
            items.store_placed("one", ONE, b"v").unwrap(),
            Place::Files(dir.clone())
        );
        assert_eq!(items.lookup(ONE).unwrap().unwrap().as_slice(), b"v");
        assert_eq!(
            Place::Files(dir.clone()).to_string(),
            format!("the encrypted file store in {}", dir.display())
        );
        assert_eq!(Place::SecretService.to_string(), "Secret Service");
    }
}
