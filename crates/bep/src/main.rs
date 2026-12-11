//! `bep`: the Box Egress Proxy on this host.
//!
//! At start it loads the proxy's keys from the host keychain, issues the
//! root certificate under the root key, and publishes the certificate with
//! the keys' public halves (BEP-013, BEP-059, BEP-072).
//! `bep --replace-key <role>` is the operator's command that replaces a key
//! (BEP-060). It needs no file and no other key, so it works when the proxy
//! itself does not start. After the replacement it publishes the new public
//! key, so a mint stops sealing to the old one. A new root key also gets a
//! new root certificate.
//!
//! `bep --rotate-signing` asks the running `bep serve` for a new signing
//! certificate under the unchanged root (BEP-061), and waits until it reports
//! one. The signing certificate lives in the serving proxy alone. A box
//! trusts the root alone, so nothing inside a running box changes.
//!
//! `bep serve` starts the proxy the same way, then serves box connections on
//! the listener socket ([`bep::listener`]), and client key and box
//! registrations on the control socket ([`bep::control`]). It reads the
//! per-boot token from standard input. With `--exit-on-stdin-close` it
//! stops when standard input closes, which is how a supervisor's death stops
//! it ([`bep::supervisor`]). Each request inside a box connection
//! goes to the redemption decision ([`bep::redeemer`]), which reads the
//! boxes the control socket registers. The root certificate the start
//! issued is the anchor of the CA that signs each leaf.

use std::collections::BTreeMap;
use std::io::{self, Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use bep::audit::{self, AuditLog};
use bep::boxes::BoxRegistry;
use bep::ca::{Ca, CaError, CaKey, RootCertificate, Union};
use bep::control::{Control, KeyBound, Registry, RotationReply, RotationRequest};
use bep::forward::Redeemer;
use bep::handle::{self as store_handle, Rules, StoreRule};
use bep::keys::{self, HeldKey, KeyError, KeyStore, ProxyKeys, ReplaceError, Role};
use bep::listener::{Listener, PeerAttested, TOKEN_LEN};
use bep::module::GITHUB;
use bep::proxy::{self, Admission, AuditWriter, Proxy, StoreAuthorities, SystemResolver};
use bep::publish::{Identity, PublishError, certificate_fingerprint};
use bep::redeemer::{BoxRedeemer, Revocations, StoreRules};
use bep::revoke;
use bep::signin::{self, HostKeychain, Keychain, Narrowed, RefreshError, Refreshed, TokenEndpoint};
use bep::store;
use clap::{Parser, Subcommand};
use client_config::github_scope::Narrowing;
use client_config::store_rules::StoreDenySet;
use zeroize::{Zeroize as _, Zeroizing};

/// Runs the box egress proxy on this host.
#[derive(Debug, Parser)]
#[command(name = "bep")]
struct Args {
    /// Make a new key for ROLE and delete the old key. ROLE is sealing, root
    /// or signing.
    #[arg(long, value_name = "ROLE")]
    replace_key: Option<Role>,

    /// Make the running `bep serve` issue a new signing certificate under
    /// the same root certificate. Running boxes keep working, because they
    /// trust only the root.
    #[arg(long, conflicts_with = "replace_key")]
    rotate_signing: bool,

    /// The control socket of the `bep serve` to rotate. Give the same path
    /// as `bep serve --control`.
    /// [default: ~/.minimal/bep/control.sock]
    #[arg(long, value_name = "PATH", requires = "rotate_signing")]
    control: Option<PathBuf>,

    /// Where to write the proxy's public keys and fingerprints.
    /// [default: ~/.minimal/bep/identity.json]
    #[arg(long, value_name = "PATH")]
    identity: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the proxy and serve box connections. Give the connection token
    /// on standard input, as 64 hex digits.
    Serve(ServeArgs),
    /// Store one secret as this program, so that the keychain puts the item
    /// in this program's partition. `min secret set` runs this and gives the
    /// value on standard input.
    #[command(hide = true)]
    StoreAdd(StoreAddArgs),
}

#[derive(Debug, clap::Args)]
struct StoreAddArgs {
    /// The secret's identifier.
    id: String,

    /// Store the item under the staging service, for a replacement.
    #[arg(long)]
    staging: bool,
}

#[derive(Debug, clap::Args)]
struct ServeArgs {
    /// The socket that box connections arrive on.
    #[arg(long, value_name = "PATH")]
    listener: PathBuf,

    /// The socket that takes key registrations from `min`.
    /// [default: ~/.minimal/bep/control.sock]
    #[arg(long, value_name = "PATH")]
    control: Option<PathBuf>,

    /// Stop serving when standard input closes. A supervisor keeps its end
    /// of the pipe open after the token, so the proxy stops when the
    /// supervisor exits, even when it is killed.
    #[arg(long)]
    exit_on_stdin_close: bool,

    /// The most client keys the control socket keeps. A new key past it
    /// drops the key registered least recently. Give 1 or more.
    #[arg(
        long,
        value_name = "N",
        default_value_t = KeyBound::DEFAULT_MAX_KEYS,
        value_parser = parse_max_client_keys
    )]
    max_client_keys: usize,

    /// Move each audit log segment that holds a line bep cannot read into
    /// the `quarantine` directory beside the log, then start. bep records
    /// again the revocations it can read in a moved segment. A destroyed
    /// box that only an unreadable line records is no longer refused.
    #[arg(long)]
    quarantine_unreadable: bool,
}

impl ServeArgs {
    /// The client key bound of the control socket (BEP-063). The idle
    /// period stays `None` until gominimal/arch#85 decides the root's
    /// validity.
    fn key_bound(&self) -> KeyBound {
        KeyBound {
            max_keys: self.max_client_keys,
            idle: None,
        }
    }
}

/// Reads `--max-client-keys`: a whole number of 1 or more.
fn parse_max_client_keys(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(0) => Err(
            "give 1 or more. The control socket always keeps the key that `min` registers."
                .to_owned(),
        ),
        Ok(count) => Ok(count),
        Err(_) => Err(format!("`{value}` is not a whole number. Give 1 or more.")),
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();

    #[cfg(target_os = "macos")]
    {
        run(&keys::Keychain, &args)
    }
    // BEP-088, BEP-089: on Linux the keys live in the TPM or in Secret
    // Service, for `bep`, `bep serve` and `bep --replace-key` alike.
    #[cfg(target_os = "linux")]
    {
        // The proxy reads the encrypted file store at each request. It
        // asks the TPM for the store's key once and keeps it in memory.
        let _kept = bep::host_items::keep_store_key();
        match bep::linux_store::LinuxStore::at_home() {
            Some(store) => run(&store, &args),
            None => {
                eprintln!(
                    "bep did not start, because it did not find your home directory. bep keeps its key files there."
                );
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = &args;
        eprintln!(
            "bep runs only on macOS and Linux, because it keeps its keys in the macOS Keychain, a TPM or Secret Service. Neither `bep` nor `bep --replace-key` can run on this host."
        );
        ExitCode::FAILURE
    }
}

#[cfg_attr(not(any(target_os = "macos", target_os = "linux")), allow(dead_code))]
fn run<S: KeyStore>(store: &S, args: &Args) -> ExitCode
where
    S::Key: CaKey + Send + Sync + 'static,
{
    if let Some(Command::StoreAdd(add)) = &args.command {
        return store_add(add);
    }
    let path = match identity_path(args) {
        Ok(path) => path,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(role) = args.replace_key {
        if args.command.is_some() {
            eprintln!(
                "`bep --replace-key` and `bep serve` do not run together. Run `bep --replace-key {role}` first, then `bep serve`."
            );
            return ExitCode::FAILURE;
        }
        return replace_key(store, role, &path, &client_store_rules().current());
    }
    if args.rotate_signing {
        if args.command.is_some() {
            eprintln!(
                "`bep --rotate-signing` and `bep serve` do not run together. A running `bep serve` renews its own signing certificate before it expires."
            );
            return ExitCode::FAILURE;
        }
        // The signing CA lives in the serving proxy alone, so the rotation
        // happens there (BEP-061).
        let rotated = args
            .control
            .clone()
            .or_else(default_control)
            .ok_or_else(|| {
                "bep did not find your home directory. Give the socket with `bep --rotate-signing --control <PATH>`."
                    .to_string()
            })
            .and_then(|control| request_rotation(&control, ROTATE_TIMEOUT));
        return match rotated {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        };
    }
    let rules = Arc::new(client_store_rules());
    // One read feeds the root's names and the admitted set, so the proxy
    // never admits an authority that the published root does not permit.
    let held = rules.current();
    let started = start(store, &path, &held).and_then(|(keys, root)| match &args.command {
        Some(Command::Serve(serve_args)) => serve(serve_args, keys, root, rules, held, &path),
        Some(Command::StoreAdd(_)) | None => Ok(()),
    });
    match started {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

/// `bep store-add`: store the value on standard input. It needs no proxy key.
fn store_add(args: &StoreAddArgs) -> ExitCode {
    // Reserved up front, so that a usual value is not left behind in a smaller
    // buffer when the vector grows.
    let mut value = Zeroizing::new(Vec::with_capacity(1 << 16));
    if let Err(err) = io::stdin().lock().read_to_end(&mut value) {
        eprintln!("bep did not read the value from standard input: {err}");
        return ExitCode::FAILURE;
    }
    let service = if args.staging {
        store::STAGING_SERVICE
    } else {
        store::SERVICE
    };
    match store::add_as_this_program(service, &args.id, &value) {
        Ok(()) => ExitCode::SUCCESS,
        Err(detail) => {
            eprintln!("{detail}");
            ExitCode::FAILURE
        }
    }
}

/// What `bep --replace-key <role>` prints when the store did not replace the
/// key (BEP-060).
fn replace_failure(role: Role, err: &ReplaceError) -> String {
    match err {
        ReplaceError::Generate(cause) => format!(
            "The {role} key was not replaced, because no new key was made: {cause}. The old key is still in use."
        ),
        ReplaceError::NoKey(cause) => format!(
            "The {role} key was not replaced, because no new key was made: {cause}. The proxy has no {role} key now. Run `bep --replace-key {role}` again to make a new one."
        ),
        // BEP-014, BEP-059: a key was made, and the build refused it.
        ReplaceError::Exportable {
            refused: KeyError::Exportable { removed: false, .. },
            held: true,
        } => format!(
            "The {role} key was not replaced. A new key was made. The keychain made it exportable. A release build does not use an exportable key. bep did not remove the new key from the keychain, so it is still there beside the old key. The proxy does not use it. The old key is still in use."
        ),
        ReplaceError::Exportable {
            refused: KeyError::Exportable { removed: false, .. },
            held: false,
        } => format!(
            "The {role} key was not replaced. A new key was made. The keychain made it exportable. A release build does not use an exportable key. bep did not remove the new key from the keychain. The proxy does not use it. The proxy has no {role} key now."
        ),
        ReplaceError::Exportable { held: true, .. } => format!(
            "The {role} key was not replaced. A new key was made. The keychain made it exportable. A release build does not keep an exportable key, so bep removed the new key. The old key is still in use."
        ),
        ReplaceError::Exportable { held: false, .. } => format!(
            "The {role} key was not replaced. A new key was made. The keychain made it exportable. A release build does not keep an exportable key, so bep removed the new key. The proxy has no {role} key now."
        ),
        ReplaceError::MoveNoKey(cause) => format!(
            "The {role} key was not replaced: {cause}. The proxy has no {role} key now. Run `bep --replace-key {role}` again to make a new one."
        ),
        ReplaceError::Unread => format!(
            "The {role} key was not replaced. The proxy has no {role} key now. An earlier `bep --replace-key {role}` set a {role} key aside in the keychain. bep did not read which {role} key the identity file names, so it did not check whether that key is the one in use. Nothing was changed. Correct the problem above, then run `bep --replace-key {role}` again."
        ),
        ReplaceError::RemoveNoKey(cause) => format!(
            "The {role} key was not replaced: {cause}. The proxy has no {role} key now. Run `bep --replace-key {role}` again to make a new one."
        ),
        ReplaceError::Remove(cause) | ReplaceError::Move(cause) => {
            format!("The {role} key was not replaced. The old key is still in use: {cause}.")
        }
        ReplaceError::Restore { moved, restored } => format!(
            "The {role} key was not replaced: {moved}. The old key was not put back: {restored}. The proxy has no {role} key now. Run `bep --replace-key {role}` again to make a new one."
        ),
        // A run of the command first tries the move back again.
        ReplaceError::Recover(cause) => format!(
            "The {role} key was not replaced. An earlier `bep --replace-key {role}` stopped before it finished, and its old key was not put back: {cause}. The proxy has no {role} key now. Run `bep --replace-key {role}` again to put the old key back and replace it."
        ),
        ReplaceError::Check(cause) => format!(
            "The {role} key was not replaced. The proxy has no {role} key now. The keychain did not say whether an earlier `bep --replace-key {role}` left keys aside: {cause}. Nothing was changed."
        ),
    }
}

/// What `bep --replace-key <role>` prints when the new key is in use and
/// the store did not remove the old key (BEP-060).
fn old_key_kept(role: Role, cause: &KeyError) -> String {
    format!(
        "The old {role} key was not removed: {cause}. The proxy does not use it. Run `bep --replace-key {role}` again to make another new key and remove the old one."
    )
}

/// The `kid` that `identity` names for `role`, and the problem when the
/// entry for `role` is not a key.
fn published_kid(identity: &Identity, role: Role) -> (keys::PublishedKid, Option<String>) {
    if !identity.roles().contains(&role) {
        return (keys::PublishedKid::Absent, None);
    }
    match identity.key(role) {
        Ok(key) => (keys::PublishedKid::Kid(key.kid()), None),
        Err(err) => (keys::PublishedKid::Unread, Some(err.to_string())),
    }
}

/// `bep --replace-key <role>`. It needs no other key and no file, so it
/// works when the proxy does not start.
fn replace_key<S: KeyStore>(store: &S, role: Role, path: &Path, rules: &[StoreRule]) -> ExitCode
where
    S::Key: CaKey,
{
    // BEP-060: the `kid` the file names tells the key in use from a
    // replaced key, when an earlier replacement left one aside alone.
    let read = match Identity::read(path) {
        Ok(identity) => Ok(Some(identity)),
        Err(PublishError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(err) => Err(err),
    };
    let (published, unread) = match &read {
        Ok(Some(identity)) => published_kid(identity, role),
        Ok(None) => (keys::PublishedKid::Absent, None),
        Err(err) => (keys::PublishedKid::Unread, Some(err.to_string())),
    };
    let (key, old_kept) = match keys::replace_outcome(store, role, &published) {
        Ok(replaced) => (replaced.key, replaced.old_kept),
        Err(err) => {
            // The identity file is not written: it still names the key the
            // store holds, or the store holds no key for the role.
            if let (ReplaceError::Unread, Some(problem)) = (&err, &unread) {
                eprintln!("{problem}");
            }
            eprintln!("{}", replace_failure(role, &err));
            return ExitCode::FAILURE;
        }
    };
    println!("{}", keys::replacement_report(role));
    if let Some(cause) = &old_kept {
        // BEP-060: a person who replaces a leaked key must learn that the
        // old key still exists, though the proxy no longer loads it.
        eprintln!("{}", old_key_kept(role, cause));
    }
    // The identity file still names the old key. Publish the new one now, so
    // that a mint never seals to a deleted key. The other roles come from
    // the store, or from the old file when the store refuses them.
    // BEP-060: a file that is there and not read can name a role whose key
    // the store lost. A file written without that role makes the next start
    // generate the key silently, so the file is left as it is.
    let previous = match read {
        Ok(previous) => previous,
        Err(err) => {
            eprintln!("{err}");
            eprintln!(
                "The published identity was not changed, so it still names the old {role} key. Correct the problem above, then run `bep` to publish the new key."
            );
            return ExitCode::FAILURE;
        }
    };
    // BEP-005: only a new root key starts a known validity. A new sealing or
    // signing key leaves the root's end as the previous identity gave it.
    let root_made_at = if role == Role::Root {
        match unix_now() {
            Ok(now) => Some(now),
            Err(err) => {
                // The store already holds the new root key. A later `bep`
                // start publishes no validity end for a root it did not
                // make, so only a new replacement gives the root its end.
                eprintln!("{err}");
                eprintln!(
                    "The published identity was not changed, so it still names the old root key. Set the system clock, then run `bep --replace-key root` again."
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };
    let identity = Identity::after_replacement(store, role, &key, previous.as_ref())
        .with_root_validity(previous.as_ref(), root_made_at);
    // BEP-072: a new root key gets a new root certificate. Another role
    // keeps the certificate the identity already carries.
    let mut issued = true;
    let identity = if role == Role::Root {
        match identity
            .clone()
            .issuing_root(&key, registered_union(rules), SystemTime::now())
        {
            Ok((identity, root)) => {
                log_root(&root);
                identity
            }
            Err(err) => {
                // The public key is still published, so a mint never seals
                // to the deleted key. A later start issues the certificate.
                eprintln!("The new root key did not issue a root certificate: {err}.");
                issued = false;
                identity
            }
        }
    } else {
        identity
    };
    match identity.publish(path) {
        Ok(()) if !issued => {
            tracing::info!(path = %path.display(), "published the proxy identity with no root certificate");
            println!("Published the new public key to {}.", path.display());
            eprintln!(
                "The published identity has no root certificate, so boxes with a GitHub grant cannot be created. Correct the problem above, then run `bep` to issue the certificate."
            );
            ExitCode::FAILURE
        }
        Ok(()) => {
            tracing::info!(path = %path.display(), "published the proxy identity");
            println!("Published the new public key to {}.", path.display());
            // BEP-060: an old key that still exists is not a finished
            // replacement, so a script does not read it as one.
            if old_kept.is_some() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("{err}");
            eprintln!(
                "The published identity still names the old {role} key. Correct the problem above, then run `bep` to publish the new key."
            );
            ExitCode::FAILURE
        }
    }
}

/// A proxy start: reads the published identity, loads the keys, issues the
/// root certificate, and publishes the certificate and the keys' public
/// halves again. Gives the loaded keys and the root certificate.
fn start<S: KeyStore>(
    store: &S,
    path: &Path,
    rules: &[StoreRule],
) -> Result<(ProxyKeys<S::Key>, RootCertificate), String>
where
    S::Key: CaKey,
{
    // BEP-060: a role the identity names had a key before, so the start
    // refuses when the store lost it. With no file, `keys::load` still
    // refuses a lost key when the store holds a key for another role.
    let previous = match Identity::read(path) {
        Ok(identity) => Some(identity),
        Err(PublishError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.to_string()),
    };

    // BEP-005: the store keeps no creation time. A root key that the store
    // does not hold before `keys::load` is one this start generates, so its
    // validity starts now. A root key loaded from the store has an unknown
    // age, and its end rides the identity while the root key stays the same.
    let root_absent = matches!(store.find(Role::Root), Ok(None));
    // The clock is read before `keys::load`, so a clock fault stops the
    // start before it generates a root key with no known validity.
    let root_made_at = if root_absent { Some(unix_now()?) } else { None };
    let loaded = keys::load_with(store, |role| {
        previous
            .as_ref()
            .map_or(keys::PublishedKid::Absent, |identity| {
                published_kid(identity, role).0
            })
    })
    .map_err(|err| err.to_string())?;
    // BEP-013, BEP-072: each start issues the root from the held root key,
    // so a changed set of registered names reaches the next box created.
    let (identity, root) = Identity::of(&loaded)
        .with_root_validity(previous.as_ref(), root_made_at)
        .issuing_root(&loaded.root, registered_union(rules), SystemTime::now())
        .map_err(root_refusal)?;
    log_root(&root);
    identity.publish(path).map_err(|err| err.to_string())?;
    tracing::info!(path = %path.display(), "published the proxy identity");
    Ok((loaded, root))
}

/// The names the root permits: the configured modules' hosts and the hosts
/// the client's store `rules` register, less the deny set (BEP-013).
fn registered_union(rules: &[StoreRule]) -> Union {
    Union::new(
        &[GITHUB],
        rules.iter().flat_map(|rule| rule.authorities.iter()),
    )
}

/// The authorities the proxy carries requests to: the configured modules'
/// host sets and the `host:port` authorities the client's store `rules`
/// register (BEP-032). A store authority whose host the root does not
/// permit is left out, so the deny set is never admitted.
#[cfg(test)]
fn admission(rules: &[StoreRule]) -> Admission {
    Admission::new(
        &[GITHUB],
        store_authorities(rules, &registered_union(rules)),
    )
}

/// The `host:port` authorities that the store `rules` register, less each
/// one whose host `union` does not permit.
fn store_authorities(rules: &[StoreRule], union: &Union) -> Vec<(String, u16)> {
    rules
        .iter()
        .flat_map(|rule| rule.authorities.iter())
        .filter_map(|written| store_handle::parse_authority(written))
        .filter(|authority| union.contains(&authority.host))
        .map(|authority| (authority.host, authority.port))
        .collect()
}

/// The rules that the published root was issued under, and the admitted
/// store authorities.
struct Admitted {
    /// The rules of the last re-issue and publish that succeeded. A failed
    /// one leaves them, so the next CONNECT tries again.
    rules: Vec<StoreRule>,
    authorities: Vec<(String, u16)>,
    /// The CA holds a root that the identity file does not have yet.
    unpublished: bool,
    /// The rules of the last re-issue or publish that failed, and when the
    /// next try for those same rules is due. Until then a CONNECT gives
    /// the admitted set and does not read the file or log again.
    failed: Option<(Vec<StoreRule>, Instant)>,
}

/// How long `bep serve` waits to re-issue or publish the root again after
/// a try failed, while the rules stay the same.
const REISSUE_RETRY: Duration = Duration::from_secs(60);

/// The store authorities that `bep serve` admits at each CONNECT. When the
/// client's rules change, the root is issued again under the same key and
/// subject with the new names, the published identity gets that root, and
/// the admitted set follows. A rule that adds an upstream is admitted
/// without a restart (#2618, BEP-032).
struct StoreAdmission<K: 'static> {
    rules: Arc<ClientRules>,
    ca: Arc<Mutex<Ca<'static, K>>>,
    /// The `kid` of the root key that the CA holds. A root is published
    /// only to an identity file that names this key.
    root_kid: String,
    /// The published identity file, which gets each new root.
    identity: PathBuf,
    admitted: Mutex<Admitted>,
}

impl<K: CaKey + Send + Sync + 'static> StoreAdmission<K> {
    /// The source over `rules`, which starts with the `held` rules that the
    /// root of `ca` was issued under. `root_kid` names the root key of `ca`.
    fn new(
        rules: Arc<ClientRules>,
        ca: Arc<Mutex<Ca<'static, K>>>,
        root_kid: String,
        identity: PathBuf,
        held: Vec<StoreRule>,
    ) -> Self {
        let union = ca
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .union()
            .clone();
        let authorities = store_authorities(&held, &union);
        Self {
            rules,
            ca,
            root_kid,
            identity,
            admitted: Mutex::new(Admitted {
                rules: held,
                authorities,
                unpublished: false,
                failed: None,
            }),
        }
    }

    /// Issues the root again for `rules` when their names changed, and
    /// publishes it, or publishes a root that an earlier call did not.
    /// Gives the names the root in use permits, and whether the re-issue
    /// and the publish succeeded, or why not. On an error the root in use
    /// stays, and the caller tries again at the next CONNECT.
    fn reissue(&self, rules: &[StoreRule], unpublished: &mut bool) -> (Union, Result<(), String>) {
        let mut ca = self.ca.lock().unwrap_or_else(PoisonError::into_inner);
        let issued = match ca.reissue_root(registered_union(rules), SystemTime::now()) {
            Ok(issued) => issued,
            Err(err) => {
                tracing::error!(
                    error = %err,
                    "did not re-issue the root for the changed secret-store rules; the old names stay admitted"
                );
                let reason = format!("the root certificate was not re-issued: {err}");
                return (ca.union().clone(), Err(reason));
            }
        };
        if issued || *unpublished {
            *unpublished = true;
            if let Err(err) = self.publish(ca.root()) {
                tracing::error!(
                    path = %self.identity.display(),
                    error = %err,
                    "did not publish the re-issued root; boxes created now get the old root"
                );
                let reason = format!(
                    "the root certificate was not written to {}: {err}",
                    self.identity.display()
                );
                return (ca.union().clone(), Err(reason));
            }
            *unpublished = false;
        }
        (ca.union().clone(), Ok(()))
    }

    /// Re-issues and publishes the root for `rules`, and moves the admitted
    /// set to the names the root in use permits. A failure keeps the retry
    /// delay for the same rules. Gives the admitted authorities, and
    /// whether the re-issue and the publish succeeded, or why not.
    fn update(
        &self,
        admitted: &mut Admitted,
        rules: Vec<StoreRule>,
    ) -> (Vec<(String, u16)>, Result<(), String>) {
        let (union, done) = self.reissue(&rules, &mut admitted.unpublished);
        let authorities = store_authorities(&rules, &union);
        if authorities != admitted.authorities {
            tracing::info!(
                before = ?admitted.authorities,
                after = ?authorities,
                identity = %self.identity.display(),
                "admits the changed secret-store upstreams with no restart"
            );
        }
        admitted.authorities.clone_from(&authorities);
        if done.is_ok() {
            admitted.rules = rules;
            admitted.failed = None;
        } else {
            tracing::info!(
                retry_secs = REISSUE_RETRY.as_secs(),
                "re-issues or publishes the root again after the retry delay, or when the rules change"
            );
            admitted.failed = Some((rules, Instant::now() + REISSUE_RETRY));
        }
        (authorities, done)
    }

    /// Writes `root` to the identity file when the file names the root key
    /// that the CA holds. A file whose root key was replaced while
    /// `bep serve` runs is left as it is.
    fn publish(&self, root: &[u8]) -> Result<(), String> {
        let identity = Identity::read(&self.identity).map_err(|err| err.to_string())?;
        let kid = identity
            .key(Role::Root)
            .map_err(|err| err.to_string())?
            .kid();
        if kid != self.root_kid {
            return Err(format!(
                "the file names root key {kid}, and bep serve holds root key {}",
                self.root_kid
            ));
        }
        identity
            .with_root_certificate(root)
            .publish(&self.identity)
            .map_err(|err| err.to_string())
    }
}

impl<K: CaKey + Send + Sync + 'static> StoreAuthorities for StoreAdmission<K> {
    fn authorities(&self) -> Vec<(String, u16)> {
        let rules = self.rules.current();
        let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
        if admitted.rules == rules && !admitted.unpublished {
            return admitted.authorities.clone();
        }
        if let Some((failed, due)) = &admitted.failed
            && *failed == rules
            && Instant::now() < *due
        {
            return admitted.authorities.clone();
        }
        self.update(&mut admitted, rules).0
    }
}

/// A store registration change that the control socket reports: `min
/// secret set` asks after it writes a rule. The root is re-issued and
/// published at once, not at the next CONNECT, so the next box created
/// reads a root that permits the new upstream (#2746, BEP-013). The CONNECT
/// path stays the fallback for a rule file edited by hand.
impl<K: CaKey + Send + Sync + 'static> bep::control::RecertifyRoot for StoreAdmission<K> {
    fn recertify_root(&self) -> Result<(), String> {
        let rules = self.rules.current();
        let mut admitted = self.admitted.lock().unwrap_or_else(PoisonError::into_inner);
        if admitted.rules == rules && !admitted.unpublished {
            tracing::debug!(
                store_rules = rules.len(),
                "the published root already permits the secret-store rules"
            );
            return Ok(());
        }
        let store_rules = rules.len();
        let (_, done) = self.update(&mut admitted, rules);
        tracing::info!(
            store_rules,
            published = done.is_ok(),
            identity = %self.identity.display(),
            "re-certified the root for a secret-store registration change"
        );
        done
    }
}

/// The client's `[secret-store-rules]` that `bep` holds: the rules of the
/// user-level `config.toml` that `min secret set` writes, merged over the
/// organization's `/etc/minimal/config.toml` as `min` merges them, less
/// each rule the deny set refuses (BEP-034). With no config dir (no
/// absolute `XDG_CONFIG_HOME` and no home directory) there are none.
///
/// The redeemer asks the source at each request, and the source re-reads
/// the files when one changes, so an edited rule decides the next
/// redemption (BEP-032). One limit holds. `bep` reads the default config
/// dir only, because `minvmd` starts `bep serve` and does not know a
/// `min --config-dir` override, so rules written under an override are not
/// read. `min` refuses to mint a store handle under such a rule unless this
/// dir holds the same rule, and the refusal names both dirs. The root's
/// names and the admitted CONNECT set follow the rules at each
/// CONNECT ([`StoreAdmission`]). The start log line names the file.
fn client_store_rules() -> ClientRules {
    let paths = client_config_path().map(|user| {
        (
            user,
            PathBuf::from(client_config::config::ORGANIZATION_CONFIG_PATH),
        )
    });
    if paths.is_none() {
        tracing::warn!(
            "found no XDG_CONFIG_HOME and no home directory, so bep holds no secret-store rules"
        );
    }
    ClientRules::new(paths)
}

/// The user-level `config.toml` in the default config dir, or `None` when
/// neither an absolute `XDG_CONFIG_HOME` nor a home directory names it.
fn client_config_path() -> Option<PathBuf> {
    // `paths` takes an absolute `XDG_CONFIG_HOME` first, and stops the
    // process when it then finds no home directory. Check the same order.
    let xdg = std::env::var_os("XDG_CONFIG_HOME").is_some_and(|dir| Path::new(&dir).is_absolute());
    if !xdg {
        std::env::home_dir()?;
    }
    Some(paths::minimal_config_dir_with_override(None).join("config.toml"))
}

/// What identifies one version of a file without a read of it, or `None`
/// when it does not stat.
type Stamp = Option<FileStamp>;

/// The stat of one file version: its modification time and its length,
/// and on unix the inode change time, the inode and the device. An edit
/// that keeps the length and the modification time (`cp -p`, `touch -r`,
/// `rsync -t`, a package install) still sets the change time, and a file
/// replaced by a rename gets a new inode.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
    /// The inode change time, `None` off unix or when it does not convert.
    changed: Option<SystemTime>,
    /// The device and the inode, `None` off unix.
    inode: Option<(u64, u64)>,
}

impl FileStamp {
    /// The later of the modification time and the change time, or `None`
    /// with no modification time.
    fn latest(&self) -> Option<SystemTime> {
        let modified = self.modified?;
        Some(
            self.changed
                .map_or(modified, |changed| modified.max(changed)),
        )
    }
}

fn stamp(path: &Path) -> Stamp {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    let (changed, inode) = {
        use std::os::unix::fs::MetadataExt;
        let changed = u64::try_from(meta.ctime())
            .ok()
            .zip(u32::try_from(meta.ctime_nsec()).ok())
            .and_then(|(secs, nanos)| {
                SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
            });
        (changed, Some((meta.dev(), meta.ino())))
    };
    #[cfg(not(unix))]
    let (changed, inode) = (None, None);
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
        changed,
        inode,
    })
}

/// How close to a read a file change can be and still hide from a stat.
/// An edit that keeps the length inside one timestamp tick keeps the stamp,
/// and the coarsest common tick (FAT) is two seconds.
const RACY: Duration = Duration::from_secs(2);

/// Whether a file with `stamp` is older than the read at `read_at` by more
/// than one tick, so a stamp that did not change means content that did
/// not change. The later of the modification time and the change time
/// decides. A file with no modification time is never settled.
fn settled(stamp: &Stamp, read_at: SystemTime) -> bool {
    match stamp {
        None => true,
        Some(file) => file
            .latest()
            .and_then(|latest| latest.checked_add(RACY))
            .is_some_and(|edge| edge < read_at),
    }
}

/// The rules of the last read, with the stamps of the two files before it
/// and the time it started.
struct Read {
    stamps: [Stamp; 2],
    read_at: SystemTime,
    rules: Vec<StoreRule>,
}

/// The source of the client's store rules that `bep serve` owns. It holds
/// the rules of the user and the organization file. Each request stats the
/// two files, and reads them again only when a stamp changed, or when a
/// file changed so near the last read that a same-tick edit can hide.
struct ClientRules {
    /// The user file and the organization file, or `None` with no home
    /// directory.
    paths: Option<(PathBuf, PathBuf)>,
    /// The last read, or `None` before the first.
    cache: Mutex<Option<Read>>,
}

impl ClientRules {
    fn new(paths: Option<(PathBuf, PathBuf)>) -> Self {
        Self {
            paths,
            cache: Mutex::new(None),
        }
    }

    /// The current rules: read again when a file changed since the last read.
    fn current(&self) -> Vec<StoreRule> {
        let Some((user, organization)) = &self.paths else {
            return Vec::new();
        };
        let stamps = [stamp(user), stamp(organization)];
        let changed = {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            match &*cache {
                Some(last)
                    if last.stamps == stamps && stamps.iter().all(|s| settled(s, last.read_at)) =>
                {
                    return last.rules.clone();
                }
                Some(last) => last.stamps != stamps,
                None => false,
            }
        };
        // The files are read outside the lock, so one slow read does not
        // hold up the other redemptions.
        let read_at = SystemTime::now();
        let rules = store_rules_in(user, organization);
        if changed {
            tracing::info!(
                store_rules = rules.len(),
                "read the secret-store rules again after the client configuration changed"
            );
        }
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.as_ref().is_none_or(|last| last.read_at <= read_at) {
            *cache = Some(Read {
                stamps,
                read_at,
                rules: rules.clone(),
            });
        }
        rules
    }
}

impl Rules for ClientRules {
    fn rule(&self, store: &str, id: &str) -> Option<StoreRule> {
        self.current().rule(store, id)
    }
}

/// The store rules of the client configuration at `user` merged over the
/// organization configuration at `organization`, checked as `min` checks
/// them (BEP-034), through the one merge `min` mints under. A missing file
/// holds none. A file that exists and does not read or parse gives no rules
/// at all, as `min` refuses to mint on it, and an error line names it. Each
/// refused rule gets a warning line that names it.
fn store_rules_in(user: &Path, organization: &Path) -> Vec<StoreRule> {
    let module_hosts: Vec<&str> = GITHUB
        .hosts
        .iter()
        .map(|authority| authority.host)
        .collect();
    let deny = StoreDenySet {
        module_hosts: &module_hosts,
        infrastructure: bep::ca::DENY_SET,
        sign_in_items: &[signin::SERVICE, signin::META_SERVICE],
    };
    let read = match client_config::config::read_client_store_rules(user, organization, deny) {
        Ok(read) => read,
        Err(err) => {
            tracing::error!(
                file = %user.display(),
                error = %err,
                "did not read the client configuration, so bep holds no secret-store rules"
            );
            return Vec::new();
        }
    };
    if let Some(err) = &read.organization_error {
        tracing::error!(
            file = %organization.display(),
            error = %err,
            "did not read the organization configuration, so bep holds no secret-store rules"
        );
        return Vec::new();
    }
    for refusal in &read.refused {
        tracing::warn!(rule = %refusal.rule, file = refusal.file, "{refusal}");
    }
    read.rules
        .into_iter()
        .filter_map(|(id, rule)| StoreRule::from_config(&id, &rule))
        .collect()
}

/// The one start line for the root certificate. It names the certificate's
/// fingerprint and the count of its permitted names, never a key.
fn log_root(root: &RootCertificate) {
    tracing::info!(
        fingerprint = %certificate_fingerprint(root.der()),
        permitted_names = root.union().names().count(),
        "issued the root CA certificate"
    );
}

/// What `bep --rotate-signing` prints when the rotation is done. It names
/// the signing certificate the rotation replaced and the one now in use. The
/// earlier task text fixes the last sentence (BEP-061).
fn rotated_signing(old_fingerprint: &str, new_fingerprint: &str) -> String {
    format!(
        "Signing certificate rotated from {old_fingerprint} to {new_fingerprint}. \
         Running boxes keep working; nothing inside them changes."
    )
}

/// How long `bep --rotate-signing` waits for the serving proxy to answer.
/// The rotation signs through the keychain, which can wait for a prompt.
const ROTATE_TIMEOUT: Duration = Duration::from_secs(60);

/// The control socket of `bep serve` when `--control` names none.
fn default_control() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".minimal/bep/control.sock"))
}

/// `bep --rotate-signing`: asks the `bep serve` on the control socket
/// `control` to rotate its signing CA, and waits up to `timeout` for the
/// answer. Gives the line to print, which names the old and the new
/// fingerprint (BEP-061).
fn request_rotation(control: &Path, timeout: Duration) -> Result<String, String> {
    use std::io::BufRead as _;
    let socket = control.display();
    let mut stream = match std::os::unix::net::UnixStream::connect(control) {
        Ok(stream) => stream,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(format!(
                "The signing certificate was not rotated, because no `bep serve` listens on {socket}. \
                 Give the control socket of the running `bep serve` with `bep --rotate-signing --control <PATH>`. \
                 Each `bep serve` issues a new signing certificate when it starts."
            ));
        }
        Err(err) => {
            return Err(format!(
                "The signing certificate was not rotated, because bep did not connect to {socket}: {err}."
            ));
        }
    };
    let mut request =
        serde_json::to_vec(&RotationRequest::RotateSigning).map_err(|err| err.to_string())?;
    request.push(b'\n');
    let sent = stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .and_then(|()| stream.write_all(&request));
    if let Err(err) = sent {
        return Err(format!(
            "The signing certificate was not rotated, because bep did not send the request to {socket}: {err}."
        ));
    }
    let mut line = String::new();
    match io::BufReader::new(&stream).read_line(&mut line) {
        Ok(0) => {
            return Err(format!(
                "The signing certificate was not rotated: `bep serve` on {socket} closed the connection with no answer. \
                 `bep serve` closes a connection from another user, and its log says why."
            ));
        }
        Ok(_) => {}
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) =>
        {
            return Err(format!(
                "`bep serve` on {socket} did not answer within {} seconds. \
                 The signing certificate can still rotate. The log of `bep serve` says if it did.",
                timeout.as_secs()
            ));
        }
        Err(err) => {
            return Err(format!(
                "bep did not read the answer of `bep serve` on {socket}: {err}. \
                 The log of `bep serve` says if the signing certificate rotated."
            ));
        }
    }
    let reply: RotationReply = serde_json::from_str(&line).map_err(|err| {
        format!(
            "bep did not understand the answer of `bep serve` on {socket}: {err}. \
             The log of `bep serve` says if the signing certificate rotated."
        )
    })?;
    match reply {
        RotationReply {
            ok: true,
            old_fingerprint: Some(old),
            new_fingerprint: Some(new),
            ..
        } => Ok(rotated_signing(&old, &new)),
        RotationReply {
            ok: false,
            error: Some(error),
            ..
        } => Err(format!("The signing certificate was not rotated: {error}.")),
        _ => Err(format!(
            "bep did not understand the answer of `bep serve` on {socket}. \
             The log of `bep serve` says if the signing certificate rotated."
        )),
    }
}

/// How long before the signing CA expires `bep serve` renews it.
const RENEW_BEFORE_EXPIRY: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The longest `bep serve` sleeps before it checks the signing CA expiry
/// again.
const RENEW_CHECK: Duration = Duration::from_secs(60 * 60);

/// How long `bep serve` waits to try again after a renewal fails.
const RENEW_RETRY: Duration = Duration::from_secs(60 * 60);

/// How long to wait at `now` before the signing CA that ends at `expiry` is
/// due for renewal. Zero when it is due now.
fn renewal_wait(expiry: SystemTime, now: SystemTime) -> Duration {
    expiry
        .checked_sub(RENEW_BEFORE_EXPIRY)
        .and_then(|due| due.duration_since(now).ok())
        .unwrap_or(Duration::ZERO)
}

/// Renews the signing CA of a serving proxy before each expiry, so the
/// proxy keeps signing leaves past one signing CA validity. The root does
/// not change, so running boxes see no change (BEP-061). `Ca::renew_signing`
/// logs the old and the new fingerprint.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn keep_signing_renewed<K: CaKey + Send + Sync + 'static>(ca: Arc<Mutex<Ca<'static, K>>>) {
    let expiry_of = |ca: &Mutex<Ca<'static, K>>| {
        ca.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .signing_expiry()
    };
    std::thread::spawn(move || {
        loop {
            let expiry = expiry_of(&ca);
            // Sleep in short steps and read the clock again after each. A
            // sleep does not count the time a machine is suspended, and a
            // rotation on request moves the expiry.
            let wait = renewal_wait(expiry, SystemTime::now());
            if !wait.is_zero() {
                std::thread::sleep(wait.min(RENEW_CHECK));
                continue;
            }
            let renewed = ca
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .renew_signing(SystemTime::now());
            match renewed {
                Ok(()) if expiry_of(&ca) > expiry => {}
                Ok(()) => {
                    // The signing CA never outlives the root, so a renewal
                    // near the root's end gains nothing. Stop here.
                    tracing::warn!(
                        root_expiry = ?expiry_of(&ca),
                        "the signing CA ends with the root CA; run `bep --replace-key root` before then"
                    );
                    return;
                }
                Err(CaError::RootExpired(at)) => {
                    tracing::error!(%at, "the signing CA did not renew: the root CA expired; run `bep --replace-key root`");
                    return;
                }
                Err(err) => {
                    tracing::warn!(error = %err, retry_secs = RENEW_RETRY.as_secs(), "the signing CA did not renew");
                    std::thread::sleep(RENEW_RETRY);
                }
            }
        }
    });
}

/// What a start says when the root key did not issue the root certificate.
fn root_refusal(err: CaError) -> String {
    match err {
        // BEP-060: a refused key gets the replacement command, in the same
        // words as a key refused at load.
        CaError::Key(KeyError::Refused { role, .. }) => keys::StartError::Unusable {
            refused: vec![role],
            missing: Vec::new(),
        }
        .to_string(),
        CaError::Key(err @ KeyError::Store { .. }) => format!(
            "The proxy did not start: the keychain did not sign the root certificate with the root key: {err}. \
             If the keychain is locked, unlock it and run `bep` again. \
             If it stays refused, run `bep --replace-key root` to make a new root key. Boxes created before then must be re-created."
        ),
        CaError::RootExpired(at) => format!(
            "The proxy did not start: the root CA expired at {at}. \
             Run `bep --replace-key root` to make a new root key. Boxes created before then must be re-created."
        ),
        other => format!("The proxy did not start: {other}."),
    }
}

/// The time now, in seconds since the Unix epoch. A clock that reads
/// before 1970 is an error, so the root's validity end never starts at 0.
fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|since| since.as_secs())
        .map_err(|_| {
            "This machine's clock reads a time before 1970, so the root key's validity cannot start. Set the system clock to the correct time.".to_owned()
        })
}

/// What `bep serve` shares between the control socket and the proxy: the
/// registered client keys, the registered boxes, and the redeemer that
/// reads both.
struct Wiring {
    clients: Registry,
    boxes: BoxRegistry,
    revocations: Revocations,
    redeemer: Arc<dyn Redeemer>,
}

/// The redeemer over the proxy key `sealing` and the sign-in item in
/// `keychain`, and the registries it reads. The Box Host a sealed value and
/// its handle name is this proxy's sealing key fingerprint, which the
/// published identity carries. `restored` is the box ids that the
/// revocations recorded before this start name. `rules` is the source of
/// the client's `[secret-store-rules]`, which the redeemer asks at each
/// request to decide a store member (BEP-032).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn wire<K, C>(
    sealing: K,
    keychain: C,
    endpoint: Arc<dyn TokenEndpoint>,
    restored: Vec<String>,
    rules: StoreRules,
) -> Wiring
where
    K: HeldKey + Send + Sync + 'static,
    C: Keychain + Send + Sync + 'static,
{
    let node = sealing.public().kid();
    let clients = Registry::default();
    // `min` sends `register_box` when it creates a box with a GitHub grant
    // (`crates/minimal/src/cmd/boxes/create.rs`). `minvmd` sends
    // `revoke_box` and then `forget_box` when a live box is destroyed
    // (`crates/minvmd/src/box_registry.rs`). The control socket keeps each
    // registration, and a start holds the kept ones until `minvmd`'s
    // `live_boxes` list names their boxes (#4077).
    let boxes = BoxRegistry::default();
    // The revocations `revoke_box` records over the control socket, which
    // the redeemer reads at each request (BEP-043, BEP-071). The set starts
    // with the revocations restored from every retained audit segment
    // (BEP-068).
    let revocations: Revocations = Arc::new(std::sync::RwLock::new(restored));
    let redeemer = Arc::new(
        BoxRedeemer::new(
            sealing,
            node,
            GITHUB,
            Arc::clone(&clients),
            Arc::clone(&boxes),
            keychain,
        )
        .with_revocations(Arc::clone(&revocations))
        // BEP-032: a store member is judged against the client's rules.
        .with_rules(rules)
        // BEP-069: an expiring sign-in renews here, at the proxy.
        .with_token_endpoint(endpoint),
    );
    Wiring {
        clients,
        boxes,
        revocations,
        redeemer,
    }
}

impl Wiring {
    /// `proxy`, with this redeemer as its per-request decision.
    fn install(&self, proxy: Proxy, control: &Path) -> Proxy {
        tracing::info!(
            registry = %control.display(),
            "installed the redemption decision; boxes register their declared egress on the control socket"
        );
        proxy.with_redeemer(Arc::clone(&self.redeemer))
    }

    /// The control socket at `path`, which registers into this wiring and
    /// appends its mint and revocation records to `audit`, the log the
    /// proxy's decisions go to (BEP-067). It answers `read_audit` from the
    /// log's directory `audit_dir`, so `min box audit` reads the records
    /// over the socket and opens no log file (BEP-042).
    /// The registry keeps at most the keys that `bound` admits.
    fn control(
        &self,
        path: &Path,
        audit: Arc<dyn AuditWriter>,
        audit_dir: &Path,
        bound: KeyBound,
    ) -> io::Result<Control> {
        Ok(Control::bind_with_key_bound(
            path,
            Arc::clone(&self.clients),
            Arc::clone(&self.boxes),
            bound,
        )?
        .with_revocations(Arc::clone(&self.revocations))
        .with_audit(audit)
        .with_audit_dir(audit_dir))
    }
}

/// Refuses the start when the audit log holds a complete line that does not
/// parse. That line can be a revocation, and a start without it redeems a
/// value for a destroyed box (BEP-068). The partial last line of a torn
/// write is cut when the log opens, so it is not counted here. The refusal
/// names `--quarantine-unreadable`, which moves those segments aside
/// (BEP-068), in place of a hand edit of the log.
fn refuse_unreadable(restored: &revoke::Restored, dir: &Path) -> Result<(), String> {
    if restored.skipped == 0 {
        return Ok(());
    }
    tracing::error!(
        skipped = restored.skipped,
        segments = ?restored.unreadable,
        "refused the start: audit log lines did not parse, and one can be a revocation"
    );
    let segments: Vec<String> = restored
        .unreadable
        .iter()
        .map(|path| format!("  {}", path.display()))
        .collect();
    let lines = if restored.skipped == 1 {
        "1 line".to_owned()
    } else {
        format!("{} lines", restored.skipped)
    };
    let these = if restored.unreadable.len() == 1 {
        "that segment"
    } else {
        "those segments"
    };
    Err(format!(
        "{}\nThe audit log has {lines} that bep cannot read, in:\n{}\n\
         A line that bep cannot read can record a destroyed box. \
         Without it, bep cannot keep refusing that box.\n\
         To move {these} into {} and start, run `bep serve` again with `--quarantine-unreadable`.\n\
         bep then records again the revocations it can read there. \
         A destroyed box that only an unreadable line records is no longer refused.",
        bep::UNREADABLE_AUDIT_LOG_REFUSAL,
        segments.join("\n"),
        dir.join(audit::QUARANTINE_DIR).display()
    ))
}

/// Opens the audit log in `dir` and reads the revocations it records, for
/// `bep serve`. With `quarantine`, the segments that hold an unreadable
/// line move aside first, and the log is read again. Without it, such a
/// line refuses the start.
fn start_audit_log(dir: &Path, quarantine: bool) -> Result<(AuditLog, revoke::Restored), String> {
    // Locked first, so no other writer rotates the segments under the read.
    let mut log = open_audit_log(dir)?;
    let read = |dir: &Path| {
        revoke::restore(dir)
            .map_err(|err| format!("bep did not read the audit log in {}: {err}", dir.display()))
    };
    // BEP-068: the log rotates its segments, and the revocations in every
    // retained segment are in force again from this start.
    let mut restored = read(dir)?;
    if quarantine && restored.skipped > 0 {
        log.quarantine_unreadable().map_err(|err| {
            format!(
                "bep did not move the audit log segments it cannot read into {}: {err}",
                dir.join(audit::QUARANTINE_DIR).display()
            )
        })?;
        restored = read(dir)?;
    }
    tracing::info!(
        count = restored.box_ids.len(),
        box_ids = ?restored.box_ids,
        audit = %dir.display(),
        "restored the revocations recorded in the audit log"
    );
    refuse_unreadable(&restored, dir)?;
    Ok((log, restored))
}

/// The environment variable that sets the size bound of an audit segment,
/// in bytes. It is a test surface: the end-to-end suite sets it so the log
/// rotates after a few requests. Only `bep serve` reads it, and only in a
/// debug build. A release build ignores it, so a stray value cannot make
/// the log rotate fast and prune its history.
const AUDIT_SEGMENT_BYTES_ENV: &str = "BEP_AUDIT_SEGMENT_BYTES";

/// The segment bound that `value` of [`AUDIT_SEGMENT_BYTES_ENV`] sets: a
/// positive integer, else [`audit::SEGMENT_BYTES`]. An unset, empty, zero
/// or unparsable value keeps the default.
fn audit_segment_bound(value: Option<&std::ffi::OsStr>) -> u64 {
    audit_segment_override(value).unwrap_or(audit::SEGMENT_BYTES)
}

/// The positive integer that `value` of [`AUDIT_SEGMENT_BYTES_ENV`] holds,
/// or `None` when it is unset, empty, zero or unparsable.
fn audit_segment_override(value: Option<&std::ffi::OsStr>) -> Option<u64> {
    value
        .and_then(|value| value.to_str())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|bound| *bound > 0)
}

/// The rotation bounds of the audit log that `bep serve` writes. In a
/// debug build, the segment bound follows [`AUDIT_SEGMENT_BYTES_ENV`] when
/// it is set. A release build always keeps [`audit::SEGMENT_BYTES`].
fn audit_rotation() -> audit::Rotation {
    audit_rotation_for(
        std::env::var_os(AUDIT_SEGMENT_BYTES_ENV),
        cfg!(debug_assertions),
    )
}

/// [`audit_rotation`] for the value `set` of [`AUDIT_SEGMENT_BYTES_ENV`],
/// in a debug build when `debug` is true and a release build when false.
fn audit_rotation_for(set: Option<std::ffi::OsString>, debug: bool) -> audit::Rotation {
    if !debug && set.is_some() {
        tracing::warn!(
            variable = AUDIT_SEGMENT_BYTES_ENV,
            bound = audit::SEGMENT_BYTES,
            "ignored the audit segment test override: this is a release build"
        );
    }
    let value = set.filter(|_| debug);
    let bound = audit_segment_bound(value.as_deref());
    match (value.is_some(), audit_segment_override(value.as_deref())) {
        (true, Some(_)) => tracing::info!(
            bound,
            variable = AUDIT_SEGMENT_BYTES_ENV,
            default = audit::SEGMENT_BYTES,
            "audit segment bound set by the test override"
        ),
        (true, None) => tracing::warn!(
            variable = AUDIT_SEGMENT_BYTES_ENV,
            bound,
            "ignored the audit segment test override: the value is not a positive integer"
        ),
        (false, _) => {}
    }
    audit::Rotation {
        bound,
        ..audit::Rotation::default()
    }
}

/// Opens the audit log in `dir` for `bep serve`. The log holds the
/// directory, so a second `bep serve` on it is refused.
fn open_audit_log(dir: &Path) -> Result<AuditLog, String> {
    open_audit_log_with(dir, audit_rotation())
}

/// [`open_audit_log`] with the rotation bounds `rotation`.
fn open_audit_log_with(dir: &Path, rotation: audit::Rotation) -> Result<AuditLog, String> {
    AuditLog::open_dir(dir, rotation).map_err(|err| {
        if err.kind() == io::ErrorKind::WouldBlock {
            tracing::error!(audit = %dir.display(), error = %err, "refused the start: the audit log has another writer");
            format!(
                "bep did not start. Another `bep serve` writes the audit log in {}.\n\
                 Only one `bep serve` can write the audit log at a time.\n\
                 Stop the other `bep serve`, then run `bep serve` again.",
                dir.display()
            )
        } else {
            format!("bep did not open the audit log in {}: {err}", dir.display())
        }
    })
}

/// `bep serve`: the listener and the control socket, until one fails.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn serve<K: CaKey + Send + Sync + 'static>(
    args: &ServeArgs,
    keys: ProxyKeys<K>,
    root: RootCertificate,
    rules: Arc<ClientRules>,
    held: Vec<StoreRule>,
    identity: &Path,
) -> Result<(), String> {
    let token = read_token(io::stdin().lock())?;
    // Watched from here, so a supervisor that dies while the proxy starts
    // stops it as soon as it serves (#2501).
    let supervisor = if args.exit_on_stdin_close {
        Some(
            bep::supervisor::watch_until_closed(io::stdin())
                .map_err(|err| format!("bep did not watch its standard input: {err}"))?,
        )
    } else {
        None
    };
    let key_bound = args.key_bound();
    let control = args.control.clone().or_else(default_control).ok_or(
        "bep did not find your home directory. Give the socket with `bep serve --control <PATH>`.",
    )?;
    let dir = audit::default_dir()
        .ok_or("bep did not find your home directory, which holds the audit log.")?;
    let (log, restored) = start_audit_log(&dir, args.quarantine_unreadable)?;
    let segment = log.path().to_path_buf();
    let roots = proxy::native_roots()
        .map_err(|err| format!("bep did not load the host's root certificates: {err}."))?;
    // The file names where the rules came from: the default config dir
    // (see `client_store_rules`).
    let config = client_config_path().map(|path| path.display().to_string());
    tracing::info!(
        store_rules = held.len(),
        file = config.as_deref().unwrap_or("none"),
        "holds the secret-store rules of the client configuration"
    );
    let ProxyKeys {
        sealing,
        root: root_key,
        signing,
    } = keys;
    // The CA lives as long as the process, and it borrows its keys.
    let root_key: &'static K = Box::leak(Box::new(root_key));
    let signing: &'static K = Box::leak(Box::new(signing));
    // The published root is the anchor. The signing CA is issued under it.
    let ca = Ca::with_root(root_key, signing, root, SystemTime::now())
        .map_err(|err| format!("bep did not issue its signing CA: {err}."))?;
    let endpoint = GitHubTokenEndpoint::new(roots.clone())?;
    let ca = Arc::new(Mutex::new(ca));
    // The store rules' authorities join the admitted set, so a CONNECT to
    // an authority that no module and no rule admits is refused and audited
    // `off_module`. The set starts with the rules that `start` issued the
    // root under, and each CONNECT asks for the current rules, so a widened
    // rule re-issues the root and is admitted with no restart (#2618).
    // The same source takes `recertify_root` on the control socket, which
    // `min secret set` sends after it writes a rule (#2746).
    let store_admission = Arc::new(StoreAdmission::new(
        Arc::clone(&rules),
        Arc::clone(&ca),
        root_key.public().kid(),
        identity.to_path_buf(),
        held,
    ));
    let admitted = Admission::with_source(&[GITHUB], Arc::clone(&store_admission) as _);
    // One log, one writer: the proxy's decisions and the control socket's
    // mint and revocation records share the chain (BEP-067).
    let log: Arc<Mutex<AuditLog>> = Arc::new(Mutex::new(log));
    let proxy = Proxy::new(
        admitted,
        ca.clone(),
        roots,
        Arc::new(SystemResolver),
        log.clone(),
    )
    .map_err(|err| err.to_string())?;
    let wiring = wire(
        sealing,
        HostKeychain,
        Arc::new(endpoint),
        restored.box_ids,
        rules,
    );
    let proxy = Arc::new(wiring.install(proxy, &control));
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    runtime.block_on(async {
        keep_signing_renewed(Arc::clone(&ca));
        let listener = Listener::bind(&args.listener, token, Arc::new(PeerAttested))
            .map_err(|err| format!("bep did not listen on {}: {err}", args.listener.display()))?;
        // The redeemer reads the client keys and the boxes this socket
        // registers, at each request.
        // The same socket takes `bep --rotate-signing`, which rotates the
        // signing CA the proxy signs leaves with (BEP-061).
        let control_socket = wiring
            .control(&control, log, &dir, key_bound)
            .map_err(|err| format!("bep did not listen on {}: {err}", control.display()))?
            .with_rotation(ca)
            .with_recertification(store_admission);
        tracing::info!(
            listener = %args.listener.display(),
            control = %control.display(),
            audit = %segment.display(),
            "the proxy is serving"
        );
        tracing::info!(
            max_client_keys = key_bound.max_keys,
            idle = ?key_bound.idle,
            "the control socket keeps at most max_client_keys client keys"
        );
        let served = tokio::select! {
            served = listener.run(move |delivery, stream| {
                let proxy = Arc::clone(&proxy);
                async move { proxy.serve(delivery, stream).await }
            }) => served,
            served = control_socket.run() => served,
            closed = supervised(supervisor) => {
                match closed {
                    Ok(()) => tracing::info!("standard input closed, so the supervisor is gone; the proxy stops"),
                    Err(err) => tracing::warn!(%err, "standard input failed, so the supervisor is taken for gone; the proxy stops"),
                }
                Ok(())
            }
        };
        served.map_err(|err| format!("bep stopped serving: {err}"))
    })
}

/// Resolves when the supervisor's pipe closes, or never when `bep serve`
/// runs without `--exit-on-stdin-close`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
async fn supervised(
    watch: Option<tokio::sync::oneshot::Receiver<bep::supervisor::Closed>>,
) -> bep::supervisor::Closed {
    match watch {
        // A watch thread that ended without a word cannot see the pipe any
        // more, so it counts as closed.
        Some(watch) => watch.await.unwrap_or(Ok(())),
        None => std::future::pending().await,
    }
}

/// The client id of the Minimal-published GitHub App. `min auth login`
/// signs in under the same id.
const GITHUB_APP_CLIENT_ID: &str = "Iv23liv6KetAFJp4Eb5K";

/// The App's client secret, embedded at build time from the
/// `MINIMAL_GITHUB_APP_CLIENT_SECRET` variable, as `min` embeds its own
/// (`BUILT_IN_SECRET` in `crates/minimal/src/cmd/auth.rs`). A browser-flow
/// sign-in renews under it (Gatehouse §6.10). A build without it renews
/// only device-flow sign-ins.
const BUILT_IN_SECRET: Option<&str> = option_env!("MINIMAL_GITHUB_APP_CLIENT_SECRET");

/// The environment variable that overrides [`BUILT_IN_SECRET`] at run time.
/// No launcher sets it: the embedded secret is the default, and this is for
/// a build or a test that runs under another App secret.
const CLIENT_SECRET_ENV: &str = "MINIMAL_GITHUB_APP_CLIENT_SECRET";

/// How long one renewal has, in all, to look up GitHub, connect, send and
/// read the answer.
const TOKEN_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest answer the token endpoint reads.
const TOKEN_REPLY_MAX: usize = 64 * 1024;

/// GitHub's OAuth token endpoint, which renews a sign-in at the proxy from
/// its refresh token (BEP-069). A device-flow sign-in renews with the
/// client id alone. A browser-flow one also needs the client secret.
struct GitHubTokenEndpoint {
    host: &'static str,
    config: Arc<rustls::ClientConfig>,
    client_secret: Option<Zeroizing<String>>,
}

impl GitHubTokenEndpoint {
    /// The endpoint at `github.com`, trusting `roots`. The client secret is
    /// the one embedded at build time ([`BUILT_IN_SECRET`]). A non-empty
    /// [`CLIENT_SECRET_ENV`] at run time overrides it.
    ///
    /// # Errors
    ///
    /// When the TLS client is not built.
    fn new(roots: rustls::RootCertStore) -> Result<Self, String> {
        let run_time = std::env::var(CLIENT_SECRET_ENV).ok();
        let client_secret = client_secret(BUILT_IN_SECRET, run_time);
        if client_secret.is_none() {
            tracing::info!(
                env = CLIENT_SECRET_ENV,
                "this build embeds no GitHub App client secret and none was given; a browser-flow sign-in will not renew at the proxy"
            );
        }
        Self::with_secret(roots, client_secret)
    }

    /// The endpoint at `github.com`, trusting `roots`, with `client_secret`
    /// for a browser-flow sign-in.
    ///
    /// # Errors
    ///
    /// When the TLS client is not built.
    fn with_secret(
        roots: rustls::RootCertStore,
        client_secret: Option<Zeroizing<String>>,
    ) -> Result<Self, String> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("bep did not set up its connection to GitHub: {err}."))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            host: "github.com",
            config: Arc::new(config),
            client_secret,
        })
    }

    /// POST `body` to the token endpoint, and give the answer's status code
    /// and body.
    fn post(&self, body: &str) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        self.send(
            self.host,
            "POST /login/oauth/access_token HTTP/1.1\r\nAccept: application/json\r\nContent-Type: application/x-www-form-urlencoded",
            body,
        )
    }

    /// Send one request to `host`: `head` is its request line and headers
    /// but `Host`, `Content-Length`, `User-Agent` and `Connection`, and
    /// `body` its body. Give the answer's status code and body.
    fn send(
        &self,
        host: &'static str,
        head: &str,
        body: &str,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
        // One deadline for the whole exchange: the lookup, the connect, the
        // send and every read share TOKEN_TIMEOUT.
        let deadline = Instant::now() + TOKEN_TIMEOUT;
        let remaining = || {
            deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| format!("GitHub did not answer within {}s", TOKEN_TIMEOUT.as_secs()))
        };
        // The system lookup has no timeout of its own, so it runs on a thread
        // that the exchange stops waiting for at the deadline.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("bep-token-dns".into())
            .spawn(move || {
                let _ = tx.send((host, 443).to_socket_addrs().map(|mut a| a.next()));
            })
            .map_err(|e| format!("{} was not looked up: {e}", host))?;
        let addr = rx
            .recv_timeout(remaining()?)
            .map_err(|error| format!("{host} did not resolve in time: {error}"))?
            .map_err(|e| format!("{} did not resolve: {e}", host))?
            .ok_or_else(|| format!("{} did not resolve", host))?;
        let tcp = TcpStream::connect_timeout(&addr, remaining()?)
            .map_err(|e| format!("{} was not reached: {e}", host))?;
        // The TLS handshake reads during the send, so both timeouts are set.
        let left = remaining()?;
        tcp.set_read_timeout(Some(left))
            .and_then(|()| tcp.set_write_timeout(Some(left)))
            .map_err(|e| e.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| e.to_string())?
            .to_owned();
        let conn = rustls::ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let request = Zeroizing::new(format!(
            "{head}\r\nHost: {}\r\nContent-Length: {}\r\nUser-Agent: bep/{}\r\nConnection: close\r\n\r\n{body}",
            host,
            body.len(),
            env!("CARGO_PKG_VERSION"),
        ));
        tls.write_all(request.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|e| format!("the request was not sent: {e}"))?;
        let mut reply = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new([0u8; 4096]);
        loop {
            tls.sock
                .set_read_timeout(Some(remaining()?))
                .map_err(|e| e.to_string())?;
            match tls.read(&mut chunk[..]) {
                Ok(0) => break,
                Ok(n) => {
                    reply.extend_from_slice(&chunk[..n]);
                    if reply.len() > TOKEN_REPLY_MAX {
                        return Err("the answer is too large".into());
                    }
                }
                // A server that closes without a TLS close_notify ends the
                // answer here. `Connection: close` frames it.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !reply.is_empty() => break,
                Err(e) => return Err(format!("the answer was not read: {e}")),
            }
        }
        parse_reply(&reply)
    }
}

/// The status code and body of an HTTP/1.1 answer that `Connection: close`
/// frames.
fn parse_reply(reply: &[u8]) -> Result<(u16, Zeroizing<Vec<u8>>), String> {
    let end = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("the answer has no complete head")?;
    let head = std::str::from_utf8(&reply[..end]).map_err(|_| "the answer head is not text")?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("the answer has no status code")?;
    let chunked = head.lines().skip(1).any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().eq_ignore_ascii_case("chunked")
        })
    });
    let body = &reply[end + 4..];
    if !chunked {
        return Ok((status, Zeroizing::new(body.to_vec())));
    }
    let mut out = Zeroizing::new(Vec::new());
    let mut rest = body;
    loop {
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("a chunk has no size line")?;
        let size = std::str::from_utf8(&rest[..line_end])
            .ok()
            .and_then(|l| usize::from_str_radix(l.split(';').next()?.trim(), 16).ok())
            .ok_or("a chunk size does not parse")?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok((status, out));
        }
        let data = rest.get(..size).ok_or("a chunk is cut short")?;
        out.extend_from_slice(data);
        rest = rest.get(size + 2..).ok_or("a chunk is cut short")?;
    }
}

/// `value`, form-urlencoded.
fn form_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl TokenEndpoint for GitHubTokenEndpoint {
    fn refresh(&self, flow: signin::Flow, refresh_token: &str) -> Result<Refreshed, RefreshError> {
        let body = self.refresh_body(flow, refresh_token)?;
        self.exchange(&body)
    }

    fn narrow(&self, token: &str, narrowing: &Narrowing) -> Result<Narrowed, RefreshError> {
        let Some(secret) = &self.client_secret else {
            return Err(RefreshError::Failed(
                "a token is narrowed under the App's client secret, and this build has none".into(),
            ));
        };
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{GITHUB_APP_CLIENT_ID}:{}", secret.as_str()));
        let head = Zeroizing::new(format!(
            "POST /applications/{GITHUB_APP_CLIENT_ID}/token/scoped HTTP/1.1\r\nAuthorization: Basic {basic}\r\nAccept: application/vnd.github+json\r\nContent-Type: application/json"
        ));
        let body = Zeroizing::new(scoped_body(token, narrowing));
        let (status, reply) = self
            .send(GITHUB_API_HOST, &head, &body)
            .map_err(RefreshError::Failed)?;
        read_scoped_reply(status, &reply, narrowing)
    }
}

/// The host of GitHub's REST API, which narrows a token.
const GITHUB_API_HOST: &str = "api.github.com";

/// The JSON body that asks GitHub to narrow `token` to `narrowing`.
fn scoped_body(token: &str, narrowing: &Narrowing) -> String {
    let permissions: serde_json::Map<String, serde_json::Value> = narrowing
        .permissions
        .iter()
        .map(|(permission, access)| (permission.clone(), access.as_str().into()))
        .collect();
    serde_json::json!({
        "access_token": token,
        "target": narrowing.owner,
        "repositories": narrowing.repositories,
        "permissions": permissions,
    })
    .to_string()
}

/// The narrowed token in GitHub's answer `reply` with status `status`. The
/// answer must grant a selection of repositories and exactly `narrowing`'s
/// permissions. GitHub's answer names no repositories, so the repositories
/// are not compared.
fn read_scoped_reply(
    status: u16,
    reply: &[u8],
    narrowing: &Narrowing,
) -> Result<Narrowed, RefreshError> {
    #[derive(serde::Deserialize)]
    struct Installation {
        permissions: BTreeMap<String, String>,
        repository_selection: String,
    }
    #[derive(serde::Deserialize)]
    struct Reply {
        token: String,
        expires_at: Option<String>,
        installation: Option<Installation>,
    }
    if status != 200 {
        return Err(RefreshError::Refused(format!(
            "GitHub answered {status} to the narrowing"
        )));
    }
    #[expect(clippy::map_err_ignore, reason = "the parse error can quote the token")]
    let mut parsed: Reply = serde_json::from_slice(reply).map_err(|_| {
        RefreshError::Failed("GitHub answered the narrowing with a body that is not a token".into())
    })?;
    let token = std::mem::take(&mut parsed.token);
    let narrowed = Narrowed {
        token,
        expires_at: parsed.expires_at.as_deref().and_then(utc_seconds),
    };
    let asked: BTreeMap<String, String> = narrowing
        .permissions
        .iter()
        .map(|(permission, access)| (permission.clone(), access.as_str().to_owned()))
        .collect();
    match parsed.installation {
        Some(installation)
            if installation.repository_selection == "selected"
                && installation.permissions == asked =>
        {
            Ok(narrowed)
        }
        _ => Err(RefreshError::Failed(
            "GitHub granted other permissions or repositories than the narrowing asked for".into(),
        )),
    }
}

/// `text`, an RFC 3339 time in UTC such as `2026-12-10T18:00:00Z`, in
/// seconds since the Unix epoch. `None` for any other form.
fn utc_seconds(text: &str) -> Option<u64> {
    let (date, clock) = text.strip_suffix('Z')?.split_once('T')?;
    let mut date = date.split('-').map(str::parse::<u32>);
    let mut clock = clock.split(':').map(str::parse::<u8>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day)), None) =
        (date.next(), date.next(), date.next(), date.next())
    else {
        return None;
    };
    let (Some(Ok(hour)), Some(Ok(minute)), Some(Ok(second)), None) =
        (clock.next(), clock.next(), clock.next(), clock.next())
    else {
        return None;
    };
    let date = time::Date::from_calendar_date(
        i32::try_from(year).ok()?,
        time::Month::try_from(u8::try_from(month).ok()?).ok()?,
        u8::try_from(day).ok()?,
    )
    .ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    u64::try_from(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
    .ok()
}

impl GitHubTokenEndpoint {
    /// The form body of a refresh of `refresh_token`. A browser-flow sign-in
    /// carries the client secret, and without one the renewal is refused.
    fn refresh_body(
        &self,
        flow: signin::Flow,
        refresh_token: &str,
    ) -> Result<Zeroizing<String>, RefreshError> {
        let mut body = Zeroizing::new(format!(
            "client_id={GITHUB_APP_CLIENT_ID}&grant_type=refresh_token&refresh_token={}",
            form_encode(refresh_token)
        ));
        if flow == signin::Flow::Browser {
            let Some(secret) = &self.client_secret else {
                return Err(RefreshError::Failed(
                    "a browser-flow sign-in renews under the App's client secret, and this build has none"
                        .into(),
                ));
            };
            body.push_str("&client_secret=");
            body.push_str(&form_encode(secret));
        }
        Ok(body)
    }

    /// Send the refresh `body` to GitHub, and read the renewed token.
    fn exchange(&self, body: &str) -> Result<Refreshed, RefreshError> {
        #[derive(serde::Deserialize)]
        struct Reply {
            access_token: Option<String>,
            refresh_token: Option<String>,
            expires_in: Option<u64>,
            refresh_token_expires_in: Option<u64>,
            error: Option<String>,
        }
        let (status, reply) = self.post(body).map_err(RefreshError::Failed)?;
        let parsed: Reply = serde_json::from_slice(&reply).map_err(|_| {
            RefreshError::Failed(format!(
                "GitHub answered {status} with a body that is not a token"
            ))
        })?;
        if let Some(error) = parsed.error {
            return Err(RefreshError::Refused(error));
        }
        match parsed {
            Reply {
                access_token: Some(access_token),
                refresh_token: Some(refresh_token),
                expires_in: Some(expires_in),
                refresh_token_expires_in: Some(refresh_token_expires_in),
                ..
            } => Ok(Refreshed {
                access_token,
                refresh_token,
                expires_in,
                refresh_token_expires_in,
            }),
            mut other => {
                if let Some(t) = other.access_token.as_mut() {
                    t.zeroize();
                }
                if let Some(t) = other.refresh_token.as_mut() {
                    t.zeroize();
                }
                Err(RefreshError::Failed(format!(
                    "GitHub answered {status} without a complete token"
                )))
            }
        }
    }
}

/// The client secret the proxy renews under: a non-empty `run_time` value
/// overrides the `built_in` one, and an empty value counts as none.
fn client_secret(built_in: Option<&str>, run_time: Option<String>) -> Option<Zeroizing<String>> {
    run_time
        .filter(|s| !s.is_empty())
        .map(Zeroizing::new)
        .or_else(|| {
            built_in
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_owned()))
        })
}

/// The per-boot token, 64 hex digits on the first line of `input`.
fn read_token(mut input: impl io::BufRead) -> Result<[u8; TOKEN_LEN], String> {
    let refused = || {
        format!(
            "bep serve did not get its connection token. Give it on standard input, as {} hex digits.",
            TOKEN_LEN * 2
        )
    };
    let mut line = String::new();
    input.read_line(&mut line).map_err(|_| refused())?;
    let hex = line.trim();
    if hex.len() != TOKEN_LEN * 2 || !hex.is_ascii() {
        return Err(refused());
    }
    let mut token = [0u8; TOKEN_LEN];
    for (byte, pair) in token.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| refused())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| refused())?;
    }
    Ok(token)
}

fn identity_path(args: &Args) -> Result<PathBuf, &'static str> {
    args.identity
        .clone()
        .or_else(|| std::env::home_dir().map(|home| home.join(".minimal/bep/identity.json")))
        .ok_or("bep did not find your home directory. Give the file with `bep --identity <PATH>`.")
}

#[cfg(test)]
mod tests {

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bep::audit::Decision;
    use bep::boxes::Stance;
    use bep::control::{Reply, Request};
    use bep::forward::Verdict;
    use bep::handle::{self, Claims, Inject};
    use bep::redeem::{Authority, RequestAuthority};
    use bep::seal::{self, Breadth, Context, Member, MemberKind, MemberList, Mode, ProxyPublicKey};
    use bep::signin::{Flow, Material, MemoryKeychain, Metadata};
    use bep::store::NATIVE_STORE;
    use p256::SecretKey;
    use p256::ecdsa::SigningKey;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixStream;
    use zeroize::Zeroizing;

    use super::*;
    use bep::ca::Leaf;
    use bep::keys::Slot;
    use bep::proxy::LeafIssuer;

    // BEP-068: a line that does not parse can be a revocation, so the start
    // fails closed and names the segment that holds it.
    #[test]
    fn serve_refuses_start_on_unreadable_audit_line() {
        let dir = Path::new("/audit");
        assert_eq!(refuse_unreadable(&revoke::Restored::default(), dir), Ok(()));
        let restored = revoke::Restored {
            box_ids: Vec::new(),
            skipped: 2,
            unreadable: vec![PathBuf::from("/audit/audit-0.jsonl")],
        };
        let err = refuse_unreadable(&restored, dir).unwrap_err();
        assert_eq!(
            err,
            "bep did not start, because its audit log has lines that it cannot read.\n\
             The audit log has 2 lines that bep cannot read, in:\n  \
             /audit/audit-0.jsonl\n\
             A line that bep cannot read can record a destroyed box. \
             Without it, bep cannot keep refusing that box.\n\
             To move that segment into /audit/quarantine and start, \
             run `bep serve` again with `--quarantine-unreadable`.\n\
             bep then records again the revocations it can read there. \
             A destroyed box that only an unreadable line records is no longer refused."
        );
    }

    // BEP-068: `bep serve --quarantine-unreadable` moves a segment with an
    // unreadable line aside and starts. The quarantine record bridges the
    // gap, so the chain verifies across it, and a revocation read in the
    // moved segment stays in force at the next start.
    #[test]
    fn quarantine_keeps_the_chain_and_starts() {
        use bep::audit::{Decision, Kind, Mapping, Outcome, Record};
        let decision = |kind: Kind, box_id: &str| Decision {
            kind,
            box_id: box_id.to_owned(),
            authority: String::new(),
            identifier: None,
            // A mint or a revocation carries no handle. The test's
            // decisions carry none either.
            jti: String::new(),
            mapping: Mapping::ModuleUnmapped,
            outcome: if kind == Kind::Revocation {
                Outcome::Refuse
            } else {
                Outcome::Admit
            },
            marker: None,
        };
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        std::fs::create_dir_all(&dir).unwrap();
        // Three segments of one chain. The middle one holds a revocation,
        // and its last line is then made unreadable.
        let plan: [&[(Kind, &str)]; 3] = [
            &[(Kind::Decision, "box-a"), (Kind::Mint, "box-a")],
            &[(Kind::Revocation, "box-a"), (Kind::Decision, "box-b")],
            &[(Kind::Decision, "box-b")],
        ];
        let mut head = audit::ZERO_HASH.to_owned();
        let mut files = Vec::new();
        for records in plan {
            let mut lines = Vec::new();
            for (kind, box_id) in records {
                let line = Record::from_decision(&decision(*kind, box_id), &head).to_line();
                head = audit::line_hash(&line);
                lines.push(line);
            }
            files.push(lines);
        }
        // A record of a kind this bep does not know, chained in place, is
        // no unreadable line.
        let future = format!(
            "{{\"schema\":\"{}\",\"kind\":\"future_kind\",\"previous_hash\":\"{head}\"}}",
            audit::SCHEMA
        );
        files[2].push(future);
        files[1][1] = "{\"schema\":\"min/v1/audit\",\"kind\":\"decis".to_owned();
        for (n, lines) in files.iter().enumerate() {
            std::fs::write(
                dir.join(audit::segment_name(n as u64)),
                lines
                    .iter()
                    .map(|line| format!("{line}\n"))
                    .collect::<String>(),
            )
            .unwrap();
        }
        assert!(audit::verify_chain(&dir).unwrap().is_err());

        let refused = start_audit_log(&dir, false).unwrap_err();
        assert!(refused.contains("--quarantine-unreadable"), "{refused}");

        let (mut log, restored) = start_audit_log(&dir, true).unwrap();
        assert_eq!(restored.box_ids, vec!["box-a".to_owned()]);
        assert_eq!(restored.skipped, 0);
        assert!(!dir.join("audit-1.jsonl").exists());
        assert!(dir.join("quarantine/audit-1.jsonl").exists());
        // The revocation recorded again carries a marker, so it does not
        // read as a second destroy of box-a.
        let restated: Vec<_> = audit::LogReader::new(&dir)
            .read_new()
            .unwrap()
            .entries
            .into_iter()
            .filter(|entry| entry.record.kind == Kind::Revocation)
            .collect();
        assert_eq!(restated.len(), 1);
        assert_eq!(restated[0].record.marker.as_deref(), Some(audit::RESTATED));
        let verified = audit::verify_chain(&dir).unwrap();
        assert!(verified.is_ok(), "{verified:?}");
        log.append(&decision(Kind::Decision, "box-c")).unwrap();
        assert!(audit::verify_chain(&dir).unwrap().is_ok());
        drop(log);

        // The next start needs no flag, and box-a is still revoked.
        let (_, restored) = start_audit_log(&dir, false).unwrap();
        assert_eq!(restored.box_ids, vec!["box-a".to_owned()]);
    }

    // BEP-068: a second `bep serve` on the same audit directory is refused,
    // so two writers never fork the chain.
    #[test]
    fn serve_refuses_a_second_writer_of_the_audit_log() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit");
        let first = open_audit_log(&audit).unwrap();
        let err = open_audit_log(&audit).unwrap_err();
        assert_eq!(
            err,
            format!(
                "bep did not start. Another `bep serve` writes the audit log in {}.\n\
                 Only one `bep serve` can write the audit log at a time.\n\
                 Stop the other `bep serve`, then run `bep serve` again.",
                audit.display()
            )
        );
        drop(first);
        open_audit_log(&audit).unwrap();
    }

    // T35: `BEP_AUDIT_SEGMENT_BYTES` sets the segment bound when it is a
    // positive integer, and a log opened with that bound rotates past it.
    #[test]
    fn audit_segment_bound_follows_the_test_override() {
        use bep::audit::{Decision, Kind, Mapping, Outcome};
        use std::ffi::OsStr;
        assert_eq!(audit_segment_bound(None), audit::SEGMENT_BYTES);
        assert_eq!(audit_segment_bound(Some(OsStr::new("4096"))), 4096);
        assert_eq!(audit_segment_bound(Some(OsStr::new(" 512 "))), 512);
        for ignored in ["", "0", "-1", "lots", "1.5"] {
            assert_eq!(
                audit_segment_bound(Some(OsStr::new(ignored))),
                audit::SEGMENT_BYTES,
                "{ignored:?}"
            );
            assert_eq!(audit_segment_override(Some(OsStr::new(ignored))), None);
        }
        assert_eq!(audit_segment_override(Some(OsStr::new("512"))), Some(512));

        // The gate that `open_audit_log` goes through: a debug build takes
        // the override, and a release build keeps the default bound.
        let set = || Some(std::ffi::OsString::from("512"));
        assert_eq!(audit_rotation_for(set(), true).bound, 512);
        assert_eq!(audit_rotation_for(set(), false).bound, audit::SEGMENT_BYTES);
        assert_eq!(audit_rotation_for(None, true).bound, audit::SEGMENT_BYTES);
        assert_eq!(audit_rotation_for(None, false).bound, audit::SEGMENT_BYTES);

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        let rotation = audit::Rotation {
            bound: audit_segment_bound(Some(OsStr::new("512"))),
            ..audit::Rotation::default()
        };
        let mut log = open_audit_log_with(&dir, rotation).unwrap();
        for n in 0..20 {
            log.append(&Decision {
                kind: Kind::Decision,
                box_id: format!("box-{n}"),
                authority: String::new(),
                identifier: None,
                jti: String::new(),
                mapping: Mapping::ModuleUnmapped,
                outcome: Outcome::Admit,
                marker: None,
            })
            .unwrap();
        }
        drop(log);
        let segments = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".jsonl"))
            .count();
        assert!(segments > 1, "the log did not rotate: {segments} segment");
        assert_eq!(audit::verify_chain(&dir).unwrap(), Ok(20));
    }

    // BEP-068 (#2460): the log `bep serve` writes is the log `min box audit`
    // reads. The writer starts as `bep serve` does, and the reader is the
    // `LogReader` the `min box audit` command uses, over the same directory.
    #[test]
    fn serve_writes_audit_segments_the_reader_reads() {
        use bep::audit::{Decision, Kind, Mapping, Outcome};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("audit");
        let (mut log, restored) = start_audit_log(&dir, false).unwrap();
        assert!(restored.box_ids.is_empty());
        let written = log
            .append(&Decision {
                kind: Kind::Decision,
                box_id: "box-serve".to_owned(),
                authority: "github.com".to_owned(),
                identifier: None,
                jti: String::new(),
                mapping: Mapping::ModuleUnmapped,
                outcome: Outcome::Admit,
                marker: None,
            })
            .unwrap();
        drop(log);

        let segment = dir.join(audit::segment_name(0));
        assert_eq!(segment.file_name().unwrap(), "audit-0.jsonl");
        assert!(segment.is_file(), "{} is missing", segment.display());

        let batch = audit::LogReader::new(&dir).read_new().unwrap();
        assert_eq!(batch.skipped, 0);
        assert_eq!(batch.segments, vec![segment]);
        let records: Vec<_> = batch.entries.into_iter().map(|e| e.record).collect();
        assert_eq!(records, vec![written]);
        assert_eq!(records[0].subject, "box-serve");
    }

    /// A leaf issuer that signs no leaf, so the test opens no tunnel.
    struct NoSigningKey;

    impl LeafIssuer for NoSigningKey {
        fn issue(&self, _hostname: &str, _now: SystemTime) -> Result<Leaf, CaError> {
            Err(CaError::Key(KeyError::Store {
                role: Role::Signing,
                detail: "the test signs no leaf".into(),
            }))
        }
    }

    const INSTANCE: &str = "0123456789abcdef0123456789abcdef";
    const TOKEN: &str = "ghu_serve_token";
    const BOX: &str = "0190f0e0a1b2c3d4e5f60718293a4b5c";

    /// A sealing key held in memory, in place of the Keychain's.
    struct TestKey(SecretKey);

    impl HeldKey for TestKey {
        fn role(&self) -> Role {
            Role::Sealing
        }

        fn public(&self) -> ProxyPublicKey {
            ProxyPublicKey::from_sec1_bytes(&self.0.public_key().to_sec1_bytes()).unwrap()
        }

        fn exportable(&self) -> bool {
            false
        }

        fn agree(&self, peer: &ProxyPublicKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
            let peer = p256::PublicKey::from_sec1_bytes(&peer.to_sec1_bytes()).unwrap();
            let shared = p256::ecdh::diffie_hellman(self.0.to_nonzero_scalar(), peer.as_affine());
            Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
        }

        fn probe(&self) -> Result<(), KeyError> {
            Ok(())
        }
    }

    /// A software CA key in place of a keychain key.
    struct CaTestKey {
        role: Role,
        pair: rcgen::KeyPair,
    }

    impl CaTestKey {
        fn new(role: Role) -> Self {
            Self {
                role,
                pair: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
            }
        }
    }

    impl HeldKey for CaTestKey {
        fn role(&self) -> Role {
            self.role
        }

        fn public(&self) -> ProxyPublicKey {
            ProxyPublicKey::from_sec1_bytes(self.pair.public_key_raw()).unwrap()
        }

        fn exportable(&self) -> bool {
            false
        }

        fn agree(&self, _peer: &ProxyPublicKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
            Err(KeyError::Store {
                role: self.role,
                detail: "a CA test key does no key agreement".into(),
            })
        }

        fn probe(&self) -> Result<(), KeyError> {
            Ok(())
        }
    }

    impl CaKey for CaTestKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
            rcgen::SigningKey::sign(&self.pair, msg).map_err(|err| KeyError::Store {
                role: self.role,
                detail: err.to_string(),
            })
        }
    }

    // BEP-061: `bep --rotate-signing` refuses when no `bep serve` listens on
    // the control socket. `bep serve` also renews its signing CA before it
    // expires.
    #[test]
    fn signing_ca_rotation_invisible_to_boxes() {
        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("custom/one.sock");
        let refused = request_rotation(&control, ROTATE_TIMEOUT);
        assert_eq!(
            refused.unwrap_err(),
            format!(
                "The signing certificate was not rotated, because no `bep serve` listens on {}. \
                 Give the control socket of the running `bep serve` with `bep --rotate-signing --control <PATH>`. \
                 Each `bep serve` issues a new signing certificate when it starts.",
                control.display()
            )
        );

        let root_key = CaTestKey::new(Role::Root);
        let signing_key = CaTestKey::new(Role::Signing);
        let at = SystemTime::now();
        let root = bep::ca::issue_root(&root_key, registered_union(&[]), at).unwrap();
        let ca = Ca::with_root(&root_key, &signing_key, root, at).unwrap();
        let expiry = ca.signing_expiry();
        let at = SystemTime::now();
        assert!(expiry > at + RENEW_BEFORE_EXPIRY);
        let wait = renewal_wait(expiry, at);
        assert!(wait > Duration::ZERO);
        assert_eq!(
            at + wait + RENEW_BEFORE_EXPIRY,
            expiry,
            "renewal is due before the signing CA expires"
        );
        assert_eq!(renewal_wait(expiry, expiry), Duration::ZERO);
    }

    /// A CA key that notes the thread of each signature.
    struct ThreadNotingKey {
        inner: CaTestKey,
        signed_on: Mutex<Vec<std::thread::ThreadId>>,
    }

    impl HeldKey for ThreadNotingKey {
        fn role(&self) -> Role {
            self.inner.role()
        }

        fn public(&self) -> ProxyPublicKey {
            self.inner.public()
        }

        fn exportable(&self) -> bool {
            self.inner.exportable()
        }

        fn agree(&self, peer: &ProxyPublicKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
            self.inner.agree(peer)
        }

        fn probe(&self) -> Result<(), KeyError> {
            self.inner.probe()
        }
    }

    impl CaKey for ThreadNotingKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.signed_on
                .lock()
                .unwrap()
                .push(std::thread::current().id());
            self.inner.sign(msg)
        }
    }

    /// Whether `leaf` validates for `hostname` at `at` against `root` alone,
    /// as a box that holds only the root checks it.
    fn validates(
        root: &rustls::pki_types::CertificateDer<'_>,
        leaf: &Leaf,
        hostname: &str,
        at: SystemTime,
    ) -> bool {
        use rustls::pki_types::{ServerName, UnixTime};
        let anchors = [webpki::anchor_from_trusted_cert(root).unwrap()];
        let ee = webpki::EndEntityCert::try_from(&leaf.chain[0]).unwrap();
        let time = UnixTime::since_unix_epoch(at.duration_since(SystemTime::UNIX_EPOCH).unwrap());
        let path = ee.verify_for_usage(
            &[webpki::ring::ECDSA_P256_SHA256],
            &anchors,
            &leaf.chain[1..],
            time,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        );
        let name = ServerName::try_from(hostname.to_owned()).unwrap();
        path.is_ok() && ee.verify_is_valid_for_subject_name(&name).is_ok()
    }

    // BEP-061: `bep --rotate-signing` reaches the serving proxy over its
    // control socket, which issues a new signing CA under the root it
    // already had. The command prints the old and the new fingerprint. A
    // leaf issued before the rotation and one issued after both validate
    // against the root a box holds. The keychain signature runs on a
    // blocking thread, never on a runtime thread.
    #[tokio::test(flavor = "current_thread")]
    async fn rotate_signing_over_control_socket_keeps_leaves_valid() {
        let runtime_thread = std::thread::current().id();
        let root_key: &'static ThreadNotingKey = Box::leak(Box::new(ThreadNotingKey {
            inner: CaTestKey::new(Role::Root),
            signed_on: Mutex::new(Vec::new()),
        }));
        let signing_key: &'static ThreadNotingKey = Box::leak(Box::new(ThreadNotingKey {
            inner: CaTestKey::new(Role::Signing),
            signed_on: Mutex::new(Vec::new()),
        }));
        let at = SystemTime::now();
        let root = bep::ca::issue_root(root_key, registered_union(&[]), at).unwrap();
        let ca = Arc::new(Mutex::new(
            Ca::with_root(root_key, signing_key, root, at).unwrap(),
        ));
        let (box_trust, in_use, before) = {
            let ca = ca.lock().unwrap();
            let before = ca.issue_leaf("api.github.com", at).unwrap();
            (ca.root().clone(), ca.signing().clone(), before)
        };
        root_key.signed_on.lock().unwrap().clear();

        let dir = tempfile::tempdir().unwrap();
        let control = dir.path().join("bep/control.sock");
        let socket = Control::bind(&control, Registry::default(), BoxRegistry::default())
            .unwrap()
            .with_rotation(Arc::clone(&ca) as _);
        tokio::spawn(socket.run());

        let asking = control.clone();
        let printed =
            tokio::task::spawn_blocking(move || request_rotation(&asking, ROTATE_TIMEOUT))
                .await
                .unwrap()
                .unwrap();

        let (signing_now, after) = {
            let ca = ca.lock().unwrap();
            assert_eq!(*ca.root(), box_trust, "the root changed");
            let after = ca.issue_leaf("api.github.com", SystemTime::now()).unwrap();
            (ca.signing().clone(), after)
        };
        assert_ne!(signing_now, in_use, "the signing CA did not rotate");
        assert_eq!(
            printed,
            format!(
                "Signing certificate rotated from {} to {}. \
                 Running boxes keep working; nothing inside them changes.",
                certificate_fingerprint(&in_use),
                certificate_fingerprint(&signing_now)
            )
        );
        assert_eq!(before.chain[1], in_use);
        assert_eq!(after.chain[1], signing_now);
        let check_at = SystemTime::now();
        assert!(
            validates(&box_trust, &before, "api.github.com", check_at),
            "the leaf issued before the rotation no longer validates against the root"
        );
        assert!(
            validates(&box_trust, &after, "api.github.com", check_at),
            "the leaf issued after the rotation does not validate against the root"
        );

        let signed_on = root_key.signed_on.lock().unwrap().clone();
        assert!(!signed_on.is_empty(), "the rotation signed nothing");
        assert!(
            signed_on.iter().all(|thread| *thread != runtime_thread),
            "the rotation signed on the runtime thread"
        );

        // A control socket that holds no CA refuses the rotation.
        let bare = dir.path().join("bare/control.sock");
        let socket = Control::bind(&bare, Registry::default(), BoxRegistry::default()).unwrap();
        tokio::spawn(socket.run());
        let refused = tokio::task::spawn_blocking(move || request_rotation(&bare, ROTATE_TIMEOUT))
            .await
            .unwrap();
        assert_eq!(
            refused.unwrap_err(),
            "The signing certificate was not rotated: this proxy does not rotate its signing certificate."
        );
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    async fn ask(stream: &mut BufReader<UnixStream>, request: &Request) -> Reply {
        let mut line = serde_json::to_string(request).unwrap();
        line.push('\n');
        stream.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    // BEP-019, BEP-022, BEP-025: `bep serve` gives the proxy the redeemer,
    // and the redeemer reads the client keys and the boxes that the control
    // socket registers.
    #[tokio::test]
    async fn serve_installs_the_redeemer_and_registry() {
        let key = TestKey(SecretKey::from_slice(&[5u8; 32]).unwrap());
        let sealing = key.public();
        let keychain = MemoryKeychain::default();
        let now = now();
        keychain
            .write(
                &Metadata {
                    account: "octocat".into(),
                    instance: INSTANCE.into(),
                    flow: Flow::Device,
                    token_expires_at: now + 3600,
                    refresh_expires_at: now + 7200,
                },
                &Material {
                    instance: INSTANCE.into(),
                    access_token: TOKEN.into(),
                    refresh_token: "ghr_refresh".into(),
                },
            )
            .unwrap();
        let wiring = wire(
            key,
            keychain,
            Arc::new(signin::NoTokenEndpoint),
            Vec::new(),
            Arc::new(Vec::<StoreRule>::new()),
        );

        let proxy = Proxy::new(
            Admission::new(&[GITHUB], [("", 0); 0]),
            Arc::new(NoSigningKey),
            rustls::RootCertStore::empty(),
            Arc::new(SystemResolver),
            Arc::new(Mutex::new(Vec::<Decision>::new())),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let _proxy = wiring.install(proxy, &path);
        tokio::spawn(
            wiring
                .control(
                    &path,
                    Arc::new(Mutex::new(Vec::<Decision>::new())),
                    &path.with_file_name("audit"),
                    KeyBound::default(),
                )
                .unwrap()
                .run(),
        );

        let client = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let registered = ask(
            &mut stream,
            &Request::RegisterClientKey {
                key: URL_SAFE_NO_PAD.encode(client.verifying_key().to_sec1_bytes()),
                box_id: None,
            },
        )
        .await;
        assert!(registered.ok, "{registered:?}");
        let registered = ask(
            &mut stream,
            &Request::RegisterBox {
                box_id: BOX.into(),
                egress: vec!["api.github.com".into()],
                stance: Stance::OwnIp,
                owner: None,
            },
        )
        .await;
        assert!(registered.ok, "{registered:?}");

        let api = Authority {
            host: "api.github.com".to_owned(),
            port: 443,
        };
        assert_eq!(wiring.redeemer.egress(BOX), vec![api.clone()]);

        // The value and its handle name this proxy's sealing key
        // fingerprint as the Box Host.
        let node = sealing.kid();
        let jws = handle::sign(
            &client,
            &Claims {
                sub: BOX.into(),
                node_id: node.clone(),
                store: GITHUB.id.into(),
                id: INSTANCE.into(),
                authorities: vec!["api.github.com".into()],
                inject: None,
                iat: now,
                exp: now + 3600,
                jti: "jti".into(),
                github: None,
            },
        );
        let sealed = seal::seal(
            &sealing,
            &Context {
                box_id: BOX.into(),
                host: node,
                module: GITHUB.id.into(),
                host_set_version: GITHUB.host_set_version,
                mode: Mode::User,
                iat: now,
                expiry: now + 600,
                kid: sealing.kid(),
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
        .unwrap();
        let request = RequestAuthority {
            host: Some(api.clone()),
            target: None,
        };
        match wiring.redeemer.redeem(BOX, &api, &request, &sealed) {
            Verdict::Admit { credential, .. } => assert_eq!(credential.as_str(), TOKEN),
            Verdict::Refuse(marker) | Verdict::RefuseRenewed { marker, .. } => {
                panic!("refused {marker}")
            }
        }

        // At destroy the box is forgotten, and its value is refused.
        let forgot = ask(&mut stream, &Request::ForgetBox { box_id: BOX.into() }).await;
        assert!(forgot.ok, "{forgot:?}");
        assert!(wiring.redeemer.egress(BOX).is_empty());
        assert!(matches!(
            wiring.redeemer.redeem(BOX, &api, &request, &sealed),
            Verdict::Refuse("no_live_box")
        ));
    }

    // #4077, BEP-022: a box registered before a restart keeps its declared
    // egress after it, once the box's creator names it in `live_boxes`, so
    // its GitHub grant still reaches a declared host with no new
    // `register_box`. A box that ended while the proxy was down is not in
    // the list, so its registration is dropped and its value is refused.
    #[tokio::test]
    async fn a_kept_box_keeps_its_egress_across_a_restart() {
        const ENDED: &str = "0190f0e0a1b2c3d4e5f60718293a4b5d";
        let now = now();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        let sealing = TestKey(SecretKey::from_slice(&[5u8; 32]).unwrap()).public();
        // One `bep serve`: the same sealing key and sign-in each start, and
        // the control socket at `path`.
        let serve = || {
            let keychain = MemoryKeychain::default();
            keychain
                .write(
                    &Metadata {
                        account: "octocat".into(),
                        instance: INSTANCE.into(),
                        flow: Flow::Device,
                        token_expires_at: now + 3600,
                        refresh_expires_at: now + 7200,
                    },
                    &Material {
                        instance: INSTANCE.into(),
                        access_token: TOKEN.into(),
                        refresh_token: "ghr_refresh".into(),
                    },
                )
                .unwrap();
            let wiring = wire(
                TestKey(SecretKey::from_slice(&[5u8; 32]).unwrap()),
                keychain,
                Arc::new(signin::NoTokenEndpoint),
                Vec::new(),
                Arc::new(Vec::<StoreRule>::new()),
            );
            let control = wiring
                .control(
                    &path,
                    Arc::new(Mutex::new(Vec::<Decision>::new())),
                    &path.with_file_name("audit"),
                    KeyBound::default(),
                )
                .unwrap();
            (wiring, tokio::spawn(control.run()))
        };
        let client = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let sealed_for = |box_id: &str| {
            let node = sealing.kid();
            let jws = handle::sign(
                &client,
                &Claims {
                    sub: box_id.into(),
                    node_id: node.clone(),
                    store: GITHUB.id.into(),
                    id: INSTANCE.into(),
                    authorities: vec!["api.github.com".into()],
                    inject: None,
                    iat: now,
                    exp: now + 3600,
                    jti: format!("jti-{box_id}"),
                    github: None,
                },
            );
            seal::seal(
                &sealing,
                &Context {
                    box_id: box_id.into(),
                    host: node,
                    module: GITHUB.id.into(),
                    host_set_version: GITHUB.host_set_version,
                    mode: Mode::User,
                    iat: now,
                    expiry: now + 600,
                    kid: sealing.kid(),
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
        };
        let api = Authority {
            host: "api.github.com".to_owned(),
            port: 443,
        };
        let request = RequestAuthority {
            host: Some(api.clone()),
            target: None,
        };
        let admitted = |wiring: &Wiring, box_id: &str| match wiring.redeemer.redeem(
            box_id,
            &api,
            &request,
            &sealed_for(box_id),
        ) {
            Verdict::Admit { credential, .. } => credential.as_str() == TOKEN,
            Verdict::Refuse(_) | Verdict::RefuseRenewed { .. } => false,
        };

        let (wiring, first) = serve();
        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        for box_id in [BOX, ENDED] {
            let registered = ask(
                &mut stream,
                &Request::RegisterClientKey {
                    key: URL_SAFE_NO_PAD.encode(client.verifying_key().to_sec1_bytes()),
                    box_id: Some(box_id.into()),
                },
            )
            .await;
            assert!(registered.ok, "{registered:?}");
            let registered = ask(
                &mut stream,
                &Request::RegisterBox {
                    box_id: box_id.into(),
                    egress: vec!["github.com".into(), "api.github.com".into()],
                    stance: Stance::OwnIp,
                    owner: None,
                },
            )
            .await;
            assert!(registered.ok, "{registered:?}");
            assert!(admitted(&wiring, box_id), "{box_id} was refused");
        }
        drop(stream);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        // The proxy restarts. Box ENDED is destroyed while it is down, so no
        // `forget_box` reaches it.
        let (wiring, second) = serve();
        // A restored registration decides no request until the live box
        // list names its box.
        assert!(wiring.redeemer.egress(BOX).is_empty());
        assert!(!admitted(&wiring, BOX), "a held box was admitted");

        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let line = format!("{{\"op\":\"live_boxes\",\"box_ids\":[\"{BOX}\"]}}\n");
        stream.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        let reply: Reply = serde_json::from_str(&reply).unwrap();
        assert!(reply.ok, "{reply:?}");

        let github = Authority {
            host: "github.com".to_owned(),
            port: 443,
        };
        assert_eq!(wiring.redeemer.egress(BOX), vec![github, api.clone()]);
        assert!(admitted(&wiring, BOX), "the kept box was refused");
        assert!(wiring.redeemer.egress(ENDED).is_empty());
        assert!(matches!(
            wiring
                .redeemer
                .redeem(ENDED, &api, &request, &sealed_for(ENDED)),
            Verdict::Refuse("no_live_box")
        ));
        drop(stream);
        second.abort();
        assert!(second.await.unwrap_err().is_cancelled());

        // The file keeps box BOX alone, so a third start holds no
        // registration for box ENDED, whatever its live box list says.
        let kept = std::fs::read_to_string(bep::control::box_registrations_path(&path)).unwrap();
        assert_eq!(kept.lines().count(), 1, "{kept}");
        assert!(kept.contains(BOX), "{kept}");
        let (wiring, third) = serve();
        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let line = format!("{{\"op\":\"live_boxes\",\"box_ids\":[\"{BOX}\",\"{ENDED}\"]}}\n");
        stream.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        assert!(admitted(&wiring, BOX), "the kept box was refused");
        assert!(wiring.redeemer.egress(ENDED).is_empty());
        third.abort();
    }

    /// A store handle for box [`BOX`] on the Box Host `node`, for `id` in
    /// the keychain, to `api.openai.com` as a bearer token, sealed to
    /// `sealing`.
    fn store_sealed(client: &SigningKey, sealing: &ProxyPublicKey, id: &str, now: u64) -> String {
        let node = sealing.kid();
        let jws = handle::sign(
            client,
            &Claims {
                sub: BOX.into(),
                node_id: node.clone(),
                store: NATIVE_STORE.into(),
                id: id.into(),
                authorities: vec!["api.openai.com".into()],
                inject: Some(Inject::Header {
                    name: "Authorization".into(),
                    prefix: Some("Bearer ".into()),
                }),
                iat: now,
                exp: now + 3600,
                jti: format!("jti-{id}"),
                github: None,
            },
        );
        seal::seal(
            sealing,
            &Context {
                box_id: BOX.into(),
                host: node,
                module: GITHUB.id.into(),
                host_set_version: GITHUB.host_set_version,
                mode: Mode::User,
                iat: now,
                expiry: now + 600,
                kid: sealing.kid(),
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

    /// A wired redeemer over `rules`, with its control socket under `dir`,
    /// a client key registered and box [`BOX`] registered with egress to
    /// `api.openai.com`. It returns the wiring, the sealing public key and
    /// the client key.
    async fn store_wiring(dir: &Path, rules: StoreRules) -> (Wiring, ProxyPublicKey, SigningKey) {
        let key = TestKey(SecretKey::from_slice(&[5u8; 32]).unwrap());
        let sealing = key.public();
        let wiring = wire(
            key,
            MemoryKeychain::default(),
            Arc::new(signin::NoTokenEndpoint),
            Vec::new(),
            rules,
        );
        let path = dir.join("bep/control.sock");
        tokio::spawn(
            wiring
                .control(
                    &path,
                    Arc::new(Mutex::new(Vec::<Decision>::new())),
                    &path.with_file_name("audit"),
                    KeyBound::default(),
                )
                .unwrap()
                .run(),
        );
        let client = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let registered = ask(
            &mut stream,
            &Request::RegisterClientKey {
                key: URL_SAFE_NO_PAD.encode(client.verifying_key().to_sec1_bytes()),
                box_id: None,
            },
        )
        .await;
        assert!(registered.ok, "{registered:?}");
        let registered = ask(
            &mut stream,
            &Request::RegisterBox {
                box_id: BOX.into(),
                egress: vec!["api.openai.com".into()],
                stance: Stance::OwnIp,
                owner: None,
            },
        )
        .await;
        assert!(registered.ok, "{registered:?}");
        (wiring, sealing, client)
    }

    /// The redemption of the store handle `sealed` on a request from box
    /// [`BOX`] to `api.openai.com:443`.
    fn redeem_openai(wiring: &Wiring, sealed: &str) -> bep::forward::Redeemed {
        let openai = Authority {
            host: "api.openai.com".to_owned(),
            port: 443,
        };
        let request = RequestAuthority {
            host: Some(openai.clone()),
            target: None,
        };
        wiring
            .redeemer
            .redeem_reference(BOX, &openai, &request, sealed, "authorization")
            .0
    }

    /// The `openai` rule: `api.openai.com` as a bearer token.
    const OPENAI_RULE: &str = "[secret-store-rules.openai]\n\
                               authorities = [\"api.openai.com\"]\n\
                               header = \"Authorization\"\n\
                               prefix = \"Bearer \"\n";

    /// Assert that `redeemed` admits the `openai` item as a bearer token.
    fn assert_openai_admitted(redeemed: bep::forward::Redeemed) {
        match redeemed {
            bep::forward::Redeemed::Store(admit) => {
                assert_eq!(admit.store, NATIVE_STORE);
                assert_eq!(admit.id, "openai");
                assert_eq!(
                    admit.inject,
                    Inject::Header {
                        name: "Authorization".into(),
                        prefix: Some("Bearer ".into()),
                    }
                );
            }
            bep::forward::Redeemed::Verdict(verdict) => panic!("not admitted: {verdict:?}"),
        }
    }

    // BEP-032, BEP-034: `bep serve` reads the client's
    // `[secret-store-rules]`, merged over the organization's, less the
    // rules the deny set refuses. A rule's authority joins the root's names
    // and the admitted set, and a store member under the rule is admitted in
    // the rule's injection form. A handle for an item with no rule stays
    // refused `store_handle_invalid`.
    #[tokio::test]
    async fn serve_admits_a_store_member_under_the_clients_rule() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let organization = dir.path().join("organization.toml");
        std::fs::write(
            &config,
            format!(
                "{OPENAI_RULE}\n\
                 [secret-store-rules.leak]\n\
                 authorities = [\"api.github.com\"]\n\
                 header = \"x-key\"\n"
            ),
        )
        .unwrap();
        // Only the organization configuration keeps `action` (BEP-094).
        std::fs::write(
            &organization,
            "[secret-store-rules.blocked]\n\
             authorities = [\"api.example.com\"]\n\
             header = \"x-key\"\n\
             action = \"deny\"\n",
        )
        .unwrap();
        let rules = store_rules_in(&config, &organization);
        assert_eq!(
            rules,
            vec![StoreRule {
                store: NATIVE_STORE.into(),
                id: "openai".into(),
                authorities: vec!["api.openai.com".into()],
                inject: Inject::Header {
                    name: "Authorization".into(),
                    prefix: Some("Bearer ".into()),
                },
            }],
            "the rule on a GitHub host is refused, and a deny rule is not held"
        );
        assert_eq!(
            store_rules_in(&dir.path().join("missing.toml"), &organization),
            Vec::<StoreRule>::new()
        );

        assert!(registered_union(&rules).contains("api.openai.com"));
        assert!(!registered_union(&[]).contains("api.openai.com"));
        let admitted = admission(&rules);
        assert!(admitted.admits("api.openai.com", 443));
        assert!(!admitted.admits("api.openai.com", 8443));
        assert!(!admitted.admits("api.example.com", 443), "off_module");
        assert!(admitted.admits("api.github.com", 443));

        let source = Arc::new(ClientRules::new(Some((config, organization))));
        let (wiring, sealing, client) = store_wiring(dir.path(), source).await;
        let now = now();
        assert_openai_admitted(redeem_openai(
            &wiring,
            &store_sealed(&client, &sealing, "openai", now),
        ));

        // An item with no rule, and an item whose rule was refused, are not
        // admitted.
        for id in ["other", "leak"] {
            let redeemed = redeem_openai(&wiring, &store_sealed(&client, &sealing, id, now));
            assert!(
                matches!(
                    redeemed,
                    bep::forward::Redeemed::Verdict(Verdict::Refuse("store_handle_invalid"))
                ),
                "{id}: {redeemed:?}"
            );
        }
    }

    // BEP-032, Gatehouse §6.10: the current rule decides each request. A
    // handle admitted under a rule is refused on the next request once the
    // rule narrows its upstream, with no restart of the proxy.
    #[tokio::test]
    async fn edited_store_rule_applies_to_next_request() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, OPENAI_RULE).unwrap();
        let source = Arc::new(ClientRules::new(Some((
            config.clone(),
            dir.path().join("organization.toml"),
        ))));
        let (wiring, sealing, client) = store_wiring(dir.path(), source).await;
        let sealed = store_sealed(&client, &sealing, "openai", now());
        assert_openai_admitted(redeem_openai(&wiring, &sealed));

        std::fs::write(
            &config,
            OPENAI_RULE.replace("\"api.openai.com\"", "\"api.openai.com:8443\""),
        )
        .unwrap();
        let redeemed = redeem_openai(&wiring, &sealed);
        assert!(
            matches!(
                redeemed,
                bep::forward::Redeemed::Verdict(Verdict::Refuse(_))
            ),
            "{redeemed:?}"
        );
    }

    // BEP-032, #2618: a rule that adds an upstream while `bep serve` runs
    // re-issues the root under the same key with the new name, publishes it,
    // and the next CONNECT to the new upstream is admitted with no restart.
    #[test]
    fn a_widened_store_rule_is_admitted_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let path = dir.path().join("identity.json");
        std::fs::write(&config, "").unwrap();
        let rules = Arc::new(ClientRules::new(Some((
            config.clone(),
            dir.path().join("organization.toml"),
        ))));
        let keys: &'static ProxyKeys<CaTestKey> = Box::leak(Box::new(ProxyKeys {
            sealing: CaTestKey::new(Role::Sealing),
            root: CaTestKey::new(Role::Root),
            signing: CaTestKey::new(Role::Signing),
        }));
        let held = rules.current();
        let at = SystemTime::now();
        let (identity, root) = Identity::of(keys)
            .issuing_root(&keys.root, registered_union(&held), at)
            .unwrap();
        identity.publish(&path).unwrap();
        let before = Identity::read(&path)
            .unwrap()
            .root_certificate_der()
            .unwrap();
        let ca = Arc::new(Mutex::new(
            Ca::with_root(&keys.root, &keys.signing, root, at).unwrap(),
        ));
        let source = Arc::new(StoreAdmission::new(
            Arc::clone(&rules),
            Arc::clone(&ca),
            keys.root.public().kid(),
            path.clone(),
            held,
        ));
        let admitted = Admission::with_source(&[GITHUB], Arc::clone(&source) as _);
        assert!(!admitted.admits("api.openai.com", 443), "off_module");
        assert!(admitted.admits("api.github.com", 443));
        assert!(proxy::LeafIssuer::issue(&*ca, "api.openai.com", SystemTime::now()).is_err());

        // The rule widens the client's upstreams, with no restart.
        std::fs::write(&config, OPENAI_RULE).unwrap();
        assert!(admitted.admits("api.openai.com", 443));
        assert!(!admitted.admits("api.openai.com", 8443));
        assert!(admitted.admits("api.github.com", 443));
        assert!(ca.lock().unwrap().union().contains("api.openai.com"));
        assert!(proxy::LeafIssuer::issue(&*ca, "api.openai.com", SystemTime::now()).is_ok());

        // The published root is the re-issued one, under the same key.
        let published = Identity::read(&path).unwrap();
        let after = published.root_certificate_der().unwrap();
        assert_ne!(after, before);
        assert_eq!(after, ca.lock().unwrap().root().to_vec());
        assert_eq!(
            published.key(Role::Root).unwrap().kid(),
            keys.root.public().kid()
        );

        // A narrowed rule takes the upstream out again.
        std::fs::write(&config, "").unwrap();
        assert!(!admitted.admits("api.openai.com", 443));
        let narrowed = Identity::read(&path).unwrap();

        // A root key replaced in the file while `bep serve` runs: the
        // re-issued root is not published to the file.
        let other: &'static ProxyKeys<CaTestKey> = Box::leak(Box::new(ProxyKeys {
            sealing: CaTestKey::new(Role::Sealing),
            root: CaTestKey::new(Role::Root),
            signing: CaTestKey::new(Role::Signing),
        }));
        let (replaced, _) = Identity::of(other)
            .issuing_root(&other.root, registered_union(&[]), at)
            .unwrap();
        replaced.publish(&path).unwrap();
        let foreign = Identity::read(&path).unwrap();
        std::fs::write(&config, OPENAI_RULE).unwrap();
        assert!(admitted.admits("api.openai.com", 443));
        assert_eq!(
            Identity::read(&path)
                .unwrap()
                .root_certificate_der()
                .unwrap(),
            foreign.root_certificate_der().unwrap()
        );

        // With no change of the rules, a CONNECT before the retry delay
        // ends does not try the failed publish again.
        narrowed.publish(&path).unwrap();
        assert!(admitted.admits("api.openai.com", 443));
        assert_eq!(
            Identity::read(&path)
                .unwrap()
                .root_certificate_der()
                .unwrap(),
            narrowed.root_certificate_der().unwrap()
        );

        // The failed publish is tried again at the first CONNECT after the
        // retry delay, once the file names the held root key.
        source.admitted.lock().unwrap().failed.as_mut().unwrap().1 = Instant::now();
        assert!(admitted.admits("api.openai.com", 443));
        assert_eq!(
            Identity::read(&path)
                .unwrap()
                .root_certificate_der()
                .unwrap(),
            ca.lock().unwrap().root().to_vec()
        );
    }

    /// Sends one `recertify_root` line on `stream`, and reads the reply.
    async fn ask_recertify(stream: &mut BufReader<UnixStream>) -> Reply {
        let mut line =
            serde_json::to_string(&bep::control::RecertifyRequest::RecertifyRoot).unwrap();
        line.push('\n');
        stream.get_mut().write_all(line.as_bytes()).await.unwrap();
        let mut reply = String::new();
        stream.read_line(&mut reply).await.unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    // BEP-013, #2746: `min secret set` reports a store registration change
    // on the control socket. The proxy re-issues the root and publishes it
    // before it replies, with no CONNECT, so the next box reads a root that
    // permits the new upstream. A failed publish is the reply's reason, and
    // the next request tries again at once.
    #[tokio::test]
    async fn a_store_registration_change_recertifies_the_published_root_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let path = dir.path().join("identity.json");
        std::fs::write(&config, "").unwrap();
        let rules = Arc::new(ClientRules::new(Some((
            config.clone(),
            dir.path().join("organization.toml"),
        ))));
        let keys: &'static ProxyKeys<CaTestKey> = Box::leak(Box::new(ProxyKeys {
            sealing: CaTestKey::new(Role::Sealing),
            root: CaTestKey::new(Role::Root),
            signing: CaTestKey::new(Role::Signing),
        }));
        let held = rules.current();
        let at = SystemTime::now();
        let (identity, root) = Identity::of(keys)
            .issuing_root(&keys.root, registered_union(&held), at)
            .unwrap();
        identity.publish(&path).unwrap();
        let before = Identity::read(&path)
            .unwrap()
            .root_certificate_der()
            .unwrap();
        let ca = Arc::new(Mutex::new(
            Ca::with_root(&keys.root, &keys.signing, root, at).unwrap(),
        ));
        let source = Arc::new(StoreAdmission::new(
            Arc::clone(&rules),
            Arc::clone(&ca),
            keys.root.public().kid(),
            path.clone(),
            held,
        ));
        let control = dir.path().join("bep/control.sock");
        let socket = Control::bind(&control, Registry::default(), BoxRegistry::default())
            .unwrap()
            .with_recertification(Arc::clone(&source) as _);
        tokio::spawn(socket.run());
        let mut stream = BufReader::new(UnixStream::connect(&control).await.unwrap());

        // No rule changed: the reply is ok, and the published root stays.
        assert!(ask_recertify(&mut stream).await.ok);
        let unchanged = Identity::read(&path).unwrap();
        assert_eq!(unchanged.root_certificate_der().unwrap(), before);

        // `min secret set` writes a rule and asks. No CONNECT runs.
        std::fs::write(&config, OPENAI_RULE).unwrap();
        let reply = ask_recertify(&mut stream).await;
        assert!(reply.ok, "{reply:?}");
        let published = Identity::read(&path).unwrap();
        let after = published.root_certificate_der().unwrap();
        assert_ne!(after, before, "the published root was not re-issued");
        assert_eq!(after, ca.lock().unwrap().root().to_vec());
        assert_eq!(
            published.key(Role::Root).unwrap().kid(),
            keys.root.public().kid()
        );
        // A box that reads the published root now trusts the new upstream.
        // A box created before the change keeps the root it read.
        let leaf = ca
            .lock()
            .unwrap()
            .issue_leaf("api.openai.com", SystemTime::now())
            .unwrap();
        let check_at = SystemTime::now();
        let after_der = rustls::pki_types::CertificateDer::from(after.clone());
        let before_der = rustls::pki_types::CertificateDer::from(before.clone());
        assert!(validates(&after_der, &leaf, "api.openai.com", check_at));
        assert!(!validates(&before_der, &leaf, "api.openai.com", check_at));
        // The admitted set follows with no second re-issue.
        assert_eq!(
            source.admitted.lock().unwrap().authorities,
            vec![("api.openai.com".to_owned(), 443)]
        );

        // A root key replaced in the file: the publish fails, and the reply
        // says why. The file stays as it was.
        let other: &'static ProxyKeys<CaTestKey> = Box::leak(Box::new(ProxyKeys {
            sealing: CaTestKey::new(Role::Sealing),
            root: CaTestKey::new(Role::Root),
            signing: CaTestKey::new(Role::Signing),
        }));
        let (replaced, _) = Identity::of(other)
            .issuing_root(&other.root, registered_union(&[]), at)
            .unwrap();
        replaced.publish(&path).unwrap();
        let foreign = Identity::read(&path)
            .unwrap()
            .root_certificate_der()
            .unwrap();
        std::fs::write(&config, "").unwrap();
        let refused = ask_recertify(&mut stream).await;
        assert!(!refused.ok);
        let reason = refused.error.unwrap();
        assert!(
            reason.starts_with(&format!(
                "the root certificate was not written to {}: ",
                path.display()
            )),
            "{reason}"
        );
        assert_eq!(
            Identity::read(&path)
                .unwrap()
                .root_certificate_der()
                .unwrap(),
            foreign
        );

        // The next request does not wait for the CONNECT retry delay.
        published.publish(&path).unwrap();
        let retried = ask_recertify(&mut stream).await;
        assert!(retried.ok, "{retried:?}");
        assert_eq!(
            Identity::read(&path)
                .unwrap()
                .root_certificate_der()
                .unwrap(),
            ca.lock().unwrap().root().to_vec()
        );
        assert!(source.admitted.lock().unwrap().authorities.is_empty());

        // A control socket with no root to re-certify refuses the request.
        let bare = dir.path().join("bare/control.sock");
        let socket = Control::bind(&bare, Registry::default(), BoxRegistry::default()).unwrap();
        tokio::spawn(socket.run());
        let mut stream = BufReader::new(UnixStream::connect(&bare).await.unwrap());
        assert!(!ask_recertify(&mut stream).await.ok);
    }

    // BEP-032: a redemption stats the files and reads them only when a
    // stamp changed or a file changed inside the racy window.
    #[test]
    fn settled_store_rules_are_read_again_only_on_a_new_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let old = SystemTime::now() - Duration::from_secs(60);
        let write = |text: &str, modified: SystemTime| {
            std::fs::write(&config, text).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&config)
                .unwrap()
                .set_modified(modified)
                .unwrap();
        };
        write(OPENAI_RULE, old);
        let source = ClientRules::new(Some((config.clone(), dir.path().join("organization.toml"))));
        assert_eq!(source.current().len(), 1);

        // The same length and the same old modification time: the change
        // time is new, so the file is read again.
        let blank = " ".repeat(OPENAI_RULE.len());
        write(&blank, old);
        assert_eq!(source.current(), Vec::<StoreRule>::new());

        // No write between two calls: the second call gives the same rules.
        assert_eq!(source.current(), Vec::<StoreRule>::new());
    }

    // C2: an organization `deny` holds against a user `allow`, and an
    // organization file that exists and does not parse gives `bep` no
    // store rules, as `min` refuses to mint on it.
    #[test]
    fn organization_deny_holds_against_a_user_allow() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let organization = dir.path().join("organization.toml");
        std::fs::write(&config, OPENAI_RULE).unwrap();
        assert_eq!(store_rules_in(&config, &organization).len(), 1);
        std::fs::write(
            &organization,
            "[secret-store-rules.openai]\naction = \"deny\"\n\
             authorities = [\"api.openai.com\"]\nheader = \"Authorization\"\n",
        )
        .unwrap();
        assert_eq!(
            store_rules_in(&config, &organization),
            Vec::<StoreRule>::new()
        );
        std::fs::write(&organization, "not toml [").unwrap();
        assert_eq!(
            store_rules_in(&config, &organization),
            Vec::<StoreRule>::new()
        );
    }

    /// #2501: a supervisor asks for the lifeline with a flag, so a person
    /// who pipes the token in by hand keeps a proxy that outlives the pipe.
    #[test]
    fn serve_watches_standard_input_only_when_asked() {
        let parsed = |extra: &[&str]| {
            let args = Args::try_parse_from(
                ["bep", "serve", "--listener", "/tmp/bep.sock"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
            .expect("the arguments parse");
            match args.command {
                Some(Command::Serve(serve)) => serve.exit_on_stdin_close,
                _ => panic!("no serve command"),
            }
        };
        assert!(!parsed(&[]), "a hand-run proxy outlives its input");
        assert!(parsed(&["--exit-on-stdin-close"]));
    }

    // BEP-063: `bep serve --max-client-keys` bounds the control socket's
    // client key registry, and a bound of zero or a word is refused before
    // the proxy starts.
    #[tokio::test]
    async fn serve_passes_its_key_bound_to_the_control_socket() {
        let serve_args = |extra: &[&str]| {
            Args::try_parse_from(
                ["bep", "serve", "--listener", "/tmp/bep.sock"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
            .map(|args| match args.command {
                Some(Command::Serve(serve)) => serve,
                _ => panic!("no serve command"),
            })
        };
        assert_eq!(serve_args(&[]).unwrap().key_bound(), KeyBound::default());
        for bad in ["0", "-1", "many"] {
            assert!(
                serve_args(&["--max-client-keys", bad]).is_err(),
                "{bad} is refused"
            );
        }
        let serve = serve_args(&["--max-client-keys", "2"]).unwrap();
        assert_eq!(
            serve.key_bound(),
            KeyBound {
                max_keys: 2,
                idle: None
            }
        );

        let key = TestKey(SecretKey::from_slice(&[5u8; 32]).unwrap());
        let wiring = wire(
            key,
            MemoryKeychain::default(),
            Arc::new(signin::NoTokenEndpoint),
            Vec::new(),
            Arc::new(Vec::<StoreRule>::new()),
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/control.sock");
        tokio::spawn(
            wiring
                .control(
                    &path,
                    Arc::new(Mutex::new(Vec::<Decision>::new())),
                    &path.with_file_name("audit"),
                    serve.key_bound(),
                )
                .unwrap()
                .run(),
        );

        let mut stream = BufReader::new(UnixStream::connect(&path).await.unwrap());
        let mut kids = Vec::new();
        for byte in [11u8, 12, 13] {
            let client = SigningKey::from_bytes(&[byte; 32].into()).unwrap();
            let registered = ask(
                &mut stream,
                &Request::RegisterClientKey {
                    key: URL_SAFE_NO_PAD.encode(client.verifying_key().to_sec1_bytes()),
                    box_id: None,
                },
            )
            .await;
            assert!(registered.ok, "{registered:?}");
            kids.push(handle::kid(client.verifying_key()));
        }
        let clients = wiring.clients.read().unwrap();
        assert!(!clients.contains(&kids[0]), "the oldest key is dropped");
        assert!(clients.contains(&kids[1]));
        assert!(clients.contains(&kids[2]));
    }

    /// #2501: the serve loop stops when the supervisor's pipe closes, and
    /// never on that branch without the flag.
    #[tokio::test]
    async fn the_serve_loop_stops_when_the_supervisor_pipe_closes() {
        let quiet = std::time::Duration::from_millis(200);
        assert!(
            tokio::time::timeout(quiet, supervised(None)).await.is_err(),
            "with no watch, the branch never fires"
        );

        let (reader, writer) = io::pipe().expect("pipe");
        let watch = bep::supervisor::watch_until_closed(reader).expect("watch");
        let mut stop = Box::pin(supervised(Some(watch)));
        assert!(
            tokio::time::timeout(quiet, &mut stop).await.is_err(),
            "an open pipe keeps the proxy serving"
        );
        drop(writer);
        let closed = tokio::time::timeout(std::time::Duration::from_secs(10), stop)
            .await
            .expect("a closed pipe stops the proxy");
        assert!(closed.is_ok(), "{closed:?}");
    }

    // BEP-069 (Gatehouse §6.10): a browser-flow sign-in renews under the
    // App secret that the build embeds. With no secret, the renewal is
    // refused `github_sign_in_required` before GitHub is called. With one,
    // the exchange carries it. A run-time value overrides the embedded one.
    #[test]
    fn a_browser_sign_in_renews_under_the_embedded_secret() {
        let keychain = MemoryKeychain::default();
        keychain
            .write(
                &Metadata {
                    account: "octocat".into(),
                    instance: INSTANCE.into(),
                    flow: Flow::Browser,
                    token_expires_at: 1_000,
                    refresh_expires_at: 100_000,
                },
                &Material {
                    instance: INSTANCE.into(),
                    access_token: "ghu_held".into(),
                    refresh_token: "ghr_held".into(),
                },
            )
            .unwrap();
        let unset = GitHubTokenEndpoint::with_secret(
            rustls::RootCertStore::empty(),
            client_secret(None, None),
        )
        .unwrap();
        // `RenewError::SignInRequired` is the refusal the proxy audits as
        // `github_sign_in_required`.
        assert_eq!(
            signin::renew(&keychain, &unset, INSTANCE, 2_000).unwrap_err(),
            signin::RenewError::SignInRequired
        );
        assert!(unset.refresh_body(Flow::Browser, "ghr_held").is_err());
        let device = unset.refresh_body(Flow::Device, "ghr_held").unwrap();
        assert!(!device.contains("client_secret"), "{}", *device);

        let set = GitHubTokenEndpoint::with_secret(
            rustls::RootCertStore::empty(),
            client_secret(Some("embedded+secret"), None),
        )
        .unwrap();
        let body = set.refresh_body(Flow::Browser, "ghr_held").unwrap();
        assert!(
            body.contains("&client_secret=embedded%2Bsecret"),
            "{}",
            *body
        );
        assert!(body.contains("refresh_token=ghr_held"), "{}", *body);

        let chosen = |built_in, run_time: Option<&str>| {
            client_secret(built_in, run_time.map(str::to_owned)).map(|s| s.to_string())
        };
        assert_eq!(chosen(Some("embedded"), None).as_deref(), Some("embedded"));
        assert_eq!(
            chosen(Some("embedded"), Some("override")).as_deref(),
            Some("override")
        );
        assert_eq!(
            chosen(Some("embedded"), Some("")).as_deref(),
            Some("embedded")
        );
        assert_eq!(chosen(Some(""), None), None);
        assert_eq!(chosen(None, None), None);
    }

    /// A store whose keys are exportable, as the macOS login keychain
    /// makes a key for the program that generated it. The roles in `held`
    /// are the exception: their keys are non-exportable. The keys are held
    /// under the custody rule of `build`.
    struct ExportableStore {
        build: keys::Build,
        held: Vec<Role>,
        pairs: Mutex<std::collections::HashMap<Role, Arc<rcgen::KeyPair>>>,
    }

    /// A key of an [`ExportableStore`].
    struct ExportableKey {
        role: Role,
        pair: Arc<rcgen::KeyPair>,
        build: keys::Build,
        exportable: bool,
    }

    impl ExportableStore {
        fn new(build: keys::Build) -> Self {
            Self {
                build,
                held: Vec::new(),
                pairs: Mutex::default(),
            }
        }

        /// A store that holds a key for each role, as a debug build left
        /// them. The keys of the roles in `held` are non-exportable.
        fn holding_every_key(build: keys::Build, held: &[Role]) -> Self {
            let mut store = Self::new(build);
            store.held = held.to_vec();
            for role in Role::ALL {
                store.pairs.lock().unwrap().insert(
                    role,
                    Arc::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()),
                );
            }
            store
        }

        fn key(&self, role: Role, pair: Arc<rcgen::KeyPair>) -> ExportableKey {
            ExportableKey {
                role,
                pair,
                build: self.build,
                exportable: !self.held.contains(&role),
            }
        }
    }

    impl HeldKey for ExportableKey {
        fn role(&self) -> Role {
            self.role
        }

        fn public(&self) -> ProxyPublicKey {
            ProxyPublicKey::from_sec1_bytes(self.pair.public_key_raw()).unwrap()
        }

        fn exportable(&self) -> bool {
            self.exportable
        }

        fn build(&self) -> keys::Build {
            self.build
        }

        fn agree(&self, _peer: &ProxyPublicKey) -> Result<Zeroizing<Vec<u8>>, KeyError> {
            Err(KeyError::Store {
                role: self.role,
                detail: "an exportable test key does no key agreement".into(),
            })
        }

        fn probe(&self) -> Result<(), KeyError> {
            Ok(())
        }
    }

    impl CaKey for ExportableKey {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
            rcgen::SigningKey::sign(&*self.pair, msg).map_err(|err| KeyError::Store {
                role: self.role,
                detail: err.to_string(),
            })
        }
    }

    impl KeyStore for ExportableStore {
        type Key = ExportableKey;

        fn find(&self, role: Role) -> Result<Option<ExportableKey>, KeyError> {
            let pair = self.pairs.lock().unwrap().get(&role).cloned();
            Ok(pair.map(|pair| self.key(role, pair)))
        }

        fn generate_in(&self, role: Role, slot: Slot) -> Result<ExportableKey, KeyError> {
            assert_eq!(slot, Slot::Held, "this test store holds one slot");
            let pair =
                Arc::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap());
            let key = self.key(role, Arc::clone(&pair));
            // The keychain's generation site takes the same decision, and
            // holds no key it refuses.
            keys::keep_generated(&key)?;
            self.pairs.lock().unwrap().insert(role, pair);
            Ok(key)
        }

        fn remove_in(&self, role: Role, slot: Slot) -> Result<(), KeyError> {
            if slot == Slot::Held {
                self.pairs.lock().unwrap().remove(&role);
            }
            Ok(())
        }

        fn holds_in(&self, role: Role, slot: Slot) -> Result<bool, KeyError> {
            Ok(slot == Slot::Held && self.pairs.lock().unwrap().contains_key(&role))
        }

        fn kid_in(&self, role: Role, slot: Slot) -> Result<Option<String>, KeyError> {
            if slot != Slot::Held {
                return Ok(None);
            }
            Ok(self.find(role)?.map(|key| key.public().kid()))
        }

        fn relabel(&self, role: Role, _from: Slot, _to: Slot) -> Result<(), KeyError> {
            Err(KeyError::Store {
                role,
                detail: "this test store moves no key".into(),
            })
        }
    }

    /// A store that holds the keys of an [`ExportableStore`] and makes no
    /// new key.
    struct NoNewKeyStore(ExportableStore);

    impl KeyStore for NoNewKeyStore {
        type Key = ExportableKey;

        fn find(&self, role: Role) -> Result<Option<ExportableKey>, KeyError> {
            self.0.find(role)
        }

        fn generate_in(&self, role: Role, _slot: Slot) -> Result<ExportableKey, KeyError> {
            Err(KeyError::Store {
                role,
                detail: "the keychain is locked".into(),
            })
        }

        fn remove_in(&self, role: Role, slot: Slot) -> Result<(), KeyError> {
            self.0.remove_in(role, slot)
        }

        fn holds_in(&self, role: Role, slot: Slot) -> Result<bool, KeyError> {
            self.0.holds_in(role, slot)
        }

        fn kid_in(&self, role: Role, slot: Slot) -> Result<Option<String>, KeyError> {
            self.0.kid_in(role, slot)
        }

        fn relabel(&self, role: Role, from: Slot, to: Slot) -> Result<(), KeyError> {
            self.0.relabel(role, from, to)
        }
    }

    // BEP-060: a replacement that makes no new key keeps the old key and the
    // identity file as they were, and names the cause, not the same command.
    #[test]
    fn replace_key_failure_keeps_the_old_key_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/identity.json");
        let store = ExportableStore::new(keys::Build::Debug);
        let (keys, _root) = start(&store, &path, &[]).unwrap();
        let old = keys.sealing.public();
        let published = std::fs::read(&path).unwrap();

        let store = NoNewKeyStore(store);
        let (code, log) = logged(|| replace_key(&store, Role::Sealing, &path, &[]));
        assert_eq!(code, ExitCode::FAILURE);
        assert_eq!(std::fs::read(&path).unwrap(), published);
        assert_eq!(
            store.find(Role::Sealing).unwrap().unwrap().public(),
            old,
            "the old key is still held"
        );
        assert_eq!(
            log.matches("generated no new proxy key and kept the old key")
                .count(),
            1,
            "{log}"
        );
        assert!(log.contains("role=sealing"), "{log}");

        let Err(err) = keys::replace(&store, Role::Sealing) else {
            panic!("the replacement made a key");
        };
        let message = replace_failure(Role::Sealing, &err);
        assert_eq!(
            message,
            "The sealing key was not replaced, because no new key was made: the key store failed for the sealing key: the keychain is locked. The old key is still in use."
        );
        assert!(!message.contains("again"), "{message}");
    }

    /// A store that holds the keys of an [`ExportableStore`] under the
    /// role's label, and the other slots beside them. It does not remove an
    /// old key that a replacement moved aside.
    struct KeepsOldStore {
        inner: ExportableStore,
        side: Mutex<std::collections::HashMap<(Role, Slot), Arc<rcgen::KeyPair>>>,
    }

    impl KeepsOldStore {
        fn take(&self, role: Role, slot: Slot) -> Option<Arc<rcgen::KeyPair>> {
            if slot == Slot::Held {
                self.inner.pairs.lock().unwrap().remove(&role)
            } else {
                self.side.lock().unwrap().remove(&(role, slot))
            }
        }

        fn put(&self, role: Role, slot: Slot, pair: Arc<rcgen::KeyPair>) {
            if slot == Slot::Held {
                self.inner.pairs.lock().unwrap().insert(role, pair);
            } else {
                self.side.lock().unwrap().insert((role, slot), pair);
            }
        }
    }

    impl KeyStore for KeepsOldStore {
        type Key = ExportableKey;

        fn find(&self, role: Role) -> Result<Option<ExportableKey>, KeyError> {
            self.inner.find(role)
        }

        fn generate_in(&self, role: Role, slot: Slot) -> Result<ExportableKey, KeyError> {
            let pair =
                Arc::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap());
            let key = self.inner.key(role, Arc::clone(&pair));
            keys::keep_generated(&key)?;
            self.put(role, slot, pair);
            Ok(key)
        }

        fn remove_in(&self, role: Role, slot: Slot) -> Result<(), KeyError> {
            if slot == Slot::Old && self.side.lock().unwrap().contains_key(&(role, slot)) {
                return Err(KeyError::Store {
                    role,
                    detail: "the keychain is locked".into(),
                });
            }
            self.take(role, slot);
            Ok(())
        }

        fn holds_in(&self, role: Role, slot: Slot) -> Result<bool, KeyError> {
            Ok(if slot == Slot::Held {
                self.inner.pairs.lock().unwrap().contains_key(&role)
            } else {
                self.side.lock().unwrap().contains_key(&(role, slot))
            })
        }

        fn kid_in(&self, role: Role, slot: Slot) -> Result<Option<String>, KeyError> {
            if slot == Slot::Held {
                return self.inner.kid_in(role, slot);
            }
            let pair = self.side.lock().unwrap().get(&(role, slot)).cloned();
            Ok(pair.map(|pair| self.inner.key(role, pair).public().kid()))
        }

        fn relabel(&self, role: Role, from: Slot, to: Slot) -> Result<(), KeyError> {
            if let Some(pair) = self.take(role, from) {
                self.put(role, to, pair);
            }
            Ok(())
        }
    }

    // BEP-060: a replacement that keeps the old key publishes the new key
    // and exits non-zero, so a script does not read it as finished.
    #[test]
    fn replace_key_exits_non_zero_when_the_old_key_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/identity.json");
        let store = ExportableStore::new(keys::Build::Debug);
        let (keys, _root) = start(&store, &path, &[]).unwrap();
        let old = keys.sealing.public();
        drop(keys);
        let published = std::fs::read(&path).unwrap();

        let store = KeepsOldStore {
            inner: store,
            side: Mutex::default(),
        };
        let code = replace_key(&store, Role::Sealing, &path, &[]);
        assert_eq!(code, ExitCode::FAILURE);
        let new = store.find(Role::Sealing).unwrap().unwrap().public();
        assert_ne!(new, old, "the new key is in use");
        assert!(
            store
                .side
                .lock()
                .unwrap()
                .contains_key(&(Role::Sealing, Slot::Old)),
            "the old key stays"
        );
        assert_ne!(
            std::fs::read(&path).unwrap(),
            published,
            "the new key is published"
        );
    }

    // BEP-014, BEP-059, BEP-060: a release build refuses a new key that the
    // keychain made exportable. The message says that a key was made and
    // refused, not that none was made, and the old key stays in use.
    #[test]
    fn replace_key_refusal_of_an_exportable_key_keeps_the_old_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/identity.json");
        let store = KeepsOldStore {
            inner: ExportableStore::holding_every_key(keys::Build::Release, &[]),
            side: Mutex::default(),
        };
        let old = store.find(Role::Sealing).unwrap().unwrap().public();

        let (code, log) = logged(|| replace_key(&store, Role::Sealing, &path, &[]));
        assert_eq!(code, ExitCode::FAILURE);
        assert!(!path.exists(), "no identity file is written");
        assert_eq!(store.find(Role::Sealing).unwrap().unwrap().public(), old);
        assert!(store.side.lock().unwrap().is_empty(), "no new key is kept");
        assert_eq!(
            log.matches("refused the new proxy key and kept the old key")
                .count(),
            1,
            "{log}"
        );

        let Err(err) = keys::replace(&store, Role::Sealing) else {
            panic!("the replacement kept an exportable key");
        };
        assert_eq!(
            replace_failure(Role::Sealing, &err),
            "The sealing key was not replaced. A new key was made. The keychain made it exportable. A release build does not keep an exportable key, so bep removed the new key. The old key is still in use."
        );
    }

    // BEP-060: an old key that an earlier replacement moved aside and that
    // did not move back is reported as no key in use.
    #[test]
    fn replace_key_names_an_old_key_not_put_back() {
        let cause = KeyError::Store {
            role: Role::Sealing,
            detail: "the keychain is locked".into(),
        };
        let message = replace_failure(Role::Sealing, &ReplaceError::Recover(cause));
        assert_eq!(
            message,
            "The sealing key was not replaced. An earlier `bep --replace-key sealing` stopped before it finished, and its old key was not put back: the key store failed for the sealing key: the keychain is locked. The proxy has no sealing key now. Run `bep --replace-key sealing` again to put the old key back and replace it."
        );
        assert!(!message.contains("still in use"), "{message}");
    }

    // BEP-060: a failed generation for a role whose label held no key says
    // that the proxy has no key, not that an old key is in use.
    #[test]
    fn replace_key_names_no_key_when_none_was_held() {
        let store = NoNewKeyStore(ExportableStore::new(keys::Build::Debug));
        let Err(err) = keys::replace(&store, Role::Sealing) else {
            panic!("the replacement made a key");
        };
        assert!(matches!(err, ReplaceError::NoKey(_)), "{err}");
        let message = replace_failure(Role::Sealing, &err);
        assert_eq!(
            message,
            "The sealing key was not replaced, because no new key was made: the key store failed for the sealing key: the keychain is locked. The proxy has no sealing key now. Run `bep --replace-key sealing` again to make a new one."
        );
        assert!(!message.contains("still in use"), "{message}");
    }

    // BEP-060: a store that did not answer the check for keys left aside is
    // named as that, and not as an earlier replacement that stopped.
    #[test]
    fn replace_key_names_an_unanswered_check() {
        let cause = KeyError::Store {
            role: Role::Sealing,
            detail: "the keychain is locked".into(),
        };
        let message = replace_failure(Role::Sealing, &ReplaceError::Check(cause));
        assert_eq!(
            message,
            "The sealing key was not replaced. The proxy has no sealing key now. The keychain did not say whether an earlier `bep --replace-key sealing` left keys aside: the key store failed for the sealing key: the keychain is locked. Nothing was changed."
        );
        assert!(!message.contains("stopped"), "{message}");
    }

    // BEP-014, BEP-060: an exportable new key that the keychain did not
    // remove is not reported as removed.
    #[test]
    fn replace_key_names_an_exportable_key_not_removed() {
        let err = ReplaceError::Exportable {
            refused: KeyError::Exportable {
                role: Role::Sealing,
                removed: false,
            },
            held: true,
        };
        let message = replace_failure(Role::Sealing, &err);
        assert_eq!(
            message,
            "The sealing key was not replaced. A new key was made. The keychain made it exportable. A release build does not use an exportable key. bep did not remove the new key from the keychain, so it is still there beside the old key. The proxy does not use it. The old key is still in use."
        );
        assert!(!message.contains("bep removed"), "{message}");
    }

    // BEP-014, BEP-060: a refused exportable key for a role whose label held
    // no key says that the proxy has no key, not that an old key is in use.
    #[test]
    fn replace_key_names_an_exportable_key_when_none_was_held() {
        for (removed, expected) in [
            (
                true,
                "The sealing key was not replaced. A new key was made. The keychain made it exportable. A release build does not keep an exportable key, so bep removed the new key. The proxy has no sealing key now.",
            ),
            (
                false,
                "The sealing key was not replaced. A new key was made. The keychain made it exportable. A release build does not use an exportable key. bep did not remove the new key from the keychain. The proxy does not use it. The proxy has no sealing key now.",
            ),
        ] {
            let err = ReplaceError::Exportable {
                refused: KeyError::Exportable {
                    role: Role::Sealing,
                    removed,
                },
                held: false,
            };
            let message = replace_failure(Role::Sealing, &err);
            assert_eq!(message, expected);
            assert!(!message.contains("old key"), "{message}");
        }
    }

    // BEP-060: a failed move for a role whose label held no key says that
    // the proxy has no key, not that an old key was not put back.
    #[test]
    fn replace_key_names_a_failed_move_when_none_was_held() {
        let cause = KeyError::Store {
            role: Role::Sealing,
            detail: "the keychain is locked".into(),
        };
        let message = replace_failure(Role::Sealing, &ReplaceError::MoveNoKey(cause));
        assert_eq!(
            message,
            "The sealing key was not replaced: the key store failed for the sealing key: the keychain is locked. The proxy has no sealing key now. Run `bep --replace-key sealing` again to make a new one."
        );
        assert!(!message.contains("put back"), "{message}");
        assert!(!message.contains("still in use"), "{message}");
    }

    // BEP-060: a key set aside alone that the identity file does not say
    // is in use is kept, and the message names the unread identity.
    #[test]
    fn replace_key_names_an_unread_identity() {
        let message = replace_failure(Role::Sealing, &ReplaceError::Unread);
        assert_eq!(
            message,
            "The sealing key was not replaced. The proxy has no sealing key now. An earlier `bep --replace-key sealing` set a sealing key aside in the keychain. bep did not read which sealing key the identity file names, so it did not check whether that key is the one in use. Nothing was changed. Correct the problem above, then run `bep --replace-key sealing` again."
        );
    }

    // BEP-060: a failed cleanup for a role whose label held no key says that
    // the proxy has no key, not that an old key is in use.
    #[test]
    fn replace_key_names_a_failed_cleanup_when_none_was_held() {
        let cause = KeyError::Store {
            role: Role::Sealing,
            detail: "the keychain is locked".into(),
        };
        let message = replace_failure(Role::Sealing, &ReplaceError::RemoveNoKey(cause));
        assert_eq!(
            message,
            "The sealing key was not replaced: the key store failed for the sealing key: the keychain is locked. The proxy has no sealing key now. Run `bep --replace-key sealing` again to make a new one."
        );
        assert!(!message.contains("still in use"), "{message}");
    }

    // BEP-060: an old key that the store did not remove is named, with the
    // one command that removes it.
    #[test]
    fn replace_key_names_an_old_key_not_removed() {
        let cause = KeyError::Store {
            role: Role::Sealing,
            detail: "the keychain is locked".into(),
        };
        assert_eq!(
            old_key_kept(Role::Sealing, &cause),
            "The old sealing key was not removed: the key store failed for the sealing key: the keychain is locked. The proxy does not use it. Run `bep --replace-key sealing` again to make another new key and remove the old one."
        );
    }

    /// Runs `f` under a subscriber at the default level. Gives what it
    /// logged.
    fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl io::Write for Buf {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        let out = tracing::subscriber::with_default(subscriber, f);
        let bytes = buf.0.lock().unwrap().clone();
        (out, String::from_utf8(bytes).unwrap())
    }

    fn kept_exportable(role: Role) -> String {
        format!(
            "kept the proxy's {role} key although the keychain made it exportable: this is a debug build, and a release build refuses it"
        )
    }

    // BEP-014, BEP-059: the macOS login keychain lets the program that made
    // a key export it. A debug build keeps such a key, warns once for each
    // role at each start, and serves with it.
    #[test]
    fn a_debug_build_starts_with_exportable_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/identity.json");
        let store = ExportableStore::new(keys::Build::Debug);
        for start_number in 1..=2 {
            let ((), log) = logged(|| {
                let (keys, root) = start(&store, &path, &[]).unwrap();
                assert!(keys.signing.exportable());
                // As `serve` does: the signing CA under the published root,
                // which issues a leaf that a box validates.
                let at = SystemTime::now();
                let ca = Ca::with_root(&keys.root, &keys.signing, root.clone(), at).unwrap();
                let leaf = ca.issue_leaf("api.github.com", at).unwrap();
                assert!(validates(root.der(), &leaf, "api.github.com", at));
                let published = Identity::read(&path).unwrap();
                assert_eq!(published.key(Role::Root).unwrap(), keys.root.public());
            });
            for role in Role::ALL {
                assert_eq!(
                    log.matches(&kept_exportable(role)).count(),
                    1,
                    "start {start_number}, {role}: {log}"
                );
            }
        }
    }

    // BEP-014, BEP-059: a release build refuses an exportable key where the
    // keychain generates it, and when a debug build left it in the keychain:
    // at the CA for the root and signing keys, and at load for the sealing
    // key. It writes no warning.
    #[test]
    fn a_release_build_refuses_an_exportable_key_at_both_sites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bep/identity.json");

        let store = ExportableStore::new(keys::Build::Release);
        let (refused, log) = logged(|| start(&store, &path, &[]).map(drop).unwrap_err());
        assert_eq!(
            refused,
            "The proxy did not start: the keychain made the new sealing key exportable. This build does not use an exportable key."
        );
        assert!(
            !log.contains("although the keychain made it exportable"),
            "{log}"
        );
        assert!(store.pairs.lock().unwrap().is_empty(), "no key is held");
        assert!(!path.exists());

        let store = ExportableStore::holding_every_key(keys::Build::Release, &[Role::Sealing]);
        let (refused, log) = logged(|| start(&store, &path, &[]).map(drop).unwrap_err());
        assert_eq!(
            refused,
            "The proxy did not start: the proxy root key is exportable, so the proxy does not use it for a CA."
        );
        assert!(
            !log.contains("although the keychain made it exportable"),
            "{log}"
        );
        assert!(!path.exists());

        let store =
            ExportableStore::holding_every_key(keys::Build::Release, &[Role::Root, Role::Signing]);
        let (refused, log) = logged(|| start(&store, &path, &[]).map(drop).unwrap_err());
        assert_eq!(
            refused,
            "The proxy did not start: the keychain holds the proxy's sealing key as exportable, and a release build does not use an exportable key. Run `bep --replace-key sealing` to make a new one. Boxes created before then must be re-created."
        );
        assert!(
            !log.contains("although the keychain made it exportable"),
            "{log}"
        );
        assert_eq!(
            store.pairs.lock().unwrap().len(),
            3,
            "the store keeps its keys"
        );
        assert!(!path.exists());
    }

    // BEP-088, BEP-089: on Linux, `bep` and `bep --replace-key` run on the
    // Linux key store. With no TPM, the keys go to Secret Service.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_start_runs_on_the_linux_key_store() {
        use bep::linux_store::LinuxStore;
        use bep::tpm::TpmStore;

        let tmp = tempfile::tempdir().unwrap();
        let items = bep::secret_items::MemoryItems::default();
        let path = tmp.path().join("identity.json");
        let store = || {
            LinuxStore::new(
                TpmStore::new(tmp.path().join("tpm"), "device:/nonexistent/tpm"),
                bep::secret_service::SecretService::with_items(items.clone()),
            )
        };
        let identity = path.to_str().unwrap();
        let count_items = || items.len();

        let args = Args::try_parse_from(["bep", "--identity", identity]).unwrap();
        assert_eq!(run(&store(), &args), ExitCode::SUCCESS);
        assert!(path.exists(), "the start publishes the identity");
        assert_eq!(count_items(), 3, "one key in Secret Service for each role");
        let kids = || {
            let identity: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            Role::ALL.map(|role| identity[role.as_str()]["kid"].as_str().unwrap().to_owned())
        };
        let first = kids();

        // The next start loads the same keys.
        assert_eq!(run(&store(), &args), ExitCode::SUCCESS);
        assert_eq!(kids(), first);
        assert_eq!(count_items(), 3);

        let replace =
            Args::try_parse_from(["bep", "--identity", identity, "--replace-key", "sealing"])
                .unwrap();
        assert_eq!(run(&store(), &replace), ExitCode::SUCCESS);
        let replaced = kids();
        assert_ne!(replaced[0], first[0]);
        assert_eq!(replaced[1..], first[1..]);
        assert_eq!(count_items(), 3);
    }

    fn acme_app() -> Narrowing {
        client_config::github_scope::narrowing(&[
            "github:repo:acme/app:contents:ro".to_owned(),
            "github:repo:acme/app:workflows:rw".to_owned(),
        ])
        .unwrap()
        .unwrap()
    }

    #[test]
    fn the_scoped_body_names_the_owner_repositories_and_permissions() {
        let body: serde_json::Value =
            serde_json::from_str(&scoped_body("ghu_t", &acme_app())).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "access_token": "ghu_t",
                "target": "acme",
                "repositories": ["app"],
                "permissions": {"contents": "read", "metadata": "read", "workflows": "write"},
            })
        );
    }

    fn reply(selection: &str, permissions: &serde_json::Value) -> Vec<u8> {
        serde_json::json!({
            "token": "ghu_narrowed",
            "expires_at": "2026-12-10T18:00:00Z",
            "installation": {
                "permissions": permissions,
                "repository_selection": selection,
            },
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_scoped_reply_is_taken_only_with_exactly_the_permissions_asked() {
        let asked =
            serde_json::json!({"contents": "read", "metadata": "read", "workflows": "write"});
        let narrowed = read_scoped_reply(200, &reply("selected", &asked), &acme_app()).unwrap();
        assert_eq!(narrowed.token, "ghu_narrowed");
        assert_eq!(narrowed.expires_at, Some(1_796_925_600));

        let fewer = serde_json::json!({"contents": "read", "metadata": "read"});
        read_scoped_reply(200, &reply("selected", &fewer), &acme_app()).unwrap_err();
        let wider =
            serde_json::json!({"contents": "write", "metadata": "read", "workflows": "write"});
        read_scoped_reply(200, &reply("selected", &wider), &acme_app()).unwrap_err();
        read_scoped_reply(200, &reply("all", &asked), &acme_app()).unwrap_err();
        assert!(matches!(
            read_scoped_reply(422, b"{}", &acme_app()),
            Err(RefreshError::Refused(_))
        ));
    }

    #[test]
    fn utc_seconds_reads_only_a_utc_rfc_3339_time() {
        assert_eq!(utc_seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(utc_seconds("2026-12-10T18:00:00Z"), Some(1_796_925_600));
        assert_eq!(utc_seconds("2026-12-10T18:00:00+01:00"), None);
        assert_eq!(utc_seconds("2026-13-10T18:00:00Z"), None);
        assert_eq!(utc_seconds("soon"), None);
    }

    #[test]
    fn narrowing_needs_the_client_secret() {
        let roots = rustls::RootCertStore::empty();
        let endpoint = GitHubTokenEndpoint::with_secret(roots, None).unwrap();
        assert!(matches!(
            endpoint.narrow("ghu_t", &acme_app()),
            Err(RefreshError::Failed(_))
        ));
    }
}
