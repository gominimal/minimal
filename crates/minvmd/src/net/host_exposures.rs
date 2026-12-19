//! The ports at which a box reaches the host through `host.min.internal`, read from the
//! `[host-exposures]` table of the client `config.toml`. Each entry has a key of the user's choice
//! and an inline table with a port and a protocol that defaults to `tcp`:
//!
//! ```toml
//! [host-exposures]
//! postgres = { proto = "tcp", port = 5432 }
//! ```
//!
//! The handle re-reads the file when its stat changes, at most once per [`RECHECK`], so an added or
//! removed entry takes effect with no restart. An entry at a port that a Minimal listener holds
//! ([`Holder`]) is refused at load, or shadowed from the next decision if the listener binds later.
//!
//! The shared reader in `client-config` fails closed: a missing or unparsable file gives no
//! exposure and the alias stays closed. An entry that is not a table with a port from 1 to 65535
//! and a protocol of `tcp` or `udp` is skipped and logged.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boxes::core::egress::{IPPROTO_TCP, IPPROTO_UDP};
use client_config::host_exposures::{HOST_EXPOSURES_TABLE, HostExposuresFile};

/// The handle stats the file at most once in this interval, because the gate asks at every frame
/// to the alias.
pub(crate) const RECHECK: Duration = Duration::from_secs(1);

/// An inclusive port range, `(lo, hi)`.
pub(crate) type PortRange = (u16, u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostExposure {
    pub(crate) protocol: u8,
    pub(crate) port: u16,
}

impl HostExposure {
    #[must_use]
    pub const fn tcp(port: u16) -> Self {
        Self {
            protocol: IPPROTO_TCP,
            port,
        }
    }

    #[must_use]
    pub const fn udp(port: u16) -> Self {
        Self {
            protocol: IPPROTO_UDP,
            port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) exposure: HostExposure,
}

/// One of Minimal's own listeners on the host. An entry at a port it holds is never an exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) ports: PortRange,
    /// The IP protocol it holds them for, `None` for both.
    pub(crate) protocol: Option<u8>,
    pub(crate) name: &'static str,
}

impl Holder {
    #[must_use]
    pub(crate) fn holds(&self, exposure: HostExposure) -> bool {
        self.holds_port(exposure.protocol, exposure.port)
    }

    #[must_use]
    pub(crate) fn holds_port(&self, protocol: u8, port: u16) -> bool {
        let (lo, hi) = self.ports;
        lo <= port && port <= hi && self.protocol.is_none_or(|held| held == protocol)
    }
}

pub(crate) const HOSTNAME_PROXY: &str = "the hostname proxy";
pub(crate) const ANSWERER: &str = "the box-name answerer";
pub(crate) const BOX_EGRESS_PROXY: &str = "the Box Egress Proxy";
pub(crate) const BASELINE_ENDPOINT: &str = "a node-plane baseline endpoint at host.min.internal";

#[must_use]
pub(crate) fn minimal_listeners(
    hostname_proxy: &[u16],
    baseline_alias_ports: &[PortRange],
    baseline_protocol: u8,
) -> Vec<Holder> {
    let mut held: Vec<Holder> = hostname_proxy
        .iter()
        .map(|&port| Holder {
            ports: (port, port),
            protocol: None,
            name: HOSTNAME_PROXY,
        })
        .collect();
    let answerer = zoneanswerer::answerer::DEFAULT_ANSWERER_PORT;
    held.push(Holder {
        ports: (answerer, answerer),
        protocol: None,
        name: ANSWERER,
    });
    let proxy = switch::bep_host::PROXY_PORT;
    held.push(Holder {
        ports: (proxy, proxy),
        protocol: None,
        name: BOX_EGRESS_PROXY,
    });
    held.extend(baseline_alias_ports.iter().map(|&ports| Holder {
        ports,
        protocol: Some(baseline_protocol),
        name: BASELINE_ENDPOINT,
    }));
    held
}

#[derive(Clone)]
pub struct HostExposures {
    inner: Arc<Inner>,
}

struct Inner {
    file: Option<HostExposuresFile>,
    recheck: Duration,
    state: Mutex<State>,
}

struct State {
    table: Option<Arc<client_config::host_exposures::HostExposures>>,
    checked: Option<Instant>,
    entries: Arc<[Entry]>,
    held: Vec<Holder>,
    open: Arc<[HostExposure]>,
    // Entries already logged, so each is named once while its holder stays.
    reported: Vec<(String, HostExposure, &'static str)>,
}

impl HostExposures {
    /// With no config dir (no absolute `XDG_CONFIG_HOME` and no home directory) there is no table
    /// and the alias stays closed.
    #[must_use]
    pub fn client_config() -> Self {
        let path = client_config_path();
        match &path {
            Some(path) => tracing::info!(
                config = %path.display(),
                table = HOST_EXPOSURES_TABLE,
                "reading the host exposures from the client config"
            ),
            None => tracing::warn!(
                table = HOST_EXPOSURES_TABLE,
                "found no XDG_CONFIG_HOME and no home directory, so host.min.internal \
                 has no host exposure"
            ),
        }
        match path {
            Some(path) => Self::at(path, RECHECK),
            None => Self::fixed(Vec::new()),
        }
    }

    #[must_use]
    pub fn at(path: PathBuf, recheck: Duration) -> Self {
        Self::new(Some(path), recheck, Vec::new())
    }

    #[must_use]
    pub fn fixed(ports: Vec<HostExposure>) -> Self {
        let entries = ports
            .into_iter()
            .map(|exposure| Entry {
                name: render(&[exposure]),
                exposure,
            })
            .collect();
        Self::new(None, Duration::ZERO, entries)
    }

    fn new(path: Option<PathBuf>, recheck: Duration, entries: Vec<Entry>) -> Self {
        let open: Arc<[HostExposure]> = entries.iter().map(|entry| entry.exposure).collect();
        Self {
            inner: Arc::new(Inner {
                file: path.map(HostExposuresFile::new),
                recheck,
                state: Mutex::new(State {
                    table: None,
                    checked: None,
                    entries: entries.into(),
                    held: Vec::new(),
                    open,
                    reported: Vec::new(),
                }),
            }),
        }
    }

    /// An entry at a held port is not opened. The log names it once while the listener holds the
    /// port, as refused when the entry is new in a load and as shadowed when it was open before.
    #[must_use]
    pub(crate) fn current(&self, held: &[Holder]) -> Arc<[HostExposure]> {
        let loaded = self.reload();
        let mut state = self.lock();
        if loaded.is_none() && state.held == held {
            return Arc::clone(&state.open);
        }
        let before: Arc<[Entry]> = match loaded {
            Some(entries) => std::mem::replace(&mut state.entries, entries),
            None => Arc::clone(&state.entries),
        };
        let entries = Arc::clone(&state.entries);
        let mut open = Vec::with_capacity(entries.len());
        let mut reported = Vec::new();
        for entry in entries.iter() {
            let Some(holder) = held.iter().find(|holder| holder.holds(entry.exposure)) else {
                open.push(entry.exposure);
                continue;
            };
            let key = (entry.name.clone(), entry.exposure, holder.name);
            if !state.reported.contains(&key) {
                let (proto, port) = (proto_name(entry.exposure), entry.exposure.port);
                if before.contains(entry) {
                    tracing::warn!(
                        table = HOST_EXPOSURES_TABLE,
                        entry = %entry.name,
                        proto,
                        port,
                        holder = holder.name,
                        "a Minimal listener now holds the port of a host exposure, so \
                         boxes no longer reach it at host.min.internal"
                    );
                } else {
                    tracing::warn!(
                        table = HOST_EXPOSURES_TABLE,
                        entry = %entry.name,
                        proto,
                        port,
                        holder = holder.name,
                        "refused a host exposure at a port that a Minimal listener holds"
                    );
                }
            }
            reported.push(key);
        }
        state.reported = reported;
        state.held = held.to_vec();
        state.open = open.into();
        Arc::clone(&state.open)
    }

    /// The reader runs outside the handle's lock, so a slow disk stalls only the frame that found
    /// the recheck due.
    fn reload(&self) -> Option<Arc<[Entry]>> {
        let file = self.inner.file.as_ref()?;
        let (first, known) = {
            let mut state = self.lock();
            let now = Instant::now();
            let due = state
                .checked
                .is_none_or(|checked| now.duration_since(checked) >= self.inner.recheck);
            if !due {
                return None;
            }
            // Mark the check taken before the IO, so callers in the meantime keep the current table
            // and do not stat.
            let first = state.checked.is_none();
            state.checked = Some(now);
            (first, state.table.clone())
        };
        let table = file.current();
        if !first
            && known
                .as_ref()
                .is_some_and(|known| Arc::ptr_eq(known, &table))
        {
            return None;
        }
        let entries: Arc<[Entry]> = entries_of(&table).into();
        let mut state = self.lock();
        state.table = Some(table);
        if first || entries != state.entries {
            let ports: Vec<HostExposure> = entries.iter().map(|entry| entry.exposure).collect();
            tracing::info!(
                config = %file.path().display(),
                host_exposure_ports = %render(&ports),
                "read the host exposures for host.min.internal"
            );
        }
        Some(entries)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[must_use]
    pub(crate) fn render(&self) -> String {
        let held = self.lock().held.clone();
        render(&self.current(&held))
    }
}

impl std::fmt::Debug for HostExposures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostExposures")
            .field(
                "path",
                &self.inner.file.as_ref().map(HostExposuresFile::path),
            )
            .finish_non_exhaustive()
    }
}

impl PartialEq for HostExposures {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for HostExposures {}

fn proto_name(exposure: HostExposure) -> &'static str {
    if exposure.protocol == IPPROTO_UDP {
        "udp"
    } else {
        "tcp"
    }
}

fn render(ports: &[HostExposure]) -> String {
    if ports.is_empty() {
        return "(none)".to_string();
    }
    ports
        .iter()
        .map(|&exposure| format!("{}/{}", proto_name(exposure), exposure.port))
        .collect::<Vec<_>>()
        .join(",")
}

fn client_config_path() -> Option<PathBuf> {
    // `paths` takes an absolute `XDG_CONFIG_HOME` first, and stops the
    // process when it then finds no home directory. Check the same order.
    let xdg = std::env::var_os("XDG_CONFIG_HOME").is_some_and(|dir| Path::new(&dir).is_absolute());
    if !xdg {
        std::env::home_dir()?;
    }
    Some(paths::minimal_config_dir_with_override(None).join("config.toml"))
}

fn entries_of(table: &client_config::host_exposures::HostExposures) -> Vec<Entry> {
    let mut entries: Vec<Entry> = table
        .iter()
        .map(|(name, entry)| Entry {
            name: name.to_string(),
            exposure: HostExposure {
                protocol: entry.proto.ip_protocol(),
                port: entry.port,
            },
        })
        .collect();
    entries.sort_unstable_by(|a, b| (a.exposure, &a.name).cmp(&(b.exposure, &b.name)));
    entries
}

#[cfg(test)]
mod tests {
    use super::{HostExposure, HostExposures, client_config_path, entries_of};
    use std::time::Duration;

    fn parse_table(
        text: &str,
    ) -> Result<Vec<super::Entry>, client_config::host_exposures::HostExposuresError> {
        client_config::host_exposures::parse_host_exposures(
            text,
            std::path::Path::new("config.toml"),
        )
        .map(|table| entries_of(&table))
    }

    fn exposures_of(entries: &[super::Entry]) -> Vec<HostExposure> {
        entries.iter().map(|entry| entry.exposure).collect()
    }

    #[test]
    fn host_exposures_read_from_client_config() {
        let entries = parse_table(
            "[host-exposures]\n\
             postgres = { proto = \"tcp\", port = 5432 }\n\
             vite = { port = 5173 }\n\
             dns = { proto = \"udp\", port = 5353 }\n\
             bare = 8080\n\
             range = \"3000-3999\"\n\
             text = \"4200\"\n\
             zero = { port = 0 }\n\
             big = { port = 70000 }\n\
             icmp = { proto = \"icmp\", port = 1 }\n\
             extra = { port = 9000, host = \"x\" }\n\
             noport = { proto = \"tcp\" }\n",
        )
        .unwrap();
        assert_eq!(
            exposures_of(&entries),
            vec![
                HostExposure::tcp(5173),
                HostExposure::tcp(5432),
                HostExposure::udp(5353),
            ]
        );
        assert_eq!(entries[0].name, "vite", "each entry keeps its name");
        assert!(parse_table("[other]\nx = 1\n").unwrap().is_empty());
        assert!(
            parse_table("host-exposures = 8080\n").is_err(),
            "a key that is not a table reads as no table, and the alias stays closed"
        );
        assert!(parse_table("not toml [").is_err());

        if let Some(path) = client_config_path() {
            assert_eq!(
                path,
                paths::minimal_config_dir_with_override(None).join("config.toml")
            );
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let exposures = HostExposures::at(path.clone(), Duration::ZERO);
        assert!(exposures.current(&[]).is_empty(), "no file is no exposure");
        std::fs::write(
            &path,
            "[secrets]\n\n[host-exposures]\ndev = { port = 8080 }\n",
        )
        .unwrap();
        assert_eq!(&*exposures.current(&[]), &[HostExposure::tcp(8080)]);
        std::fs::write(&path, "[host-exposures]\n").unwrap();
        assert!(exposures.current(&[]).is_empty(), "a removed entry closes");
        std::fs::write(&path, "broken [").unwrap();
        assert!(
            exposures.current(&[]).is_empty(),
            "a broken file fails closed"
        );
    }
}
