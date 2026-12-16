//! A file dump of the zone table the host answerer answers the box zone from.
//!
//! One row per published namespace: its name, the address an A lookup may be told, and whether it
//! is running. The rows come from the same view lookups answer from, so a dump and a lookup
//! agree. The dump is this daemon's own table. It is written at start and on every table
//! change, atomically through a temp file and rename.

use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::box_registry::BoxRegistry;

/// The zone table's file name inside this daemon's state dir.
pub const ZONE_TABLE_FILE: &str = "zone.json";

/// This daemon's zone-table dump path.
#[must_use]
pub fn zone_table_path() -> PathBuf {
    crate::state::host_dir().join(ZONE_TABLE_FILE)
}

/// One row of the dump. `address` is `null` when the name is held at an address the host may not
/// be told.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ZoneRowDump {
    name: String,
    address: Option<std::net::Ipv4Addr>,
    live: bool,
}

/// Starts a background thread that writes the zone table now and on every change. A failed write
/// is logged, never returned, so the dump cannot fail a boot.
///
/// # Errors
///
/// Returns the OS error when the thread cannot be spawned.
pub fn spawn(registry: BoxRegistry) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("minvmd-zone-dump".to_string())
        .spawn(move || dump_loop(registry))
}

/// Subscribes before the first write, so a change that lands during a write waits in the channel
/// instead of being missed.
fn dump_loop(registry: BoxRegistry) {
    let pings = registry.subscribe_table_pings();
    loop {
        if let Err(error) = write_table(&registry) {
            tracing::warn!(
                %error,
                "could not write the zone-table dump; the box zone's table is not \
                 on disk for a bundle to carry"
            );
        }
        if pings.recv().is_err() {
            return;
        }
    }
}

/// Writes through a temp file in the same directory and renames it over the dump, so a reader
/// never sees a torn table.
fn write_table(registry: &BoxRegistry) -> io::Result<()> {
    let rows: Vec<ZoneRowDump> = crate::net::answerer::own_zone_view(registry)
        .rows()
        .map(|(name, row)| ZoneRowDump {
            name: name.to_string(),
            address: row.address,
            live: row.live,
        })
        .collect();
    let json = serde_json_lenient::to_vec_pretty(&rows).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the zone table did not serialize: {error}"),
        )
    })?;
    let path = zone_table_path();
    let staging = path.with_extension("tmp");
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&staging, json)?;
    std::fs::rename(&staging, &path)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use crate::box_registry::BoxRegistration;

    use super::*;

    fn dumped() -> Vec<ZoneRowDump> {
        serde_json_lenient::from_str(
            &std::fs::read_to_string(zone_table_path())
                .expect("the zone-table dump exists where the daemon wrote it"),
        )
        .expect("the zone-table dump parses")
    }

    #[test]
    fn zone_table_dump_carries_every_row_name_address_and_liveness() {
        let dir = tempfile::TempDir::new().expect("a temp dir for the state base");
        // Points `host_dir()` under the temp dir so the test writes nowhere else.
        crate::state::set_state_dir_override(
            paths::DaemonAbsPath::try_new(
                dir.path().to_str().expect("the temp dir's path is UTF-8"),
            )
            .expect("the temp dir's path is absolute"),
        );

        let registry = BoxRegistry::new(switch::DEFAULT_SUBNET);
        write_table(&registry).expect("an empty table writes");
        assert!(dumped().is_empty(), "a fresh table's dump names no rows");

        let web = registry.register(BoxRegistration::new(
            "web",
            Ipv4Addr::new(100, 64, 0, 9),
            Ipv4Addr::new(127, 0, 64, 9),
        ));
        registry.register(BoxRegistration::new(
            "lease-only",
            Ipv4Addr::new(100, 64, 0, 10),
            Ipv4Addr::new(100, 64, 0, 10),
        ));
        write_table(&registry).expect("a full table writes");
        assert_eq!(
            dumped(),
            vec![
                ZoneRowDump {
                    name: "lease-only.min.internal".to_string(),
                    address: None,
                    live: true,
                },
                ZoneRowDump {
                    name: "web.min.internal".to_string(),
                    address: Some(Ipv4Addr::new(127, 0, 64, 9)),
                    live: true,
                },
            ],
            "every row is dumped with its name, address and liveness, in name order"
        );

        assert!(registry.mark_stopped(web.switch_addr()));
        write_table(&registry).expect("a stopped row writes");
        let stopped = dumped();
        assert_eq!(
            stopped
                .iter()
                .find(|row| row.name == "web.min.internal")
                .expect("the stopped row is still held"),
            &ZoneRowDump {
                name: "web.min.internal".to_string(),
                address: Some(Ipv4Addr::new(127, 0, 64, 9)),
                live: false,
            },
            "a stopped namespace dumps live: false"
        );

        assert!(registry.withdraw(web.switch_addr()).is_some());
        write_table(&registry).expect("a withdrawn table writes");
        assert!(
            !dumped().iter().any(|row| row.name == "web.min.internal"),
            "a withdrawn namespace's row is gone from the dump"
        );
    }
}
