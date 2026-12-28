//! Credential modules and the upstream authorities each module's credential is good for.
//!
//! A sealed member binds the module's identifier and host-set version, so any change to a host
//! set needs a new version.

use std::fmt;

/// The default HTTPS port. Every module authority carries it, so no host set has a plaintext
/// authority.
pub const HTTPS_PORT: u16 = 443;

/// One upstream authority: a DNS host name and a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Authority {
    /// The lowercase DNS name, with no trailing dot.
    pub host: &'static str,
    pub port: u16,
}

impl fmt::Display for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// A credential module: its identifier, host-set version and host set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Module {
    pub id: &'static str,
    pub host_set_version: u32,
    pub hosts: &'static [Authority],
}

impl Module {
    /// Whether `authority` is in this module's host set.
    #[must_use]
    pub fn admits(&self, authority: &Authority) -> bool {
        self.hosts.contains(authority)
    }
}

/// The host names of the module `id`, without their ports. None for an identifier that names no
/// module.
#[must_use]
pub fn host_names(id: &str) -> Vec<String> {
    let hosts = if id == GITHUB.id { GITHUB.hosts } else { &[] };
    hosts
        .iter()
        .map(|authority| authority.host.to_owned())
        .collect()
}

/// The GitHub module, host set v1.
pub const GITHUB: Module = Module {
    id: "github",
    host_set_version: 1,
    hosts: &[
        Authority {
            host: "github.com",
            port: HTTPS_PORT,
        },
        Authority {
            host: "api.github.com",
            port: HTTPS_PORT,
        },
        Authority {
            host: "uploads.github.com",
            port: HTTPS_PORT,
        },
        Authority {
            host: "codeload.github.com",
            port: HTTPS_PORT,
        },
    ],
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_v1_host_set_is_the_four_github_authorities_at_443() {
        let hosts: Vec<String> = GITHUB.hosts.iter().map(ToString::to_string).collect();
        assert_eq!(
            hosts,
            [
                "github.com:443",
                "api.github.com:443",
                "uploads.github.com:443",
                "codeload.github.com:443",
            ]
        );
        assert_eq!(GITHUB.id, "github");
        assert_eq!(GITHUB.host_set_version, 1);
        assert!(!GITHUB.admits(&Authority {
            host: "api.github.com",
            port: 80
        }));
    }
}
