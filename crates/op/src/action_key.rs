//! The action key of a package build: a digest of the build box as it is realised.
//!
//! A spec hash names a build by its recipe and the recipes of its whole dependency closure. The
//! action key names it by what actually runs: the spec's own fields, the content of every layer
//! its box mounts in the order the box links them, the box's environment, and its network. Two
//! builds with the same action key run the same box.
//!
//! This is shadow only. With [RECORD_ACTION_KEY_ENV] set to `1`, each package build logs its
//! [BoxManifest] and action key in a `box manifest` event. Nothing looks a key up, and no build
//! is skipped or reused because of one.

use std::collections::HashMap;
use std::path::PathBuf;

use sandbox::config::{Config, LayerName};

/// The environment variable that turns on computing and logging the action key of each package
/// build. It is on only when set to `1`.
pub const RECORD_ACTION_KEY_ENV: &str = "MINIMAL_RECORD_ACTION_KEY";

/// Bumped to change every action key at once.
pub const KEY_EPOCH: u32 = 1;

const ACTION_KEY_CONTEXT: &str = "minimal action key v1";
const BOX_ENV_CONTEXT: &str = "minimal box env digest v1";
const VERSION_PREFIX: &str = "v1:";

/// Whether [RECORD_ACTION_KEY_ENV] asks for action keys.
#[must_use]
pub fn record_action_key_enabled() -> bool {
    std::env::var(RECORD_ACTION_KEY_ENV).is_ok_and(|v| v == "1")
}

/// What a layer a build box mounts is: the dependency it comes from and the digest of its tree.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LayerIdent {
    /// The package name of the dependency.
    pub name: String,
    /// The outputs mounted, sorted, when the layer is a subset of the package's outputs. Empty
    /// for the whole package.
    pub outputs: Vec<String>,
    /// The layer's tree digest (`lcache::tree_digest`), or `None` when it is not known.
    pub tree_digest: Option<String>,
}

/// A layer of a [BoxManifest]. `ident` is `None` for an unnamed layer, which only has a host
/// path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ManifestLayer {
    pub ident: Option<LayerIdent>,
}

/// The description of a package build's box that its action key is computed from.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct BoxManifest {
    pub key_epoch: u32,
    /// The target the build runs for, such as `amd64/linux`.
    pub arch: String,
    /// The spec's own-field digest (`graph::own_spec_digest`), hex, or `None` when it could not
    /// be computed.
    pub own_digest: Option<String>,
    /// The mounted layers, in the order the box links them. The first layer to ship a path wins
    /// it, so the order is part of the box.
    pub layers: Vec<ManifestLayer>,
    /// The digest of the box's environment: see [box_env_digest].
    pub box_env_digest: String,
    pub needs_dns: bool,
    pub needs_internet: bool,
    /// The box shows files of the host that nothing here describes: the internal mirror layer, or
    /// a host path or file bound read-only.
    pub host_files: bool,
}

/// Why a [BoxManifest] has no action key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoKey {
    /// The spec's own digest is missing.
    OwnDigest,
    /// The layer at this position is not described.
    UnknownLayer(usize),
    /// The layer at this position has no tree digest.
    LayerDigest(usize),
    /// The box shows host files whose content is not known.
    HostFiles,
}

impl BoxManifest {
    /// The action key, `v1:` and the hex of a keyed BLAKE3 hash over the manifest's fields, each
    /// framed with its length.
    ///
    /// # Errors
    ///
    /// The first input that is missing. A key is never computed over a partial box.
    pub fn action_key(&self) -> Result<String, NoKey> {
        let own_digest = self.own_digest.as_deref().ok_or(NoKey::OwnDigest)?;
        if self.host_files {
            return Err(NoKey::HostFiles);
        }
        let mut h = blake3::Hasher::new_derive_key(ACTION_KEY_CONTEXT);
        h.update(&self.key_epoch.to_le_bytes());
        put_bytes(&mut h, self.arch.as_bytes());
        put_bytes(&mut h, own_digest.as_bytes());
        put_len(&mut h, self.layers.len());
        for (i, layer) in self.layers.iter().enumerate() {
            let ident = layer.ident.as_ref().ok_or(NoKey::UnknownLayer(i))?;
            let digest = ident.tree_digest.as_deref().ok_or(NoKey::LayerDigest(i))?;
            put_bytes(&mut h, ident.name.as_bytes());
            put_len(&mut h, ident.outputs.len());
            ident
                .outputs
                .iter()
                .for_each(|o| put_bytes(&mut h, o.as_bytes()));
            put_bytes(&mut h, digest.as_bytes());
        }
        put_bytes(&mut h, self.box_env_digest.as_bytes());
        h.update(&[u8::from(self.needs_dns), u8::from(self.needs_internet)]);
        Ok(format!("{VERSION_PREFIX}{}", h.finalize().to_hex()))
    }

    /// Logs this manifest and its action key, or why it has none, as a `box manifest` event.
    pub fn log(&self, package: &str) {
        let manifest = serde_json_lenient::to_string(self).unwrap_or_default();
        match self.action_key() {
            Ok(key) => tracing::info!(
                package,
                action_key = %key,
                manifest = %manifest,
                "box manifest"
            ),
            Err(missing) => tracing::info!(
                package,
                no_action_key = ?missing,
                manifest = %manifest,
                "box manifest"
            ),
        }
    }
}

fn put_len(h: &mut blake3::Hasher, len: usize) {
    h.update(&(len as u64).to_le_bytes());
}

fn put_bytes(h: &mut blake3::Hasher, bytes: &[u8]) {
    put_len(h, bytes.len());
    h.update(bytes);
}

/// The digest of everything about a box besides its layers that a build can see: the command
/// environment, the user and host names, the host paths bound read-only, and whether the
/// internal mirror layer is linked. Its contents are not hashed, only its presence.
///
/// The box also has a layer the sandbox writes, with `/etc/passwd` and `/etc/group`. It is made
/// from the user name and `HOME` alone, which are both here. Bump [KEY_EPOCH] when what it is made
/// from changes. The resolver of a box that needs DNS is the host's, and is not covered.
#[must_use]
pub fn box_env_digest(config: &Config, cs_mirror: bool) -> String {
    let mut h = blake3::Hasher::new_derive_key(BOX_ENV_CONTEXT);
    let env = config.command_env();
    put_len(&mut h, env.len());
    for (k, v) in &env {
        put_bytes(&mut h, k.as_bytes());
        put_bytes(&mut h, v.as_bytes());
    }
    for name in [&config.username, &config.hostname] {
        match name {
            Some(n) => {
                h.update(&[1]);
                put_bytes(&mut h, n.as_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
    }
    put_len(&mut h, config.read_only_host_paths.len());
    for p in &config.read_only_host_paths {
        put_bytes(&mut h, p.as_os_str().as_encoded_bytes());
    }
    put_len(&mut h, config.read_only_files.len());
    for (host, in_box) in &config.read_only_files {
        put_bytes(&mut h, host.as_os_str().as_encoded_bytes());
        put_bytes(&mut h, in_box.as_bytes());
    }
    h.update(&[u8::from(cs_mirror)]);
    format!("{VERSION_PREFIX}{}", h.finalize().to_hex())
}

/// The manifest of the box `config` describes.
///
/// Its layers are [Config::rootfs] in iteration order, which is the order the sandbox links them
/// (first writer wins), so the key covers the real link order. Each named layer is described by
/// its [LayerName]: the package, the subset outputs, and its tree digest from `tree_digests`.
/// Where a layer sits on the host plays no part. An unnamed layer is not described, so a box with
/// one has no key.
#[must_use]
pub fn box_manifest(
    config: &Config,
    tree_digests: &HashMap<LayerName, String>,
    arch: &str,
    own_digest: Option<blake3::Hash>,
    needs_dns: bool,
    needs_internet: bool,
) -> BoxManifest {
    box_manifest_with(
        config,
        tree_digests,
        arch,
        own_digest,
        needs_dns,
        needs_internet,
        sandbox::cs_mirror_layer().is_some(),
    )
}

/// [box_manifest], told whether the internal mirror layer is linked (`cs_mirror`).
fn box_manifest_with(
    config: &Config,
    tree_digests: &HashMap<LayerName, String>,
    arch: &str,
    own_digest: Option<blake3::Hash>,
    needs_dns: bool,
    needs_internet: bool,
    cs_mirror: bool,
) -> BoxManifest {
    BoxManifest {
        key_epoch: KEY_EPOCH,
        arch: arch.to_string(),
        own_digest: own_digest.map(|d| d.to_hex().to_string()),
        layers: config
            .rootfs
            .iter()
            .map(|layer| ManifestLayer {
                ident: layer.name.as_ref().map(|name| LayerIdent {
                    name: name.package().to_string(),
                    outputs: name.outputs().to_vec(),
                    tree_digest: tree_digests.get(name).cloned(),
                }),
            })
            .collect(),
        box_env_digest: box_env_digest(config, cs_mirror),
        needs_dns,
        needs_internet,
        host_files: cs_mirror
            || !config.read_only_host_paths.is_empty()
            || !config.read_only_files.is_empty(),
    }
}

/// The tree digest of the directory at `path`, walked on a blocking thread. A failure is logged
/// and gives `None`.
pub async fn tree_digest_of_dir(path: PathBuf) -> Option<String> {
    let shown = path.clone();
    match tokio::task::spawn_blocking(move || lcache::tree_digest(&path)).await {
        Ok(Ok(digest)) => Some(digest),
        Ok(Err(err)) => {
            tracing::warn!(path = %shown.display(), error = %err, "could not compute a tree digest");
            None
        }
        Err(err) => {
            tracing::warn!(path = %shown.display(), error = %err, "tree digest task failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox::config::SandboxMapped;

    fn ident(name: &str, digest: &str) -> LayerIdent {
        LayerIdent {
            name: name.into(),
            outputs: Vec::new(),
            tree_digest: Some(digest.into()),
        }
    }

    fn manifest() -> BoxManifest {
        BoxManifest {
            key_epoch: KEY_EPOCH,
            arch: "amd64/linux".into(),
            own_digest: Some("aa".repeat(32)),
            layers: vec![
                ManifestLayer {
                    ident: Some(ident("glibc", "v1:01")),
                },
                ManifestLayer {
                    ident: Some(ident("gcc", "v1:02")),
                },
            ],
            box_env_digest: "v1:03".into(),
            needs_dns: false,
            needs_internet: false,
            host_files: false,
        }
    }

    #[test]
    fn the_key_is_stable_and_versioned() {
        let key = manifest().action_key().unwrap();
        assert_eq!(key, manifest().action_key().unwrap());
        let hex = key.strip_prefix("v1:").expect("v1 prefix");
        assert_eq!(hex.len(), 64);
    }

    #[test]
    fn every_field_changes_the_key() {
        let base = manifest().action_key().unwrap();
        type Change = (&'static str, fn(&mut BoxManifest));
        let changes: [Change; 10] = [
            ("epoch", |m| m.key_epoch += 1),
            ("arch", |m| m.arch = "arm64/linux".into()),
            ("own digest", |m| m.own_digest = Some("bb".repeat(32))),
            ("layer name", |m| {
                m.layers[0].ident.as_mut().unwrap().name = "musl".into();
            }),
            ("layer outputs", |m| {
                m.layers[0].ident.as_mut().unwrap().outputs = vec!["lib".into()];
            }),
            ("layer digest", |m| {
                m.layers[1].ident.as_mut().unwrap().tree_digest = Some("v1:09".into());
            }),
            ("extra layer", |m| {
                m.layers.push(ManifestLayer {
                    ident: Some(ident("zlib", "v1:04")),
                });
            }),
            ("env", |m| m.box_env_digest = "v1:05".into()),
            ("dns", |m| m.needs_dns = true),
            ("internet", |m| m.needs_internet = true),
        ];
        for (what, change) in changes {
            let mut m = manifest();
            change(&mut m);
            assert_ne!(m.action_key().unwrap(), base, "{what} must change the key");
        }
    }

    #[test]
    fn layer_order_changes_the_key() {
        let mut swapped = manifest();
        swapped.layers.swap(0, 1);
        assert_ne!(
            swapped.action_key().unwrap(),
            manifest().action_key().unwrap()
        );
    }

    #[test]
    fn fields_are_framed() {
        // A name and its outputs cannot trade bytes.
        let mut a = manifest();
        a.layers[0].ident.as_mut().unwrap().name = "ab".into();
        let mut b = manifest();
        b.layers[0].ident.as_mut().unwrap().name = "a".into();
        b.layers[0].ident.as_mut().unwrap().outputs = vec!["b".into()];
        assert_ne!(a.action_key().unwrap(), b.action_key().unwrap());
    }

    #[test]
    fn a_missing_input_gives_no_key() {
        let mut m = manifest();
        m.layers[1].ident.as_mut().unwrap().tree_digest = None;
        assert_eq!(m.action_key(), Err(NoKey::LayerDigest(1)));

        let mut m = manifest();
        m.layers[0].ident = None;
        assert_eq!(m.action_key(), Err(NoKey::UnknownLayer(0)));

        let mut m = manifest();
        m.own_digest = None;
        assert_eq!(m.action_key(), Err(NoKey::OwnDigest));
    }

    #[test]
    fn a_box_that_shows_host_files_has_no_key() {
        let own = Some(blake3::hash(b"own"));
        let manifest_of = |config: Config| {
            box_manifest_with(
                &config,
                &HashMap::new(),
                "amd64/linux",
                own,
                false,
                false,
                false,
            )
        };
        assert!(manifest_of(Config::new("pkg")).action_key().is_ok());

        let path = Config::new("pkg").with_read_only_host_paths(["/usr/share/zoneinfo".into()]);
        assert_eq!(manifest_of(path).action_key(), Err(NoKey::HostFiles));

        let file = Config::new("pkg").with_read_only_file("/usr/bin/true", "/fetcher");
        assert_eq!(manifest_of(file).action_key(), Err(NoKey::HostFiles));

        let mirror = box_manifest_with(
            &Config::new("pkg"),
            &HashMap::new(),
            "amd64/linux",
            own,
            false,
            false,
            true,
        );
        assert_eq!(mirror.action_key(), Err(NoKey::HostFiles));
    }

    fn name(package: &str, outputs: &[&str], id: &str) -> LayerName {
        LayerName::new(package, outputs.iter().copied(), id)
    }

    /// A box with `gawk`, `gawk[bin,man]` and `gawk-bootstrap` at the given host paths.
    fn gawk_box(paths: [&str; 3]) -> Config {
        let names = [
            name("gawk-bootstrap", &[], "h2"),
            name("gawk", &["man", "bin"], "h3"),
            name("gawk", &[], "h1"),
        ];
        Config::new("pkg").with_named_rootfs(
            names
                .into_iter()
                .zip(paths)
                .map(|(n, p)| (n, SandboxMapped::Dir(PathBuf::from(p)))),
        )
    }

    fn gawk_digests() -> HashMap<LayerName, String> {
        HashMap::from([
            (name("gawk", &[], "h1"), "v1:01".to_string()),
            (name("gawk", &["bin", "man"], "h3"), "v1:03".to_string()),
            (name("gawk-bootstrap", &[], "h2"), "v1:02".to_string()),
        ])
    }

    #[test]
    fn manifest_layers_follow_the_sandbox_link_order() {
        let unnamed = PathBuf::from("/cache/55/layer");
        let config = gawk_box(["/cache/00/layer", "/tmp/.tmpZZ", "/tmp/.tmpAA"])
            .with_add_rootfs(SandboxMapped::Dir(unnamed));
        let mut digests = gawk_digests();
        digests.remove(&name("gawk-bootstrap", &[], "h2"));

        let m = box_manifest_with(&config, &digests, "amd64/linux", None, false, false, false);

        // Link order: unnamed layers first, then named layers by name, whatever their paths.
        let described: Vec<_> = m
            .layers
            .iter()
            .map(|l| {
                l.ident
                    .as_ref()
                    .map(|i| (i.name.as_str(), i.outputs.join(","), i.tree_digest.clone()))
            })
            .collect();
        assert_eq!(
            described,
            vec![
                None,
                Some(("gawk", String::new(), Some("v1:01".to_string()))),
                Some(("gawk", "bin,man".to_string(), Some("v1:03".to_string()))),
                Some(("gawk-bootstrap", String::new(), None)),
            ]
        );
        assert_eq!(m.action_key(), Err(NoKey::OwnDigest));
        let mut keyed = m.clone();
        keyed.own_digest = Some("aa".repeat(32));
        assert_eq!(keyed.action_key(), Err(NoKey::UnknownLayer(0)));
        keyed.layers.remove(0);
        assert_eq!(keyed.action_key(), Err(NoKey::LayerDigest(2)));
    }

    #[test]
    fn the_key_does_not_follow_host_paths() {
        let own = Some(blake3::hash(b"own"));
        let cached = gawk_box(["/cache/00/layer", "/cache/01/layer", "/cache/02/layer"]);
        let fresh = gawk_box(["/tmp/.tmpZZ-1", "/tmp/.tmpMM-1", "/tmp/.tmpAA-1"]);

        let a = box_manifest_with(
            &cached,
            &gawk_digests(),
            "amd64/linux",
            own,
            false,
            false,
            false,
        );
        let b = box_manifest_with(
            &fresh,
            &gawk_digests(),
            "amd64/linux",
            own,
            false,
            false,
            false,
        );

        assert_eq!(a, b);
        assert!(a.action_key().is_ok());
        assert_eq!(a.action_key(), b.action_key());
    }

    #[test]
    fn the_env_digest_follows_the_box_env() {
        let plain = Config::new("pkg");
        let with_arg = Config::new("pkg").with_build_args([("JOBS", "4")].into_iter());
        assert_eq!(
            box_env_digest(&plain, false),
            box_env_digest(&Config::new("pkg"), false)
        );
        assert_ne!(
            box_env_digest(&plain, false),
            box_env_digest(&with_arg, false)
        );
        assert_ne!(box_env_digest(&plain, false), box_env_digest(&plain, true));
    }

    #[tokio::test]
    async fn a_tree_digest_of_a_missing_dir_is_none() {
        let t = tempfile::TempDir::new().unwrap();
        assert_eq!(tree_digest_of_dir(t.path().join("absent")).await, None);
        assert_eq!(
            tree_digest_of_dir(t.path().to_path_buf()).await,
            Some(lcache::tree_digest(t.path()).unwrap())
        );
    }
}
