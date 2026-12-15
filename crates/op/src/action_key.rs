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
use std::path::{Path, PathBuf};

use sandbox::config::{Config, SandboxMapped};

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

/// A layer of a [BoxManifest]. `ident` is `None` for a layer the caller did not describe.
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

/// The host paths of a box's rootfs layers in the order the sandbox links them: the order of
/// [Config::rootfs], the set the sandbox walks. A file mapping, which the sandbox refuses as a
/// layer, is `None`.
fn layer_paths(config: &Config) -> impl Iterator<Item = Option<&Path>> {
    config.rootfs.iter().map(|l| match &l.mapped {
        SandboxMapped::Dir(p) => Some(p.as_path()),
        SandboxMapped::TempDir(td) => Some(td.path()),
        SandboxMapped::File(_) | SandboxMapped::FileCopy { .. } => None,
    })
}

/// The digest of everything about a box besides its layers that a build can see: the command
/// environment, the user and host names, the host paths bound read-only, and whether the
/// internal mirror layer is linked. Its contents are not hashed, only its presence.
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

/// The manifest of the box `config` describes, with each layer described by `layers`, keyed by
/// the layer's host path.
#[must_use]
pub fn box_manifest(
    config: &Config,
    layers: &HashMap<PathBuf, LayerIdent>,
    arch: &str,
    own_digest: Option<blake3::Hash>,
    needs_dns: bool,
    needs_internet: bool,
) -> BoxManifest {
    BoxManifest {
        key_epoch: KEY_EPOCH,
        arch: arch.to_string(),
        own_digest: own_digest.map(|d| d.to_hex().to_string()),
        layers: layer_paths(config)
            .map(|p| ManifestLayer {
                ident: p.and_then(|p| layers.get(p)).cloned(),
            })
            .collect(),
        box_env_digest: box_env_digest(config, sandbox::cs_mirror_layer().is_some()),
        needs_dns,
        needs_internet,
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
    fn manifest_layers_follow_the_sandbox_link_order() {
        let late = PathBuf::from("/cache/ff/layer");
        let early = PathBuf::from("/cache/0a/layer");
        let unknown = PathBuf::from("/cache/55/layer");
        let config = Config::new("pkg").with_rootfs(
            [late.clone(), unknown.clone(), early.clone()]
                .into_iter()
                .map(SandboxMapped::Dir),
        );
        let layers = HashMap::from([
            (late.clone(), ident("late", "v1:0f")),
            (early.clone(), ident("early", "v1:0a")),
        ]);

        let m = box_manifest(&config, &layers, "amd64/linux", None, false, false);

        let linked: Vec<_> = layer_paths(&config).collect();
        assert_eq!(
            linked,
            vec![
                Some(early.as_path()),
                Some(unknown.as_path()),
                Some(late.as_path())
            ]
        );
        let names: Vec<_> = m
            .layers
            .iter()
            .map(|l| l.ident.as_ref().map(|i| i.name.as_str()))
            .collect();
        assert_eq!(names, vec![Some("early"), None, Some("late")]);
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
