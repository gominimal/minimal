//! The TPM key store against a real TPM, named by `BEP_TPM_TCTI` (`swtpm` in CI, as
//! `swtpm:host=localhost,port=2321`).
//!
//! The test needs `tpm2-tools` and a TPM. It is ignored by default and returns early when
//! `BEP_TPM_TCTI` is not set. Run it with
//! `BEP_TPM_TCTI=<tcti> cargo nextest run -p bep --run-ignored ignored-only
//! a_tpm_key_is_fixed_exempt_from_lockout_and_needs_its_authorization`.

#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use bep::ca::CaKey as _;
use bep::keys::{HeldKey as _, KeyError, KeyStore as _, Role, Slot};
use bep::tpm::{self, TpmStore, attr};
use p256::ecdsa::signature::Verifier as _;

#[test]
#[ignore = "needs a TPM: set BEP_TPM_TCTI"]
fn a_tpm_key_is_fixed_exempt_from_lockout_and_needs_its_authorization() {
    let Ok(tcti) = std::env::var("BEP_TPM_TCTI") else {
        eprintln!("BEP_TPM_TCTI is not set, so this host has no TPM for the test. Skipped.");
        return;
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let store_dir = dir.path().join("tpm");
    let store = TpmStore::new(store_dir.clone(), tcti.clone());

    let mut publics = Vec::new();
    for role in Role::ALL {
        assert!(store.find(role).expect("find").is_none(), "{role}");
        let key = store.generate(role).expect("generate in the TPM");
        assert!(!key.exportable());

        let bytes = fs::read(store.key_path(role, Slot::Held)).expect("key file");
        let (public, _) = tpm::parse_public(&bytes).expect("public area");
        for bit in [
            attr::FIXED_TPM,
            attr::FIXED_PARENT,
            attr::NO_DA,
            attr::USER_WITH_AUTH,
        ] {
            assert_ne!(public.attributes & bit, 0, "{role}: bit {bit:#x}");
        }
        assert_eq!(public.key, key.public());

        let auth_path = store.auth_path(role, Slot::Held);
        assert!(fs::read(&auth_path).expect("auth file").len() * 8 >= 128);
        let mode = fs::metadata(&auth_path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o077, 0, "{role}: auth file mode {mode:o}");

        use_key(role, &key);
        publics.push((role, key.public()));
    }

    let names: Vec<String> = fs::read_dir(&store_dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| !name.starts_with(".work-"))
        .collect();
    assert_eq!(names.len(), 2 * Role::ALL.len(), "{names:?}");
    assert!(
        names
            .iter()
            .all(|n| n.ends_with(".key") || n.ends_with(".auth")),
        "{names:?}"
    );
    let again = TpmStore::new(store_dir.clone(), tcti.clone());
    for (role, public) in &publics {
        let key = again.find(*role).expect("load").expect("held");
        assert_eq!(key.public(), *public);
        key.probe().expect("probe");
        use_key(*role, &key);
    }

    // The TPM answers TPM_RC_BAD_AUTH in session 1 (`0x000009a2`) only for an object with noDA.
    // An object without it gets TPM_RC_AUTH_FAIL.
    let root_auth_path = store.auth_path(Role::Root, Slot::Held);
    let root_auth = fs::read(&root_auth_path).expect("root auth file");
    // Every byte differs from the real value, whatever bytes it holds.
    let wrong: Vec<u8> = root_auth.iter().map(|b| b ^ 0xa5).collect();
    fs::write(&root_auth_path, &wrong).expect("write");
    for _ in 0..5 {
        let key = again.find(Role::Root).expect("load").expect("held");
        match key.sign(b"wrong authorization") {
            Err(KeyError::Refused { role, detail }) => {
                assert_eq!(role, Role::Root);
                assert!(detail.ends_with("0x000009a2"), "{detail}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    // Without noDA on the root key, the failures above would count toward lockout.
    fs::write(&root_auth_path, &root_auth).expect("restore root auth file");
    let root = again.find(Role::Root).expect("load").expect("held");
    root.probe().expect("no lockout after wrong authorizations");
    use_key(Role::Root, &root);
}

fn use_key(role: Role, key: &bep::tpm::TpmKey) {
    match role {
        Role::Sealing => {
            let peer = loop {
                let mut bytes = [0u8; 32];
                getrandom::fill(&mut bytes).expect("random source");
                if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                    break secret;
                }
            };
            let peer_public =
                bep::seal::ProxyPublicKey::from_sec1_bytes(&peer.public_key().to_sec1_bytes())
                    .expect("a P-256 point");
            let shared = key.agree(&peer_public).expect("ECDH in the TPM");
            let ours = p256::PublicKey::from_sec1_bytes(&key.public().to_sec1_bytes())
                .expect("a P-256 point");
            let expected = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), ours.as_affine());
            assert_eq!(shared.as_slice(), expected.raw_secret_bytes().as_slice());
        }
        Role::Root | Role::Signing => {
            let msg = b"a certificate to sign";
            let der = key.sign(msg).expect("ECDSA in the TPM");
            let signature = p256::ecdsa::Signature::from_der(&der).expect("DER");
            let verifying =
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public().to_sec1_bytes())
                    .expect("a P-256 point");
            verifying
                .verify(msg, &signature)
                .expect("a valid signature");
        }
    }
}
