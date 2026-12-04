//! Trusted CA certificates: reading, checking and the canonical form.
//!
//! A box's `trusted_cas` and `infrastructure_cas` list CA certificates,
//! each as one canonical PEM block. This module reads a source's text (PEM
//! with one or more `CERTIFICATE` blocks, or one DER certificate), checks
//! that each certificate is a CA within its validity, and writes the
//! canonical form. Every function is pure: the caller reads files and
//! stores, and passes the time to check validity against.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Where one `trusted_cas` item of a layer reads its certificates from:
/// exactly one of `keychain`, `file` or `pem`, each a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustedCaSource {
    /// `keychain = "<name>"`: the certificate the host's native store
    /// holds under that name.
    Keychain(String),
    /// `file = "<path>"`: a PEM file, or one DER certificate. A relative
    /// path is relative to the directory of the file that names it.
    File(String),
    /// `pem = "<text>"`: the certificates themselves, as PEM.
    Pem(String),
}

/// The keys a `trusted_cas` item may set.
pub const SOURCE_KEYS: [&str; 3] = ["keychain", "file", "pem"];

impl TrustedCaSource {
    /// The source an item of a layer's `trusted_cas` names.
    ///
    /// # Errors
    ///
    /// A message, in the user's words, when the item is not a table with
    /// exactly one of `keychain`, `file` or `pem`, set to a string.
    pub fn from_value(item: &toml::Value) -> Result<Self, String> {
        let toml::Value::Table(table) = item else {
            return Err(format!(
                "is {}, but each item is a table that sets one of `keychain`, `file` or `pem`",
                crate::expand::value_words(item)
            ));
        };
        if let Some(key) = table.keys().find(|k| !SOURCE_KEYS.contains(&k.as_str())) {
            return Err(format!(
                "sets `{key}`, but an item sets only one of `keychain`, `file` or `pem`"
            ));
        }
        let mut keys = table.iter();
        let (Some((key, value)), None) = (keys.next(), keys.next()) else {
            return Err(
                "must set exactly one of `keychain`, `file` or `pem`, and sets none or more than one"
                    .to_owned(),
            );
        };
        let Some(text) = value.as_str() else {
            return Err(format!(
                "sets `{key}` to {}, but `{key}` takes a string",
                crate::expand::value_words(value)
            ));
        };
        let text = text.to_owned();
        Ok(match key.as_str() {
            "keychain" => Self::Keychain(text),
            "file" => Self::File(text),
            _ => Self::Pem(text),
        })
    }

    /// The item as the user wrote it, for a message: `file = "ca.pem"`.
    /// A `pem` item is not quoted whole.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::Keychain(name) => format!("`keychain = {name:?}`"),
            Self::File(path) => format!("`file = {path:?}`"),
            Self::Pem(_) => "a `pem` item".to_owned(),
        }
    }
}

/// Why a source's certificates are not trusted CAs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaProblem {
    /// The text holds no certificate.
    NoCertificate,
    /// A PEM block is not a certificate. Carries its label, such as
    /// `PRIVATE KEY`.
    NotCertificate(String),
    /// The text is neither PEM nor one DER certificate, or a certificate
    /// does not parse. Carries the parser's words.
    Unreadable(String),
    /// A certificate is not a CA: it has no basic constraints with
    /// `cA = true`. Carries its subject.
    NotCa(String),
    /// A CA certificate's key usage leaves out `keyCertSign`, so it cannot
    /// sign the certificates it would vouch for. Carries its subject.
    NoKeyCertSign(String),
    /// A certificate's validity ended. Carries its subject and the end.
    Expired { subject: String, not_after: String },
    /// A certificate's validity has not begun. Carries its subject and the
    /// start.
    NotYetValid { subject: String, not_before: String },
}

impl fmt::Display for CaProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Every text from the certificate or the file is shown escaped: a
        // subject can hold any character, a terminal's control sequences
        // and line breaks included.
        match self {
            Self::NoCertificate => write!(f, "it holds no certificate"),
            Self::NotCertificate(label) => write!(
                f,
                "it holds a `{}` block, and only `CERTIFICATE` blocks are read",
                shown_text(label)
            ),
            Self::Unreadable(why) => {
                write!(f, "it is not a readable certificate: {}", shown_text(why))
            }
            Self::NotCa(subject) => write!(
                f,
                "the certificate `{}` is not a CA certificate (its basic \
                 constraints do not say `CA:TRUE`)",
                shown_text(subject)
            ),
            Self::NoKeyCertSign(subject) => write!(
                f,
                "the certificate `{}` cannot sign certificates (its key \
                 usage does not include `keyCertSign`)",
                shown_text(subject)
            ),
            Self::Expired { subject, not_after } => write!(
                f,
                "the certificate `{}` expired at {not_after}",
                shown_text(subject)
            ),
            Self::NotYetValid {
                subject,
                not_before,
            } => write!(
                f,
                "the certificate `{}` is not valid until {not_before}",
                shown_text(subject)
            ),
        }
    }
}

/// `text` as a message shows it: each control character, and each
/// character that reorders or hides text on a terminal (bidirectional
/// overrides and isolates, zero-width marks), written as its `\u{..}`
/// escape, so text from a certificate or a path can neither move the
/// cursor, end the line, nor look like other text. Every other character
/// stays as it is.
#[must_use]
pub fn shown_text(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
    };
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

impl std::error::Error for CaProblem {}

/// What a box's CA list shows of one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaFacts {
    /// The subject's distinguished name.
    pub subject: String,
    /// The issuer's distinguished name.
    pub issuer: String,
    /// The end of the validity, RFC 3339 in UTC.
    pub not_after: String,
    /// The SHA-256 fingerprint of the DER, uppercase hex pairs joined by
    /// colons.
    pub fingerprint: String,
    /// Whether the issuer's name is the subject's: a root, or a
    /// certificate its own key reissued.
    pub self_issued: bool,
}

/// The DER certificates of `input`: the `CERTIFICATE` blocks of a PEM
/// text, in order, or `input` itself when it is one DER certificate.
///
/// # Errors
///
/// [`CaProblem::NotCertificate`] for a PEM block of another kind, such as
/// a private key. [`CaProblem::NoCertificate`] when there is none.
/// [`CaProblem::Unreadable`] when `input` is neither PEM nor one DER
/// certificate.
pub fn certificates(input: &[u8]) -> Result<Vec<Vec<u8>>, CaProblem> {
    if !contains(input, b"-----BEGIN") {
        if input.iter().all(u8::is_ascii_whitespace) {
            return Err(CaProblem::NoCertificate);
        }
        return match x509_parser::parse_x509_certificate(input) {
            Ok(([], _)) => Ok(vec![input.to_vec()]),
            Ok(_) => Err(CaProblem::Unreadable(
                "bytes follow the DER certificate".to_owned(),
            )),
            Err(e) => Err(CaProblem::Unreadable(e.to_string())),
        };
    }
    let mut ders = Vec::new();
    // A file written on Windows ends its lines in CR LF.
    let text: Vec<u8> = input.iter().copied().filter(|b| *b != b'\r').collect();
    for block in x509_parser::pem::Pem::iter_from_buffer(&text) {
        let block = block.map_err(|e| CaProblem::Unreadable(e.to_string()))?;
        if block.label != "CERTIFICATE" {
            return Err(CaProblem::NotCertificate(block.label));
        }
        ders.push(block.contents);
    }
    if ders.is_empty() {
        return Err(CaProblem::NoCertificate);
    }
    Ok(ders)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn parse(der: &[u8]) -> Result<x509_parser::certificate::X509Certificate<'_>, CaProblem> {
    match x509_parser::parse_x509_certificate(der) {
        Ok(([], cert)) => Ok(cert),
        Ok(_) => Err(CaProblem::Unreadable(
            "bytes follow the certificate".to_owned(),
        )),
        Err(e) => Err(CaProblem::Unreadable(e.to_string())),
    }
}

/// Checks that `der` is a CA certificate within its validity at `now`,
/// in seconds since the Unix epoch, whose key usage, when it has one,
/// includes `keyCertSign`.
///
/// # Errors
///
/// [`CaProblem::Unreadable`], [`CaProblem::NotCa`],
/// [`CaProblem::NoKeyCertSign`], [`CaProblem::Expired`] or
/// [`CaProblem::NotYetValid`].
pub fn check_ca(der: &[u8], now: i64) -> Result<(), CaProblem> {
    let cert = parse(der)?;
    let subject = cert.subject().to_string();
    let is_ca = cert
        .basic_constraints()
        .map_err(|e| CaProblem::Unreadable(e.to_string()))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(CaProblem::NotCa(subject));
    }
    // RFC 5280: with no key usage extension, the key may sign certificates.
    let can_sign = cert
        .key_usage()
        .map_err(|e| CaProblem::Unreadable(e.to_string()))?
        .is_none_or(|ku| ku.value.key_cert_sign());
    if !can_sign {
        return Err(CaProblem::NoKeyCertSign(subject));
    }
    let validity = cert.validity();
    if now < validity.not_before.timestamp() {
        return Err(CaProblem::NotYetValid {
            subject,
            not_before: rfc3339(validity.not_before.timestamp()),
        });
    }
    if now > validity.not_after.timestamp() {
        return Err(CaProblem::Expired {
            subject,
            not_after: rfc3339(validity.not_after.timestamp()),
        });
    }
    Ok(())
}

/// The canonical PEM of the certificate `der`: one `CERTIFICATE` block,
/// base64 in lines of 64 characters, each line and the end line ending in
/// a line feed.
#[must_use]
pub fn canonical_pem(der: &[u8]) -> String {
    let body = STANDARD.encode(der);
    let mut pem = String::with_capacity(body.len() + body.len() / 64 + 64);
    pem.push_str(PEM_BEGIN);
    pem.push('\n');
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    pem
}

/// The canonical PEM of each certificate of `input`, in order, each once,
/// after [`certificates`] reads them and [`check_ca`] checks each at
/// `now`.
///
/// # Errors
///
/// The first problem of [`certificates`] or [`check_ca`].
pub fn canonical_cas(input: &[u8], now: i64) -> Result<Vec<String>, CaProblem> {
    let mut out: Vec<String> = Vec::new();
    for der in certificates(input)? {
        check_ca(&der, now)?;
        let pem = canonical_pem(&der);
        if !out.contains(&pem) {
            out.push(pem);
        }
    }
    Ok(out)
}

/// The DER of `pem` when it is exactly one certificate in canonical form,
/// as [`canonical_pem`] writes it. `None` otherwise.
#[must_use]
pub fn canonical_der(pem: &str) -> Option<Vec<u8>> {
    let body = pem
        .strip_prefix(PEM_BEGIN)?
        .strip_prefix('\n')?
        .strip_suffix('\n')?
        .strip_suffix(PEM_END)?;
    let joined: String = body.split('\n').collect();
    let der = STANDARD.decode(joined).ok()?;
    (canonical_pem(&der) == pem).then_some(der)
}

/// Checks a `pem` of an expanded spec: exactly one certificate in
/// canonical form, a CA within its validity at `now`. Gives its DER.
///
/// # Errors
///
/// [`CaProblem::Unreadable`] when the text is not one canonical
/// certificate, or the problem of [`check_ca`].
pub fn check_canonical(pem: &str, now: i64) -> Result<Vec<u8>, CaProblem> {
    let der = canonical_der(pem).ok_or_else(|| {
        CaProblem::Unreadable("it is not one certificate in canonical PEM".to_owned())
    })?;
    check_ca(&der, now)?;
    Ok(der)
}

/// The SHA-256 fingerprint of `der`: uppercase hex pairs joined by
/// colons, the form `openssl x509 -fingerprint -sha256` prints.
#[must_use]
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The facts a CA list shows of the certificate `der`.
///
/// # Errors
///
/// [`CaProblem::Unreadable`] when it does not parse.
pub fn describe(der: &[u8]) -> Result<CaFacts, CaProblem> {
    let cert = parse(der)?;
    Ok(CaFacts {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_after: rfc3339(cert.validity().not_after.timestamp()),
        fingerprint: fingerprint(der),
        self_issued: cert.subject().as_raw() == cert.issuer().as_raw(),
    })
}

/// The index of each certificate of `ders` that is not self-issued and
/// whose issuer is the subject of no certificate of `ders`: an
/// intermediate whose root the list does not hold. A certificate that does
/// not parse is not named.
#[must_use]
pub fn unanchored_intermediates(ders: &[Vec<u8>]) -> Vec<usize> {
    let certs: Vec<Option<_>> = ders.iter().map(|d| parse(d).ok()).collect();
    let subjects: Vec<&[u8]> = certs
        .iter()
        .flatten()
        .map(|c| c.subject().as_raw())
        .collect();
    certs
        .iter()
        .enumerate()
        .filter_map(|(i, cert)| {
            let cert = cert.as_ref()?;
            let issuer = cert.issuer().as_raw();
            let anchored = issuer == cert.subject().as_raw() || subjects.contains(&issuer);
            (!anchored).then_some(i)
        })
        .collect()
}

/// `secs` since the Unix epoch as RFC 3339 in UTC, to the second.
fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Days to a civil date in the proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Certificates minted for tests.
#[cfg(test)]
pub(crate) mod test_certs {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        date_time_ymd,
    };

    /// 2026-06-01T00:00:00Z.
    pub(crate) const NOW: i64 = 1_780_272_000;

    /// One minted certificate, with what signs under it.
    pub(crate) struct Minted {
        pub der: Vec<u8>,
        pub pem: String,
        pub key: KeyPair,
        params: CertificateParams,
    }

    /// The parameters of a certificate for `cn`, valid from `from` to `to`.
    pub(crate) fn params(
        cn: &str,
        ca: bool,
        from: (i32, u8, u8),
        to: (i32, u8, u8),
    ) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.is_ca = if ca {
            IsCa::Ca(BasicConstraints::Unconstrained)
        } else {
            IsCa::ExplicitNoCa
        };
        p.not_before = date_time_ymd(from.0, from.1, from.2);
        p.not_after = date_time_ymd(to.0, to.1, to.2);
        p
    }

    pub(crate) fn self_signed(p: CertificateParams) -> Minted {
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Minted {
            der: cert.der().to_vec(),
            pem: cert.pem(),
            key,
            params: p,
        }
    }

    /// A root CA for `cn`, valid from 2020 to 2040.
    pub(crate) fn root(cn: &str) -> Minted {
        self_signed(params(cn, true, (2020, 1, 1), (2040, 1, 1)))
    }

    pub(crate) fn signed(p: CertificateParams, by: &Minted) -> Minted {
        let key = KeyPair::generate().unwrap();
        let issuer = Issuer::from_params(&by.params, &by.key);
        let cert = p.signed_by(&key, &issuer).unwrap();
        Minted {
            der: cert.der().to_vec(),
            pem: cert.pem(),
            key,
            params: p,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_certs::{NOW, params, root, self_signed, signed};
    use super::*;
    use rcgen::IsCa;

    #[test]
    fn a_ca_reads_from_pem_and_der_to_one_canonical_form() {
        let ca = root("Example Root");
        let canonical = canonical_pem(&ca.der);
        assert!(canonical.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(canonical.ends_with("\n-----END CERTIFICATE-----\n"));
        assert!(canonical.lines().all(|l| l.len() <= 64));
        // rcgen's PEM, CRLF line ends and DER all give the same text.
        let crlf = ca.pem.replace('\n', "\r\n");
        for input in [ca.pem.as_bytes(), crlf.as_bytes(), ca.der.as_slice()] {
            assert_eq!(canonical_cas(input, NOW).unwrap(), vec![canonical.clone()]);
        }
        assert_eq!(canonical_der(&canonical).as_deref(), Some(&ca.der[..]));
        assert_eq!(check_canonical(&canonical, NOW).unwrap(), ca.der);
        // A PEM that is not canonical is not accepted as stored.
        assert!(canonical_der(&crlf).is_none());
        assert!(check_canonical(&format!("{canonical}{canonical}"), NOW).is_err());
    }

    #[test]
    fn a_pem_file_gives_each_certificate_once_in_order() {
        let a = root("A");
        let b = root("B");
        let text = format!("# bundle\n{}\n{}{}", a.pem, b.pem, a.pem);
        assert_eq!(
            canonical_cas(text.as_bytes(), NOW).unwrap(),
            vec![canonical_pem(&a.der), canonical_pem(&b.der)]
        );
    }

    #[test]
    fn a_private_key_or_garbage_is_refused() {
        let ca = root("A");
        let with_key = format!("{}{}", ca.pem, ca.key.serialize_pem());
        assert!(matches!(
            canonical_cas(with_key.as_bytes(), NOW),
            Err(CaProblem::NotCertificate(label)) if label == "PRIVATE KEY"
        ));
        assert_eq!(canonical_cas(b"  \n", NOW), Err(CaProblem::NoCertificate));
        assert!(matches!(
            canonical_cas(b"not a certificate", NOW),
            Err(CaProblem::Unreadable(_))
        ));
        let mut trailing = ca.der.clone();
        trailing.push(0);
        assert!(matches!(
            canonical_cas(&trailing, NOW),
            Err(CaProblem::Unreadable(_))
        ));
    }

    #[test]
    fn a_leaf_an_expired_and_a_future_certificate_are_refused() {
        let leaf = self_signed(params("leaf", false, (2020, 1, 1), (2040, 1, 1)));
        assert!(matches!(check_ca(&leaf.der, NOW), Err(CaProblem::NotCa(s)) if s == "CN=leaf"));
        let mut no_bc = params("nobc", false, (2020, 1, 1), (2040, 1, 1));
        no_bc.is_ca = IsCa::NoCa;
        let no_bc = self_signed(no_bc);
        assert!(matches!(
            check_ca(&no_bc.der, NOW),
            Err(CaProblem::NotCa(_))
        ));
        let old = self_signed(params("old", true, (2010, 1, 1), (2020, 1, 1)));
        assert_eq!(
            check_ca(&old.der, NOW),
            Err(CaProblem::Expired {
                subject: "CN=old".to_owned(),
                not_after: "2020-01-01T00:00:00Z".to_owned()
            })
        );
        let future = self_signed(params("future", true, (2030, 1, 1), (2040, 1, 1)));
        assert!(matches!(
            check_ca(&future.der, NOW),
            Err(CaProblem::NotYetValid { .. })
        ));
        // A bundle with one bad certificate is refused whole.
        let good = root("good");
        let bundle = format!("{}{}", good.pem, leaf.pem);
        assert!(canonical_cas(bundle.as_bytes(), NOW).is_err());
    }

    // A CA's key usage, when present, must include keyCertSign. With no key
    // usage the key may sign anything.
    #[test]
    fn a_ca_whose_key_usage_omits_key_cert_sign_is_refused() {
        use rcgen::KeyUsagePurpose;

        let mut no_sign = params("nosign", true, (2020, 1, 1), (2040, 1, 1));
        no_sign.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        assert_eq!(
            check_ca(&self_signed(no_sign).der, NOW),
            Err(CaProblem::NoKeyCertSign("CN=nosign".to_owned()))
        );
        let mut sign = params("sign", true, (2020, 1, 1), (2040, 1, 1));
        sign.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        assert_eq!(check_ca(&self_signed(sign).der, NOW), Ok(()));
        let absent = params("absent", true, (2020, 1, 1), (2040, 1, 1));
        assert!(absent.key_usages.is_empty());
        assert_eq!(check_ca(&self_signed(absent).der, NOW), Ok(()));
    }

    #[test]
    fn describe_names_subject_issuer_expiry_and_fingerprint() {
        let ca = root("Example Root");
        let int = signed(params("Example Int", true, (2021, 1, 1), (2035, 6, 1)), &ca);
        let facts = describe(&int.der).unwrap();
        assert_eq!(facts.subject, "CN=Example Int");
        assert_eq!(facts.issuer, "CN=Example Root");
        assert_eq!(facts.not_after, "2035-06-01T00:00:00Z");
        assert!(!facts.self_issued);
        assert!(describe(&ca.der).unwrap().self_issued);
        let fp = facts.fingerprint;
        assert_eq!(fp.len(), 32 * 3 - 1);
        assert!(fp.split(':').all(|p| {
            p.len() == 2
                && p.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        }));
    }

    #[test]
    fn an_intermediate_without_its_issuer_is_named() {
        let ca = root("Root");
        let int = signed(params("Int", true, (2021, 1, 1), (2035, 1, 1)), &ca);
        let other = root("Other");
        assert_eq!(
            unanchored_intermediates(&[int.der.clone(), other.der.clone()]),
            vec![0]
        );
        assert!(unanchored_intermediates(&[ca.der.clone(), int.der.clone()]).is_empty());
        assert!(unanchored_intermediates(&[int.der.clone(), ca.der.clone()]).is_empty());
        assert!(unanchored_intermediates(&[ca.der]).is_empty());
    }

    #[test]
    fn rfc3339_formats_utc_seconds() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(NOW), "2026-06-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400 + 3661), "2000-02-29T01:01:01Z");
    }

    #[test]
    fn a_source_item_has_exactly_one_string_key() {
        let item = |s: &str| -> toml::Value { toml::Value::Table(toml::from_str(s).unwrap()) };
        assert_eq!(
            TrustedCaSource::from_value(&item("keychain = \"Corp Root\"")),
            Ok(TrustedCaSource::Keychain("Corp Root".to_owned()))
        );
        assert_eq!(
            TrustedCaSource::from_value(&item("file = \"ca.pem\"")),
            Ok(TrustedCaSource::File("ca.pem".to_owned()))
        );
        assert_eq!(
            TrustedCaSource::from_value(&item("pem = \"x\"")),
            Ok(TrustedCaSource::Pem("x".to_owned()))
        );
        for bad in ["file = \"a\"\npem = \"b\"", "", "path = \"a\"", "file = 1"] {
            assert!(TrustedCaSource::from_value(&item(bad)).is_err(), "{bad}");
        }
        assert!(TrustedCaSource::from_value(&toml::Value::String("ca.pem".into())).is_err());
    }

    // A subject, a label or a reason that holds a terminal's control
    // sequences, a line break or a bidirectional override is shown
    // escaped, so it cannot act on the terminal or forge a line.
    #[test]
    fn a_problem_shows_certificate_text_escaped() {
        assert_eq!(shown_text("CN=Corp Root"), "CN=Corp Root");
        assert_eq!(
            shown_text("CN=\u{1b}]52;c;eA==\u{7}\nerror: forged\u{202E}"),
            "CN=\\u{1b}]52;c;eA==\\u{7}\\u{a}error: forged\\u{202e}"
        );
        let shown = CaProblem::NotCa("CN=\u{1b}[2K\r ok".to_owned()).to_string();
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.contains("CN=\\u{1b}[2K\\u{d} ok"), "{shown}");
        let label = CaProblem::NotCertificate("KEY\n".to_owned()).to_string();
        assert!(!label.chars().any(char::is_control), "{label:?}");
    }
}
