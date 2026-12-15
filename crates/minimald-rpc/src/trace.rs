//! W3C `traceparent` trace context carried in the SSH channel environment.

/// Channel-environment variable that carries the [`traceparent`] value.
///
/// [`traceparent`]: TraceContext::traceparent
pub const TRACEPARENT_ENV: &str = "TRACEPARENT";

/// Channel-environment variable a client sets to [`OTEL_OFF`] when its telemetry is off. The
/// daemon then records nothing under the request and keeps its command line out of its records.
pub const OTEL_ENV: &str = "MINIMAL_OTEL";

/// The only value of [`OTEL_ENV`] that is an opt-out.
pub const OTEL_OFF: &str = "off";

/// The opt-out as the originator address of a `direct-tcpip` open, which has no channel env.
pub const OTEL_OFF_ORIGINATOR: &str = "MINIMAL_OTEL=off";

/// Whether a channel's environment carries [`OTEL_ENV`] = [`OTEL_OFF`].
#[must_use]
pub fn opted_out(env: &std::collections::BTreeMap<String, String>) -> bool {
    env.get(OTEL_ENV).is_some_and(|v| v == OTEL_OFF)
}

/// A 16-byte trace id shared by every span of an operation, and this span's 8-byte id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    /// W3C trace-flags byte, masked to [`DEFINED_FLAGS`].
    flags: u8,
}

const SAMPLED: u8 = 0x01;

/// Version 00 defines only `sampled`. The header forbids a sender to emit other bits, so every
/// flags byte entering a context is masked to these, as the OTel SDK propagator does.
const DEFINED_FLAGS: u8 = SAMPLED;

/// `00-` + 32 hex + `-` + 16 hex + `-` + 2 hex.
const TRACEPARENT_LEN: usize = 55;

impl TraceContext {
    /// Mints a sampled context with random non-zero ids.
    pub fn mint() -> Self {
        Self {
            trace_id: non_zero_random(),
            span_id: non_zero_random(),
            flags: SAMPLED,
        }
    }

    /// A context in the same trace with a fresh span id.
    #[must_use]
    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: non_zero_random(),
            flags: self.flags,
        }
    }

    /// This context with the `sampled` flag cleared.
    #[must_use]
    pub fn unsampled(self) -> Self {
        Self { flags: 0, ..self }
    }

    /// A context from raw ids, with the flags masked to [`DEFINED_FLAGS`].
    pub fn from_parts(trace_id: [u8; 16], span_id: [u8; 8], flags: u8) -> Self {
        Self {
            trace_id,
            span_id,
            flags: flags & DEFINED_FLAGS,
        }
    }

    /// The raw `(trace_id, span_id, flags)`.
    pub fn parts(&self) -> ([u8; 16], [u8; 8], u8) {
        (self.trace_id, self.span_id, self.flags)
    }

    /// The 32-lowercase-hex trace id (the OTLP `trace_id` form).
    pub fn trace_id_hex(&self) -> String {
        hex::encode(self.trace_id)
    }

    /// The 16-lowercase-hex span id (the OTLP `span_id` form).
    pub fn span_id_hex(&self) -> String {
        hex::encode(self.span_id)
    }

    /// The W3C `traceparent` value `00-{trace_id}-{span_id}-{flags}`.
    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id_hex(),
            self.span_id_hex(),
            self.flags
        )
    }

    /// Parses exactly the 55-byte version-00 form in lowercase hex with neither id all zero, and
    /// returns `None` for anything else. The flags are masked to [`DEFINED_FLAGS`].
    ///
    /// Higher versions are rejected although W3C Trace Context 3.2.4 says a receiver should parse
    /// them by their version-00 prefix. No other version is published, every forwarding site
    /// re-emits `00` through this function, and callers mint a fresh trace on `None`.
    pub fn parse_traceparent(value: &str) -> Option<Self> {
        let v = value.as_bytes();
        if v.len() != TRACEPARENT_LEN
            || !v.starts_with(b"00-")
            || v.get(35) != Some(&b'-')
            || v.get(52) != Some(&b'-')
        {
            return None;
        }
        let trace_id = lower_hex::<16>(v.get(3..35)?)?;
        let span_id = lower_hex::<8>(v.get(36..52)?)?;
        let [flags] = lower_hex::<1>(v.get(53..55)?)?;
        if trace_id == [0u8; 16] || span_id == [0u8; 8] {
            return None;
        }
        Some(Self {
            trace_id,
            span_id,
            flags: flags & DEFINED_FLAGS,
        })
    }
}

/// Decodes only `[0-9a-f]`, so a number parser's leniency (`+`, spaces, uppercase) never applies.
fn lower_hex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, &[hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *byte = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

/// All-zero ids are the W3C and OTLP invalid sentinel, so they are re-drawn.
fn non_zero_random<const N: usize>() -> [u8; N] {
    loop {
        let bytes: [u8; N] = rand::random();
        if bytes != [0u8; N] {
            return bytes;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_ids_have_otlp_shapes() {
        let ctx = TraceContext::mint();
        assert_eq!(ctx.trace_id_hex().len(), 32);
        assert_eq!(ctx.span_id_hex().len(), 16);
        assert!(ctx.trace_id_hex().chars().all(|c| c.is_ascii_hexdigit()));
        let tp = ctx.traceparent();
        assert_eq!(tp.len(), 2 + 1 + 32 + 1 + 16 + 1 + 2);
        assert!(tp.starts_with("00-") && tp.ends_with("-01"), "got: {tp}");
    }

    #[test]
    fn the_opt_out_marker_is_off_and_nothing_else() {
        let env = |pairs: &[(&str, &str)]| -> std::collections::BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert!(opted_out(&env(&[(OTEL_ENV, OTEL_OFF)])));
        assert!(opted_out(&env(&[
            (OTEL_ENV, "off"),
            (TRACEPARENT_ENV, "x")
        ])));
        assert!(!opted_out(&env(&[])));
        assert!(!opted_out(&env(&[(OTEL_ENV, "on")])));
        assert!(!opted_out(&env(&[(OTEL_ENV, "OFF")])));
        assert!(!opted_out(&env(&[(OTEL_ENV, "")])));
        assert_eq!(OTEL_OFF_ORIGINATOR, format!("{OTEL_ENV}={OTEL_OFF}"));

        let ctx = TraceContext::mint();
        let off = ctx.unsampled();
        assert_eq!(off.trace_id_hex(), ctx.trace_id_hex());
        assert_eq!(off.span_id_hex(), ctx.span_id_hex());
        assert!(off.traceparent().ends_with("-00"));
        assert!(off.child().traceparent().ends_with("-00"));
    }

    #[test]
    fn traceparent_round_trips() {
        let ctx = TraceContext::mint();
        let parsed = TraceContext::parse_traceparent(&ctx.traceparent()).unwrap();
        assert_eq!(parsed, ctx);
    }

    #[test]
    fn child_shares_the_trace_and_changes_the_span() {
        let parent = TraceContext::mint();
        let child = parent.child();
        assert_eq!(child.trace_id_hex(), parent.trace_id_hex());
        assert_ne!(child.span_id_hex(), parent.span_id_hex());
    }

    #[test]
    fn malformed_traceparents_parse_to_none() {
        for bad in [
            "",
            "00",
            "garbage",
            "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c8031-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319g-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b71692033-01",
            "00-00000000000000000000000000000000-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-xx",
            "00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-B7AD6B7169203331-01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-0A",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-+1",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-+f",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331- 1",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-1 ",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331--1",
            "00-+af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "00_0af7651916cd43dd8448eb211c80319c_b7ad6b7169203331_01",
            "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01\n",
            " 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        ] {
            assert!(
                TraceContext::parse_traceparent(bad).is_none(),
                "should reject: {bad}"
            );
        }
    }

    #[test]
    fn versions_other_than_00_are_rejected_by_policy() {
        for tp in [
            "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "fe-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01-extra",
        ] {
            assert!(TraceContext::parse_traceparent(tp).is_none(), "{tp}");
        }
    }

    #[test]
    fn reserved_flag_bits_are_masked_on_parse_and_from_parts() {
        let prefix = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331";
        for (given, kept) in [
            ("ff", "01"),
            ("fe", "00"),
            ("03", "01"),
            ("fd", "01"),
            ("02", "00"),
        ] {
            let ctx = TraceContext::parse_traceparent(&format!("{prefix}-{given}")).unwrap();
            assert_eq!(
                ctx.traceparent(),
                format!("{prefix}-{kept}"),
                "flags {given}"
            );
            assert_eq!(ctx.child().parts().2, u8::from_str_radix(kept, 16).unwrap());
        }
        let (t, s, _) = TraceContext::mint().parts();
        assert_eq!(TraceContext::from_parts(t, s, 0xfd).parts().2, 0x01);
        assert_eq!(TraceContext::from_parts(t, s, 0xfe).parts().2, 0x00);
        assert!(
            TraceContext::from_parts(t, s, 0xff)
                .traceparent()
                .ends_with("-01")
        );
    }

    #[test]
    fn parsed_flags_are_preserved_not_rewritten_to_sampled() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
        let ctx = TraceContext::parse_traceparent(tp).unwrap();
        assert_eq!(ctx.traceparent(), tp);
        assert!(ctx.child().traceparent().ends_with("-00"));
    }
}
