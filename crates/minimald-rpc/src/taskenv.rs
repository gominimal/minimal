//! A task's `env_vars` as the client resolved them, carried in the SSH channel environment.
//!
//! The client resolves `inherit` against its own shell because the daemon's environment never
//! sees the user's exports. Each name follows [`TASK_ENV_PREFIX`] in the channel variable's name
//! and each value travels verbatim, so nothing is escaped.

use std::collections::{BTreeMap, BTreeSet};

/// Prefix marking a channel env var as one of a task's resolved `env_vars`.
pub const TASK_ENV_PREFIX: &str = "MINIMAL_TASK_ENV_";

/// Channel env var carrying, as a JSON array, the names the daemon must remove from the task's
/// declarations.
///
/// The daemon applies [`TASK_ENV_PREFIX`] entries by insertion, so a name the client omits keeps
/// its `minimal.toml` declaration and a drop must be sent explicitly.
/// It is not under [`TASK_ENV_PREFIX`], or [`from_channel_env`] would deliver it to the task as
/// a variable called `DROP`.
pub const TASK_ENV_DROP: &str = "MINIMAL_TASK_DROP";

/// Channel env var saying the client resolved the task's `env_vars`, so the daemon refuses a
/// remaining `inherit` instead of resolving it from its own environment.
///
/// `min session run` sends it. The daemon runs the session's activation-time copy of the task,
/// and an `inherit` that only that copy declares never passed the user's `[vars]` policy. Not
/// under [`TASK_ENV_PREFIX`], for the reason [`TASK_ENV_DROP`] is not.
pub const TASK_ENV_RESOLVED: &str = "MINIMAL_TASK_RESOLVED";

/// Whether a client set [`TASK_ENV_RESOLVED`] to `1` on the channel.
#[must_use]
pub fn resolved_from_channel_env(env_vars: &BTreeMap<String, String>) -> bool {
    env_vars.get(TASK_ENV_RESOLVED).map(String::as_str) == Some("1")
}

/// The channel env var name carrying task variable `name`.
#[must_use]
pub fn wire_name(name: &str) -> String {
    format!("{TASK_ENV_PREFIX}{name}")
}

/// A task's resolved env vars from a channel's env map, with [`TASK_ENV_PREFIX`] stripped.
/// Entries without the prefix are ignored.
#[must_use]
pub fn from_channel_env(env_vars: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    env_vars
        .iter()
        .filter_map(|(k, v)| Some((k.strip_prefix(TASK_ENV_PREFIX)?.to_string(), v.clone())))
        .collect()
}

/// Encodes the names for [`TASK_ENV_DROP`] as JSON, because an env var name is a TOML key and
/// may hold any character.
#[must_use]
pub fn encode_drops(names: &BTreeSet<String>) -> String {
    serde_json_lenient::to_string(names).unwrap_or_else(|_| "[]".to_string())
}

/// The names a client asked the daemon to drop. An absent or unparseable list yields an empty
/// set, so a drop list that cannot be read never removes the wrong thing.
#[must_use]
pub fn drops_from_channel_env(env_vars: &BTreeMap<String, String>) -> BTreeSet<String> {
    env_vars
        .get(TASK_ENV_DROP)
        .and_then(|raw| serde_json_lenient::from_str(raw).ok())
        .unwrap_or_default()
}

/// A task's `env_vars` as the client resolved them. A name is either in `set` or in `drop`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskEnv {
    /// Values to apply over the task's own declarations.
    pub set: BTreeMap<String, String>,
    /// Names to remove from the task's declarations entirely.
    pub drop: BTreeSet<String>,
}

impl TaskEnv {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.drop.is_empty()
    }
}

/// The trace variables the daemon puts into a sandboxed process's environment.
///
/// Only `TRACEPARENT`, and only when `telemetry_on`. Never `OTEL_EXPORTER_OTLP_HEADERS`,
/// `BAGGAGE` or any other `OTEL_*`. A request that opted out gets `MINIMAL_OTEL=off` and no
/// `TRACEPARENT`, so a `min` run inside sends the opt-out on its own requests.
pub fn trace_env(
    telemetry_on: bool,
    traceparent: Option<String>,
    opted_out: bool,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if opted_out {
        env.insert(
            crate::trace::OTEL_ENV.to_string(),
            crate::trace::OTEL_OFF.to_string(),
        );
        return env;
    }
    if telemetry_on && let Some(tp) = traceparent {
        env.insert(crate::trace::TRACEPARENT_ENV.to_string(), tp);
    }
    env
}

/// The task's own entries with the [`trace_env`] entries added.
pub fn with_trace(
    mut task_env: BTreeMap<String, String>,
    trace: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    task_env.extend(trace);
    task_env
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_task_run_gets_traceparent_only_on_opt_in() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string();
        let mut own = BTreeMap::new();
        own.insert("ZZ_TASK".to_string(), "v".to_string());
        let on = with_trace(own.clone(), trace_env(true, Some(tp.clone()), false));
        assert_eq!(on.get(crate::trace::TRACEPARENT_ENV), Some(&tp));
        assert_eq!(on.get("ZZ_TASK").map(String::as_str), Some("v"));
        assert_eq!(on.len(), 2, "only TRACEPARENT is added: {on:?}");
        assert!(
            !on.keys()
                .any(|k| k.contains("OTEL_EXPORTER_OTLP_HEADERS") || k == "BAGGAGE")
        );
        let off = with_trace(own.clone(), trace_env(false, Some(tp), false));
        assert_eq!(off, own, "nothing is added when telemetry is off");
    }

    #[test]
    fn wire_name_round_trips_through_from_channel_env() {
        let mut channel = BTreeMap::new();
        channel.insert(wire_name("ZZ_TASK_TOKEN"), "task-value-123".to_string());

        let out = from_channel_env(&channel);
        assert_eq!(
            out.get("ZZ_TASK_TOKEN").map(String::as_str),
            Some("task-value-123")
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn unprefixed_channel_vars_are_ignored() {
        let mut channel = BTreeMap::new();
        channel.insert("MINIMAL_SESSION_ID".to_string(), "an-id".to_string());
        channel.insert(
            crate::trace::TRACEPARENT_ENV.to_string(),
            "00-aa-bb-01".to_string(),
        );
        channel.insert(wire_name("KEPT"), "yes".to_string());

        let out = from_channel_env(&channel);
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("KEPT"));
    }

    #[test]
    fn trace_env_is_traceparent_only_and_only_on_opt_in() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string();
        assert!(trace_env(false, Some(tp.clone()), false).is_empty());
        assert!(trace_env(true, None, false).is_empty());
        let on = trace_env(true, Some(tp.clone()), false);
        assert_eq!(on.len(), 1);
        assert_eq!(on.get(crate::trace::TRACEPARENT_ENV), Some(&tp));
        for k in on.keys() {
            assert!(
                !k.starts_with("OTEL_") && k != "BAGGAGE",
                "{k} must never reach a box"
            );
        }
    }

    #[test]
    fn the_resolved_marker_is_read_only_as_one_and_is_no_task_var() {
        let mut channel = BTreeMap::new();
        assert!(!resolved_from_channel_env(&channel), "absent is unresolved");
        channel.insert(TASK_ENV_RESOLVED.to_string(), "0".to_string());
        assert!(!resolved_from_channel_env(&channel), "only `1` counts");
        channel.insert(TASK_ENV_RESOLVED.to_string(), "1".to_string());
        assert!(resolved_from_channel_env(&channel));
        assert!(!TASK_ENV_RESOLVED.starts_with(TASK_ENV_PREFIX));
        assert!(from_channel_env(&channel).is_empty());
    }

    #[test]
    fn absent_task_env_is_empty_not_an_error() {
        let mut channel = BTreeMap::new();
        channel.insert("MINIMAL_SESSION_ID".to_string(), "an-id".to_string());
        assert!(from_channel_env(&channel).is_empty());
    }

    #[test]
    fn values_and_prefixed_names_survive_verbatim() {
        let gnarly = "line1\nline2 = \"quoted\" — ünicode\t\\";
        let mut channel = BTreeMap::new();
        channel.insert(wire_name("GNARLY"), gnarly.to_string());
        channel.insert(wire_name("MINIMAL_TASK_ENV_X"), "inner".to_string());

        let out = from_channel_env(&channel);
        assert_eq!(out.get("GNARLY").map(String::as_str), Some(gnarly));
        assert_eq!(
            out.get("MINIMAL_TASK_ENV_X").map(String::as_str),
            Some("inner")
        );
    }

    #[test]
    fn drop_list_round_trips() {
        let drops: BTreeSet<String> = ["NOISY_DEBUG".to_string(), "OTHER".to_string()]
            .into_iter()
            .collect();
        let mut channel = BTreeMap::new();
        channel.insert(TASK_ENV_DROP.to_string(), encode_drops(&drops));

        assert_eq!(drops_from_channel_env(&channel), drops);
        assert!(from_channel_env(&channel).is_empty());
    }

    #[test]
    fn the_drop_carrier_is_not_under_the_value_prefix() {
        assert!(!TASK_ENV_DROP.starts_with(TASK_ENV_PREFIX));
    }

    #[test]
    fn an_absent_or_unparseable_drop_list_removes_nothing() {
        let mut absent = BTreeMap::new();
        absent.insert("MINIMAL_SESSION_ID".to_string(), "an-id".to_string());
        assert!(drops_from_channel_env(&absent).is_empty());

        let mut empty = BTreeMap::new();
        empty.insert(TASK_ENV_DROP.to_string(), encode_drops(&BTreeSet::new()));
        assert!(drops_from_channel_env(&empty).is_empty());

        let mut junk = BTreeMap::new();
        junk.insert(TASK_ENV_DROP.to_string(), "not json".to_string());
        assert!(drops_from_channel_env(&junk).is_empty());
    }

    #[test]
    fn drop_names_survive_verbatim() {
        let gnarly: BTreeSet<String> = ["PLAIN".to_string(), "with \"quote\" and \\".to_string()]
            .into_iter()
            .collect();
        let mut channel = BTreeMap::new();
        channel.insert(TASK_ENV_DROP.to_string(), encode_drops(&gnarly));
        assert_eq!(drops_from_channel_env(&channel), gnarly);
    }

    #[test]
    fn empty_values_are_carried() {
        let mut channel = BTreeMap::new();
        channel.insert(wire_name("EMPTY"), String::new());

        let out = from_channel_env(&channel);
        assert_eq!(out.get("EMPTY").map(String::as_str), Some(""));
    }

    #[test]
    fn an_opted_out_request_hands_the_box_the_marker_and_no_traceparent() {
        let tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_string();
        for on in [true, false] {
            let env = trace_env(on, Some(tp.clone()), true);
            assert_eq!(
                env.get(crate::trace::OTEL_ENV).map(String::as_str),
                Some(crate::trace::OTEL_OFF)
            );
            assert!(!env.contains_key(crate::trace::TRACEPARENT_ENV));
            assert_eq!(env.len(), 1, "{env:?}");
        }
        assert!(trace_env(true, Some(tp), false).contains_key(crate::trace::TRACEPARENT_ENV));
    }
}
