//! `min task run <task>`: run a declared project task in an ephemeral
//! session.
//!
//! The activate→exec→end loop as one command: create a session for the
//! project (named `task-<task>-<hex>`), upload the project per the normal
//! activate rules, exec the canonical in-box `min task run <task>` over the
//! native SSH exec channel with the task's output streamed through, exit
//! with the task's exit code, and leave the session's end to the daemon —
//! it owns the box the run created, so it destroys it once the task's exit
//! status is on the wire (NET-131), whether or not this client is still
//! here.
//!
//! Deliberately composed from the same client/RPC primitives `activate_box`
//! uses (`BoxConfig`, `CreateSession`, the upload gates,
//! `ConfigureLoadout`, the gating hooks, `FinalizeSession`) rather than
//! refactored out of it: a few duplicated lines of glue keep
//! `activate_box`'s diff at zero.

use std::io::Read as _;

use anyhow::{Context as _, bail};
use tokio::io::AsyncWriteExt as _;
use tracing::Instrument as _;

use crate::{BoxRmArgs, BoxRunArgs, BoxStopArgs, GlobalArgs, TaskRunArgs, TypedBoxListArgs};

/// A task's non-zero exit status, carried as a typed error so `main.rs` can
/// downcast it and terminate with the task's own code instead of printing an
/// error — the git-remote helper's `ExitCode` precedent. The task's output
/// has already streamed through, so there is nothing left to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskExit(pub u8);

impl std::fmt::Display for TaskExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "task exited with status {}", self.0)
    }
}

impl std::error::Error for TaskExit {}

/// Map the bridged exit status to the command result: a reported 0 is
/// success, a reported non-zero becomes the typed [`TaskExit`] main.rs
/// relays as the process exit code, clamped into `u8` the same way the
/// git-remote helper clamps its remote status. A channel that closed
/// WITHOUT reporting a status — a daemon or transport death mid-task —
/// fails closed as an ordinary error (printed to stderr, process exit 1)
/// rather than defaulting to success.
pub(crate) fn exit_outcome(code: Option<u32>) -> Result<(), anyhow::Error> {
    match code {
        Some(0) => Ok(()),
        Some(code) => Err(TaskExit(u8::try_from(code).unwrap_or(1)).into()),
        None => Err(anyhow::anyhow!(
            "task ended without reporting an exit status"
        )),
    }
}

/// The exec request a task run with no spec sends: the task, its declared
/// arguments, plus the owns-box flag (NET-131). The flag is what moves the
/// destroy off this client: the daemon ends the session once the task's
/// exit status is on the wire, whether or not this process is still there.
/// `cwd` is the invocation directory relative to the uploaded tree (see
/// [`task_run_cwd`]), where a task declaring `inherit_cwd` starts.
fn task_run_request(task: &str, args: &[String], cwd: String) -> minimald_rpc::exec::ExecRequest {
    minimald_rpc::exec::ExecRequest::TaskRun {
        task: task.to_string(),
        owns_box: true,
        args: args.to_vec(),
        cwd,
    }
}

/// The exec request of a task run whose task is its box's entrypoint (T43).
/// The daemon starts the entrypoint, relays its output and returns its exit
/// code. The task's arguments ride the entrypoint's argv, not the request,
/// and the run owns no box: the box ends when its entrypoint returns, and
/// keeps its record (BOX-038). `cwd` is as for [`task_run_request`]: the
/// entrypoint starts there, for a task that declares `inherit_cwd`.
fn entrypoint_run_request(task: &str, cwd: &str) -> minimald_rpc::exec::ExecRequest {
    minimald_rpc::exec::ExecRequest::TaskRun {
        task: task.to_string(),
        owns_box: false,
        args: Vec::new(),
        cwd: cwd.to_string(),
    }
}

/// The spec of the task box a run creates (BOX-068): the declared task's
/// spec, with the arguments the user typed after the task name appended to
/// its entrypoint, `min task run <task> <args...>`. `None` for an
/// interactive task, whose type denies a terminal.
pub(crate) fn task_box_spec(
    task: &str,
    declared: &mfile::Task,
    flags: mfile::spec::SpecFlags,
    args: &[String],
) -> Option<mfile::spec::BoxSpec> {
    let mut spec = mfile::spec::BoxSpec::for_task(task, declared, flags)?;
    // `--` ends the in-box run's own options, so an argument such as
    // `--path` reaches the task and not the in-box parser.
    if let mfile::spec::Entrypoint::Exec(argv) = &mut spec.entrypoint
        && !args.is_empty()
    {
        argv.push("--".to_string());
        argv.extend(args.iter().cloned());
    }
    Some(spec)
}

/// Puts the `[[file_exports]]` items of the task entry's expansion,
/// `expanded`, on the task box's `spec` (BOX-203). The expansion holds the
/// items of `[defaults]` and the task's type too, so the command that waits
/// for the box copies each of them when the box ends.
pub(crate) fn take_expanded_exports(spec: &mut mfile::spec::BoxSpec, expanded: &toml::Table) {
    spec.file_exports = mfile::expand::stored_file_exports(expanded);
    tracing::debug!(
        entry = %spec.entry,
        exports = spec.file_exports.as_ref().map_or(0, Vec::len),
        "put the expanded task entry's file exports on the box spec"
    );
}

/// Puts the stored spec of a task run on `request` (BOX-068). `spec` is
/// the declared task's spec, `None` for an interactive task. `expanded` is
/// the task entry's expansion, whose `[[file_exports]]` items,
/// `network.vpn_network_names` and `[secrets]` the spec takes (BOX-203,
/// BCLI-024, BOX-071). The client digest is the projection of that spec, so
/// it binds the task's secret grants, and the daemon reads the same
/// `[secrets]` (#3650). Then each `--vpn-network-names` value,
/// `vpn_network_names`, goes on the stored spec (BCLI-024). That edits the
/// stored JSON, so it runs after `put_expanded_spec`, and once.
///
/// # Errors
///
/// Fails when the spec does not encode, or when `vpn_network_names` is not
/// empty and the task has no spec.
pub(crate) fn put_task_spec(
    request: &mut minimald_rpc::CreateSessionRequest,
    entry: &str,
    spec: Option<&mut mfile::spec::BoxSpec>,
    expanded: Option<&toml::Table>,
    vpn_network_names: &[String],
) -> Result<(), anyhow::Error> {
    if let Some(spec) = spec {
        // BOX-211, BCLI-069: the box name goes on the request, never into
        // the stored spec. So `--name` changes neither the spec nor its
        // projection digest.
        spec.name = None;
        if let Some(expanded) = expanded {
            // BOX-001: the spec names the entry's own Box Type, such as a
            // project type that extends `task`, and its built-in root.
            spec.take_entry_type(expanded);
            take_expanded_exports(spec, expanded);
            // The expansion holds the names `[defaults]` and the task's
            // type declare too. A flag value adds to them below.
            spec.network.vpn_network_names = mfile::spec::entry_vpn_network_names(expanded);
            crate::put_expanded_spec(request, spec, expanded)?;
        } else {
            crate::put_spec(request, spec)?;
        }
        // BCLI-069, BCLI-079, BCLI-080: the requested name is `--name`,
        // which the caller put on the request, else the entry's `[box]
        // name`, else none, and the daemon derives the name (BOX-211).
        if request.config.name.is_none() {
            request.config.name = expanded.and_then(crate::expanded_box_name);
        }
    } else if request.config.name.is_none() {
        // An interactive task sends no spec: the task type denies a
        // terminal. With no spec for the daemon to derive a name from, the
        // request carries the entry's name, cleaned as the daemon cleans a
        // spec's entry. That name is not written by the person, so the
        // create is a fresh instance and takes a number when the name is
        // taken (BCLI-070).
        request.config.name = Some(interactive_task_box_name(entry));
        request.fresh_instance = true;
    }
    // With no spec, a `--vpn-network-names` value has no place to go, so
    // the helper refuses it rather than drop it.
    crate::add_vpn_network_names(request, vpn_network_names)
}

/// Refuses a run whose sent `spec` carries a `source = "broker"` secret
/// where no node-local proxy serves boxes (BOX-081, #3650). `absence` says
/// why no proxy serves boxes, or gives `None` when one does. It is read
/// only for a spec with a brokered secret.
///
/// The refusal is the daemon's for the same spec: it names each brokered
/// secret, in name order, and exits 5 (`gatehouse_unenrolled_node`).
///
/// Interim until #3679: `min task run` sends no proxy root certificate, so
/// the daemon refuses a brokered task secret on every host, also on a host
/// with a proxy. A session box can use the same secret. #3679 tracks the
/// task path.
///
/// # Errors
///
/// [`boxes::core::bep::ActivationRefused`] for a brokered secret with no
/// proxy.
pub(crate) fn refuse_unserved_broker_secrets(
    spec: Option<&serde_json_lenient::Value>,
    absence: impl FnOnce() -> Option<boxes::core::bep::ProxyAbsence>,
) -> Result<(), boxes::core::bep::ActivationRefused> {
    let Some(secrets) = spec
        .and_then(|spec| spec.get("secrets"))
        .and_then(serde_json_lenient::Value::as_object)
    else {
        return Ok(());
    };
    let brokered: std::collections::BTreeMap<&String, &serde_json_lenient::Value> = secrets
        .iter()
        .filter(|(_, grant)| grant.get("source").and_then(|s| s.as_str()) == Some("broker"))
        .collect();
    if brokered.is_empty() {
        return Ok(());
    }
    let Some(cause) = absence() else {
        return Ok(());
    };
    // The text says "secret" in place of "GitHub grant" when any of them
    // asks for no `github:` scope.
    let not_github = brokered.values().any(|grant| {
        !grant
            .get("scopes")
            .and_then(|s| s.as_array())
            .is_some_and(|scopes| {
                scopes
                    .iter()
                    .filter_map(|scope| scope.as_str())
                    .any(|scope| scope.starts_with("github:"))
            })
    });
    let names: Vec<String> = brokered.keys().map(|name| (*name).clone()).collect();
    tracing::info!(
        secrets = ?names,
        code = boxes::core::bep::GATEHOUSE_UNENROLLED_NODE,
        "refused a task run: the spec carries a brokered secret and no proxy serves boxes"
    );
    // The secrets can come from the task's table or from a default, so
    // the refusal names no table.
    Err(boxes::core::bep::unenrolled_node(
        names, not_github, cause, None,
    ))
}

/// The network a run gives task `task`'s box (NET-060), from
/// [`task_box_network`].
#[derive(Debug)]
pub(crate) struct TaskBoxNetwork {
    pub(crate) mode: boxes::NetworkMode,
    pub(crate) policy: boxes::BoxPolicy,
    /// The hint for each legacy key spelling the project file uses.
    pub(crate) hints: Vec<String>,
    /// The table of minimal.toml whose `network.mode` the box took, such
    /// as `[tasks.build]`. `None` when `--network` or the default set it.
    pub(crate) mode_layer: Option<String>,
}

/// The network mode and box policy of task `task`'s box (NET-060). The
/// mode is `--network`, else the `network.mode` the project's
/// `minimal.toml` declares for the task, else `host_ip`. The egress is the
/// one the file declares for the task with the egress flags applied by
/// [`crate::effective_egress`], as an activation applies them. With no flag
/// and no declaration, the box is a `host_ip` box with the default policy.
/// An `own_ip` box with no egress gets the deny-all default where the box
/// is created (NET-074), as an activation's does. `--network none` clears
/// the egress and the ingress that the file declares for the task.
///
/// # Errors
///
/// An invalid egress flag or project file, an egress flag on a `none` box
/// (NET-065), and `own_ip` on a host that runs boxes in a VM.
fn task_box_network(
    project: &camino::Utf8Path,
    task: &str,
    verb: RunVerb,
    network: Option<crate::CliNetworkMode>,
    flags: &crate::EgressArgs,
    kind: paths::HostKind,
) -> Result<TaskBoxNetwork, anyhow::Error> {
    let flag_egress = crate::flag_egress(flags)?;
    let mut project_egress = crate::task_project_egress(project, task, network)?;
    // BCLI-024: `--network none` clears the egress and the ingress the
    // task's layers set, as it does for a session box.
    crate::clear_file_network_on_none_flag(&mut project_egress, network);
    let file_policy = project_egress.policy.is_some();
    let mut egress =
        crate::effective_egress(project_egress.policy, flag_egress, flags.deny_all_egress);
    tracing::debug!(
        egress = ?egress.policy,
        sources = ?egress.sources,
        "the task box's effective egress"
    );
    let (mode, mode_layer) = match (network, project_egress.mode) {
        (Some(flag), _) => (flag.into(), None),
        (None, Some(mode)) => (mode, project_egress.mode_layer.clone()),
        (None, None) => (
            crate::parse_network_mode(crate::NETWORK_DEFAULT)
                .map_err(anyhow::Error::msg)?
                .into(),
            None,
        ),
    };
    // gominimal/arch#209: the services the task `uses`, once the mode and
    // every flag are known.
    crate::resolve_services(
        &project_egress.uses,
        mode,
        flags.deny_all_egress,
        &mut egress,
    );
    let own_ip_available = kind != paths::HostKind::Minvmd;
    refuse_egress_on_none(
        mode,
        egress.policy.is_some(),
        flags,
        project_egress.layer.as_deref().filter(|_| file_policy),
        own_ip_available,
    )?;
    // An own-address box on a VM host registers with the VM host daemon
    // under the name it will have, before its create (T66). A task box is a
    // fresh instance, which the daemon names only at the create, so the
    // run refuses rather than create a box that no host row holds. This is
    // interim (#3162): the refusal goes when a fresh-instance task box can
    // register its host row under the name the daemon gives it at the
    // create (T66).
    if mode == boxes::NetworkMode::OwnIp && kind == paths::HostKind::Minvmd {
        let what = match &mode_layer {
            Some(layer) => format!(
                "{layer} in {file} sets network.mode = \"own_ip\", which",
                file = mfile::MFILE_NAME
            ),
            None => "--network own_ip".to_owned(),
        };
        // A `none` box refuses egress rules, so it is offered only to a box
        // that has none.
        let remedy = if egress.policy.is_some() {
            "Run it with --network host_ip."
        } else {
            "Run it with --network host_ip or --network none."
        };
        bail!(
            "Cannot run the task: {what} is not available to `{verb}` on a host that runs \
             boxes in a VM. {remedy}",
            verb = verb.command(),
        );
    }
    Ok(TaskBoxNetwork {
        mode,
        policy: boxes::BoxPolicy::new(egress.policy, None),
        hints: project_egress.hints,
        mode_layer,
    })
}

/// Applies the run's other `[network]` override flags to the box's
/// network (BCLI-024): `--dynamic-ingress` and `--dynamic-range` set the
/// ingress policy, `--credentialed-upstream` declares the lane to the
/// Box Egress Proxy, and `--quic443` sets the stance on UDP to port 443.
/// Each flag changes only its own key. `--vpn-network-names` is applied to
/// the spec, by [`crate::add_vpn_network_names`], which refuses it when
/// the box has no spec.
///
/// # Errors
///
/// A dynamic ingress flag on a box that is not `own_ip`, as an activation
/// refuses it.
pub(crate) fn apply_run_overrides(
    network: &mut TaskBoxNetwork,
    other: &crate::BoxOverrideArgs,
) -> Result<(), anyhow::Error> {
    crate::refuse_dynamic_ingress_off_own_ip(
        network.mode,
        other.dynamic_ingress,
        other.dynamic_range,
    )?;
    if other.dynamic_ingress.is_some() || other.dynamic_range.is_some() {
        let ingress = network
            .policy
            .ingress
            .get_or_insert_with(boxes::IngressPolicy::default);
        ingress.dynamic_ingress = other.dynamic_ingress;
        ingress.dynamic_allowed_range = other.dynamic_range;
    }
    // A task entry declares no secret grants on this path, so the flag is
    // the only source of the declaration, with the default proxy settings.
    if other.credentialed_upstream && network.policy.credentialed_upstream.is_none() {
        network.policy.credentialed_upstream = Some(boxes::CredentialedUpstream::default());
    }
    // `--quic443` replaces the stance, and no flag keeps the declared one.
    if other.quic443.is_some() {
        network.policy.quic443 = other.quic443;
    }
    Ok(())
}

/// Refuses egress rules on a `none` box (NET-065), before the daemon and in
/// the daemon's own words. The refusal names each place the egress came
/// from: each egress flag given, and `file_layer` in minimal.toml when the
/// file declares egress, since the box keeps that egress without the flags.
/// `own_ip_available` says whether the remedy can offer `--network own_ip`.
/// `min task run`, `min box run` and a session start share it.
///
/// # Errors
///
/// The refusal, when `mode` is `none` and `has_egress` is true.
pub(crate) fn refuse_egress_on_none(
    mode: boxes::NetworkMode,
    has_egress: bool,
    flags: &crate::EgressArgs,
    file_layer: Option<&str>,
    own_ip_available: bool,
) -> Result<(), anyhow::Error> {
    if mode != boxes::NetworkMode::NoNet || !has_egress {
        return Ok(());
    }
    let file_layer = file_layer.map(|layer| format!("{layer} in {}", mfile::MFILE_NAME));
    let given = given_egress_flags(flags);
    let sources = given
        .iter()
        .map(|flag| (*flag).to_owned())
        .chain(file_layer.clone())
        .collect::<Vec<_>>();
    let mut remedy = if own_ip_available {
        "Run it with --network host_ip or --network own_ip".to_owned()
    } else {
        "Run it with --network host_ip".to_owned()
    };
    if file_layer.is_none() {
        remedy.push_str(&format!(", or without {}", and_list(&given)));
    }
    // BCLI-034: a usage error, exit 2.
    Err(crate::NetworkFlagRefusal {
        message: format!(
            "{refusal}. The box's egress rules come from {sources}. {remedy}.",
            refusal = boxes::PolicyError::EgressRequiresNetwork { mode },
            sources = and_list(&sources),
        ),
    }
    .into())
}

/// The egress flags `flags` holds, by name.
fn given_egress_flags(flags: &crate::EgressArgs) -> Vec<&'static str> {
    [
        (!flags.allow_subnets.is_empty(), "--allow-subnets"),
        (!flags.allow_dns_hosts.is_empty(), "--allow-dns-hosts"),
        (!flags.allow_service.is_empty(), "--allow-service"),
        (!flags.allow_protocols.is_empty(), "--allow-protocols"),
        (!flags.deny_subnets.is_empty(), "--deny-subnets"),
        (flags.deny_all_egress, "--deny-all-egress"),
    ]
    .into_iter()
    .filter_map(|(given, flag)| given.then_some(flag))
    .collect()
}

/// `items` as one list in a sentence: `a`, `a and b`, `a, b and c`.
fn and_list(items: &[impl AsRef<str>]) -> String {
    match items {
        [] => String::new(),
        [only] => only.as_ref().to_owned(),
        [rest @ .., last] => format!(
            "{} and {}",
            rest.iter()
                .map(AsRef::as_ref)
                .collect::<Vec<_>>()
                .join(", "),
            last.as_ref()
        ),
    }
}

/// The long flags of `min task run` and `min box run` that set the box's
/// network: `--network` and the egress flags, read from their definitions.
fn run_network_flags() -> Vec<String> {
    let egress = <crate::EgressArgs as clap::Args>::augment_args(clap::Command::new("run"));
    std::iter::once("network")
        .chain(egress.get_arguments().filter_map(clap::Arg::get_long))
        .map(|long| format!("--{long}"))
        .collect()
}

/// The first task argument that names one of the run's own network flags
/// ([`run_network_flags`]), alone or as `<flag>=<value>`. Clap reads every
/// token after the task's first argument as a task argument, so such a flag
/// reaches the task and never sets the box's network. A token after a `--`
/// is the person's own task argument and is never returned.
///
/// `typed` is the command line as typed, and `args` the task arguments
/// clap read, which are its last tokens. Clap drops a `--` that comes
/// before the task's first argument, so `typed` says whether there was
/// one. A `--` among `args` came after a task argument, and clap keeps it.
pub(crate) fn misplaced_run_flag<'a>(typed: &[String], args: &'a [String]) -> Option<&'a str> {
    let before_args = typed
        .len()
        .checked_sub(args.len())
        .filter(|&start| typed[start..] == *args)
        .map(|start| &typed[..start]);
    if before_args.is_some_and(|before| before.iter().any(|token| token == "--")) {
        return None;
    }
    let flags = run_network_flags();
    args.iter()
        .take_while(|arg| *arg != "--")
        .find(|arg| {
            let name = arg.split_once('=').map_or(arg.as_str(), |(name, _)| name);
            flags.iter().any(|flag| flag == name)
        })
        .map(String::as_str)
}

/// The first task argument that is `--path`, alone or as `--path=<value>`,
/// before any `--` ([`misplaced_run_flag`] reads `typed` and `args` the
/// same way). Neither `min task run` (BCLI-042) nor `min box run`
/// (BCLI-026) takes `--path`, but clap reads every token after the entry's
/// name as an argument, so a `--path` after `min box run build` parses. The
/// run refuses it, as the parser refuses `--path` before the entry's name.
pub(crate) fn removed_task_path_flag<'a>(typed: &[String], args: &'a [String]) -> Option<&'a str> {
    let before_args = typed
        .len()
        .checked_sub(args.len())
        .filter(|&start| typed[start..] == *args)
        .map(|start| &typed[..start]);
    if before_args.is_some_and(|before| before.iter().any(|token| token == "--")) {
        return None;
    }
    args.iter()
        .take_while(|arg| *arg != "--")
        .find(|arg| *arg == "--path" || arg.starts_with("--path="))
        .map(String::as_str)
}

/// Which flag a [`RunFlagMisplaced`] refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MisplacedFlag {
    /// One of the run's own network flags ([`misplaced_run_flag`]).
    Network,
    /// `--path`, which neither run verb takes
    /// ([`removed_task_path_flag`]). The verb names the command.
    RemovedPath(RunVerb),
}

/// The refusal of a run with one of its own network flags among the
/// task's arguments ([`misplaced_run_flag`]), or of a run with `--path`
/// among them ([`removed_task_path_flag`]): a usage error, which
/// `main.rs` ends with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFlagMisplaced {
    entry: String,
    flag: String,
    kind: MisplacedFlag,
}

impl RunFlagMisplaced {
    /// The usage-refusal code of the architecture's exit-code table.
    pub const EXIT_CODE: u8 = 2;

    /// The refusal for `arg`, a flag alone or as `<flag>=<value>`, among
    /// the arguments of `entry`.
    #[must_use]
    pub fn new(entry: &str, arg: &str) -> Self {
        Self {
            entry: entry.to_string(),
            flag: arg
                .split_once('=')
                .map_or(arg, |(name, _)| name)
                .to_string(),
            kind: MisplacedFlag::Network,
        }
    }

    /// The refusal of `min task run <entry>` or `min box run <entry>`, as
    /// `verb` says, with `arg`, `--path` alone or as `--path=<value>`, among
    /// its arguments (BCLI-042, BCLI-026).
    #[must_use]
    pub(crate) fn removed_path(verb: RunVerb, entry: &str, arg: &str) -> Self {
        Self {
            kind: MisplacedFlag::RemovedPath(verb),
            ..Self::new(entry, arg)
        }
    }
}

impl std::fmt::Display for RunFlagMisplaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { entry, flag, kind } = self;
        match kind {
            MisplacedFlag::Network => write!(
                f,
                "Cannot run {entry}: {flag} comes after the task's first argument, so it would \
                 reach the task as an argument and not set the box's network. Put {flag} before \
                 {entry} to set the box's network, or put -- between {entry} and its arguments \
                 to pass it to the task."
            ),
            MisplacedFlag::RemovedPath(verb) => {
                let command = verb.command();
                let with_dir = command.replacen("min ", "min -C <dir> ", 1);
                write!(
                    f,
                    "Cannot run {entry}: {command} has no {flag} flag. Run \
                     {with_dir} {entry} to run the task in the project at <dir>, or put \
                     -- between {entry} and its arguments to pass {flag} to the task."
                )
            }
        }
    }
}

impl std::error::Error for RunFlagMisplaced {}

/// Writes what a run prints once its box exists, as `min session start`
/// prints it: the classifier advisory the create reply carries (NET-079),
/// the deny-all default note for an `own_ip` box with no egress rules on a
/// daemon that has not opted out (NET-074, NET-077), and the masked form
/// of each subnet flag that carries host bits. `mode_layer` is the table
/// that set an `own_ip` mode, when the file set it.
pub(crate) fn write_run_notices(
    out: &mut impl std::io::Write,
    request: &minimald_rpc::CreateSessionRequest,
    created: &minimald_rpc::CreateSessionResponse,
    egress: &crate::EgressArgs,
    mode_layer: Option<&str>,
) -> std::io::Result<()> {
    crate::write_classifier_advisory(out, created)?;
    if request.config.network == boxes::NetworkMode::OwnIp
        && request.config.policy.egress.is_none()
        && created.deny_all_opt_out != Some(true)
        && crate::deny_all_default_notice(boxes::EGRESS_DEFAULT_PHASE).is_some()
    {
        let (why, file_remedy) = match mode_layer {
            Some(layer) => (
                format!(
                    "{layer} in {file} sets network.mode = \"own_ip\" and no egress rules, so \
                     the box gets the deny-all default",
                    file = mfile::MFILE_NAME
                ),
                format!(", or set network.egress in {layer}"),
            ),
            None => (
                "a --network own_ip box with no egress rules gets the deny-all default".to_owned(),
                String::new(),
            ),
        };
        writeln!(
            out,
            "This box can reach no external address: {why}. To allow outbound traffic, run it \
             again with --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts \
             github.com{file_remedy}."
        )?;
    }
    for line in crate::subnet_notices(egress) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Asks the daemon to run the entrypoint of task box `id`, and returns the
/// channel that relays it: the task's output, then its exit code.
/// `task_env` holds the task's variables, resolved against this shell, for
/// the in-box `min task run` to read. `cwd` is where the entrypoint starts,
/// relative to the uploaded tree (see [`task_run_cwd`]). Empty is the root.
pub(crate) async fn open_task_box_run(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
    task: &str,
    cwd: &str,
    task_env: &minimald_rpc::taskenv::TaskEnv,
) -> Result<russh::Channel<russh::client::Msg>, anyhow::Error> {
    client
        .open_session_exec_channel(id, &entrypoint_run_request(task, cwd).encode(), task_env)
        .await
}

/// The invocation directory relative to the upload root, `/`-separated:
/// `sub/inner` for a run started there, empty when the user is at the root.
/// The daemon starts a task that declares `inherit_cwd` at the same place
/// inside the uploaded tree.
fn task_run_cwd(upload_root: &camino::Utf8Path, invocation_dir: &camino::Utf8Path) -> String {
    invocation_dir
        .strip_prefix(upload_root)
        .map(|rel| {
            rel.components()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join("/")
        })
        .unwrap_or_default()
}

/// The refusal of a run whose entry has a terminal (BCLI-010): `min task
/// run` and `min box run` never give a box a terminal, so the entry starts
/// with `min box start <entry>` instead. The run refuses it before it creates
/// anything, and `main.rs` ends the command with [`Self::EXIT_CODE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunNeedsTerminal {
    entry: String,
}

impl RunNeedsTerminal {
    /// The usage-refusal code of the architecture's exit-code table.
    pub const EXIT_CODE: u8 = 2;

    #[must_use]
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.to_string(),
        }
    }
}

impl std::fmt::Display for RunNeedsTerminal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entry = &self.entry;
        write!(
            f,
            "{entry} runs with a terminal. Start it with min box start {entry}."
        )
    }
}

impl std::error::Error for RunNeedsTerminal {}

/// The verb a run came from: `min task run` or `min box run`. Both share
/// one run path ([`run_entry`]). The verb only names the command in the
/// run's span and in its refusals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunVerb {
    Task,
    Box,
}

impl RunVerb {
    fn command(self) -> &'static str {
        match self {
            Self::Task => "min task run",
            Self::Box => "min box run",
        }
    }
}

/// What a run creates its box from, whichever verb typed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunEntry {
    pub verb: RunVerb,
    pub entry: String,
    pub detach: bool,
    pub network: Option<crate::CliNetworkMode>,
    pub egress: crate::EgressArgs,
    /// The rest of activate's override flags (BCLI-024, BCLI-075, BCLI-076).
    pub other: crate::BoxOverrideArgs,
    /// `--name`: the requested name of the box (BCLI-069). `None` sends
    /// the entry's `[box] name`, else no name.
    pub box_name: Option<String>,
    pub args: Vec<String>,
}

impl From<TaskRunArgs> for RunEntry {
    fn from(args: TaskRunArgs) -> Self {
        Self {
            verb: RunVerb::Task,
            entry: args.task,
            detach: args.detach,
            network: args.network,
            egress: args.egress,
            other: args.other,
            box_name: args.name,
            args: args.args,
        }
    }
}

impl From<BoxRunArgs> for RunEntry {
    fn from(args: BoxRunArgs) -> Self {
        Self {
            verb: RunVerb::Box,
            entry: args.entry,
            detach: args.detach,
            network: args.network,
            egress: args.egress,
            other: args.other,
            box_name: args.name,
            args: args.args,
        }
    }
}

/// Refuses an entry whose spec sets `pty_enabled` (BCLI-010): a run never
/// gives its box a terminal. Today the only such entry is the project's
/// session entry, [`mfile::spec::DEFAULT_SESSION_ENTRY`], when no task
/// takes its name. A task's spec never has a terminal. `file` is the
/// project's `minimal.toml`, when there is one. The check reads nothing
/// else, so it runs before the run creates anything.
fn refuse_terminal_entry(file: Option<&mfile::File>, entry: &str) -> Result<(), anyhow::Error> {
    // A `[boxes.<entry>]` task entry that does not read as a task is no
    // session either: `declared_task` refuses it with exit 3 (BCLI-090).
    let is_task = file
        .is_some_and(|file| file.task(entry).is_some() || file.task_entry_refusal(entry).is_some());
    if is_task || entry != mfile::spec::DEFAULT_SESSION_ENTRY {
        return Ok(());
    }
    let spec = mfile::spec::BoxSpec::for_session(
        file.and_then(|file| file.session.as_ref()),
        mfile::spec::SpecFlags::default(),
    );
    if spec.pty_enabled {
        return Err(RunNeedsTerminal::new(entry).into());
    }
    Ok(())
}

/// Detaches a run from the box it started (BCLI-010 `--detach`): prints
/// only the box's id on `out`, closes the box's stdin and lets the channel
/// go. The entrypoint runs on without a client, and the box's log keeps
/// its output.
///
/// The id goes out first, because the entrypoint already runs: a later
/// failure must not leave a running box whose id nobody saw. A failure to
/// close stdin or the channel after that is logged, not fatal. Dropping the
/// channel and the connection closes both anyway.
pub(crate) async fn detach_run(
    channel: russh::Channel<russh::client::Msg>,
    id: boxes::SessionId,
    out: &mut impl std::io::Write,
) -> Result<(), anyhow::Error> {
    writeln!(out, "{id}").context("write the box id")?;
    out.flush().context("write the box id")?;
    if let Err(e) = channel.eof().await {
        tracing::warn!(box_id = %id, error = %e, "detached run: closing the box's stdin failed");
    }
    if let Err(e) = channel.close().await {
        tracing::warn!(box_id = %id, error = %e, "detached run: leaving the box's run failed");
    }
    Ok(())
}

/// `min task run` or `min box run` in a directory with no `minimal.toml`
/// in it or above it. The run ends with exit 4 (`main.rs`), the
/// architecture's code for a thing not found.
#[derive(Debug)]
pub struct ProjectFileNotFound {
    /// The refusal, with the command that creates the file.
    pub message: String,
}

impl ProjectFileNotFound {
    /// The architecture's exit code for a thing not found.
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for ProjectFileNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProjectFileNotFound {}

/// `min task run` or `min box run` with a task name that the project's
/// `minimal.toml` does not declare. The run ends with exit 4 (`main.rs`),
/// the architecture's code for a thing not found.
#[derive(Debug)]
pub struct TaskNotFound {
    /// The refusal, with the tasks the file declares.
    pub message: String,
}

impl TaskNotFound {
    /// The architecture's exit code for a thing not found.
    pub const EXIT_CODE: u8 = 4;
}

impl std::fmt::Display for TaskNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TaskNotFound {}

/// `min task run` or `min box run` with a `minimal.toml` that does not
/// load. The run ends with exit 3 (`main.rs`), the code the architecture
/// gives an invalid project file, as for `crate::ProjectFileInvalid`.
#[derive(Debug)]
pub struct TaskFileInvalid {
    /// Why the file did not load.
    pub error: mfile::Error,
}

impl TaskFileInvalid {
    /// The architecture's exit code for an invalid project file.
    pub const EXIT_CODE: u8 = 3;
}

impl std::fmt::Display for TaskFileInvalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The cause is in this text and `source()` returns none, so the
        // printer's `{:#}` shows it once.
        write!(
            f,
            "found a broken {name} while resolving tasks: {error}",
            name = mfile::MFILE_NAME,
            error = self.error,
        )
    }
}

impl std::error::Error for TaskFileInvalid {}

/// Look up `task` in the project's `minimal.toml`, walking up from `dir`
/// like the activate config discovery does, and return its declaration.
/// Errors name the fix: untrimmed name → the whitespace rejection; no
/// config → `min init`; unknown task → the declared list.
///
/// The declaration comes back rather than being discarded because the
/// client needs its `env_vars` to resolve them here — see
/// [`resolve_task_env`].
pub(crate) fn declared_task(
    dir: &camino::Utf8Path,
    task: &str,
) -> Result<mfile::Task, anyhow::Error> {
    // Rejected before any lookup: the daemon trims the task name out of the
    // exec command string, so a name with leading/trailing whitespace can
    // never round-trip into the box — even if minimal.toml declares it.
    if task.trim() != task {
        bail!(untrimmed_task_message(task));
    }
    let file = match mfile::File::from_dir_recursive(dir.as_std_path()) {
        Ok(f) => f,
        // BCLI-034: no project file is a thing not found (exit 4).
        Err(mfile::Error::NotFound) => {
            return Err(ProjectFileNotFound {
                message: format!(
                    "no {name} found at {dir} (or any parent directory); \
                     run `min init` to create one",
                    name = mfile::MFILE_NAME,
                ),
            }
            .into());
        }
        // BCLI-078: a project file that does not load exits 3. This path
        // also serves `min task run`, which starts no box, so the refusal
        // keeps its own text.
        Err(error) => return Err(TaskFileInvalid { error }.into()),
    };
    if let Some(t) = file.task(task) {
        return Ok(t);
    }
    // BCLI-090: a `[boxes.<name>]` task entry that does not read as a task
    // is invalid configuration (exit 3), not an unknown task.
    if let Some(error) = file.task_entry_refusal(task) {
        return Err(TaskFileInvalid { error }.into());
    }
    // BCLI-034: a task name the file does not declare is a thing not found
    // (exit 4). The text is the same as before.
    Err(TaskNotFound {
        message: unknown_task_message(&file, task),
    }
    .into())
}

/// Resolve a task's declared `env_vars` against the invoking shell, so the
/// values reach the daemon already resolved.
///
/// `{ inherit = true }` means "take this from the invoking process", and
/// the only process that can honour it is this one. The daemon runs
/// elsewhere — on macOS, inside the microVM — so its `std::env::var` reads
/// the daemon's own environment, which the user's `export` never reaches
/// (#585). `[session.vars]` has always resolved here, at activation, which
/// is exactly why the two behaved differently in the same project.
///
/// Literal values are carried too, not just inherited ones: the daemon
/// applies one consistent set rather than resolving half of them itself.
///
/// A variable that is declared `inherit` but unset is refused here, naming
/// the task and the variable, instead of surfacing as the daemon's
/// `failed to spawn process` after a session has already been built.
///
/// # Policy
///
/// Every name goes through [`VarsPolicy::check`] with
/// [`Source::Project`] provenance, and the check happens *before* the
/// lookup. That ordering is the security property: resolving here reads
/// the user's own shell, so a `minimal.toml` naming
/// `env_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }` would otherwise
/// hand a hostile project a real credential. A denied or unapproved name
/// never has its value read at all.
///
/// The full check applies, `allow` included — a task's `env_vars` are
/// declared by the project, and the project is exactly what the policy
/// exists to constrain. `[session.vars]` from the same file has always
/// been gated this way; a task's were the inconsistency.
///
/// - `deny` fails the run, naming the rule's file.
/// - `ignore` drops the name.
/// - `allow` carries it.
/// - anything else is referred to `hooks`, which prompts on a terminal
///   and refuses everywhere else.
///
/// A dropped name goes into [`TaskEnv::drop`] rather than simply being
/// left out. The daemon applies the resolved values by insertion, so a
/// name it is not told about keeps whatever `minimal.toml` declared —
/// which for an `inherit` entry means the daemon resolving it against its
/// own environment, exactly what the user asked not to happen.
///
/// An echo task resolves to nothing at all, whatever it declares. The daemon
/// answers one straight from the declaration and returns before it builds an
/// environment (`crates/minimald/src/exec.rs`), so its `env_vars` are read by
/// no one. Resolving them would fail a run that works today over a variable
/// the task has no use for, and gate one over a name it never sees.
///
/// [`VarsPolicy::check`]: boxes::core::policy::VarsPolicy::check
/// [`Source::Project`]: boxes::core::source::Source::Project
/// [`TaskEnv::drop`]: minimald_rpc::taskenv::TaskEnv::drop
fn resolve_task_env(
    task: &mfile::Task,
    task_name: &str,
    vars_policy: boxes::core::policy::VarsPolicy,
    policy_path: &std::path::Path,
    source: &boxes::core::source::Source,
    hooks: &dyn boxes::core::hooks::PolicyHooks,
    env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<minimald_rpc::taskenv::TaskEnv, anyhow::Error> {
    use boxes::core::compose::NameVerdict;

    let mut resolved = minimald_rpc::taskenv::TaskEnv::default();
    if task.action.as_echo().is_some() {
        return Ok(resolved);
    }

    // Order comes off the map, which is a `BTreeMap` (#1319): which
    // variable a user is prompted about first, and which denial is
    // reported, are fixed by the declaration's own key order rather than
    // by a sort here.
    let names: Vec<&str> = task.vars.keys().map(String::as_str).collect();

    // The gate is `boxes`' own — the same three passes the session
    // composer runs, called with names alone so that no value is read
    // before the policy has spoken.
    let pairs: Vec<(&str, &boxes::core::source::Source)> =
        names.iter().map(|n| (*n, source)).collect();
    let (verdicts, _policy) =
        match boxes::core::compose::gate_names(&pairs, vars_policy, Some(hooks)) {
            Ok(out) => out,
            // The gate stops at the first denial and names it. Reported
            // here rather than relayed, so the operator gets the task, the
            // variable, and the file the rule lives in.
            Err(boxes::core::compose::ComposeError::Denied { what, .. }) => {
                bail!(denied_task_var_message(task_name, &what, policy_path))
            }
            Err(e) => {
                return Err(anyhow::Error::new(e))
                    .with_context(|| format!("gating `env_vars` for task '{task_name}'"));
            }
        };

    let mut approved: Vec<&str> = Vec::new();
    for (name, verdict) in names.iter().zip(verdicts) {
        match verdict {
            NameVerdict::Allowed => approved.push(name),
            NameVerdict::Ignored => {
                resolved.drop.insert((*name).to_string());
            }
        }
    }

    // Only now is anything read out of this shell.
    for name in approved {
        let value = match &task.vars[name] {
            mfile::EnvVarValue::Value(v) => v.clone(),
            mfile::EnvVarValue::Inherit => env(name).map_err(|_| {
                anyhow::anyhow!(
                    "task '{task_name}' declares `env_vars.{name} = {{ inherit = true }}`, \
                     but {name} is not set in this shell; export it before running the task"
                )
            })?,
        };
        resolved.set.insert(name.to_string(), value);
    }
    Ok(resolved)
}

/// Gate a task's `env_vars` against the user policy and resolve them
/// against this shell ([`resolve_task_env`]), in the lane the terminal
/// allows: the interactive prompt on a real terminal, the collect-and-refuse
/// [`RefuseAndRecord`] anywhere else. Returns the resolved set and the
/// policy as the prompt left it, which the interactive lane has already
/// saved.
pub(crate) fn gate_task_env(
    global: &GlobalArgs,
    declared: &mfile::Task,
    task_name: &str,
    source: &boxes::core::source::Source,
    user_policy: boxes::core::policy::UserPolicy,
    policy_path: &std::path::Path,
    env: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<
    (
        minimald_rpc::taskenv::TaskEnv,
        boxes::core::policy::UserPolicy,
    ),
    anyhow::Error,
> {
    // Gated against `[vars]` on the way, `allow` included. Resolving here
    // reads the user's own shell, so the project naming a variable is the
    // project asking for its value — the same two lanes as an activate: the
    // interactive prompt on a real terminal, the collect-and-refuse
    // `NoPromptHook` anywhere else.
    let non_interactive = global.no_input || !crate::can_prompt_interactively();
    if non_interactive {
        let hooks = RefuseAndRecord::default();
        let task_env = resolve_task_env(
            declared,
            task_name,
            user_policy.vars().clone(),
            policy_path,
            source,
            &hooks,
            env,
        );
        // Checked before the result: the hook refused, so `task_env` is
        // the abort error and the names are the useful half of it.
        let refused = hooks.into_names();
        if !refused.is_empty() {
            let count = refused.len();
            let snippet = refused_vars_snippet(&refused);
            bail!(
                "task '{task_name}' declares {count} environment variable{s} that your \
                 policy does not allow, and stdin/stderr is not a terminal.\n\n\
                 Add the following to {path}:\n\n{snippet}\n\
                 Then re-run this command.",
                path = policy_path.display(),
                s = if count == 1 { "" } else { "s" },
            );
        }
        Ok((task_env?, user_policy))
    } else {
        let hooks = crate::prompt::InteractivePrompt::new(policy_path, user_policy.clone());
        let task_env = resolve_task_env(
            declared,
            task_name,
            user_policy.vars().clone(),
            policy_path,
            source,
            &hooks,
            env,
        );
        // Persist before propagating a refusal: a rule the user chose to
        // record is theirs whether or not this run goes on to fail.
        let after = hooks.into_final_policy();
        if after != user_policy {
            match crate::prompt::save_user_policy(policy_path, &after) {
                Ok(()) => eprintln!("Updated {}", policy_path.display()),
                Err(e) => {
                    crate::client_file::defer(&crate::prompt::policy_save_report(
                        policy_path,
                        &after,
                        &e,
                    ));
                }
            }
        }
        let task_env = task_env?;
        // CFW-007, CFW-008: print what was not saved, and fail for a write that failed.
        crate::client_file::finish_after_attach(Ok(()))?;
        Ok((task_env, after))
    }
}

/// The non-interactive lane's hook: records what the policy could not
/// decide and then **refuses**.
///
/// [`NoPromptHook`](crate::prompt::NoPromptHook) cannot serve here. It
/// fake-approves every unapproved item with `AllowOnce` so an activate's
/// later hooks still fire and the operator's snippet lists every required
/// edit — safe there, because that caller only ever submits a verdict and
/// checks the summary before it does. This caller *reads values*, and an
/// `AllowOnce` reaches the lookup: the name's value would come out of the
/// user's shell before anyone checked the summary, which is the exact
/// ordering the gate exists to prevent. Refusing keeps the read from
/// happening at all; the caller formats the same snippet from `names`.
#[derive(Default)]
struct RefuseAndRecord {
    names: std::cell::RefCell<Vec<String>>,
}

impl RefuseAndRecord {
    fn into_names(self) -> Vec<String> {
        self.names.into_inner()
    }
}

impl boxes::core::hooks::PolicyHooks for RefuseAndRecord {
    fn on_var_unapproved(
        &self,
        _policy: boxes::core::policy::VarsPolicy,
        items: &[boxes::core::hooks::Unapproved<'_, str>],
    ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
        let mut names = self.names.borrow_mut();
        for item in items {
            let name = item.item().to_owned();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        boxes::core::hooks::HookResult::Abort
    }

    fn on_patch_unapproved(
        &self,
        _policy: boxes::core::policy::PatchesPolicy,
        _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
    ) -> boxes::core::hooks::HookResult<boxes::core::policy::PatchesPolicy> {
        unreachable!("task env resolution never gates patches")
    }
}

/// Format refused variable names as the `[vars] allow` snippet an
/// operator can paste, mirroring
/// [`UnapprovedSummary::as_toml_snippet`](crate::prompt::UnapprovedSummary::as_toml_snippet).
/// Emitted through `toml_edit` so a name needing TOML escaping still
/// produces a snippet that parses.
fn refused_vars_snippet(names: &[String]) -> String {
    let mut doc = toml_edit::DocumentMut::new();
    let mut vars = toml_edit::Table::new();
    let mut allow = toml_edit::Array::new();
    for name in names {
        allow.push(name.as_str());
    }
    vars.insert("allow", toml_edit::value(allow));
    doc.insert("vars", toml_edit::Item::Table(vars));
    doc.to_string()
}

/// The `[vars] deny` rejection body: names the task, the variable, and the
/// file the rule lives in, so the fix is reachable without guessing where
/// the policy is stored. Split out for unit tests.
fn denied_task_var_message(task_name: &str, name: &str, policy_path: &std::path::Path) -> String {
    format!(
        "task '{task_name}' declares `env_vars.{name}`, but {name} is denied by \
         `[vars] deny` in {path}; remove the declaration, or the deny rule if \
         this task should see it",
        path = policy_path.display(),
    )
}

/// The whitespace rejection body: the name is debug-quoted so the offending
/// whitespace is visible. Split out for unit tests.
fn untrimmed_task_message(task: &str) -> String {
    format!(
        "task name {task:?} has leading or trailing whitespace, which cannot \
         round-trip through the session exec channel; use {:?}",
        task.trim()
    )
}

/// The unknown-task error body: names the task and lists what IS declared,
/// in name order, so the fix is one copy-paste away. Split out for unit tests.
fn unknown_task_message(file: &mfile::File, task: &str) -> String {
    let names: Vec<&str> = file.iter_tasks().map(|(name, _)| name.as_str()).collect();
    if names.is_empty() {
        format!(
            "unknown task '{task}': {} declares no tasks",
            mfile::MFILE_NAME
        )
    } else {
        format!(
            "unknown task '{task}'; declared tasks: {}",
            names.join(", ")
        )
    }
}

/// What the first Ctrl-C of a task run does to its box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterruptEnds {
    /// A task box whose entrypoint is the task: the box is stopped as
    /// `min box stop` stops it (BOX-013), and keeps its record (BOX-038).
    Stop,
    /// An interactive task, which has no spec: the run owns its box, and
    /// the box is destroyed.
    Destroy,
}

/// The line the first Ctrl-C prints, before the box is stopped or
/// destroyed.
fn interrupt_line(ends: InterruptEnds, box_name: &str) -> String {
    match ends {
        InterruptEnds::Stop => format!("\nInterrupted. Stopping box {box_name}…"),
        InterruptEnds::Destroy => format!("\nInterrupted; destroying session {box_name}…"),
    }
}

/// Guard that ends the run's box if the user interrupts the run phase,
/// modeled on [`crate::arm_activation_interrupt`]: the primary connection
/// is parked in the exec bridge, so the handler works over a fresh
/// connection. The first Ctrl-C ends the box as `ends` says, releases the
/// name hold an attach or exec may have re-made for it
/// ([`release_task_name_hold`]), and the process exits 130.
///
/// A stop is the daemon's graceful stop: SIGTERM, the grace period, then
/// SIGKILL to what still runs. Its leg is bounded by the grace period plus
/// the 10-second cleanup ceiling of [`crate::best_effort_destroy`], which
/// bounds a destroy alone. A second Ctrl-C during either abandons the
/// cleanup and exits 130 at once: an unresponsive daemon can delay the
/// exit, never prevent it. Dropping the guard cancels the handler once the
/// normal end path has run.
///
/// The SIGINT is consumed on the host. It is not relayed into the box as
/// a SIGINT; a stop sends the box SIGTERM first.
struct TaskRunInterrupt {
    task: tokio::task::JoinHandle<()>,
    /// Set once the first Ctrl-C arrived. The handler then owns the exit.
    interrupted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl TaskRunInterrupt {
    /// Waits forever once a Ctrl-C arrived, so the handler's exit 130 is
    /// the run's exit. A stop ends the box, and the run's channel then
    /// reports that end, which the run must not exit with.
    async fn yield_to_handler(&self) {
        if self.interrupted.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for TaskRunInterrupt {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn arm_task_run_interrupt(
    global: &GlobalArgs,
    box_id: boxes::SessionId,
    box_name: String,
    ends: InterruptEnds,
) -> TaskRunInterrupt {
    let sock =
        crate::client::resolve_socket_path(global.minimal_dir.as_deref(), global.use_minvmd());
    let control_sock = crate::vm_host_control_sock(
        crate::daemon_host_kind(global),
        global.minimal_dir.as_deref(),
    );
    let interrupted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = interrupted.clone();
    let task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_err() {
            return;
        }
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        eprintln!("{}", interrupt_line(ends, &box_name));
        // The interrupt may well mean the daemon is already wedged, so the
        // leg is bounded, and raced against a second Ctrl-C, which abandons
        // it and exits immediately. `ctrl_c()` keeps the process-wide
        // SIGINT handler installed, so without that race a second interrupt
        // would be silently swallowed.
        const CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        let bound = match ends {
            InterruptEnds::Stop => minimald_rpc::STOP_GRACE + CLEANUP_TIMEOUT,
            InterruptEnds::Destroy => CLEANUP_TIMEOUT,
        };
        let end_box = async {
            // Deliberately not version-gated: this is the recovery half of a
            // task run, and a cleanup blocked by a skew is exactly the orphaned
            // session the gate exists to prevent.
            if let Ok(sock) = sock
                && let Ok(mut client) = crate::client::Client::connect(&sock).await
            {
                match ends {
                    InterruptEnds::Stop => {
                        let _ = client
                            .oneshot_rpc::<minimald_rpc::StopBox>(minimald_rpc::StopBoxRequest {
                                id: box_id,
                                force: false,
                            })
                            .await;
                    }
                    InterruptEnds::Destroy => {
                        use minimald_rpc::{DestroySession, DestroySessionRequest};
                        let _ = client
                            .oneshot_rpc::<DestroySession>(DestroySessionRequest {
                                id: box_id,
                                only_if_unfinalized: false,
                            })
                            .await;
                    }
                }
            }
            // The run's own return never comes on this path, so the release
            // it owes is made here, inside the same bound. A stopped box
            // keeps its record until it is reaped (BOX-018), and a stop
            // that did not land leaves it running, so only a destroy
            // releases: the stopped box's reap releases its hold.
            if ends == InterruptEnds::Destroy {
                release_task_name_hold(control_sock, box_id, &box_name).await;
            }
        };
        tokio::select! {
            res = tokio::time::timeout(bound, end_box) => {
                if res.is_err() {
                    match ends {
                        InterruptEnds::Stop => eprintln!(
                            "Box {box_name} did not stop within {bound:?}. Run \
                             `min box stop {box_name}` to stop it."
                        ),
                        InterruptEnds::Destroy => eprintln!(
                            "Box {box_name} was not removed within {bound:?}. Run \
                             `min box rm --force {box_name}` to remove it."
                        ),
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {}
        }
        std::process::exit(130);
    });
    TaskRunInterrupt { task, interrupted }
}

/// Bridge an acked exec channel to the caller's stdio, mirroring the
/// git-remote bridge: channel data streams to stdout, extended data
/// (stream 1) to stderr, and the remote exit status is captured. A channel
/// that closes without ever reporting one — a daemon or transport death
/// mid-task — yields `None`, which [`exit_outcome`] fails closed rather
/// than reading as success.
///
/// This command's stdin is the box's stdin (BCLI-010), a terminal or not:
/// it is pumped into the channel until it EOFs, and the EOF half-closes the
/// channel like the git helper's does. The daemon's exec channel has no
/// PTY, so the bytes reach the entrypoint as typed, with no terminal of its
/// own. Interactive work belongs in `min session attach`.
async fn bridge_exec(
    channel: russh::Channel<russh::client::Msg>,
) -> Result<Option<u32>, anyhow::Error> {
    bridge_channel(
        channel,
        Some(Box::new(std::io::stdin())),
        tokio::io::stdout(),
        tokio::io::stderr(),
    )
    .await
}

/// [`bridge_exec`] over any stdio: `stdin` is pumped into the channel (or
/// the channel is half-closed at once for `None`), channel data goes to
/// `stdout` and extended data (stream 1) to `stderr`, and nothing else is
/// written to either. Returns the exit status the channel reported.
pub(crate) async fn bridge_channel<O, E>(
    mut channel: russh::Channel<russh::client::Msg>,
    stdin: Option<Box<dyn std::io::Read + Send>>,
    mut stdout: O,
    mut stderr: E,
) -> Result<Option<u32>, anyhow::Error>
where
    O: tokio::io::AsyncWrite + Unpin,
    E: tokio::io::AsyncWrite + Unpin,
{
    let pump = if let Some(mut stdin) = stdin {
        let mut to_channel = channel.make_writer();
        // Read stdin on a detached thread, not `tokio::io::stdin()`: the
        // latter parks a blocking `read(0)` on tokio's blocking pool, which
        // `pump.abort()` cannot interrupt — so a piped stdin whose writer
        // stays open would hold the runtime open forever after the task
        // exits. A detached thread is abandoned on exit instead of awaited.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx.blocking_send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        // Both results are deliberately dropped: the remote side may close
        // the channel before consuming all our input, and that surfaces
        // through the channel loop below, not here.
        Some(tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if to_channel.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = to_channel.shutdown().await;
        }))
    } else {
        channel.eof().await.context("half-close task stdin")?;
        None
    };

    let mut exit_status = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            russh::ChannelMsg::Data { data } => {
                stdout.write_all(&data).await.context("write task stdout")?;
                stdout.flush().await.context("flush task stdout")?;
            }
            russh::ChannelMsg::ExtendedData { data, ext: 1 } => {
                stderr.write_all(&data).await.context("write task stderr")?;
                stderr.flush().await.context("flush task stderr")?;
            }
            russh::ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            _ => {}
        }
    }
    // The channel is closed; the pump can only be parked on an input read
    // whose result no longer matters.
    if let Some(pump) = pump {
        pump.abort();
    }
    Ok(exit_status)
}

/// The name the create of a task with no spec carries (BOX-163): the
/// task's name, cleaned as the daemon cleans a spec's entry. The daemon
/// sends a request name unchanged to its name check, so a `build_all` task
/// is sent as `build-all`.
fn interactive_task_box_name(task: &str) -> String {
    boxes::box_name::entry_box_name(task)
}

/// Run a declared task in an ephemeral session: create, upload, exec the
/// canonical in-box `min task run <task>`, relay its exit code, and let the
/// daemon end the session with the run (NET-131).
pub async fn cmd_task_run(global: &GlobalArgs, args: TaskRunArgs) -> Result<(), anyhow::Error> {
    run_entry(global, args.into()).await.map(drop)
}

/// `min task list [--all]` (BCLI-015, BCLI-030): `min box list`, with
/// only the task boxes of the current project, or of every project. The
/// daemon keeps a task's record after the task ends, so an exited task
/// stays in the list until `min box prune` or `min box rm` removes it.
pub async fn cmd_task_list(
    global: &GlobalArgs,
    args: TypedBoxListArgs,
) -> Result<(), anyhow::Error> {
    crate::cmd::cmd_typed_box_list(global, args, boxes::TASK_BOX_TYPE, "task list").await
}

/// `min task stop <box>` (BCLI-030): `min box stop`, filtered to task
/// boxes.
pub async fn cmd_task_stop(global: &GlobalArgs, args: BoxStopArgs) -> Result<(), anyhow::Error> {
    crate::cmd::cmd_typed_box_stop(global, args, boxes::TASK_BOX_TYPE, "task stop").await
}

/// `min task rm <box>` (BCLI-030): `min box rm`, filtered to task boxes.
pub async fn cmd_task_rm(global: &GlobalArgs, args: BoxRmArgs) -> Result<(), anyhow::Error> {
    crate::cmd::cmd_typed_box_rm(global, args, boxes::TASK_BOX_TYPE, "task rm").await
}

/// `min box run <entry>`: the run of [`cmd_task_run`], from an entry the
/// project declares. Both verbs share [`run_entry`].
pub async fn cmd_box_run(global: &GlobalArgs, args: BoxRunArgs) -> Result<(), anyhow::Error> {
    run_entry(global, args.into()).await.map(drop)
}

/// The one run path of `min task run` and `min box run` (BCLI-010,
/// BCLI-035, BCLI-070): create a fresh instance of the entry's box, wire
/// this command's stdin, stdout and stderr to its entrypoint, and end with
/// the entrypoint's exit code. With `--detach`, print only the box's id
/// and return. On success it returns the id of the box it created.
pub(crate) async fn run_entry(
    global: &GlobalArgs,
    args: RunEntry,
) -> Result<boxes::SessionId, anyhow::Error> {
    // A network flag typed after the task's first argument would reach the
    // task and leave the box's network unset, so the run refuses it.
    let typed = std::env::args_os()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if let Some(arg) = misplaced_run_flag(&typed, &args.args) {
        return Err(RunFlagMisplaced::new(&args.entry, arg).into());
    }
    // BCLI-042, BCLI-026: neither `min task run` nor `min box run` takes
    // `--path`. One typed after the entry's name parses as an argument, so
    // the run refuses it here, before any box exists.
    if let Some(arg) = removed_task_path_flag(&typed, &args.args) {
        return Err(RunFlagMisplaced::removed_path(args.verb, &args.entry, arg).into());
    }
    // BCLI-026, BCLI-042: neither verb takes `--path`. The project is
    // `-C`/`--repo-dir`, else the cwd.
    let effective_path = global
        .repo_dir
        .clone()
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let project_path = std::fs::canonicalize(&effective_path)
        .with_context(|| format!("Cannot resolve project path '{}'", effective_path.display()))?;
    let utf8_path = camino::Utf8PathBuf::from_path_buf(project_path)
        .map_err(|_| anyhow::anyhow!("Project path is not valid UTF-8"))?;
    let abs_path =
        paths::HostAbsPath::try_new(utf8_path.clone()).context("Invalid project path")?;

    // The task must be declared before anything touches the daemon: a typo'd
    // name fails instantly, listing what IS declared, without a session ever
    // existing.
    //
    // BCLI-010: an entry with a terminal is refused first, with exit 2,
    // before the run creates anything. A broken file is left to
    // `declared_task`, which names it.
    match mfile::File::from_dir_recursive(utf8_path.as_std_path()) {
        Ok(file) => {
            // The load prints nothing: its legacy-table hints and
            // unknown-field warnings print here, on stderr, each once.
            file.print_diagnostics();
            // BOX-059: an entry whose type does not resolve is invalid
            // configuration, exit 3, not an unknown task. Checked first, so
            // a `[boxes.default]` of such a type is not read as the
            // implicit session.
            if file.task(&args.entry).is_none() {
                crate::refuse_unresolved_run_entry(&utf8_path, &args.entry)?;
            }
            refuse_terminal_entry(Some(&file), &args.entry)?;
        }
        Err(mfile::Error::NotFound) => refuse_terminal_entry(None, &args.entry)?,
        Err(_) => {}
    }
    // A declared task is never interactive: the load refuses one (BOX-054).
    // It is a `[tasks.<name>]` entry, or a `[boxes.<name>]` entry whose
    // type's built-in root is `task` (BCLI-090).
    let declared = declared_task(&utf8_path, &args.entry)?;
    // NET-060: the box's network and egress, refused here, before the
    // daemon, when the run cannot honour them.
    let box_network = task_box_network(
        &utf8_path,
        &args.entry,
        args.verb,
        args.network,
        &args.egress,
        crate::daemon_host_kind(global),
    )?;
    let mut box_network = box_network;
    apply_run_overrides(&mut box_network, &args.other)?;
    // A legacy key spelling still loads, with its hint. This command prints
    // its own lines on stderr, and runs no shell for them to precede.
    for hint in &box_network.hints {
        eprintln!("{hint}");
    }

    // Read before `ensure_daemon` because the env resolution below is
    // gated on it: a malformed policy, or a variable the policy refuses,
    // must fail with no session built.
    let policy_path = crate::config::user_policy_path(global);
    let user_policy = crate::config::read_user_policy(global)?;

    // Resolve the task's `env_vars` here, against this shell, and carry the
    // values to the daemon on the exec channel (#585). Done alongside the
    // declared-task check, before `ensure_daemon`, so an unset inherited
    // variable also fails with no session built.
    let source = boxes::core::source::Source::Project {
        path: paths::HostPath::try_new(utf8_path.clone()).context("Invalid project path")?,
    };
    // The policy amended by the task-env gating: persisted to disk on the
    // interactive path, and carried into `prepare_activation_inputs` below as
    // an override, so composition and the pending gate run under the approved
    // rules even when that save failed.
    let (task_env, amended_policy) = gate_task_env(
        global,
        &declared,
        &args.entry,
        &source,
        user_policy,
        &policy_path,
        |k| std::env::var(k),
    )?;

    crate::ensure_daemon(global)?;

    // The constructor turns hooks on. `--no-hooks` turns them off, as on
    // an activation (BCLI-076): the stored spec and the expanded entry then
    // carry no hook.
    //
    // BCLI-069, BCLI-079, BCLI-080: the request carries `--name`, else
    // `put_task_spec` puts the entry's `[box] name` on it, else it carries
    // no name. The daemon numbers a derived name that is taken (BCLI-070),
    // and refuses a written name that is taken (BOX-163).
    let mut request = minimald_rpc::CreateSessionRequest::new(
        String::new(),
        abs_path.clone(),
        box_network.mode,
        box_network.policy,
    );
    request.config.name = args.box_name.clone();
    request.config.hooks_enabled = !args.other.no_hooks;
    // Refused by a daemon of another build before it allocates anything;
    // `None` under the skew override.
    request.must_match_version = minimal_client::version_assertion();
    // The task box runs its task as its entrypoint and keeps its record
    // when the task returns (BOX-038). Every created box stores its spec
    // (BOX-068). An interactive task, which has no spec, takes the exec
    // channel. The box is marked at create, so a daemon restart before its
    // task starts destroys it rather than resuming it (NET-131). The daemon
    // clears the mark when the task box's entrypoint starts.
    let mut spec = task_box_spec(
        &args.entry,
        &declared,
        crate::spec_flags(&request),
        &args.args,
    );
    let entrypoint_runs = spec.is_some();
    // The task's timeout, for the line a run past it prints (BOX-037).
    let timeout_secs = spec.as_ref().and_then(|spec| spec.timeout);
    request.config.ends_with_run = true;
    // BOX-001: the record's type is the one the expanded spec names: the
    // entry's type, `task` or a project type built on it. Both verbs
    // resolve the entry as a declared task (`declared_task`). The creating
    // verb is the type a spec-less create files the box under.
    request.config.creating_verb = minimald_rpc::CreatingVerb::Task;

    // Upload per the normal activate rules: tarball sync (the default), the
    // same empty/`$HOME` and non-VCS-root gates, no `--sync` escape hatch.
    let upload_root = crate::resolve_upload_root(&utf8_path)?;
    crate::stamp_project_root(&mut request, &upload_root)?;

    // BOX-068: the task's expanded entry rides on the contribution, and the
    // daemon composes the project's part of the box from it. One span
    // covers the expansion and the compose call that sends it.
    // An open task's loadouts are layers of the expansion, as `min box
    // spec` shows them, so the spec sent carries their keys, their
    // `trusted_cas` among them.
    let selected = crate::task_selected_loadouts(
        global,
        &upload_root,
        &args.entry,
        args.other.no_loadouts,
        amended_policy.vars().ignore().clone(),
    )?;
    let entry_span = tracing::info_span!("box_entry", box_type = boxes::TASK_BOX_TYPE);
    let expanded = entry_span.in_scope(|| {
        crate::task_box_entry(
            &upload_root,
            &args.entry,
            request.config.hooks_enabled,
            &selected,
            Some(global),
        )
    })?;
    put_task_spec(
        &mut request,
        &args.entry,
        spec.as_mut(),
        expanded.as_ref().map(|expanded| &expanded.spec),
        &args.other.vpn_network_names,
    )?;
    // Only the client configuration's CAs go to the host's own trust
    // store, which every box on the host shares.
    if let Some(expanded) = &expanded {
        request.config.host_trusted_cas = expanded.report.client_config_cas.clone();
    }
    // BOX-220: the request carries the project name, so the daemon derives
    // a task box's name from `[project] name` as it does a session box's.
    request.config.project_name = crate::project_name_at(&upload_root)?;
    // BOX-081, #3650: the run sends no proxy root certificate. So where no
    // proxy serves boxes, the daemon refuses each brokered secret of the
    // spec. The run refuses it here first, with exit 5, before a box exists.
    // Interim until #3679: with no root certificate, the daemon refuses a
    // brokered task secret also where a proxy serves boxes.
    refuse_unserved_broker_secrets(request.spec.as_ref(), || crate::host_proxy_absence(global))?;
    // BEP-105, BEP-108: a task box holds a `[secrets]` credential only in a
    // project the user approved for it, as a session box does. The checks that
    // the box can hold the credential at all come first, so nobody is asked to
    // approve one that is then refused.
    if let Some(expanded) = &expanded {
        crate::approve_spec_secrets(global, &upload_root, &expanded.spec)?;
    }

    // Loadouts and user policy, resolved before the daemon connection so a
    // broken loadout fails loudly client-side, and through the same shared
    // helper an activate uses so the staged hook scripts and the finalize
    // budget match. The helper gets the resolved project root, not the
    // directory `min task run` was invoked from, so a task started in a
    // subdirectory still finds the project's config.
    let inputs = task_activation_inputs(
        global,
        &upload_root,
        &args.entry,
        args.other.no_loadouts,
        args.other.no_hooks,
        amended_policy,
    )?;
    inputs.announce_loadouts();

    let initial_policy = inputs.initial_policy;
    let compose_options = inputs.compose_options;
    let hook_scripts = inputs.hook_scripts;
    let finalize_hook_budget = inputs.hook_budget;
    let mut contribution = inputs.contribution;
    let user_policy = inputs.user_policy;
    contribution.entry = expanded.map(|expanded| Box::new(expanded.wire));
    // Sent only for a task that declares `inherit_cwd`; any other task
    // starts at the root of the uploaded tree.
    let task_cwd = if declared.inherit_cwd {
        task_run_cwd(&upload_root, &utf8_path)
    } else {
        String::new()
    };

    // Not `connect_daemon`: like `min session start`, this creates a session
    // and the version gate rides on that `CreateSession` rather than on a
    // `GetVersion` ahead of it.
    let mut client = crate::connect_daemon_unchecked(global).await?;

    use minimald_rpc::{ConfigureLoadout, ConfigureLoadoutRequest, CreateSession};
    tracing::info!(
        task = %args.entry,
        requested_name = ?request.config.name,
        fresh_instance = request.fresh_instance,
        "creating the task box"
    );
    let resp = client
        .oneshot_rpc::<CreateSession>(request.clone())
        .await
        .map_err(|error| crate::session_rpc_failed(crate::SessionRpc::CreateSession, error))?;
    let created = match resp {
        minimald_rpc::CreateSessionReply::Ok(r) => r,
        minimald_rpc::CreateSessionReply::Err {
            error,
            code,
            exit_code,
            hint,
        } => {
            // BCLI-069: a written name that a box has refuses the run with
            // exit 2, and names that box to a caller who may read it.
            let error = crate::create_refusal(error, code, exit_code, hint);
            return Err(match error.downcast::<minimald_rpc::HeldNameRefusal>() {
                Ok(refusal) => anyhow::Error::new(
                    crate::StartNameHeld::read(
                        &mut client,
                        args.verb.command(),
                        &args.entry,
                        refusal,
                    )
                    .await,
                ),
                Err(error) => error,
            });
        }
    };
    // A daemon too old to know the field ignored it and echoes no version;
    // that silence is the skew. Caught here, before the upload and the
    // finalize, with the record still unfinalized and reapable.
    minimal_client::ensure_version_reported(created.daemon_version.as_deref())?;
    let id = created.id;
    // What `min session start` prints once its box exists: the
    // advisory for egress this host cannot enforce on a `host_ip` box, the
    // deny-all default note, and how a subnet flag is read. Best-effort: a
    // stderr that cannot take them must not fail a box that exists.
    if let Err(error) = write_run_notices(
        &mut std::io::stderr(),
        &request,
        &created,
        &args.egress,
        box_network.mode_layer.as_deref(),
    ) {
        tracing::debug!(%error, "the run's network notices did not print");
    }
    // BCLI-081: a task box never has a terminal, so a run never attaches
    // one, and a box that took a number gets its one stderr line.
    let holder_verb = crate::numbered_holder_verb(&mut client, false, &created).await;
    if let Some(line) = crate::numbered_line_for_start(false, &created, holder_verb) {
        eprintln!("{line}");
    }
    // A `host_ip` task box has its egress admitted on the VM host daemon
    // before it runs anything (NET-085), or the host gate drops
    // every frame it sends outside the VM. The guard retires it on an early
    // return; the run's end retires it through `release_task_name_hold`.
    let mut host_ip_residency = crate::HostIpResidency::admit_declaring(
        crate::vm_host_control_sock(
            crate::daemon_host_kind(global),
            global.minimal_dir.as_deref(),
        ),
        id,
        request.config.network,
        request.config.policy.egress.as_ref(),
        request.config.policy.credentialed_upstream.is_some(),
    )
    .await;
    // The daemon named the box `<task>-<n>`. A box whose name cannot be read
    // back goes by its id.
    let session_name = crate::daemon_box_name(&mut client, id)
        .await
        .unwrap_or_else(|| id.to_string());
    tracing::info!(session_id = %id, box_name = %session_name, "the daemon named the task box");

    // Until the session is Active, a Ctrl-C must abort the half-built
    // session exactly as during an activate.
    let interrupt_guard = crate::arm_activation_interrupt(global, id);

    let headless = global.no_input || !crate::can_prompt_interactively();
    let decision =
        crate::decide_workspace_upload(&upload_root, headless, std::env::home_dir().as_deref());
    // `min task run` has no `--sync` flags, so it warns rather than refuses:
    // an undeclared root starts empty, and a `$HOME` skip names the lifecycle
    // hooks it drops. The box still starts, as it did before the shared gate.
    crate::cli_workspace_upload(
        &mut client,
        id,
        &utf8_path,
        &upload_root,
        decision,
        // `--no-hooks` already turned the hooks off, so a skip drops none.
        if args.other.no_hooks {
            crate::DroppedHooksPolicy::Ignore
        } else {
            crate::DroppedHooksPolicy::Warn
        },
    )
    .await?;

    // Client-side loadout patches land in the composition whether the
    // configure response is Materialized or Pending; daemon-side patches
    // approved through a Pending gate are appended below.
    let mut collected_patches = minimal_client::contribution_patch_uploads(&contribution);

    let configured = client
        .oneshot_rpc::<ConfigureLoadout>(ConfigureLoadoutRequest {
            session_id: id,
            contribution,
        })
        .instrument(entry_span)
        .await
        .map_err(|error| crate::session_rpc_failed(crate::SessionRpc::ConfigureLoadout, error))?;
    let configured = match configured {
        minimald_rpc::Errorable::Ok(r) => r,
        // Same failure, same wording as an activate: the user knows the
        // directory, not the daemon-side step that broke.
        minimald_rpc::Errorable::Err { error } => {
            bail!(crate::composition_failure_message(&utf8_path, &error));
        }
    };

    // Pending gating: the same two lanes as `activate_box` — the
    // interactive prompt on a real terminal, the collect-and-abort
    // `NoPromptHook` anywhere else (there is no `--no-prompt` flag here;
    // a non-TTY implies it).
    if let minimald_rpc::ConfigureLoadoutResponse::Pending { response } = configured {
        let non_interactive = global.no_input || !crate::can_prompt_interactively();
        if non_interactive {
            let session_id = response.session_id;
            let hooks = crate::prompt::NoPromptHook::new();
            let verdict =
                match crate::compute_verdict(response, user_policy, compose_options, &hooks) {
                    Ok((verdict, _final_policy)) => verdict,
                    Err(e) => {
                        crate::send_abort(&mut client, session_id).await;
                        bail!(crate::composition_failure_message(
                            &utf8_path,
                            &e.to_string()
                        ));
                    }
                };
            let summary = hooks.into_summary();
            if summary.count() > 0 {
                crate::send_abort(&mut client, session_id).await;
                let count = summary.count();
                let snippet = summary.as_toml_snippet();
                bail!(
                    "{count} item{s} would require interactive approval, but \
                     stdin/stderr is not a terminal.\n\n\
                     Add the following to {}:\n\n{snippet}\n\
                     Then re-run this command.",
                    policy_path.display(),
                    s = if count == 1 { "" } else { "s" },
                );
            }
            collected_patches.extend(crate::approved_patches_from_verdict(&verdict));
            crate::submit_verdict_and_wait(&mut client, session_id, verdict).await?;
        } else {
            let hooks = crate::prompt::InteractivePrompt::new(&policy_path, user_policy.clone());
            let result = crate::drive_pending_to_active(
                &mut client,
                response,
                user_policy,
                compose_options,
                &hooks,
                &utf8_path,
            )
            .await;
            if let Ok((_, _, ref approved)) = result {
                collected_patches.extend(approved.iter().cloned());
            }
            let final_policy = hooks.into_final_policy();
            if final_policy != initial_policy {
                match crate::prompt::save_user_policy(&policy_path, &final_policy) {
                    Ok(()) => eprintln!("Updated {}", policy_path.display()),
                    Err(e) => {
                        crate::client_file::defer(&crate::prompt::policy_save_report(
                            &policy_path,
                            &final_policy,
                            &e,
                        ));
                    }
                }
            }
            result?;
            crate::client_file::finish_after_attach(Ok(()))?;
        }
    }
    let _ = initial_policy;

    // NET-165: the task box's table goes to the host side before it runs, as
    // an activation's does.
    let control_sock = crate::vm_host_control_sock(
        crate::daemon_host_kind(global),
        global.minimal_dir.as_deref(),
    );
    let task_addresses = crate::hold_requester_build_row(
        control_sock.as_deref(),
        id,
        request.config.network,
        request.config.policy.egress.as_ref(),
        created.deny_all_opt_out == Some(true),
    )
    .await;
    crate::prepare_build_boxes(
        &mut client,
        crate::BuildBoxActivation {
            global,
            session_id: id,
            project_dir: abs_path.as_utf8_path().as_std_path().to_path_buf(),
            control_sock,
            task_addresses,
            network: request.config.network,
        },
    )
    .await;

    minimal_client::dedup_patch_uploads(&mut collected_patches);
    if let Err(e) = crate::upload_and_finalize(
        &mut client,
        id,
        &collected_patches,
        &hook_scripts,
        finalize_hook_budget,
    )
    .await
    {
        // Unconditional: a task box is its run's own, and one whose finalize
        // completed after the client gave up has no exec whose end would
        // destroy it, so a kept box would be stranded. Only an activation's
        // cleanup keeps a finished session (inbox#690).
        crate::best_effort_destroy(&mut client, id, false).await;
        return Err(e);
    }

    // Active: from here an interrupt destroys the session rather than
    // aborting a draft.
    drop(interrupt_guard);
    let run_guard = arm_task_run_interrupt(
        global,
        id,
        session_name.clone(),
        if entrypoint_runs {
            InterruptEnds::Stop
        } else {
            InterruptEnds::Destroy
        },
    );

    if entrypoint_runs {
        // One span for the run, from the request to the exit code.
        let span = tracing::info_span!(
            "task_run",
            verb = args.verb.command(),
            box_id = %id,
            box_name = %session_name,
            task = %args.entry,
        );
        if args.detach {
            // BCLI-010 `--detach`: the box's stdin closes at its start, and
            // only the box's id goes to stdout. The box keeps running, and
            // keeps its record when its entrypoint returns.
            let detached = async {
                let channel =
                    open_task_box_run(&mut client, id, &args.entry, &task_cwd, &task_env).await;
                match channel {
                    Ok(channel) => detach_run(channel, id, &mut std::io::stdout()).await,
                    Err(e) => {
                        crate::best_effort_destroy(&mut client, id, false).await;
                        Err(e)
                    }
                }
            }
            .instrument(span.clone())
            .await;
            span.in_scope(|| {
                tracing::info!(outcome = ?detached.as_ref().map(|()| "detached"), "run detached");
            });
            if let Some(residency) = host_ip_residency.as_mut() {
                residency.keep();
            }
            drop(run_guard);
            return detached.map(|()| id);
        }
        eprintln!("Running task {} in box {session_name}...", args.entry);
        // What the run did with its box: only a box it removed gives up
        // its name hold and its egress ([`release_task_box_holds`]).
        let (outcome, end, timed_out) = async {
            match open_task_box_run(&mut client, id, &args.entry, &task_cwd, &task_env).await {
                Ok(channel) => {
                    let mut outcome = bridge_exec(channel).await;
                    run_guard.yield_to_handler().await;
                    let mut end = TaskBoxEnd::Keep;
                    let mut timed_out = false;
                    if let Ok(exit) = outcome {
                        end = task_box_end(exit, || entrypoint_started(&mut client, id)).await;
                        match end {
                            TaskBoxEnd::Keep => {
                                timed_out =
                                    ended_at_timeout(exit, || record_state(&mut client, id)).await;
                                let why =
                                    timed_out.then(|| timeout_line(&args.entry, timeout_secs));
                                for line in kept_box_lines(why, &session_name) {
                                    eprintln!("{line}");
                                }
                                // BOX-185: an attached run copies the box's
                                // declared exports once the box ended. A
                                // `--detach` run returned above and copies
                                // nothing (BOX-186). The copy goes to the
                                // project root on the record, not to the
                                // folder the command ran in.
                                let outcomes = copy_ended_task_box_exports(
                                    &mut client,
                                    id,
                                    &session_name,
                                    &upload_root,
                                    &mut std::io::stderr(),
                                )
                                .await;
                                // BOX-193, BOX-194: a skipped export turns
                                // a 0 end into 125, and leaves other codes.
                                outcome = Ok(exit_after_exports(exit, timed_out, &outcomes));
                            }
                            TaskBoxEnd::Remove => {
                                tracing::info!(
                                    box_id = %id,
                                    "the daemon did not start the task box's entrypoint; \
                                     removing the box"
                                );
                                crate::best_effort_destroy(&mut client, id, false).await;
                            }
                        }
                    }
                    (outcome, end, timed_out)
                }
                // The exec never started, so no entrypoint ran: the box is
                // removed, as the client always removed it.
                Err(e) => {
                    crate::best_effort_destroy(&mut client, id, false).await;
                    (Err(e), TaskBoxEnd::Remove, false)
                }
            }
        }
        .instrument(span.clone())
        .await;
        span.in_scope(|| {
            tracing::info!(
                outcome = ?outcome.as_ref().map(|exit| *exit).map_err(ToString::to_string),
                "task run ended"
            );
        });
        if let Some(residency) = host_ip_residency.as_mut() {
            residency.keep();
        }
        release_task_box_holds(
            end,
            crate::vm_host_control_sock(
                crate::daemon_host_kind(global),
                global.minimal_dir.as_deref(),
            ),
            id,
            &session_name,
        )
        .await;
        drop(run_guard);
        return run_outcome(outcome?, timed_out, &args.entry).map(|()| id);
    }

    eprintln!("Running task {} in session {session_name}...", args.entry);

    let outcome = match client
        .open_session_exec_channel(
            id,
            &task_run_request(&args.entry, &args.args, task_cwd).encode(),
            &task_env,
        )
        .await
    {
        Ok(channel) => bridge_exec(channel).await,
        // The exec never started, so the daemon's owns-box destroy will
        // never fire either (NET-131 ends the box when the run's command
        // exits, and there is no run): resolve the box here, as the client
        // always did. A run that bridged leaves its box to the daemon.
        Err(e) => {
            // Finished (the exec never started): unconditional.
            crate::best_effort_destroy(&mut client, id, false).await;
            Err(e)
        }
    };

    // A run that bridged ends its own box from the daemon's side of the
    // exec's exit (NET-131) — destroying here too would race it and undo
    // the point of the flag: a client killed mid-run must strand nothing.
    if let Some(residency) = host_ip_residency.as_mut() {
        residency.keep();
    }
    release_task_name_hold(
        crate::vm_host_control_sock(
            crate::daemon_host_kind(global),
            global.minimal_dir.as_deref(),
        ),
        id,
        &session_name,
    )
    .await;
    drop(run_guard);

    exit_outcome(outcome?).map(|()| id)
}

/// What a task run does with its box once the run's channel closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TaskBoxEnd {
    /// The box stays, with its record (BOX-038), or runs on (BOX-015).
    Keep,
    /// The daemon refused to start the entrypoint, so the box is removed.
    Remove,
}

/// Decides [`TaskBoxEnd`] from the exit status the run's channel reported.
///
/// The daemon reports a code only once the box's record keeps it, so a box
/// whose record still reads not started after a reported code never started
/// its entrypoint: the daemon refused the start, and the box is removed.
/// `started` reads the record, and only then. A channel that closed with no
/// status (a daemon or transport drop mid-run) says nothing about the
/// entrypoint, which can still run, so the box is kept and the record is
/// not read: a client that loses its run never ends the box (BOX-015).
async fn task_box_end<F, Fut>(exit: Option<u32>, started: F) -> TaskBoxEnd
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    match exit {
        None => TaskBoxEnd::Keep,
        Some(_) if started().await => TaskBoxEnd::Keep,
        Some(_) => TaskBoxEnd::Remove,
    }
}

/// Whether the task box's entrypoint ran: the box's record shows it ended,
/// as a box ends when its entrypoint returns (BOX-038). A box that is still
/// running, or still activating, never started it. A record the daemon
/// cannot read back counts as started, so the box is kept rather than
/// removed on a guess.
async fn entrypoint_started(client: &mut crate::client::Client, id: boxes::SessionId) -> bool {
    use boxes::core::record::RecordState;
    let reply = client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Id(
            id,
        ))
        .await;
    match reply {
        Ok(reply) => !matches!(
            reply.record.map(|record| record.state()),
            Some(Ok(RecordState::Pending
                | RecordState::Materializing
                | RecordState::Running))
        ),
        Err(error) => {
            tracing::warn!(box_id = %id, %error, "could not read the task box's state");
            true
        }
    }
}

/// The code a task run returns when its box ran past its timeout (BOX-037).
pub(crate) const TIMEOUT_EXIT_CODE: u32 = 124;

/// Whether a task run's box ended at its timeout (BOX-037): the run's code
/// is 124 and the box's record says `exited` with `reason = "timeout"`. A
/// task that exits 124 by itself leaves `reason = "exit"`, so the code alone
/// cannot say it. `state` reads the record, and only for a 124.
pub(crate) async fn ended_at_timeout<F, Fut>(exit: Option<u32>, state: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<boxes::core::record::RecordState>>,
{
    use boxes::core::record::{ExitEnding, RecordState};
    exit == Some(TIMEOUT_EXIT_CODE)
        && state().await == Some(RecordState::Exited(ExitEnding::Timeout))
}

/// How a task box run ends, from the exit code the run bridged and whether
/// [`ended_at_timeout`] found that the box's own timeout ended it. A box
/// timeout is [`crate::BoxTimedOut`], so `min task run` and `min box run`
/// exit 124 and a machine-mode run answers `code = "timeout"` (BCLI-014).
/// The run already printed [`timeout_line`], so a human-mode run prints
/// nothing more for it. Any other exit, a 124 from the entrypoint itself
/// included, is [`exit_outcome`].
pub fn run_outcome(exit: Option<u32>, timed_out: bool, entry: &str) -> Result<(), anyhow::Error> {
    if timed_out {
        return Err(crate::BoxTimedOut::ended(entry).already_printed().into());
    }
    exit_outcome(exit)
}

/// The exit status of an attached task run once it copied its box's
/// exports: `exit`, the status the run bridged, unless the entrypoint
/// exited 0 and an export was skipped. Then it is 125 (BOX-193). A run
/// that its box's timeout ended keeps its status, so the command still
/// exits 124, and so does any other end (BOX-194).
pub(crate) fn exit_after_exports(
    exit: Option<u32>,
    timed_out: bool,
    outcomes: &[crate::cmd::ExportOutcome],
) -> Option<u32> {
    match exit {
        Some(0) => {
            let code = crate::cmd::exit_code_after_exports(0, !timed_out, outcomes);
            Some(u32::try_from(code).unwrap_or(0))
        }
        other => other,
    }
}

/// Copies the declared exports of the task box `id` after an attached
/// run, to `upload_root`: the project root that `stamp_project_root` put
/// on the create request, so the record's project root (BOX-185). A run
/// that starts in a folder below the project root copies to the root too.
/// A run with no exit status lost its connection, and the box can still
/// run, so the copy happens only when the record shows that the box ended.
///
/// The run sets its exit status from the outcomes with
/// [`exit_after_exports`]. The copy claims and reports each export
/// through `copy_box_exports` (BOX-195, BOX-198).
pub(crate) async fn copy_ended_task_box_exports<E: std::io::Write>(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
    label: &str,
    upload_root: &camino::Utf8Path,
    err: &mut E,
) -> Vec<crate::cmd::ExportOutcome> {
    use boxes::core::record::RecordState;
    let box_ended = matches!(
        record_state(client, id).await,
        Some(RecordState::Stopped(_) | RecordState::Exited(_))
    );
    if !box_ended {
        tracing::info!(
            box_id = %id,
            "file exports: the task box has not ended; nothing was copied"
        );
        return Vec::new();
    }
    let root = upload_root.as_std_path();
    crate::cmd::copy_box_exports(client, id, label, Some(root), Some(root), err).await
}

/// The state of the box's record, or `None` when the daemon cannot read it.
async fn record_state(
    client: &mut crate::client::Client,
    id: boxes::SessionId,
) -> Option<boxes::core::record::RecordState> {
    let reply = client
        .oneshot_rpc::<minimald_rpc::GetSessionRecord>(minimald_rpc::GetSessionRecordRequest::Id(
            id,
        ))
        .await;
    match reply {
        Ok(reply) => reply.record.and_then(|record| record.state().ok()),
        Err(error) => {
            tracing::warn!(box_id = %id, %error, "could not read the task box's state");
            None
        }
    }
}

/// A timeout of `secs` seconds as `minimal.toml` can write it: in hours,
/// minutes or seconds, whichever divides it.
fn timeout_words(secs: u64) -> String {
    match secs {
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 60 && s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// The line `min task run` prints on stderr when the task's box ran past
/// its timeout (BOX-037). `timeout_secs` is the task's timeout, when the
/// run knows it.
pub(crate) fn timeout_line(task: &str, timeout_secs: Option<u64>) -> String {
    let limit =
        timeout_secs.map_or_else(String::new, |secs| format!(" of {}", timeout_words(secs)));
    format!(
        "Task {task} ran past its timeout{limit}, and its processes were ended. \
         The run exits with code {TIMEOUT_EXIT_CODE}."
    )
}

/// The lines a task run prints on stderr when it keeps its box: why the
/// task ended, when its timeout ended it, then how to remove the box.
pub(crate) fn kept_box_lines(why: Option<String>, box_name: &str) -> Vec<String> {
    why.into_iter()
        .chain(std::iter::once(crate::kept_box_line(box_name)))
        .collect()
}

/// Releases what a task box held on the VM host daemon once its run
/// ended, as `end` says: a removed box releases its name hold and its
/// `host_ip` egress ([`release_task_name_hold`]). A kept box releases
/// nothing. It may still run, because a run that lost its channel never
/// ends the box (BOX-015), or it ended and keeps its record until it is
/// reaped (BOX-018). Its reap releases both.
pub(crate) async fn release_task_box_holds(
    end: TaskBoxEnd,
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    name: &str,
) {
    if end == TaskBoxEnd::Remove {
        release_task_name_hold(control_sock, id, name).await;
    }
}

/// Releases what a removed task run's box held on the VM host daemon,
/// best-effort: its name hold and its `host_ip` egress. A
/// `min session attach` or `min exec` into the running box re-makes a name
/// hold (`rehold_held_name_before_attach` cannot tell a task box apart),
/// and a destroy through the raw `DestroySession` RPC releases neither.
/// So a task box's run calls this after it destroyed its box itself
/// ([`release_task_box_holds`]), an interrupt that destroys the box calls
/// it, and so does a run whose box the daemon ends with the run (NET-131).
/// A task box the run keeps, running or ended, keeps both until its reap
/// releases them. The release is by the box's
/// `id`, so it frees only this box's hold, and a name nothing held is the
/// goal state already holding.
pub(crate) async fn release_task_name_hold(
    control_sock: Option<std::path::PathBuf>,
    id: boxes::SessionId,
    name: &str,
) {
    crate::release_held_box_name(control_sock, id, Some(name), None).await;
}

/// The loadouts and user policy of the box `min task run` creates for task
/// `entry` in the project at `project`. The config's `default_loadouts`
/// apply, unless `--no-loadouts` (`no_loadouts`) selects none (BCLI-075).
/// `--no-hooks` (`no_hooks`) disables every hook.
///
/// BOX-175: the task's loadout mode is read first, before any loadout
/// file. A sealed task, the task type's default, selects none. So a broken
/// default loadout cannot fail it, and nothing prints about the skipped
/// defaults (BOX-171).
///
/// `HookPrep::StageOnly` keeps this path's own behaviour: a task's hooks
/// reach the daemon inside the uploaded mfile, and this command never
/// refused a project whose hook script the staging check rejects.
pub(crate) fn task_activation_inputs(
    global: &crate::GlobalArgs,
    project: &camino::Utf8Path,
    entry: &str,
    no_loadouts: bool,
    no_hooks: bool,
    policy: boxes::core::policy::UserPolicy,
) -> anyhow::Result<crate::loadouts::ActivationInputs> {
    let mode = crate::task_loadout_mode(project, entry)?;
    let selection = crate::loadouts::gate_selection(
        crate::loadouts::LoadoutSelection::from_flags(&[], no_loadouts),
        mode,
    );
    let hook_prep = if no_hooks {
        crate::loadouts::HookPrep::Disabled
    } else {
        crate::loadouts::HookPrep::StageOnly
    };
    let inputs = crate::loadouts::prepare_activation_inputs(
        global,
        project,
        selection,
        hook_prep,
        Some(policy),
    )
    .map_err(crate::print_file_refusal)?;
    // The loads of the project's minimal.toml print nothing. Its legacy-table
    // hints and unknown-field warnings print here, on stderr, each once, with
    // the hints for a selected loadout's 0.7 keys (#3971).
    inputs.diagnostics.print();
    Ok(inputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    // BOX-038, T43: `min task run` creates a task box whose entrypoint is
    // the task, with the typed arguments on its argv. The run asks the
    // daemon for that entrypoint, owns no box, and returns the code the
    // daemon relays as its own. The box is kept, and the run says how to
    // remove it. The daemon half, which runs the entrypoint and relays its
    // code, needs the mock launcher of `minimald`'s own tests:
    // `until_complete_ends_on_entrypoint_return_without_client_*` there.
    #[test]
    fn task_run_returns_the_entrypoint_exit_code() {
        // An interactive task has no spec, so it keeps the exec path.
        let interactive = mfile::Task {
            interactive: true,
            ..mfile::Task::default()
        };
        assert!(task_box_spec("sh", &interactive, Default::default(), &[]).is_none());

        // The arguments ride the entrypoint's argv.
        let spec = task_box_spec(
            "check",
            &mfile::Task::default(),
            mfile::spec::SpecFlags::default(),
            &["--path".to_string(), "prod".to_string()],
        )
        .expect("a task that is not interactive has a spec");
        let argv = ["min", "task", "run", "check", "--", "--path", "prod"];
        assert_eq!(
            spec.entrypoint,
            mfile::spec::Entrypoint::Exec(argv.map(String::from).to_vec())
        );
        // The run inside the box reads `--path` as the task's, not as its own flag.
        let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(argv).expect("the argv parses");
        let Some(crate::cli::Command::Task(crate::cli::TaskArgs {
            command: crate::cli::TaskCommand::Run(run),
        })) = cli.command
        else {
            panic!("the argv is a task run");
        };
        assert_eq!(run.args, ["--path", "prod"]);
        // A run with no arguments adds no separator.
        let spec = task_box_spec(
            "check",
            &mfile::Task::default(),
            mfile::spec::SpecFlags::default(),
            &[],
        )
        .expect("a task that is not interactive has a spec");
        assert_eq!(spec.entrypoint, mfile::spec::Entrypoint::for_task("check"));
        // The run sends no arguments and owns no box.
        assert_eq!(
            entrypoint_run_request("check", ""),
            minimald_rpc::exec::ExecRequest::TaskRun {
                task: "check".to_string(),
                owns_box: false,
                args: vec![],
                cwd: String::new(),
            }
        );
        // An `inherit_cwd` task's directory rides the request, where the
        // daemon starts the entrypoint.
        let minimald_rpc::exec::ExecRequest::TaskRun { cwd, .. } =
            entrypoint_run_request("check", "sub/inner")
        else {
            panic!("a task run request");
        };
        assert_eq!(cwd, "sub/inner");

        // The code the daemon relays is the run's: 0 is success, and any
        // other code is the process's exit code.
        assert!(exit_outcome(Some(0)).is_ok());
        let err = exit_outcome(Some(7)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(7)));
        assert_eq!(
            crate::kept_box_line("check-1"),
            "Kept box check-1. Remove it with min box rm check-1."
        );
    }

    /// The unknown-task error lists the declared tasks sorted, or says none
    /// are declared, so the fix is one copy-paste away.
    #[test]
    fn unknown_task_message_lists_declared_tasks_sorted() {
        let file =
            mfile::File::from_toml_bytes(b"[tasks.b]\necho = 'x'\n\n[tasks.a]\necho = 'y'\n")
                .unwrap();
        let msg = unknown_task_message(&file, "c");
        assert!(msg.contains("unknown task 'c'"), "got: {msg}");
        assert!(msg.contains("declared tasks: a, b"), "got: {msg}");

        let none = mfile::File::from_toml_bytes(b"").unwrap();
        let msg = unknown_task_message(&none, "c");
        assert!(msg.contains("declares no tasks"), "got: {msg}");
    }

    /// A task name with leading/trailing whitespace is rejected before any
    /// config lookup — the daemon trims the exec command string, so such a
    /// name can never round-trip — with the name debug-quoted so the
    /// whitespace is visible.
    #[test]
    fn untrimmed_task_names_are_rejected() {
        let msg = untrimmed_task_message(" build ");
        assert!(msg.contains("\" build \""), "got: {msg}");
        assert!(msg.contains("whitespace"), "got: {msg}");
        assert!(msg.contains("\"build\""), "got: {msg}");

        // The rejection fires before the minimal.toml discovery: a path
        // that has no config still yields the whitespace error, not the
        // no-config one.
        let err = declared_task(camino::Utf8Path::new("/nonexistent-task-test"), "build ")
            .expect_err("an untrimmed name must be rejected");
        assert!(err.to_string().contains("whitespace"), "got: {err}");
    }

    /// BOX-163: a task with no spec sends its name cleaned, as the daemon
    /// cleans a spec's entry, so the daemon's name check accepts it.
    #[test]
    fn interactive_task_sends_its_name_cleaned() {
        assert_eq!(interactive_task_box_name("build_all"), "build-all");
    }

    /// Exit-status relay: a reported 0 is success; anything else downcasts
    /// to the typed `TaskExit`, clamped into `u8` like the git-remote
    /// helper's status.
    #[test]
    fn exit_outcome_relays_the_task_status() {
        exit_outcome(Some(0)).expect("exit 0 is success");

        let err = exit_outcome(Some(7)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(7)));

        // Out-of-range statuses clamp to 1 rather than truncate.
        let err = exit_outcome(Some(300)).unwrap_err();
        assert_eq!(err.downcast_ref::<TaskExit>(), Some(&TaskExit(1)));
    }

    /// A channel that closed without ever reporting an exit status — a
    /// daemon or transport death mid-task — must fail closed: a diagnostic
    /// error (process exit 1 via main's error path), never the old
    /// default-to-0 false success, and not a silent `TaskExit`.
    #[test]
    fn exit_outcome_fails_closed_on_a_missing_status() {
        let err = exit_outcome(None).expect_err("a missing status is never success");
        assert!(
            err.to_string()
                .contains("task ended without reporting an exit status"),
            "got: {err}"
        );
        assert!(err.downcast_ref::<TaskExit>().is_none());
    }

    /// BOX-013, BOX-038: the first Ctrl-C of an entrypoint run says it stops
    /// the box. An interactive task's run still destroys its box, and says
    /// so.
    #[test]
    fn an_interrupted_entrypoint_run_says_it_stops_the_box() {
        assert_eq!(
            interrupt_line(InterruptEnds::Stop, "lint-1"),
            "\nInterrupted. Stopping box lint-1…"
        );
        assert_eq!(
            interrupt_line(InterruptEnds::Destroy, "lint-1"),
            "\nInterrupted; destroying session lint-1…"
        );
    }

    /// BOX-015: a run whose channel dropped mid-run, with no exit status,
    /// keeps its box even while the record reads running, and does not read
    /// the record to decide. A reported code with a record that never left
    /// running is the daemon's refusal, and only that removes the box.
    #[tokio::test]
    async fn a_task_box_run_that_loses_its_channel_keeps_the_box() {
        let mut read = false;
        let end = task_box_end(None, || {
            read = true;
            std::future::ready(false)
        })
        .await;
        assert_eq!(end, TaskBoxEnd::Keep, "a dropped channel keeps the box");
        assert!(!read, "a dropped channel does not read the record");

        assert_eq!(
            task_box_end(Some(3), || std::future::ready(true)).await,
            TaskBoxEnd::Keep,
            "an entrypoint that ended keeps its box"
        );
        assert_eq!(
            task_box_end(Some(125), || std::future::ready(false)).await,
            TaskBoxEnd::Remove,
            "a refused start removes the box"
        );
    }

    /// NET-131 from the client side: a `min task run` of a task with no
    /// spec sends the owns-box flag, which is what moves the destroy to the
    /// daemon — it ends the session once the task's exit status is on the
    /// wire, whether or not this client is still there. The daemon-backed half — the box actually
    /// ending — needs a live daemon and is covered by the `minimald` exec
    /// tests and the session e2e, not a unit test.
    #[test]
    fn task_run_leaves_destroy_to_daemon() {
        use minimald_rpc::exec::ExecRequest;

        // A normal run: the request names the box as the run's own.
        let req = task_run_request("build", &[], String::new());
        assert_eq!(
            req,
            ExecRequest::TaskRun {
                task: "build".to_string(),
                owns_box: true,
                args: vec![],
                cwd: String::new(),
            }
        );
        // The flag is carried, not inferred: it survives the wire.
        assert_eq!(ExecRequest::parse(&req.encode()), Ok(req));
    }

    /// `inherit_cwd` from the client side: the invocation directory is sent
    /// relative to the upload root — the tree the daemon unpacks at
    /// `/workbench` — and is empty when the user is at the root itself.
    #[test]
    fn task_run_cwd_is_relative_to_the_upload_root() {
        use camino::Utf8Path;

        let root = Utf8Path::new("/home/dev/project");
        assert_eq!(
            task_run_cwd(root, Utf8Path::new("/home/dev/project/sub/inner")),
            "sub/inner"
        );
        assert_eq!(task_run_cwd(root, root), "");

        // The cwd rides the request to the daemon intact.
        let req = task_run_request(
            "ic",
            &[],
            task_run_cwd(root, Utf8Path::new("/home/dev/project/sub")),
        );
        let minimald_rpc::exec::ExecRequest::TaskRun { cwd, .. } =
            minimald_rpc::exec::ExecRequest::parse(&req.encode()).unwrap()
        else {
            panic!("a task run must parse back as a task run");
        };
        assert_eq!(cwd, "sub");
    }

    /// The empty `[vars]` policy — a fresh install, where nothing is
    /// denied or ignored. The default for the resolution tests that are
    /// not about policy.
    fn no_vars_policy() -> boxes::core::policy::VarsPolicy {
        boxes::core::policy::VarsPolicy::empty()
    }

    /// Stand-in for the on-disk policy path, which only ever reaches the
    /// error message.
    fn policy_path_fixture() -> std::path::PathBuf {
        std::path::PathBuf::from("/cfg/minimal/user_policy.toml")
    }

    /// A policy that allows every name, for the resolution tests that are
    /// not about gating. An empty policy would refer everything to the
    /// hook, which is a different test.
    fn allow_all() -> boxes::core::policy::VarsPolicy {
        no_vars_policy().try_with_allow(["*"]).unwrap()
    }

    /// A task's `env_vars` always carry project provenance — the whole
    /// point of the gate is that the project is what it constrains.
    fn project_source() -> boxes::core::source::Source {
        boxes::core::source::Source::Project {
            path: paths::HostPath::try_new(camino::Utf8PathBuf::from("/home/dev/proj")).unwrap(),
        }
    }

    /// A hook that answers every referred name the same way, recording
    /// what it was asked about. Stands in for the interactive prompt.
    struct ScriptedHook {
        decision: boxes::core::decision::ItemDecision,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl ScriptedHook {
        fn new(decision: boxes::core::decision::ItemDecision) -> Self {
            Self {
                decision,
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    impl boxes::core::hooks::PolicyHooks for ScriptedHook {
        fn on_var_unapproved(
            &self,
            _policy: boxes::core::policy::VarsPolicy,
            items: &[boxes::core::hooks::Unapproved<'_, str>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
            self.asked
                .borrow_mut()
                .extend(items.iter().map(|i| i.item().to_string()));
            boxes::core::hooks::HookResult::decided(vec![self.decision; items.len()])
        }

        fn on_patch_unapproved(
            &self,
            _policy: boxes::core::policy::PatchesPolicy,
            _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::PatchesPolicy> {
            unreachable!("task env resolution never gates patches")
        }
    }

    /// A hook that refuses to be asked — for the cases where the policy
    /// must decide on its own.
    struct NeverAsked;

    impl boxes::core::hooks::PolicyHooks for NeverAsked {
        fn on_var_unapproved(
            &self,
            _policy: boxes::core::policy::VarsPolicy,
            items: &[boxes::core::hooks::Unapproved<'_, str>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::VarsPolicy> {
            panic!("the policy should have decided alone, was asked about {items:?}");
        }

        fn on_patch_unapproved(
            &self,
            _policy: boxes::core::policy::PatchesPolicy,
            _items: &[boxes::core::hooks::Unapproved<'_, camino::Utf8Path>],
        ) -> boxes::core::hooks::HookResult<boxes::core::policy::PatchesPolicy> {
            unreachable!("task env resolution never gates patches")
        }
    }

    /// Build a task declaration from TOML, for the env-resolution tests.
    fn task_from_toml(toml: &str) -> mfile::Task {
        mfile::File::from_toml_bytes(toml.as_bytes())
            .unwrap()
            .task("t")
            .expect("the fixture declares task `t`")
    }

    /// The heart of #585: `{ inherit = true }` resolves against the
    /// *invoking shell*, not the daemon. The resolver is handed the
    /// client's env and must read the value from it, so what travels to
    /// the daemon is a concrete value rather than an instruction the
    /// daemon would carry out against its own environment.
    #[test]
    fn inherit_resolves_against_the_supplied_client_env() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\nexec = 'true'\n",
        );

        let out = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |k| {
                assert_eq!(k, "ZZ_TASK_TOKEN");
                Ok("task-value-123".to_string())
            },
        )
        .expect("an exported variable resolves");

        assert_eq!(
            out.set.get("ZZ_TASK_TOKEN").map(String::as_str),
            Some("task-value-123")
        );
        assert!(out.drop.is_empty());
    }

    /// A declared-but-unset inherited variable fails client-side, naming
    /// the task and the variable, rather than reaching the daemon and
    /// surfacing as `failed to spawn process` once a session already
    /// exists.
    #[test]
    fn an_unset_inherited_var_fails_client_side_naming_the_fix() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\nexec = 'true'\n",
        );

        let err = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| Err(std::env::VarError::NotPresent),
        )
        .expect_err("an unset inherited variable must be refused");
        let msg = err.to_string();
        assert!(msg.contains("task 't'"), "names the task: {msg}");
        assert!(msg.contains("ZZ_TASK_TOKEN"), "names the variable: {msg}");
        assert!(msg.contains("export it"), "names the fix: {msg}");
    }

    /// Literal values are carried alongside inherited ones, so the daemon
    /// applies one consistent set instead of resolving half of them
    /// itself. An empty inherited value is a value, not an absence.
    #[test]
    fn literals_are_carried_and_empty_inherited_values_survive() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.LITERAL = 'fixed'\nenv_vars.EMPTY = { inherit = true }\nexec = 'true'\n",
        );

        let out = resolve_task_env(
            &task,
            "t",
            allow_all(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| Ok(String::new()),
        )
        .expect("resolves");
        assert_eq!(out.set.get("LITERAL").map(String::as_str), Some("fixed"));
        assert_eq!(out.set.get("EMPTY").map(String::as_str), Some(""));
    }

    /// A task declaring no `env_vars` sends nothing, which is the signal
    /// the daemon reads as "resolve this the old way" — so the change is
    /// inert for every task that does not inherit.
    #[test]
    fn a_task_without_env_vars_resolves_to_nothing() {
        let task = task_from_toml("[tasks.t]\nexec = 'true'\n");
        let out = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("no variable should be looked up"),
        )
        .expect("resolves");
        assert!(out.is_empty());
        assert!(out.set.is_empty() && out.drop.is_empty());
    }

    /// A `deny` rule is the user's emergency stop, and it reaches a task's
    /// `env_vars` too: the run fails naming the task, the variable, and the
    /// file the rule lives in, rather than shipping the value into the box.
    #[test]
    fn a_denied_var_fails_the_run_naming_the_policy_file() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("a denied variable must never be read out of this shell"),
        )
        .expect_err("a denied variable must fail the run");

        let msg = err.to_string();
        assert!(msg.contains("task 't'"), "names the task: {msg}");
        assert!(
            msg.contains("AWS_SECRET_ACCESS_KEY"),
            "names the variable: {msg}"
        );
        assert!(msg.contains("[vars] deny"), "names the rule: {msg}");
        assert!(
            msg.contains("/cfg/minimal/user_policy.toml"),
            "names the policy file: {msg}"
        );
    }

    /// `deny` is checked before the lookup, and before `ignore`: a denied
    /// literal has no shell value to read, and a name matching both rules
    /// resolves as denied so a would-be rejection can't be hidden behind an
    /// ignore glob — the same precedence `VarsPolicy::check` applies.
    #[test]
    fn deny_beats_ignore_and_applies_to_literals() {
        let task = task_from_toml("[tasks.t]\nenv_vars.AWS_KEY = 'literal'\nexec = 'true'\n");
        let policy = no_vars_policy()
            .try_with_deny(["AWS_*"])
            .unwrap()
            .try_with_ignore(["AWS_*"])
            .unwrap();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("no lookup happens for a literal"),
        )
        .expect_err("deny must win over ignore");
        assert!(err.to_string().contains("[vars] deny"));
    }

    /// `ignore` drops the variable silently and lets the task run — and it
    /// is applied before the lookup, so an ignored `inherit` need not be
    /// set at all. The unignored siblings are unaffected.
    #[test]
    fn an_ignored_var_is_dropped_without_being_looked_up() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.NOISY_DEBUG = { inherit = true }\n\
             env_vars.KEPT = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy()
            .try_with_ignore(["NOISY_*"])
            .unwrap()
            .try_with_allow(["KEPT"])
            .unwrap();

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |k| {
                assert_eq!(k, "KEPT", "an ignored variable must not be looked up");
                Ok("kept-value".to_string())
            },
        )
        .expect("an unset but ignored variable is not an error");

        assert_eq!(out.set.get("KEPT").map(String::as_str), Some("kept-value"));
        assert!(!out.set.contains_key("NOISY_DEBUG"));
        assert_eq!(out.set.len(), 1);
        // Named on the drop list, not merely absent: the daemon applies
        // `set` by insertion, so a name it is not told about keeps the
        // declaration `minimal.toml` made for it.
        assert!(out.drop.contains("NOISY_DEBUG"));
        assert_eq!(out.drop.len(), 1);
    }

    /// A name the policy cannot decide is referred to the hook rather than
    /// carried. This is the mitigation: resolution reads the user's own
    /// shell, so a `minimal.toml` naming a credential is the project asking
    /// for that credential's value, and the project is what the policy
    /// exists to constrain. `[session.vars]` from the same file has always
    /// been gated this way.
    #[test]
    fn an_unlisted_var_is_referred_to_the_hook_not_carried() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        // A non-empty allow set that does not cover the name.
        let policy = no_vars_policy()
            .try_with_allow(["SOMETHING_ELSE_*"])
            .unwrap();
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::AllowOnce);

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| Ok("secret".to_string()),
        )
        .expect("the hook allowed it");

        assert_eq!(
            hooks.asked(),
            vec!["AWS_SECRET_ACCESS_KEY".to_string()],
            "the unlisted name must reach the hook",
        );
        assert_eq!(
            out.set.get("AWS_SECRET_ACCESS_KEY").map(String::as_str),
            Some("secret"),
        );
    }

    /// The value of an unapproved name is never read out of the shell.
    /// Order matters as much as the verdict: a gate that resolved first
    /// and asked afterwards would already have the secret in hand.
    #[test]
    fn an_unapproved_var_is_never_read_from_the_shell() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::IgnoreOnce);

        let out = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("an unapproved variable must never be read out of this shell"),
        )
        .expect("an ignored variable is not an error");

        assert_eq!(hooks.asked(), vec!["AWS_SECRET_ACCESS_KEY".to_string()]);
        assert!(out.set.is_empty());
        // Dropped by name, so the daemon removes the declaration rather
        // than resolving it against its own environment.
        assert!(out.drop.contains("AWS_SECRET_ACCESS_KEY"));
    }

    /// An empty policy — a fresh install — refers every declared name.
    /// Nothing is carried by default, which is what makes the allow list
    /// a real control rather than an opt-in one.
    #[test]
    fn an_empty_policy_refers_every_name() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.A = 'literal'\nenv_vars.B = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = ScriptedHook::new(boxes::core::decision::ItemDecision::AllowOnce);

        resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| Ok("v".to_string()),
        )
        .expect("the hook allowed both");

        // Sorted, so the prompt order does not depend on HashMap iteration.
        assert_eq!(hooks.asked(), vec!["A".to_string(), "B".to_string()]);
    }

    /// The hook the non-interactive lane actually uses must refuse, not
    /// fake-approve. `NoPromptHook` returns `AllowOnce` for everything so
    /// an activate's later hooks still fire — harmless there, because that
    /// caller only submits a verdict, and fatal here, because this one
    /// reads values: the name's secret would leave the shell before anyone
    /// looked at the summary. Drives the real `RefuseAndRecord`, which the
    /// hand-rolled doubles above cannot stand in for.
    #[test]
    fn the_non_interactive_hook_refuses_before_anything_is_read() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_SECRET_ACCESS_KEY = { inherit = true }\n\
             env_vars.OTHER = { inherit = true }\nexec = 'true'\n",
        );
        let hooks = RefuseAndRecord::default();

        let err = resolve_task_env(
            &task,
            "t",
            no_vars_policy(),
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("no value may be read out of the shell on the refusing path"),
        )
        .expect_err("a refusing hook must fail the run");

        // `{:#}` renders the whole anyhow chain: the gate's abort now
        // arrives wrapped in this call site's context, so the top-level
        // message alone would not say why the run stopped.
        let chain = format!("{err:#}");
        assert!(chain.contains("aborted"), "{chain}");
        assert!(
            chain.contains("env_vars"),
            "names the gate that failed: {chain}"
        );
        assert_eq!(
            hooks.into_names(),
            vec!["AWS_SECRET_ACCESS_KEY".to_string(), "OTHER".to_string()],
            "the refused names are what the caller's snippet is built from",
        );
    }

    /// The refusal snippet is the `[vars] allow` block an operator pastes,
    /// and stays valid TOML for a name that needs escaping.
    #[test]
    fn the_refusal_snippet_is_pasteable_toml() {
        let snippet = refused_vars_snippet(&["DEPLOY_TARGET".to_string()]);
        assert!(snippet.contains("[vars]"), "{snippet}");
        assert!(snippet.contains("DEPLOY_TARGET"), "{snippet}");
        let parsed: toml::Value = toml::from_str(&snippet).expect("snippet must parse");
        assert!(parsed.get("vars").is_some());
    }

    /// A denied name is reported even when an unlisted one sits beside
    /// it. Without the short-circuit the hook answers for the unlisted
    /// name first, and the non-interactive lane tells the operator to
    /// allow-list that one — never mentioning the denial they would hit
    /// on the very next run.
    #[test]
    fn a_denial_is_reported_even_beside_an_unlisted_name() {
        let task = task_from_toml(
            "[tasks.t]\nenv_vars.AWS_KEY = { inherit = true }\n\
             env_vars.ZZ_UNLISTED = { inherit = true }\nexec = 'true'\n",
        );
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();
        let hooks = RefuseAndRecord::default();

        let err = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &hooks,
            |_| panic!("nothing is read out of the shell"),
        )
        .expect_err("the denial must fail the run");

        let msg = err.to_string();
        assert!(msg.contains("AWS_KEY"), "names the denied variable: {msg}");
        assert!(msg.contains("[vars] deny"), "names the rule: {msg}");
        assert!(
            hooks.into_names().is_empty(),
            "the hook must not be consulted once a name is denied",
        );
    }

    /// An echo task's `env_vars` are read by nobody: the daemon answers it
    /// from the declaration and returns before it builds an environment. So
    /// an unset `inherit` on one must not fail the run — it ran fine before
    /// client-side resolution existed — and a denied name on one must not
    /// either, since the task never sees it.
    #[test]
    fn an_echo_task_resolves_to_nothing_whatever_it_declares() {
        let task = task_from_toml(
            "[tasks.t]\necho = 'hi'\nenv_vars.UNSET = { inherit = true }\n\
             env_vars.AWS_KEY = 'literal'\n",
        );
        // Pinned: were the fixture to stop parsing as an echo task, every
        // assertion below would still pass for the wrong reason.
        assert_eq!(task.action.as_echo(), Some("hi"));
        let policy = no_vars_policy().try_with_deny(["AWS_*"]).unwrap();

        let out = resolve_task_env(
            &task,
            "t",
            policy,
            &policy_path_fixture(),
            &project_source(),
            &NeverAsked,
            |_| panic!("an echo task looks nothing up"),
        )
        .expect("an echo task neither resolves nor denies");

        assert!(out.is_empty(), "nothing to send: {out:?}");
    }

    /// `cmd_task_run` rejects a task the project's minimal.toml does not
    /// declare *before* it ever touches the daemon: the declared-task guard
    /// runs on the resolved project path ahead of `ensure_daemon`, so an
    /// undeclared name errors client-side — naming the unknown task and the
    /// declared list — with no session created and no daemon required. This
    /// pins the entry-path contract of the command itself; the daemon-backed
    /// run/finalize legs need a live daemon and are covered by the session
    /// e2e, not a unit test.
    #[tokio::test]
    async fn cmd_task_run_rejects_an_undeclared_task_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\necho = 'x'\n",
        )
        .unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = TaskRunArgs {
            task: "deploy".into(),
            name: None,
            network: None,
            egress: crate::EgressArgs::default(),
            other: crate::BoxOverrideArgs::default(),
            detach: false,
            args: vec![],
        };

        let err = cmd_task_run(&global, args)
            .await
            .expect_err("an undeclared task must be rejected before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("unknown task 'deploy'"), "got: {msg}");
        assert!(msg.contains("declared tasks: build"), "got: {msg}");
    }

    /// `cmd_task_run` resolves a task's `env_vars` against the invoking
    /// shell *before* it ever touches the daemon. With an empty policy and
    /// no terminal, a declared `{ inherit = true }` variable is refused by
    /// the non-interactive hook, so the run fails client-side — naming the
    /// task, the count, and the policy file to edit — with no session
    /// created and no daemon required. This pins the policy-rejection leg
    /// of the entry path; the daemon-backed run/finalize legs need a live
    /// daemon and are covered by the session e2e, not a unit test.
    #[tokio::test]
    async fn cmd_task_run_refuses_an_unapproved_inherited_var_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\nexec = 'true'\nenv_vars.ZZ_TASK_TOKEN = { inherit = true }\n",
        )
        .unwrap();

        // An empty `[vars]` policy, isolated from the developer's real
        // config, so the variable is always unapproved and the run always
        // reaches the refusal asserted below rather than the inherited
        // lookup a permissive developer policy would allow.
        let config = tempfile::tempdir().unwrap();
        let minimal_dir = config.path().join("minimal");
        std::fs::create_dir_all(&minimal_dir).unwrap();
        std::fs::write(minimal_dir.join("user_policy.toml"), "[vars]\n").unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = TaskRunArgs {
            task: "build".into(),
            name: None,
            network: None,
            egress: crate::EgressArgs::default(),
            other: crate::BoxOverrideArgs::default(),
            detach: false,
            args: vec![],
        };

        let err = cmd_task_run(&global, args)
            .await
            .expect_err("an unapproved inherited variable must be refused before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("task 'build'"), "names the task: {msg}");
        assert!(
            msg.contains("1 environment variable"),
            "names the count: {msg}"
        );
        assert!(
            msg.contains("policy does not allow"),
            "names the gate: {msg}"
        );
    }

    /// `cmd_task_run` resolves a task's `env_vars` against the invoking
    /// shell *before* it ever touches the daemon: an `{ inherit = true }`
    /// variable the policy allows but that is not set in this shell fails
    /// client-side — naming the task, the variable, and the fix — with no
    /// session created and no daemon required. This pins the unset-inherited
    /// leg of the entry path; the daemon-backed run/finalize legs need a
    /// live daemon and are covered by the session e2e, not a unit test.
    #[tokio::test]
    async fn cmd_task_run_rejects_an_unset_inherited_var_client_side() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join(mfile::MFILE_NAME),
            b"[tasks.build]\nexec = 'true'\nenv_vars.ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED = { inherit = true }\n",
        )
        .unwrap();

        // A policy that allows the variable, so the gate does not refuse it
        // and the unset-inherited lookup is what fails.
        let config = tempfile::tempdir().unwrap();
        let minimal_dir = config.path().join("minimal");
        std::fs::create_dir_all(&minimal_dir).unwrap();
        std::fs::write(
            minimal_dir.join("user_policy.toml"),
            "[vars]\nallow = [\"ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED\"]\n",
        )
        .unwrap();

        let global = GlobalArgs {
            repo_dir: Some(project.path().to_path_buf()),
            config_dir: Some(config.path().to_path_buf()),
            no_input: true,
            ..Default::default()
        };
        let args = TaskRunArgs {
            task: "build".into(),
            name: None,
            network: None,
            egress: crate::EgressArgs::default(),
            other: crate::BoxOverrideArgs::default(),
            detach: false,
            args: vec![],
        };

        let err = cmd_task_run(&global, args)
            .await
            .expect_err("an unset inherited variable must be rejected before the daemon");
        let msg = err.to_string();
        assert!(msg.contains("task 'build'"), "names the task: {msg}");
        assert!(
            msg.contains("ZZ_MINIMAL_TASK_RUN_UNSET_INHERITED"),
            "names the variable: {msg}"
        );
        assert!(msg.contains("export it"), "names the fix: {msg}");
    }

    /// A project directory whose `minimal.toml` is `body`.
    fn project_with(body: &str) -> (tempfile::TempDir, camino::Utf8PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(mfile::MFILE_NAME), body).unwrap();
        let path = camino::Utf8PathBuf::from_path_buf(dir.path().to_path_buf())
            .expect("temp path is UTF-8");
        (dir, path)
    }

    /// [`task_box_network`] for task `task` on a native host.
    fn box_network(
        project: &camino::Utf8Path,
        task: &str,
        network: Option<crate::CliNetworkMode>,
        flags: &crate::EgressArgs,
    ) -> Result<TaskBoxNetwork, anyhow::Error> {
        task_box_network(
            project,
            task,
            RunVerb::Task,
            network,
            flags,
            paths::HostKind::Minimald,
        )
    }

    /// NET-060: with no network flag and no network declared, a task box is
    /// the `host_ip` box with the default policy that every task run
    /// created before the flags existed.
    #[test]
    fn task_box_network_unchanged_without_flags_or_declaration() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("a task with no network declaration runs");
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());
        assert!(net.hints.is_empty());
        assert_eq!(net.mode_layer, None);
        // The same on a VM host, where `host_ip` is the default too.
        let net = task_box_network(
            &project,
            "build",
            RunVerb::Box,
            None,
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .unwrap();
        assert_eq!(
            (net.mode, net.policy),
            (boxes::NetworkMode::HostNet, boxes::BoxPolicy::default())
        );
    }

    /// gominimal/arch#209: a task that `uses` a service runs with the
    /// service's hosts in its egress. On a `host_ip` task with no egress
    /// section, which admits every name, it adds nothing.
    #[test]
    fn task_box_network_resolves_the_services_it_uses() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\nnetwork = { mode = \"own_ip\", uses = [\"linear-api-key\"] }\n",
        );
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the task runs");
        assert_eq!(
            net.policy.egress.and_then(|e| e.allow_dns_hosts),
            Some(vec!["api.linear.app".to_owned()])
        );
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\nnetwork = { uses = [\"linear-api-key\"] }\n",
        );
        let net = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("the task runs");
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());
    }

    /// BCLI-024, gominimal/arch#200: `min task run --network none` clears
    /// the egress and the ingress that the task inherits, as a session
    /// start does, and is not refused. Without the flag, a task box applies
    /// no file ingress, so `ingress` in `[defaults]` refuses the run
    /// (BCLI-090). An egress flag on a `none` box is still refused
    /// (NET-065).
    #[test]
    fn network_none_flag_drops_file_egress_and_ingress_on_task_run() {
        let (_dir, project) = project_with(
            "[defaults.network]\nmode = \"own_ip\"\n\
             egress = { allow_dns_hosts = [\"a.example\"] }\n\
             ingress = [{ port = 8080 }]\n\n\
             [tasks.build]\nexec = 'true'\n",
        );
        let refusal = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect_err("a task box applies no [defaults] ingress");
        assert!(
            refusal
                .downcast_ref::<crate::TaskNetworkUnapplied>()
                .is_some(),
            "{refusal:#}"
        );

        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &crate::EgressArgs::default(),
        )
        .expect("--network none is not refused");
        assert_eq!(net.mode, boxes::NetworkMode::NoNet);
        assert_eq!(net.policy.egress, None);
        assert_eq!(net.policy.ingress, None);

        let flags = crate::EgressArgs {
            allow_dns_hosts: vec!["b.example".to_owned()],
            ..crate::EgressArgs::default()
        };
        box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &flags,
        )
        .expect_err("an egress flag on a none box is refused");
    }

    /// gominimal/arch#188, NET-037: a more specific `mode` in a legacy
    /// spelling, `no-net`, clears the `ingress` of an earlier layer as
    /// `none` does, so that ingress does not refuse the run. An `ingress`
    /// with no such mode still does.
    #[test]
    fn task_legacy_no_net_mode_clears_inherited_ingress() {
        let (_dir, project) = project_with(
            "[defaults.network]\ningress = [{ port = 8080 }]\n\n\
             [tasks.offline]\nexec = 'true'\n\n[tasks.offline.network]\nmode = \"no-net\"\n\n\
             [tasks.online]\nexec = 'true'\n",
        );
        crate::task_project_egress(&project, "offline", None)
            .expect("no-net clears the inherited ingress");
        let refusal = crate::task_project_egress(&project, "online", None)
            .expect_err("the ingress reaches no task box");
        assert!(
            refusal
                .downcast_ref::<crate::TaskNetworkUnapplied>()
                .is_some(),
            "{refusal:#}"
        );
    }

    /// gominimal/arch#188: `network.mode` and `network.egress` can come
    /// from two tables. The own_ip refusal names the table that sets the
    /// mode, not the table that sets the egress.
    #[test]
    fn task_box_network_own_ip_refusal_names_the_mode_table() {
        let (_dir, project) = project_with(
            "[defaults.network.egress]\nallow_dns_hosts = [\"a.example\"]\n\n\
             [tasks.coder]\nexec = 'true'\nnetwork = { mode = \"own_ip\" }\n",
        );
        let error = task_box_network(
            &project,
            "coder",
            RunVerb::Task,
            None,
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .expect_err("own_ip is refused on a VM host");
        assert_eq!(
            error.to_string(),
            "Cannot run the task: [tasks.coder] in minimal.toml sets network.mode = \"own_ip\", \
             which is not available to `min task run` on a host that runs boxes in a VM. Run it \
             with --network host_ip."
        );
    }

    /// NET-060, arch#166: with no `--network`, the box takes the
    /// `network.mode` the expanded entry declares, from the task's entry or
    /// a default table. `--network` overrides it.
    #[test]
    fn task_box_network_takes_the_entry_mode_without_a_flag() {
        let (_dir, project) = project_with(
            "[tasks.coder]\nexec = 'true'\n\n\
             [tasks.coder.network]\nmode = \"own_ip\"\n\n\
             [tasks.coder.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
        );
        declared_task(&project, "coder").expect("a task entry may declare its network");
        let net = box_network(&project, "coder", None, &crate::EgressArgs::default())
            .expect("an own_ip task runs on a native host");
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.mode_layer.as_deref(), Some("[tasks.coder]"));
        assert_eq!(
            net.policy.egress,
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["github.com".into()]),
                ..boxes::EgressPolicy::default()
            })
        );

        // The flag wins over the file.
        let net = box_network(
            &project,
            "coder",
            Some(crate::CliNetworkMode::HostNet),
            &crate::EgressArgs::default(),
        )
        .unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::HostNet);
        assert_eq!(net.mode_layer, None);

        // A legacy spelling in `[defaults.task]` reads as the current mode,
        // with its hint.
        let (_dir, defaults) = project_with(
            "[defaults.task.network]\nmode = \"own-ip\"\n\n[tasks.lint]\nexec = 'true'\n",
        );
        let net = box_network(&defaults, "lint", None, &crate::EgressArgs::default()).unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.mode_layer.as_deref(), Some("[defaults.task]"));
        assert_eq!(net.hints.len(), 1, "{:?}", net.hints);

        // On a VM host the file's own_ip is refused, naming where it came
        // from. The task declares egress, so `none` is not offered.
        let error = task_box_network(
            &project,
            "coder",
            RunVerb::Box,
            None,
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .expect_err("own_ip from the file refuses on a VM host");
        assert_eq!(
            error.to_string(),
            "Cannot run the task: [tasks.coder] in minimal.toml sets network.mode = \"own_ip\", \
             which is not available to `min box run` on a host that runs boxes in a VM. Run it \
             with --network host_ip."
        );
    }

    /// A project whose `[boxes.check]` entry has the type `ci`, which
    /// extends `task` and sets a package and an egress default.
    const CI_TASK_PROJECT: &str = "[box_types.ci]\nextends = \"task\"\n\n\
        [box_types.ci.defaults]\npackages = [\"make\"]\n\n\
        [box_types.ci.defaults.network.egress]\nallow_dns_hosts = [\"t.example\"]\n\n\
        [boxes.check]\ntype = \"ci\"\nexec = \"make check\"\n";

    // BCLI-090, BOX-233: `min task run` and `min box run` (which `min box
    // start` runs detached) of an entry whose project Box Type extends
    // `task` find the task, and the box takes the type's network defaults.
    // The create request's policy and the stored spec carry the type's
    // egress, and the task root's constraints fix no terminal and the
    // `until_complete` lifetime. A `[boxes.<name>]` entry of the type
    // `task` runs the same way (#3213).
    #[test]
    fn task_type_entry_run_takes_its_type_network() {
        let (_dir, project) = project_with(CI_TASK_PROJECT);
        let mut specs = Vec::new();
        for verb in [RunVerb::Task, RunVerb::Box] {
            let net = task_box_network(
                &project,
                "check",
                verb,
                None,
                &crate::EgressArgs::default(),
                paths::HostKind::Minimald,
            )
            .expect("the entry's network resolves");
            let egress = Some(vec!["t.example".to_owned()]);
            assert_eq!(
                net.policy
                    .egress
                    .as_ref()
                    .and_then(|e| e.allow_dns_hosts.clone()),
                egress,
                "{verb:?}: the type's egress is the box's policy"
            );
            let mut request = minimald_rpc::CreateSessionRequest::new(
                String::new(),
                paths::HostAbsPath::try_new(project.clone()).unwrap(),
                net.mode,
                net.policy,
            );
            let declared = declared_task(&project, "check").expect("the entry is a task");
            let mut spec = task_box_spec("check", &declared, crate::spec_flags(&request), &[])
                .expect("a task has a spec");
            let expanded = crate::task_box_entry(
                &project,
                "check",
                true,
                &crate::SelectedLoadouts::default(),
                None,
            )
            .expect("the entry expands")
            .expect("the project declares the entry");
            // BOX-064: the type's default packages reach the task box.
            assert_eq!(
                expanded.wire.packages.as_deref(),
                Some(&["make".to_owned()][..]),
                "{verb:?}: the type's packages are the box's"
            );
            put_task_spec(
                &mut request,
                "check",
                Some(&mut spec),
                Some(&expanded.spec),
                &[],
            )
            .expect("the spec encodes");
            let stored: mfile::spec::BoxSpec =
                serde_json_lenient::from_value(request.spec.clone().expect("a spec"))
                    .expect("the spec reads");
            assert_eq!(stored.entry, "check", "{verb:?}");
            // BOX-001: the stored spec names the entry's own type and the
            // built-in root it extends.
            assert_eq!(stored.box_type, "ci", "{verb:?}");
            assert_eq!(stored.root(), boxes::TASK_BOX_TYPE, "{verb:?}");
            assert!(
                !stored.pty_enabled,
                "{verb:?}: the task root has no terminal"
            );
            assert_eq!(stored.lifetime, mfile::spec::Lifetime::UntilComplete);
            assert_eq!(
                stored.entrypoint,
                mfile::spec::Entrypoint::for_task("check"),
                "{verb:?}"
            );
            assert_eq!(
                stored
                    .network
                    .policy
                    .egress
                    .as_ref()
                    .and_then(|e| e.allow_dns_hosts.clone()),
                egress,
                "{verb:?}: the stored spec carries the type's egress"
            );
            specs.push(stored);
        }
        assert_eq!(specs[0], specs[1], "both verbs store the same spec");

        let (_dir, project) = project_with("[boxes.build]\ntype = \"task\"\nexec = \"make\"\n");
        declared_task(&project, "build").expect("a [boxes] task entry is a task");
        assert!(
            crate::task_box_entry(
                &project,
                "build",
                true,
                &crate::SelectedLoadouts::default(),
                None
            )
            .expect("the entry expands")
            .is_some()
        );
    }

    // BCLI-090: a `[boxes.default]` task entry with no action is refused as
    // a task, exit 3, and never as the implicit session's terminal, exit 2.
    #[test]
    fn task_type_entry_default_without_action_is_refused_as_a_task() {
        let (_dir, project) = project_with("[boxes.default]\ntype = \"task\"\n");
        let file = mfile::File::from_dir_recursive(project.as_std_path()).expect("loads");
        refuse_terminal_entry(Some(&file), "default").expect("not the implicit session");
        let error = declared_task(&project, "default").expect_err("no action");
        assert!(
            error.downcast_ref::<TaskFileInvalid>().is_some(),
            "{error:#}"
        );
        assert_eq!(
            error.to_string(),
            "found a broken minimal.toml while resolving tasks: `[boxes.default]` in \
             minimal.toml declares a task, and it sets no action. Set one of `exec`, \
             `bash`, `cmdcmd` or `echo` in `[boxes.default]`."
        );
        // A project with no task named `default` keeps the terminal refusal.
        let (_dir, project) = project_with("[tasks.build]\nexec = \"true\"\n");
        let file = mfile::File::from_dir_recursive(project.as_std_path()).expect("loads");
        let error = refuse_terminal_entry(Some(&file), "default").expect_err("a terminal");
        assert!(
            error.downcast_ref::<RunNeedsTerminal>().is_some(),
            "{error:#}"
        );
    }

    // BCLI-090, #3671: a network key that a task box does not apply, set in
    // a layer that a task-rooted project type's entry expands from, refuses
    // the run with exit 3 and names the layer. `[defaults.task]` is no layer
    // of a `ci` entry, so it does not refuse one.
    #[test]
    fn task_type_entry_run_refuses_an_unapplied_type_network_key() {
        let ci =
            "[box_types.ci]\nextends = \"task\"\n\n[boxes.check]\ntype = \"ci\"\nexec = \"true\"\n";
        for (layer, toml) in [
            (
                "[box_types.ci.defaults]",
                format!("{ci}\n[box_types.ci.defaults.network]\nquic443 = \"block\"\n"),
            ),
            (
                "[defaults.ci]",
                format!("{ci}\n[defaults.ci.network]\nquic443 = \"block\"\n"),
            ),
            (
                "[box_types.ci.defaults]",
                "[box_types.base]\nextends = \"task\"\n\n\
                 [box_types.base.defaults.network]\nquic443 = \"block\"\n\n\
                 [box_types.ci]\nextends = \"base\"\n\n\
                 [box_types.ci.defaults.network]\ningress = []\n\n\
                 [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n"
                    .to_owned(),
            ),
        ] {
            let (_dir, project) = project_with(&toml);
            let refusal = box_network(&project, "check", None, &crate::EgressArgs::default())
                .expect_err("an unapplied key refuses the run");
            let unapplied = refusal
                .downcast_ref::<crate::TaskNetworkUnapplied>()
                .unwrap_or_else(|| panic!("{refusal:#}"));
            assert_eq!(crate::TaskNetworkUnapplied::EXIT_CODE, 3);
            let text = unapplied.to_string();
            assert!(
                text.starts_with(&format!("{layer} in minimal.toml sets network.")),
                "{text}"
            );
        }
        let (_dir, project) = project_with(&format!(
            "{ci}\n[box_types.ci.defaults.network]\nquic443 = \"block\"\n"
        ));
        assert_eq!(
            box_network(&project, "check", None, &crate::EgressArgs::default())
                .expect_err("refused")
                .to_string(),
            "[box_types.ci.defaults] in minimal.toml sets network.quic443, which is not \
             applied to a task box. Remove network.quic443 from [box_types.ci.defaults], \
             and set it with `min task run --quic443 block check`."
        );
        // A deeper type's key is found under its own table.
        let (_dir, project) = project_with(
            "[box_types.base]\nextends = \"task\"\n\n\
             [box_types.base.defaults.network]\nbep = { }\n\n\
             [box_types.ci]\nextends = \"base\"\n\n\
             [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n",
        );
        assert_eq!(
            box_network(&project, "check", None, &crate::EgressArgs::default())
                .expect_err("refused")
                .to_string(),
            "[box_types.base.defaults] in minimal.toml sets network.bep, which is not \
             applied to a task box. Remove network.bep from [box_types.base.defaults]."
        );
        let (_dir, project) =
            project_with(&format!("{ci}\n[defaults.task.network]\nbep = {{ }}\n"));
        box_network(&project, "check", None, &crate::EgressArgs::default())
            .expect("[defaults.task] is no layer of a ci entry");
    }

    // BCLI-090, #3266: an `env_vars` or `patches` that a task entry's
    // project Box Type sets would not reach the task box, so `min task run`
    // and `min box run` (which `min box start` runs) refuse it with exit 3,
    // naming the table and the entry to set it in. The entry's own
    // `env_vars` and `patches` run.
    #[test]
    fn task_type_entry_run_refuses_its_type_env_vars_and_patches() {
        let ci = "[box_types.ci]\nextends = \"task\"\n\n\
                  [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n";
        for (layer, key, toml) in [
            (
                "[box_types.ci.defaults]",
                "env_vars",
                format!("{ci}\n[box_types.ci.defaults]\nenv_vars = {{ FOO = \"1\" }}\n"),
            ),
            (
                "[box_types.ci.defaults]",
                "patches",
                format!(
                    "{ci}\n[box_types.ci.defaults]\n\
                     patches = [{{ source = \"a\", dest = \"/b\" }}]\n"
                ),
            ),
            (
                "[defaults.ci]",
                "env_vars",
                format!("{ci}\n[defaults.ci]\nenv_vars = {{ FOO = \"1\" }}\n"),
            ),
            (
                "[defaults.ci]",
                "patch",
                format!("{ci}\n[defaults.ci.patch.file]\n\"~/fixture\" = \"ro\"\n"),
            ),
        ] {
            let (_dir, project) = project_with(&toml);
            for verb in [RunVerb::Task, RunVerb::Box] {
                let refusal = task_box_network(
                    &project,
                    "check",
                    verb,
                    None,
                    &crate::EgressArgs::default(),
                    paths::HostKind::Minimald,
                )
                .expect_err("the type's value would not reach the box");
                assert!(
                    refusal
                        .downcast_ref::<crate::TaskNetworkUnapplied>()
                        .is_some(),
                    "{refusal:#}"
                );
                assert_eq!(crate::TaskNetworkUnapplied::EXIT_CODE, 3);
                let remedy = if key == "env_vars" {
                    format!("Remove {key} from {layer}, and set it in [boxes.check].")
                } else {
                    format!(
                        "Remove {key} from {layer}. A task takes its patches only from the \
                         patch table of its own entry, [boxes.check]."
                    )
                };
                assert_eq!(
                    refusal.to_string(),
                    format!(
                        "{layer} in minimal.toml sets {key}, which does not reach a task box. \
                         {remedy}"
                    ),
                    "{verb:?}"
                );
            }
        }
        let (_dir, project) = project_with(&format!(
            "{ci}env_vars = {{ FOO = \"1\" }}\n\n[boxes.check.patch.file]\n\"~/fixture\" = \"ro\"\n"
        ));
        declared_task(&project, "check").expect("the entry's own patch table reads as a task's");
        box_network(&project, "check", None, &crate::EgressArgs::default())
            .expect("the entry's own env_vars and patches run");
        let (_dir, project) = project_with(
            "[defaults.task]\nenv_vars = { FOO = \"1\" }\n\n[tasks.build]\nexec = \"true\"\n",
        );
        box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect("[defaults.task] stays the gap of #3266");
    }

    // BOX-059: with a broken `[box_types]`, a run of an entry of a project
    // type refuses with the first Box Type error, exit 3, and not as an
    // unknown task. A `[tasks.<name>]` entry beside it still runs.
    #[test]
    fn task_type_entry_run_refuses_a_broken_box_type() {
        let (_dir, project) = project_with(
            "[box_types.ci]\nextends = \"task\"\n\n[box_types.loop]\nextends = \"loop\"\n\n\
             [boxes.check]\ntype = \"ci\"\nexec = \"true\"\n\n[tasks.build]\nexec = \"true\"\n",
        );
        let error = crate::refuse_unresolved_run_entry(&project, "check")
            .expect_err("a broken [box_types] refuses the entry");
        let invalid = error
            .downcast_ref::<crate::ProjectFileInvalid>()
            .unwrap_or_else(|| panic!("an invalid minimal.toml: {error:#}"));
        assert!(
            matches!(invalid.error, mfile::Error::BoxType(_)),
            "{error:#}"
        );
        assert_eq!(invalid.error.exit_code(), Some(3));
        assert_eq!(
            invalid.to_string(),
            "Cannot start the box: the project's minimal.toml does not load: \
             `[box_types.loop]` extends itself through `loop` -> `loop`. Change one \
             `extends` so that the chain ends at a built-in type."
        );
        crate::refuse_unresolved_run_entry(&project, "build").expect("a built-in type resolves");
        declared_task(&project, "build").expect("the [tasks] entry still runs");

        // BCLI-090: a task entry with no action, as `min init <entry> --type
        // task` writes it, leaves the file loading, and its run refuses it
        // with exit 3.
        let (_dir, project) = project_with(
            "[box_types.ci]\nextends = \"task\"\n\n[boxes.check]\ntype = \"ci\"\n\n\
             [tasks.build]\nexec = \"true\"\n",
        );
        let error = declared_task(&project, "check").expect_err("no action");
        let invalid = error
            .downcast_ref::<TaskFileInvalid>()
            .unwrap_or_else(|| panic!("an invalid minimal.toml: {error:#}"));
        assert_eq!(invalid.error.exit_code(), Some(3));
        assert_eq!(
            error.to_string(),
            "found a broken minimal.toml while resolving tasks: `[boxes.check]` in \
             minimal.toml declares a task, and it sets no action. Set one of `exec`, \
             `bash`, `cmdcmd` or `echo` in `[boxes.check]`."
        );
        declared_task(&project, "build").expect("the other task still runs");
    }

    /// NET-060: the network flag and the egress flags reach the create
    /// request, and the task's stored spec holds them.
    #[test]
    fn task_box_network_flags_reach_the_create_request() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let flags = crate::EgressArgs {
            allow_service: Vec::new(),
            allow_subnets: vec!["10.0.0.1/8".into()],
            allow_dns_hosts: vec!["github.com".into()],
            allow_protocols: vec!["tcp".into()],
            deny_subnets: vec!["169.254.169.254/32".into()],
            deny_all_egress: false,
        };
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &flags,
        )
        .expect("an own_ip task box with egress flags runs on a native host");
        let expected = boxes::EgressPolicy {
            allow_subnets: Some(vec!["10.0.0.0/8".into()]),
            allow_dns_hosts: Some(vec!["github.com".into()]),
            allow_protocols: Some(vec![boxes::IpProto::Tcp]),
            deny_subnets: Some(vec!["169.254.169.254/32".into()]),
        };

        let request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(project.clone()).unwrap(),
            net.mode,
            net.policy,
        );
        assert_eq!(request.config.network, boxes::NetworkMode::OwnIp);
        assert_eq!(request.config.policy.egress.as_ref(), Some(&expected));
        let declared = declared_task(&project, "build").unwrap();
        let spec = task_box_spec("build", &declared, crate::spec_flags(&request), &[])
            .expect("a non-interactive task has a spec");
        assert_eq!(spec.network.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(spec.network.policy.egress, Some(expected));

        // `--deny-all-egress` is the deny-all section on its own.
        let deny_all = crate::EgressArgs {
            deny_all_egress: true,
            ..crate::EgressArgs::default()
        };
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &deny_all,
        )
        .unwrap();
        assert_eq!(net.policy.egress, Some(boxes::EgressPolicy::deny_all()));
    }

    /// NET-060: the egress the project's `minimal.toml` declares for the
    /// task reaches the box policy, read from `[defaults]`,
    /// `[defaults.task]` and the task's entry, a later layer replacing an
    /// earlier one. A session entry's egress is not the task's.
    #[test]
    fn task_box_network_reads_the_task_egress_from_minimal_toml() {
        let (_dir, project) = project_with(
            "[defaults.network.egress]\n\
             allow_dns_hosts = [\"defaults.example\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n\n\
             [defaults.task.network.egress]\n\
             allow_protocols = [\"tcp\"]\n\n\
             [sessions.default.network.egress]\n\
             allow_dns_hosts = [\"session.example\"]\n\n\
             [tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_dns_hosts = [\"build.example\"]\n\n\
             [tasks.lint]\nexec = 'true'\n",
        );
        let egress_of = |task: &str| {
            box_network(
                &project,
                task,
                Some(crate::CliNetworkMode::OwnIp),
                &crate::EgressArgs::default(),
            )
            .expect("the project file loads")
            .policy
            .egress
        };
        // The task entry's egress table replaces the defaults' table.
        assert_eq!(
            egress_of("build"),
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["build.example".into()]),
                ..boxes::EgressPolicy::default()
            })
        );
        // A task with no table of its own takes `[defaults.task]` over
        // `[defaults]`, and never the session entry's.
        assert_eq!(
            egress_of("lint"),
            Some(boxes::EgressPolicy {
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                ..boxes::EgressPolicy::default()
            })
        );

        // A bad egress value in the task's table is an invalid
        // `minimal.toml`, refused before the daemon.
        let (_bad_dir, bad) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\nallow_protocols = [\"carrier-pigeon\"]\n",
        );
        let refusal = box_network(&bad, "build", None, &crate::EgressArgs::default())
            .expect_err("an unknown protocol refuses the run");
        assert!(
            refusal
                .downcast_ref::<crate::ProjectFileInvalid>()
                .is_some(),
            "{refusal:?}"
        );
    }

    /// #3252, BCLI-090: a `network` key that a task box does not apply,
    /// declared in the task's own table, `[defaults.task]` or `[defaults]`,
    /// refuses the run and names the key, the table and the next step. A
    /// key in `[defaults.session]` is no layer of a task and does not
    /// refuse it.
    #[test]
    fn task_box_network_refuses_a_network_key_a_task_does_not_apply() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network]\nmode = \"own_ip\"\nquic443 = \"block\"\n",
        );
        let refusal = box_network(&project, "build", None, &crate::EgressArgs::default())
            .expect_err("quic443 on a task refuses the run");
        assert_eq!(
            refusal.to_string(),
            "[tasks.build] in minimal.toml sets network.quic443, which is not applied to a \
             task box. Remove network.quic443 from [tasks.build], and set it with \
             `min task run --quic443 block build`."
        );

        let (_dir, defaults_task) =
            project_with("[defaults.task.network]\nbep = { }\n\n[tasks.build]\nexec = 'true'\n");
        let refusal = box_network(&defaults_task, "build", None, &crate::EgressArgs::default())
            .expect_err("bep in [defaults.task] refuses the run");
        assert_eq!(
            refusal.to_string(),
            "[defaults.task] in minimal.toml sets network.bep, which is not applied to a \
             task box. Remove network.bep from [defaults.task]."
        );

        // The keys a task box applies, flat egress spellings included, run.
        // A session-only key in `[defaults.session]` is no layer of a task.
        let (_dir, applied) = project_with(
            "[defaults.session.network]\nquic443 = \"block\"\n\n\
             [tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network]\nmode = \"own_ip\"\n\
             egress_allow_dns = [\"build.example\"]\n\n\
             [tasks.lint]\nexec = 'true'\n",
        );
        box_network(&applied, "build", None, &crate::EgressArgs::default())
            .expect("mode and egress are applied");
        box_network(&applied, "lint", None, &crate::EgressArgs::default())
            .expect("a [defaults.session] key does not refuse a task");

        // `[defaults]` is a layer of every entry, a task's included, so its
        // unapplied key refuses the run with exit 3 and names `[defaults]`.
        let (_dir, defaults) = project_with(
            "[defaults.network]\nquic443 = \"block\"\n\n[tasks.lint]\nexec = 'true'\n",
        );
        let refusal = box_network(&defaults, "lint", None, &crate::EgressArgs::default())
            .expect_err("a [defaults] key refuses a task");
        assert!(
            refusal
                .downcast_ref::<crate::TaskNetworkUnapplied>()
                .is_some(),
            "{refusal:#}"
        );
        assert_eq!(crate::TaskNetworkUnapplied::EXIT_CODE, 3);
        assert_eq!(
            refusal.to_string(),
            "[defaults] in minimal.toml sets network.quic443, which is not applied to a \
             task box. Remove network.quic443 from [defaults], and set it with \
             `min task run --quic443 block lint`."
        );
    }

    /// arch#166: a list egress flag adds to the file's list, the file's
    /// values first and each value once, and `--allow-protocols` replaces
    /// the file's list.
    #[test]
    fn task_box_network_list_flag_adds_to_the_file_list() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_dns_hosts = [\"file.example\"]\n\
             allow_protocols = [\"udp\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n",
        );
        let run = |flags: crate::EgressArgs| {
            box_network(
                &project,
                "build",
                Some(crate::CliNetworkMode::OwnIp),
                &flags,
            )
            .unwrap()
            .policy
            .egress
        };
        assert_eq!(
            run(crate::EgressArgs {
                allow_dns_hosts: vec!["flag.example".into(), "file.example".into()],
                allow_protocols: vec!["tcp".into()],
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                allow_dns_hosts: Some(vec!["file.example".into(), "flag.example".into()]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into()]),
                ..boxes::EgressPolicy::default()
            })
        );
    }

    /// arch#166: `--deny-subnets` adds to the file's deny ranges, so a flag
    /// meant to deny can never drop a range the file denies.
    #[test]
    fn task_box_network_deny_subnets_flag_keeps_the_file_denies() {
        let (_dir, project) = project_with(
            "[tasks.coder]\nexec = 'true'\n\n\
             [tasks.coder.network.egress]\n\
             allow_subnets = [\"0.0.0.0/0\"]\n\
             deny_subnets = [\"169.254.169.254/32\", \"10.0.0.0/8\"]\n",
        );
        let net = box_network(
            &project,
            "coder",
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs {
                deny_subnets: vec!["192.168.0.0/16".into()],
                ..crate::EgressArgs::default()
            },
        )
        .unwrap();
        assert_eq!(
            net.policy.egress.and_then(|egress| egress.deny_subnets),
            Some(vec![
                "169.254.169.254/32".into(),
                "10.0.0.0/8".into(),
                "192.168.0.0/16".into()
            ])
        );
    }

    /// arch#166, NET-140: `--deny-all-egress` only narrows. It empties the
    /// file's `allow_subnets` and `allow_dns_hosts`, `--allow-protocols`
    /// replaces the protocols, and the file's `deny_subnets` stays with the
    /// flag's added.
    #[test]
    fn task_box_network_deny_all_only_narrows() {
        let (_dir, project) = project_with(
            "[tasks.build]\nexec = 'true'\n\n\
             [tasks.build.network.egress]\n\
             allow_subnets = [\"0.0.0.0/0\"]\n\
             allow_dns_hosts = [\"file.example\"]\n\
             deny_subnets = [\"169.254.169.254/32\"]\n",
        );
        let run = |flags: crate::EgressArgs| {
            box_network(
                &project,
                "build",
                Some(crate::CliNetworkMode::OwnIp),
                &flags,
            )
            .unwrap()
            .policy
            .egress
        };
        assert_eq!(
            run(crate::EgressArgs {
                deny_all_egress: true,
                allow_protocols: vec!["tcp".into()],
                deny_subnets: vec!["10.0.0.0/8".into()],
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                allow_subnets: Some(vec![]),
                allow_dns_hosts: Some(vec![]),
                allow_protocols: Some(vec![boxes::IpProto::Tcp]),
                deny_subnets: Some(vec!["169.254.169.254/32".into(), "10.0.0.0/8".into()]),
            })
        );
        // Alone, it is the deny-all section with the file's deny ranges.
        assert_eq!(
            run(crate::EgressArgs {
                deny_all_egress: true,
                ..crate::EgressArgs::default()
            }),
            Some(boxes::EgressPolicy {
                deny_subnets: Some(vec!["169.254.169.254/32".into()]),
                ..boxes::EgressPolicy::deny_all()
            })
        );
    }

    /// NET-065: a `none` box refuses an egress flag before the daemon, in
    /// the daemon's own words, naming the flags. BCLI-024: `--network none`
    /// clears the egress that `[defaults]`, `[defaults.task]` or the task's
    /// entry sets, so that egress alone does not refuse. With no egress it
    /// runs.
    #[test]
    fn task_box_network_none_refuses_egress() {
        let daemon = "egress rules need network mode own_ip or host_ip (this box is none): a \
                      none box has no network to apply them to.";
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let refusal = |project: &camino::Utf8Path, flags: crate::EgressArgs| {
            box_network(project, "build", Some(crate::CliNetworkMode::NoNet), &flags)
                .expect_err("--network none refuses egress")
                .to_string()
        };
        assert_eq!(
            refusal(
                &project,
                crate::EgressArgs {
                    deny_subnets: vec!["10.0.0.0/8".into()],
                    deny_all_egress: true,
                    ..crate::EgressArgs::default()
                }
            ),
            format!(
                "{daemon} The box's egress rules come from --deny-subnets and \
                 --deny-all-egress. Run it with --network host_ip or --network own_ip, or \
                 without --deny-subnets and --deny-all-egress."
            )
        );
        // gominimal/arch#209: `--allow-service` is an egress flag, and the
        // refusal names it.
        assert_eq!(
            refusal(
                &project,
                crate::EgressArgs {
                    allow_service: vec!["github".into()],
                    ..crate::EgressArgs::default()
                }
            ),
            format!(
                "{daemon} The box's egress rules come from --allow-service. Run it with \
                 --network host_ip or --network own_ip, or without --allow-service."
            )
        );
        for (body, layer) in [
            (
                "[defaults.network.egress]\nallow_dns_hosts = [\"github.com\"]\n\n\
                 [tasks.build]\nexec = 'true'\n",
                "[defaults]",
            ),
            (
                "[defaults.task.network.egress]\nallow_dns_hosts = [\"github.com\"]\n\n\
                 [tasks.build]\nexec = 'true'\n",
                "[defaults.task]",
            ),
            (
                "[tasks.build]\nexec = 'true'\n\n\
                 [tasks.build.network.egress]\nallow_dns_hosts = [\"github.com\"]\n",
                "[tasks.build]",
            ),
        ] {
            // BCLI-024: `--network none` clears the egress that {layer}
            // sets, so the box runs with no egress.
            let (_file_dir, declared) = project_with(body);
            let net = box_network(
                &declared,
                "build",
                Some(crate::CliNetworkMode::NoNet),
                &crate::EgressArgs::default(),
            )
            .unwrap_or_else(|e| panic!("--network none clears the egress of {layer}: {e}"));
            assert_eq!(net.policy.egress, None, "{layer}");
            // An egress flag is still refused, and only the flag is named.
            assert_eq!(
                refusal(
                    &declared,
                    crate::EgressArgs {
                        deny_all_egress: true,
                        ..crate::EgressArgs::default()
                    }
                ),
                format!(
                    "{daemon} The box's egress rules come from --deny-all-egress. Run it with \
                     --network host_ip or --network own_ip, or without --deny-all-egress."
                )
            );
        }

        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::NoNet),
            &crate::EgressArgs::default(),
        )
        .expect("a none box with no egress runs");
        assert_eq!(net.mode, boxes::NetworkMode::NoNet);
        assert_eq!(net.policy, boxes::BoxPolicy::default());
    }

    /// NET-074: an `own_ip` task box with no egress sends no section, so the
    /// daemon resolves it to the deny-all default, as it does for an
    /// activation's own-address box. On a VM host the run refuses
    /// `own_ip` before the daemon.
    #[test]
    fn task_box_network_own_ip_without_egress_gets_the_deny_all_default() {
        let (_dir, project) = project_with("[tasks.build]\nexec = 'true'\n");
        let net = box_network(
            &project,
            "build",
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs::default(),
        )
        .unwrap();
        assert_eq!(net.mode, boxes::NetworkMode::OwnIp);
        assert_eq!(net.policy.egress, None);
        assert_eq!(
            boxes::effective_egress(
                net.policy.egress.as_ref(),
                net.mode,
                boxes::EGRESS_DEFAULT_PHASE,
                false,
            ),
            boxes::EffectiveEgress::DenyAll
        );

        let error = task_box_network(
            &project,
            "build",
            RunVerb::Task,
            Some(crate::CliNetworkMode::OwnIp),
            &crate::EgressArgs::default(),
            paths::HostKind::Minvmd,
        )
        .expect_err("own_ip refuses on a VM host");
        assert_eq!(
            error.to_string(),
            "Cannot run the task: --network own_ip is not available to `min task run` on a \
             host that runs boxes in a VM. Run it with --network host_ip or --network none."
        );
    }

    /// A create reply carrying `advisory`, on a daemon that has opted out
    /// of the deny-all default when `opt_out` is set.
    fn create_reply(advisory: Option<&str>, opt_out: bool) -> minimald_rpc::CreateSessionResponse {
        minimald_rpc::CreateSessionResponse {
            id: boxes::SessionId::nil(),
            daemon_version: Some("0.7.0".to_string()),
            hostname_routing_unavailable: None,
            hostname_proxy_port: None,
            zone_answerer_port: None,
            answerer_bound: false,
            interim_loopback: false,
            deny_all_opt_out: Some(opt_out),
            classifier_advisory: advisory.map(str::to_string),
            host_ip_enforcement: None,
            name: None,
            name_not_taken: None,
        }
    }

    /// The lines [`write_run_notices`] writes for a box of `mode` and
    /// `egress`.
    fn run_notices(
        mode: boxes::NetworkMode,
        egress: Option<boxes::EgressPolicy>,
        created: &minimald_rpc::CreateSessionResponse,
        flags: &crate::EgressArgs,
        mode_layer: Option<&str>,
    ) -> String {
        let request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new(camino::Utf8PathBuf::from("/tmp/project")).unwrap(),
            mode,
            boxes::BoxPolicy::new(egress, None),
        );
        let mut out = Vec::new();
        write_run_notices(&mut out, &request, created, flags, mode_layer).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// NET-079, NET-074: once its box exists, a run prints what an
    /// activation prints: the classifier advisory the create reply
    /// carries, the deny-all default note for an `own_ip` box with no
    /// egress on a daemon that has not opted out, and the masked form of a
    /// subnet flag with host bits.
    #[test]
    fn run_prints_the_advisory_and_notices_an_activation_prints() {
        let advisory = "note: you asked this box for no network access, but this machine \
                        can't enforce it yet, so the box can still reach the network.";
        let flags = crate::EgressArgs {
            deny_all_egress: true,
            ..crate::EgressArgs::default()
        };
        assert_eq!(
            run_notices(
                boxes::NetworkMode::HostNet,
                Some(boxes::EgressPolicy::deny_all()),
                &create_reply(Some(advisory), false),
                &flags,
                None,
            ),
            format!("{advisory}\n"),
        );

        let note = run_notices(
            boxes::NetworkMode::OwnIp,
            None,
            &create_reply(None, false),
            &crate::EgressArgs::default(),
            None,
        );
        assert_eq!(
            note,
            "This box can reach no external address: a --network own_ip box with no egress \
             rules gets the deny-all default. To allow outbound traffic, run it again with \
             --allow-subnets or --allow-dns-hosts, for example --allow-dns-hosts github.com.\n"
        );
        assert_eq!(
            run_notices(
                boxes::NetworkMode::OwnIp,
                None,
                &create_reply(None, false),
                &crate::EgressArgs::default(),
                Some("[tasks.build]"),
            ),
            "This box can reach no external address: [tasks.build] in minimal.toml sets \
             network.mode = \"own_ip\" and no egress rules, so the box gets the deny-all \
             default. To allow outbound traffic, run it again with --allow-subnets or \
             --allow-dns-hosts, for example --allow-dns-hosts github.com, or set \
             network.egress in [tasks.build].\n"
        );
        // An opted-out daemon keeps allow-all, and a box with egress rules
        // is not under the default: no note.
        assert_eq!(
            run_notices(
                boxes::NetworkMode::OwnIp,
                None,
                &create_reply(None, true),
                &crate::EgressArgs::default(),
                None,
            ),
            ""
        );
        let subnets = crate::EgressArgs {
            allow_subnets: vec!["10.0.0.1/8".into()],
            deny_subnets: vec!["192.168.1.1/16".into()],
            ..crate::EgressArgs::default()
        };
        assert_eq!(
            run_notices(
                boxes::NetworkMode::OwnIp,
                crate::flag_egress(&subnets).unwrap(),
                &create_reply(None, false),
                &subnets,
                None,
            ),
            "--allow-subnets 10.0.0.1/8 is read as 10.0.0.0/8\n\
             --deny-subnets 192.168.1.1/16 is read as 192.168.0.0/16\n"
        );
    }

    /// A network or egress flag typed after the task's first argument is
    /// found, alone or with `=value`, unless a `--` came before it.
    #[test]
    fn misplaced_run_flag_finds_a_flag_after_a_task_argument() {
        let line = |typed: &[&str]| typed.iter().map(ToString::to_string).collect::<Vec<_>>();
        // Clap's task arguments are the line's last tokens.
        let check = |typed: &[&str], args: &[&str]| {
            misplaced_run_flag(&line(typed), &line(args)).map(str::to_owned)
        };
        assert_eq!(
            check(
                &["min", "task", "run", "build", "foo", "--deny-all-egress"],
                &["foo", "--deny-all-egress"]
            )
            .as_deref(),
            Some("--deny-all-egress")
        );
        assert_eq!(
            check(
                &["min", "box", "run", "build", "foo", "--network=none"],
                &["foo", "--network=none"]
            )
            .as_deref(),
            Some("--network=none")
        );
        // After a `--` that clap dropped, before the first task argument.
        assert_eq!(
            check(
                &["min", "task", "run", "build", "--", "foo", "--network", "x"],
                &["foo", "--network", "x"]
            ),
            None
        );
        // After a `--` that clap kept, among the task arguments.
        assert_eq!(
            check(
                &[
                    "min",
                    "task",
                    "run",
                    "build",
                    "foo",
                    "--",
                    "--allow-subnets"
                ],
                &["foo", "--", "--allow-subnets"]
            ),
            None
        );
        // A flag of another tool is the task's own.
        assert_eq!(
            check(
                &["min", "task", "run", "build", "-v", "--quiet"],
                &["-v", "--quiet"]
            ),
            None
        );
        let error = RunFlagMisplaced::new("build", "--network=none");
        assert_eq!(RunFlagMisplaced::EXIT_CODE, 2);
        assert_eq!(
            error.to_string(),
            "Cannot run build: --network comes after the task's first argument, so it would \
             reach the task as an argument and not set the box's network. Put --network before \
             build to set the box's network, or put -- between build and its arguments to pass \
             it to the task."
        );
    }
}
