use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::testing::{MockEndpoints, build_mock, build_mock_seq};
use super::{
    BoxExec, SHUTDOWN_NOTICE, TaskExec, TokioExec, bridge, bridge_noting_reason, destroy_signal,
    exit_notice,
};
use tokio_util::sync::CancellationToken;

/// A never-firing client-loss signal for tests that exercise the
/// bridge without modelling a disconnect.
fn client_lost() -> tokio::sync::watch::Receiver<Option<super::ExecEnd>> {
    tokio::sync::watch::channel(None).1
}

/// `start_kill` asks the shim to exit with SIGTERM, not SIGKILL: SIGTERM
/// is what runs the shim's handler, which kills the injected process's
/// whole group. A SIGKILL here would leave the grandchildren running.
#[tokio::test]
async fn start_kill_sends_sigterm() {
    use std::os::unix::process::ExitStatusExt as _;

    use super::{Process as _, TokioProcess};

    let child = tokio::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .expect("spawning sleep");
    let mut process = TokioProcess::shim(child);
    process.start_kill().expect("signalling the child");
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), process.child.wait())
        .await
        .expect("the child exits on SIGTERM")
        .expect("reaping the child");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
}

/// Any child other than the shim (the git service path's `/bin/sh -c`)
/// has no group-kill handler, so `start_kill` SIGKILLs it at once.
#[tokio::test]
async fn start_kill_sigkills_a_plain_child() {
    use std::os::unix::process::ExitStatusExt as _;

    use super::{Process as _, TokioProcess};

    let child = tokio::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .expect("spawning sleep");
    let mut process = TokioProcess::new(child);
    process.start_kill().expect("signalling the child");
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), process.child.wait())
        .await
        .expect("the child exits on SIGKILL")
        .expect("reaping the child");
    assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
}

/// Whether `pid` names a process that has not ended (a zombie has ended).
#[cfg(target_os = "linux")]
fn alive(pid: libc::pid_t) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The state follows the command name, which ends at the last ')'.
        Ok(stat) => stat
            .rsplit_once(')')
            .is_some_and(|(_, rest)| !rest.trim_start().starts_with(['Z', 'X'])),
        Err(_) => false,
    }
}

/// A stop of a push's or fetch's git (`TokioExec`, as on a client that
/// goes away) ends what the command started too, such as a post-receive
/// hook blocked on a FIFO the box swapped in: the command's whole process
/// group is killed. The control: the same command started without a group
/// of its own, stopped the same way, leaves its child running.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_stopped_git_command_leaves_nothing_running() {
    use tokio::io::AsyncBufReadExt as _;

    use super::{Process as _, TokioProcess};

    let dir = tempfile::tempdir().unwrap();
    let exec = TokioExec {
        argv: "sleep 600 & echo $!; wait".to_owned(),
        cwd: paths::DaemonAbsPath::try_new(dir.path().to_str().unwrap()).unwrap(),
        env: std::collections::BTreeMap::new(),
        drop_env: std::collections::BTreeSet::new(),
    };
    let control = {
        let mut cmd = tokio::process::Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(&exec.argv)
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true);
        TokioProcess::new(cmd.spawn().unwrap())
    };
    for (mut process, grouped) in [(exec.spawn().unwrap(), true), (control, false)] {
        let stdout = process.child.stdout.take().unwrap();
        let mut line = String::new();
        tokio::io::BufReader::new(stdout)
            .read_line(&mut line)
            .await
            .unwrap();
        let sleep: libc::pid_t = line.trim().parse().unwrap();
        assert!(alive(sleep));
        process.start_kill().unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), process.child.wait())
            .await
            .expect("the command exits on SIGKILL")
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while alive(sleep) && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        if grouped {
            assert!(!alive(sleep), "the command's child outlived the stop");
        } else {
            assert!(
                alive(sleep),
                "the control's child ended without a group kill"
            );
            // SAFETY: `sleep` is the control's own child, still running.
            unsafe { libc::kill(sleep, libc::SIGKILL) };
        }
    }
}

/// A child that ignores SIGTERM is not waited on forever: after the grace
/// period, `wait` escalates to SIGKILL.
#[tokio::test]
async fn wait_escalates_to_sigkill_when_sigterm_is_ignored() {
    use super::{Process as _, TokioProcess};

    // The ignored disposition survives the `exec`, so `sleep` itself
    // ignores SIGTERM. The marker line says the trap is installed.
    let child = tokio::process::Command::new("/bin/sh")
        .args(["-c", "trap '' TERM; echo ready; exec sleep 600"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawning sh");
    let mut process = TokioProcess::shim(child);
    let mut stdout = process.child.stdout.take().expect("piped stdout");
    let mut ready = [0u8; 6];
    stdout
        .read_exact(&mut ready)
        .await
        .expect("reading the ready marker");

    process.start_kill().expect("signalling the child");
    let code = tokio::time::timeout(std::time::Duration::from_secs(10), process.wait())
        .await
        .expect("the escalation to SIGKILL ends the wait")
        .expect("reaping the child");
    assert_eq!(code, None, "a signalled child has no exit code");
}

/// `inherit_cwd` on the daemon side: a task that declares it starts at
/// `/workbench/<cwd>` when that directory is in the uploaded tree, and
/// falls back to `/workbench` with a stderr notice when it is not. A task
/// without `inherit_cwd`, or a run from the root, keeps `/workbench`.
#[test]
fn task_start_dir_honours_inherit_cwd() {
    use super::task_start_dir;

    let tree = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tree.path().join("sub/inner")).unwrap();

    assert_eq!(
        task_start_dir(true, "sub/inner", tree.path()),
        Ok(Some("/workbench/sub/inner".to_string()))
    );
    assert_eq!(task_start_dir(false, "sub/inner", tree.path()), Ok(None));
    assert_eq!(task_start_dir(true, "", tree.path()), Ok(None));

    let notice = task_start_dir(true, "sub/gone", tree.path()).unwrap_err();
    assert!(notice.contains("sub/gone"), "{notice}");
    assert!(notice.contains("/workbench"), "{notice}");
    assert_eq!(notice.lines().count(), 1, "one line: {notice:?}");
}

/// A task run carrying the client's resolution of its `env_vars`.
fn task_exec_with(env: &[(&str, &str)], drop_env: &[&str], client_resolved: bool) -> TaskExec {
    TaskExec {
        task: "t778".to_string(),
        args: Vec::new(),
        env: env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        drop_env: drop_env.iter().map(|n| n.to_string()).collect(),
        client_resolved,
        cwd: String::new(),
    }
}

/// A task's declared `env_vars`, as the session's copy of the project has
/// them.
fn declared_vars(
    vars: &[(&str, Option<&str>)],
) -> std::collections::BTreeMap<String, mfile::EnvVarValue> {
    vars.iter()
        .map(|(name, value)| {
            let value = match value {
                Some(v) => mfile::EnvVarValue::Value(v.to_string()),
                None => mfile::EnvVarValue::Inherit,
            };
            (name.to_string(), value)
        })
        .collect()
}

/// The client's values replace the task's `inherit` declarations, and the
/// names it dropped are gone, whether or not it marked the run resolved.
#[test]
fn the_client_env_answers_inherit_and_drops_names() {
    use super::overlay_client_env;

    for client_resolved in [false, true] {
        let exec = task_exec_with(&[("X778", "from-client")], &["IGNORED"], client_resolved);
        let mut vars =
            declared_vars(&[("X778", None), ("IGNORED", None), ("LITERAL", Some("lit"))]);
        overlay_client_env(&exec, &mut vars).expect("every inherit is answered");
        assert_eq!(
            vars,
            declared_vars(&[("X778", Some("from-client")), ("LITERAL", Some("lit"))]),
        );
    }
}

/// inbox#778: a client that resolved the task itself (a `min` that sends
/// the task's arguments on the request) read the project on its own host.
/// An `inherit` only the session's copy declares never passed the user's
/// `[vars]` policy there, so the run is refused, naming the task and the
/// variable, and the daemon's own environment is never read for it.
#[test]
fn a_resolved_run_refuses_an_inherit_the_client_did_not_answer() {
    use super::{UnansweredInherit, overlay_client_env};

    let exec = task_exec_with(&[("X778", "from-client")], &[], true);
    let mut vars = declared_vars(&[("X778", None), ("ONLY_IN_SESSION", None)]);
    let err = overlay_client_env(&exec, &mut vars)
        .expect_err("an unanswered inherit must refuse the run");
    assert_eq!(
        err,
        UnansweredInherit {
            task: "t778".to_string(),
            var: "ONLY_IN_SESSION".to_string(),
        }
    );
}

/// The refusal says what was refused and both causes, without asserting
/// one, and names the commands that work: destroy this session, then
/// activate the project again under the same name. It never offers a bare
/// "re-activate", which would leave this session in place (PR #3128).
#[test]
fn the_unanswered_inherit_refusal_names_both_causes_and_the_commands() {
    let refused = super::UnansweredInherit {
        task: "t778".to_string(),
        var: "ONLY_IN_SESSION".to_string(),
    };

    let msg = refused.refusal(Some("dev"), "0b5e", "/home/me/proj");
    assert!(msg.starts_with("refused to run task 't778': "), "{msg}");
    assert!(
        msg.contains("`env_vars.ONLY_IN_SESSION = { inherit = true }`"),
        "names the declaration: {msg}"
    );
    assert!(
        msg.contains("the minimal.toml of /home/me/proj on the host"),
        "{msg}"
    );
    assert!(
        msg.contains("changed after the session was activated"),
        "{msg}"
    );
    assert!(msg.contains("a stack provides the task"), "{msg}");
    assert!(
        msg.ends_with(
            "run `min box rm --force dev`, then `min -C /home/me/proj session start --name dev`."
        ),
        "names the commands: {msg}"
    );
    assert!(!msg.contains("re-activate"), "{msg}");
    assert!(!msg.contains("where `min` ran"), "{msg}");
    assert_eq!(msg.lines().count(), 1, "one line: {msg:?}");

    // An unnamed session is destroyed by id, and a path a shell would split
    // is quoted so both commands paste as they are.
    let msg = refused.refusal(None, "0b5e", "/home/me/it's mine");
    assert!(
        msg.contains("run `min box rm --force 0b5e`, then "),
        "{msg}"
    );
    assert!(
        msg.ends_with(r#"`min -C '/home/me/it'\''s mine' session start`."#),
        "{msg}"
    );
}

/// A client that did not mark the run resolved, as every caller but a
/// `min` that sends the task's arguments on the request, keeps the older
/// behaviour: an inherit it did not answer stays for the sandbox to resolve.
#[test]
fn an_unmarked_run_leaves_an_unanswered_inherit_as_before() {
    use super::overlay_client_env;

    let exec = task_exec_with(&[], &[], false);
    let mut vars = declared_vars(&[("ONLY_IN_SESSION", None)]);
    overlay_client_env(&exec, &mut vars).expect("no refusal without the marker");
    assert_eq!(vars, declared_vars(&[("ONLY_IN_SESSION", None)]));
}

/// A session record carrying `mode`, with everything else at its default.
#[cfg(target_os = "linux")]
fn record_with(mode: boxes::NetworkMode) -> boxes::Record {
    boxes::Record {
        id: boxes::SessionId::nil(),
        name: None,
        username: None,
        project_path: paths::HostAbsPath::try_new("/tmp/project").unwrap(),
        network: mode,
        policy: boxes::BoxPolicy::default(),
        task_addresses: Vec::new(),
        box_addresses: None,
        status: boxes::BoxState::Active,
        reason: None,
        exit_code: None,
        signal: None,
        hooks_enabled: true,
        // No launch ever minted these records, so none has recorded its
        // outcome on one.
        host_ip_enforcement: None,
        box_id: None,
        host_row_bound: false,
        bound_ports: std::collections::BTreeSet::new(),
        // No run ever minted these records, so none ends with one.
        ends_with_run: false,
        sealed_deliveries: Vec::new(),
        infrastructure_cas: Vec::new(),
        host_trusted_cas: Vec::new(),
        box_type: None,
        parent: None,
        project_root: None,
        attrs: Default::default(),
        project_name: None,
        entry: None,
        name_origin: boxes::NameOrigin::Written,
        created_before_0_8: false,
    }
}

/// NET-138: a task run of a registered box whose record names no box
/// id is refused before anything attaches — the host cannot be asked
/// for that box's row, and an address-only answer could be another
/// box's — while a box the host registered nothing for asks nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_task_run_of_a_registered_box_with_no_box_id_is_refused() {
    let switch = tokio::sync::Mutex::new(
        crate::net::SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy").with_transport(
            crate::net::SwitchTransport::HostShuttle {
                cid: crate::net::VSOCK_HOST_CID,
                port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        ),
    );
    let unregistered = record_with(boxes::NetworkMode::OwnIp);
    super::ensure_task_rows_stand(&unregistered, &switch)
        .await
        .expect("a box with no host registration asks nothing");

    let mut registered = record_with(boxes::NetworkMode::OwnIp);
    registered.name = Some("web".to_string());
    registered.box_addresses = Some(boxes::BoxAddresses {
        switch_address: std::net::Ipv4Addr::new(100, 64, 128, 1),
        loopback_address: std::net::Ipv4Addr::new(127, 0, 64, 2),
    });
    registered.task_addresses = vec![std::net::Ipv4Addr::new(100, 64, 128, 2)];
    let refused = super::ensure_task_rows_stand(&registered, &switch)
        .await
        .expect_err("a registered box with no id is never answered as standing");
    assert!(
        refused.to_string().contains("could not confirm session"),
        "{refused}"
    );
    // The command names the box it removes, so it pastes as it is.
    assert!(
        refused.to_string().contains("`min box rm --force <box>`"),
        "{refused}"
    );
}

/// 017-005. A task's sandbox is planned for its session's mode; `OwnIp`
/// is the case that matters, as it used to arrive as `HostNet`. The switch
/// is `HostShuttle`, so an own-IP plan is pure bookkeeping.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_task_takes_the_network_of_its_session() {
    use std::sync::Arc;

    let switch = Arc::new(tokio::sync::Mutex::new(
        crate::net::SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy").with_transport(
            crate::net::SwitchTransport::HostShuttle {
                cid: crate::net::VSOCK_HOST_CID,
                port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        ),
    ));

    let host = super::task_network(
        &record_with(boxes::NetworkMode::HostNet),
        &switch,
        boxes::EGRESS_DEFAULT_PHASE,
        false,
    );
    assert!(!host.plan().await.unwrap().isolates_netns());

    let no_net = super::task_network(
        &record_with(boxes::NetworkMode::NoNet),
        &switch,
        boxes::EGRESS_DEFAULT_PHASE,
        false,
    );
    let plan = no_net.plan().await.unwrap();
    assert!(plan.isolates_netns() && plan.tap().is_none());

    let mut record = record_with(boxes::NetworkMode::OwnIp);
    record.name = Some("web".to_string());
    record.policy.ingress = Some(boxes::IngressPolicy::default());
    // A VM host's switch draws nothing (NET-138): the task attaches at a
    // task address its box's registration filed.
    record.task_addresses = vec![std::net::Ipv4Addr::new(100, 64, 128, 2)];
    let own_ip = super::task_network(&record, &switch, boxes::EGRESS_DEFAULT_PHASE, false);
    let plan = own_ip.plan().await.unwrap();
    assert!(
        plan.isolates_netns(),
        "an own-IP task gets its own namespace"
    );
    assert!(matches!(plan.resolver(), sandbox::Resolver::Nameservers(_)));
    // Its own identity on the switch, and the session's *effective*
    // egress (NET-074) — resolved under the phase this build ships, so
    // the same rules the session's own gate enforces, whatever the
    // rollout leaves in force — but none of its ingress, because the
    // session's PTask is attached at the same time. The gate exists only
    // where that egress has rules, so the answer follows the shipped
    // phase rather than a literal a cutover would invalidate.
    let gated = crate::box_actor::effective_egress_section(
        &record.policy,
        record.network,
        boxes::EGRESS_DEFAULT_PHASE,
        false,
    )
    .is_some();
    let described = format!("{own_ip:?}");
    assert!(
        described.contains("\"web-task\"") && described.contains(&format!("has_policy: {gated}")),
        "got {described}"
    );
    own_ip.abandon().await;

    // No name: the session id, rather than an empty hostname.
    let unnamed = super::task_network(
        &record_with(boxes::NetworkMode::OwnIp),
        &switch,
        boxes::EGRESS_DEFAULT_PHASE,
        false,
    );
    assert!(format!("{unnamed:?}").contains(&boxes::SessionId::nil().to_string()));
}

/// A VM host's switch, which hands every address and draws none
/// (NET-138).
#[cfg(target_os = "linux")]
fn vm_host_switch() -> std::sync::Arc<tokio::sync::Mutex<crate::net::SwitchClient>> {
    std::sync::Arc::new(tokio::sync::Mutex::new(
        crate::net::SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy").with_transport(
            crate::net::SwitchTransport::HostShuttle {
                cid: crate::net::VSOCK_HOST_CID,
                port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        ),
    ))
}

/// NET-138 for a task run, whichever door started it — `min run` from
/// inside the box and a task run over exec both plan through
/// [`super::task_network`]: the task's sandbox attaches at a task
/// address its box's registration filed, the first one no run holds,
/// and never draws one of its own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn in_box_run_task_draws_a_task_slot() {
    let switch = vm_host_switch();
    let mut record = record_with(boxes::NetworkMode::OwnIp);
    record.task_addresses = vec![
        std::net::Ipv4Addr::new(100, 64, 128, 2),
        std::net::Ipv4Addr::new(100, 64, 128, 3),
    ];
    let first = super::task_network(&record, &switch, boxes::EGRESS_DEFAULT_PHASE, false);
    first.plan().await.expect("a free task address");
    let second = super::task_network(&record, &switch, boxes::EGRESS_DEFAULT_PHASE, false);
    second.plan().await.expect("a second free task address");
    let held: Vec<_> = switch
        .lock()
        .await
        .leases()
        .iter()
        .map(|lease| lease.ip)
        .collect();
    assert_eq!(
        held, record.task_addresses,
        "each run holds one task address"
    );

    let third = super::task_network(&record, &switch, boxes::EGRESS_DEFAULT_PHASE, false);
    let err = third.plan().await.expect_err("every task address is held");
    assert!(
        err.to_string()
            .contains("2 task runs already in progress for this session"),
        "{err}"
    );
    first.abandon().await;
    third
        .plan()
        .await
        .expect("the address the first run held is free again");
}

/// A VM session record from before task addresses were registered
/// carries none: its task run is refused, naming the remedy, rather
/// than drawn an address no host row is keyed by.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn legacy_unregistered_vm_record_refused_with_reactivate_message() {
    let switch = vm_host_switch();
    let record = record_with(boxes::NetworkMode::OwnIp);
    let task = super::task_network(&record, &switch, boxes::EGRESS_DEFAULT_PHASE, false);
    let err = task.plan().await.expect_err("nothing is drawn");
    assert!(
        err.to_string()
            .contains("destroy the session and re-activate it"),
        "{err}"
    );
    assert!(switch.lock().await.leases().is_empty());
}

/// NET-074/NET-076/NET-077 for the task path: a task runs under the same
/// egress default its session does, and nothing else changes with it. A
/// gate is attached only where the effective egress has rules to enforce,
/// because a gate with no ingress declaration blocks a task's *inbound*
/// too. Under InForce, the shipped phase, a bare own-address task with no
/// opt-out carries the deny-all gate. The retired announced arm, pinned
/// here by name, attaches the same task ungated, as every task did before
/// the deny-all default.
///
/// The phase decides only the *default* for a box that declared nothing.
/// A box that declared an `egress` section is enforced on its session's
/// own PTask in every phase, so a task in such a session carries that
/// declaration's gate under either phase — the same inbound posture the
/// in-force case below accepts: a task PTask holds no ingress of its own,
/// so its gate default-blocks unsolicited inbound.
///
/// The phase is passed by name, not read from the shipped constant, so
/// both arms stay proven whichever one ships. `own_ip_default_deny_all`
/// proves what the deny-all section itself enforces.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_task_gate_follows_the_egress_default() {
    use std::sync::Arc;

    let switch = Arc::new(tokio::sync::Mutex::new(
        crate::net::SwitchClient::new("/usr/bin/gvproxy", "/run/minimal/gvproxy").with_transport(
            crate::net::SwitchTransport::HostShuttle {
                cid: crate::net::VSOCK_HOST_CID,
                port: crate::net::VSOCK_GVPROXY_SHUTTLE_PORT,
            },
        ),
    ));
    // A bare own-address box: no egress declaration, so its egress is
    // whatever the default resolves for an absent one.
    let record = record_with(boxes::NetworkMode::OwnIp);

    // Announced, no opt-out: an absent section still allows all, so the
    // task gets no gate at all — its inbound stays as open as it was
    // before the default was announced.
    assert_eq!(
        crate::box_actor::effective_egress_section(
            &record.policy,
            record.network,
            boxes::EgressDefaultPhase::Announced,
            false,
        ),
        None,
        "an announced default resolves an absent section to allow-all"
    );
    let announced = super::task_network(
        &record,
        &switch,
        boxes::EgressDefaultPhase::Announced,
        false,
    );
    assert!(
        format!("{announced:?}").contains("has_policy: false"),
        "an announced default gates nothing: {announced:?}"
    );

    // In force, no opt-out: the same absent section is the deny-all one,
    // and the task carries the gate built from it.
    assert_eq!(
        crate::box_actor::effective_egress_section(
            &record.policy,
            record.network,
            boxes::EgressDefaultPhase::InForce,
            false,
        ),
        Some(boxes::EgressPolicy::deny_all()),
        "the in-force default resolves an absent section to deny-all"
    );
    let in_force = super::task_network(&record, &switch, boxes::EgressDefaultPhase::InForce, false);
    assert!(
        format!("{in_force:?}").contains("has_policy: true"),
        "the in-force default gates a bare box's task: {in_force:?}"
    );

    // A box that *declared* an egress section is the other case where
    // the task path attaches a gate, and the announcement does not defer
    // it: the declaration is enforced on the session's own PTask in every
    // phase, so a task in that session resolves the same section its
    // session's gate did — the declaration, not the deny-all section and
    // not nothing — under either phase. In force, the default also
    // decides the destination list the declaration left absent
    // (`allow_dns_hosts`): present and empty, granting nothing
    // (NET-074); announced, the section is carried as declared.
    let section = boxes::EgressPolicy {
        allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
        ..boxes::EgressPolicy::default()
    };
    let mut declared_record = record_with(boxes::NetworkMode::OwnIp);
    declared_record.policy.egress = Some(section.clone());
    for (phase, expected) in [
        (boxes::EgressDefaultPhase::Announced, section.clone()),
        (
            boxes::EgressDefaultPhase::InForce,
            boxes::EgressPolicy {
                allow_dns_hosts: Some(Vec::new()),
                ..section.clone()
            },
        ),
    ] {
        assert_eq!(
            crate::box_actor::effective_egress_section(
                &declared_record.policy,
                declared_record.network,
                phase,
                false,
            ),
            Some(expected),
            "a declared egress section reaches the task's gate as the \
             default resolves it while the default is {phase:?}",
        );
    }
    let declared = super::task_network(
        &declared_record,
        &switch,
        boxes::EGRESS_DEFAULT_PHASE,
        false,
    );
    assert!(
        format!("{declared:?}").contains("has_policy: true"),
        "a declared egress section gates the task under the shipped \
         phase too: {declared:?}"
    );
}

/// 017-005. An own-IP task whose attach is refused stops with the
/// provider's error: the process is killed and reaped, and the plan it was
/// built from was the provider's, never the host's.
#[tokio::test]
async fn a_refused_task_attach_stops_the_task() {
    use std::sync::Arc;

    #[derive(Debug)]
    struct Refuses;
    impl sandbox::Network for Refuses {
        fn plan(&self) -> sandbox::PlanFuture<'_> {
            Box::pin(std::future::ready(Ok(sandbox::NetPlan::isolated())))
        }
        fn attach(&self, _: sandbox::Spawned) -> sandbox::AttachFuture<'_> {
            Box::pin(std::future::ready(Err(sandbox::NetworkError::new(
                std::io::Error::other("switch refused the client"),
            ))))
        }
    }

    struct Child {
        reaped: bool,
    }
    impl super::Reapable for Child {
        fn kill_and_reap(&mut self) {
            self.reaped = true;
        }
    }

    let planned = sandbox::PlannedLaunch::begin(Arc::new(Refuses))
        .await
        .expect("planning succeeds; it is the attach that fails");
    assert!(planned.plan().isolates_netns());

    let mut child = Child { reaped: false };
    let err = super::attach_or_reap(planned, sandbox::Spawned::new(1), &mut child)
        .await
        .err()
        .expect("a refused attach must surface as an error");
    assert!(child.reaped, "the task must not run on");
    assert!(
        err.to_string().contains("switch refused the client"),
        "the provider's reason must reach the caller, got: {err}",
    );
}

/// NET-079. A task in a box's leaf whose supervisor the leaf refuses stops
/// with the cause: the process is killed and reaped, and the task fails
/// rather than run with its supervisor outside the leaf. The stand-in leaf
/// has no `cgroup.procs`, so it is not a cgroup at all.
#[test]
fn a_task_supervisor_the_leaf_refuses_stops_the_task() {
    struct Child {
        reaped: bool,
    }
    impl super::Reapable for Child {
        fn kill_and_reap(&mut self) {
            self.reaped = true;
        }
    }

    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    let leaf = sandbox::config::ClassifierLeaf::new(tree.path().join("box-leaf"));
    std::fs::create_dir(leaf.dir()).expect("creating the stand-in leaf");

    let mut child = Child { reaped: false };
    let err =
        super::place_supervisor_or_reap(Some(&leaf), std::process::id(), &mut child, None::<()>)
            .expect_err("a leaf with no cgroup.procs must refuse the supervisor");
    assert!(child.reaped, "the task must not run on");
    assert_eq!(
        err.to_string(),
        "the task did not start: Minimal could not move the task's supervisor process \
         into the cgroup that decides the box's network access. The cgroup no longer \
         exists. If it keeps failing, run `min bug` to collect a diagnostic bundle.",
    );
    assert!(!leaf.procs().exists(), "the move creates no cgroup.procs");

    // A box with no leaf places nothing and leaves the process alone.
    let mut unplaced = Child { reaped: false };
    super::place_supervisor_or_reap(None, std::process::id(), &mut unplaced, None::<()>)
        .expect("a box with no leaf has nothing to place");
    assert!(!unplaced.reaped);
}

/// NET-079. A task in a box's leaf holds its program at a start gate until
/// its supervisor is in the leaf, as a box launch and a sandbox run do.
/// The gate goes only after the placement: on success it releases the
/// program, and on a refusal it goes after the process is reaped, so a
/// refused task never runs its program.
#[test]
fn a_task_program_waits_at_its_gate_until_the_supervisor_is_placed() {
    use std::sync::{Arc, Mutex};

    type Log = Arc<Mutex<Vec<&'static str>>>;
    struct Child(Log);
    impl super::Reapable for Child {
        fn kill_and_reap(&mut self) {
            self.0.lock().unwrap().push("reaped");
        }
    }
    struct Gate(Log);
    impl Drop for Gate {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("released");
        }
    }

    let tree = tempfile::tempdir().expect("a temp dir standing in for the tree");
    let supervisor = std::process::id();

    // A leaf that takes the supervisor: the gate is held through the
    // placement and released once the leaf lists the supervisor.
    let placed = sandbox::config::ClassifierLeaf::new(tree.path().join("placed"));
    std::fs::create_dir(placed.dir()).expect("creating the stand-in leaf");
    std::fs::write(placed.procs(), "").expect("a cgroup.procs that keeps what is written");
    let log = Log::default();
    super::place_supervisor_or_reap(
        Some(&placed),
        supervisor,
        &mut Child(log.clone()),
        Some(Gate(log.clone())),
    )
    .expect("a leaf that takes the supervisor");
    assert_eq!(
        std::fs::read_to_string(placed.procs()).expect("reading the leaf's procs"),
        format!("{supervisor}\n"),
        "the supervisor is in the leaf before the program starts",
    );
    assert_eq!(
        *log.lock().unwrap(),
        ["released"],
        "the program starts once"
    );

    // A leaf that refuses the supervisor: the process is reaped while the
    // program still waits at its gate.
    let refused = sandbox::config::ClassifierLeaf::new(tree.path().join("refused"));
    std::fs::create_dir(refused.dir()).expect("creating a leaf with no cgroup.procs");
    let log = Log::default();
    super::place_supervisor_or_reap(
        Some(&refused),
        supervisor,
        &mut Child(log.clone()),
        Some(Gate(log.clone())),
    )
    .expect_err("a leaf with no cgroup.procs must refuse the supervisor");
    assert_eq!(
        *log.lock().unwrap(),
        ["reaped", "released"],
        "a refused task is reaped before its gate goes, so its program never runs",
    );
}

/// A guard whose teardown blocks until told to finish, then counts.
struct SlowGuard {
    go: std::sync::Arc<tokio::sync::Notify>,
    done: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
impl sandbox::NetGuard for SlowGuard {
    fn teardown(
        self: Box<Self>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        Box::pin(async move {
            self.go.notified().await;
            self.done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
    }
}

/// 017-003 on the task path. `wait` is polled inside a `select!` and can
/// be dropped while the network is being released; the release must still
/// run, once, and the next `wait` must not return before it is done. A
/// process dropped before any `wait` completed releases the same way.
#[tokio::test]
async fn a_dropped_wait_still_releases_the_network_once() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let go = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(AtomicUsize::new(0));
    let guard = || {
        Box::new(SlowGuard {
            go: go.clone(),
            done: done.clone(),
        })
    };

    // The first `wait` is dropped mid-release, as `select!` does.
    let mut net = super::NetRelease::new(guard());
    let dropped = tokio::time::timeout(std::time::Duration::from_millis(20), net.release())
        .await
        .is_err();
    assert!(dropped, "the release must still be in flight");
    assert_eq!(done.load(Ordering::SeqCst), 0);

    // The next `wait` waits for the same release, which then finishes;
    // a later one has nothing left to do.
    go.notify_one();
    net.release().await;
    net.release().await;
    assert_eq!(done.load(Ordering::SeqCst), 1, "released exactly once");

    // Dropped before any `wait`: `Drop` spawns the release; let it run.
    drop(super::NetRelease::new(guard()));
    go.notify_one();
    tokio::task::yield_now().await;
    assert_eq!(
        done.load(Ordering::SeqCst),
        2,
        "a dropped process still releases"
    );
}

/// Bytes flow client→child stdin and child stdout/stderr→client,
/// and the child's exit code propagates to the bridge's return.
#[tokio::test]
async fn bridge_round_trips_stdio_and_propagates_exit_code() {
    let (
        process,
        MockEndpoints {
            mut stdin_reader,
            mut stdout_writer,
            mut stderr_writer,
            ctrl,
        },
    ) = build_mock();

    let (mut client_stdin, mut bridge_stdin) = duplex(64 * 1024);
    let (mut bridge_stdout, mut client_stdout) = duplex(64 * 1024);
    let (mut bridge_stderr, mut client_stderr) = duplex(64 * 1024);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    client_stdin.write_all(b"hello\n").await.unwrap();
    client_stdin.shutdown().await.unwrap();

    let mut received_stdin = Vec::new();
    stdin_reader.read_to_end(&mut received_stdin).await.unwrap();
    assert_eq!(received_stdin, b"hello\n");

    stdout_writer.write_all(b"out!").await.unwrap();
    stderr_writer.write_all(b"err!").await.unwrap();
    drop(stdout_writer);
    drop(stderr_writer);

    ctrl.signal_exit(42).await;

    let exit = bridge_task.await.unwrap();
    assert_eq!(exit, 42);

    let mut out = Vec::new();
    client_stdout.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"out!");

    let mut err = Vec::new();
    client_stderr.read_to_end(&mut err).await.unwrap();
    assert_eq!(err, b"err!");

    assert!(!ctrl.was_killed());
}

/// BOX-151: a stop of an attached exec ends its process. The stop fires
/// the exec's token, the process is killed, and the channel gets the
/// status the process ended with, not the timeout's.
#[tokio::test]
async fn stop_exec_ends_process_group_of_an_attached_exec() {
    use futures::StreamExt as _;

    let (stream, MockEndpoints { ctrl, .. }) = build_mock();
    let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop = CancellationToken::new();
    let flag = std::sync::Arc::clone(&timed_out);
    let token = stop.clone();
    let stream = stream.map(move |spawned| {
        spawned.map(|inner| super::TimedProcess {
            inner,
            deadline: None,
            timed_out: std::sync::Arc::clone(&flag),
            stop: token.clone(),
            stopped: false,
        })
    });
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (mut bridge_stdout, _client_stdout) = duplex(64);
    let (mut bridge_stderr, _client_stderr) = duplex(64);
    stop.cancel();
    let status = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        bridge(
            "test",
            stream,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Discard,
        ),
    )
    .await
    .expect("the stop ends the exec");
    assert!(ctrl.was_killed(), "the stop killed the command");
    assert!(
        !timed_out.load(std::sync::atomic::Ordering::SeqCst),
        "a stop is not a timeout"
    );
    assert_ne!(status, 124, "the stop's status is not the timeout's");
}

/// BOX-149: an attached exec that its own timeout ends gives its channel
/// exit status 124, the same as a wait on a detached one.
#[tokio::test(start_paused = true)]
async fn attached_exec_timeout_sends_status_124() {
    use futures::StreamExt as _;

    let (stream, MockEndpoints { ctrl, .. }) = build_mock();
    let timed_out = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&timed_out);
    let stream = stream.map(move |spawned| {
        spawned.map(|inner| super::TimedProcess {
            inner,
            deadline: Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1)),
            timed_out: std::sync::Arc::clone(&flag),
            stop: CancellationToken::new(),
            stopped: false,
        })
    });
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (mut bridge_stdout, _client_stdout) = duplex(64);
    let (mut bridge_stderr, _client_stderr) = duplex(64);
    let status = bridge(
        "test",
        stream,
        &mut bridge_stdin,
        &mut bridge_stdout,
        &mut bridge_stderr,
        client_lost(),
        super::UnreadStdin::Discard,
    )
    .await;
    assert!(ctrl.was_killed(), "the timeout stopped the command");
    assert!(timed_out.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(status, 124, "the channel exit status of a timed-out exec");
}

/// A child that stops reading stdin must not stop the bridge from
/// relaying the child's output to the client, nor from delivering the
/// queued stdin once the child reads again. The child's stdin pipe
/// holds 64 KiB; a 256 KiB write to it parks, and with the write
/// parked inside the loop's select the child's stdout would never be
/// polled and this test would time out.
#[tokio::test]
async fn bridge_relays_output_while_a_stdin_write_is_blocked() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            mut stdin_reader,
            mut stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();

    let (mut client_stdin, mut bridge_stdin) = duplex(64 * 1024);
    let (mut bridge_stdout, mut client_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Far more than the child's stdin pipe holds; this writer blocks
    // once both pipes are full, which is the point.
    let feeder = tokio::spawn(async move {
        let _ = client_stdin.write_all(&vec![b'x'; 256 * 1024]).await;
    });

    // Reads the child's output as the bridge relays it; the final
    // read_exact would hang if any of the payload stalled behind the
    // blocked stdin write.
    let reader = tokio::spawn(async move {
        let mut received = vec![0u8; 256 * 1024];
        client_stdout.read_exact(&mut received).await.unwrap();
        received
    });

    // With a stdin write parked behind a full pipe, output from the
    // child must still reach the client.
    let payload = vec![b'o'; 256 * 1024];
    timeout(Duration::from_secs(10), stdout_writer.write_all(&payload))
        .await
        .expect("child output must keep flowing while a stdin write is blocked")
        .unwrap();

    let out = timeout(Duration::from_secs(10), reader)
        .await
        .expect("the client must receive child output while a stdin write is blocked")
        .unwrap();
    assert_eq!(out, payload);

    // The queued stdin reaches the child as soon as it reads.
    let mut received_stdin = vec![0u8; 256 * 1024];
    timeout(
        Duration::from_secs(10),
        stdin_reader.read_exact(&mut received_stdin),
    )
    .await
    .expect("queued stdin must reach the child once it reads")
    .unwrap();
    assert_eq!(received_stdin, vec![b'x'; 256 * 1024]);
    feeder.await.unwrap();

    // Both output pipes at EOF end the loop; the child then exits.
    drop(stdout_writer);
    ctrl.signal_exit(0).await;

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("the bridge must end once both output pipes close and the child exits")
        .unwrap();
    assert_eq!(exit, 0);
    assert!(!ctrl.was_killed());
}

/// A real child that writes its output before it reads more input
/// (`cat`) gets several MB streamed through it in both directions at
/// once: every byte comes back in order, and the child sees EOF only
/// after the queued stdin has drained. With the stdin write parked
/// inside the loop's select, `cat` blocks on a full stdout pipe, stops
/// reading stdin, and the bridge never finishes.
#[tokio::test]
async fn bridge_streams_megabytes_through_cat() {
    use std::process::Stdio;
    use std::time::Duration;

    use futures::stream;
    use tokio::time::timeout;

    use super::TokioProcess;

    const LEN: usize = 4 * 1024 * 1024;

    let child = tokio::process::Command::new("cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawning cat");
    let processes = stream::iter(vec![Ok::<_, std::io::Error>(TokioProcess::new(child))]);

    let (mut client_stdin, mut bridge_stdin) = duplex(64 * 1024);
    let (mut bridge_stdout, mut client_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            processes,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    // Dropping the write half once the payload is in is the client's EOF.
    let feeder = tokio::spawn(async move {
        client_stdin.write_all(&sent).await.unwrap();
    });
    let reader = tokio::spawn(async move {
        let mut received = Vec::with_capacity(LEN);
        client_stdout.read_to_end(&mut received).await.unwrap();
        received
    });

    let exit = timeout(Duration::from_secs(60), bridge_task)
        .await
        .expect("cat must finish while its stdin and stdout stream at once")
        .unwrap();
    assert_eq!(exit, 0);
    feeder.await.unwrap();
    let received = reader.await.unwrap();
    assert_eq!(received.len(), LEN);
    assert!(received == payload, "cat must echo the payload in order");
}

/// A child that exits with stdin still queued behind its full pipe
/// drops the queued bytes and still reports its own exit status.
///
/// Every pipe end stays open until the bridge returns, so the only
/// way out of the loop is the `wait` branch with a chunk still
/// queued: closing the child's stdin first would instead end the
/// parked write with `BrokenPipe` and take the write-failure path.
#[tokio::test]
async fn bridge_reports_exit_when_child_exits_with_stdin_queued() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            // Not read until the bridge returns: the child's stdin
            // pipe fills and a chunk queues behind it.
            mut stdin_reader,
            stdout_writer,
            stderr_writer,
            ctrl,
        },
    ) = build_mock();

    let (mut client_stdin, mut bridge_stdin) = duplex(64 * 1024);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let feeder = tokio::spawn(async move {
        let _ = client_stdin.write_all(&vec![b'x'; 512 * 1024]).await;
    });

    let bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Let the bridge fill the child's stdin pipe and queue a chunk.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!bridge_task.is_finished());

    // The child is reaped while every pipe end is still open.
    ctrl.signal_exit(3).await;

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a child exiting with stdin queued must end the bridge")
        .unwrap();
    assert_eq!(exit, 3);
    assert!(!ctrl.was_killed());

    // The child's stdin holds exactly what fit in its pipe, then EOF:
    // the queued chunk was dropped, not delivered late.
    let mut delivered = Vec::new();
    timeout(
        Duration::from_secs(10),
        stdin_reader.read_to_end(&mut delivered),
    )
    .await
    .expect("the bridge must close the child's stdin on return")
    .unwrap();
    assert_eq!(delivered.len(), 64 * 1024);

    drop(stdout_writer);
    drop(stderr_writer);
    feeder.abort();
}

/// An exec the daemon's shutdown ends tells the client why on stderr,
/// after whatever the command itself wrote there, and still reports the
/// command's own status. One that ends outside a shutdown gets no notice.
#[tokio::test]
async fn an_exec_ended_by_shutdown_writes_the_notice_to_stderr() {
    for shutting_down in [true, false] {
        let (
            process,
            MockEndpoints {
                stdin_reader: _stdin_reader,
                stdout_writer,
                mut stderr_writer,
                ctrl,
            },
        ) = build_mock();

        let (closed_stdin_w, mut bridge_stdin) = duplex(64);
        drop(closed_stdin_w);
        let (bridge_stdout, _client_stdout) = duplex(64 * 1024);
        let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);

        let bridge_task = crate::traced::spawn(async move {
            let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
            let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
            let (exit, _late) = bridge_noting_reason(
                "test",
                process,
                &mut bridge_stdin,
                &mut bridge_stdout,
                &mut bridge_stderr,
                client_lost(),
                super::UnreadStdin::Keep,
                None,
                || shutting_down,
            )
            .await;
            (exit, bridge_stderr)
        });

        stderr_writer.write_all(b"err!").await.unwrap();
        drop(stderr_writer);
        drop(stdout_writer);
        // What a box killed by the shutdown reports: 128 + SIGKILL.
        ctrl.signal_exit(137).await;

        let (exit, bridge_stderr) = bridge_task.await.unwrap();
        assert_eq!(exit, 137, "the command's own status passes through");
        drop(bridge_stderr);

        let mut err = Vec::new();
        client_stderr.read_to_end(&mut err).await.unwrap();
        let expected: &[u8] = if shutting_down {
            b"err!the daemon is shutting down, so the command was stopped\n"
        } else {
            b"err!"
        };
        assert_eq!(
            err,
            expected,
            "shutting down: {shutting_down}; stderr was {:?}",
            String::from_utf8_lossy(&err),
        );
    }
}

/// An exec the session's destroy ends is told why the same way: the
/// bridge stops the command when the destroy token fires, and the
/// notice lands on stderr after whatever the command itself wrote
/// there. The command's own status still passes through. One that
/// ends with no destroy gets no notice.
#[tokio::test]
async fn an_exec_ended_by_destroy_writes_the_notice_to_stderr() {
    for destroying in [true, false] {
        let (
            process,
            MockEndpoints {
                stdin_reader: _stdin_reader,
                stdout_writer,
                mut stderr_writer,
                ctrl,
            },
        ) = build_mock();

        let (closed_stdin_w, mut bridge_stdin) = duplex(64);
        drop(closed_stdin_w);
        let (bridge_stdout, _client_stdout) = duplex(64 * 1024);
        let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);
        let destroyed = CancellationToken::new();

        let token = destroyed.clone();
        let bridge_task = crate::traced::spawn(async move {
            let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
            let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
            let (exit, _late) = bridge_noting_reason(
                "test",
                process,
                &mut bridge_stdin,
                &mut bridge_stdout,
                &mut bridge_stderr,
                client_lost(),
                super::UnreadStdin::Keep,
                Some(token),
                || false,
            )
            .await;
            (exit, bridge_stderr)
        });

        stderr_writer.write_all(b"err!").await.unwrap();
        drop(stderr_writer);
        drop(stdout_writer);
        // What a box killed by the destroy's host teardown reports:
        // 128 + SIGKILL.
        if destroying {
            ctrl.exit_on_kill(137).await;
            destroyed.cancel();
        } else {
            ctrl.signal_exit(137).await;
        }

        let (exit, bridge_stderr) = bridge_task.await.unwrap();
        assert_eq!(exit, 137, "the command's own status passes through");
        assert_eq!(ctrl.was_killed(), destroying, "the bridge stops it");
        drop(bridge_stderr);

        let mut err = Vec::new();
        client_stderr.read_to_end(&mut err).await.unwrap();
        let expected: &[u8] = if destroying {
            b"err!the session was destroyed; the command was stopped\n"
        } else {
            b"err!"
        };
        assert_eq!(
            err,
            expected,
            "destroying: {destroying}; stderr was {:?}",
            String::from_utf8_lossy(&err),
        );
    }
}

/// Only an exec whose process the destroy stops gets the destroy token.
/// A task runs in a sandbox of its own that the destroy does not stop,
/// so a task ending 137 during a destroy is not stopped by the bridge
/// and gets no notice. A shutdown still names every kind.
#[tokio::test]
async fn a_task_ending_during_a_destroy_gets_no_destroy_notice() {
    let destroyed = CancellationToken::new();
    assert!(destroy_signal::<BoxExec>(|| destroyed.clone()).is_some());
    assert!(destroy_signal::<TaskExec>(|| destroyed.clone()).is_none());
    assert!(destroy_signal::<TokioExec>(|| destroyed.clone()).is_none());
    assert_eq!(exit_notice(true, 137, false), Some(SHUTDOWN_NOTICE));
    assert_eq!(exit_notice(false, 137, false), None);

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            stdout_writer,
            mut stderr_writer,
            ctrl,
        },
    ) = build_mock();
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (bridge_stdout, _client_stdout) = duplex(64 * 1024);
    let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);

    let token = destroy_signal::<TaskExec>(|| destroyed.clone());
    let bridge_task = crate::traced::spawn(async move {
        let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
        let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
        let (exit, _late) = bridge_noting_reason(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
            token,
            || false,
        )
        .await;
        (exit, bridge_stderr)
    });

    stderr_writer.write_all(b"err!").await.unwrap();
    drop(stderr_writer);
    drop(stdout_writer);
    destroyed.cancel();
    ctrl.signal_exit(137).await;

    let (exit, bridge_stderr) = bridge_task.await.unwrap();
    assert_eq!(exit, 137, "the task's own status passes through");
    assert!(!ctrl.was_killed(), "the destroy does not stop a task");
    drop(bridge_stderr);

    let mut err = Vec::new();
    client_stderr.read_to_end(&mut err).await.unwrap();
    assert_eq!(
        err,
        b"err!",
        "stderr was {:?}",
        String::from_utf8_lossy(&err),
    );
}

/// A command that exits on its own during a destroy was not stopped by
/// it, so it gets no destroy notice, whatever its status. A self-exit
/// of 130 is the case a status check alone cannot tell from a kill.
/// During a shutdown, only a kill-shaped status (128 or more) gets the
/// shutdown notice. The command's own status always passes through.
#[tokio::test]
async fn an_exec_that_exits_on_its_own_gets_no_notice() {
    for (status, shutting_down, noticed) in [
        (0, false, false),
        (1, false, false),
        (127, false, false),
        (128, false, false),
        (130, false, false),
        (143, false, false),
        (0, true, false),
        (127, true, false),
        (128, true, true),
        (143, true, true),
    ] {
        let (
            process,
            MockEndpoints {
                stdin_reader: _stdin_reader,
                stdout_writer,
                mut stderr_writer,
                ctrl,
            },
        ) = build_mock();

        let (closed_stdin_w, mut bridge_stdin) = duplex(64);
        drop(closed_stdin_w);
        let (bridge_stdout, _client_stdout) = duplex(64 * 1024);
        let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);
        let destroyed = CancellationToken::new();

        let token = destroyed.clone();
        let bridge_task = crate::traced::spawn(async move {
            let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
            let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
            let (exit, _late) = bridge_noting_reason(
                "test",
                process,
                &mut bridge_stdin,
                &mut bridge_stdout,
                &mut bridge_stderr,
                client_lost(),
                super::UnreadStdin::Keep,
                Some(token),
                || shutting_down,
            )
            .await;
            (exit, bridge_stderr)
        });

        stderr_writer.write_all(b"err!").await.unwrap();
        drop(stderr_writer);
        drop(stdout_writer);
        // The command exits on its own, and the destroy token fires
        // after it: the destroy is under way when the bridge sees it.
        ctrl.signal_exit(status).await;
        destroyed.cancel();

        let (exit, bridge_stderr) = bridge_task.await.unwrap();
        assert_eq!(
            exit, status as u32,
            "the command's own status passes through"
        );
        assert!(
            !ctrl.was_killed(),
            "status: {status}; the bridge stops nothing"
        );
        drop(bridge_stderr);

        let mut err = Vec::new();
        client_stderr.read_to_end(&mut err).await.unwrap();
        let expected: &[u8] = if noticed {
            b"err!the daemon is shutting down, so the command was stopped\n"
        } else {
            b"err!"
        };
        assert_eq!(
            err,
            expected,
            "status: {status}; shutting down: {shutting_down}; stderr was {:?}",
            String::from_utf8_lossy(&err),
        );
    }
}

/// When the SSH-channel write side fails, the bridge must call
/// `start_kill` so the child unblocks and `wait` resolves —
/// otherwise the loop would hang waiting on the now-dead channel.
#[tokio::test]
async fn bridge_kills_child_when_ssh_write_fails() {
    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // Model a process with nothing on stderr — bridge sees EOF on
    // child_stderr immediately and never writes to bridge_stderr.
    drop(stderr_writer);

    // SSH-side stdout reader dropped, so every bridge write to
    // bridge_stdout errors with BrokenPipe.
    let (broken_reader, mut bridge_stdout) = duplex(64);
    drop(broken_reader);

    // bridge_stderr exists only because the signature requires it;
    // the bridge will never touch it in this test.
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64);

    // SSH stdin closed: bridge sees EOF immediately.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    stdout_writer.write_all(b"output").await.unwrap();
    drop(stdout_writer);

    let exit = bridge_task.await.unwrap();
    // A killed mock returns Ok(None) from wait, which the bridge
    // maps to exit status 1.
    assert_eq!(exit, 1);
    assert!(ctrl.was_killed());
}

/// NET-015: a lost client on a non-PTY exec ends the command that exec
/// spawned — and only it. The lost client is the SSH write side failing
/// (the channel's peer is gone): the bridge kills the child it was
/// driving, reports the kill as exit 1, and stops the sequence without
/// ever pulling the next process, so nothing beyond the exec's own
/// command was touched. The box the exec ran against is the session
/// plane's concern (`box_actor::tests` proves it survives the same loss).
#[tokio::test]
async fn lost_exec_client_kills_only_its_own_process() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (iter, mut endpoints) = build_mock_seq(2);
    let second = endpoints.pop().unwrap();
    let MockEndpoints {
        stdin_reader: _stdin_reader,
        stdout_writer: mut first_stdout,
        stderr_writer: first_stderr,
        ctrl: first_ctrl,
    } = endpoints.pop().unwrap();
    // Nothing on stderr; its EOF is the ordinary case.
    drop(first_stderr);

    // The client hung up: writes to its stdout side fail at once.
    let (lost_client, mut bridge_stdout) = duplex(64);
    drop(lost_client);
    // bridge_stderr exists only because the signature requires it; the
    // bridge never touches it in this test.
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64);
    // The client's stdin went with it: EOF.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            iter,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    // The child prints; forwarding it to the dead channel is the write
    // that models the lost client.
    first_stdout.write_all(b"output").await.unwrap();
    drop(first_stdout);

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a lost client must end the exec promptly, not hang the bridge")
        .unwrap();
    // A killed mock waits back Ok(None), which the bridge maps to 1.
    assert_eq!(exit, 1);
    assert!(
        first_ctrl.was_killed(),
        "the exec's own command must be killed when its client is lost"
    );
    assert!(
        !second.ctrl.was_killed(),
        "nothing beyond the exec's own command was spawned, let alone killed"
    );
}

/// BOX-150: a plain exec, neither a PTY exec nor detached, ends when its
/// client disconnects. The bridge drives a real child in the shim's
/// place, as `BoxExec` spawns it. On client loss the daemon SIGTERMs the
/// shim, waits, and SIGKILLs a shim that is still alive. This stand-in
/// traps and ignores SIGTERM, so the test sees each step: the SIGTERM
/// lands, the wait runs its full length, and the SIGKILL ends the child.
///
/// The shim forwards that SIGTERM to the exec's process group in
/// `on_term_or_hup`. Three tests in `tests/netns_root_integration.rs`,
/// gated by `MINIMALD_NETNS_TEST=1`, prove that path:
/// `sigterm_to_the_shim_kills_the_injected_group` proves the SIGTERM
/// forward, `a_group_member_that_traps_sigterm_runs_its_trap` proves the
/// grace period, and
/// `a_group_member_that_ignores_sigterm_is_sigkilled_after_the_grace`
/// proves the group SIGKILL. This test proves only the daemon's fallback
/// SIGKILL of a shim that does not exit.
/// `exec_client_loss_ends_exec_keeps_box_record` in `end_to_end` proves
/// that the box keeps running.
#[tokio::test]
async fn exec_client_loss_ends_exec_keeps_box() {
    use std::time::{Duration, Instant};

    use tokio::time::timeout;

    use super::TokioProcess;

    let dir = tempfile::tempdir().expect("a temp dir for the SIGTERM marker");
    let term_marker = dir.path().join("term");
    // The exec: records the SIGTERM and ignores it, so only a SIGKILL ends
    // it. `ready` says the trap is installed.
    let child = tokio::process::Command::new("/bin/sh")
        .args([
            "-c",
            r#"trap 'echo term > "$1"' TERM; echo ready; while :; do sleep 0.1; done"#,
            "sh",
        ])
        .arg(&term_marker)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawning the stand-in exec");
    let exec_pid = child.id().expect("a live child has a pid");
    let process = TokioProcess::shim(child);
    let stream = futures::stream::iter([Ok::<_, std::io::Error>(process)]);

    // The client: stdin held open, stdout read, then the channel closes.
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (mut client_stdout, mut bridge_stdout) = duplex(64 * 1024);
    let (_client_stderr, mut bridge_stderr) = duplex(64 * 1024);
    let (client_lost_tx, client_lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            stream,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    let mut ready = [0u8; 6];
    timeout(
        Duration::from_secs(10),
        client_stdout.read_exact(&mut ready),
    )
    .await
    .expect("the exec prints its ready marker")
    .expect("reading the ready marker");
    assert_eq!(&ready, b"ready\n");

    let lost_at = Instant::now();
    client_lost_tx
        .send(Some(super::ExecEnd::ClientLost))
        .unwrap();

    let exit = timeout(
        crate::nsenter::SHIM_ESCALATION + Duration::from_secs(10),
        bridge_task,
    )
    .await
    .expect("a lost client must end the exec, not hang the bridge")
    .unwrap();
    let elapsed = lost_at.elapsed();

    // A signalled child has no exit code, which the bridge reports as 1.
    assert_eq!(exit, 1, "a plain exec ends when its client is lost");
    let term = std::fs::read_to_string(&term_marker).unwrap_or_default();
    assert_eq!(term, "term\n", "the exec is sent SIGTERM first");
    assert!(
        elapsed >= crate::nsenter::SHIM_ESCALATION,
        "the daemon waits {:?} before the SIGKILL, ended after {elapsed:?}",
        crate::nsenter::SHIM_ESCALATION,
    );
    // SAFETY: signal 0 only checks that the pid exists; it sends nothing.
    let alive = unsafe { libc::kill(exec_pid as libc::pid_t, 0) } == 0;
    assert!(!alive, "the SIGKILL ends an exec that ignores SIGTERM");
}

/// gominimal/inbox#813: a lost client on the *read* side — the SSH
/// channel closes or its sender drops while the child is silent —
/// must still kill the child. `make_reader()` used to reduce the
/// read half to a bare `AsyncRead`, which only surfaces `Data` and
/// `Eof`; a lost client then looked like stdin EOF and a silent
/// child (sleep, quiet build) kept running indefinitely. The
/// client-loss watch signal must end the bridge and kill the child
/// even though the child never writes a byte.
#[tokio::test]
async fn bridge_kills_silent_child_when_client_disconnects() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            // Held, never written: a silent child keeps its stdio
            // open. Dropping them would let output EOF end the loop
            // before the client-loss branch wins the `select!`.
            stdout_writer: _stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // A silent child: nothing on stdout or stderr, and it never
    // exits on its own.

    // SSH stdin closed: bridge sees EOF immediately.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    // The client-loss signal fires: the SSH channel closed.
    let (client_lost_tx, client_lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    client_lost_tx
        .send(Some(super::ExecEnd::ClientLost))
        .unwrap();

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a lost client must kill a silent child promptly, not hang the bridge")
        .unwrap();
    // A killed mock waits back Ok(None), which the bridge maps to 1.
    assert_eq!(exit, 1);
    assert!(
        ctrl.was_killed(),
        "a silent child must be killed when its client disconnects"
    );
}

/// gominimal/inbox#813: stdin EOF alone — the client closing its
/// input but keeping the channel open — must NOT kill a silent
/// child. EOF is a normal close, not a disconnect; the child keeps
/// running and the bridge returns the child's own exit code.
#[tokio::test]
async fn bridge_does_not_kill_silent_child_on_stdin_eof() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            stdout_writer,
            stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // A silent child: nothing on stdout or stderr.
    drop(stdout_writer);
    drop(stderr_writer);

    // SSH stdin closed: bridge sees EOF immediately.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    // The client-loss signal never fires: the channel stays open.
    let (_client_lost_tx, client_lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // The child exits cleanly on its own; the bridge must return its
    // code without killing it.
    ctrl.signal_exit(7).await;

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("stdin EOF alone must not hang the bridge")
        .unwrap();
    assert_eq!(exit, 7);
    assert!(
        !ctrl.was_killed(),
        "stdin EOF is a normal close, not a disconnect; the child must not be killed"
    );
}

/// A child that never reads stdin leaves the bridge parked writing
/// into a full stdin pipe. A disconnect arriving then must still
/// kill the child rather than wait on a write that never completes.
#[tokio::test]
async fn bridge_kills_child_blocked_on_stdin_when_client_disconnects() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            // Held but never read: the child's stdin pipe fills.
            stdin_reader: _stdin_reader,
            stdout_writer: _stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();

    let (mut client_stdin, mut bridge_stdin) = duplex(64 * 1024);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);
    let (client_lost_tx, client_lost_rx) = tokio::sync::watch::channel(None);

    // Far more than the child's stdin pipe holds; this writer blocks
    // once both pipes are full, which is the point.
    let feeder = crate::traced::spawn(async move {
        let _ = client_stdin.write_all(&vec![b'x'; 512 * 1024]).await;
    });

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Let the bridge fill the child's stdin pipe and park on it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!bridge_task.is_finished());

    client_lost_tx
        .send(Some(super::ExecEnd::ClientLost))
        .unwrap();

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a lost client must interrupt a blocked stdin write")
        .unwrap();
    assert_eq!(exit, 1);
    assert!(ctrl.was_killed());
    feeder.abort();
}

/// A child that closes stdout and stderr but keeps running ends the
/// I/O loop with the child still alive. A disconnect arriving while
/// the bridge waits on it must still kill the child; if it did not,
/// this test times out, since nothing else ever ends the child.
#[tokio::test]
async fn bridge_kills_child_with_closed_output_when_client_disconnects() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            stdout_writer,
            stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // Output closed, but the child never exits on its own.
    drop(stdout_writer);
    drop(stderr_writer);

    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);
    let (client_lost_tx, client_lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Let the loop see both EOFs and park on the final wait.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!bridge_task.is_finished());

    client_lost_tx
        .send(Some(super::ExecEnd::ClientLost))
        .unwrap();

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a lost client must kill a child whose output is already closed")
        .unwrap();
    assert_eq!(exit, 1);
    assert!(ctrl.was_killed());
}

/// A channel for the bridge to write the command's output to, with a
/// client end the test holds: a duplex of `room` bytes, so a write past
/// what the client has read waits until it reads more, and forever if it
/// never does. Every write that has to wait wakes `parked`, so a test acts
/// once the bridge is inside such a write, not after a sleep.
struct WatchedChannel {
    inner: tokio::io::DuplexStream,
    parked: std::sync::Arc<tokio::sync::Notify>,
}

/// A [`WatchedChannel`] of `room` bytes and the client's end of it.
fn watched_channel(
    room: usize,
    parked: &std::sync::Arc<tokio::sync::Notify>,
) -> (WatchedChannel, tokio::io::DuplexStream) {
    let (inner, client) = duplex(room);
    let channel = WatchedChannel {
        inner,
        parked: std::sync::Arc::clone(parked),
    };
    (channel, client)
}

impl tokio::io::AsyncWrite for WatchedChannel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let inner = std::pin::Pin::new(&mut self.inner);
        let polled = tokio::io::AsyncWrite::poll_write(inner, cx, buf);
        if polled.is_pending() {
            self.parked.notify_one();
        }
        polled
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.inner), cx)
    }
}

/// gominimal/inbox#1302: a client lost while the bridge's write of the
/// command's output waits on it ends the command, as a loss between writes
/// does. A russh writer at zero window waits for a window grant that a dead
/// session never sends; here the channel has one byte of room and a client
/// that reads nothing, so the write can never finish. Without the race
/// against the loss, the loop polls nothing while the write waits: the loss
/// goes unseen, the command runs on, and this test fails on its timeout.
/// Run for stdout and for stderr.
#[tokio::test(start_paused = true)]
async fn a_lost_client_ends_an_exec_whose_output_write_waits_on_it() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    for on_stderr in [false, true] {
        let (
            process,
            MockEndpoints {
                stdin_reader: _stdin_reader,
                mut stdout_writer,
                mut stderr_writer,
                ctrl,
            },
        ) = build_mock();
        // One byte of room on the stream under test, plenty on the other;
        // the test holds both client ends and reads neither.
        let parked = Arc::new(tokio::sync::Notify::new());
        let (out_room, err_room) = if on_stderr {
            (64 * 1024, 1)
        } else {
            (1, 64 * 1024)
        };
        let (mut bridge_stdout, _client_stdout) = watched_channel(out_room, &parked);
        let (mut bridge_stderr, _client_stderr) = watched_channel(err_room, &parked);
        // Stdin open and empty: only the client's loss can end this exec.
        let (_client_stdin, mut bridge_stdin) = duplex(64);
        let (lost_tx, lost_rx) = tokio::sync::watch::channel(None);

        let bridge_task = tokio::spawn(async move {
            bridge(
                "test",
                process,
                &mut bridge_stdin,
                &mut bridge_stdout,
                &mut bridge_stderr,
                lost_rx,
                super::UnreadStdin::Keep,
            )
            .await
        });

        // The command prints more than the channel has room for and keeps
        // its output open, so neither an EOF nor an exit ends the loop.
        let child_out = if on_stderr {
            &mut stderr_writer
        } else {
            &mut stdout_writer
        };
        child_out.write_all(b"output").await.unwrap();
        timeout(Duration::from_secs(10), parked.notified())
            .await
            .expect("the bridge's write of the output waits on the client");

        lost_tx.send(Some(super::ExecEnd::ClientLost)).unwrap();
        let exit = timeout(Duration::from_secs(10), bridge_task)
            .await
            .expect("a client lost during a parked output write must end the exec")
            .unwrap();
        // A killed mock waits back Ok(None), which the bridge maps to 1.
        assert_eq!(exit, 1, "on stderr: {on_stderr}");
        assert!(
            ctrl.was_killed(),
            "the command must be killed when its client is lost (on stderr: {on_stderr})"
        );
    }
}

/// The race behind every channel write of the bridge: a write the client
/// has not taken waits for as long as the client is there, so a slow client
/// is never cut off, and an input bound does not give it up either; it is
/// given up once the client is lost, which cuts the channel; and a write
/// the channel has room for still goes through after the loss.
#[tokio::test(start_paused = true)]
async fn a_channel_write_waits_on_the_client_until_it_is_lost() {
    use std::time::Duration;
    use tokio::time::timeout;

    // One byte of room, and a client that reads nothing.
    let (inner, _client) = duplex(1);
    let mut channel = super::ChannelOut::new(inner);
    let (end_tx, end) = tokio::sync::watch::channel(None);

    let relayed = {
        // One write, polled through every step: the channel is cut once a
        // write is dropped part way, so each step must not drop it.
        let mut write = std::pin::pin!(super::write_unless_lost(&mut channel, b"output", &end));
        // The control: with no end, the write is still waiting an hour
        // later (the clock is paused, so the hour passes at once).
        timeout(Duration::from_secs(3600), &mut write)
            .await
            .expect_err("a write the client has not taken waits while the client is there");
        // An input bound ends the exec between writes, not during one.
        let bound = super::ExecEnd::InputHeldOver(super::HeldBound::Exec);
        end_tx.send(Some(bound)).unwrap();
        timeout(Duration::from_secs(3600), &mut write)
            .await
            .expect_err("an input bound does not give up a write the client may still take");
        end_tx.send(Some(super::ExecEnd::ClientLost)).unwrap();
        timeout(Duration::from_secs(10), write)
            .await
            .expect("a write that waits on a lost client is given up")
    };
    assert!(matches!(relayed, super::Relayed::Lost), "{relayed:?}");
    assert!(
        channel.is_cut(),
        "a write given up part way cuts the channel"
    );
    let relayed = super::write_unless_lost(&mut channel, b"more", &end).await;
    assert!(matches!(relayed, super::Relayed::Cut), "{relayed:?}");

    let (roomy, mut client) = duplex(64);
    let mut roomy = super::ChannelOut::new(roomy);
    let relayed = super::write_unless_lost(&mut roomy, b"output", &end).await;
    assert!(matches!(relayed, super::Relayed::Written), "{relayed:?}");
    assert!(
        !roomy.is_cut(),
        "a write that finished leaves the channel whole"
    );
    drop(roomy);
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"output");
}

/// A client that is only slow loses nothing: the command exits while the
/// bridge's write of its stdout waits on a client that has read none of it,
/// and the client, reading sixteen bytes at a time from then on, still gets
/// every byte of stdout and stderr and the command's own status. The exit is
/// seen during the write (the test checks that before the client reads) and
/// must not cut the write, or the drain after it, short.
#[tokio::test]
async fn a_slow_client_gets_all_output_and_the_status_of_a_command_that_exits_mid_write() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            mut stderr_writer,
            ctrl,
        },
    ) = build_mock();
    let parked = Arc::new(tokio::sync::Notify::new());
    let (mut bridge_stdout, mut client_stdout) = watched_channel(16, &parked);
    let (mut bridge_stderr, mut client_stderr) = duplex(16);
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    // The client stays: its loss is never signalled.
    let (_lost_tx, lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Both fit the mock's pipes, so these writes finish without a reader.
    let out: Vec<u8> = (0u8..=250).cycle().take(48 * 1024).collect();
    let err: Vec<u8> = (0u8..=240).cycle().take(4 * 1024).collect();
    stdout_writer.write_all(&out).await.unwrap();
    // Stderr is written only once the bridge waits on stdout, so the write
    // it waits in is the stdout one, which the client has not read.
    timeout(Duration::from_secs(10), parked.notified())
        .await
        .expect("the bridge's write of stdout waits on the client");
    stderr_writer.write_all(&err).await.unwrap();
    drop(stdout_writer);
    drop(stderr_writer);
    ctrl.signal_exit(3).await;
    // Nothing has been read, so the write of stdout still waits: the exit
    // can only be seen by the wait the parked write polls.
    timeout(Duration::from_secs(10), ctrl.wait_returned())
        .await
        .expect("the exit is seen while the bridge's write of stdout waits on the client");

    // The bridge owns its channel ends, so both reads see EOF once it returns.
    let read_all = async {
        let mut got_out = Vec::new();
        let mut got_err = Vec::new();
        let (read_out, read_err) = tokio::join!(
            client_stdout.read_to_end(&mut got_out),
            client_stderr.read_to_end(&mut got_err),
        );
        read_out.unwrap();
        read_err.unwrap();
        (got_out, got_err)
    };
    let both = async { tokio::join!(read_all, bridge_task) };
    let ((got_out, got_err), exit) = timeout(Duration::from_secs(10), both)
        .await
        .expect("a slow client must get the whole output and the status");
    assert_eq!(exit.unwrap(), 3, "the command's own status");
    assert!(!ctrl.was_killed(), "a slow client is not a lost one");
    assert!(
        got_out == out,
        "stdout: {} of {} bytes",
        got_out.len(),
        out.len()
    );
    assert!(
        got_err == err,
        "stderr: {} of {} bytes",
        got_err.len(),
        err.len()
    );
}

/// A destroy reaches a command whose output write waits on the client: the
/// destroy is acted on inside the process's `wait`, which the parked write
/// polls. The destroy and the client's loss are both ready when the
/// bridge next runs; the exit the destroy causes is taken first, so the
/// status is the command's own and the destroy notice is written. A write
/// raced only against the loss would kill the command itself, with no
/// notice; a write raced against neither would never return.
#[tokio::test(start_paused = true)]
async fn a_destroy_ends_a_command_whose_output_write_waits_on_the_client() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();
    let parked = Arc::new(tokio::sync::Notify::new());
    let (bridge_stdout, _client_stdout) = watched_channel(1, &parked);
    let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (lost_tx, lost_rx) = tokio::sync::watch::channel(None);
    let destroyed = CancellationToken::new();

    let token = destroyed.clone();
    let bridge_task = tokio::spawn(async move {
        let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
        let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
        let (exit, _late) = bridge_noting_reason(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            lost_rx,
            super::UnreadStdin::Keep,
            Some(token),
            || false,
        )
        .await;
        (exit, bridge_stderr)
    });

    stdout_writer.write_all(b"output").await.unwrap();
    timeout(Duration::from_secs(10), parked.notified())
        .await
        .expect("the bridge's write of the output waits on the client");

    // What a box the destroy's teardown kills reports: 128 + SIGKILL. Nothing
    // between the cancel and the send yields, so the bridge sees both at once.
    ctrl.exit_on_kill(137).await;
    destroyed.cancel();
    lost_tx.send(Some(super::ExecEnd::ClientLost)).unwrap();

    let (exit, bridge_stderr) = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a destroy during a parked output write must end the exec")
        .unwrap();
    assert_eq!(exit, 137, "the status the destroyed command ended with");
    assert!(ctrl.was_killed(), "the destroy stopped the command");
    drop(bridge_stderr);
    let mut err = Vec::new();
    client_stderr.read_to_end(&mut err).await.unwrap();
    assert_eq!(
        err,
        super::DESTROYED_NOTICE,
        "stderr was {:?}",
        String::from_utf8_lossy(&err),
    );
}

/// An input bound reached while the bridge's write of output waits on the
/// client does not give the write up: the client is still there, and an
/// input bound ends the exec between writes, as it did before writes were
/// raced, so the client gets the rest of the output (and, in `run`, the
/// notice that names the bound). Once the client has read it, the bridge
/// sees the end and ends the command. A race that marked the end seen
/// would leave the exec running, and this test would fail on its timeout.
#[tokio::test(start_paused = true)]
async fn an_input_bound_during_a_parked_output_write_ends_the_exec_once_the_write_is_done() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();
    let parked = Arc::new(tokio::sync::Notify::new());
    let (mut bridge_stdout, mut client_stdout) = watched_channel(1, &parked);
    let (mut bridge_stderr, _client_stderr) = duplex(64 * 1024);
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (end_tx, end_rx) = tokio::sync::watch::channel(None);

    let mut bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            end_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // The command keeps its output open, so only the end can end the exec.
    stdout_writer.write_all(b"output").await.unwrap();
    timeout(Duration::from_secs(10), parked.notified())
        .await
        .expect("the bridge's write of the output waits on the client");

    let bound = super::ExecEnd::InputHeldOver(super::HeldBound::Exec);
    end_tx.send(Some(bound)).unwrap();
    timeout(Duration::from_secs(3600), &mut bridge_task)
        .await
        .expect_err("an input bound does not give up a write the client may still take");
    assert!(
        !ctrl.was_killed(),
        "the command runs until the write is done"
    );

    let mut got = [0u8; 6];
    timeout(Duration::from_secs(10), client_stdout.read_exact(&mut got))
        .await
        .expect("the client gets the rest of the output")
        .unwrap();
    assert_eq!(&got, b"output");
    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("the input bound ends the exec once the write is done")
        .unwrap();
    // A killed mock waits back Ok(None), which the bridge maps to 1.
    assert_eq!(exit, 1);
    assert!(
        ctrl.was_killed(),
        "the bridge ends the command for the bound"
    );
}

/// A client lost after an input bound still ends the exec whose output write
/// waits on it. The bound does not give the write up (the client may still
/// take it), so the loss is what must, and the pump has to go on reading the
/// channel past the bound to see it. Pump and bridge are wired as in
/// `ExecTask::run`: the command's output waits on a client that reads nothing,
/// its input passes the exec's cap meanwhile, and then the channel closes. A
/// pump that returned at the bound would leave the loss unseen and the write
/// waiting for good, and this test would fail on its timeout.
#[tokio::test(start_paused = true)]
async fn a_client_lost_after_an_input_bound_ends_an_exec_whose_output_write_waits() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();
    let parked = Arc::new(tokio::sync::Notify::new());
    let (mut bridge_stdout, _client_stdout) = watched_channel(1, &parked);
    let (mut bridge_stderr, _client_stderr) = duplex(64 * 1024);
    let (msg_tx, msgs) = msg_stream();
    let limits = super::HeldInputLimits {
        per_exec: 200,
        ..unlimited()
    };
    let (held, mut bridge_stdin) = held_with(limits);
    let (end_tx, end_rx) = tokio::sync::watch::channel(None);
    let mut end = end_rx.clone();
    let _pump = tokio::spawn(super::pump_channel_input(msgs, Arc::clone(&held), end_tx));

    let mut bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            end_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    // The command keeps its output open, so only the end can end the exec.
    stdout_writer.write_all(b"output").await.unwrap();
    timeout(Duration::from_secs(10), parked.notified())
        .await
        .expect("the bridge's write of the output waits on the client");

    // Nothing reads the input while the write waits: the third 100 bytes
    // pass the 200-byte cap, and the stall ends the exec at the bound.
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap();
    }
    timeout(Duration::from_secs(10), end.changed())
        .await
        .expect("the input passes the cap while the write waits")
        .unwrap();
    assert_eq!(
        *end.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
    timeout(Duration::from_secs(3600), &mut bridge_task)
        .await
        .expect_err("an input bound does not give up a write the client may still take");
    assert!(
        !ctrl.was_killed(),
        "the command runs until the write is done or the client is lost"
    );

    msg_tx.send(russh::ChannelMsg::Close).unwrap();
    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a client lost after the bound must end the exec whose write waits on it")
        .unwrap();
    // A killed mock waits back Ok(None), which the bridge maps to 1.
    assert_eq!(exit, 1);
    assert!(
        ctrl.was_killed(),
        "the command is killed when its client is lost"
    );
    assert_eq!(*end.borrow(), Some(super::ExecEnd::ClientClosed));
    assert_eq!(held.held_bytes(), 0, "nothing stays charged");
}

/// A channel writer with the flaw of russh's `ChannelTx`, whose
/// `poll_write` (`channels/io/tx.rs`) reuses a send it has started: a write
/// that has to wait first takes its bytes and keeps them with the send, and
/// the next `poll_write` finishes that kept send, whatever bytes it is
/// given, and reports the kept bytes' length. The session takes nothing
/// until the test sets `taking`, and wakes no writer when it does, so only
/// a later poll finds out. Every write that has to wait wakes `parked`.
struct HeldChunkChannel {
    kept: Option<Vec<u8>>,
    taking: std::sync::Arc<std::sync::atomic::AtomicBool>,
    sent: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    parked: std::sync::Arc<tokio::sync::Notify>,
}

/// What a test keeps of a [`HeldChunkChannel`]: what makes the session take
/// messages, and what it has sent.
struct HeldChunkHandles {
    taking: std::sync::Arc<std::sync::atomic::AtomicBool>,
    sent: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
}

impl HeldChunkHandles {
    /// Lets the session take messages again; no writer is woken.
    fn start_taking(&self) {
        self.taking.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Every byte the session has taken so far.
    fn sent(&self) -> Vec<u8> {
        self.sent.lock().unwrap().clone()
    }
}

/// A [`HeldChunkChannel`] whose session takes nothing yet, and its handles.
fn held_chunk_channel(
    parked: &std::sync::Arc<tokio::sync::Notify>,
) -> (HeldChunkChannel, HeldChunkHandles) {
    let handles = HeldChunkHandles {
        taking: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        sent: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    };
    let channel = HeldChunkChannel {
        kept: None,
        taking: std::sync::Arc::clone(&handles.taking),
        sent: std::sync::Arc::clone(&handles.sent),
        parked: std::sync::Arc::clone(parked),
    };
    (channel, handles)
}

impl tokio::io::AsyncWrite for HeldChunkChannel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let chunk = self.kept.take().unwrap_or_else(|| buf.to_vec());
        if self.taking.load(std::sync::atomic::Ordering::SeqCst) {
            let n = chunk.len();
            self.sent.lock().unwrap().extend_from_slice(&chunk);
            return std::task::Poll::Ready(Ok(n));
        }
        self.kept = Some(chunk);
        self.parked.notify_one();
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A channel is not written to again once a write to it was given up part
/// way. The writer here keeps the bytes of a write that waits, as russh's
/// does, and hands them to the next write: the notice below, written
/// through it, would send the old 20 bytes in its place and report 20
/// written for its 6, and `write_all` would panic splitting it at 20. A
/// write dropped part way, as the bound on the exit notice drops one, cuts
/// the channel too. The control: a write that waited and then finished
/// leaves the channel whole, and the next write goes out as written.
#[tokio::test(start_paused = true)]
async fn a_channel_given_up_part_way_is_not_written_again() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let parked = Arc::new(tokio::sync::Notify::new());
    let (inner, session) = held_chunk_channel(&parked);
    let mut channel = super::ChannelOut::new(inner);
    // The client is already lost: the write is polled first, keeps its
    // bytes and waits, and is then given up.
    let (_lost_tx, lost) = tokio::sync::watch::channel(Some(super::ExecEnd::ClientLost));
    let relayed = super::write_unless_lost(&mut channel, b"twenty bytes of data", &lost).await;
    assert!(matches!(relayed, super::Relayed::Lost), "{relayed:?}");
    assert!(channel.is_cut());
    // The session takes messages again, but nothing reaches it.
    session.start_taking();
    let relayed = channel.write(b"notice").await;
    assert!(matches!(relayed, super::Relayed::Cut), "{relayed:?}");
    let relayed = super::write_unless_lost(&mut channel, b"notice", &lost).await;
    assert!(matches!(relayed, super::Relayed::Cut), "{relayed:?}");
    let sent = session.sent();
    assert!(sent.is_empty(), "sent {:?}", String::from_utf8_lossy(&sent));

    // Dropped part way: the client reads nothing, and the bound runs out.
    let (inner, _client) = duplex(1);
    let mut bounded = super::ChannelOut::new(inner);
    timeout(Duration::from_secs(5), bounded.write(b"output"))
        .await
        .expect_err("the write waits on a client that reads nothing");
    assert!(
        bounded.is_cut(),
        "a write dropped part way cuts the channel"
    );

    // The control.
    let (inner, session) = held_chunk_channel(&parked);
    let mut whole = super::ChannelOut::new(inner);
    let (_here_tx, here) = tokio::sync::watch::channel(None);
    let relayed = {
        let mut write = std::pin::pin!(super::write_unless_lost(&mut whole, b"first ", &here));
        timeout(Duration::from_secs(5), &mut write)
            .await
            .expect_err("the write waits for the session");
        session.start_taking();
        timeout(Duration::from_secs(5), write)
            .await
            .expect("the write finishes once the session takes it")
    };
    assert!(matches!(relayed, super::Relayed::Written), "{relayed:?}");
    assert!(
        !whole.is_cut(),
        "a write that finished leaves the channel whole"
    );
    let relayed = whole.write(b"second").await;
    assert!(matches!(relayed, super::Relayed::Written), "{relayed:?}");
    assert_eq!(session.sent(), b"first second");
}

/// A command that a kill does not end: `wait` returns only once the test
/// sends a status, so the test can act between the bridge's kill and what
/// the bridge writes once the command is gone. `start_kill` wakes `killed`.
struct ExitsWhenTold {
    stdio: Option<(
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
    )>,
    status: tokio::sync::watch::Receiver<Option<i32>>,
    killed: std::sync::Arc<tokio::sync::Notify>,
}

impl super::Process for ExitsWhenTold {
    type Stdin = tokio::io::DuplexStream;
    type Stdout = tokio::io::DuplexStream;
    type Stderr = tokio::io::DuplexStream;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        self.stdio.take()
    }

    // Cancel-safe: `wait_for` is.
    async fn wait(&mut self) -> std::io::Result<Option<i32>> {
        let status = self
            .status
            .wait_for(Option::is_some)
            .await
            .map(|status| *status);
        Ok(status.ok().flatten())
    }

    fn start_kill(&mut self) -> std::io::Result<()> {
        self.killed.notify_one();
        Ok(())
    }
}

/// inbox#1302, the cut: once a write to a channel is given up part way, the
/// bridge writes nothing more through that writer. The command's stderr
/// write waits in a writer that keeps its bytes ([`HeldChunkChannel`]); the
/// client's loss gives it up and the bridge kills the command. Before the
/// command is reaped the session takes messages again, as a russh session
/// does once the input it was stuck delivering is let go. The shutdown
/// notice that is then due would, through that writer, send the kept 64
/// bytes and report 64 written for its 56, and `write_all` would panic. It
/// is not written, and nothing else is sent.
#[tokio::test(start_paused = true)]
async fn nothing_is_written_through_a_channel_after_a_write_to_it_was_given_up() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::timeout;

    let (stdin_bridge, _stdin_test) = duplex(64);
    let (stdout_bridge, _stdout_test) = duplex(64);
    let (stderr_bridge, mut stderr_test) = duplex(1024);
    let (status_tx, status) = tokio::sync::watch::channel(None);
    let killed = Arc::new(tokio::sync::Notify::new());
    let process = ExitsWhenTold {
        stdio: Some((stdin_bridge, stdout_bridge, stderr_bridge)),
        status,
        killed: Arc::clone(&killed),
    };
    let parked = Arc::new(tokio::sync::Notify::new());
    let (stderr_channel, session) = held_chunk_channel(&parked);
    let (stdout_channel, _client_stdout) = duplex(64 * 1024);
    let (_client_stdin, mut bridge_stdin) = duplex(64);
    let (lost_tx, lost_rx) = tokio::sync::watch::channel(None);

    let bridge_task = tokio::spawn(async move {
        let mut stdout_channel = super::ChannelOut::new(stdout_channel);
        let mut stderr_channel = super::ChannelOut::new(stderr_channel);
        let (exit, _late) = bridge_noting_reason(
            "test",
            futures::stream::iter(vec![Ok(process)]),
            &mut bridge_stdin,
            &mut stdout_channel,
            &mut stderr_channel,
            lost_rx,
            super::UnreadStdin::Keep,
            None,
            || true,
        )
        .await;
        (exit, stderr_channel.is_cut())
    });

    stderr_test.write_all(&[b'x'; 64]).await.unwrap();
    timeout(Duration::from_secs(10), parked.notified())
        .await
        .expect("the bridge's write of stderr waits on the session");
    lost_tx.send(Some(super::ExecEnd::ClientLost)).unwrap();
    timeout(Duration::from_secs(10), killed.notified())
        .await
        .expect("a client lost during the write has its command killed");
    // The session takes messages again; then the command ends as the kill
    // has it, 128 + SIGKILL, during a shutdown, so the shutdown notice is due.
    session.start_taking();
    status_tx.send(Some(137)).unwrap();

    let (exit, cut) = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("the exec ends once its command does")
        .expect("the bridge must not panic on a channel it gave a write up on");
    assert_eq!(exit, 137, "the command's own status");
    assert!(cut, "the given-up write cut the stderr channel");
    let sent = session.sent();
    assert!(sent.is_empty(), "sent {:?}", String::from_utf8_lossy(&sent));
}

/// A fresh daemon count for one test (the real one is a process-wide
/// static), and limits a test does not exercise.
fn fresh_daemon() -> &'static std::sync::atomic::AtomicUsize {
    Box::leak(Box::new(std::sync::atomic::AtomicUsize::new(0)))
}
fn fresh_progress() -> &'static tokio::sync::Notify {
    Box::leak(Box::new(tokio::sync::Notify::new()))
}
fn fresh_registry() -> &'static super::ExecRegistry {
    Box::leak(Box::new(std::sync::Mutex::new(Vec::new())))
}
fn unlimited() -> super::HeldInputLimits {
    super::HeldInputLimits {
        per_exec: usize::MAX,
        daemon: usize::MAX,
        daemon_held: fresh_daemon(),
        daemon_progress: fresh_progress(),
        stall: std::time::Duration::from_millis(300),
        starved: std::time::Duration::from_millis(900),
        unstarted: std::time::Duration::from_secs(5),
        // One byte: the tests above this helper's introduction are about
        // the bounds, not the drain; the drain tests set their own.
        quantum: 1,
        registry: fresh_registry(),
    }
}
fn held_with(
    limits: super::HeldInputLimits,
) -> (std::sync::Arc<super::HeldInput>, super::HeldInputReader) {
    let held = super::HeldInput::new(limits);
    let reader = super::HeldInputReader(std::sync::Arc::clone(&held));
    (held, reader)
}
fn msg_stream() -> (
    tokio::sync::mpsc::UnboundedSender<russh::ChannelMsg>,
    std::pin::Pin<Box<dyn futures::Stream<Item = russh::ChannelMsg> + Send>>,
) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let s = Box::pin(futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|m| (m, rx))
    }));
    (tx, s)
}
fn data(n: usize, fill: u8) -> russh::ChannelMsg {
    russh::ChannelMsg::Data {
        data: vec![fill; n].into(),
    }
}
/// Polls `cond` until it holds or `secs` pass.
async fn until(secs: u64, cond: impl Fn() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    while !cond() {
        if tokio::time::Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    true
}

/// `min task run` from a terminal half-closes stdin before anything
/// else, so a disconnect arrives *after* EOF. The pump must close the
/// held input on EOF (the command sees EOF once it read what is
/// queued) yet keep watching, and still report client loss when the
/// channel then closes.
#[tokio::test]
async fn pump_signals_client_loss_after_stdin_eof() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msgs) = msg_stream();
    let (held, mut stdin_r) = held_with(unlimited());
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    let pump = tokio::spawn(super::pump_channel_input(msgs, held, end_tx));

    msg_tx.send(data(2, b'h')).unwrap();
    msg_tx.send(russh::ChannelMsg::Eof).unwrap();
    let mut got = Vec::new();
    timeout(Duration::from_secs(10), stdin_r.read_to_end(&mut got))
        .await
        .expect("stdin EOF must close the command's stdin")
        .unwrap();
    assert_eq!(got, b"hh");
    assert!(end_rx.borrow().is_none(), "stdin EOF is not a disconnect");
    assert!(!pump.is_finished(), "the pump must outlive stdin EOF");

    msg_tx.send(russh::ChannelMsg::Close).unwrap();
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .expect("a close after EOF must still signal client loss")
        .unwrap();
    assert_eq!(*end_rx.borrow(), Some(super::ExecEnd::ClientClosed));
}

/// The deadlock's shape (gominimal/inbox#1089): the command reads
/// nothing, and the channel must still be taken as it arrives, because
/// a pump waiting on the command parks russh's session loop and with it
/// the command's own output. A 1-slot message channel proves each
/// message was taken before the next was offered; what was held is then
/// read in order and complete, and nothing was ended.
#[tokio::test]
async fn pump_takes_the_channel_while_the_command_reads_nothing() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msg_rx) = tokio::sync::mpsc::channel(1);
    let msgs = Box::pin(futures::stream::unfold(msg_rx, |mut rx| async move {
        rx.recv().await.map(|m| (m, rx))
    }));
    let (held, mut stdin_r) = held_with(unlimited());
    let (end_tx, end_rx) = tokio::sync::watch::channel(None);
    let _pump = tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));

    for i in 0..64u8 {
        timeout(Duration::from_secs(10), msg_tx.send(data(64, i)))
            .await
            .expect("the pump must take the channel while the command reads nothing")
            .unwrap();
    }
    msg_tx.send(russh::ChannelMsg::Eof).await.unwrap();
    assert!(
        until(5, || held.held_bytes() == 64 * 64).await,
        "all of it is held, charged"
    );
    assert!(end_rx.borrow().is_none());

    let mut got = Vec::new();
    timeout(Duration::from_secs(10), stdin_r.read_to_end(&mut got))
        .await
        .expect("what was held reaches the command, then EOF")
        .unwrap();
    let want: Vec<u8> = (0..64u8).flat_map(|i| [i; 64]).collect();
    assert_eq!(got, want, "in order and complete");
    assert_eq!(held.held_bytes(), 0, "read bytes are released");
}

/// Past the exec's cap a running command that reads nothing for the
/// stall ends rather than holding more: the end reason names the bound,
/// the queue is cleared and released at once (not when the exec
/// finishes), and the command's stdin reads EOF. The pump does not let go
/// of the channel at the bound: a client lost after it is still seen.
#[tokio::test]
async fn pump_ends_the_exec_when_the_held_input_passes_the_cap() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msgs) = msg_stream();
    let limits = super::HeldInputLimits {
        per_exec: 200,
        ..unlimited()
    };
    let (held, mut stdin_r) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    let pump = tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));

    held.command_started();
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap();
    }
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .expect("the third 100 bytes pass the 200-byte cap and nothing reads")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
    assert_eq!(held.held_bytes(), 0, "cleared and released on overflow");
    assert_eq!(
        limits
            .daemon_held
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    let mut got = Vec::new();
    timeout(Duration::from_secs(10), stdin_r.read_to_end(&mut got))
        .await
        .expect("the command's stdin reads EOF")
        .unwrap();
    assert!(
        got.is_empty(),
        "nothing is fed after the clear: {}",
        got.len()
    );

    // The pump goes on watching the channel: data after the bound is
    // dropped uncharged, and a close is still seen as the client's loss.
    msg_tx.send(data(100, 7)).unwrap();
    msg_tx.send(russh::ChannelMsg::Close).unwrap();
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .expect("a close after the bound must still signal client loss")
        .unwrap();
    assert_eq!(*end_rx.borrow(), Some(super::ExecEnd::ClientClosed));
    timeout(Duration::from_secs(10), pump)
        .await
        .expect("the pump returns once the client is lost")
        .unwrap();
    assert_eq!(held.held_bytes(), 0, "nothing after the bound is charged");
}

/// Before the command starts a bound is a wait, not an end: the pump
/// holds what fits and takes nothing more until the command is up and
/// reads (on the lab a 300 MB push reached the cap before the box had
/// spawned the command, 789z). Once it runs, the next bound with nothing
/// read for the stall ends the exec.
#[tokio::test]
async fn before_the_command_starts_a_bound_waits_and_a_stalled_command_ends() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msgs) = msg_stream();
    let limits = super::HeldInputLimits {
        per_exec: 200,
        ..unlimited()
    };
    let (held, mut stdin_r) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    let _pump = tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));

    // The third chunk would cross the cap: the pump waits, holding two.
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap();
    }
    tokio::time::sleep(limits.stall * 3).await;
    assert!(
        end_rx.borrow().is_none(),
        "nothing ends before the command starts"
    );
    assert_eq!(held.held_bytes(), 200);

    // The command starts and reads one chunk: the waiting chunk is taken.
    held.command_started();
    let mut first = [0u8; 100];
    timeout(Duration::from_secs(10), stdin_r.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    assert!(
        until(5, || held.held_bytes() == 200).await,
        "the chunk the pump held back is charged once there is room"
    );
    assert!(end_rx.borrow().is_none());

    // One more with nothing read: the stall ends the exec.
    msg_tx.send(data(100, 7)).unwrap();
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .expect("a running command that reads nothing at the bound is ended")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
    assert_eq!(held.held_bytes(), 0, "cleared and released on the end");
}

/// Before the command starts a bound is a wait, but not one without an
/// end: a command whose spawn never returns would otherwise keep the
/// connection parked, and its input held, for good. Past `unstarted` the
/// held input is released, the pump returns (letting go of the
/// channel), and the exec's end names the unstarted command.
#[tokio::test]
async fn a_command_that_never_starts_ends_the_wait_at_a_bound() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msgs) = msg_stream();
    let limits = super::HeldInputLimits {
        per_exec: 200,
        unstarted: Duration::from_millis(400),
        ..unlimited()
    };
    let (held, _stdin_r) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    let pump = tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));

    // The third chunk would cross the cap, and the command never starts.
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap();
    }
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .expect("a wait at a bound for a command that never starts ends")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldUnstarted(super::HeldBound::Exec))
    );
    assert_eq!(held.held_bytes(), 0, "cleared and released on the end");
    timeout(Duration::from_secs(10), pump)
        .await
        .expect("the pump returns, letting go of the channel")
        .unwrap();
}

/// An exec whose end comes while its command is still starting ends at
/// once, not when the start does, and hands the stream back; the command
/// the start yields later is ended and reaped, never left running.
#[tokio::test]
async fn an_end_while_the_command_is_starting_ends_the_exec_at_once() {
    use futures::StreamExt as _;
    use std::time::Duration;
    use tokio::io::duplex;

    let (process, endpoints) = super::testing::build_mock();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    // The start returns only once released: one still pending.
    let starting = futures::stream::once(async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a dropped release starts the command as a sent one does"
        )]
        let _ = release_rx.await;
    })
    .zip(process)
    .map(|((), p)| p)
    .boxed();
    let (end_tx, end_rx) = tokio::sync::watch::channel(None);
    let (_stdin_w, mut stdin_r) = duplex(64);
    let (w, _client_w) = duplex(1024);
    let (e, _client_e) = duplex(1024);
    let bridged = tokio::spawn(async move {
        let mut w = super::ChannelOut::new(w);
        let mut e = super::ChannelOut::new(e);
        super::bridge_until_end(
            "test",
            starting,
            &mut stdin_r,
            &mut w,
            &mut e,
            end_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    end_tx.send_replace(Some(super::ExecEnd::InputHeldUnstarted(
        super::HeldBound::Exec,
    )));
    let (exit, late) = tokio::time::timeout(Duration::from_secs(5), bridged)
        .await
        .expect("the exec ends while its command is still starting")
        .unwrap();
    assert_eq!(exit, 1);
    let mut late = late.expect("the pending start is handed back");
    assert!(!endpoints.ctrl.was_killed());

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), super::reap_late_start(&mut late))
        .await
        .expect("the late start is reaped");
    assert!(
        endpoints.ctrl.was_killed(),
        "the command that started after its exec ended is killed"
    );
}

/// An exec holding nothing at the daemon bound waits for the others, but
/// not past `starved`: when the budget stays full of a holder that *is*
/// draining (it reads a quantum per window while its client keeps it
/// topped up: a busy daemon, not a hoarder), the waiting exec ends with the
/// daemon-bound reason instead of parking its connection for good. The
/// holder is untouched: it is doing nothing wrong.
#[tokio::test]
async fn an_exec_starved_at_the_daemon_bound_ends_after_the_ceiling() {
    use std::time::Duration;
    use tokio::time::timeout;

    let daemon_held = fresh_daemon();
    let limits = super::HeldInputLimits {
        per_exec: usize::MAX,
        daemon: 300,
        daemon_held,
        daemon_progress: fresh_progress(),
        stall: Duration::from_millis(300),
        starved: Duration::from_millis(1500),
        unstarted: Duration::from_secs(5),
        quantum: 50,
        registry: fresh_registry(),
    };
    let mut pumps = Vec::new();
    for _ in 0..2 {
        let (msg_tx, msgs) = msg_stream();
        let (held, stdin_r) = held_with(limits);
        let (end_tx, end_rx) = tokio::sync::watch::channel(None);
        tokio::spawn(super::pump_channel_input(
            msgs,
            std::sync::Arc::clone(&held),
            end_tx,
        ));
        pumps.push((msg_tx, stdin_r, end_rx, held));
    }
    for p in &pumps {
        p.3.command_started();
    }
    // 250 held, so the holder's reads never make room for the waiter's
    // 150: the budget stays full.
    pumps[0].0.send(data(250, 1)).unwrap();
    assert!(
        until(5, || daemon_held.load(std::sync::atomic::Ordering::Acquire)
            == 250)
        .await
    );
    // The holder drains 60 bytes every 100 ms (a quantum and more per
    // window) and its client sends 60 more each time: the budget stays
    // full of input that is being read.
    let (holder_tx, mut holder_stdin) = (
        pumps[0].0.clone(),
        std::mem::replace(&mut pumps[0].1, {
            let (_, r) = held_with(limits);
            r
        }),
    );
    let churn = tokio::spawn(async move {
        let mut buf = [0u8; 60];
        loop {
            let _ = holder_stdin.read_exact(&mut buf).await;
            holder_tx.send(data(60, 1)).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    pumps[1].0.send(data(150, 1)).unwrap(); // starved: the budget is the first's
    tokio::time::sleep(limits.stall * 3).await;
    assert!(
        pumps[1].2.borrow().is_none(),
        "past the stall, but inside the ceiling: still waiting"
    );
    timeout(Duration::from_secs(10), pumps[1].2.changed())
        .await
        .expect("a starved exec is ended at the ceiling")
        .unwrap();
    assert_eq!(
        *pumps[1].2.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Daemon))
    );
    churn.abort();
    assert!(
        pumps[0].2.borrow().is_none(),
        "a draining holder is untouched"
    );
    assert!(
        pumps[0].3.held_bytes() >= 190,
        "it still holds what it was reading"
    );
}

/// #2238: a command at its cap that reads one byte per window is not
/// reading; the window restarts on a quantum, so it is ended within one
/// window like a command that reads nothing.
#[tokio::test]
async fn a_trickle_reader_at_its_cap_is_ended_within_a_window() {
    use std::time::Duration;
    use tokio::time::timeout;

    let limits = super::HeldInputLimits {
        per_exec: 200,
        quantum: 50,
        stall: Duration::from_millis(300),
        ..unlimited()
    };
    let (msg_tx, msgs) = msg_stream();
    let (held, mut stdin_r) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));
    held.command_started();
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap(); // the third waits at the cap
    }
    let trickle = tokio::spawn(async move {
        let mut byte = [0u8; 1];
        loop {
            let _ = stdin_r.read(&mut byte).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let ended = timeout(Duration::from_secs(5), end_rx.changed()).await;
    trickle.abort();
    ended
        .expect("a trickle reader is ended within a window")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
}

/// #2238's trickle again, in small chunks: a client that feeds one byte per
/// channel message while the command reads one byte per window gets each
/// chunk in after one read. The wait at the bound must span chunks, or the
/// exec at its cap is never ended.
#[tokio::test]
async fn a_trickle_reader_fed_one_byte_chunks_is_still_ended() {
    use std::time::Duration;
    use tokio::time::timeout;

    let limits = super::HeldInputLimits {
        per_exec: 200,
        quantum: 50,
        stall: Duration::from_millis(300),
        ..unlimited()
    };
    let (msg_tx, msgs) = msg_stream();
    let (held, mut stdin_r) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));
    held.command_started();
    for _ in 0..200 {
        msg_tx.send(data(1, 7)).unwrap(); // to the cap, one byte at a time
    }
    // The client is ahead of the command: one-byte chunks already wait
    // behind the cap, so each read lets one in and the next is refused at
    // once. A feeder on the reader's own period raced it instead, and only
    // queued chunks when it happened to run ahead, so the window filled
    // late or not at all (a timeout about one run in twelve on `main`).
    // A hundred chunks outlast the 5 s timeout at one read per 50 ms.
    for _ in 0..100 {
        msg_tx.send(data(1, 7)).unwrap();
    }
    let trickle = tokio::spawn(async move {
        let mut byte = [0u8; 1];
        loop {
            let _ = stdin_r.read(&mut byte).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let ended = timeout(Duration::from_secs(5), end_rx.changed()).await;
    trickle.abort();
    ended
        .expect("a trickle reader fed in one-byte chunks is ended within a window")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
}

/// The other side of the quantum: a command at its cap that reads a
/// quantum or more per window is reading, and is never ended; it works
/// through everything held.
#[tokio::test]
async fn a_reader_draining_a_quantum_per_window_is_never_ended() {
    use std::time::Duration;

    let limits = super::HeldInputLimits {
        per_exec: 200,
        quantum: 50,
        stall: Duration::from_millis(300),
        ..unlimited()
    };
    let (msg_tx, msgs) = msg_stream();
    let (held, mut stdin_r) = held_with(limits);
    let (end_tx, end_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));
    held.command_started();
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap();
    }
    let mut got = 0usize;
    let mut buf = [0u8; 25];
    while got < 300 {
        got += stdin_r.read(&mut buf).await.unwrap(); // 25 bytes per 100 ms: 75 a window
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        end_rx.borrow().is_none(),
        "a reader draining a quantum per window is never ended"
    );
    assert_eq!(held.held_bytes(), 0);
}

/// A holder whose command has not started is under its own `unstarted`
/// grace and is never another exec's victim: the starved exec waits its
/// ceiling out and ends itself, as before.
#[tokio::test]
async fn an_unstarted_holder_is_not_a_victim() {
    use std::time::Duration;
    use tokio::time::timeout;

    let daemon_held = fresh_daemon();
    let limits = super::HeldInputLimits {
        per_exec: usize::MAX,
        daemon: 300,
        daemon_held,
        daemon_progress: fresh_progress(),
        stall: Duration::from_millis(300),
        starved: Duration::from_millis(600),
        unstarted: Duration::from_secs(30),
        quantum: 50,
        registry: fresh_registry(),
    };
    let mut pumps = Vec::new();
    for _ in 0..2 {
        let (msg_tx, msgs) = msg_stream();
        let (held, stdin_r) = held_with(limits);
        let (end_tx, end_rx) = tokio::sync::watch::channel(None);
        tokio::spawn(super::pump_channel_input(
            msgs,
            std::sync::Arc::clone(&held),
            end_tx,
        ));
        pumps.push((msg_tx, stdin_r, end_rx, held));
    }
    // Only the waiter's command runs; the holder's is still starting.
    pumps[1].3.command_started();
    pumps[0].0.send(data(200, 1)).unwrap();
    assert!(
        until(5, || daemon_held.load(std::sync::atomic::Ordering::Acquire)
            == 200)
        .await
    );
    pumps[1].0.send(data(150, 1)).unwrap(); // starved by an unstarted holder
    timeout(Duration::from_secs(10), pumps[1].2.changed())
        .await
        .expect("the starved exec ends itself at the ceiling")
        .unwrap();
    assert_eq!(
        *pumps[1].2.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Daemon))
    );
    assert!(
        pumps[0].2.borrow().is_none(),
        "the unstarted holder is untouched"
    );
    assert_eq!(pumps[0].3.held_bytes(), 200);
}

/// #2238's daemon half: the exec that would cross the daemon's budget
/// while holding nothing is not the one at fault. After its wait, the
/// largest holder that read none of what it owed over the window is the
/// one ended, and the waiting exec gets its input.
#[tokio::test]
async fn a_starved_exec_ends_the_holder_that_is_not_draining() {
    use std::time::Duration;
    use tokio::time::timeout;

    let daemon_held = fresh_daemon();
    let limits = super::HeldInputLimits {
        per_exec: usize::MAX,
        daemon: 300,
        daemon_held,
        daemon_progress: fresh_progress(),
        stall: Duration::from_millis(300),
        starved: Duration::from_millis(600),
        unstarted: Duration::from_secs(5),
        quantum: 50,
        registry: fresh_registry(),
    };
    let mut pumps = Vec::new();
    for _ in 0..2 {
        let (msg_tx, msgs) = msg_stream();
        let (held, stdin_r) = held_with(limits); // nobody reads
        let (end_tx, end_rx) = tokio::sync::watch::channel(None);
        tokio::spawn(super::pump_channel_input(
            msgs,
            std::sync::Arc::clone(&held),
            end_tx,
        ));
        pumps.push((msg_tx, stdin_r, end_rx, held));
    }
    for p in &pumps {
        p.3.command_started();
    }
    pumps[0].0.send(data(200, 1)).unwrap();
    assert!(
        until(5, || daemon_held.load(std::sync::atomic::Ordering::Acquire)
            == 200)
        .await
    );
    pumps[1].0.send(data(150, 1)).unwrap(); // starved: the budget is the first's
    timeout(Duration::from_secs(10), pumps[0].2.changed())
        .await
        .expect("the holder that is not draining is the one ended")
        .unwrap();
    assert_eq!(
        *pumps[0].2.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Daemon))
    );
    assert!(
        until(5, || pumps[1].3.held_bytes() == 150).await,
        "the waiting exec gets its input once the holder is ended"
    );
    assert!(
        pumps[1].2.borrow().is_none(),
        "the waiting exec is not ended"
    );
    assert_eq!(daemon_held.load(std::sync::atomic::Ordering::Acquire), 150);
}

/// A starved wait ends its victim at the daemon bound, but never over the
/// victim's own loss: the victim's pump can send `ClientLost` after the wait
/// chose it, and a bound written over that loss would hide it from the
/// victim's parked output write, which would then wait on a client that is
/// gone. Here the loss lands first and the write is polled only after both
/// sends, as a write polled late would be; it must still see the loss. The
/// control: an exec with no end is ended at the bound, and the bound does not
/// give up a write the client may still take.
#[tokio::test(start_paused = true)]
async fn the_daemon_bound_never_replaces_a_victims_lost_client() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (end_tx, end) = tokio::sync::watch::channel(None);
    end_tx.send_replace(Some(super::ExecEnd::ClientLost));
    assert!(
        !super::end_at_the_daemon_bound(&end_tx),
        "an end already set is kept"
    );
    assert_eq!(*end.borrow(), Some(super::ExecEnd::ClientLost));
    // One byte of room, and a client that reads nothing: the write waits.
    let (inner, _client) = duplex(1);
    let mut channel = super::ChannelOut::new(inner);
    let relayed = timeout(
        Duration::from_secs(10),
        super::write_unless_lost(&mut channel, b"output", &end),
    )
    .await
    .expect("a write to a client lost before the bound is given up");
    assert!(matches!(relayed, super::Relayed::Lost), "{relayed:?}");

    let (end_tx, end) = tokio::sync::watch::channel(None);
    assert!(
        super::end_at_the_daemon_bound(&end_tx),
        "an exec with no end is ended"
    );
    assert_eq!(
        *end.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Daemon))
    );
    let (inner, _client) = duplex(1);
    let mut channel = super::ChannelOut::new(inner);
    timeout(
        Duration::from_secs(3600),
        super::write_unless_lost(&mut channel, b"output", &end),
    )
    .await
    .expect_err("the bound does not give up a write the client may still take");
}

/// The per-exec stall counts this exec's own reads only. Another exec
/// releasing input all the while (which wakes every pump waiting at the
/// daemon bound) must not restart it: a command that reads nothing at
/// its own cap is ended within the stall regardless.
#[tokio::test]
async fn another_execs_releases_do_not_extend_a_stall() {
    use std::time::Duration;
    use tokio::time::timeout;

    let limits = super::HeldInputLimits {
        per_exec: 200,
        stall: Duration::from_millis(500),
        ..unlimited()
    };
    let (msg_tx, msgs) = msg_stream();
    let (stalled, _never_read) = held_with(limits);
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&stalled),
        end_tx,
    ));
    stalled.command_started();
    for _ in 0..3 {
        msg_tx.send(data(100, 7)).unwrap(); // the third waits at the cap
    }
    // Another exec on the same daemon releases every 50 ms.
    let (busy, _busy_reader) = held_with(limits);
    let churn = tokio::spawn(async move {
        loop {
            busy.push(&[0u8; 10])
                .expect("the churning exec has no bound");
            busy.clear();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let ended = timeout(Duration::from_secs(5), end_rx.changed()).await;
    churn.abort();
    ended
        .expect("the stall ends the exec though other execs keep releasing")
        .unwrap();
    assert_eq!(
        *end_rx.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Exec))
    );
}

/// Two execs share the daemon's budget. The one that would cross it
/// while holding nothing of its own is not the one hoarding: it waits,
/// and goes on the moment the other releases (ended, here), while the
/// other keeps what it holds untouched.
#[tokio::test]
async fn the_daemon_budget_makes_an_exec_holding_nothing_wait_for_the_others() {
    use std::time::Duration;
    use tokio::time::timeout;

    let daemon_held = fresh_daemon();
    let limits = super::HeldInputLimits {
        per_exec: usize::MAX,
        daemon: 300,
        daemon_held,
        daemon_progress: fresh_progress(),
        stall: Duration::from_millis(300),
        // longer than this test's waits: it is about the wait, not its end
        starved: Duration::from_secs(60),
        unstarted: Duration::from_secs(5),
        quantum: 1,
        registry: fresh_registry(),
    };
    let mut pumps = Vec::new();
    for _ in 0..2 {
        let (msg_tx, msgs) = msg_stream();
        let (held, stdin_r) = held_with(limits); // nobody reads: everything stays held
        let (end_tx, end_rx) = tokio::sync::watch::channel(None);
        tokio::spawn(super::pump_channel_input(
            msgs,
            std::sync::Arc::clone(&held),
            end_tx,
        ));
        pumps.push((msg_tx, stdin_r, end_rx, held));
    }
    for p in &pumps {
        p.3.command_started();
    }
    pumps[0].0.send(data(200, 1)).unwrap();
    assert!(
        until(5, || daemon_held.load(std::sync::atomic::Ordering::Acquire)
            == 200)
        .await
    );
    pumps[1].0.send(data(150, 1)).unwrap(); // 350 > 300: the budget is full of the first's input
    tokio::time::sleep(limits.stall * 3).await;
    assert!(
        pumps[1].2.borrow().is_none(),
        "an exec holding nothing is not ended at the daemon bound"
    );
    assert_eq!(pumps[1].3.held_bytes(), 0);
    assert!(pumps[0].2.borrow().is_none(), "the first exec is untouched");
    // The first exec's input goes (its client is gone): the second's
    // waiting chunk is taken on that release.
    pumps[0].3.clear();
    assert!(
        until(5, || pumps[1].3.held_bytes() == 150).await,
        "the other exec's release woke this pump"
    );
    assert_eq!(daemon_held.load(std::sync::atomic::Ordering::Acquire), 150);
    assert!(pumps[1].2.borrow().is_none());
    // And an exec that does hold input at the daemon bound is the one
    // that ends, as before.
    pumps[1].0.send(data(200, 1)).unwrap(); // 350 > 300 again, this time holding 150 of its own
    timeout(Duration::from_secs(10), pumps[1].2.changed())
        .await
        .expect("the hoarding exec is ended")
        .unwrap();
    assert_eq!(
        *pumps[1].2.borrow(),
        Some(super::ExecEnd::InputHeldOver(super::HeldBound::Daemon))
    );
    assert!(
        until(5, || daemon_held.load(std::sync::atomic::Ordering::Acquire)
            == 0)
        .await
    );
}

/// A push that races the reader's drop (the pump is aborted, not
/// awaited, in the real exec) is not charged: `clear` discards, and what
/// an exec still counts leaves the daemon's total when it is dropped.
#[tokio::test]
async fn nothing_stays_charged_after_the_reader_is_gone() {
    let limits = unlimited();
    let (held, stdin_r) = held_with(limits);
    held.push(&[b'x'; 100]).unwrap();
    assert_eq!(
        limits
            .daemon_held
            .load(std::sync::atomic::Ordering::Acquire),
        100
    );
    drop(stdin_r); // clears and discards
    assert_eq!(held.held_bytes(), 0);
    held.push(&[b'y'; 100]).unwrap(); // the late push
    assert_eq!(
        held.held_bytes(),
        0,
        "a push after the reader is gone is not charged"
    );
    assert_eq!(
        limits
            .daemon_held
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    // The safety net: a count that somehow survives leaves with the exec.
    held.held.store(7, std::sync::atomic::Ordering::Release);
    limits
        .daemon_held
        .store(7, std::sync::atomic::Ordering::Release);
    drop(held);
    assert_eq!(
        limits
            .daemon_held
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
}

/// A client that goes releases what it had held at once, not when its
/// command has finally been ended.
#[tokio::test]
async fn client_loss_releases_the_held_input_at_once() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msgs) = msg_stream();
    let (held, _stdin_r) = held_with(unlimited());
    let (end_tx, mut end_rx) = tokio::sync::watch::channel(None);
    let _pump = tokio::spawn(super::pump_channel_input(
        msgs,
        std::sync::Arc::clone(&held),
        end_tx,
    ));
    msg_tx.send(data(1000, 3)).unwrap();
    assert!(until(5, || held.held_bytes() == 1000).await);
    msg_tx.send(russh::ChannelMsg::Close).unwrap();
    timeout(Duration::from_secs(10), end_rx.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*end_rx.borrow(), Some(super::ExecEnd::ClientClosed));
    assert_eq!(
        held.held_bytes(),
        0,
        "released with the client, before the command is ended"
    );
}

/// A single program that closes its stdin and runs on is not charged
/// for input it never reads: once the bridge finds the pipe closed the
/// rest is dropped on arrival, uncharged, however fast it comes, and
/// the command is not ended.
#[tokio::test]
async fn a_command_that_closed_its_stdin_is_not_charged_for_unread_input() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader,
            stdout_writer: _stdout_writer,
            stderr_writer: _stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // The command closes its stdin at once and keeps running.
    drop(stdin_reader);

    let limits = super::HeldInputLimits {
        per_exec: 100 * 1024,
        ..unlimited()
    };
    let (held, mut stdin_r) = held_with(limits);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);
    let (_end_tx, end_rx) = tokio::sync::watch::channel(None);

    let bridge_task = tokio::spawn(async move {
        bridge(
            "test",
            process,
            &mut stdin_r,
            &mut bridge_stdout,
            &mut bridge_stderr,
            end_rx,
            super::UnreadStdin::Discard,
        )
        .await
    });

    // The first chunk is what the bridge offers the command and finds
    // the pipe closed on.
    held.push(&[b'x'; 4096]).expect("under the cap");
    assert!(
        until(5, || held.discarding()).await,
        "the bridge finds the command's stdin closed and stops holding"
    );
    // Three times the cap at once, with no yield between pushes: on the
    // lab a 300 MB push outran the bridge's reads and tripped the cap.
    // Nothing reaches the queue and nothing is charged.
    for _ in 0..75 {
        held.push(&[b'x'; 4096])
            .expect("never refused once the command closed its stdin");
    }
    assert_eq!(held.held_bytes(), 0, "dropped input is never charged");
    assert!(!bridge_task.is_finished(), "the command runs on");

    ctrl.signal_exit(0).await;
    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit, 0);
}

/// The channel's sender dropping (the connection died without a
/// `Close`) ends the message stream; that is a disconnect too.
#[tokio::test]
async fn pump_signals_client_loss_when_channel_sender_drops() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (msg_tx, msg_rx) = tokio::sync::mpsc::unbounded_channel::<russh::ChannelMsg>();
    let msgs = Box::pin(futures::stream::unfold(msg_rx, |mut rx| async move {
        rx.recv().await.map(|m| (m, rx))
    }));
    let (held, _stdin_r) = held_with(unlimited());
    let (lost_tx, mut lost_rx) = tokio::sync::watch::channel(None);
    let pump = tokio::spawn(super::pump_channel_input(msgs, held, lost_tx));

    drop(msg_tx);
    timeout(Duration::from_secs(10), lost_rx.changed())
        .await
        .expect("a dropped channel must signal client loss")
        .unwrap();
    assert_eq!(*lost_rx.borrow(), Some(super::ExecEnd::ClientLost));
    pump.await.unwrap();
}

/// A client that closed its channel left on purpose, and the command
/// ending with it is the contract: info. A connection that ended with no
/// close, and an input bound that ran out, are warnings.
#[test]
fn a_closed_channel_ends_the_exec_at_info_and_a_lost_one_warns() {
    use super::{ExecEnd, HeldBound};
    assert_eq!(ExecEnd::ClientClosed.log_level(), tracing::Level::INFO);
    assert_eq!(ExecEnd::ClientLost.log_level(), tracing::Level::WARN);
    for bound in [HeldBound::Exec, HeldBound::Daemon] {
        assert_eq!(
            ExecEnd::InputHeldOver(bound).log_level(),
            tracing::Level::WARN
        );
        assert_eq!(
            ExecEnd::InputHeldUnstarted(bound).log_level(),
            tracing::Level::WARN
        );
    }
}

/// A grandchild that inherited the child's stdout keeps the pipe
/// open past the child's own exit — `sh -c 'sleep 20 & echo
/// STARTED'`. The bridge must return on the *child's* exit, relay
/// what the child wrote before exiting, and keep reading the orphan's
/// pipe rather than dropping it (gominimal/inbox#566).
///
/// Every other test here drops the stdout writer *before* signalling
/// exit, which is why none of them caught this: holding it is the
/// whole point.
#[tokio::test]
async fn bridge_returns_on_child_exit_with_stdout_still_held_open() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (
        process,
        MockEndpoints {
            stdin_reader: _stdin_reader,
            mut stdout_writer,
            stderr_writer,
            ctrl,
        },
    ) = build_mock();
    // Only stdout models the inherited fd; stderr EOFs as usual.
    drop(stderr_writer);

    // SSH stdin closed: bridge sees EOF immediately.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (mut client_stdout, mut bridge_stdout) = duplex(1024 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            process,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    // What the child printed before exiting, then the exit — with
    // the writer still held, standing in for the backgrounded
    // grandchild's copy of the fd.
    stdout_writer.write_all(b"STARTED\n").await.unwrap();
    ctrl.signal_exit(0).await;

    let exit = timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("bridge must return on child exit, not wait out the orphan")
        .unwrap();
    assert_eq!(exit, 0);
    assert!(!ctrl.was_killed());

    // The orphan lives on. Its next write must not hit a closed read
    // end — that is EPIPE, and SIGPIPE kills a real process — and
    // more than a pipeful must still move, proving something is
    // actually draining rather than merely holding the fd.
    let orphan_output = vec![b'x'; 256 * 1024];
    timeout(
        Duration::from_secs(10),
        stdout_writer.write_all(&orphan_output),
    )
    .await
    .expect("the daemon must keep draining the orphan's pipe, not stall on a full one")
    .expect("dropping the read end would break the orphan's pipe (EPIPE/SIGPIPE)");

    // Pre-exit output is still relayed in full; post-exit output is
    // discarded, so the client sees exactly the former.
    drop(stdout_writer);
    let mut out = Vec::new();
    client_stdout.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"STARTED\n");
}

/// A two-process sequence: the first child exits non-zero, so the
/// bridge must stop and report that code without ever pulling the
/// second process from the iter. If it tried to drive process 2,
/// `bridge_task.await` would hang (proc 2's ctrl is never signalled)
/// and the test would time out.
#[tokio::test]
async fn bridge_stops_sequence_on_first_non_zero_exit() {
    let (iter, mut endpoints) = build_mock_seq(2);
    let second = endpoints.pop().unwrap();
    let MockEndpoints {
        stdin_reader: _stdin_reader,
        stdout_writer: mut first_stdout,
        stderr_writer: mut first_stderr,
        ctrl: first_ctrl,
    } = endpoints.pop().unwrap();

    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            iter,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    // Drive the first child to exit non-zero. Closing the writers
    // gives the bridge EOF on both child stdout and stderr.
    first_stdout.write_all(b"first").await.unwrap();
    first_stderr.write_all(b"oops").await.unwrap();
    drop(first_stdout);
    drop(first_stderr);
    first_ctrl.signal_exit(5).await;

    let exit = bridge_task.await.unwrap();
    assert_eq!(exit, 5);
    // The second process was never spawned, so its kill flag should
    // still be unset.
    assert!(!second.ctrl.was_killed());
}

/// A disconnect consumed by the first step must still stop the
/// sequence when that child reports exit 0 (it exited just before
/// the kill landed, or ignores kill like `EchoProcess`). The watch
/// transition is already spent, so a second, silent child would
/// never see it: the bridge must not start it. If it did, this test
/// times out, since nothing ever ends the second child.
#[tokio::test]
async fn bridge_stops_sequence_on_client_loss_after_zero_exit() {
    use std::time::Duration;
    use tokio::time::timeout;

    let (iter, mut endpoints) = build_mock_seq(2);
    // Silent and never exiting: stdio held open, ctrl never signalled.
    let second = endpoints.pop().unwrap();
    let MockEndpoints {
        stdin_reader: _stdin_reader,
        stdout_writer: first_stdout,
        stderr_writer: first_stderr,
        ctrl: first_ctrl,
    } = endpoints.pop().unwrap();
    drop(first_stdout);
    drop(first_stderr);
    first_ctrl.signal_exit(0).await;

    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (_unused_stdout_peer, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    // The client is gone and the transition is already observed, as
    // the first step's `changed()` branch would have left it.
    let (client_lost_tx, mut client_lost_rx) = tokio::sync::watch::channel(None);
    client_lost_tx
        .send(Some(super::ExecEnd::ClientLost))
        .unwrap();
    client_lost_rx.borrow_and_update();

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            iter,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost_rx,
            super::UnreadStdin::Keep,
        )
        .await
    });

    timeout(Duration::from_secs(10), bridge_task)
        .await
        .expect("a lost client must end the sequence, not start the next child")
        .unwrap();
    assert!(
        !second.ctrl.was_killed(),
        "the second child must never be started"
    );
    drop(client_lost_tx);
}

/// A two-process sequence where both children exit cleanly: the
/// bridge runs them back-to-back, concatenates their stdout to the
/// SSH channel, and returns the second's exit code.
#[tokio::test]
async fn bridge_runs_sequence_to_completion_and_concatenates_stdout() {
    let (iter, mut endpoints) = build_mock_seq(2);
    let MockEndpoints {
        stdin_reader: _r2,
        stdout_writer: mut second_stdout,
        stderr_writer: second_stderr,
        ctrl: second_ctrl,
    } = endpoints.pop().unwrap();
    let MockEndpoints {
        stdin_reader: _r1,
        stdout_writer: mut first_stdout,
        stderr_writer: first_stderr,
        ctrl: first_ctrl,
    } = endpoints.pop().unwrap();
    drop(first_stderr);
    drop(second_stderr);

    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (mut client_stdout, mut bridge_stdout) = duplex(64 * 1024);
    let (_unused_stderr_peer, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            iter,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    first_stdout.write_all(b"AAA").await.unwrap();
    drop(first_stdout);
    first_ctrl.signal_exit(0).await;

    second_stdout.write_all(b"BBB").await.unwrap();
    drop(second_stdout);
    second_ctrl.signal_exit(0).await;

    let exit = bridge_task.await.unwrap();
    assert_eq!(exit, 0);

    let mut out = Vec::new();
    client_stdout.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"AAABBB");
}

/// An `EchoProcess` drives through the bridge as a zero-cost stand-in
/// for a spawned child: its text (plus a trailing newline, matching
/// `/bin/echo`) reaches the SSH stdout stream, stderr stays empty, and
/// it reports exit 0 — no sandbox involved.
#[tokio::test]
async fn echo_process_writes_text_and_exits_zero() {
    use futures::stream::{self, StreamExt};

    use super::{EchoProcess, TaskProcess};

    let echo = TaskProcess::Echo(EchoProcess::new("MINIMALD_SESSION_OK"));
    let mut echo_stream = stream::iter(vec![Ok(echo)]).boxed();

    // SSH stdin closed: bridge sees EOF immediately.
    let (closed_stdin_w, mut bridge_stdin) = duplex(64);
    drop(closed_stdin_w);
    let (mut client_stdout, mut bridge_stdout) = duplex(64 * 1024);
    let (mut client_stderr, mut bridge_stderr) = duplex(64 * 1024);

    let bridge_task = crate::traced::spawn(async move {
        bridge(
            "test",
            &mut echo_stream,
            &mut bridge_stdin,
            &mut bridge_stdout,
            &mut bridge_stderr,
            client_lost(),
            super::UnreadStdin::Keep,
        )
        .await
    });

    let exit = bridge_task.await.unwrap();
    assert_eq!(exit, 0);

    let mut out = Vec::new();
    client_stdout.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"MINIMALD_SESSION_OK\n");

    let mut err = Vec::new();
    client_stderr.read_to_end(&mut err).await.unwrap();
    assert!(err.is_empty(), "echo should produce no stderr: {err:?}");
}

/// Execs the daemon starts under an id (BOX-149), run against a box record
/// in a temp store. The harness has no box sandbox to join, so `command` is
/// the argv itself, spawned on this host; the box host's join is pinned
/// separately, in `exec_runs_argv_unshelled_in_box_namespaces_and_cgroup`.
#[cfg(target_os = "linux")]
mod managed {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use boxes::events::{BoxEvent, BoxEventType};
    use boxes::store::{BoxObject as _, DiskBoxKey, DiskLoader, Loader as _};
    use minimald_rpc::exec::{ExecId, ExecMode};
    use tokio::io::AsyncReadExt as _;

    use super::super::{
        AttachEnd, ExecBox, ExecEntry, ExecExitReason, ExecFacts, ManagedStart, SESSION_SHELL,
        exec_argv, find_exec, mint_exec_id, read_exec_output, relay_terminal, start_managed_exec,
        start_managed_exec_within, timeout_deadline,
    };

    /// The principal the harness starts every exec as.
    const PRINCIPAL: &str = "exec-tester";

    /// A running box's record in a temp store, and the [`ExecBox`] an exec
    /// in it gets.
    struct DiskExecBox {
        _tmp: tempfile::TempDir,
        loader: DiskLoader,
        key: DiskBoxKey,
        exec_box: ExecBox,
    }

    fn box_on_disk() -> DiskExecBox {
        let tmp = tempfile::tempdir().unwrap();
        let mut loader =
            DiskLoader::new(paths::DaemonAbsPath::try_new(tmp.path().to_str().unwrap()).unwrap())
                .unwrap();
        let key = loader
            .create(super::record_with(boxes::NetworkMode::HostNet))
            .unwrap();
        let object = loader.get(&key).unwrap();
        let dir = object
            .events_path()
            .as_utf8_path()
            .parent()
            .unwrap()
            .to_path_buf();
        let exec_box = ExecBox {
            record: object.record().clone(),
            dir,
        };
        DiskExecBox {
            _tmp: tmp,
            loader,
            key,
            exec_box,
        }
    }

    impl DiskExecBox {
        /// Starts `argv` in `mode`, as the daemon starts it in the box.
        fn start(
            &self,
            mode: ExecMode,
            argv: &[&str],
            timeout: Option<Duration>,
            graceful: bool,
        ) -> Arc<ExecEntry> {
            let words: Vec<String> = argv.iter().map(|w| (*w).to_string()).collect();
            let (program, args) = exec_argv(words.clone());
            let mut command = std::process::Command::new(program);
            command.args(args);
            start_managed_exec(
                ManagedStart {
                    id: mint_exec_id(),
                    mode,
                    exec_box: self.exec_box.clone(),
                    timeout,
                    winsize: (24, 80),
                    facts: ExecFacts {
                        principal: PRINCIPAL.to_string(),
                        argv: words,
                    },
                },
                command,
                graceful,
            )
            .expect("the exec starts")
        }

        async fn output(&self, id: &ExecId) -> String {
            let mut bytes = Vec::new();
            read_exec_output(&self.exec_box.dir, id)
                .unwrap()
                .expect("the box keeps the exec's transcript")
                .copy_to(&mut bytes)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        }

        fn events(&self) -> Vec<BoxEvent> {
            self.loader
                .get(&self.key)
                .unwrap()
                .read_events_from(0)
                .unwrap()
                .events
        }

        fn exec_events(&self, id: &ExecId) -> Vec<BoxEvent> {
            self.events()
                .into_iter()
                .filter(|e| e.data.get("exec_id").and_then(|v| v.as_str()) == Some(id.as_str()))
                .collect()
        }
    }

    /// Reads `out` until what it read holds `needle`, for at most 10 s.
    async fn read_until(out: &mut tokio::io::DuplexStream, seen: &mut String, needle: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut buf = [0u8; 4096];
        while !seen.contains(needle) {
            let n = tokio::time::timeout_at(deadline, out.read(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{needle:?} never arrived; read {seen:?}"))
                .unwrap();
            assert_ne!(n, 0, "the attach closed before {needle:?}; read {seen:?}");
            seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }

    /// BOX-149: the argv runs as given. The words reach the box host's
    /// injection unchanged after its `--`, with no shell before them, and
    /// the injection joins the box's namespaces (through the pidfd of its
    /// leader) and its cgroup leaf. Run, the words print as data, nothing
    /// expands them, and the exit code comes back.
    #[tokio::test]
    async fn exec_runs_argv_unshelled_in_box_namespaces_and_cgroup() {
        let words = ["printf", "%s|", "a b", "$HOME", "*", "; echo injected"];
        let (program, args) = exec_argv(words.map(String::from).to_vec());
        assert_eq!(program, words[0]);
        assert_eq!(args, words[1..]);

        // The same join the box host builds for an exec (box_runtime's
        // `command_in_session_env`), against a stand-in box leader.
        let leaf =
            sandbox::config::ClassifierLeaf::new("/sys/fs/cgroup/minimald.slice/boxes/allow/b");
        let shim = tempfile::NamedTempFile::new().unwrap();
        let mut leader = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let built = crate::nsenter::Injection::new(leader.id(), &program, &args)
            .with_shim(shim.path())
            .with_classifier_leaf(leaf.clone())
            .command();
        let _ = leader.kill();
        let _ = leader.wait();
        let argv: Vec<String> = built
            .expect("the injection builds")
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let dashdash = argv.iter().position(|a| a == "--").expect("{argv:?}");
        assert_eq!(argv[dashdash + 1..], words, "{argv:?}");
        assert!(
            !argv.iter().any(|a| a == SESSION_SHELL || a == "-c"),
            "no shell stands before the words: {argv:?}"
        );
        assert!(argv.iter().any(|a| a == "--pidfd"), "{argv:?}");
        let at = argv
            .iter()
            .position(|a| a == "--classifier-leaf")
            .expect("the exec joins the box's cgroup leaf");
        assert_eq!(std::path::Path::new(&argv[at + 1]), leaf.dir());

        let disk = box_on_disk();
        let entry = disk.start(ExecMode::Detached, &words, None, false);
        assert_eq!(entry.wait().await.code, Some(0));
        assert_eq!(disk.output(&entry.id).await, "a b|$HOME|*|; echo injected|");

        let failing = disk.start(ExecMode::Detached, &["sh", "-c", "exit 7"], None, false);
        let exit = failing.wait().await;
        assert_eq!(exit.code, Some(7));
        assert_eq!(exit.status(), 7);
    }

    /// BOX-149: every exec gets a UUIDv7 id, whatever its mode: the id the
    /// daemon mints for each, and the id a tty and a detached exec start
    /// under, which finds the exec in its box and in no other.
    #[tokio::test]
    async fn every_exec_gets_uuidv7_id() {
        let minted: Vec<ExecId> = (0..64).map(|_| mint_exec_id()).collect();
        for id in &minted {
            let uuid = uuid::Uuid::parse_str(id.as_str()).unwrap();
            assert_eq!(uuid.get_version_num(), 7, "{id}");
            assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122, "{id}");
        }
        let unique: std::collections::BTreeSet<_> = minted.iter().collect();
        assert_eq!(unique.len(), minted.len());

        let disk = box_on_disk();
        let box_id = disk.exec_box.record.id;
        for mode in [ExecMode::Tty, ExecMode::Detached] {
            let entry = disk.start(mode, &["true"], None, false);
            let uuid = uuid::Uuid::parse_str(entry.id.as_str()).unwrap();
            assert_eq!(uuid.get_version_num(), 7, "{mode:?}");
            assert_eq!(entry.mode, mode);
            assert!(find_exec(box_id, &entry.id).is_some(), "{mode:?}");
            assert!(find_exec(boxes::SessionId::mint(), &entry.id).is_none());
            entry.wait().await;
            let started = disk.exec_events(&entry.id);
            assert_eq!(started[0].kind, BoxEventType::ExecStarted);
            assert_eq!(started[0].data["mode"], mode.name());
        }
    }

    /// BOX-149: a tty exec gets a terminal and returns at once with its id.
    /// A client attaches by the id, sees the terminal, and goes away while
    /// the exec runs on. A later attach by the same id resumes it: it
    /// replays what the terminal wrote, takes input, and ends with the
    /// exec's exit. The transcript keeps all of it for a read by the id.
    #[tokio::test]
    async fn exec_tty_returns_reattachable_id_and_keeps_transcript() {
        let disk = box_on_disk();
        let entry = disk.start(
            ExecMode::Tty,
            &[
                "sh",
                "-c",
                r#"if [ -t 0 ] && [ -t 1 ]; then echo TTY-YES; fi; read line; echo "got:$line""#,
            ],
            None,
            false,
        );
        let found = find_exec(disk.exec_box.record.id, &entry.id).expect("the id finds the exec");

        // First attach: the client sees the terminal, then goes away.
        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let first = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "TTY-YES").await;
        drop(typed);
        assert_eq!(first.await.unwrap().unwrap(), AttachEnd::ClientGone);
        assert!(
            tokio::time::timeout(Duration::from_millis(300), entry.wait())
                .await
                .is_err(),
            "the exec runs on after its client goes away"
        );

        // Second attach: the replay, then input, then the exit.
        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let second = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "TTY-YES").await;
        typed
            .send(russh::ChannelMsg::Data {
                data: b"hello\n".to_vec().into(),
            })
            .unwrap();
        read_until(&mut client, &mut seen, "got:hello").await;
        match second.await.unwrap().unwrap() {
            AttachEnd::Exited(exit) => assert_eq!(exit.code, Some(0)),
            other => panic!("the attach ends with the exec, got {other:?}"),
        }

        let transcript = disk.output(&entry.id).await;
        assert!(transcript.contains("TTY-YES"), "{transcript:?}");
        assert!(transcript.contains("got:hello"), "{transcript:?}");
        let events = disk.exec_events(&entry.id);
        assert_eq!(events[0].data["pty"], true);
    }

    /// BCLI-068: a box stop takes the box's host before it signals the
    /// box's processes. An attached tty exec that ends after that ends its
    /// attach with 254, whatever status the exec ended with, so the client
    /// reads the box and says it was stopped. A removal does the same. An
    /// exec that ends on its own in a running box gives its own status, and
    /// its records keep that status in every case.
    #[tokio::test]
    async fn box_stop_ends_attached_exec_channel_254() {
        use super::super::{BOX_ENDED_ATTACH_STATUS, ExecExit, attach_terminal};

        // A running box: its actor holds a host. `ending` models the stop
        // (true) or the removal (false) when it ends the exec.
        let running = || {
            let session = crate::box_actor::WeakBoxHandle::answering(Vec::new())
                .upgrade()
                .expect("the stand-in actor lives");
            session.put_host_for_test(crate::box_runtime::HostHandle::answering_attrs());
            session
        };
        let disk = box_on_disk();
        for case in ["own end", "stop", "removal"] {
            let session = running();
            let entry = disk.start(
                ExecMode::Tty,
                &["sh", "-c", "echo READY; read line; exit 7"],
                None,
                false,
            );
            let (typed, msgs) = super::msg_stream();
            let (mut client, mut server) = tokio::io::duplex(1 << 16);
            let attach = tokio::spawn({
                let entry = Arc::clone(&entry);
                let session = session.clone();
                async move { attach_terminal(&entry, &session, msgs, &mut server).await }
            });
            let mut seen = String::new();
            read_until(&mut client, &mut seen, "READY").await;
            match case {
                "stop" => session.take_host_for_test(),
                "removal" => session.start_destroy_for_test(),
                _ => {}
            }
            typed
                .send(russh::ChannelMsg::Data {
                    data: b"bye\n".to_vec().into(),
                })
                .unwrap();
            let status = tokio::time::timeout(Duration::from_secs(10), attach)
                .await
                .expect("the attach ends with the exec")
                .unwrap()
                .unwrap();
            let expected = if case == "own end" {
                7
            } else {
                BOX_ENDED_ATTACH_STATUS
            };
            assert_eq!(status, Some(expected), "{case}");
            assert_eq!(
                entry.wait().await,
                ExecExit {
                    code: Some(7),
                    reason: ExecExitReason::Exited
                },
                "{case}: the exec keeps its own end"
            );
        }
    }

    /// BOX-149: a tty exec whose program never reads its terminal holds no
    /// more of what a client types than the exec's cap. Past the cap the
    /// input is dropped. When the exec ends, what it held leaves the daemon's
    /// count.
    #[tokio::test]
    async fn exec_tty_unread_input_is_held_within_the_cap() {
        const CAP: usize = 64 * 1024;
        let limits = super::super::HeldInputLimits {
            per_exec: CAP,
            ..super::unlimited()
        };
        let daemon_held = limits.daemon_held;
        let disk = box_on_disk();
        let words = ["sh", "-c", "stty raw -echo; echo READY; exec sleep 60"];
        let (program, args) = exec_argv(words.map(String::from).to_vec());
        let mut command = std::process::Command::new(program);
        command.args(args);
        let entry = start_managed_exec_within(
            ManagedStart {
                id: mint_exec_id(),
                mode: ExecMode::Tty,
                exec_box: disk.exec_box.clone(),
                timeout: Some(Duration::from_secs(3)),
                winsize: (24, 80),
                facts: ExecFacts::default(),
            },
            command,
            false,
            limits,
        )
        .expect("the exec starts");

        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let attach = tokio::spawn({
            let entry = Arc::clone(&entry);
            async move { relay_terminal(&entry, msgs, &mut server).await }
        });
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "READY").await;
        // Sixteen times the cap, in chunks of an SSH packet's size.
        let chunk = vec![b'x'; 32 * 1024];
        for _ in 0..16 * CAP / chunk.len() {
            typed
                .send(russh::ChannelMsg::Data {
                    data: chunk.clone().into(),
                })
                .unwrap();
        }
        // The relay takes the messages in order: once it sees the close, it
        // offered every chunk to the terminal.
        typed.send(russh::ChannelMsg::Close).unwrap();
        let end = tokio::time::timeout(Duration::from_secs(10), attach)
            .await
            .expect("the attach takes every chunk, then the close");
        assert_eq!(end.unwrap().unwrap(), AttachEnd::ClientGone);

        let held = entry.held_input();
        assert!(held <= CAP, "the terminal holds {held} bytes, past the cap");
        assert!(
            held >= CAP / 2,
            "the program reads nothing, so the input is held: {held} bytes"
        );
        let counted = daemon_held.load(std::sync::atomic::Ordering::SeqCst);
        assert!(counted <= CAP, "the daemon counts {counted} bytes");

        tokio::time::timeout(Duration::from_secs(20), entry.wait())
            .await
            .expect("the timeout ends the exec");
        assert_eq!(
            daemon_held.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the end releases what the terminal held"
        );
        drop(client);
    }

    /// BOX-149: an exec id belongs to the box it started in. Sent to another
    /// box, each lookup that attach, output and wait make by the id finds
    /// nothing, while the exec runs and after it ended. `min://exec/attach`
    /// and `min://exec/wait` find the exec with `find_exec` under the box the
    /// request came to. `min://exec/output` reads the transcript in that
    /// box's directory, and a wait with no live exec reads that box's events.
    #[tokio::test]
    async fn exec_id_from_one_box_is_refused_in_another() {
        let a = box_on_disk();
        let b = box_on_disk();
        let (a_id, b_id) = (a.exec_box.record.id, b.exec_box.record.id);
        assert_ne!(a_id, b_id);
        let entry = a.start(
            ExecMode::Tty,
            &["sh", "-c", "echo FROM-A; exec sleep 60"],
            Some(Duration::from_secs(2)),
            false,
        );
        let found = find_exec(a_id, &entry.id).expect("box A finds its exec");

        // While it runs: attach and wait find no live exec in box B.
        assert!(find_exec(b_id, &entry.id).is_none(), "attach and wait");
        let (_typed, msgs) = super::msg_stream();
        let (_client, mut server) = tokio::io::duplex(1 << 16);
        let attach = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        assert!(
            read_exec_output(&b.exec_box.dir, &entry.id)
                .unwrap()
                .is_none(),
            "output"
        );
        assert!(
            super::super::stored_exec_exit(&b.exec_box.dir, &entry.id).is_none(),
            "wait"
        );

        tokio::time::timeout(Duration::from_secs(20), entry.wait())
            .await
            .expect("the timeout ends the exec");
        attach.abort();

        // After the end: box B still has no exec, output or exit for the id.
        assert!(find_exec(b_id, &entry.id).is_none(), "attach and wait");
        assert!(
            read_exec_output(&b.exec_box.dir, &entry.id)
                .unwrap()
                .is_none(),
            "output"
        );
        assert!(
            super::super::stored_exec_exit(&b.exec_box.dir, &entry.id).is_none(),
            "wait"
        );
        // Box A has all three.
        assert!(find_exec(a_id, &entry.id).is_some());
        assert!(a.output(&entry.id).await.contains("FROM-A"));
        assert!(super::super::stored_exec_exit(&a.exec_box.dir, &entry.id).is_some());
    }

    /// BOX-149: a timeout too far out for the clock is no deadline. The
    /// exec starts, runs to its end, and nothing panics after the spawn.
    #[tokio::test]
    async fn exec_timeout_past_the_clock_is_no_deadline() {
        for huge in [Duration::from_secs(u64::MAX), Duration::MAX] {
            assert!(timeout_deadline(Some(huge)).is_none(), "{huge:?}");
        }
        assert!(timeout_deadline(None).is_none());
        let soon = timeout_deadline(Some(Duration::from_secs(1))).expect("a deadline");
        assert!(soon > tokio::time::Instant::now());

        let disk = box_on_disk();
        let entry = disk.start(
            ExecMode::Detached,
            &["sh", "-c", "echo done"],
            Some(Duration::from_secs(u64::MAX)),
            false,
        );
        let exit = tokio::time::timeout(Duration::from_secs(10), entry.wait())
            .await
            .expect("the exec ends");
        assert_eq!(exit.code, Some(0));
        assert_eq!(exit.reason, ExecExitReason::Exited);
        assert_eq!(disk.output(&entry.id).await, "done\n");
    }

    /// BOX-149: a detached exec gets a closed stdin at creation and returns
    /// at once with its id. Its stdout and stderr read back by the id, and
    /// a wait by the id returns its exit code, again after it ended.
    #[tokio::test]
    async fn exec_detach_closes_stdin_captures_logs_and_wait_returns_code() {
        let disk = box_on_disk();
        let entry = disk.start(
            ExecMode::Detached,
            &[
                "sh",
                "-c",
                "if read x; then echo STDIN-OPEN; else echo STDIN-CLOSED; fi; echo out; echo err >&2; exit 3",
            ],
            None,
            false,
        );
        let found = find_exec(disk.exec_box.record.id, &entry.id).expect("the id finds the exec");
        let exit = tokio::time::timeout(Duration::from_secs(10), found.wait())
            .await
            .expect("the exec ends");
        assert_eq!(exit.code, Some(3));
        assert_eq!(exit.reason, ExecExitReason::Exited);
        assert_eq!(found.wait().await.code, Some(3), "the exit code is kept");

        let output = disk.output(&entry.id).await;
        assert_eq!(output, "STDIN-CLOSED\nout\nerr\n");

        let events = disk.exec_events(&entry.id);
        let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [BoxEventType::ExecStarted, BoxEventType::ExecExited]);
        assert_eq!(events[1].data["exit_code"], 3);
        assert_eq!(events[1].data["reason"], "exited");
    }

    /// BOX-149: a command that writes past the transcript cap keeps running
    /// to its end. Its transcript is never larger than the cap, and it holds
    /// the newest output: the last line the command wrote.
    #[tokio::test]
    async fn exec_transcript_past_cap_keeps_newest_output_within_cap() {
        let disk = box_on_disk();
        // About 20 MiB of numbered lines, more than twice the cap.
        let entry = disk.start(ExecMode::Detached, &["seq", "1", "3000000"], None, false);
        let exit = tokio::time::timeout(Duration::from_secs(60), entry.wait())
            .await
            .expect("the exec ends");
        assert_eq!(exit.code, Some(0), "the command runs to its end");

        let transcript = boxes::store::exec_transcript_path(&disk.exec_box.dir, entry.id.as_str());
        let len = std::fs::metadata(&transcript).unwrap().len();
        assert!(
            len <= super::super::TRANSCRIPT_CAP,
            "the transcript is {len} bytes, past the cap"
        );
        let output = disk.output(&entry.id).await;
        assert_eq!(
            output.len() as u64,
            len,
            "the read gives the whole transcript"
        );
        assert!(
            output.starts_with("[older output was dropped. Only the newest output is kept.]\n"),
            "the transcript says it dropped output: {:?}",
            &output[..80]
        );
        assert!(
            output.ends_with("\n2999999\n3000000\n"),
            "the newest output is kept"
        );
        assert!(!output.contains("\n1\n"), "the oldest output is dropped");
    }

    /// BOX-149: an exec's own timeout ends the exec as a stop does: SIGTERM,
    /// a wait, then SIGKILL for a command that ignores SIGTERM. Its
    /// `exec_exited` event says `timeout`, and the box is still running:
    /// its record is unchanged and it has no `exited` event.
    #[tokio::test]
    async fn exec_own_timeout_ends_exec_reason_timeout_box_keeps_running() {
        let disk = box_on_disk();
        let timeout = Duration::from_secs(1);
        let begun = Instant::now();
        let entry = disk.start(
            ExecMode::Detached,
            &["sh", "-c", "trap '' TERM; echo started; exec sleep 60"],
            Some(timeout),
            true,
        );
        let exit = tokio::time::timeout(Duration::from_secs(30), entry.wait())
            .await
            .expect("the timeout ends the exec");
        let took = begun.elapsed();
        assert_eq!(exit.reason, ExecExitReason::Timeout);
        assert_eq!(exit.status(), 124, "a timed-out exec exits 124");
        assert!(took >= timeout, "{took:?}");
        // The SIGTERM was ignored, so the SIGKILL after the wait ended it.
        assert!(
            took >= crate::nsenter::SHIM_ESCALATION,
            "the SIGKILL waits out the grace: {took:?}"
        );
        assert!(took < Duration::from_secs(25), "{took:?}");
        assert_eq!(disk.output(&entry.id).await, "started\n");

        let events = disk.exec_events(&entry.id);
        let exited = events
            .iter()
            .find(|e| e.kind == BoxEventType::ExecExited)
            .expect("an exec_exited event");
        assert_eq!(exited.data["reason"], "timeout");

        let record = disk.loader.get(&disk.key).unwrap().record().clone();
        assert_eq!(record.status, boxes::BoxState::Active);
        assert!(
            !disk.events().iter().any(|e| e.kind == BoxEventType::Exited),
            "the box did not end"
        );
    }

    /// BOX-149: a wait on a detached exec that a daemon before a restart
    /// started reads the exit from the box's stored `exec_exited` event.
    #[test]
    fn stored_exec_exit_reads_the_exit_after_a_restart() {
        let disk = box_on_disk();
        let ended = mint_exec_id();
        let timed_out = mint_exec_id();
        let unknown = mint_exec_id();
        let exit_box = disk.exec_box.record.id;
        for (id, code, reason) in [
            (&ended, Some(7), ExecExitReason::Exited),
            (&timed_out, None, ExecExitReason::Timeout),
        ] {
            let facts = ExecFacts::default();
            disk.exec_box.write_event(
                BoxEventType::ExecStarted,
                id,
                ExecMode::Detached,
                &facts,
                None,
            );
            disk.exec_box.write_event(
                BoxEventType::ExecExited,
                id,
                ExecMode::Detached,
                &facts,
                Some(super::super::ExecExit { code, reason }),
            );
            assert!(find_exec(exit_box, id).is_none(), "no live entry holds it");
        }
        let dir = &disk.exec_box.dir;

        let exit = super::super::stored_exec_exit(dir, &ended).expect("the stored exit");
        assert_eq!(exit.code, Some(7));
        assert_eq!(exit.reason, ExecExitReason::Exited);
        assert_eq!(exit.status(), 7);

        let exit = super::super::stored_exec_exit(dir, &timed_out).expect("the stored exit");
        assert_eq!(exit.reason, ExecExitReason::Timeout);
        assert_eq!(exit.status(), 124);

        assert!(super::super::stored_exec_exit(dir, &unknown).is_none());
    }

    /// The refusal for a box that is not running names its state as
    /// `min ls` prints it.
    #[test]
    fn the_not_running_refusal_names_the_state() {
        for (status, word) in [
            (boxes::BoxState::Pending, "pending"),
            (boxes::BoxState::Materializing, "materializing"),
            (boxes::BoxState::Stopped, "stopped"),
            (boxes::BoxState::Exited, "exited"),
        ] {
            assert_eq!(
                super::super::not_running_message("web", status),
                format!("box web is {word}. Only a running box can run a command.\n"),
            );
        }
    }

    /// A command that neither ends nor takes the stop at its timeout.
    struct StuckProcess {
        kills: usize,
    }

    impl super::super::Process for StuckProcess {
        type Stdin = tokio::io::Sink;
        type Stdout = tokio::io::Empty;
        type Stderr = tokio::io::Empty;

        fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
            None
        }

        async fn wait(&mut self) -> std::io::Result<Option<i32>> {
            std::future::pending().await
        }

        fn start_kill(&mut self) -> std::io::Result<()> {
            self.kills += 1;
            Err(std::io::Error::from_raw_os_error(libc::EPERM))
        }
    }

    // BOX-149: an exec that survives its stop still ends, so a wait returns.
    #[tokio::test(start_paused = true)]
    async fn exec_timeout_ends_even_when_the_stop_fails() {
        let mut process = StuckProcess { kills: 0 };
        let (status, reason) =
            super::super::wait_with_timeout(&mut process, Some(std::time::Duration::from_secs(1)))
                .await;
        assert_eq!(reason, ExecExitReason::Timeout);
        assert_eq!(
            status.expect_err("a stuck command gives an error").kind(),
            std::io::ErrorKind::TimedOut
        );
        assert_eq!(process.kills, 2, "the stop, then a last SIGKILL");
    }

    // BOX-149: the exec map does not keep an ended exec of a reaped box.
    #[test]
    fn ended_exec_of_a_reaped_box_is_not_found() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let box_dir = camino::Utf8Path::from_path(tmp.path()).expect("utf-8 temp path");
        let id = mint_exec_id();
        let transcript = boxes::store::exec_transcript_path(box_dir, id.as_str());
        std::fs::create_dir_all(transcript.parent().expect("execs dir")).expect("execs dir");
        let box_id = boxes::SessionId::mint();
        let entry = std::sync::Arc::new(ExecEntry::new(
            id.clone(),
            box_id,
            ExecMode::Detached,
            Vec::new(),
            transcript.clone(),
            None,
        ));
        super::super::register_exec(std::sync::Arc::clone(&entry));
        entry.finish(super::super::ExecExit {
            code: Some(0),
            reason: ExecExitReason::Exited,
        });
        assert!(
            find_exec(box_id, &id).is_some(),
            "the box still has its directory"
        );
        std::fs::remove_dir_all(transcript.parent().expect("execs dir")).expect("reap");
        assert!(find_exec(box_id, &id).is_none(), "the box was reaped");
        // The next exec's registration drops the reaped entry from the map.
        let next = std::sync::Arc::new(ExecEntry::new(
            mint_exec_id(),
            box_id,
            ExecMode::Detached,
            Vec::new(),
            transcript,
            None,
        ));
        super::super::register_exec(next);
        assert_eq!(std::sync::Arc::strong_count(&entry), 1);
    }

    /// Whether process `pid` is gone: no `/proc` entry, or a zombie.
    fn process_gone(pid: u32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit_once(')')
                .is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    /// BOX-150: the client of a PTY exec or a detached exec goes away, and
    /// the exec runs on. It writes to its transcript after the client is
    /// gone, its id still finds it, and a wait by the id gets its exit.
    #[tokio::test]
    async fn pty_or_detached_exec_survives_client_loss() {
        let disk = box_on_disk();
        let box_id = disk.exec_box.record.id;

        // A PTY exec: a client attaches, sees the first line, and goes away.
        let tty = disk.start(
            ExecMode::Tty,
            &["sh", "-c", "echo first; sleep 2; echo later-tty"],
            None,
            false,
        );
        let found = find_exec(box_id, &tty.id).expect("the id finds the exec");
        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let attach = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "first").await;
        drop(typed);
        drop(client);
        assert_eq!(attach.await.unwrap().unwrap(), AttachEnd::ClientGone);

        // A detached exec: its start answered and its client went away.
        let detached = disk.start(
            ExecMode::Detached,
            &["sh", "-c", "sleep 2; echo later-detached"],
            None,
            false,
        );

        for entry in [&tty, &detached] {
            assert!(
                tokio::time::timeout(Duration::from_millis(200), entry.wait())
                    .await
                    .is_err(),
                "{:?}: the exec runs on after its client goes away",
                entry.mode
            );
            assert!(
                find_exec(box_id, &entry.id).is_some(),
                "{:?}: the id still finds the exec",
                entry.mode
            );
        }
        for (entry, later) in [(&tty, "later-tty"), (&detached, "later-detached")] {
            let exit = tokio::time::timeout(Duration::from_secs(10), entry.wait())
                .await
                .expect("the exec ends by itself");
            assert_eq!(exit.code, Some(0), "{:?}", entry.mode);
            assert_eq!(exit.reason, ExecExitReason::Exited, "{:?}", entry.mode);
            let output = disk.output(&entry.id).await;
            assert!(output.contains(later), "{:?}: {output:?}", entry.mode);
        }
    }

    /// BOX-150: the pump of a detached exec stops at the drain after the
    /// exec ends. A descendant that keeps the pipe open and writes later
    /// does not hold the pump, its descriptor and its transcript file.
    #[tokio::test]
    async fn pty_or_detached_exec_survives_client_loss_pump_ends_at_drain() {
        let disk = box_on_disk();
        let entry = disk.start(
            ExecMode::Detached,
            &["sh", "-c", "(sleep 3; echo late) & echo early"],
            None,
            false,
        );
        let exit = tokio::time::timeout(Duration::from_secs(10), entry.wait())
            .await
            .expect("the exec ends");
        assert_eq!(exit.code, Some(0));
        tokio::time::sleep(Duration::from_secs(3)).await;
        let output = disk.output(&entry.id).await;
        assert!(output.contains("early"), "{output:?}");
        assert!(!output.contains("late"), "the pump ended: {output:?}");
    }

    /// T32, end to end in the daemon: a terminal exec and a detached exec
    /// run in a box. The client of each goes away, and only the exec id is
    /// left. A new lookup by that id attaches to the terminal again: it
    /// replays what the exec wrote, including what it wrote with no client,
    /// takes input, and ends with the exec's exit. The detached exec's
    /// output reads by its id, and reads again the same.
    #[tokio::test]
    async fn terminal_exec_reattached_by_id_after_client_drop() {
        let disk = box_on_disk();
        let box_id = disk.exec_box.record.id;

        let tty_id = {
            let entry = disk.start(
                ExecMode::Tty,
                &[
                    "sh",
                    "-c",
                    r#"read a; echo "got:$a"; sleep 1; echo while-away; read b; echo "got:$b""#,
                ],
                None,
                false,
            );
            entry.id.clone()
        };
        let detached_id = {
            let entry = disk.start(
                ExecMode::Detached,
                &[
                    "sh",
                    "-c",
                    "echo detached-early; sleep 1; echo detached-late",
                ],
                None,
                false,
            );
            entry.id.clone()
        };

        // First client: attach by id, type a line, see the answer, go away.
        let found = find_exec(box_id, &tty_id).expect("the id finds the terminal exec");
        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let first = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        typed
            .send(russh::ChannelMsg::Data {
                data: b"one\n".to_vec().into(),
            })
            .unwrap();
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "got:one").await;
        drop(typed);
        drop(client);
        assert_eq!(first.await.unwrap().unwrap(), AttachEnd::ClientGone);
        drop(found);

        // No client now. The exec writes on, and its id still finds it.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let found = find_exec(box_id, &tty_id).expect("the id finds the exec after the drop");
        assert_eq!(found.mode, ExecMode::Tty);

        // Second client, by the id alone: the replay holds what the exec
        // wrote with no client, then input reaches it, then it exits.
        let (typed, msgs) = super::msg_stream();
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        let second = tokio::spawn({
            let found = Arc::clone(&found);
            async move { relay_terminal(&found, msgs, &mut server).await }
        });
        let mut seen = String::new();
        read_until(&mut client, &mut seen, "while-away").await;
        assert!(seen.contains("got:one"), "the replay: {seen:?}");
        typed
            .send(russh::ChannelMsg::Data {
                data: b"two\n".to_vec().into(),
            })
            .unwrap();
        read_until(&mut client, &mut seen, "got:two").await;
        match tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .expect("the attach ends with the exec")
            .unwrap()
            .unwrap()
        {
            AttachEnd::Exited(exit) => assert_eq!(exit.code, Some(0)),
            other => panic!("the attach ends with the exec, got {other:?}"),
        }
        let transcript = disk.output(&tty_id).await;
        for line in ["got:one", "while-away", "got:two"] {
            assert!(transcript.contains(line), "{line}: {transcript:?}");
        }

        // The detached exec: its client is gone, and its id reads its output.
        let detached = find_exec(box_id, &detached_id).expect("the id finds the detached exec");
        let exit = tokio::time::timeout(Duration::from_secs(10), detached.wait())
            .await
            .expect("the detached exec ends by itself");
        assert_eq!(exit.code, Some(0));
        let first_read = disk.output(&detached_id).await;
        assert_eq!(first_read, "detached-early\ndetached-late\n");
        assert_eq!(disk.output(&detached_id).await, first_read, "a read again");

        // Each exec's events name its own id, start and exit.
        for id in [&tty_id, &detached_id] {
            let kinds: Vec<_> = disk.exec_events(id).into_iter().map(|e| e.kind).collect();
            assert!(
                kinds.contains(&BoxEventType::ExecStarted),
                "{id}: {kinds:?}"
            );
            assert!(kinds.contains(&BoxEventType::ExecExited), "{id}: {kinds:?}");
        }
    }

    /// BOX-151: a stop ends one exec. The exec's process gets SIGTERM
    /// (here a stand-in for the injection shim, which ends its process
    /// group on SIGTERM), and the whole group is gone after it. The stop
    /// answers with the exec's end, writes its `exec_exited` event, and
    /// leaves the box and its other exec running.
    #[tokio::test]
    async fn stop_exec_ends_process_group() {
        use std::os::unix::process::CommandExt as _;

        let disk = box_on_disk();
        let box_id = disk.exec_box.record.id;
        let dir = tempfile::tempdir().unwrap();
        let term = dir.path().join("term");
        let member = dir.path().join("member");
        let script = r#"trap 'trap - TERM; echo term > "$1"; kill -TERM 0' TERM
sleep 600 &
echo $! > "$2"
echo ready
wait"#;
        let mut command = std::process::Command::new("sh");
        command
            .args(["-c", script, "sh"])
            .arg(&term)
            .arg(&member)
            .process_group(0);
        let entry = start_managed_exec(
            ManagedStart {
                id: mint_exec_id(),
                mode: ExecMode::Detached,
                exec_box: disk.exec_box.clone(),
                timeout: None,
                winsize: (24, 80),
                facts: ExecFacts::default(),
            },
            command,
            true,
        )
        .expect("the exec starts");
        let other = disk.start(ExecMode::Detached, &["sleep", "600"], None, false);

        let deadline = Instant::now() + Duration::from_secs(10);
        let member_pid: u32 = loop {
            if let Some(pid) = std::fs::read_to_string(&member)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "the group member never started");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        while !disk.output(&entry.id).await.contains("ready") {
            assert!(Instant::now() < deadline, "the trap was never installed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let exit = tokio::time::timeout(
            crate::nsenter::SHIM_ESCALATION + Duration::from_secs(10),
            super::super::stop_exec(box_id, &entry.id),
        )
        .await
        .expect("the stop ends the exec")
        .expect("the stop finds the exec");
        assert!(!exit.already_ended, "the stop ended a running exec");
        let exit = exit.exit;
        assert_eq!(exit.code, None, "a signal ended the exec");
        assert_eq!(
            std::fs::read_to_string(&term).unwrap_or_default(),
            "term\n",
            "the exec got SIGTERM"
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !process_gone(member_pid) {
            assert!(
                Instant::now() < deadline,
                "the group member outlived the stop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let exited = disk
            .exec_events(&entry.id)
            .into_iter()
            .find(|e| e.kind == BoxEventType::ExecExited)
            .expect("the stop writes the exec_exited event");
        assert_eq!(exited.data["exit_code"], serde_json_lenient::Value::Null);

        // Only that exec ended.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), other.wait())
                .await
                .is_err(),
            "the other exec runs on"
        );
        assert_eq!(
            disk.loader.get(&disk.key).unwrap().record().status,
            boxes::BoxState::Active,
            "the box keeps running"
        );
        // A second stop of the ended exec answers with the same end.
        let again = super::super::stop_exec(box_id, &entry.id)
            .await
            .expect("the ended exec is still known");
        assert_eq!(again.exit, exit);
        assert!(again.already_ended, "the second stop sent no signal");
        // An exec of another box is not found.
        assert!(
            super::super::stop_exec(boxes::SessionId::mint(), &other.id)
                .await
                .is_none()
        );
        super::super::stop_exec(box_id, &other.id).await;
    }

    /// BOX-151: a stop at the earliest point an exec's id is observable,
    /// as its `exec_started` event is written, finds the exec and ends it.
    /// The stop is registered before the event, in every managed mode.
    #[tokio::test]
    async fn stop_exec_ends_process_group_at_the_first_sight_of_a_managed_exec() {
        for mode in [ExecMode::Detached, ExecMode::Tty] {
            let disk = box_on_disk();
            let box_id = disk.exec_box.record.id;
            super::super::stop_at_start::arm(box_id);
            let entry = disk.start(mode, &["sleep", "600"], None, false);
            let seen = super::super::stop_at_start::seen(box_id);
            assert_eq!(
                seen.get(&entry.id),
                Some(&true),
                "{mode:?}: the stop at exec_started found the exec: {seen:?}"
            );
            let exit = tokio::time::timeout(Duration::from_secs(10), entry.wait())
                .await
                .unwrap_or_else(|_| panic!("{mode:?}: the stop ended the exec"));
            assert_eq!(exit.code, None, "{mode:?}: a signal ended the exec");
        }
    }

    /// BOX-151: a stop of an exec that a daemon before a restart started
    /// answers from the box's stored `exec_exited` event that the exec
    /// already ended, with its code. Only an id that no event names gets
    /// the "no exec" answer.
    #[tokio::test]
    async fn stop_exec_ends_process_group_or_answers_a_stored_end() {
        let disk = box_on_disk();
        let box_id = disk.exec_box.record.id;
        let state_dir = paths::DaemonAbsPath::try_new(disk._tmp.path().to_str().unwrap()).unwrap();
        let ended = mint_exec_id();
        let facts = ExecFacts::default();
        disk.exec_box.write_event(
            BoxEventType::ExecStarted,
            &ended,
            ExecMode::Detached,
            &facts,
            None,
        );
        disk.exec_box.write_event(
            BoxEventType::ExecExited,
            &ended,
            ExecMode::Detached,
            &facts,
            Some(super::super::ExecExit {
                code: Some(7),
                reason: ExecExitReason::Exited,
            }),
        );
        assert!(
            find_exec(box_id, &ended).is_none(),
            "no live entry holds it"
        );

        let answer = crate::rpc::stop_exec_answer(&state_dir, box_id, ended.as_str()).await;
        assert_eq!(
            answer,
            minimald_rpc::Errorable::Ok(crate::rpc::StopExecResponse {
                exit_code: Some(7),
                reason: "exited".to_string(),
                already_ended: true,
            })
        );

        let unknown = mint_exec_id();
        let answer = crate::rpc::stop_exec_answer(&state_dir, box_id, unknown.as_str()).await;
        assert!(
            matches!(&answer, minimald_rpc::Errorable::Err { error } if error.contains("has no exec")),
            "{answer:?}"
        );
        // The stored end of one box does not answer for another box.
        let answer =
            crate::rpc::stop_exec_answer(&state_dir, boxes::SessionId::mint(), ended.as_str())
                .await;
        assert!(
            matches!(&answer, minimald_rpc::Errorable::Err { error } if error.contains("has no exec")),
            "{answer:?}"
        );
    }

    /// BOX-151: a tty exec leads its own session, and a shell with job
    /// control puts a background job in a process group of its own. The
    /// injection shim's stop reaches that job through the session: SIGTERM
    /// to the leader's group and to every other group of the session, then
    /// SIGKILL to what is left. The job here ignores SIGTERM, so only the
    /// SIGKILL ends it. The unit tests cannot run the shim binary, so this
    /// drives the session calls the shim makes.
    #[test]
    fn stop_exec_ends_process_group_of_every_tty_job() {
        use std::os::unix::process::CommandExt as _;

        let dir = tempfile::tempdir().unwrap();
        let member = dir.path().join("member");
        let (master, slave) = super::super::open_terminal((24, 80)).unwrap();
        let script =
            r#"set -m; sh -c 'trap "" TERM; echo $$ > "$1"; exec sleep 600' sh "$1" & wait"#;
        let mut shell = std::process::Command::new("sh");
        shell
            .args(["-c", script, "sh"])
            .arg(&member)
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
        // SAFETY: the step makes only async-signal-safe calls.
        unsafe {
            shell.pre_exec(|| crate::nsenter::lead_session_on_terminal());
        }
        let mut shell = shell.spawn().expect("the shell starts");
        let sid = libc::pid_t::try_from(shell.id()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        let job: libc::pid_t = loop {
            if let Some(pid) = std::fs::read_to_string(&member)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                break pid;
            }
            assert!(Instant::now() < deadline, "the job never started");
            std::thread::sleep(Duration::from_millis(20));
        };
        // SAFETY: both calls only query the kernel.
        let (job_group, job_session) = unsafe { (libc::getpgid(job), libc::getsid(job)) };
        assert_eq!(job_session, sid, "the job is in the exec's session");
        assert_ne!(job_group, sid, "the job has a process group of its own");

        let proc_dir = std::fs::File::open("/proc").unwrap();
        // The shim's handler: SIGTERM to the leader's group. Its main flow:
        // SIGTERM to the session's other groups.
        // SAFETY: `sid` is the group this test spawned.
        unsafe { libc::kill(-sid, libc::SIGTERM) };
        crate::nsenter::signal_session(&proc_dir, sid, libc::SIGTERM, Some(sid));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !process_gone(shell.id()) {
            assert!(Instant::now() < deadline, "the shell outlived its SIGTERM");
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(200));
        let job_pid = u32::try_from(job).unwrap();
        assert!(!process_gone(job_pid), "the job ignores SIGTERM");
        assert!(
            crate::nsenter::session_has_live_member(&proc_dir, sid),
            "the session still has the job"
        );

        // The grace period ends: SIGKILL to the whole session. The shell is
        // still unreaped, so its session id is not recycled.
        crate::nsenter::signal_session(&proc_dir, sid, libc::SIGKILL, None);
        let deadline = Instant::now() + Duration::from_secs(10);
        while !process_gone(job_pid) {
            assert!(Instant::now() < deadline, "the job outlived the stop");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!crate::nsenter::session_has_live_member(&proc_dir, sid));
        let _ = shell.wait();
        drop(master);
    }

    /// BOX-149: the PTY of a tty exec is the controlling terminal of the
    /// process the injection shim starts on it. The shim's pre-exec step
    /// makes the process lead a new session, and the PTY's foreground
    /// process group is then that process. A process started without the
    /// step has no controlling terminal on the PTY.
    #[tokio::test]
    async fn tty_exec_pty_is_controlling_terminal() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;

        let spawn_on_pty = |lead: bool| {
            let (master, slave) = super::super::open_terminal((24, 80)).unwrap();
            let mut command = std::process::Command::new("sleep");
            command
                .arg("30")
                .stdin(slave.try_clone().unwrap())
                .stdout(slave.try_clone().unwrap())
                .stderr(slave);
            if lead {
                // SAFETY: the step makes only async-signal-safe calls.
                unsafe {
                    command.pre_exec(|| crate::nsenter::lead_session_on_terminal());
                }
            }
            let child = command.spawn().expect("the process starts");
            (master, child)
        };

        let (master, mut child) = spawn_on_pty(true);
        let pid = i32::try_from(child.id()).unwrap();
        // SAFETY: both calls only query the kernel.
        let (foreground, sid) = unsafe { (libc::tcgetpgrp(master.as_raw_fd()), libc::getsid(pid)) };
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(sid, pid, "the process leads its own session");
        assert_eq!(
            foreground, pid,
            "the PTY is the controlling terminal of the process"
        );

        let (master, mut child) = spawn_on_pty(false);
        let pid = i32::try_from(child.id()).unwrap();
        // SAFETY: only queries the kernel.
        let foreground = unsafe { libc::tcgetpgrp(master.as_raw_fd()) };
        let _ = child.kill();
        let _ = child.wait();
        assert_ne!(
            foreground, pid,
            "without the step the PTY is no one's terminal"
        );
    }

    /// BOX-152: `exec_started` and `exec_exited` carry the principal, the
    /// argv and the PTY flag, and `exec_exited` adds the exit code.
    #[tokio::test]
    async fn exec_events_carry_principal_argv_pty_code() {
        use boxes::events::exec_data;

        let disk = box_on_disk();
        for (mode, argv, code) in [
            (ExecMode::Tty, ["sh", "-c", "exit 3"], 3),
            (ExecMode::Detached, ["sh", "-c", "exit 4"], 4),
        ] {
            let entry = disk.start(mode, &argv, None, false);
            assert_eq!(entry.wait().await.code, Some(code));
            let events = disk.exec_events(&entry.id);
            let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
            assert_eq!(
                kinds,
                [BoxEventType::ExecStarted, BoxEventType::ExecExited],
                "{mode:?}"
            );
            for event in &events {
                assert_eq!(event.data[exec_data::PRINCIPAL], PRINCIPAL, "{mode:?}");
                assert_eq!(
                    event.data[exec_data::ARGV],
                    serde_json_lenient::json!(argv),
                    "{mode:?}"
                );
                assert_eq!(
                    event.data[exec_data::PTY],
                    mode == ExecMode::Tty,
                    "{mode:?}"
                );
            }
            assert!(events[0].data.get(exec_data::EXIT_CODE).is_none());
            assert_eq!(events[1].data[exec_data::EXIT_CODE], code, "{mode:?}");
        }

        // The events store the argv exactly as the request sent it. The
        // read gate on the events protects it. Only the daemon log masks it.
        let argv = [
            "true",
            "-H",
            "Authorization: Bearer ghp_FAKETOKEN",
            "--password",
            "hunter2",
            "https://x/",
        ];
        let entry = disk.start(ExecMode::Detached, &argv, None, false);
        assert_eq!(entry.wait().await.code, Some(0));
        let events = disk.exec_events(&entry.id);
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.data[exec_data::ARGV], serde_json_lenient::json!(argv));
        }
    }

    /// BOX-153: only `io.exec_enabled = false` in the stored spec turns
    /// exec off. No spec, no key, or `true` leave it on. Bytes that are not
    /// JSON, or a spec that cannot be read, refuse: the gate fails closed.
    #[test]
    fn exec_disabled_reads_only_a_false_exec_enabled() {
        use super::super::ExecGate;
        let disk = box_on_disk();
        assert_eq!(
            disk.exec_box.exec_gate(),
            ExecGate::Enabled,
            "no stored spec"
        );
        let spec = disk.exec_box.dir.join(boxes::store::SPEC_FILE);
        for (text, gate) in [
            (r#"{"v":0,"io":{"exec_enabled":false}}"#, ExecGate::Disabled),
            (r#"{"v":0,"io":{"exec_enabled":true}}"#, ExecGate::Enabled),
            (r#"{"v":0,"io":{"pty_enabled":true}}"#, ExecGate::Enabled),
            (r#"{"v":0}"#, ExecGate::Enabled),
            ("not json", ExecGate::SpecUnreadable),
            ("[1, 2]", ExecGate::SpecUnreadable),
        ] {
            std::fs::write(&spec, text).unwrap();
            assert_eq!(disk.exec_box.exec_gate(), gate, "{text}");
        }
        // A spec path that is a directory reads as an error, not as absent.
        std::fs::remove_file(&spec).unwrap();
        std::fs::create_dir(&spec).unwrap();
        assert_eq!(
            disk.exec_box.exec_gate(),
            ExecGate::SpecUnreadable,
            "unreadable spec"
        );
    }
}

mod end_to_end {
    //! Tests that exercise the full ssh-exec stack against a real
    //! `TestServer`: russh transport, `ConnectionHandler` dispatch,
    //! and `handle_exec` request routing.
    use boxes::SessionId;

    use minimald_rpc::exec::ExecRequest;

    use crate::MINIMAL_SESSION_ID_ENV;
    use crate::test_harness::{
        TestClient, TestServer, create_configured_session, create_session_req,
    };

    /// Creates a fresh session through the public CreateSession RPC
    /// and returns its id, mirroring how a real client sets up state
    /// before running commands against the session.
    async fn fresh_session(client: &mut TestClient) -> SessionId {
        create_configured_session(client, "exec-test", "/tmp").await
    }

    /// A path in the daemon's own filesystem that a command would create if
    /// it ran there. Unique per call so parallel tests cannot collide.
    fn daemon_marker(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "minimald-exec-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id(),
        ))
    }

    /// An exec request the daemon does not service itself is handed to the
    /// session's sandbox — and must never run on the daemon's own
    /// filesystem.
    ///
    /// The marker file is what pins that: had the command run here, it
    /// would exist. This harness launches a mock host with no sandbox to
    /// join, so the command fails rather than running in-session; where it
    /// was *sent* is the part that matters and the part that can be proved
    /// without a real sandbox.
    #[tokio::test]
    async fn an_unrecognised_command_never_runs_on_the_daemon() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();
        let marker = daemon_marker("arbitrary");
        let _ = std::fs::remove_file(&marker);

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &format!("printf pwned > {}", marker.display()),
                &[],
            )
            .await
            .expect("the request is serviced over the channel, not a channel failure");

        assert!(
            !marker.exists(),
            "an exec request ran on the daemon's filesystem, creating {}",
            marker.display(),
        );
        assert_ne!(
            out.exit_status,
            Some(0),
            "the mock harness has no sandbox to run in, so this cannot succeed; stdout was {:?}",
            String::from_utf8_lossy(&out.stdout),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unsupported command"),
            "the command should be routed to the session, not refused, got {stderr:?}",
        );
    }

    /// Brings a session to `Active` with a task-only `minimal.toml` in
    /// its workspace: the create → populate → configure → finalize
    /// sequence a task run's client drives, shared by every test here
    /// that execs a task.
    ///
    /// The mfile holds only echo tasks — `tasks.echo_ok`, plus
    /// `tasks.greet`, which declares one defaulted arg — whose entire
    /// output lives in their declarations: no `[upstream]`, package
    /// graph, or sandbox:
    /// the echo short-circuit never builds a graph, so nothing here
    /// reaches the (network-bound) package machinery. A task-only mfile
    /// gates nothing, so the loadout composes in one shot, and this
    /// composition has no patches, so `FinalizeSession` takes the
    /// empty-composition shortcut past the marker check and promotes
    /// the record to `Active` in one call.
    async fn active_session_with_echo_task(
        server: &TestServer,
        client: &mut TestClient,
        name: &str,
    ) -> SessionId {
        use minimald_rpc::{
            ConfigureLoadout, ConfigureLoadoutRequest, CreateSession, FinalizeSession,
            FinalizeSessionRequest,
        };

        let session_id = client
            .call::<CreateSession>(&create_session_req(name, "/tmp"))
            .await
            .unwrap()
            .id;

        // Drop a task-only `minimal.toml` into the session workspace,
        // standing in for the e2e test's SFTP upload.
        server
            .seed_workspace_mfile(
                session_id,
                "[tasks.echo_ok]\necho = \"MINIMALD_SESSION_OK\"\n\n\
                 [tasks.greet]\n\
                 args.name = { type = \"string\", default = \"world\" }\n\
                 echo = \"hi %{name}\"\n",
            )
            .await;

        crate::test_harness::unwrap_ready(
            client
                .call::<ConfigureLoadout>(&ConfigureLoadoutRequest {
                    session_id,
                    contribution: Default::default(),
                })
                .await
                .unwrap(),
        );

        match client
            .call::<FinalizeSession>(&FinalizeSessionRequest {
                session_id,
                report_shared_port_collisions: false,
            })
            .await
        {
            minimald_rpc::Errorable::Ok(_) => {}
            minimald_rpc::Errorable::Err { error } => {
                panic!("FinalizeSession failed: {error}");
            }
        }

        session_id
    }

    /// End-to-end happy path for `min run <task>`: an `echo` task is
    /// serviced straight from the workspace `minimal.toml` — no
    /// package graph, upstream, or sandbox — and its text (plus a
    /// trailing newline) round-trips over the channel with exit 0.
    ///
    /// Drives the client's real ordering — create, populate the
    /// workspace, *then* configure the loadout against it — which is the
    /// sequence `minvmd`'s libkrun e2e test runs over the bridge. Keeping
    /// it in-process here means a break in that sequence (e.g. execing a
    /// session whose loadout was never configured, which has no context
    /// to resolve a task against) surfaces without needing a VM.
    #[tokio::test]
    async fn exec_runs_echo_task() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = active_session_with_echo_task(&server, &mut client, "exec-test").await;
        let session_str = session_id.to_string();

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::TaskRun {
                    task: "echo_ok".to_string(),
                    owns_box: false,
                    args: vec![],
                    cwd: String::new(),
                }
                .encode(),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");

        assert_eq!(out.stdout, b"MINIMALD_SESSION_OK\n");
        assert_eq!(out.exit_status, Some(0));
        assert!(
            out.stderr.is_empty(),
            "echo task should produce no stderr: {:?}",
            out.stderr,
        );
    }

    /// A task run's args reach the task: the daemon parses the argv off
    /// the wire against the task's declared `args`, so `%{name}` binds
    /// to the default when none is given, to the value when one is, and
    /// an undeclared flag fails the run rather than being dropped.
    #[tokio::test]
    async fn exec_binds_task_args_and_defaults() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = active_session_with_echo_task(&server, &mut client, "args-test").await;
        let session_str = session_id.to_string();

        let run = |args: Vec<String>| {
            ExecRequest::TaskRun {
                task: "greet".to_string(),
                owns_box: false,
                args,
                cwd: String::new(),
            }
            .encode()
        };

        // No args: the declared default applies.
        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &run(vec![]),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");
        assert_eq!(out.stdout, b"hi world\n");
        assert_eq!(out.exit_status, Some(0));

        // An explicit value overrides the default.
        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &run(vec!["--name".into(), "Alice".into()]),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");
        assert_eq!(out.stdout, b"hi Alice\n");
        assert_eq!(out.exit_status, Some(0));

        // An undeclared flag fails the run instead of being ignored.
        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &run(vec!["--nope".into(), "x".into()]),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");
        assert!(out.stdout.is_empty(), "stdout: {:?}", out.stdout);
        // It exits 2, as the task-box path does for arguments it refuses, and
        // says what was wrong with them, not that a process failed to spawn.
        assert_eq!(out.exit_status, Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.starts_with("error: "), "{stderr}");
        assert!(!stderr.starts_with("error: error:"), "{stderr}");
        assert!(stderr.contains("--nope"), "{stderr}");
        assert!(!stderr.contains("failed to spawn"), "{stderr}");
    }

    /// NET-131: a box created for a run ends when the run's command
    /// exits, whether or not the client that started it is still here.
    /// The request carries the owns-box flag; the daemon destroys the
    /// session after the exit status is on the wire — the destroy the
    /// client used to issue after a normal run, moved here so a client
    /// killed mid-run strands nothing.
    ///
    /// The destroy runs after the channel closes, so this client's exec
    /// can return before the box is gone: the end is polled for, not
    /// raced on. The info line the run's end emits is asserted too — it
    /// is what a diagnostic bundle's daemon-log tail reads the end of a
    /// run box from.
    #[tokio::test]
    async fn run_box_ends_when_its_run_ends() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;

        let capture = crate::test_harness::captured_log();

        let session_id = active_session_with_echo_task(&server, &mut client, "run-box-ends").await;
        let session_str = session_id.to_string();

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::TaskRun {
                    task: "echo_ok".to_string(),
                    owns_box: true,
                    args: vec![],
                    cwd: String::new(),
                }
                .encode(),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");
        assert_eq!(out.exit_status, Some(0));
        assert_eq!(out.stdout, b"MINIMALD_SESSION_OK\n");

        // The box ends after the channel closes; poll until the listing
        // is empty rather than racing the destroy.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let listed = client.call::<minimald_rpc::ListSessions>(&()).await;
            if listed.sessions.is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the run's box must end once its task exits, but {} session(s) are still \
                 listed: {:?}",
                listed.sessions.len(),
                listed.sessions,
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        // The one info line the run's end emits, naming the session, the
        // exec and the exit code.
        let logged = capture.contents();
        assert!(
            logged.contains("run box ended"),
            "expected the run-box-end info line, got: {logged}"
        );
        assert!(logged.contains(&session_str), "names the session: {logged}");
        assert!(logged.contains("echo_ok"), "names the exec: {logged}");
        assert!(logged.contains("exit=0"), "names the exit code: {logged}");
    }

    /// BOX-150: when the client of a plain exec (no PTY, not detached)
    /// disconnects, the daemon ends the exec and the box keeps running.
    /// The client opens the exec and then drops its connection while the
    /// exec is open or just after the daemon accepts it. A new client must
    /// still find the session in the daemon's own list.
    #[tokio::test]
    async fn exec_client_loss_ends_exec_keeps_box_record() {
        use std::time::Duration;

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id =
            active_session_with_echo_task(&server, &mut client, "plain-exec-client-loss").await;
        let session_str = session_id.to_string();

        // The client owns its connection, so aborting this task drops
        // the connection with the exec still open.
        let exec_task = tokio::spawn(async move {
            client
                .exec(
                    &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                    false,
                    &ExecRequest::Argv(vec!["sleep".to_string(), "600".to_string()]).encode(),
                    &[],
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        exec_task.abort();
        let _ = exec_task.await;

        // The client is gone. Give the moment a stray destroy would have
        // needed before asserting.
        let mut observer = server.connect().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let listed = observer.call::<minimald_rpc::ListSessions>(&()).await;
        assert_eq!(
            listed.sessions.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![session_id],
            "losing a plain exec's client must not end its box; got {:?}",
            listed.sessions,
        );
        // A retained box that stopped stays in the list too, so the id
        // alone does not prove that the box runs.
        let entry = listed
            .sessions
            .iter()
            .find(|s| s.id == session_id)
            .expect("the session is listed");
        assert_eq!(
            entry.status,
            boxes::BoxState::Active,
            "losing a plain exec's client must leave its box running; got {entry:?}",
        );
    }

    /// A task run that does not own its box leaves the session standing:
    /// the daemon ends only what the run owns, and the unflagged
    /// spelling — what `min task run` sends for a task box's entrypoint, and
    /// what every client from before the flag sent — keeps the box for
    /// whoever holds it.
    /// After the exec has returned, and the moment a stray destroy would
    /// have needed, the session is still listed.
    #[tokio::test]
    async fn run_box_survives_when_run_keeps_it() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = active_session_with_echo_task(&server, &mut client, "run-box-kept").await;
        let session_str = session_id.to_string();

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::TaskRun {
                    task: "echo_ok".to_string(),
                    owns_box: false,
                    args: vec![],
                    cwd: String::new(),
                }
                .encode(),
                &[],
            )
            .await
            .expect("a task/run request should be accepted");
        assert_eq!(out.exit_status, Some(0));
        assert_eq!(out.stdout, b"MINIMALD_SESSION_OK\n");

        // The exec is over; the box is not. Give the moment a stray
        // destroy would have needed before asserting.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let listed = client.call::<minimald_rpc::ListSessions>(&()).await;
        assert_eq!(
            listed.sessions.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![session_id],
            "a run that keeps its box must not end it; got {:?}",
            listed.sessions,
        );
    }

    /// `min task run <task>` is the canonical spelling of the legacy
    /// `min run <task>` and must be accepted by the exec channel; a
    /// prefix-matched `min task runx` must still be refused. Acceptance
    /// (vs `channel_failure`) is settled purely by argv parsing before any
    /// process spawns, so an unpopulated task name is enough to exercise
    /// the dispatch arm.
    #[tokio::test]
    async fn exec_accepts_task_run_canonical_form() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();

        let accepted = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::TaskRun {
                    task: "some_task".to_string(),
                    owns_box: false,
                    args: vec![],
                    cwd: String::new(),
                }
                .encode(),
                &[],
            )
            .await;
        assert!(
            accepted.is_ok(),
            "a task/run request naming a task must be accepted, got {accepted:?}",
        );

        // A task/run naming no task is refused before anything spawns, and
        // there is nothing useful to stream, so it is a channel failure.
        let empty = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::TaskRun {
                    task: String::new(),
                    owns_box: false,
                    args: vec![],
                    cwd: String::new(),
                }
                .encode(),
                &[],
            )
            .await;
        assert!(
            empty.is_err(),
            "a task/run naming no task must be refused, got {empty:?}",
        );

        // A near-miss tag is a form this daemon does not serve. It is not
        // silently downgraded to a session shell command: the scheme was
        // named, so the client asked for something specific.
        let unknown = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                "min://task/runx some_task",
                &[],
            )
            .await
            .expect("an unknown form is reported over the channel, not a channel failure");
        assert_ne!(unknown.exit_status, Some(0));
        assert!(
            String::from_utf8_lossy(&unknown.stderr).contains("min://task/runx"),
            "the refusal should name the form asked for, got {:?}",
            String::from_utf8_lossy(&unknown.stderr),
        );
    }

    /// End-to-end happy path for `min check`: the exec is accepted,
    /// routed to a check side-op, and the run reports a terminal outcome
    /// with an exit status. This workspace holds no `packages/`,
    /// `profiles/`, or `stacks/` dirs, so there is nothing to lint and
    /// the run completes clean — what's under test is the routing and the
    /// exit-status contract a scripted `min check` depends on.
    #[tokio::test]
    async fn exec_runs_check_and_exits_zero_when_nothing_fails() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();
        // `start_check` builds a fresh workspace-rooted context per call,
        // so the workspace needs an mfile for it to resolve at all.
        server.seed_workspace_mfile(session_id, "").await;

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::Check(String::new()).encode(),
                &[],
            )
            .await
            .expect("a check request should be accepted");

        assert_eq!(out.exit_status, Some(0));
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "check finished",
        );
        assert!(
            out.stderr.is_empty(),
            "a clean check should produce no stderr: {:?}",
            out.stderr,
        );
    }

    /// A mistyped flag must exit non-zero. Parsed as a name filter it
    /// would match nothing, so the run would check zero objects and report
    /// success — and the exit status is the whole contract for a scripted
    /// `min check` over SSH.
    #[tokio::test]
    async fn exec_check_rejects_a_typod_flag_rather_than_passing() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();
        server.seed_workspace_mfile(session_id, "").await;

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::Check("--packags".to_string()).encode(),
                &[],
            )
            .await
            .expect("the exec itself is accepted; the flag fails the run");

        assert_eq!(
            out.exit_status,
            Some(1),
            "a typo'd flag must not exit 0; stdout was {:?}",
            String::from_utf8_lossy(&out.stdout),
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unknown flag `--packags`"),
            "the bad flag should be named on stderr, got {:?}",
            String::from_utf8_lossy(&out.stderr),
        );
    }

    /// A command that merely *looks* like one of the daemon's own belongs
    /// to the session, and reaches it.
    ///
    /// This is the contract that replaced prefix-sniffing: the daemon used
    /// to claim every command starting with `min ` and refuse the ones it
    /// did not recognise, which made a session's own `min` binary
    /// unreachable through exec (gominimal/inbox#558). Now only the
    /// `min://` scheme addresses the daemon, so `min checkx` is just a
    /// command — routed to the session, and never run on the daemon's own
    /// filesystem.
    ///
    /// The marker file pins the second half: had it run here, it would
    /// exist. This harness launches a mock host with no sandbox to join, so
    /// the command fails rather than running in-session; where it was
    /// *sent* is what matters and what can be proved without a real sandbox.
    #[tokio::test]
    async fn a_min_lookalike_goes_to_the_session_not_the_daemon() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();
        let marker = daemon_marker("checkx");
        let _ = std::fs::remove_file(&marker);

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &format!("min checkx > {}", marker.display()),
                &[],
            )
            .await
            .expect("the request is serviced over the channel, not a channel failure");

        assert!(
            !marker.exists(),
            "`min checkx` ran on the daemon's filesystem, creating {}",
            marker.display(),
        );
        assert_ne!(
            out.exit_status,
            Some(0),
            "the mock harness has no sandbox to run in, so this cannot succeed; stdout was {:?}",
            String::from_utf8_lossy(&out.stdout),
        );
        // Routed, not refused: the old daemon answered this with an
        // "unsupported command" refusal instead of handing it over.
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unsupported"),
            "a `min` lookalike must be routed to the session, not refused, got {stderr:?}",
        );
    }

    /// An argv reaches the session as words, not as a line for some shell
    /// to re-split — the fix for gominimal/inbox#558. The mock harness has
    /// no sandbox, so what is provable here is that the form is accepted
    /// and routed to the session rather than refused or run on the daemon.
    #[tokio::test]
    async fn an_argv_form_is_accepted_and_routed_to_the_session() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();
        let marker = daemon_marker("argv");
        let _ = std::fs::remove_file(&marker);

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::Argv(vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    format!("printf pwned > {}", marker.display()),
                ])
                .encode(),
                &[],
            )
            .await
            .expect("an argv request is serviced over the channel");

        assert!(
            !marker.exists(),
            "an argv exec ran on the daemon's filesystem, creating {}",
            marker.display(),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("unsupported"),
            "the argv form must be routed to the session, not refused, got {stderr:?}",
        );
    }

    /// BOX-149: a command sent to a box that is not running is refused
    /// with exit 2, and the refusal names the box's state. Nothing runs:
    /// the marker a run on the daemon would leave is absent.
    #[tokio::test]
    async fn exec_into_non_running_box_refused_exit2_names_state() {
        use minimald_rpc::exec::{ExecMode, ExecSpec};
        use minimald_rpc::{CreateSession, Errorable, StopBox, StopBoxRequest};

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let marker = daemon_marker("not-running");
        let _ = std::fs::remove_file(&marker);
        let touch = vec!["touch".to_string(), marker.display().to_string()];

        // A box still being created: its record is pending.
        let pending = client
            .call::<CreateSession>(&create_session_req("exec-pending", "/tmp"))
            .await
            .unwrap()
            .id;
        // A box that ran and was stopped.
        let stopped = fresh_session(&mut client).await;
        match client
            .call::<StopBox>(&StopBoxRequest {
                id: stopped,
                force: true,
            })
            .await
        {
            Errorable::Ok(_) => {}
            Errorable::Err { error } => panic!("StopBox failed: {error}"),
        }

        for (session_id, state) in [(pending, "pending"), (stopped, "stopped")] {
            let session_str = session_id.to_string();
            for request in [
                ExecRequest::Argv(touch.clone()),
                ExecRequest::Shell(format!("touch {}", marker.display())),
                ExecRequest::Exec(ExecSpec {
                    argv: touch.clone(),
                    mode: ExecMode::Detached,
                    timeout_secs: None,
                }),
            ] {
                let out = client
                    .exec(
                        &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                        false,
                        &request.encode(),
                        &[],
                    )
                    .await
                    .expect("the refusal is reported over the channel");
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert_eq!(out.exit_status, Some(2), "{request:?}: {stderr:?}");
                assert!(
                    stderr.contains(&format!("is {state}.")),
                    "{request:?}: the refusal names the state, got {stderr:?}"
                );
                assert!(
                    out.stdout.is_empty(),
                    "{request:?}: no exec id for a refusal"
                );
                assert!(!marker.exists(), "{request:?}: nothing ran");
            }
        }
    }

    /// BOX-153: a box whose stored spec sets `[io] exec_enabled = false`
    /// refuses every command with exit 5, and the refusal names the key.
    /// Nothing runs: the marker a run on the daemon would leave is absent.
    #[tokio::test]
    async fn exec_disabled_refuses_exit5() {
        use minimald_rpc::exec::{ExecMode, ExecSpec};

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let handle = server
            .state
            .sessions_manager()
            .await
            .get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("the box is live");
        let exec_box = super::super::ExecBox::of(&handle).await.unwrap();
        std::fs::write(
            exec_box.dir.join(boxes::store::SPEC_FILE),
            r#"{"v":0,"io":{"exec_enabled":false}}"#,
        )
        .unwrap();

        let marker = daemon_marker("exec-disabled");
        let _ = std::fs::remove_file(&marker);
        let touch = vec!["touch".to_string(), marker.display().to_string()];
        let session_str = session_id.to_string();
        for request in [
            ExecRequest::Argv(touch.clone()),
            ExecRequest::Shell(format!("touch {}", marker.display())),
            ExecRequest::Exec(ExecSpec {
                argv: touch.clone(),
                mode: ExecMode::Attached,
                timeout_secs: None,
            }),
            ExecRequest::Exec(ExecSpec {
                argv: touch.clone(),
                mode: ExecMode::Detached,
                timeout_secs: None,
            }),
        ] {
            let out = client
                .exec(
                    &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                    false,
                    &request.encode(),
                    &[],
                )
                .await
                .expect("the refusal is reported over the channel");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.exit_status, Some(5), "{request:?}: {stderr:?}");
            assert!(
                stderr.contains("[io] exec_enabled = false"),
                "{request:?}: the refusal names the key, got {stderr:?}"
            );
            assert!(
                out.stdout.is_empty(),
                "{request:?}: no exec id for a refusal"
            );
            assert!(!marker.exists(), "{request:?}: nothing ran");
        }
    }

    /// BOX-151: a live attached exec is known by its id, so a stop of that
    /// id ends it and leaves the box running. An id this daemon never
    /// started in the box gets the "no exec" answer.
    #[tokio::test]
    async fn stop_exec_ends_process_group_of_a_live_attached_exec() {
        use minimald_rpc::exec::{ExecMode, ExecSpec};

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let handle = server
            .state
            .sessions_manager()
            .await
            .get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("the box is live");
        let exec_box = super::super::ExecBox::of(&handle).await.unwrap();
        let events_path = exec_box.dir.join(boxes::events::EVENTS_FILE);
        let state_dir = server.state.minimal_state_dir().await;

        let session_str = session_id.to_string();
        let request = ExecRequest::Exec(ExecSpec {
            argv: vec!["sleep".to_string(), "600".to_string()],
            mode: ExecMode::Attached,
            timeout_secs: None,
        });
        let run = tokio::spawn(async move {
            client
                .exec(
                    &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                    false,
                    &request.encode(),
                    &[],
                )
                .await
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let exec_id = loop {
            let started = std::fs::read_to_string(&events_path)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| {
                    serde_json_lenient::from_str::<boxes::events::BoxEvent>(line).ok()
                })
                .find(|e| e.kind == boxes::events::BoxEventType::ExecStarted)
                .and_then(|e| {
                    e.data
                        .get("exec_id")
                        .and_then(|v| v.as_str())
                        .map(String::from)
                });
            if let Some(id) = started {
                break id;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the exec never started"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };

        let answer = tokio::time::timeout(
            crate::nsenter::SHIM_ESCALATION + std::time::Duration::from_secs(10),
            crate::rpc::stop_exec_answer(&state_dir, session_id, &exec_id),
        )
        .await
        .expect("the stop ends the exec");
        assert!(
            matches!(answer, minimald_rpc::Errorable::Ok(_)),
            "the stop finds the attached exec: {answer:?}"
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), run)
            .await
            .expect("the attached client sees the end")
            .unwrap()
            .expect("the channel reports the end");

        let unknown = super::super::mint_exec_id();
        let answer = crate::rpc::stop_exec_answer(&state_dir, session_id, unknown.as_str()).await;
        assert!(
            matches!(&answer, minimald_rpc::Errorable::Err { error } if error.contains("has no exec")),
            "{answer:?}"
        );
        assert_eq!(
            handle.record().await.unwrap().status,
            boxes::BoxState::Active,
            "the box keeps running"
        );
    }

    /// BOX-151: a stop of a live attached exec at the earliest point its id
    /// is observable, as its `exec_started` event is written, finds the
    /// exec and ends it. The client sees the end, and the box runs on.
    #[tokio::test]
    async fn stop_exec_ends_process_group_at_the_first_sight_of_an_attached_exec() {
        use minimald_rpc::exec::{ExecMode, ExecSpec};

        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let handle = server
            .state
            .sessions_manager()
            .await
            .get_session(crate::box_manager::BoxKeyPredicate::Id(session_id))
            .await
            .unwrap()
            .expect("the box is live");
        super::super::stop_at_start::arm(session_id);

        let session_str = session_id.to_string();
        let request = ExecRequest::Exec(ExecSpec {
            argv: vec!["sleep".to_string(), "600".to_string()],
            mode: ExecMode::Attached,
            timeout_secs: None,
        });
        tokio::time::timeout(
            crate::nsenter::SHIM_ESCALATION + std::time::Duration::from_secs(10),
            client.exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &request.encode(),
                &[],
            ),
        )
        .await
        .expect("the stop at exec_started ends the exec")
        .expect("the channel reports the end");

        let seen = super::super::stop_at_start::seen(session_id);
        assert_eq!(seen.len(), 1, "one exec started: {seen:?}");
        assert!(
            seen.values().all(|fired| *fired),
            "the stop at exec_started found the exec: {seen:?}"
        );
        assert_eq!(
            handle.record().await.unwrap().status,
            boxes::BoxState::Active,
            "the box keeps running"
        );
    }

    /// An argv naming no program is refused rather than guessed at.
    #[tokio::test]
    async fn an_empty_argv_is_refused() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                "min://argv []",
                &[],
            )
            .await
            .expect("the refusal is reported over the channel");

        assert_ne!(out.exit_status, Some(0));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("names no program"),
            "got {:?}",
            String::from_utf8_lossy(&out.stderr),
        );
    }

    /// An argv exec carrying a credential-shaped token emits an `exec
    /// request` line without the token and with the rest of the command
    /// intact.
    #[tokio::test]
    async fn exec_request_scrubs_credentials_from_log() {
        let server = TestServer::new().await;
        let mut client = server.connect().await;
        let session_id = fresh_session(&mut client).await;
        let session_str = session_id.to_string();

        let capture = crate::test_harness::captured_log();

        let out = client
            .exec(
                &[(MINIMAL_SESSION_ID_ENV, session_str.as_str())],
                false,
                &ExecRequest::Argv(vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "curl -H 'Authorization: Bearer ghp_FAKETOKEN' https://x/".to_string(),
                ])
                .encode(),
                &[],
            )
            .await
            .expect("an argv request is serviced over the channel");

        // The exec itself may fail (no sandbox), but the log line must
        // be scrubbed.
        let logged = capture.contents();
        assert!(
            logged.contains("exec request"),
            "expected an exec request line, got: {logged}"
        );
        assert!(
            !logged.contains("ghp_FAKETOKEN"),
            "token must be scrubbed from the exec request line, got: {logged}"
        );
        assert!(
            logged.contains("<redacted:len=13>"),
            "token must be replaced with placeholder, got: {logged}"
        );
        // The rest of the command is intact.
        assert!(
            logged.contains("curl -H 'Authorization: Bearer"),
            "non-credential parts of the command must survive, got: {logged}"
        );
        assert!(
            logged.contains("https://x/"),
            "URL must survive, got: {logged}"
        );

        // The exec outcome is not the point of this test.
        let _ = out;
    }
}

/// A task whose sandbox failed before its command started: nothing on its
/// stdio, hakoniwa's 125, and the reason kept for the client.
struct FailedSandbox;

impl super::Process for FailedSandbox {
    type Stdin = tokio::io::Sink;
    type Stdout = tokio::io::Empty;
    type Stderr = tokio::io::Empty;

    fn take_stdio(&mut self) -> Option<(Self::Stdin, Self::Stdout, Self::Stderr)> {
        Some((tokio::io::sink(), tokio::io::empty(), tokio::io::empty()))
    }

    async fn wait(&mut self) -> std::io::Result<Option<i32>> {
        Ok(Some(super::SANDBOX_FAILURE_CODE))
    }

    fn start_kill(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    fn exit_notice(&mut self) -> Option<String> {
        Some(super::sandbox_failure_notice("mount /home/h810: ENOENT"))
    }
}

/// A task whose sandbox failed ends with hakoniwa's 125 and nothing of its
/// own on stdout or stderr; the reason reaches the client's stderr
/// (inbox#1129). The process goes through [`bridge_noting_reason`], which
/// wraps it in `StoppedOnDestroy` as production does, so the wrapper must
/// pass the notice on.
#[tokio::test]
async fn a_sandbox_failure_reaches_the_client_stderr() {
    let (bridge_stdout, mut client_stdout) = duplex(64 * 1024);
    let (bridge_stderr, mut client_stderr) = duplex(64 * 1024);
    let (client_stdin, mut stdin) = duplex(64);
    drop(client_stdin);
    let mut bridge_stdout = super::ChannelOut::new(bridge_stdout);
    let mut bridge_stderr = super::ChannelOut::new(bridge_stderr);
    let (status, _late) = bridge_noting_reason(
        "test",
        futures::stream::iter(vec![Ok(FailedSandbox)]),
        &mut stdin,
        &mut bridge_stdout,
        &mut bridge_stderr,
        client_lost(),
        super::UnreadStdin::Keep,
        None,
        || false,
    )
    .await;
    drop(bridge_stdout);
    drop(bridge_stderr);
    assert_eq!(status, 125);
    let mut err = String::new();
    client_stderr.read_to_string(&mut err).await.unwrap();
    assert_eq!(err, "the task's sandbox failed: mount /home/h810: ENOENT\n");
    let mut out = Vec::new();
    client_stdout.read_to_end(&mut out).await.unwrap();
    assert!(out.is_empty());
}

/// Only hakoniwa's own container failure counts: a command that exits 125
/// itself, one that was signalled, a container that a SIGKILL ended, and a
/// task the daemon killed are not reported as a sandbox failure.
#[test]
fn only_a_container_failure_is_a_sandbox_failure() {
    let status = |code, exit_code: Option<i32>, reason: &str| hakoniwa::ExitStatus {
        code,
        reason: reason.to_string(),
        exit_code,
        rusage: None,
        proc_pid_smaps_rollup: None,
        proc_pid_status: None,
    };
    assert_eq!(
        super::sandbox_failure(&status(125, None, "mount /home/h810: ENOENT"), false),
        Some("mount /home/h810: ENOENT".to_string())
    );
    assert_eq!(
        super::sandbox_failure(
            &status(125, Some(125), "process(bash) exited with code 125"),
            false
        ),
        None
    );
    assert_eq!(
        super::sandbox_failure(
            &status(137, None, "process(bash) received signal SIGKILL"),
            false
        ),
        None
    );
    assert_eq!(
        super::sandbox_failure(&status(125, None, super::CONTAINER_SIGKILL_REASON), false),
        None,
        "a container that a SIGKILL ended may have run its command"
    );
    assert_eq!(
        super::sandbox_failure(&status(125, None, "mount /home/h810: ENOENT"), true),
        None,
        "a task the daemon killed is not a sandbox failure"
    );
}

/// A task whose container a SIGKILL ended reports 137, as a SIGKILLed
/// command does, so the shutdown notice (`KILLED_STATUS_MIN`) covers it
/// (gominimal/minimal#3062). Every other end keeps hakoniwa's code: a
/// command that exits 125 itself, a sandbox failure, a signalled command and
/// a clean exit.
#[test]
fn a_container_sigkill_reports_137() {
    let status = |code, exit_code: Option<i32>, reason: &str| hakoniwa::ExitStatus {
        code,
        reason: reason.to_string(),
        exit_code,
        rusage: None,
        proc_pid_smaps_rollup: None,
        proc_pid_status: None,
    };
    let killed = status(125, None, super::CONTAINER_SIGKILL_REASON);
    assert_eq!(super::task_exit_code(&killed), 137);
    assert!(u32::try_from(super::task_exit_code(&killed)).unwrap() >= super::KILLED_STATUS_MIN);
    assert_eq!(
        super::task_exit_code(&status(
            125,
            Some(125),
            "process(bash) exited with code 125"
        )),
        125,
        "a command that exits 125 itself keeps it"
    );
    assert_eq!(
        super::task_exit_code(&status(125, None, "mount /home/h810: ENOENT")),
        125,
        "a sandbox failure keeps 125"
    );
    assert_eq!(
        super::task_exit_code(&status(143, None, "process(bash) received signal SIGTERM")),
        143
    );
    assert_eq!(
        super::task_exit_code(&status(0, Some(0), "process(bash) exited with code 0")),
        0
    );
}

/// The notice quotes hakoniwa's reason, which can name a path the box
/// chose; a control character in it is escaped, so the notice stays one line.
#[test]
fn the_sandbox_failure_notice_escapes_control_characters() {
    assert_eq!(
        super::sandbox_failure_notice("mount /home/x\n\u{1b}[2J: ENOENT"),
        "the task's sandbox failed: mount /home/x\\n\\u{1b}[2J: ENOENT\n"
    );
}

/// A client that stops reading does not hold the status back: the exit
/// notice write gives up after [`super::EXIT_NOTICE_BOUND`].
#[tokio::test(start_paused = true)]
async fn an_unread_exit_notice_does_not_hold_the_status() {
    let (mut bridge_stdout, _client_stdout) = duplex(64 * 1024);
    // One byte of room and nobody reading: the notice write never completes.
    let (mut bridge_stderr, _client_stderr) = duplex(1);
    let (client_stdin, mut stdin) = duplex(64);
    drop(client_stdin);
    let status = bridge(
        "test",
        futures::stream::iter(vec![Ok(FailedSandbox)]),
        &mut stdin,
        &mut bridge_stdout,
        &mut bridge_stderr,
        client_lost(),
        super::UnreadStdin::Keep,
    )
    .await;
    assert_eq!(status, 125);
}

/// A client that stops reading does not hold an ended exec back: the write
/// of the notice that names an input bound gives up after
/// [`super::EXIT_NOTICE_BOUND`] and leaves the channel cut.
#[tokio::test(start_paused = true)]
async fn an_unread_input_bound_notice_does_not_hold_the_exec() {
    // One byte of room and nobody reading: the notice write never completes.
    let (bridge_stderr, _client_stderr) = duplex(1);
    let mut bridge_stderr = super::bridge::ChannelOut::new(bridge_stderr);
    let notice = super::bridge::held_input_notice(super::HeldBound::Exec);
    let started = tokio::time::Instant::now();
    super::bridge::write_end_notice(&mut bridge_stderr, &notice).await;
    assert!(started.elapsed() >= super::EXIT_NOTICE_BOUND);
    assert!(started.elapsed() < super::EXIT_NOTICE_BOUND * 2);
    assert!(bridge_stderr.is_cut());
}

/// A client's loss, as [`super::ClientLoss`] reads it from the channel: its
/// close, or the end of its messages with the connection. Input and an EOF
/// are not a loss: a client that sends no more input still reads.
#[tokio::test(start_paused = true)]
async fn a_client_loss_is_the_close_or_the_end_of_the_channel() {
    use std::time::Duration;
    use tokio::time::timeout;

    for close in [true, false] {
        let (msg_tx, msgs) = msg_stream();
        let loss = super::ClientLoss::watch(msgs);
        msg_tx.send(data(4, b'x')).unwrap();
        msg_tx.send(russh::ChannelMsg::Eof).unwrap();
        let lost = timeout(Duration::from_secs(1), super::until_client_lost(loss.end())).await;
        assert!(
            lost.is_err(),
            "input and an EOF are not a loss (close: {close})"
        );

        if close {
            msg_tx.send(russh::ChannelMsg::Close).unwrap();
        } else {
            drop(msg_tx);
        }
        timeout(
            Duration::from_secs(10),
            super::until_client_lost(loss.end()),
        )
        .await
        .unwrap_or_else(|_| panic!("the client is lost (close: {close})"));
    }
}

/// Drives `work` until a write of its waits on the client (`parked`), then
/// closes the client's channel, and returns what `work` returns once that
/// ends it. Fails if `work` ends before a write waits, or does not end
/// within ten seconds of the close.
async fn close_while_a_write_waits<F: std::future::Future>(
    work: F,
    parked: &tokio::sync::Notify,
    msg_tx: &tokio::sync::mpsc::UnboundedSender<russh::ChannelMsg>,
) -> F::Output {
    tokio::pin!(work);
    tokio::select! {
        biased;
        _ = &mut work => panic!("the work ended before a write of its waited on the client"),
        () = parked.notified() => {}
    }
    msg_tx.send(russh::ChannelMsg::Close).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), work)
        .await
        .expect("a client lost while a write waits on it must end the work")
}

/// gominimal/inbox#1302: a client lost while a line of a build's or a
/// check's output waits on it ends the relay of the side-op's updates, as a
/// failed write does, so the exec answers and the update receiver is let go.
/// The channel has one byte of room and a client that reads nothing, so the
/// write can never finish, as a russh writer at zero window waits for a
/// grant a dead session never sends. A relay whose write was not raced
/// against the loss would wait on for good, and this test would fail on the
/// timeout in [`close_while_a_write_waits`]. Run for stdout and for stderr.
#[tokio::test(start_paused = true)]
async fn a_lost_client_ends_a_side_op_relay_whose_line_waits_on_it() {
    use super::run::LineTo;
    use std::sync::Arc;

    for to in [LineTo::Stdout, LineTo::Stderr] {
        let parked = Arc::new(tokio::sync::Notify::new());
        let (out_room, err_room) = match to {
            LineTo::Stdout => (1, 64 * 1024),
            LineTo::Stderr => (64 * 1024, 1),
        };
        let (bridge_stdout, _client_stdout) = watched_channel(out_room, &parked);
        let (bridge_stderr, _client_stderr) = watched_channel(err_room, &parked);
        let mut w = super::bridge::ChannelOut::new(bridge_stdout);
        let mut e = super::bridge::ChannelOut::new(bridge_stderr);
        let (msg_tx, msgs) = msg_stream();
        let loss = super::ClientLoss::watch(msgs);
        // The sender stays open: only the loss can end the relay.
        let (updates_tx, mut updates) = tokio::sync::mpsc::channel(64);
        updates_tx
            .send("a line longer than the room")
            .await
            .unwrap();

        let relay = super::run::relay_side_op_lines(
            &"test",
            "test",
            &mut updates,
            |line: &str| vec![(to, line.to_owned())],
            &mut w,
            &mut e,
            loss.end(),
        );
        close_while_a_write_waits(relay, &parked, &msg_tx).await;
        let cut = match to {
            LineTo::Stdout => w.is_cut(),
            LineTo::Stderr => e.is_cut(),
        };
        assert!(cut, "the write given up cuts its stream ({to:?})");
        drop(updates_tx);
    }
}

/// gominimal/inbox#1302: a client lost while the answer to its request waits
/// on it ends the answer, so the status and the close follow. One byte of
/// room and a client that reads nothing, as in
/// [`a_lost_client_ends_a_side_op_relay_whose_line_waits_on_it`]; an answer
/// written without the race would wait on for good, and this test would fail
/// on the timeout in [`close_while_a_write_waits`]. Run for stdout and for
/// stderr.
#[tokio::test(start_paused = true)]
async fn a_lost_client_ends_an_answer_whose_write_waits_on_it() {
    use std::sync::Arc;

    for on_stderr in [false, true] {
        let parked = Arc::new(tokio::sync::Notify::new());
        let (out_room, err_room) = if on_stderr {
            (64 * 1024, 1)
        } else {
            (1, 64 * 1024)
        };
        let (bridge_stdout, _client_stdout) = watched_channel(out_room, &parked);
        let (bridge_stderr, _client_stderr) = watched_channel(err_room, &parked);
        let mut w = super::bridge::ChannelOut::new(bridge_stdout);
        let mut e = super::bridge::ChannelOut::new(bridge_stderr);
        let (msg_tx, msgs) = msg_stream();
        let loss = super::ClientLoss::watch(msgs);
        let (stdout, stderr): (&[u8], &[u8]) = if on_stderr {
            (b"", b"a refusal longer than the room\n")
        } else {
            (b"an answer longer than the room\n", b"")
        };

        let answer = super::write_answer(&mut w, &mut e, stdout, stderr, loss.end());
        close_while_a_write_waits(answer, &parked, &msg_tx).await;
        let cut = if on_stderr { e.is_cut() } else { w.is_cut() };
        assert!(
            cut,
            "the write given up cuts its stream (on stderr: {on_stderr})"
        );
    }
}

/// gominimal/inbox#1302: a client lost while a chunk of an exec's output
/// (`min://exec/output`) waits on it ends the read of the transcript. One
/// byte of room and a client that reads nothing, as in
/// [`a_lost_client_ends_a_side_op_relay_whose_line_waits_on_it`]; a copy
/// written without the race would wait on for good, and this test would fail
/// on the timeout in [`close_while_a_write_waits`]. Not on a paused clock: the
/// transcript is read from a file.
#[tokio::test]
async fn a_lost_client_ends_an_output_read_whose_chunk_waits_on_it() {
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let path = camino::Utf8PathBuf::from_path_buf(dir.path().join("transcript")).unwrap();
    std::fs::write(&path, vec![b'x'; 4096]).unwrap();
    let output = super::TranscriptRead::open(&path).unwrap();
    let parked = Arc::new(tokio::sync::Notify::new());
    let (bridge_stdout, _client_stdout) = watched_channel(1, &parked);
    let mut w = super::bridge::ChannelOut::new(bridge_stdout);
    let (msg_tx, msgs) = msg_stream();
    let loss = super::ClientLoss::watch(msgs);

    let relayed = close_while_a_write_waits(output.relay_to(&mut w, loss.end()), &parked, &msg_tx)
        .await
        .unwrap();
    assert!(matches!(relayed, super::Relayed::Lost), "got {relayed:?}");
    assert!(w.is_cut());
}

/// The lines an exec writes to the client's stderr read as the product's:
/// none opens with, or names, the daemon's process name, and a refusal's
/// reason reaches the client unchanged, as the sandbox-failure line does.
#[test]
fn client_stderr_lines_do_not_name_the_daemon() {
    use super::HeldBound;

    let reason = "unknown exec form `min://nope`";
    assert_eq!(
        super::unsupported_command_message(reason),
        format!("{reason}\n")
    );

    let lines = [
        super::unsupported_command_message(reason),
        super::bridge::held_input_notice(HeldBound::Exec),
        super::bridge::held_input_notice(HeldBound::Daemon),
        super::bridge::unstarted_input_notice(HeldBound::Exec),
        super::bridge::unstarted_input_notice(HeldBound::Daemon),
        super::sandbox_failure_notice("mount /home/h810: ENOENT"),
        super::bridge::spawn_failed_notice(&"No such file or directory (os error 2)"),
        super::git::NO_REPOSITORY_NOTICE.to_owned(),
        super::git::refusal_notice(&crate::box_git::Refusal::Include("config.worktree")),
        super::git::refusal_notice(&crate::box_git::Refusal::NotOwn("config")),
        super::git::refusal_notice(&crate::box_git::Refusal::Config(
            "config",
            "error: bad config line 1 in file /var/lib/minimald/w/.git/config\nfatal: x".to_owned(),
        )),
        super::git::refusal_notice(&crate::box_git::Refusal::HostGit(
            "git --version: /usr/bin/git: No such file or directory".to_owned(),
        )),
        super::git::refusal_notice(&crate::box_git::Refusal::Changed),
        super::git::refusal_notice(&crate::box_git::Refusal::NotPlain(
            "\"/var/lib/minimald/w/.git/objects\"".to_owned(),
        )),
        super::git::refusal_notice(&crate::box_git::Refusal::Alternates),
        super::git::refusal_notice(&crate::box_git::Refusal::ManyEntries),
        super::git::INIT_FAILED_NOTICE.to_owned(),
        super::git::NOT_CHECKED_NOTICE.to_owned(),
        super::run::start_failed_notice("build", &"the session is gone"),
        super::run::start_failed_notice("check", &"the session is gone"),
        super::run::check_args_notice(&"unknown flag `--nope`"),
        String::from_utf8(SHUTDOWN_NOTICE.to_vec()).unwrap(),
        String::from_utf8(super::bridge::DESTROYED_NOTICE.to_vec()).unwrap(),
    ];
    for line in &lines {
        assert!(
            !line.contains("minimald"),
            "a client line names the daemon: {line:?}"
        );
        assert!(
            line.ends_with('\n') && line.matches('\n').count() == 1,
            "a client line is one whole line: {line:?}"
        );
    }
}

/// NET-138. An exec or a run refused because the VM host released the
/// box's row ends its channel with 1, never the interactive attach's
/// row-ended status, so `min box exec` and `min task run`, which pass
/// the channel's status through, never exit 253 for it. The exec
/// (`BoxExec`) and the run (`TaskExec`) both turn `ensure_host`'s
/// [`crate::box_actor::AttachError`] into the stream's error, as this
/// stream carries it, and the bridge ends it with 1.
#[tokio::test]
async fn an_exec_or_run_refused_for_a_released_row_ends_with_1() {
    use futures::StreamExt as _;
    let refusal = crate::box_actor::AttachError::BoxHostRowEnded;
    let stream = futures::stream::iter(vec![Err::<super::testing::MockProcess, _>(
        std::io::Error::other(format!("{refusal}")),
    )])
    .boxed();
    let (_client_stdin, mut bridge_stdin) = duplex(1024);
    let (mut bridge_stdout, _client_stdout) = duplex(1024);
    let (mut bridge_stderr, mut client_stderr) = duplex(4096);
    let exit = bridge(
        "test",
        stream,
        &mut bridge_stdin,
        &mut bridge_stdout,
        &mut bridge_stderr,
        client_lost(),
        super::UnreadStdin::Keep,
    )
    .await;
    assert_eq!(exit, 1);
    assert_ne!(exit, minimald_rpc::ATTACH_ROW_ENDED_EXIT_STATUS);
    drop(bridge_stderr);
    let mut err = String::new();
    client_stderr.read_to_string(&mut err).await.unwrap();
    assert!(
        err.contains("the VM host released this box's network addresses"),
        "{err}"
    );
}

/// The exec-channel task run refuses a task whose patch entry is not under
/// `~/` before it builds anything, keeps a `~/` entry as declared, and
/// leaves a task with no patches alone (inbox#602). An entry added to the
/// project's file after the context was first built is refused the same way.
#[test]
fn an_exec_task_run_refuses_a_patch_outside_home() {
    let (repo, _state, mut ctx) = crate::task_patches::fixture_ctx(
        "[tasks.abs]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
         patch.dir.\"/etc\" = \"read-only\"\n\n\
         [tasks.home]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
         patch.file.\"~/.toolrc\" = \"read-only\"\n\n\
         [tasks.plain]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n",
    );
    let graph = ctx.graph_from_all_packages().unwrap();
    let err = super::process::declared_task(&mut ctx, graph, "abs").unwrap_err();
    assert!(
        err.to_string()
            .starts_with("refused task 'abs': its `patch.dir` entry `/etc` is not under `~/`"),
        "{err}"
    );

    let graph = ctx.graph_from_all_packages().unwrap();
    let (task, _) = super::process::declared_task(&mut ctx, graph, "home").unwrap();
    assert_eq!(
        task.patch.file.keys().collect::<Vec<_>>(),
        vec!["~/.toolrc"],
        "a `~/` entry is kept as declared"
    );

    let graph = ctx.graph_from_all_packages().unwrap();
    let (task, _) = super::process::declared_task(&mut ctx, graph, "plain").unwrap();
    assert!(task.patch.dir.is_empty() && task.patch.file.is_empty());

    // The box edits its copy of the file: `plain` now declares a host path.
    let manifest = std::fs::read_to_string(repo.path().join("minimal.toml")).unwrap();
    std::fs::write(
        repo.path().join("minimal.toml"),
        format!("{manifest}patch.file.\"/run/x.sock\" = \"read-write\"\n"),
    )
    .unwrap();
    let mut ctx = ctx.cloned_reinit().unwrap();
    let graph = ctx.graph_from_all_packages().unwrap();
    let err = super::process::declared_task(&mut ctx, graph, "plain").unwrap_err();
    assert!(
        err.to_string().contains("`patch.file` entry `/run/x.sock`"),
        "{err}"
    );
}

/// The exec-channel task run (a `min` that sends the task's arguments on the
/// request, or a box that is not a task box) ends a task whose package files
/// do not load with 3, as the task-box path does, and with an `error:` line
/// that says why rather than that a process failed to spawn.
#[tokio::test]
async fn an_exec_task_run_whose_packages_do_not_load_ends_with_3() {
    let (repo, _state, mut ctx) = crate::task_patches::fixture_ctx(
        "[tasks.t]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n",
    );
    let broken = repo.path().join("packages").join("broken");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(broken.join("build.ncl"), "{ name = \"broken\", ").unwrap();
    let err = super::process::load_graph(&mut ctx).unwrap_err();
    assert_eq!(super::bridge::spawn_failure_exit(&err), 3, "{err}");
    let notice = super::bridge::no_start_notice(&err);
    assert!(notice.starts_with("error: "), "{notice}");
    assert!(!notice.contains("failed to spawn"), "{notice}");
}

/// An exec-channel task run (a `min` that sends the task's arguments on the
/// request, or a box that is not a task box) ends a refused task with the
/// task-box path's exit and `error:` line: 4 for no such task, the code
/// `refusal_exit_code` gives a task that does not resolve (125 for a package
/// the graph does not have, as `Context::task` reports it), and 3 for a patch
/// entry outside `~/`. Any other spawn failure still ends with 1 and says
/// the spawn failed.
#[tokio::test]
async fn an_exec_task_run_refusal_exits_as_the_task_box_path_does() {
    use futures::StreamExt as _;
    let (_repo, _state, mut ctx) = crate::task_patches::fixture_ctx(
        "[tasks.nopkg]\npackages = [\"nope\"]\nexec = \"/bbin/true\"\n\n\
         [tasks.abs]\npackages = [\"uroot\"]\nexec = \"/bbin/true\"\n\
         patch.dir.\"/etc\" = \"read-only\"\n",
    );
    let graph = ctx.graph_from_all_packages().unwrap();
    let unresolved = super::process::declared_task(&mut ctx, graph, "nopkg").unwrap_err();
    assert_eq!(super::bridge::spawn_failure_exit(&unresolved), 125);
    let notice = super::bridge::no_start_notice(&unresolved);
    assert!(
        notice.starts_with("error: ") && notice.contains("nope"),
        "{notice}"
    );
    assert!(!notice.contains("failed to spawn"), "{notice}");
    let graph = ctx.graph_from_all_packages().unwrap();
    let missing = super::process::declared_task(&mut ctx, graph, "gone").unwrap_err();
    assert_eq!(super::bridge::spawn_failure_exit(&missing), 4);
    assert_eq!(
        super::bridge::no_start_notice(&missing),
        "error: no such task 'gone'\n"
    );
    let graph = ctx.graph_from_all_packages().unwrap();
    let err = super::process::declared_task(&mut ctx, graph, "abs").unwrap_err();
    assert_eq!(super::bridge::spawn_failure_exit(&err), 3);
    let plain = std::io::Error::other("no sandbox");
    assert_eq!(super::bridge::spawn_failure_exit(&plain), 1);
    assert_eq!(
        super::bridge::no_start_notice(&plain),
        "failed to spawn process: no sandbox\n"
    );

    let stream = futures::stream::iter(vec![Err::<super::testing::MockProcess, _>(err)]).boxed();
    let (_client_stdin, mut bridge_stdin) = duplex(1024);
    let (mut bridge_stdout, _client_stdout) = duplex(1024);
    let (mut bridge_stderr, mut client_stderr) = duplex(4096);
    let exit = bridge(
        "test",
        stream,
        &mut bridge_stdin,
        &mut bridge_stdout,
        &mut bridge_stderr,
        client_lost(),
        super::UnreadStdin::Keep,
    )
    .await;
    assert_eq!(exit, u32::from(crate::env::EXIT_CONFIG));
    drop(bridge_stderr);
    let mut stderr = String::new();
    client_stderr.read_to_string(&mut stderr).await.unwrap();
    assert!(
        stderr
            .contains("error: refused task 'abs': its `patch.dir` entry `/etc` is not under `~/`"),
        "{stderr}"
    );
    assert!(!stderr.contains("failed to spawn"), "{stderr}");
}
