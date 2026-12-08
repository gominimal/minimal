//! Snapshot tests for the `view` half: render a fixed model into a
//! `TestBackend` buffer and compare against the checked-in snapshots.

// The in-process daemon's async bodies are deep: rustc's default query depth (128)
// overflows computing their layout (`queries overflow the depth limit!`), as the
// daemon crates themselves already declare.
#![recursion_limit = "256"]
use boxes::{NetworkMode, SessionId};
use chrono::DateTime;
use minimal::dash::app::{self, Detail, Model, Msg, SessionKey};
use minimal::dash::render;
use minimal::dash::rpc::HostData;
use ratatui::Terminal;
use ratatui::backend::TestBackend;

fn id(n: u128) -> SessionId {
    SessionId::parse_str(&format!("00000000-0000-0000-0000-{n:012x}")).unwrap()
}

fn entry(n: u128, name: Option<&str>, project: &str) -> minimald_rpc::ListSessionsEntry {
    minimald_rpc::ListSessionsEntry {
        id: id(n),
        name: name.map(str::to_owned),
        project_path: Some(paths::HostAbsPath::try_new(project).unwrap()),
        status: boxes::BoxState::Active,
        git: None,
        host_ip_enforcement: None,
        shared_port_collisions: Vec::new(),
        attrs: None,
    }
}

/// An entry backed by a git repository: branch in the sidebar row, repo
/// root in the detail Info section.
fn entry_with_git(
    n: u128,
    name: &str,
    project: &str,
    worktree: bool,
) -> minimald_rpc::ListSessionsEntry {
    let mut e = entry(n, Some(name), project);
    e.git = Some(Box::new(minimald_rpc::GitInfo {
        branch: "main".to_string(),
        repo_root: project.to_string(),
        is_worktree: worktree,
    }));
    e
}

fn host(label: &str, sessions: Vec<minimald_rpc::ListSessionsEntry>) -> HostData {
    HostData {
        label: label.to_string(),
        version: "0.1".to_string(),
        sessions,
    }
}

fn fixed_model(hosts: Vec<HostData>) -> Model {
    let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
        .unwrap()
        .to_utc();
    let mut model = Model::new(now);
    app::update(
        &mut model,
        Msg::Refreshed {
            ok: hosts,
            failed: Vec::new(),
            refused: None,
        },
    );
    model
}

fn record(name: Option<&str>, network: NetworkMode) -> boxes::Record {
    boxes::Record {
        id: id(1),
        name: name.map(str::to_owned),
        username: Some("chroma".to_string()),
        project_path: paths::HostAbsPath::try_new("/src/api").unwrap(),
        network,
        policy: boxes::BoxPolicy::default(),
        task_addresses: Vec::new(),
        box_addresses: None,
        status: boxes::BoxState::Active,
        reason: None,
        exit_code: None,
        signal: None,
        hooks_enabled: true,
        // A record that predates a launch of its box: the TUI's rows render
        // over whatever the record carries, and these carry no launch yet.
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

fn render(model: &mut Model) -> String {
    let backend = TestBackend::new(100, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| render::view(model, frame)).unwrap();
    format!("{}", terminal.backend())
}

#[test]
fn empty_list() {
    insta::assert_snapshot!(render(&mut fixed_model(vec![])));
}

#[test]
fn single_host() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![
            entry(1, Some("api-staging"), "/src/api"),
            entry(2, None, "/src/web"),
        ],
    )]);
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn two_hosts() {
    let mut model = fixed_model(vec![
        host("host", vec![entry(1, Some("api-staging"), "/src/api")]),
        host("vm", vec![entry(3, Some("bench"), "/src/bench")]),
    ]);
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn filtered() {
    let mut model = fixed_model(vec![
        host("host", vec![entry(1, Some("api-staging"), "/src/api")]),
        host("vm", vec![entry(3, Some("bench"), "/src/bench")]),
    ]);
    model.filter.input = "bench".to_string();
    model.clamp_cursor();
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn filtered_with_status() {
    // The status reserves the footer's right edge; it must not overdraw
    // the hints, long as they are with a filter applied.
    let mut model = fixed_model(vec![
        host("host", vec![entry(1, Some("api-staging"), "/src/api")]),
        host("vm", vec![entry(3, Some("bench"), "/src/bench")]),
    ]);
    model.filter.input = "bench".to_string();
    model.clamp_cursor();
    model.status = Some("refreshed".to_string());
    // Render with constrained width to exercise potential overlap between
    // the hints and the status.
    let backend = TestBackend::new(80, 30);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|frame| render::view(&mut model, frame))
        .unwrap();
    insta::assert_snapshot!(format!("{}", terminal.backend()));
}

#[test]
fn preview_section_with_screen_snapshot() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    // A synthetic live screen: a build log over a shell prompt, with one
    // styled line to exercise span grouping.
    let row = |text: &str| minimald_rpc::ScreenRow {
        cells: text
            .chars()
            .map(|ch| minimald_rpc::ScreenCell {
                ch,
                fg: None,
                bg: None,
                bold: false,
                italic: false,
                underline: false,
                reverse: false,
            })
            .collect(),
    };
    let mut bold_line = row("    Finished `dev` profile in 3m 04s");
    for cell in &mut bold_line.cells {
        cell.bold = true;
        cell.fg = Some("idx:2".to_string());
    }
    model.screens.insert(
        key,
        Ok(Some(minimald_rpc::ScreenSnapshot {
            rows: 4,
            cols: 44,
            cursor_row: Some(3),
            cursor_col: Some(2),
            lines: vec![
                row("$ cargo run"),
                row("    Compiling minimal v0.1 (1457 deps)…"),
                bold_line,
                row("$ "),
            ],
        })),
    );
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn detail_pane_with_policy() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::Declared(boxes::EgressPolicy {
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    allow_protocols: None,
                    deny_subnets: Some(vec!["192.168.0.0/16".to_string()]),
                }),
                ingress: Some(boxes::IngressPolicy {
                    port_mappings: vec![boxes::PortMapping {
                        external_port: 8080,
                        internal_port: 80,
                        proto: boxes::IpProto::Tcp,
                    }],
                    dynamic_allowed_range: None,
                    dynamic_ingress: None,
                }),
                credentialed_upstream: None,
            }),
            policy_error: None,
        },
    );
    // Focus the session.
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn detail_pane_names_a_declared_deny_all() {
    // Every allow list present and empty: the box declared deny-all, and the
    // pane names it as `min session policy` does instead of printing the
    // empty dimension rows as blankness.
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::Declared(boxes::EgressPolicy {
                    allow_subnets: Some(vec![]),
                    allow_dns_hosts: Some(vec![]),
                    allow_protocols: Some(vec![]),
                    deny_subnets: None,
                }),
                ingress: None,
                credentialed_upstream: None,
            }),
            policy_error: None,
        },
    );
    model.cursor = 1;
    let rendered = render(&mut model);
    assert!(rendered.contains("  deny-all "), "{rendered}");
    assert!(!rendered.contains("  subnets "), "{rendered}");
    assert!(!rendered.contains("dns hosts"), "{rendered}");
    // Unmarked: the box chose this deny-all, so it carries no `(default)`.
    assert!(!rendered.contains("(default)"), "{rendered}");
    insta::assert_snapshot!(rendered);
}

/// An undeclared box whose daemon resolves the allow-all default (before the
/// deny-all default is in force, behind the opt-out, or off an own address):
/// marked `allow-all (default)`, as `min session policy` prints it.
#[test]
fn detail_pane_marks_the_allow_all_default() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::AllowAll,
                ingress: None,
                credentialed_upstream: None,
            }),
            policy_error: None,
        },
    );
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

/// NET-134: a host-address box that declared a credentialed upstream shows
/// the lane in the pane, marked `(not in effect: host_ip box)`, in the row
/// text `min session policy` prints (one shared sessions function).
#[test]
fn detail_pane_marks_a_credentialed_upstream_lane_not_in_effect() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::HostNet)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::AllowAll,
                ingress: None,
                credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            }),
            policy_error: None,
        },
    );
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

/// BEP-085: a host-address box on a VM host reaches the Box Egress Proxy
/// through the host-side gate, so the pane shows its declared lane with no
/// not-in-effect mark. The box under the native `host` group keeps the mark
/// (see the test above).
#[test]
fn detail_pane_shows_a_host_ip_lane_in_effect_on_a_vm_host() {
    let mut model = fixed_model(vec![host(
        "vm",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "vm".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::HostNet)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::AllowAll,
                ingress: None,
                credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            }),
            policy_error: None,
        },
    );
    model.cursor = 1;
    let rendered = render(&mut model);
    assert!(
        rendered.contains("credentialed upstream  allowed to reach the Box Egress Proxy"),
        "{rendered}"
    );
    assert!(!rendered.contains("not in effect"), "{rendered}");
    insta::assert_snapshot!(rendered);
}

/// A daemon that predates `GetEffectiveSessionPolicy` refuses the RPC: the
/// pane keeps the record and names the failure rather than showing
/// "loading policy…" for an answer that never comes.
#[test]
fn detail_pane_names_an_unavailable_policy() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: None,
            policy_error: Some("request subsystem GetEffectiveSessionPolicy".to_string()),
        },
    );
    model.cursor = 1;
    let rendered = render(&mut model);
    assert!(rendered.contains("policy unavailable:"), "{rendered}");
    assert!(!rendered.contains("loading policy"), "{rendered}");
    assert!(rendered.contains("/src/api"), "{rendered}");
}

/// An own-address box with no egress declaration, under the deny-all
/// default: the pane shows what the gate enforces — `deny-all (default)` —
/// as `min session policy` does, not the bare declaration's allow-all.
#[test]
fn detail_pane_marks_the_deny_all_default() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::DenyAll,
                ingress: None,
                credentialed_upstream: None,
            }),
            policy_error: None,
        },
    );
    // Focus the session.
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

#[test]
fn detail_pane_shows_dynamic_ingress() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: Some(boxes::EffectiveBoxPolicy {
                egress: boxes::EffectiveEgress::Declared(boxes::EgressPolicy {
                    allow_subnets: Some(vec!["10.0.0.0/8".to_string()]),
                    allow_dns_hosts: None,
                    allow_protocols: None,
                    deny_subnets: Some(vec!["192.168.0.0/16".to_string()]),
                }),
                ingress: Some(boxes::IngressPolicy {
                    port_mappings: vec![boxes::PortMapping {
                        external_port: 8080,
                        internal_port: 80,
                        proto: boxes::IpProto::Tcp,
                    }],
                    dynamic_allowed_range: None,
                    dynamic_ingress: Some(boxes::DynamicIngress::Ask),
                }),
                credentialed_upstream: None,
            }),
            policy_error: None,
        },
    );
    // Focus the session.
    model.cursor = 1;
    insta::assert_snapshot!(render(&mut model));
}

/// Git info from the list RPC renders: the branch in the sidebar row
/// (TestBackend text — the glyph is what matters) and the repo root,
/// tagged as a worktree, in the detail Info section.
#[test]
fn sidebar_and_info_show_git_context() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![
            entry_with_git(1, "api-staging", "/src/api", false),
            entry_with_git(2, "web-wt", "/src/web-wt", true),
        ],
    )]);
    let rendered = render(&mut model);
    let api_row = rendered
        .lines()
        .find(|l| l.contains("api-staging"))
        .expect("session row");
    assert!(api_row.contains('⎇'), "branch glyph missing: {api_row}");
    assert!(api_row.contains("main"), "branch name missing: {api_row}");

    // Focus the worktree session: its repo root and the worktree tag
    // appear in the right column of the Info section.
    model.cursor = 2;
    let rendered = render(&mut model);
    assert!(
        rendered.contains("/src/web-wt (worktree)"),
        "worktree-tagged repo root missing:\n{rendered}"
    );
    // A plain repo root renders without the tag.
    model.cursor = 1;
    let rendered = render(&mut model);
    let info_row = rendered
        .lines()
        .find(|l| l.contains("repo"))
        .expect("repo row in info section");
    assert!(
        info_row.contains("/src/api"),
        "repo root missing: {info_row}"
    );
    assert!(
        !info_row.contains("worktree"),
        "plain repo must not be tagged: {info_row}"
    );
    // The branch repeats in the Info section at full fidelity, alongside
    // the repo root it came from in the sidebar.
    let branch_row = rendered
        .lines()
        .find(|l| l.contains("branch"))
        .expect("branch row in info section");
    assert!(
        branch_row.contains("main"),
        "branch name missing: {branch_row}"
    );
}

/// The Info section's net row spells the mode the way the rest of the CLI
/// does (`--network` values, `min session policy`): `own_ip`, not a Rust
/// enum name.
#[test]
fn detail_pane_spells_the_network_mode_word() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("api-staging"), "/src/api")],
    )]);
    let key = SessionKey {
        host: "host".to_string(),
        id: id(1),
    };
    model.details.insert(
        key,
        Detail {
            record: Some(record(Some("api-staging"), NetworkMode::OwnIp)),
            policy: None,
            policy_error: None,
        },
    );
    model.cursor = 1;
    let rendered = render(&mut model);
    let net_row = rendered
        .lines()
        .find(|l| l.contains("net "))
        .unwrap_or_else(|| panic!("net row missing:\n{rendered}"));
    assert!(
        net_row.contains("net     own_ip"),
        "net row must spell the mode word, got: {net_row}"
    );
    assert!(!net_row.contains("OwnIp"), "net row: {net_row}");
}

/// A session with no git info renders neither a repo nor a branch row,
/// keeping the Info column layout byte-identical to pre-git renders.
#[test]
fn info_section_omits_git_rows_without_git_info() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry(1, Some("plain"), "/src/plain")],
    )]);
    let rendered = render(&mut model);
    assert!(
        !rendered.lines().any(|l| l.contains("repo")),
        "repo row leaked into a no-git render:\n{rendered}"
    );
    assert!(
        !rendered.lines().any(|l| l.contains("branch")),
        "branch row leaked into a no-git render:\n{rendered}"
    );
}

/// A branch name longer than the sidebar truncates with `…` instead of
/// pushing the network label and activity indicator off the right edge.
#[test]
fn sidebar_truncates_a_long_branch() {
    let mut model = fixed_model(vec![host(
        "host",
        vec![entry_with_git(1, "api", "/src/api", false)],
    )]);
    let long_branch = format!("feature/{}", "x".repeat(120));
    model.hosts[0].sessions[0].git.as_mut().unwrap().branch = long_branch;
    model.details.insert(
        SessionKey {
            host: "host".to_string(),
            id: id(1),
        },
        Detail {
            record: Some(record(Some("api"), NetworkMode::OwnIp)),
            policy: None,
            policy_error: None,
        },
    );
    let rendered = render(&mut model);
    let row = rendered
        .lines()
        .find(|l| l.contains('⎇'))
        .unwrap_or_else(|| panic!("branch row missing:\n{rendered}"));
    assert!(row.contains('…'), "branch must be truncated: {row}");
    assert!(
        !row.contains(&"x".repeat(20)),
        "full branch must not fit: {row}"
    );
    // The right-aligned cells survive truncation.
    assert!(row.contains("own_ip"), "network label clipped: {row}");
}

/// A session with fresh stdout renders its activity spinner in the sidebar
/// (TestBackend text, not a stored snapshot — the glyph is what matters).
#[test]
fn sidebar_shows_activity_indicator_for_recent_stdout() {
    let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
        .unwrap()
        .to_utc();
    let mut hot = entry(1, Some("busy"), "/src/busy");
    hot.attrs = Some(minimald_rpc::RunningSessionAttrs {
        last_stdout: Some(now - chrono::Duration::seconds(2)),
        last_stdin: None,
        title: None,
        audible_bell: None,
        visual_bell: None,
    });
    let mut model = fixed_model(vec![host("host", vec![hot])]);
    model.now = now;
    assert!(render(&mut model).contains('◐'));
}

/// An unacknowledged bell renders `●`; focusing the session acknowledges
/// it (covered at the model level), so the glyph disappears on the next
/// render.
#[test]
fn sidebar_shows_bell_indicator() {
    let now = DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
        .unwrap()
        .to_utc();
    let mut ringing = entry(1, Some("loud"), "/src/loud");
    ringing.attrs = Some(minimald_rpc::RunningSessionAttrs {
        last_stdout: None,
        last_stdin: None,
        title: None,
        audible_bell: Some(minimald_rpc::Bell {
            count: 1,
            last: now,
        }),
        visual_bell: None,
    });
    let mut model = fixed_model(vec![host("host", vec![ringing])]);
    model.now = now;
    assert!(render(&mut model).contains('●'));
    // Host headers also render ● (health); the bell assert above counts
    // on both. After focusing the session, its bell is acknowledged and only
    // the header dot remains — check the session row specifically.
    model.cursor = 1;
    minimal::dash::app::update(
        &mut model,
        Msg::Key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Enter,
            crossterm::event::KeyModifiers::NONE,
        )),
    );
    let rendered = render(&mut model);
    let row = rendered
        .lines()
        .find(|l| l.contains("loud"))
        .expect("session row");
    assert!(!row.contains('●'), "bell must clear on focus: {row}");
}

/// The sidebar scrolls so the cursor's row is always drawn: with more
/// sessions than the pane has rows, moving the cursor to the last session
/// must bring it (and its selection marker) into view.
#[test]
fn sidebar_scrolls_to_keep_the_cursor_visible() {
    // 40 sessions overflow the ~25-row list pane.
    let sessions = (0..40)
        .map(|n| entry(n, Some(&format!("s{n:02}")), "/src/x"))
        .collect();
    let mut model = fixed_model(vec![host("host", sessions)]);
    model.cursor = model.visible_rows().len() - 1;
    let rendered = render(&mut model);
    assert!(
        rendered.contains("▸ s39"),
        "the cursor's row must be drawn:\n{rendered}"
    );
    // And the top of the list has scrolled away.
    assert!(
        !rendered.lines().any(|l| l.contains("s00")),
        "s00 should be scrolled off:\n{rendered}"
    );
}

/// A host whose refresh failed keeps its group header, marked
/// unreachable (red health dot), instead of vanishing from the sidebar.
#[test]
fn sidebar_marks_a_failed_host_unreachable() {
    let mut model = fixed_model(vec![
        host("host", vec![entry(1, Some("api"), "/src/api")]),
        host("vm", vec![entry(3, Some("bench"), "/src/bench")]),
    ]);
    app::update(
        &mut model,
        Msg::Refreshed {
            ok: vec![host("host", vec![entry(1, Some("api"), "/src/api")])],
            failed: vec!["vm".to_string()],
            refused: None,
        },
    );
    let rendered = render(&mut model);
    let header = rendered
        .lines()
        .find(|l| l.contains("vm"))
        .expect("vm group header must survive");
    assert!(
        header.contains("unreachable"),
        "expected the unreachable mark: {header}"
    );
}

/// A provider whose daemon is another build gets its own group, marked
/// refused beside its daemon's version, and with the cursor on that group
/// the detail pane shows the refusal. The other provider keeps its sessions
/// (gominimal/inbox#1143).
#[test]
fn a_refused_provider_shows_its_refusal() {
    let mut model = fixed_model(vec![host("host", vec![entry(1, Some("api"), "/src/api")])]);
    app::update(
        &mut model,
        Msg::Refreshed {
            ok: vec![host("host", vec![entry(1, Some("api"), "/src/api")])],
            failed: Vec::new(),
            refused: Some(vec![minimal::dash::rpc::RefusedHost {
                label: "vm".to_string(),
                daemon_version: Some("0.0.1".to_string()),
                message: "This min is 0.1, and the minimald on local-minvmd0 is 0.0.1. \
                          Run `min host stop local-minvmd0` to stop each running box on \
                          local-minvmd0 and then its daemon."
                    .to_string(),
            }]),
        },
    );
    // Rows: host header, api, vm header.
    model.cursor = 2;
    insta::assert_snapshot!(render(&mut model));
}

/// A long daemon version is cut in the refused row, and `refused` still
/// shows (gominimal/inbox#1143).
#[test]
fn a_refused_provider_with_a_long_version_keeps_its_label() {
    let mut model = fixed_model(vec![host("host", vec![entry(1, Some("api"), "/src/api")])]);
    app::update(
        &mut model,
        Msg::Refreshed {
            ok: vec![host("host", vec![entry(1, Some("api"), "/src/api")])],
            failed: Vec::new(),
            refused: Some(vec![minimal::dash::rpc::RefusedHost {
                label: "vm".to_string(),
                daemon_version: Some("0.5.0-dev.12.g86ce5c3a".to_string()),
                message: "This min is 0.1, and the minimald on local-minvmd0 is \
                          0.5.0-dev.12.g86ce5c3a."
                    .to_string(),
            }]),
        },
    );
    let rendered = render(&mut model);
    let row = rendered
        .lines()
        .find(|l| l.contains("▼ vm"))
        .expect("the vm row is drawn");
    assert!(row.contains("refused"), "the label was cut: {row}");
    insta::assert_snapshot!(rendered);
}
