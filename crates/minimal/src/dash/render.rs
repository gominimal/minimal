//! The `view` half of the Elm loop: pure ratatui rendering of [`Model`].
//! No side effects, no daemon calls.

use chrono::Utc;
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::dash::app::{
    Action, CreateField, Model, Row, SessionKey, display_name_of, network_mode_label,
};

/// Render the whole frame: sidebar left, detail pane right, footer line at
/// the bottom. Takes `&mut Model` because the sidebar adjusts the model's
/// scroll offset to keep the cursor inside its viewport.
pub fn view(model: &mut Model, frame: &mut Frame) {
    let [main, footer] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());
    let [sidebar, detail] =
        Layout::horizontal([Constraint::Percentage(32), Constraint::Percentage(68)]).areas(main);

    render_sidebar(model, frame, sidebar);
    render_detail(model, frame, detail);
    render_footer(model, frame, footer);
}

/// Truncate `s` to at most `w` display columns, appending `…` when cut.
fn truncate(s: &str, w: usize) -> String {
    // w == 0 must yield the empty string: the ellipsis alone is one column
    // and would overflow a zero-width allocation.
    if w == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(s) <= w {
        return s.to_string();
    }
    let budget = w.saturating_sub(1);
    let mut used = 0;
    let cut: String = s
        .chars()
        .map_while(|ch| {
            let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
            (used + cw <= budget).then(|| {
                used += cw;
                ch
            })
        })
        .collect();
    format!("{cut}…")
}

/// Truncate `s` to at most `w` display columns (appending `…` when cut), or
/// pad it with trailing spaces to exactly `w`. Widths are terminal display
/// widths, so CJK/emoji session names don't misalign the sidebar.
fn pad_truncate(s: &str, w: usize) -> String {
    let out = truncate(s, w);
    let pad = w.saturating_sub(UnicodeWidthStr::width(out.as_str()));
    format!("{out}{}", " ".repeat(pad))
}

/// A refused provider's status in `width` columns: `v<version> refused`.
/// The version is cut to make room, so `refused` always shows when it fits
/// at all. A daemon that gave no version shows `refused` alone.
fn refused_status(version: &str, width: usize) -> String {
    const LABEL: &str = " refused";
    if version.is_empty() {
        return LABEL.trim_start().to_string();
    }
    // `v`, at least one column of the version, and the label.
    let room = width.saturating_sub(1 + LABEL.len());
    if room == 0 {
        return LABEL.trim_start().to_string();
    }
    format!("v{}{LABEL}", truncate(version, room))
}

fn render_sidebar(model: &mut Model, frame: &mut Frame, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .padding(ratatui::widgets::Padding::horizontal(1));
    let inner = block.inner(area);
    let inner_width = inner.width as usize;
    frame.render_widget(block, area);

    // The centered logo and its separator pin to the top, with the filter
    // line and its own separator beneath per the spec's layout mock (dim
    // while the filter isn't being edited); the session list scrolls
    // underneath.
    let [logo_area, filter_area, list_area] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Min(1),
    ])
    .areas(inner);
    // The logo uses Legacy Computing diagonal blocks (U+1FB40..U+1FB5F) for
    // cleaner slanted stripes; those codepoints are missing from some
    // terminal fonts. If that turns out to hurt in practice, the Geometric
    // Shapes fallback (renders almost everywhere) is "▃◥◣◥◣ M I N I M A L".
    let logo_lines = vec![
        Line::styled(
            "▃🭕🭏🭕🭏 M I N I M A L",
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Line::styled("─".repeat(inner_width), Style::default().fg(Color::Gray)),
    ];
    frame.render_widget(
        Paragraph::new(logo_lines).alignment(Alignment::Center),
        logo_area,
    );
    let filter_style = if model.filter.editing {
        Style::default()
    } else {
        Style::default().fg(Color::Gray)
    };
    let filter_lines = vec![
        Line::from(vec![
            Span::styled("/ ", filter_style),
            Span::styled(
                if model.filter.editing {
                    format!("{}▏", model.filter.input)
                } else {
                    model.filter.input.clone()
                },
                filter_style,
            ),
        ]),
        Line::styled("─".repeat(inner_width), Style::default().fg(Color::Gray)),
    ];
    frame.render_widget(Paragraph::new(filter_lines), filter_area);

    let rows = model.visible_rows();
    // Keep the cursor inside the viewport: with no scroll offset it (and
    // the sessions d/r would act on) can sit on rows nobody can see.
    let height = usize::from(list_area.height);
    if model.cursor < model.scroll {
        model.scroll = model.cursor;
    } else if height > 0 && model.cursor >= model.scroll + height {
        model.scroll = model.cursor + 1 - height;
    }
    model.scroll = model.scroll.min(rows.len().saturating_sub(height));

    let mut lines: Vec<Line> = Vec::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        let selected = i == model.cursor;
        let line = match row {
            Row::HostHeader(p) => {
                let host = &model.hosts[*p];
                let arrow = if host.collapsed { "▸" } else { "▼" };
                // The dot is the group's health mark: green while the last
                // refresh reached the daemon, red once it drops or the
                // version gate refused it.
                let width =
                    inner_width.saturating_sub(UnicodeWidthStr::width(host.label.as_str()) + 7);
                let (status, dot) = match (&host.refused, host.reachable) {
                    (Some(_), _) => (refused_status(&host.version, width), Color::Red),
                    (None, true) => (format!("v{}", host.version), Color::Green),
                    (None, false) => ("unreachable".to_string(), Color::Red),
                };
                let status = pad_truncate(&status, width);
                Line::from(vec![
                    Span::styled(
                        format!("{arrow} {}  ", host.label),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(status, Style::default().fg(Color::Gray)),
                    Span::styled(" ●", Style::default().fg(dot)),
                ])
            }
            Row::Session(key) => {
                let Some(entry) = model.entry(key) else {
                    continue;
                };
                let name = display_name_of(entry);
                let indicator = model.indicator(key);
                // The list RPC carries no network mode; it fills in once
                // the session's detail has been fetched.
                let net = model
                    .details
                    .get(key)
                    .and_then(|d| d.record.as_ref())
                    .map(|r| network_mode_label(r.network))
                    .unwrap_or("-");
                // Selected rows get a `▸` marker and bold text; unselected
                // rows indent past the marker. Indicator stays flush right.
                // The row must total exactly `inner_width` columns: one over
                // and the terminal swallows the indicator cell at the right
                // edge (this was the "no activity indicator" bug).
                let marker = if selected { "▸ " } else { "  " };
                // Branch segment (` ⎇ feature` + two-space gutter) only
                // when the daemon answered git info; skipping it entirely
                // keeps the no-git layout byte-identical to before. Cap it
                // to whatever the row can spare after the right-aligned
                // network/indicator block, so a long branch name truncates
                // instead of pushing those cells off the right edge.
                let right = format!("{net} {indicator:>2}");
                let max_branch_width =
                    inner_width.saturating_sub(UnicodeWidthStr::width(right.as_str()) + 2);
                let branch = entry
                    .git
                    .as_ref()
                    .map(|g| format!(" ⎇ {}", g.branch))
                    .filter(|_| max_branch_width > UnicodeWidthStr::width(" ⎇ "))
                    .map(|b| truncate(&b, max_branch_width))
                    .unwrap_or_default();
                let right_w = UnicodeWidthStr::width(right.as_str())
                    + if branch.is_empty() {
                        0
                    } else {
                        UnicodeWidthStr::width(branch.as_str()) + 2
                    };
                let left = pad_truncate(
                    &format!("  {marker}{name}"),
                    inner_width.saturating_sub(right_w),
                );
                let gap = inner_width
                    .saturating_sub(UnicodeWidthStr::width(left.as_str()))
                    .saturating_sub(right_w);
                let name_span = Span::styled(
                    format!("{left}{}", " ".repeat(gap)),
                    if selected {
                        Style::default().add_modifier(Modifier::BOLD)
                    } else {
                        Style::default()
                    },
                );
                let mut spans = vec![name_span];
                if !branch.is_empty() {
                    spans.push(Span::styled(branch, Style::default().fg(Color::Gray)));
                    spans.push(Span::raw("  "));
                }
                spans.push(Span::styled(
                    net.to_string(),
                    Style::default().fg(Color::Gray),
                ));
                spans.push(Span::styled(
                    format!(" {indicator:>2}"),
                    Style::default().fg(Color::Yellow),
                ));
                Line::from(spans)
            }
        };
        lines.push(line);
    }
    if rows.is_empty() {
        lines.push(Line::styled(
            "no sessions (n to create)",
            Style::default().fg(Color::Gray),
        ));
    }
    frame.render_widget(
        Paragraph::new(lines).scroll((model.scroll as u16, 0)),
        list_area,
    );
}

/// A dim section divider with a centered-left label, e.g.
/// `─ Policy ─────────────`.
fn divider(label: &str, width: u16) -> Line<'static> {
    let head = format!("─ {label} ");
    Line::styled(
        format!(
            "{head}{}",
            "─".repeat((width as usize).saturating_sub(head.chars().count()))
        ),
        Style::default().fg(Color::Gray),
    )
}

fn render_detail(model: &Model, frame: &mut Frame, area: Rect) {
    // The detail pane is one vertical stack: Info fields, a Policy section,
    // then the live Preview filling the rest. No tabs.
    let focused = model.focused();
    let mut block = Block::default()
        .borders(Borders::ALL)
        .padding(ratatui::widgets::Padding::horizontal(1));
    if let Some(ref key) = focused {
        let name = model.display_name(key);
        let id = key.id.to_string();
        let short = id.split('-').next().unwrap_or(&id);
        block = block.title(Line::from(vec![
            Span::styled(
                format!(" {name} "),
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("· {short} "), Style::default().fg(Color::Gray)),
        ]));
    }

    let Some(key) = focused else {
        // A refused provider's row has no session to show. The pane shows
        // the refusal instead: the row has no room for both builds and the
        // next step.
        if let Some(Row::HostHeader(p)) = model.cursor_row()
            && let Some(host) = model.hosts.get(p)
            && let Some(refusal) = &host.refused
        {
            let block = block.title(Line::styled(
                format!(" {} · refused ", host.label),
                Style::default().add_modifier(Modifier::BOLD),
            ));
            frame.render_widget(
                Paragraph::new(refusal.as_str())
                    .wrap(Wrap { trim: true })
                    .block(block),
                area,
            );
            return;
        }
        frame.render_widget(
            Paragraph::new("no session selected")
                .style(Style::default().fg(Color::Gray))
                .block(block),
            area,
        );
        return;
    };
    let inner = block.inner(area);
    frame.render_widget(block, area);

    // Fixed-size sections first; Preview takes the remainder. The policy
    // section is sized by its WRAPPED height — the lines render wrapped,
    // and sizing by the unwrapped count would clip long lines — and
    // capped so an over-long policy clips itself instead of collapsing
    // the preview to one row.
    const INFO_HEIGHT: u16 = 4;
    let policy_height = wrapped_height(&policy_lines(model, &key), inner.width)
        .min(usize::from(inner.height.saturating_sub(INFO_HEIGHT + 5)))
        .max(1) as u16;
    let [
        info_area,
        policy_div,
        policy_area,
        preview_div,
        preview_area,
    ] = Layout::vertical([
        Constraint::Length(INFO_HEIGHT),
        Constraint::Length(1),
        Constraint::Length(policy_height),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(inner);
    render_info(model, &key, frame, info_area);
    frame.render_widget(Paragraph::new(divider("Policy", inner.width)), policy_div);
    render_policy(model, &key, frame, policy_area);
    frame.render_widget(
        Paragraph::new(divider("Preview (live screen snapshot)", inner.width)),
        preview_div,
    );
    render_preview_body(model, &key, frame, preview_area);
}

/// The number of terminal rows `lines` occupy when wrapped to `width`.
fn wrapped_height(lines: &[Line], width: u16) -> usize {
    let w = usize::from(width).max(1);
    lines
        .iter()
        .map(|line| line.width().max(1).div_ceil(w))
        .sum::<usize>()
        .max(1)
}

/// Shorten the user's home directory prefix to `~`, the way the spec's
/// mock renders project paths (`~/src/api`). The match must land on a
/// path boundary: `/home/norrie-scratch` is not under `/home/norrie`.
fn shorten_home(path: &str) -> String {
    let Some(home) = dirs::home_dir().and_then(|h| h.to_str().map(str::to_owned)) else {
        return path.to_string();
    };
    if path == home {
        return "~".to_string();
    }
    match path.strip_prefix(&home) {
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    }
}

fn render_info(model: &Model, key: &SessionKey, frame: &mut Frame, area: Rect) {
    let detail = model.details.get(key);
    let entry = model.entry(key);

    // Two-column field layout, per the spec's mock:
    //   project  ~/src/api    net   own_ip
    //   user     chroma       idle  12s
    //   title    vim: …
    //   bells    ●2 (last 3m)
    let project = entry
        .and_then(|e| e.project_path.as_ref())
        .map(|p| shorten_home(p.as_utf8_path().as_str()))
        .unwrap_or_else(|| "?".to_string());
    let user = detail
        .and_then(|d| d.record.as_ref())
        .and_then(|r| r.username.clone())
        .unwrap_or_else(|| "?".to_string());
    let title = entry
        .and_then(|e| e.attrs.as_ref())
        .and_then(|a| a.title.as_ref())
        .map(|t| t.value.clone())
        .unwrap_or_else(|| "-".to_string());
    // The repo's toplevel, tagged when the project lives in a linked
    // worktree (its .git lives in the main repo). Absent entirely for
    // non-repo projects so their layout doesn't shift.
    let repo = entry.and_then(|e| e.git.as_ref()).map(|g| {
        let root = shorten_home(&g.repo_root);
        match g.is_worktree {
            true => format!("{root} (worktree)"),
            false => root,
        }
    });
    // The branch repeats in the Info column at full fidelity, where the
    // sidebar's tight truncation budget may have clipped it.
    let branch = entry.and_then(|e| e.git.as_ref()).map(|g| g.branch.clone());
    let left = [
        ("project", project),
        ("user", user),
        ("title", title),
        ("bells", bell_text(model, key)),
    ];
    let net = detail
        .and_then(|d| d.record.as_ref())
        .map(|r| r.network.word().to_string())
        .unwrap_or_else(|| "?".to_string());
    // The Info section is four rows tall: runtime facts first, then the
    // git context fills the right column's spare rows.
    let mut right = vec![("net", net), ("idle", idle_text(model, key))];
    if let Some(repo) = repo {
        right.push(("repo", repo));
    }
    if let Some(branch) = branch {
        right.push(("branch", branch));
    }

    // Left column takes half the pane; the right column starts after a
    // two-space gutter. Labels are dim in both columns.
    let dim = Style::default().fg(Color::Gray);
    let left_w = (area.width as usize) / 2;
    let lines: Vec<Line> = (0..left.len().max(right.len()))
        .map(|i| {
            let mut spans = Vec::new();
            match left.get(i) {
                Some((label, value)) => {
                    spans.push(Span::styled(pad_truncate(label, 8), dim));
                    spans.push(Span::raw(pad_truncate(value, left_w.saturating_sub(8))));
                }
                None => spans.push(Span::raw(" ".repeat(left_w))),
            }
            if let Some((label, value)) = right.get(i) {
                spans.push(Span::raw("  "));
                // Eight-wide to match the left column: the six-wide gutter
                // left the six-char "branch" label flush against its value.
                spans.push(Span::styled(pad_truncate(label, 8), dim));
                spans.push(Span::raw(value.clone()));
            }
            Line::from(spans)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn idle_text(model: &Model, key: &SessionKey) -> String {
    let Some(attrs) = model.entry(key).and_then(|e| e.attrs.as_ref()) else {
        return "-".to_string();
    };
    let last = [attrs.last_stdout, attrs.last_stdin]
        .into_iter()
        .flatten()
        .max();
    match last {
        None => "-".to_string(),
        Some(t) => format_duration(model.now.signed_duration_since(t)),
    }
}

/// Bells in the spec mock's form: `●2 (last 3m)` — total count across
/// audible and visual bells, and the age of the most recent one.
fn bell_text(model: &Model, key: &SessionKey) -> String {
    let Some(attrs) = model.entry(key).and_then(|e| e.attrs.as_ref()) else {
        return "-".to_string();
    };
    let bells: Vec<&minimald_rpc::Bell> = [&attrs.audible_bell, &attrs.visual_bell]
        .into_iter()
        .flatten()
        .collect();
    if bells.is_empty() {
        return "-".to_string();
    }
    let count: usize = bells.iter().map(|b| b.count).sum();
    let last = bells.iter().map(|b| b.last).max().unwrap_or_else(Utc::now);
    format!(
        "●{count} (last {})",
        format_duration(model.now.signed_duration_since(last))
    )
}

/// Render a duration as a compact age ("12s", "3m 04s", "2h 10m").
fn format_duration(d: chrono::Duration) -> String {
    let secs = d.num_seconds().max(0);
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m {:02}s", secs / 60, secs % 60),
        _ => format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60),
    }
}

fn render_policy(model: &Model, key: &SessionKey, frame: &mut Frame, area: Rect) {
    frame.render_widget(
        Paragraph::new(policy_lines(model, key)).wrap(Wrap { trim: false }),
        area,
    );
}

/// The Policy section's lines. The stacked layout sizes the section by
/// these lines' wrapped height ([`wrapped_height`]), so height and
/// content can't drift apart.
fn policy_lines(model: &Model, key: &SessionKey) -> Vec<Line<'static>> {
    let detail = model.details.get(key);
    let record = detail.and_then(|d| d.record.as_ref());
    let network = record.map(|r| r.network);
    // BEP-085: the credentialed-upstream row reads the box's host kind, from
    // the sidebar group the box is listed under.
    let host_kind = crate::dash::rpc::host_kind_of_label(&key.host);
    let mut lines: Vec<Line> = Vec::new();

    if network == Some(boxes::NetworkMode::NoNet) {
        // A none box has no network, so it can carry no egress or ingress
        // declaration at all — nothing here would describe anything real.
        lines.push(Line::styled(
            "This box has no network (--network none)",
            Style::default().fg(Color::Gray),
        ));
        // A lane the box declared is still shown, marked as not in effect,
        // as `min session policy` shows it (NET-134).
        if let Some(network) = network
            && detail
                .and_then(|d| d.policy.as_ref())
                .is_some_and(|p| p.credentialed_upstream.is_some())
        {
            lines.push(Line::raw(format!(
                "  {}",
                boxes::CredentialedUpstream::policy_row(network, host_kind)
            )));
        }
    } else {
        match detail.and_then(|d| d.policy.as_ref()) {
            None => match detail.and_then(|d| d.policy_error.as_deref()) {
                // Named, not left loading: an older daemon without the
                // effective-policy RPC lands here, and "loading" would wait
                // on an answer that never comes.
                Some(error) => lines.push(Line::styled(
                    format!("policy unavailable: {error}"),
                    Style::default().fg(Color::Yellow),
                )),
                None => lines.push(Line::styled(
                    "loading policy…",
                    Style::default().fg(Color::Gray),
                )),
            },
            Some(policy) => {
                lines.push(Line::styled(
                    "egress",
                    Style::default().add_modifier(Modifier::BOLD),
                ));
                // The verdict by name, from the same `boxes` helper
                // `min session policy` prints: a default marked as one, a
                // declared deny-all unmarked (the box chose it), never rows
                // of blankness.
                if let Some(label) = policy.egress.summary_label() {
                    lines.push(Line::raw(format!("  {label}")));
                } else if let boxes::EffectiveEgress::Declared(egress) = &policy.egress {
                    policy_list(&mut lines, "subnets", &egress.allow_subnets);
                    policy_list(&mut lines, "dns hosts", &egress.allow_dns_hosts);
                    match &egress.allow_protocols {
                        None => lines.push(Line::raw("  protocols  allow-all")),
                        Some(protos) => lines.push(Line::raw(format!(
                            "  protocols  {}",
                            protos
                                .iter()
                                .map(|p| p.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))),
                    }
                    // The denied ranges are subtractive — carved out of
                    // what the allow fields admit — so unlike the allow
                    // fields an unset row means "nothing denied", not
                    // "allow-all".
                    match &egress.deny_subnets {
                        None => lines.push(Line::raw("  deny subnets  (none)")),
                        Some(subnets) => {
                            lines.push(Line::raw(format!("  deny subnets  {}", subnets.join(", "))))
                        }
                    }
                }
                // The credentialed-upstream lane (NET-134), in the row text
                // `min session policy` prints: shown whenever the box
                // declared it, marked where its mode leaves it without
                // effect. A mode not yet loaded prints the unmarked row.
                if policy.credentialed_upstream.is_some() {
                    let row = network.map_or_else(
                        || boxes::CredentialedUpstream::POLICY_ROW.to_string(),
                        |network| boxes::CredentialedUpstream::policy_row(network, host_kind),
                    );
                    lines.push(Line::raw(format!("  {row}")));
                }
                // Ingress is an own-address surface: the switch's static
                // forwarder is the only per-session ingress minimald applies,
                // and a host-address box shares its host's namespace, so
                // there is no per-session ingress policy to show for it.
                if network != Some(boxes::NetworkMode::HostNet) {
                    lines.push(Line::styled(
                        "ingress",
                        Style::default().add_modifier(Modifier::BOLD),
                    ));
                    match &policy.ingress {
                        None => lines.push(Line::raw("  deny-all")),
                        Some(ingress) => {
                            if ingress.port_mappings.is_empty()
                                && ingress.dynamic_allowed_range.is_none()
                                && ingress.dynamic_ingress.is_none()
                            {
                                lines.push(Line::raw("  deny-all"));
                            }
                            for mapping in &ingress.port_mappings {
                                lines.push(Line::raw(format!(
                                    "  {}  :{} → :{}",
                                    mapping.proto, mapping.external_port, mapping.internal_port
                                )));
                            }
                            if let Some((lo, hi)) = ingress.dynamic_allowed_range {
                                lines.push(Line::raw(format!("  dynamic ports  {lo}–{hi}")));
                            }
                            if let Some(mode) = ingress.dynamic_ingress {
                                lines.push(Line::raw(format!("  dynamic ingress  {mode}")));
                            }
                        }
                    }
                }
            }
        }
    }

    lines
}

fn policy_list(lines: &mut Vec<Line>, label: &str, values: &Option<Vec<String>>) {
    match values {
        None => lines.push(Line::raw(format!("  {label}  allow-all"))),
        // Present and empty grants nothing in its dimension — the shape an
        // absent destination list resolves to (NET-074) — and is spelled
        // `(none)`, the spelling `min session policy` prints, never a blank
        // value.
        Some(values) if values.is_empty() => lines.push(Line::raw(format!("  {label}  (none)"))),
        Some(values) => lines.push(Line::raw(format!("  {label}  {}", values.join(", ")))),
    }
}

/// The Preview section's body (its divider is drawn by [`render_detail`]).
fn render_preview_body(model: &Model, key: &SessionKey, frame: &mut Frame, area: Rect) {
    let Some(fetch) = model.screens.get(key) else {
        frame.render_widget(
            Paragraph::new("loading preview…").style(Style::default().fg(Color::Gray)),
            area,
        );
        return;
    };
    match fetch {
        Err(e) => {
            // A subsystem refusal means the running daemon predates
            // GetSessionScreen; everything else is transient.
            let text = if e.contains("request subsystem") {
                "preview unavailable: this minimald is too old — restart it (min host stop <host>)"
                    .to_string()
            } else {
                format!("preview unavailable: {e}")
            };
            frame.render_widget(
                Paragraph::new(text)
                    .style(Style::default().fg(Color::Red))
                    .wrap(Wrap { trim: false }),
                area,
            );
        }
        Ok(None) => {
            frame.render_widget(
                Paragraph::new("session not active — enter to attach")
                    .style(Style::default().fg(Color::Gray)),
                area,
            );
        }
        Ok(Some(snapshot)) => {
            let text = snapshot_to_text(snapshot);
            // If the session's terminal is taller than the pane, scroll so
            // the session's cursor row stays visible.
            let visible_height = area.height as usize;
            let offset = match snapshot.cursor_row {
                Some(cursor) if snapshot.rows as usize > visible_height => {
                    let cursor = cursor as usize;
                    cursor
                        .saturating_sub(visible_height.saturating_sub(1))
                        .min(snapshot.rows as usize - visible_height) as u16
                }
                _ => 0,
            };
            frame.render_widget(Paragraph::new(text).scroll((offset, 0)), area);
        }
    }
}

/// Convert a wire [`ScreenSnapshot`](minimald_rpc::ScreenSnapshot) into
/// styled ratatui text, grouping runs of identically styled cells into one
/// span per run.
fn snapshot_to_text(snapshot: &minimald_rpc::ScreenSnapshot) -> Text<'static> {
    let lines: Vec<Line> = snapshot
        .lines
        .iter()
        .map(|row| {
            let mut spans: Vec<Span> = Vec::new();
            let mut current = String::new();
            let mut current_style = None;
            for cell in &row.cells {
                let style = cell_style(cell);
                if Some(style) != current_style {
                    if !current.is_empty() {
                        spans.push(Span::styled(
                            std::mem::take(&mut current),
                            current_style.unwrap_or_default(),
                        ));
                    }
                    current_style = Some(style);
                }
                current.push(cell.ch);
            }
            if !current.is_empty() {
                spans.push(Span::styled(current, current_style.unwrap_or_default()));
            }
            Line::from(spans)
        })
        .collect();
    Text::from(lines)
}

fn cell_style(cell: &minimald_rpc::ScreenCell) -> Style {
    let mut style = Style::default();
    if let Some(fg) = &cell.fg {
        style = style.fg(wire_color(fg));
    }
    if let Some(bg) = &cell.bg {
        style = style.bg(wire_color(bg));
    }
    if cell.bold {
        style = style.add_modifier(Modifier::BOLD);
    }
    if cell.italic {
        style = style.add_modifier(Modifier::ITALIC);
    }
    if cell.underline {
        style = style.add_modifier(Modifier::UNDERLINED);
    }
    if cell.reverse {
        style = style.add_modifier(Modifier::REVERSED);
    }
    style
}

/// Parse the wire color form (`"idx:<n>"` or `"#rrggbb"`) into a ratatui
/// color. Unparseable values fall back to the terminal default.
fn wire_color(s: &str) -> Color {
    if let Some(idx) = s.strip_prefix("idx:")
        && let Ok(n) = idx.parse()
    {
        return Color::Indexed(n);
    }
    if let Some(hex) = s.strip_prefix('#')
        && hex.len() == 6
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&hex[0..2], 16),
            u8::from_str_radix(&hex[2..4], 16),
            u8::from_str_radix(&hex[4..6], 16),
        )
    {
        return Color::Rgb(r, g, b);
    }
    Color::Reset
}

/// The upload confirm's question, rendered between the root and the key
/// hints. [`upload_confirm_path`] budgets the root against the same two
/// spans, so rewording the prompt cannot clip the hints on a narrow terminal.
const UPLOAD_CONFIRM_QUESTION: &str = " is not a repository root; upload it? ";
/// The upload confirm's key hints, after [`UPLOAD_CONFIRM_QUESTION`].
const UPLOAD_CONFIRM_HINTS: &str = " y / n / esc ";

/// The upload root shown in the create confirm, shortened so the fixed
/// question and key hints fit beside it. The leading space is part of the
/// rendered line, so it counts against the path's budget too.
fn upload_confirm_path(root: &str, width: u16) -> String {
    let reserved = 1
        + UnicodeWidthStr::width(UPLOAD_CONFIRM_QUESTION)
        + UnicodeWidthStr::width(UPLOAD_CONFIRM_HINTS);
    truncate(root, (width as usize).saturating_sub(reserved))
}

fn render_footer(model: &Model, frame: &mut Frame, area: Rect) {
    use ratatui::layout::Alignment;
    match &model.action {
        Some(Action::ConfirmDestroy(_, name)) => {
            let line = Line::from(vec![
                Span::styled(
                    format!(" destroy {name}? "),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                ),
                Span::styled(" y / n ", Style::default().fg(Color::Gray)),
            ]);
            frame.render_widget(Paragraph::new(line), area);
        }
        Some(Action::ConfirmCreateUpload { root, .. }) => {
            let root = upload_confirm_path(root, area.width);
            let line = Line::from(vec![
                Span::styled(
                    format!(" {root}{UPLOAD_CONFIRM_QUESTION}"),
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(UPLOAD_CONFIRM_HINTS, Style::default().fg(Color::Gray)),
            ]);
            frame.render_widget(Paragraph::new(line), area);
        }
        Some(Action::Rename { input, .. }) => {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" rename: ", Style::default().fg(Color::Gray)),
                    Span::raw(format!("{input}▏")),
                    Span::styled(
                        " (enter applies, esc cancels)",
                        Style::default().fg(Color::Gray),
                    ),
                ])),
                area,
            );
        }
        Some(Action::Create(form)) => {
            let field = |label: &str, value: &str, focused: bool| {
                let style = match focused {
                    true => Style::default().add_modifier(Modifier::REVERSED),
                    false => Style::default().fg(Color::Gray),
                };
                Span::styled(format!(" {label}: {value} "), style)
            };
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    field("name", &form.name, form.field == CreateField::Name),
                    field("path", &form.path, form.field == CreateField::Path),
                    // The picked session entry. While the entries of the
                    // path are not read it shows `reading…`. A project with
                    // none to offer shows `none`, and the create says why
                    // on submit.
                    field(
                        "entry",
                        match form.entries_current() {
                            true => form.entry().unwrap_or("none"),
                            false => "reading…",
                        },
                        form.field == CreateField::Entry,
                    ),
                    field(
                        "net",
                        network_mode_label(crate::dash::app::NETWORK_MODES[form.net_idx]),
                        form.field == CreateField::Network,
                    ),
                    Span::styled(
                        " (tab moves, enter creates, esc cancels)",
                        Style::default().fg(Color::Gray),
                    ),
                ])),
                area,
            );
        }
        None if model.filter.editing => {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(" / ", Style::default().fg(Color::Gray)),
                    Span::raw(format!("{}▏", model.filter.input)),
                ])),
                area,
            );
        }
        None => {
            // Key hints flush left; the transient status line flush right.
            // An applied filter already shows its input in the sidebar's
            // `/` line, so the footer only advertises how to drop it.
            let hints = if model.filter.input.is_empty() {
                " ↑↓ move · / filter · enter attach · d destroy · r rename · n new · q quit "
                    .to_string()
            } else {
                " ↑↓ move · / filter · esc clear filter · enter attach · d destroy · r rename · n new · q quit "
                    .to_string()
            };
            let line = Line::styled(hints, Style::default().fg(Color::Gray));
            let status_line = model.status.as_ref().map(|status| {
                let style = if status.starts_with("error:") {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default().fg(Color::Cyan)
                };
                Line::styled(format!("{status} "), style)
            });
            // Reserve the right edge for the status so it can't overdraw
            // the hints.
            let status_width = status_line.as_ref().map_or(0, |l| l.width() as u16);
            let [line_area, status_area] =
                Layout::horizontal([Constraint::Min(0), Constraint::Length(status_width)])
                    .areas(area);
            frame.render_widget(Paragraph::new(line), line_area);
            if let Some(status_line) = status_line {
                frame.render_widget(
                    Paragraph::new(status_line).alignment(Alignment::Right),
                    status_area,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations_compactly() {
        assert_eq!(format_duration(chrono::Duration::seconds(12)), "12s");
        assert_eq!(format_duration(chrono::Duration::seconds(184)), "3m 04s");
        assert_eq!(format_duration(chrono::Duration::seconds(7800)), "2h 10m");
    }

    #[test]
    fn parses_wire_colors() {
        assert_eq!(wire_color("idx:196"), Color::Indexed(196));
        assert_eq!(wire_color("#ff0080"), Color::Rgb(255, 0, 128));
        assert_eq!(wire_color("bogus"), Color::Reset);
        // A 6-byte non-ASCII payload must not panic on char-boundary slicing.
        assert_eq!(wire_color("#€bcd"), Color::Reset);
    }

    #[test]
    fn styles_cells_from_wire_flags() {
        let cell = minimald_rpc::ScreenCell {
            ch: 'x',
            fg: Some("idx:1".to_string()),
            bg: None,
            bold: true,
            italic: false,
            underline: true,
            reverse: false,
        };
        let style = cell_style(&cell);
        assert_eq!(style.fg, Some(Color::Indexed(1)));
        assert!(style.add_modifier.contains(Modifier::BOLD));
        assert!(style.add_modifier.contains(Modifier::UNDERLINED));
    }

    #[test]
    fn truncation_respects_a_zero_width_budget() {
        assert_eq!(truncate("abc", 0), "");
        assert_eq!(truncate("", 0), "");
        // Width 1 has room for the ellipsis itself when the input is cut.
        assert_eq!(truncate("abc", 1), "…");
        // pad_truncate inherits the zero-width guard instead of overflowing.
        assert_eq!(pad_truncate("abc", 0), "");
        assert_eq!(pad_truncate("", 3), "   ");
    }

    #[test]
    fn upload_confirm_keeps_the_question_and_keys() {
        let width = 60;
        let long = "/home/someone/Projects/a-very-long-project-name/with/more/depth";
        let shown = upload_confirm_path(long, width);
        let line = format!(" {shown}{UPLOAD_CONFIRM_QUESTION}{UPLOAD_CONFIRM_HINTS}");
        assert!(
            UnicodeWidthStr::width(line.as_str()) <= width as usize,
            "{line:?}"
        );
        assert!(line.ends_with(UPLOAD_CONFIRM_HINTS), "{line:?}");
        assert!(shown.ends_with('…'), "{shown:?}");
        assert_eq!(upload_confirm_path("/tmp/x", width), "/tmp/x");
    }

    #[test]
    fn shorten_home_only_shortens_at_a_path_boundary() {
        let Some(home) = dirs::home_dir() else {
            return;
        };
        let Some(home) = home.to_str() else {
            return;
        };
        assert_eq!(shorten_home(&format!("{home}/src/api")), "~/src/api");
        assert_eq!(shorten_home(home), "~");
        // A sibling that merely shares the home prefix is not under home.
        let sibling = format!("{home}-scratch/api");
        assert_eq!(shorten_home(&sibling), sibling);
    }

    #[test]
    fn wrapped_height_counts_terminal_rows() {
        let lines = vec![Line::raw("short"), Line::raw("a".repeat(25)), Line::raw("")];
        // Width 10: 1 + 3 + 1 rows.
        assert_eq!(wrapped_height(&lines, 10), 5);
    }

    fn sid(n: u128) -> boxes::SessionId {
        boxes::SessionId::parse_str(&format!("00000000-0000-0000-0000-{n:012x}")).unwrap()
    }

    fn sess_entry(n: u128, name: &str) -> minimald_rpc::ListSessionsEntry {
        minimald_rpc::ListSessionsEntry {
            id: sid(n),
            name: Some(name.to_string()),
            project_path: Some(paths::HostAbsPath::try_new("/src/x").unwrap()),
            status: boxes::BoxState::Active,
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }
    }

    fn host_view(
        label: &str,
        collapsed: bool,
        sessions: Vec<minimald_rpc::ListSessionsEntry>,
    ) -> crate::dash::app::HostView {
        crate::dash::app::HostView {
            label: label.to_string(),
            version: "0.1".to_string(),
            collapsed,
            reachable: true,
            refused: None,
            sessions,
        }
    }

    fn sidebar_model(hosts: Vec<crate::dash::app::HostView>) -> Model {
        let now = chrono::DateTime::parse_from_rfc3339("2026-07-29T12:00:00Z")
            .unwrap()
            .to_utc();
        let mut model = Model::new(now);
        model.hosts = hosts;
        model
    }

    /// Render just the sidebar into a `TestBackend` and return its text.
    fn draw_sidebar(model: &mut Model, width: u16, height: u16) -> String {
        let backend = ratatui::backend::TestBackend::new(width, height);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                render_sidebar(model, frame, area);
            })
            .unwrap();
        format!("{}", terminal.backend())
    }

    /// With more sessions than the list pane can show, rendering pushes the
    /// scroll offset down so a bottom cursor stays in view, and resets it to
    /// zero once the cursor returns to the top.
    #[test]
    fn render_sidebar_scrolls_to_keep_the_cursor_visible() {
        let sessions = (0..30)
            .map(|n| sess_entry(n, &format!("s{n:02}")))
            .collect();
        let mut model = sidebar_model(vec![host_view("host", false, sessions)]);
        // Rows: one header + 30 sessions; a short pane can't show them all.
        model.cursor = model.visible_rows().len() - 1;
        let out = draw_sidebar(&mut model, 40, 16);
        // The offset advanced (list scrolled) and never sits below the
        // cursor's row, so the cursor is drawn.
        assert!(model.scroll > 0, "bottom cursor must scroll the list");
        assert!(model.scroll <= model.cursor);
        // The scroll math is only correct if the selected last session is
        // actually inside the viewport: assert its rendered marker row shows.
        assert!(out.contains("▸ s29"), "bottom cursor not in view:\n{out}");
        // Back at the top, the offset resets.
        model.cursor = 0;
        draw_sidebar(&mut model, 40, 16);
        assert_eq!(model.scroll, 0);
    }

    /// While the `/` filter is being edited, its line shows the typed text
    /// followed by the cursor bar; a dimmed line without the bar means "not
    /// editing", so the bar is the observable edit state.
    #[test]
    fn render_sidebar_shows_the_filter_edit_cursor_while_editing() {
        let mut model = sidebar_model(vec![host_view("host", false, vec![sess_entry(1, "api")])]);
        model.filter.editing = true;
        model.filter.input = "web".to_string();
        let out = draw_sidebar(&mut model, 40, 12);
        assert!(out.contains("web▏"), "filter edit cursor missing:\n{out}");
    }

    /// A collapsed host renders its `▸` arrow and drops its session rows
    /// from the sidebar entirely.
    #[test]
    fn render_sidebar_collapses_a_host_hiding_its_sessions() {
        let mut model = sidebar_model(vec![host_view(
            "host",
            true,
            vec![sess_entry(1, "hidden-sess")],
        )]);
        let out = draw_sidebar(&mut model, 40, 12);
        assert!(out.contains('▸'), "collapsed arrow missing:\n{out}");
        assert!(
            !out.contains("hidden-sess"),
            "collapsed session leaked:\n{out}"
        );
    }

    /// A refused provider's row says so beside its daemon's build, and with
    /// the cursor on that row the detail pane shows the refusal, while the
    /// other provider keeps its sessions (gominimal/inbox#1143).
    #[test]
    fn a_refused_provider_shows_its_refusal_in_its_row_and_the_pane() {
        let mut vm = host_view("vm", false, Vec::new());
        vm.version = "0.0.1".to_string();
        vm.reachable = false;
        vm.refused = Some("This min is 0.2, and the minimald on local-minvmd0 is 0.0.1.".into());
        let mut model = sidebar_model(vec![
            host_view("host", false, vec![sess_entry(1, "api")]),
            vm,
        ]);
        let out = draw_sidebar(&mut model, 40, 12);
        assert!(
            out.contains("v0.0.1 refused"),
            "refused row missing:\n{out}"
        );
        assert!(
            out.contains("api"),
            "the other provider's session is gone:\n{out}"
        );

        // Rows: host header, api, vm header.
        model.cursor = 2;
        let backend = ratatui::backend::TestBackend::new(100, 12);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                render_detail(&model, frame, area);
            })
            .unwrap();
        let pane = format!("{}", terminal.backend());
        assert!(pane.contains("vm · refused"), "pane title missing:\n{pane}");
        assert!(
            pane.contains("the minimald on local-minvmd0 is 0.0.1."),
            "refusal missing:\n{pane}"
        );
    }

    /// A long version is cut, never the `refused` label, and a version
    /// that fits shows whole. A daemon that gave no version shows the label
    /// alone.
    #[test]
    fn refused_status_keeps_its_label() {
        assert_eq!(refused_status("0.0.1", 19), "v0.0.1 refused");
        assert_eq!(
            refused_status("0.5.0-dev.12.g86ce5c3a", 19),
            "v0.5.0-dev… refused"
        );
        assert_eq!(refused_status("", 19), "refused");
        assert_eq!(refused_status("0.5.0", 8), "refused");
    }

    /// The Policy pane's text for one session with this mode and policy.
    fn policy_text(network: boxes::NetworkMode, policy: boxes::BoxPolicy) -> String {
        let key = SessionKey {
            host: "host".to_string(),
            id: sid(1),
        };
        let record = boxes::Record {
            id: sid(1),
            name: None,
            username: None,
            project_path: paths::HostAbsPath::try_new("/src/x").unwrap(),
            network,
            policy: policy.clone(),
            status: boxes::BoxState::Active,
            reason: None,
            exit_code: None,
            signal: None,
            hooks_enabled: true,
            task_addresses: Vec::new(),
            box_addresses: None,
            host_ip_enforcement: None,
            box_id: None,
            host_row_bound: false,
            bound_ports: std::collections::BTreeSet::new(),
            ends_with_run: false,
            sealed_deliveries: Vec::new(),
            infrastructure_cas: Vec::new(),
            host_trusted_cas: Vec::new(),
            box_type: None,
            parent: None,
            project_root: None,
            attrs: std::collections::BTreeMap::new(),
            project_name: None,
            entry: None,
            name_origin: boxes::NameOrigin::Written,
            created_before_0_8: false,
        };
        let mut model = Model::new(Utc::now());
        model.details.insert(
            key.clone(),
            crate::dash::app::Detail {
                record: Some(record),
                policy: Some(boxes::EffectiveBoxPolicy {
                    egress: policy
                        .egress
                        .clone()
                        .map_or(boxes::EffectiveEgress::DenyAll, |egress| {
                            boxes::EffectiveEgress::Declared(egress)
                        }),
                    ingress: policy.ingress.clone(),
                    credentialed_upstream: policy.credentialed_upstream.clone(),
                }),
                policy_error: None,
            },
        );
        policy_lines(&model, &key)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// NET-074: a destination list resolved to present and empty is spelled
    /// `(none)` in the pane, as `min session policy` spells it, never left
    /// blank — a names-only box shows its names and no subnet reach, a
    /// subnets-only box the reverse.
    #[test]
    fn policy_pane_spells_a_resolved_empty_list_as_none() {
        let pane = |allow_subnets: Vec<&str>, allow_dns_hosts: Vec<&str>| {
            let list = |entries: Vec<&str>| Some(entries.into_iter().map(String::from).collect());
            policy_text(
                boxes::NetworkMode::OwnIp,
                boxes::BoxPolicy {
                    egress: Some(boxes::EgressPolicy {
                        allow_subnets: list(allow_subnets),
                        allow_dns_hosts: list(allow_dns_hosts),
                        allow_protocols: None,
                        deny_subnets: None,
                    }),
                    ingress: None,
                    credentialed_upstream: None,
                    quic443: None,
                },
            )
        };

        let names_only = pane(vec![], vec!["github.com"]);
        assert!(
            names_only.contains("egress\n  subnets  (none)\n  dns hosts  github.com\n"),
            "a names-only box must spell its empty subnets row, got:\n{names_only}"
        );
        let subnets_only = pane(vec!["10.0.0.0/8"], vec![]);
        assert!(
            subnets_only.contains("egress\n  subnets  10.0.0.0/8\n  dns hosts  (none)\n"),
            "a subnets-only box must spell its empty names row, got:\n{subnets_only}"
        );
    }

    /// NET-134: the pane shows a declared credentialed-upstream lane in the
    /// same row text `min session policy` prints — unmarked on an
    /// own-address box, marked as not in effect on a host-address one —
    /// and prints no row for a box that declared no lane.
    #[test]
    fn policy_pane_shows_the_credentialed_upstream_lane_when_declared() {
        let laned = boxes::BoxPolicy {
            egress: Some(boxes::EgressPolicy::deny_all()),
            ingress: None,
            credentialed_upstream: Some(boxes::CredentialedUpstream::default()),
            quic443: None,
        };
        let unlaned = boxes::BoxPolicy {
            credentialed_upstream: None,
            ..laned.clone()
        };

        let own = policy_text(boxes::NetworkMode::OwnIp, laned.clone());
        assert!(
            own.contains(
                "egress\n  deny-all\n  credentialed upstream  allowed to reach the Box Egress Proxy\n"
            ),
            "a laned own-address box must show the lane row, got:\n{own}"
        );

        let bare = policy_text(boxes::NetworkMode::OwnIp, unlaned);
        assert!(
            !bare.contains("credentialed upstream"),
            "a box without a lane must show no lane row, got:\n{bare}"
        );

        let none = policy_text(boxes::NetworkMode::NoNet, laned.clone());
        assert!(
            none.starts_with("This box has no network (--network none)\n"),
            "a none box must open with the note `min session policy` prints, got:\n{none}"
        );

        let host = policy_text(boxes::NetworkMode::HostNet, laned);
        assert!(
            host.contains(
                "  credentialed upstream  allowed to reach the Box Egress Proxy (not in effect: host_ip box)"
            ),
            "a laned host-address box must show the lane, marked, got:\n{host}"
        );
    }
}
