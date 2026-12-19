---
id: BCLI
title: The box grammar (`min box`, the type nouns, and the migration from the session verbs)
owner: mitodrummer
epic: gominimal/inbox#731
arch: https://github.com/gominimal/arch/blob/4f2eb87d5d12485906e73e2dcaeeae1c56e76d66/architecture.md
arch_sha: "4f2eb87d5d12485906e73e2dcaeeae1c56e76d66"
updated: 2026-12-08
---

# BCLI — The box grammar (`min box`, the type nouns, and the migration from the session verbs)

## Context

Today a user drives a session with `min session activate`, `attach`, `destroy`, `exec`, `rename`, `policy`, `hooks` and `run`. `min task run` runs a task, and a bare `min stop` stops the daemon. The `min box` noun has only `spec`, `audit`, `list` and `show`. `min box spec [path]` renders a project's Box Egress Proxy rows (BEP-038), and `min box audit` reads a box's audit records (BEP-042). `min box list` prints each box's type and state, but not its provider or host. The architecture's command tree names one grammar instead. It has `min box` verbs for any box, and the type nouns `session` and `task` as filtered forms of them. It adds `min type`, `min host`, `min provider`, versioned `-o json` schemas and one exit-code table. This spec specifies those long forms, with `min host` limited to `list|show|stop` and `min provider` to `list`. The daily shortcuts layered on them are design work (Non-goals).

The box model is `docs/specs/29-spec-box-local-first` (BOX): the record, the spec and the operations on them. This spec is the grammar that drives those operations from `min`. It is a separate spec, so BOX merged first and unblocked the networking and egress-proxy specs. The grammar gets its own schedule and review, and merges after BOX. The surfaces are the `min` CLI with its help and completions, and the synced reference docs.

**Success:** every verb BCLI-026 and BCLI-030 name exists with its flags. The `-o json` output has the versioned schemas, and exit codes follow the architecture's table. The old session verbs, `min task run --path` and bare `min stop` are gone, and fail as unknown commands (BCLI-042).

**First slice:** `min box list|show|stop|rm` over the existing daemon, before the old session verbs are removed. It renders id, name, state, type, provider and host (BCLI-001, BCLI-003, BCLI-004, BCLI-051, BCLI-059, BCLI-060).

## Users and stories

**Roles:** developers and agents who drive boxes from the shell. Developers who debug a box. Developers with scripts and muscle memory on the current session verbs. Developers who operate the local daemons and providers.

- AS A developer or an agent, I WANT `min box start|run|list|show|spec|stop|rm|prune|resume|rename|restart|logs|wait|events|cp|exec|attach` for any box and `min session list|start|attach|logs|stop|rm`, `min task run|list|logs|stop|rm` as aliases, SO THAT one verb means one thing under every noun, and a script written for a session works for a task.
- AS A developer debugging any box, I WANT `min box exec <box> [-t] [--detach] -- <cmd>` to run a command inside a running box under its own namespaces, limits, and posture, with a re-attachable PTY when I ask for one, SO THAT I can get a shell into a task or check a session without another mechanism.
- AS A developer, I WANT `min provider list --all` to show `local` and `local-minvmd`, and `min host list|show|stop` to work on their hosts, SO THAT the daemon I stop, the VM I look at, and the provider a remote box will come from are one vocabulary.

## Requirements

<!-- Each requirement drives an operation BOX defines. BCLI-053, BCLI-055 to BCLI-057 and BCLI-068 are the exec verbs that drive BOX-149 to BOX-153. -->

### Verbs that read and drive the box record and spec

- **BCLI-001** WHEN `min box list` runs THE SYSTEM SHALL print the boxes BOX-158 lists in one table, the current project's boxes first and each project's boxes together in the order they were created, with the name, state, type, entry and project of each box, in that order, the project as its name and its root. With `-o wide` it SHALL print each box's id first, and also its egress posture, address, parent, provider, host and last activity. It SHALL scope the list to the current project unless the caller passes `--all`. Under `-o json` it SHALL write exactly the `"schema": "min/v1/box"` objects to stdout, and nothing else.
  <!-- the architecture's "The project name": a listing shows the project name as the box's project, and every row shows the box's project and entry (architecture.md, line 519). Karl's ruling 2026-12-02 (gominimal/minimal#3937): `min ls` delegates to `min box list --all`. Karl's rulings on gominimal/minimal#4211 (RC3 output pass, gominimal/minimal#4006): one header row and no project groups, the project the last column as `<name> (<root>)`, the root written from `~` under the home directory and dim on a terminal, so a long root widens no other column and the default table fits 80 columns otherwise. The other projects follow in the order of their oldest box, and the boxes whose record names no project come last. The network, the id, the address, the parent, the provider, the host and the last activity, when the box's terminal last wrote output or else read input (ruling E), are `-o wide`'s, with the id first and every box's egress posture as the network. The last activity comes from the live attributes `min ls` read, not from the record. The address and the posture are NET-147's and NET-146's. The list shows no name origin, for space. The wide view keeps the provider before the host, as the first slice renders it. A footer counts the boxes and names the resources each host's boxes share. -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_list_prints_columns_and_schema
  - WHEN `min box list` or `min box show` writes a `"schema": "min/v1/box"` object THE SYSTEM SHALL include `loopback_address`, `egress_posture`, `host_ip_enforcement`, `title` and `last_activity` as the host reports them for the box, and `null` for each one the host does not report.
    <!-- event-driven; gominimal/minimal#3937. The names are the ones `min ls --json` used, so a script that read them there reads them here. A daemon that predates the fields reports none, so all three are `null` -->
    tier:   T0
    verify: cargo nextest run -p minimal box_list_shows_project_address_and_egress
  - WHEN `min box list` or `min box show` writes a `"schema": "min/v1/box"` object THE SYSTEM SHALL include `project_name`, the project's name, `entry`, the entry the box came from, and `name_origin`, which is `"written"` for a name a person wrote and `"derived"` for a name the host derived. A record that holds no origin reads as `"written"` (BOX-228). A record made before these fields writes `project_name` and `entry` as `null`, because BOX-158 returns them absent.
    <!-- event-driven; BOX-158, BOX-159 and BOX-228 carry these fields. New fields only, so an existing reader of `min/v1/box` keeps working. `project` stays the project root -->
    tier:   T0
    verify: cargo nextest run -p minimal box_json_carries_project_name_entry_and_name_origin

- **BCLI-002** THE SYSTEM SHALL accept a box address as an id, a name, or `provider/host/name`.
  <!-- BOX-007 reserves the name `self`; `self` on `min box spec|show|events` waits with running `min` inside a box (Non-goals), and `min box audit self` is BEP-042's -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_address_accepts_id_name_and_qualified
  - IF an unqualified name matches running boxes on more than one host THEN THE SYSTEM SHALL report BOX-005's refusal with exit 2. The refusal SHALL list each candidate with its host.
    tier:   T0
    verify: cargo nextest run -p minimal ambiguous_name_across_hosts_exit2_lists_candidates
  - IF only stopped or exited boxes on several hosts hold an unqualified name THEN THE SYSTEM SHALL report BOX-005's refusal with exit 2. The refusal SHALL list each candidate with its host and state.
    tier:   T0
    verify: cargo nextest run -p minimal retained_name_across_hosts_exit2_lists_host_and_state
  - IF a host is unreachable while `min` resolves an unqualified name across hosts THEN THE SYSTEM SHALL fail with exit 7 and name each unreachable host. It SHALL resolve nothing from the hosts that answered.
    tier:   T0
    verify: cargo nextest run -p minimal unqualified_name_with_unreachable_host_exit7_names_host

- **BCLI-003** WHEN `min box show <box>` runs THE SYSTEM SHALL render the record BOX-159 returns. It SHALL show the box's state as BOX-011 defines it, and its identity as BOX-140 reports it.
  <!-- the rendering of BOX-011's state model and BOX-140's identity; both stay BOX's -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_show_renders_state_and_identity
  - WHEN `min box show <box>` runs THE SYSTEM SHALL show the box's project name and entry, and say whether a person wrote the box's name or the host derived it.
    <!-- event-driven; BOX-159 returns these fields and BOX-228 keeps the origin. No line says that a box took a number: a trailing `-<n>` on a derived name shows it -->
    tier:   T0
    verify: cargo nextest run -p minimal box_show_renders_project_entry_and_name_origin
  - WHEN `min box show <box>` runs THE SYSTEM SHALL show the box's project as `min box list` shows it, when the box was created, its last activity and its title, its host loopback address, its egress posture as `min box list` shows it, the ports it declared and the ports it published at runtime, and whether the host stores its spec, naming `min box spec <box>` when it does.
    <!-- event-driven; Karl's ruling 2026-12-02 (gominimal/minimal#3937). The address and posture are the facts NET-147 and NET-146 list. A read the host does not answer shows `-` for its part, and a failed read of the runtime ports says so after the declared ones. Ruling E: the creation time is the one the box's UUIDv7 id holds, so no record change is needed, and `-o json` writes it in RFC 3339 UTC. The last activity and the title are the live attributes `min box list -o wide` shows. There is no last-started time -->
    tier:   T0
    verify: cargo nextest run -p minimal box_show_names_address_egress_ports_and_spec
  - WHEN `min box show --help` runs THE SYSTEM SHALL say what each value of `Name origin` and of `Identity` means.
    <!-- event-driven; Karl's ruling 2026-12-02 (gominimal/minimal#3937) -->
    tier:   T0
    verify: cargo nextest run -p minimal box_show_help_explains_name_origin_and_identity

- **BCLI-004** IF `min box rm` targets a running box without `--force` THEN THE SYSTEM SHALL report BOX-019's refusal with exit 2 naming `--force`.
  <!-- the refusal itself is BOX-019's -->
  tier:     T0
  verify:   cargo nextest run -p minimal rm_running_box_refuses_naming_force
  - IF `min box rm` targets a box that is not running, without `--force`, and the box has changed files or the system cannot read whether it has THEN THE SYSTEM SHALL ask for a confirmation before it removes the box when stdin is a terminal and `--no-input` is absent. Otherwise it SHALL fail with exit 2 naming `--force`, and keep the box. A box with no changed files SHALL be removed without a question.
    <!-- the gate `min session destroy` ran before BCLI-042 removed that verb. `min box rm` refuses a running box first. The daemon reads a stopped or exited box's kept files against the baseline of its first launch, so an unchanged box is removed without a question (gominimal/minimal#3991). Where the box has that baseline, the baseline alone decides, and git state decides only where it has none (owner ruling 2026-12-03, gominimal/minimal#3994), so a project that was already dirty or unpushed when the box was created does not make the box read as changed. Where the system cannot read whether the box has changed files, the refusal and the question name the path it could not read and why. The design's global `-y, --yes` (architecture.md, box-provider-api.md) answers this confirmation off a TTY. The tree has no `--yes` yet, and gominimal/inbox#1296 adds it. -->
    tier:   T0
    verify: cargo nextest run -p minimal box_rm_without_force_gates_changed_files

- **BCLI-005** IF `min box prune` runs off a TTY without `--yes` or `--dry-run` THEN THE SYSTEM SHALL fail with exit 2 naming `--yes`. A dry run reaps nothing, so it needs no `--yes` (BCLI-006).
  tier:     T0
  verify:   cargo nextest run -p minimal prune_off_tty_needs_yes

- **BCLI-006** THE SYSTEM SHALL report the disk held by each stopped or exited box in `min box show` and the sum in `min box prune --dry-run`.
  <!-- ubiquitous; BOX-021 has no dry run and BOX-159 returns no disk figure, so both halves wait on the BOX amendments gominimal/minimal#2834 tracks (Rollout) -->
  tier:     T0
  verify:   cargo nextest run -p minimal show_and_prune_dry_run_report_disk

- **BCLI-007** WHEN `min box attach`, `min session attach` or `min box resume` targets a stopped or exited box whose spec sets `pty_enabled` THE SYSTEM SHALL resume it as BOX-025 defines.
  <!-- which verbs resume; the resume itself is BOX-025's -->
  tier:     T0
  verify:   cargo nextest run -p minimal attach_and_resume_verbs_resume_stopped_pty_box
  - IF `min box attach`, `min session attach` or `min box resume` resumes a `pty_enabled` box while a running box on its host holds its name THEN THE SYSTEM SHALL report BOX-025's refusal. It SHALL exit 2 and name the running box. It SHALL check in the order BOX-025 states. Its hint offers to rename the running box with `min box rename`, or to resume this box by its `box_id` after renaming it. The hint also notes that another box can hold a volume this box declares. The volumes spec proposed in gominimal/minimal#1990 (BVOL) defines that refusal and its exit code.
    tier:   T0
    verify: cargo nextest run -p minimal resume_name_conflict_exit2_names_holder
  - WHERE `min box resume` runs with `--detach` THE SYSTEM SHALL resume a stopped or exited box whose spec sets `pty_enabled` as BOX-025 defines. It SHALL NOT attach a terminal, and SHALL exit 0 once the box runs. It SHALL NOT need a client TTY. It SHALL leave a running box as it is and exit 0. It SHALL report the other refusals of BCLI-007 and BCLI-009 as `min box resume` reports them.
    <!-- a script that only execs into a session box has no other way to start it after a stop: `min box exec` does not start a box (BCLI-053), and `min box restart` needs `lifetime = "until_stopped"` (BCLI-074). The daemon resumes with no client attached, with an attach's resume checks and events, and starts the box as a restart does -->
    tier:   T0
    verify: cargo nextest run -p minimal resume_detached_finds_stopped_pty_and_running_boxes

- **BCLI-009** IF `min box attach`, `min session attach` or `min box resume` targets a stopped or exited box whose spec does not set `pty_enabled` THEN THE SYSTEM SHALL report BOX-030's refusal. It SHALL exit 2 and choose the hint by `lifetime`. The hint names `min box restart <box>` for a box whose spec sets `lifetime = "until_stopped"`, and `min box run` with the entry the box's record names for a box that runs to completion, with `--name <new-name>` when the box's name was written, since the new box would otherwise ask for the name the box still holds (BCLI-069), and with `-C <project root>` when the command runs outside the box's project, so the hint runs the box's own entry. A box that runs to completion and whose record names no entry gets no hint. It SHALL check in the order BOX-025 states. So a non-PTY resume whose name a running box holds reports this refusal, and not BCLI-007's name hint.
  <!-- the refusal itself is BOX-030's. The hint follows `lifetime`, not type: design principle 8 (L338). Re-establishing an enrolled box's identity belongs to the identity plane and composes with this (see Design reasoning) -->
  tier:     T0
  verify:   cargo nextest run -p minimal resume_non_pty_box_exit2_hint_by_lifetime
  <!-- 2026-12-08 (Karl, mba-host's N222): the hint names the record's entry, never a placeholder, per the printed-text rule that a command is named as the user can run it -->

- **BCLI-074** WHEN `min box restart <box>` runs against a box whose spec sets `lifetime = "until_stopped"` THE SYSTEM SHALL stop its processes if they run, then start them again. The new processes SHALL start from the spec stored at the box's creation (BOX-068) and its retained filesystem, under the same `box_id` and name.
  <!-- event-driven; the architecture's `min box restart` (L471), and design principle 8 (L338): `restart` follows `lifetime = "until_stopped"`, not type. BOX defines no restart operation for it (Rollout) -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_restart_until_stopped_restarts_same_id_and_name
  - IF `min box restart` targets a box whose spec does not set `lifetime = "until_stopped"` THEN THE SYSTEM SHALL fail with exit 2 and the hint BCLI-009 chooses by `lifetime` for a box that runs to completion: `min box run` with the entry the box's record names, and `--name <new-name>` for a box whose name was written, or no hint when the record names none.
    tier:   T0
    verify: cargo nextest run -p minimal box_restart_not_until_stopped_exit2_hint_by_lifetime

- **BCLI-010** WHEN `min task run <task> [-- <args>…]` or `min box run <entry> [-- <args>…]` runs without `--detach` THE SYSTEM SHALL create a box from the entry. It SHALL connect the box's stdin, stdout and stderr to the command's, and write nothing else to stdout. The command SHALL exit with the exit code of the entrypoint.
  <!-- type-neutral, so `min box run` too; the architecture's `min box run` paragraph (L494): `run` never allocates a PTY -->
  tier:     T0
  verify:   cargo nextest run -p minimal run_entry_wires_stdio_and_exit_code
  - WHERE `min task run` or `min box run` runs with `--detach` THE SYSTEM SHALL print only the `box_id` to stdout and return. It SHALL close the box's stdin at creation, and leave its output to BOX-155's capture.
    tier:   T0
    verify: cargo nextest run -p minimal run_detach_prints_id_closes_stdin
  - IF `min box run` or `min task run` names an entry whose expanded `pty_enabled` is `true` THEN THE SYSTEM SHALL fail with exit 2. Where a start admits the entry, it SHALL give a hint naming `min box start <entry>`. Otherwise it SHALL name the layer or the type that sets the terminal. It SHALL fail before it creates the box, and create nothing.
    <!-- unwanted; the architecture's `min box run` line (L469) and paragraph (L494), on and off a TTY alike -->
    tier:   T0
    verify: cargo nextest run -p minimal run_pty_entry_exit2_hints_box_start
  - IF `min box run` or `min task run` names an entry whose own table lacks an action key, or whose expanded `lifetime` is `until_stopped`, THEN THE SYSTEM SHALL fail with exit 2, naming the attribute and the layer that sets it, before it creates the box, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal run_refuses_entry_without_run_command_exit2
    verify: cargo nextest run -p minimal run_refuses_until_stopped_entry_exit2
  - IF `min task run` names an entry with no terminal whose type's built-in root is not `task` THEN THE SYSTEM SHALL fail with exit 4. It SHALL name the entry's type. Where a run admits the entry, it SHALL name `min box run <entry>`.
    tier:   T0
    verify: cargo nextest run -p minimal task_run_refuses_box_typed_entry_exit4
    <!-- unwanted; the type noun `task` narrows to boxes whose root is `task` (BCLI-030), so it creates no box that `min task list` would hide. An entry has a terminal when its expanded `pty_enabled` is `true`. The run refuses that entry for the terminal first, under both nouns, as the bullet on `pty_enabled` states -->
  - IF a run's arguments do not match the task's `args` schema THEN THE SYSTEM SHALL fail with exit 2 before it creates a box, and create nothing. WHERE the task declares no `args` schema THE SYSTEM SHALL ignore the extra words.
    tier:   T0
    verify: cargo nextest run -p minimal task_run_refuses_a_bad_argument_before_create
    <!-- unwanted; the argument check reads only the host's `minimal.toml`, so it runs before any box exists -->
  - IF the entry's task sets `cmdcmd`, which the load refuses (BOX-076), or its command is empty or does not evaluate, THEN THE SYSTEM SHALL fail with exit 3, name the task, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal task_run_refuses_a_task_with_no_command_before_create
    verify: cargo nextest run -p minimal task_run_refuses_a_task_whose_command_does_not_evaluate
  - IF the box's entrypoint is not found THEN THE SYSTEM SHALL end the box `exited` with exit code 127, and the command SHALL exit 127. IF the system finds the entrypoint and cannot execute it THEN THE SYSTEM SHALL end the box `exited` with exit code 126. The command SHALL exit 126.
    <!-- unwanted; the architecture's exit-code table and its box record paragraph: an entrypoint that cannot be executed leaves an `exited` box with its code, not a failed creation. A program that runs and exits 127 or 126 itself keeps its code, so only the code tells the two apart -->
    tier:   T0
    verify: cargo nextest run -p sandbox a_program_that_does_not_exist_exits_127
    verify: cargo nextest run -p sandbox a_program_that_cannot_be_executed_exits_126
    verify: ./scripts/session-e2e.sh task_run
  - IF the box's first process does not start for another reason THEN THE SYSTEM SHALL fail with exit 125 and name the task and the box. It SHALL keep the box with its record `stopped`, with neither exit code nor signal. It SHALL name the kept box and `min box rm <box>`.
    <!-- unwanted; the architecture's box record paragraph: a start that fails for another reason while the daemon is up leaves the record `stopped` with neither code nor signal, and a `run` returns 125. An attachment entry outside `~/` stays exit 3, a refusal for the project's configuration -->
    tier:   T0
    verify: cargo nextest run -p minimald a_task_run_whose_entrypoint_cannot_launch_says_it_did_not_start
    verify: cargo nextest run -p minimald a_task_launch_refusal_names_the_package_that_did_not_build
    verify: cargo nextest run -p minimald a_task_launch_refused_for_an_attachment_entry_exits_3
  - WHEN the user interrupts an attached run THE SYSTEM SHALL stop the box, keep its record, and exit with 130.
    tier:   T0
    verify: cargo nextest run -p minimal an_interrupted_entrypoint_run_says_it_stops_the_box
    verify: ./scripts/session-e2e.sh task_run
    <!-- event-driven; the client reads the box's spec to mark the create: a box with `pty_enabled = false` and `lifetime = "until_complete"` has an entrypoint that only the command that created it starts, so the box host removes it at a restart that comes before that start -->
  - IF the user interrupts an attached run and the stop does not end THEN THE SYSTEM SHALL name `min box stop <box>` for a box that can still run, and exit with 130.
    tier:   T0
    verify: cargo nextest run -p minimal an_interrupted_run_whose_stop_fails_names_box_stop
    <!-- unwanted; the stop does not end when the box host is out of reach, the stop request fails, the bound passes, or the user interrupts again. One line covers every cause, so it says what can be true, not which cause applied -->

- **BCLI-011** THE SYSTEM SHALL provide `min task run` as the task noun's run verb and remove the previous hidden `min run` that only errored.
  tier:     T0
  verify:   cargo nextest run -p minimal task_run_provided_hidden_run_removed

- **BCLI-012** WHEN `min session logs <box> -f`, `min task logs <box> -f` or `min box logs <box> -f` runs THE SYSTEM SHALL follow the box's output as BOX-155 captures it.
  <!-- event-driven; how much of the output the capture keeps is BOX-155's; the architecture rules the bound (gominimal/arch#159, owner ruling 2026-11-06): a drop-oldest cap per log, a daemon default of 8 MiB that the operator can configure, with a drop mark where older output went -->
  tier:     T0
  verify:   cargo nextest run -p minimal type_noun_logs_follow
  - WHERE the box's spec sets `pty_enabled`, stdout is not a terminal, and `--raw` is not given, THE SYSTEM SHALL remove terminal control sequences from the output that `min box logs`, `min session logs` and `min task logs` write.
    <!-- state-driven; the architecture's `min box logs` line (L473), and design principle 3 -->
    tier:   T0
    verify: cargo nextest run -p minimal box_logs_piped_pty_transcript_has_no_control_codes
  - WHERE `--raw` is given, or stdout is a terminal, or the spec does not set `pty_enabled`, THE SYSTEM SHALL write the captured bytes unchanged.
    <!-- state-driven; the architecture's `min box logs` line (L473), and design principle 3 -->
    tier:   T0
    verify: cargo nextest run -p minimal box_logs_raw_keeps_control_codes

- **BCLI-013** WHEN `min box wait <box>` runs THE SYSTEM SHALL return the `exit_code` BOX-011 stores for the box. For a box that already ended, it SHALL read the stored `exited` event. For a `stopped` record with no `exit_code`, it SHALL return 128 plus the `signal` BOX-011 and BOX-013 store for it.
  tier:     T0
  verify:   cargo nextest run -p minimal box_wait_returns_retained_exit_code_or_128_plus_signal
  - WHEN `min box wait` reads a `stopped` record with neither `exit_code` nor `signal` (BOX-154) THE SYSTEM SHALL return 137, the shell's code for a SIGKILL end.
    tier:   T0
    verify: cargo nextest run -p minimal box_wait_orphaned_stopped_record_returns_137
  - IF `min box wait --timeout <d>` reaches `<d>` before the box ends THEN THE SYSTEM SHALL stop waiting and return 124. It SHALL emit a machine-mode error with `code = "wait_timeout"` that names each box that has not ended, whatever its state.
    <!-- unwanted; the architecture's 124 row (L370) and its `min box wait` paragraph (gominimal/arch#160, ruled in gominimal/arch#166): `wait_timeout` is apart from a box's own `timeout`, which keeps `code = "timeout"` (BCLI-014) -->
    tier:   T0
    verify: cargo nextest run -p minimal box_wait_timeout_flag_returns_124_wait_timeout_names_unended
  - WHEN `min box wait --timeout <d>` reaches `<d>` THE SYSTEM SHALL leave each box it waits on unchanged. It SHALL neither stop the box nor change its `timeout`.
    <!-- event-driven; the architecture's `min box wait` paragraph: many clients, and a parent through `--parent`, can wait on one box, so a wait that ends it competes with the others; a script that must stop the box stops it by its id on the `wait_timeout` error -->
    tier:   T0
    verify: cargo nextest run -p minimal box_wait_timeout_flag_leaves_box_unchanged
  - WHEN `min box wait <box> -o json` sees the box end THE SYSTEM SHALL write one `min/v1/wait` object to stdout. For each box it waited on, the object SHALL give the box's id and name, the `state`, `reason`, `exit_code` and `signal` its record keeps, and the `code` the wait returns for it. Without `-o`, the wait SHALL write nothing to stdout.
    tier:   T0
    verify: cargo nextest run -p minimal box_wait_json_lists_how_the_box_ended

- **BCLI-014** IF a box ends with `exited.reason = "timeout"` THEN THE SYSTEM SHALL emit a machine-mode error with `code = "timeout"` and return 124 from `min task run`, `min box run` and `min box wait`.
  <!-- the CLI half; the timeout reason is BOX-037's. `min box run` and `min box wait` follow the architecture's exit-code table (L370, L377) -->
  tier:     T0
  verify:   cargo nextest run -p minimal run_verbs_and_wait_timeout_return_124_with_code_timeout

- **BCLI-015** THE SYSTEM SHALL list exited tasks in `min task list` until a prune removes them.
  tier:     T0
  verify:   cargo nextest run -p minimal task_list_shows_exited_until_pruned

- **BCLI-016** WHEN `min box events <box> -o jsonl` runs THE SYSTEM SHALL replay the full stream as BOX-162 reads it. The stream holds the events BOX-040 writes and BOX-018 and BOX-045 retain. Each line SHALL have the fields `"schema": "min/v1/event"`, `ts`, `box`, `parent`, `type` and `data`.
  tier:     T0
  verify:   cargo nextest run -p minimal events_jsonl_replay_schema_fields
  - WHERE `min box events` runs with `--follow` THE SYSTEM SHALL replay the stream then tail it, as BOX-162's follow does.
    tier:   T0
    verify: cargo nextest run -p minimal events_follow_replays_then_tails
  - WHERE `min box events` runs with `--parent <box>` THE SYSTEM SHALL merge the children's streams.
    tier:   T0
    verify: cargo nextest run -p minimal events_parent_merges_children

- **BCLI-017** WHEN `min init` runs with no entry THE SYSTEM SHALL scaffold a `minimal.toml` in the entry-based shape.
  tier:     T0
  verify:   cargo nextest run -p minimal init_scaffolds_entry_shape
  - WHEN `min init` runs with no entry THE SYSTEM SHALL name the session entry of the scaffold `default`.
    <!-- event-driven; BOX-211 gives the bare project name only to the entry `default`, so the first box of a new project is `<project>`. A `minimal.toml` that already declares another session entry keeps it: nothing rewrites an existing file -->
    tier:   T0
    verify: cargo nextest run -p minimal init_scaffolds_entry_shape
  - WHEN `min init` runs with no entry THE SYSTEM SHALL write `state_key = "dev"` under `[defaults]` in the scaffold, so that every box of the project shares one `/state` (BOX-051).
    <!-- event-driven; `[defaults]` writes no other key, and the scaffold writes no `[defaults.<type>]` table. An entry that sets its own `state_key` keeps its own `/state` -->
    tier:   T0
    verify: cargo nextest run -p minimal init_scaffolds_entry_shape

- **BCLI-018** WHEN `min init <entry> --type <type>` runs THE SYSTEM SHALL append that one entry.
  tier:     T0
  verify:   cargo nextest run -p minimal init_entry_type_appends_one
  - IF `<type>` is one BOX-063 refuses THEN THE SYSTEM SHALL fail with exit 3 as BOX-063 states and append nothing.
    tier:   T0
    verify: cargo nextest run -p minimal init_refused_type_exit3_appends_nothing
  - WHEN `min init <entry> --type box` runs THE SYSTEM SHALL write the entry with `pty_enabled = true` beside its type, so `min box start <entry>` admits it as written.
    tier:   T0
    verify: cargo nextest run -p minimal init_type_box_appends_an_entry_a_start_admits
    <!-- event-driven; the type `box` sets no terminal, and a start admits only an entry with one (BCLI-029) -->
  - WHEN `min init --session <n>` or `min init --task <n>` runs THE SYSTEM SHALL append the entry exactly as `min init <n> --type <noun>` does for that noun.
    <!-- event-driven; the architecture's `min init` reference: `min init --session dev` is exactly `min init dev --type session` -->
    tier:   T0
    verify: cargo nextest run -p minimal init_noun_flag_is_type_alias
  - IF `min init` receives both `--session` and `--task`, or one of them together with `--type`, THEN THE SYSTEM SHALL fail with exit 2 and append nothing.
    <!-- Owner ruling, Karl, 2026-12-07: `min init` has no `--agent` or `--service`, since this release creates no box of those types (BOX-063). -->
    <!-- unwanted; the architecture makes the noun flags mutually exclusive with each other and with `--type` -->
    tier:   T0
    verify: cargo nextest run -p minimal init_noun_flags_exclusive_exit2_appends_nothing

- **BCLI-019** WHEN `min type list` runs THE SYSTEM SHALL show the built-in types `session`, `task` and `box` and each type the project defines. Each row SHALL name its source: a built-in type, the project, or an organization. It SHALL name each type as BOX-161 names the type that supplies a value.
  <!-- gominimal/minimal#4006: the table writes `built in`, and `-o json` keeps `builtin`. `org` is reserved now, in the text and the `-o json` source enum, so organization types (gominimal/inbox#579, a BOX non-goal) need no schema change; no type carries it until then -->
  tier:     T0
  verify:   cargo nextest run -p minimal type_list_shows_builtin_and_project_types_with_source
  <!-- Owner ruling, Karl, 2026-12-07: the built-in types this release creates no box of (`agent`, `service`, `build`, `container-build`) are not shown, as his 2026-12-04 rule leaves out what is not implemented. They stay defined, and `min` still makes `build` boxes for package builds. -->

- **BCLI-020** WHEN `min type show <name>` runs THE SYSTEM SHALL render the type's defaults and constraints exactly as the architecture's table of built-in types states. It SHALL name the source of every value. The rows the table marks [proposed] are outside this requirement.
  <!-- event-driven; the table at L1214; the `[io] exec_enabled` row is in scope, and the [proposed] `on_oom` row belongs to the resources spec proposed in gominimal/minimal#1762 (BRES) -->
  tier:     T0
  verify:   cargo nextest run -p minimal type_show_matches_shipped_table_with_sources
  - IF `min type show` names `agent`, `service`, `build` or `container-build` THEN THE SYSTEM SHALL refuse it with exit 3. For `build` it SHALL say that `min` makes build boxes itself, and for the other three that a box of that type is not supported yet.
    tier:   T0
    verify: cargo nextest run -p minimal type_show_names_the_type_and_source_of_each_value
  - WHEN `min type show box` runs THE SYSTEM SHALL show an empty list of defaults and an empty list of constraints, since `box` is the type of an entry without a type (BOX-046).
    tier:   T0
    verify: cargo nextest run -p minimal type_show_matches_shipped_table_with_sources

- **BCLI-021** WHEN `min box spec <entry>` runs THE SYSTEM SHALL render the entry's expanded spec in the format `-o toml|json|yaml` names, with secrets as references only. Beside each value it SHALL name the layer and type BOX-161 reports for it. For an entry that declares a credentialed upstream, it SHALL include the rows BEP-038 renders. Beside the spec, and never in it, it SHALL render one row for each certificate of the expanded spec's `trusted_cas`, giving its subject, its issuer, its expiry, its SHA-256 fingerprint and the layer that named it, and it SHALL print on stderr a warning for each intermediate whose issuer is not in that list.
  <!-- `min box spec [path]` (BEP-038) renders a project's Box Egress Proxy rows; this spec adds the entry and box forms and `-o` on top of it, and moves the path form to `--repo-dir` (gominimal/minimal#2878). The trusted CA rows (gominimal/inbox#1300) follow the spec as a comment block in TOML and sit under a `trusted_cas` key beside `spec` in JSON and YAML, as the Box Egress Proxy rows do; the layer is a table of `minimal.toml`, a loadout or the client configuration (BOX-064) -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_renders_formats_secrets_as_refs
  - WHEN `min box spec` runs with no argument THE SYSTEM SHALL render BEP-038's rows for the project that the global `--repo-dir <dir>` names, else the current one.
    <!-- event-driven; the ruling on gominimal/minimal#2878, option 1. `--repo-dir` is the long form of the global `-C`, so it selects the project for every form: `min box spec --repo-dir <dir> <entry>` renders `<entry>` of the project in `<dir>` (BCLI-022) -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_repo_dir_renders_bep_rows
  - WHERE `min box spec` renders BEP-038's rows, with no argument, WHEN it runs with `--network <mode>` THE SYSTEM SHALL render the rows for a box of that network mode, and refuse a spec with exit 3 where a box created with that mode is refused.
    <!-- event-driven with a precondition; keeps the `--network` of the documented `min box spec [--network <mode>] [PATH]` (`docs/reference/cli-min.md`), so `min box spec --network own_ip --repo-dir ./project` gives what `min box spec --network own_ip ./project` gives today. The project form takes no other override flag -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_project_form_network_flag_sets_mode
  - IF `min box spec` renders BEP-038's rows, with no argument, and gets `--loadout`, `--no-loadouts`, `--no-hooks` or any override flag of BCLI-024 except `--network`, THEN THE SYSTEM SHALL fail with exit 2, naming the flag. It SHALL render nothing.
    <!-- unwanted; the same refusal the box form gives (BCLI-022): only the entry form takes the override flags, and the project form keeps only the `--network` it takes today -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_project_form_other_override_flag_exit2
  - WHEN `min box spec <entry>` runs with an override flag of BCLI-024, `--loadout`, `--no-loadouts` (BCLI-075) or `--no-hooks` (BCLI-076) THE SYSTEM SHALL pass it to BOX-064's command-line override layer exactly as `min box start` does. Its expanded spec SHALL have the same BOX-065 bytes as the spec `min box start` sends with the same flags. The comparison excludes the `-o` format and the layer and type beside each value.
    <!-- event-driven; the architecture's `min box spec <entry>` line and layer 7 of its expansion order (gominimal/arch#166): the pre-flight render is what the host receives -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_entry_override_flags_match_start

- **BCLI-077** WHEN `min box spec <entry>` renders an entry's `env_vars` (BOX-205) THE SYSTEM SHALL render each variable name once, with the value that BOX-180's merge gives it. Beside each name it SHALL name the layer that set it, as BOX-161 reports.
  <!-- event-driven; BOX-180: up to and including the entry, the most specific layer that sets a name wins, and each selected loadout adds the names it sets -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_renders_merged_vars_once_with_layer

- **BCLI-084** WHEN `min box spec <entry>` renders an expanded spec for which the expander reports BOX-231 warnings THE SYSTEM SHALL print each warning on stderr. Each warning SHALL name the variable and the layer that set it, say that its name looks like a secret's and that its value is stored as written, and name `[secrets]` as the place for a secret value.
  <!-- event-driven; BOX-230 and BOX-231 (gominimal/minimal#3756): a loadout's literal `env_vars` value is not a secret, and the expander warns on a name that looks like one. stderr keeps stdout to the spec, so `-o json` and `-o yaml` stay parseable. The exact text is written in the plan task and pinned in the test -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_entry_prints_secret_name_warnings_on_stderr
  - THE SYSTEM SHALL print BOX-231's warnings only from `min box spec`, and never before the box shell on an interactive start or attach.
    <!-- ubiquitous; the AGENTS.md rule for the box shell: the shell's first paint replaces anything printed before it, so an advisory goes to a surface that stays. `min box spec` is that surface -->
    tier:   T0
    verify: cargo nextest run -p minimal secret_name_warnings_print_only_from_box_spec

- **BCLI-085** WHEN `min box spec <entry> -o json` runs THE SYSTEM SHALL name beside each value the principal that BOX-238 reports for it.
  <!-- event-driven; decided 2026-12-01. BCLI-021 already names the layer and type beside each value. The principal says which project or loadout set it, and a value from `[upstream]` or a built-in Box Type's defaults has none -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_json_names_principal_per_value

- **BCLI-086** WHERE `--allow-service <name>` is given THE SYSTEM SHALL add the hosts of the library service `<name>` to `egress.allow_dns_hosts` as `--allow-dns-hosts` does, and add no grant.
  tier:     T0
  verify:   cargo nextest run -p minimal allow_service_flag_adds_service_hosts
  <!-- optional-feature; gominimal/inbox#1328. The flag is a convenience, so the hosts are written out in the expanded spec and no service name reaches the proxy. A grant comes from `uses` -->
  - IF `--allow-service` is given together with `--deny-all-egress` THEN THE SYSTEM SHALL fail with exit 2, naming both flags, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal allow_service_with_deny_all_egress_exit2
    <!-- unwanted; as `--allow-dns-hosts` does, because the flag adds a destination that `--deny-all-egress` empties -->
  - IF `--allow-service` would add a name to a box that can declare no name rule THEN THE SYSTEM SHALL refuse the creation with exit 3, as BEP-102 does for `uses`.
    tier:   T0
    verify: cargo nextest run -p minimal allow_service_refused_for_box_that_cannot_declare_name_rules
  - IF `--allow-service` names a service that the library does not hold THEN THE SYSTEM SHALL fail with exit 2 and list the names the library holds.
    tier:   T0
    verify: cargo nextest run -p minimal allow_service_unknown_name_exit2_lists_names

- **BCLI-087** WHEN `--deny-all-egress` or `--network none` is given THE SYSTEM SHALL empty the `uses` of the layers below the command line.
  tier:     T0
  verify:   cargo nextest run -p minimal deny_all_egress_and_network_none_empty_uses
  <!-- event-driven; gominimal/arch#209. The flags empty every allow list, and a service adds hosts to one. A `none` box refuses a grant (BEP-009), so a `uses` that an earlier layer set would otherwise refuse `--network none` on a file that accepts it -->

- **BCLI-088** WHEN `min box spec <entry>` runs THE SYSTEM SHALL show each host that a service or a loadout's list added, with the service or the loadout that added it, and each grant that a service derived, with the service that derived it.
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_shows_service_hosts_and_derived_grants_with_source
  <!-- event-driven; gominimal/inbox#1327 and #1328. The render is exactly what a Box Host receives where the creation has nothing left to ask. A host that a service added takes a source as any other value does, so BCLI-085 and BOX-238 apply -->
  - THE SYSTEM SHALL show each grant with the layer or loadout that asked for it, and whether the project is approved, undecided or denied for its credential.
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_shows_each_grant_asker_and_approval_state
    <!-- ubiquitous; BEP-105 to BEP-108. The state is read from the tables and nothing is asked, so the render never prompts -->
  - THE SYSTEM SHALL list each service and each list of a loadout that was left out, with the reason.
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_lists_left_out_loadout_services_with_reason
    <!-- ubiquitous; BOX-241. The left-out items are beside the spec and never in it, as comments in the TOML render and as a further key in `-o json` and `-o yaml` -->

- **BCLI-078** IF expanding an entry fails under BOX-172, BOX-174, BOX-181, BOX-182, BOX-183, BOX-206 or BOX-207 THEN THE SYSTEM SHALL fail `min box spec <entry>`, `min box start`, `min box run`, `min session start` and `min task run` with exit 3, and print the error that requirement states. It SHALL create nothing and render nothing.
  <!-- unwanted; spec 29 states each refusal's content, and this requirement binds the commands that print it. What each error tells the person:
       BOX-172: the loadout and the key, that a loadout cannot set `loadout_mode`, and to remove the key from that loadout.
       BOX-174: the key, the value and the layer that set it, and that `sealed` and `open` are the accepted values.
       BOX-181: the type whose constraint holds `loadout_mode`, the key and the layer that set the other value, as BOX-061 names them. The expansion fails before any loadout is read.
       BOX-182: the file and the `ask` rule in the client's `[loadout-file-rules]` that met no terminal. The read is denied.
       BOX-183: the variable and both sources that set it to different resolved values, and the remedy of adding the variable to the `ignore` list of the user policy.
       BOX-206: the file, the table and the variable that two of its variable keys set to two different values. From the release that refuses `vars` and `vars_lenient`, the file, the key, and the hint that BOX-206 prints (owner ruling 2026-12-03, gominimal/minimal#3971).
       BOX-207: the variable and the file, and which characters a variable name can hold -->
  tier:     T0
  verify:   cargo nextest run -p minimal expansion_refusals_exit3_on_spec_and_create_verbs

- **BCLI-022** WHEN `min box spec <box>` addresses a box (BCLI-002) THE SYSTEM SHALL render the spec stored in that box's record. Its TOML form SHALL list each certificate of the stored spec's `trusted_cas` and `infrastructure_cas` with its subject, its issuer, its expiry and its SHA-256 fingerprint, and SHALL label each certificate of `infrastructure_cas` as added by the box's provider.
  <!-- the stored spec names every CA that the host wrote into the box's trust store (BEP-011), the Box Egress Proxy's root among `infrastructure_cas` where the box takes one -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_box_renders_stored_copy
  - WHEN `min box spec` runs with an argument THE SYSTEM SHALL read it as an entry of the project that `--repo-dir` names, else as a box address. Without `--repo-dir`, it SHALL read it as an entry of the current project, else as a box address. It SHALL never read the argument as a directory.
    <!-- event-driven; the ruling on gominimal/minimal#2878: a bare argument is an entry, else a box. The owner confirmed on 2026-11-09 that the bare directory form gets no alias: the directory form is only `-C` / `--repo-dir`. So a box keeps its name when a directory has the same name -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_argument_entry_then_box
  - IF `min box spec` gets an override flag of BCLI-024, `--loadout`, `--no-loadouts` or `--no-hooks`, and its argument resolves to a box, THEN THE SYSTEM SHALL fail with exit 2, naming the flag. It SHALL render nothing.
    <!-- unwanted; the architecture's `min box spec <box|self>` line: the box form renders the spec as stored and takes no override flags -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_box_with_override_flag_exit2
  - WHEN `min box spec <box>` renders a stored spec THE SYSTEM SHALL list each lifecycle hook in the spec. Each row SHALL show the hook's transition, its description, whether it is inline or external, and the loadout or project that declared it.
    <!-- event-driven; the rows `min session hooks` lists today (11-spec-lifecycle-hooks, Disabling and listing). The ruling on gominimal/minimal#2877 keeps each hook's declarer in the stored spec, so `min box spec <box>` lists every column `min session hooks` lists today; the BOX amendment that names the field is in the Rollout. A box created with `--no-hooks` (BCLI-076) carries no hook -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_box_lists_hooks_with_declarer
  - WHEN `min box spec <box>` renders a stored spec in the TOML form THE SYSTEM SHALL show the box's name as its record holds it, and say whether a person wrote the name or the host derived it.
    <!-- event-driven; gominimal/arch#195: a box's name is held in the box record with its origin (BOX-228) and never read from its Box Spec (BOX-227). So after a rename this shows the new name. The TOML form shows it as comment lines. The `-o json` and `-o yaml` forms render the spec only: `min box show -o json` and `min box list -o json` (`min/v1/box`) carry the name and its origin, so one fact keeps one home -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_box_shows_record_name_and_origin
  - WHERE the stored spec sets `[box] name` THE SYSTEM SHALL label that value in the TOML form of `min box spec <box>` as the entry's default name request, and never as the box's name.
    <!-- optional-feature; gominimal/arch#195: `[box] name` stays a key of the entry, read only at creation as the requested name (BCLI-079). After a rename it differs from the box's name. The `-o json` and `-o yaml` forms carry the key as the spec stores it, with no label -->
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_box_labels_box_name_as_default_request

- **BCLI-023** THE SYSTEM SHALL render every section of a spec in `min box spec` whether or not the current host enforces it.
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_renders_unenforced_sections

- **BCLI-024** WHEN `min box start`, `min box run`, `min session start` or `min task run` runs with a `[network]` override flag THE SYSTEM SHALL pass the flag's value to BOX-064's command-line override layer. That layer applies last, after loadouts. Each flag SHALL change only the key it names, and the rest of the expanded `[network]` table SHALL stay in place. `--deny-all-egress` names no key and is the exception: it empties the allow lists that its sub-bullet lists. The stored spec and `min box show --network` SHALL hold the overridden value. Where BOX-071 projects the key, the projection SHALL hold it too. The reference SHALL document each flag as an override of the entry's `[network]` key it names.
  <!-- event-driven; the architecture's Type nouns paragraph and layer 7 of its expansion order (gominimal/arch#166). Type constraints are checked after the layer, and the projection carries its result to Cedar, so no flag reaches past a type constraint, the egress ceiling or policy (BOX's checks, not this spec's) -->
  tier:     T0
  verify:   cargo nextest run -p minimal network_flags_override_stored_spec_and_projection
  - THE SYSTEM SHALL provide one `[network]` override flag for each key of `[network]` and of `[network.egress]`. A key of `[network.bep]` SHALL get no flag from this rule. Each flag SHALL be named after its key: `--`, then the key's last dotted segment with each `_` written as `-`. The flag for `mode` SHALL be `--network`. `--deny-all-egress` SHALL be an override flag too, though it has no key of its own.
    <!-- ubiquitous; the architecture names the flags by this rule (`--network <mode>`, `--ingress <port>`, `--allow-dns-hosts` for `egress.allow_dns_hosts`) and leaves the list of spellings to this spec, which states it as the rule so a key added to `[network]` or `[network.egress]` gets its flag without a spec change. `[network.bep]` is out of the rule because its `no_proxy` key would give `--no-proxy`, which in this grammar reads as a negation -->
    tier:   T0
    verify: cargo nextest run -p minimal network_override_flag_per_key_named_after_key
  - WHERE a `[network]` override flag names a list key THE SYSTEM SHALL add each value the flag gives to the list, as BOX-064 unions lists. Each use of the flag SHALL add one item. `--allow-protocols` is the exception.
    tier:   T0
    verify: cargo nextest run -p minimal network_list_flag_adds_to_list
  - WHERE a `[network]` override flag names a scalar key THE SYSTEM SHALL replace the key's value with the flag's value.
    tier:   T0
    verify: cargo nextest run -p minimal network_scalar_flag_replaces_value
  - WHERE `--allow-protocols` is given THE SYSTEM SHALL replace `egress.allow_protocols` with the values its uses give, whether that list is wider or narrower than the one below it.
    <!-- optional-feature; the architecture's Type nouns paragraph (gominimal/arch#166): the key restricts protocols, so its flag replaces the list instead of adding to it. BOX-064's command-line layer sub-bullet (gominimal/minimal#3200, in gominimal/minimal#3177) states the same replace rule -->
    tier:   T0
    verify: cargo nextest run -p minimal allow_protocols_flag_replaces_list
  - WHERE `--deny-all-egress` is given THE SYSTEM SHALL empty every allow list in `egress`: `egress.allow_dns_hosts`, `egress.allow_subnets` and `egress.allow_protocols`. A key that is not an allow list, such as `mode`, SHALL keep the value its own override flag or the layers below give it, so `--network own_ip --deny-all-egress` sets `mode = own_ip`.
    <!-- optional-feature; NET-140 holds for the lists the flag empties, as the owner ruled on 2026-11-09, and gominimal/arch#173 corrects the architecture's lines that named only two lists. Which flags can combine with it is the owner's later 2026-11-09 ruling (next two sub-bullets), and gominimal/minimal#3220 amends spec 18's NET-140 to match. The flag can only narrow, so a broker grant whose hosts it removes then fails validation (BEP-008, exit 3) -->
    tier:   T0
    verify: cargo nextest run -p minimal deny_all_egress_flag_empties_every_allow_list
  - IF `--deny-all-egress` is given together with `--allow-subnets` or `--allow-dns-hosts` THEN THE SYSTEM SHALL fail with exit 2, naming both flags. It SHALL create nothing and render nothing.
    <!-- unwanted; NET-140 declares every allow list present and empty, so a flag that adds a destination contradicts it. Spec 18 on main refuses every `--allow-*` and `--deny-*` flag here, and gominimal/minimal#3220 amends it to this narrower rule (Rollout). The owner re-ruled on 2026-11-09, to match the ruling on gominimal/minimal#3159: `--deny-subnets` and `--allow-protocols` only narrow, so they still combine with `--deny-all-egress`, and so does a flag for a key that is not an egress list, such as `--network <mode>` -->
    tier:   T0
    verify: cargo nextest run -p minimal deny_all_egress_with_allow_subnets_or_dns_hosts_exit2_creates_nothing
  - WHERE `--deny-all-egress` is given together with `--allow-protocols` or `--deny-subnets` THE SYSTEM SHALL apply those flags after `--deny-all-egress` empties the allow lists. So `--deny-all-egress --allow-protocols tcp` empties `egress.allow_dns_hosts` and `egress.allow_subnets`, and sets `egress.allow_protocols` to `["tcp"]`.
    <!-- optional-feature; the owner's 2026-11-09 ruling (gominimal/minimal#3159): both flags only narrow, so they apply after deny-all. `--deny-subnets` adds its ranges to the `deny_subnets` the layers below give -->
    tier:   T0
    verify: cargo nextest run -p minimal deny_all_egress_then_allow_protocols_sets_protocol_list
  - WHEN `--network none` is given THE SYSTEM SHALL clear the `egress` and `ingress` that earlier layers set, as a layer's `mode = "none"` does (BOX-048). Every other override flag SHALL still change only the key it names.
    <!-- event-driven; gominimal/arch#200. A `none` box refuses egress (NET-065), so without the clear an inherited `egress` would refuse `--network none` on a file that a layer's `mode = "none"` accepts. An egress flag given with `--network none` is still refused -->
    tier:   T0
    verify: cargo nextest run -p minimal network_none_flag_drops_file_egress_and_ingress_in_box_spec
    verify: cargo nextest run -p minimal network_none_flag_drops_file_egress_and_ingress_on_start
    verify: cargo nextest run -p minimal network_none_flag_drops_file_egress_and_ingress_on_task_run

- **BCLI-073** WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `open`, WHEN `min box start` or `min session start` runs with `--loadout <l>` THE SYSTEM SHALL pass each loadout that `--loadout` names to BOX-064's selected-loadouts layer. The stored spec SHALL hold each of them.
  <!-- event-driven with a precondition; the architecture's `session start` and `box start` carry `--loadout <l>…` (gominimal/arch#124), a per-invocation Loadout Entry. The gate reads the effective mode, as the owner ruled on gominimal/minimal#3069 (BOX-166, BOX-167, BOX-170), so a session entry gets `open` from its type default (BOX-168) unless a project layer sets `sealed`. `upstream-only` is no mode: the owner dropped it on 2026-11-05, and BOX-174 refuses any value but `sealed` and `open` -->
  tier:     T0
  verify:   cargo nextest run -p minimal start_loadout_flag_selects_loadouts_layer
  - IF `min box start`, `min box run`, `min session start`, `min task run` or `min box spec <entry>` names a loadout with `--loadout` for a box whose `loadout_mode`, as BOX-064's layers up to and including the entry set it, is `sealed` THEN THE SYSTEM SHALL report BOX-173's refusal with exit 3. It SHALL create nothing and render nothing.
    <!-- unwanted; BOX-173 fixes what the refusal tells the person: the loadout, that the box's `loadout_mode` is `sealed` and the layer that set it, and the remedy of running without `--loadout`. Unless a Box Type constraint holds the mode, it also names setting `loadout_mode = "open"` in the entry, and otherwise it names that type. A named loadout never disappears silently (owner ruling 2026-11-05) -->
    tier:   T0
    verify: cargo nextest run -p minimal create_verbs_named_loadout_on_sealed_box_exit3
  - WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `sealed`, WHEN a create verb or `min box spec <entry>` runs without `--loadout` THE SYSTEM SHALL create or render the box without reading any default loadout, and print nothing about the loadouts it skips.
    <!-- optional-feature; BOX-166, BOX-171 and BOX-175: a sealed box reads neither `default_loadouts` nor the `default` loadout, so a broken default loadout cannot fail a sealed task, and a healthy start prints nothing new -->
    tier:   T0
    verify: cargo nextest run -p minimal sealed_box_reads_no_default_loadout_and_prints_nothing

- **BCLI-075** WHEN `min box start`, `min box run`, `min session start`, `min task run` or `min box spec <entry>` runs with `--no-loadouts` THE SYSTEM SHALL leave BOX-064's selected-loadouts layer empty. It SHALL not apply the client config's `default_loadouts`.
  <!-- event-driven; the architecture's Type nouns paragraph (gominimal/arch#166). Where the box's `loadout_mode` seals loadouts out, none applies anyway and the flag changes nothing (gominimal/minimal#3068) -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_verbs_no_loadouts_empties_loadouts_layer
  - IF one of those commands receives both `--no-loadouts` and `--loadout` THEN THE SYSTEM SHALL fail with exit 2, naming both flags. It SHALL fail before it creates the box, and create nothing.
    <!-- unwanted; the architecture: giving both is exit 2 -->
    tier:   T0
    verify: cargo nextest run -p minimal no_loadouts_with_loadout_exit2_creates_nothing
  - WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `open`, WHEN `min box run` or `min task run` runs with `--loadout <l>` THE SYSTEM SHALL pass each loadout that `--loadout` names to BOX-064's selected-loadouts layer.
    <!-- event-driven with a precondition; the architecture: every `start` and `run` takes `--loadout <l>`. The mode is the effective one (BOX-170), which any project layer can set: `[defaults]`, `[defaults.task]`, a project type or the entry. A task's built-in default is `sealed` (BOX-169), and a loadout the mode seals out is exit 3 (BCLI-073, BOX-173) -->
    tier:   T0
    verify: cargo nextest run -p minimal run_loadout_flag_selects_loadouts_layer

- **BCLI-076** WHEN `min box start`, `min box run`, `min session start`, `min task run` or `min box spec <entry>` runs with `--no-hooks` THE SYSTEM SHALL empty the composed lifecycle-hook list in BOX-064's command-line override layer. The expanded spec, and the stored spec of a box it creates, SHALL carry no lifecycle hook.
  <!-- event-driven; the architecture's Type nouns paragraph, layer 7 of its expansion order and the Box Spec's `[[lifecycle_hooks]]` comment (gominimal/arch#161, ruled in gominimal/arch#166). It is the successor of the lifecycle-hooks spec's `min session activate --no-hooks` (11-spec-lifecycle-hooks, Disabling and listing), which keeps the flag on the session record; here the stored spec carries the empty list -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_verbs_no_hooks_stores_no_hooks
  - WHEN a box that was created with `--no-hooks` resumes, is attached, is detached or ends THE SYSTEM SHALL run no lifecycle hook for it.
    <!-- event-driven; the architecture: a resume, an attach, a detach and the box's end run none, `hooks_on_resume` included, because the stored spec holds no hook to run -->
    tier:   T0
    verify: cargo nextest run -p minimald no_hooks_box_runs_no_hook_on_resume_attach_detach_end

- **BCLI-025** WHEN `min box show <box> --network` runs THE SYSTEM SHALL render the box's effective network policy: the ingress and egress rules in force, with the default a box gets where it declares none, each dynamic ingress mapping the box published while it runs, and the names its egress refused (NET-172). Under `-o json` it SHALL write the one `min/v1/session-policy` document to stdout in place of the text. IF `-o yaml` comes with `--network` THEN THE SYSTEM SHALL refuse the command with exit 2 and look up no box.
  <!-- amended by T55: the successor of `min session policy` (BCLI-042), so it renders the policy the gate enforces, not the stored `[network]` TOML section; amended by #3970: the refused names NET-172 records, which `box_show_network_lists_refused_names` pins in the text and the document -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_show_network_renders_effective_policy

### The command tree, aliases and hosts

- **BCLI-026** THE SYSTEM SHALL provide `min box start`, `run`, `list`, `show`, `spec`, `stop`, `rm`, `prune`, `resume`, `rename`, `restart`, `logs`, `wait`, `events`, `cp`, `exec` and `attach` with the flags the architecture's command reference lists. The exceptions are the Non-goals: `--all-providers`, `--provider` naming a remote provider, `--using <pkg>[@<ver>]`, `min box wait --parent <box|self> [--any]`, and `self` as the value of `--parent`. The verbs SHALL also take BCLI-053's `--timeout` for `exec`, BCLI-068's `--exec` for `attach`, and BCLI-069's `--name` for `start` and `run`.
  <!-- limited to the flags this spec delivers, the rest in Non-goals -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_verbs_exist_with_arch_flags

- **BCLI-027** THE SYSTEM SHALL accept the plural of every countable noun.
  tier:     T0
  verify:   cargo nextest run -p minimal plural_nouns_accepted

- **BCLI-028** THE SYSTEM SHALL generate `--help` at every level and shell completions from one command model.
  tier:     T0
  verify:   cargo nextest run -p minimal help_and_completions_from_one_model

- **BCLI-029** WHEN `min box start [<entry>]` or `min session start [<entry>]` runs THE SYSTEM SHALL create the box. Unless the caller passes `--detach`, it SHALL attach the caller's terminal to the box.
  tier:     T0
  verify:   cargo nextest run -p minimal start_attaches_pty_box_unless_detached
  verify:   cargo nextest run -p minimal a_start_s_attach_sees_a_box_of_any_type
  - IF `min box start` or `min session start` runs off a TTY without `--detach` for an entry whose spec sets `pty_enabled` THEN THE SYSTEM SHALL fail with exit 2 naming `--detach`. It SHALL fail before it creates the box, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal start_off_tty_exit2_names_detach
  - IF `min box start` or `min session start` names an entry whose expanded `pty_enabled` is not `true` THEN THE SYSTEM SHALL fail with exit 2 before it creates the box, and create nothing. It SHALL name the attribute and the layer or type that sets it, and the entry's action key when its own table sets one. Where a run admits the entry, it SHALL name `min box run <entry>`.
    tier:   T0
    verify: cargo nextest run -p minimal start_refuses_entry_with_run_command_exit2_hints_box_run
    verify: cargo nextest run -p minimal start_refuses_entry_without_terminal_exit2
    <!-- unwanted; BOX-160: a start creates a box with a terminal, so every box a start creates has a terminal for a later attach (BCLI-068) -->
  - WHEN `min box start` or `min session start` names an entry whose own table sets an action key and whose expanded `pty_enabled` is `true` THE SYSTEM SHALL create the box with that command as its first process on the box's terminal (spec 29 BOX-245), and attach as for any other start, unless the caller passes `--detach`.
    tier:   T0
    verify: cargo nextest run -p minimal start_refuses_entry_with_run_command_exit2_hints_box_run
    verify: cargo nextest run -p minimal bare_min_starts_a_picked_session_entry_with_a_run_command
    <!-- event-driven; the architecture's Box Spec example: `[execution] exec = "bash --noprofile -l"`. A run still refuses the entry, because it has a terminal (BCLI-010) -->

- **BCLI-069** WHERE `min box start`, `min box run`, `min session start` or `min task run` runs with `--name <name>` THE SYSTEM SHALL send `<name>` as the requested name of the create request, in place of the entry's `[box] name`. BOX-163 then names the box exactly `<name>`, and the Box Host assigns it (BOX-220).
  <!-- optional-feature; gominimal/arch#195: a name is a creation argument, never a spec value. BOX-163 takes `--name` before `[box] name` -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_verbs_send_name_flag_as_requested_name
  - WHERE a create verb runs with `--name <name>` THE SYSTEM SHALL send the expanded spec that the same entry gives without the flag, so the flag changes neither the spec nor its projection digest.
    <!-- optional-feature; BOX-227: the Box Host never reads a box's name from its spec. So two people who start one entry get one digest, whatever they call their boxes -->
    tier:   T0
    verify: cargo nextest run -p minimal create_name_flag_leaves_expanded_spec_unchanged
  - IF a create verb runs under a written name, from `--name` or the entry's `[box] name`, that a box on the same host has, in any state, THEN THE SYSTEM SHALL report BOX-163's refusal with exit 2 and create nothing. The message SHALL say that the name is taken. Where the caller holds Gatehouse `BoxRead` on that box, it SHALL name that box, its state and the verb that goes back into it where one fits: `min box attach <name>` for a box whose spec sets `pty_enabled` and `min box restart <name>` for one whose spec sets `lifetime = "until_stopped"`. It SHALL name `min box rm <name>`, or `min box rm --force <name>` where it names a running box (BCLI-004), which frees the name, and `--name <other>`, which starts another box from the entry.
    <!-- unwanted; the architecture's naming rule (gominimal/arch#186): Minimal never changes a written name, because a script, a URL or another box's egress rule addresses it -->
    tier:   T0
    verify: cargo nextest run -p minimal create_written_name_held_exit2_names_holder_and_next_steps
  - IF a create verb's written name is taken and the caller does not hold Gatehouse `BoxRead` on the box that has it THEN THE SYSTEM SHALL say in the refusal only that the name is taken, and name no box, no state and no verb that goes back into it.
    <!-- unwanted; the architecture's shared-host rule: every person with a box on a Box Host shares its names, and a refusal names the box that has the name only as far as the caller may read that box -->
    tier:   T0
    verify: cargo nextest run -p minimal create_written_name_held_without_box_read_names_no_box

- **BCLI-070** WHEN `min box start`, `min box run`, `min session start` or `min task run` creates a box under a derived name that a box on the same host has THE SYSTEM SHALL create the box under the name BOX-212 numbers, and never refuse the creation for its name.
  <!-- event-driven; the architecture's naming rule (gominimal/arch#186): `start` and `run` always create a box, and one rule names it. So a second concurrent `min task run build` on one host succeeds as `build-1` -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_derived_name_held_takes_number

- **BCLI-079** WHEN a create verb runs without `--name` and the entry sets `[box] name` THE SYSTEM SHALL send that value as the requested name of the create request.
  <!-- event-driven; gominimal/arch#195: `[box] name` is the entry's default name request, which the client reads at creation and nothing reads from a stored spec afterwards -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_sends_box_name_as_requested_name

- **BCLI-080** WHEN a create verb runs without `--name` and the entry sets no `[box] name` THE SYSTEM SHALL send the create request with no requested name, so the Box Host derives the name (BOX-211).
  <!-- event-driven; BOX-220 takes the entry part of a derived name from the entry's name that BOX-229 carries with the spec (BCLI-083) -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_without_name_sends_no_requested_name

- **BCLI-083** WHEN a create verb sends a create request THE SYSTEM SHALL include the project's name in it, and send with the expanded spec the entry's name as BOX-229 carries it, the v0 key `entry` outside the canonical `box.toml` bytes.
  <!-- event-driven; this holds for every create request, with or without a requested name (BCLI-069, BCLI-079, BCLI-080). BOX-220: the project's name and the entry are the two parts of a derived name, and the client knows both. The architecture's "Box names" has the client send them, and the Box Host assign the name -->
  tier:     T0
  verify:   cargo nextest run -p minimal create_request_carries_project_name_and_entry

- **BCLI-081** WHERE `min box start`, `min session start`, `min task run` or `min box run` does not attach this terminal to the box, WHEN the Box Host reports that the box took a number (BOX-221) THE SYSTEM SHALL say so on stderr: a start in its result line and the next-step lines under it, a run in a line and its next-step lines before the run's own lines. It SHALL name the name the box took and the name it did not get. Where a box on the host has that name and the caller holds Gatehouse `BoxRead` on it, it SHALL say so, and name that box's state and the verb that fits it: `min box attach <name>` for a box whose spec sets `pty_enabled`, `min box restart <name>` for one whose spec sets `lifetime = "until_stopped"`, else `min box logs <name>`. Where a box on the host has that name, it SHALL also name `min box prune`, which removes stopped boxes.
  <!-- optional-feature; the architecture's naming rule (gominimal/arch#186, architecture.md line 412) announces a numbered box on stderr with `min box prune`, and line 414 makes `run` and `start` differ only in how the caller is connected. gominimal/arch#195 point 2 keeps that line off an interactive start (BCLI-082). The CLI output pass (#4006) folds a start's announcement into its result line. A reserved name and a name in the form of a box id belong to no box, so they name no `min box prune` -->
  tier:     T0
  verify:   cargo nextest run -p minimal unattached_create_numbered_prints_one_stderr_line
  - IF the derived name that the box did not get is one the form rule excludes THEN THE SYSTEM SHALL say so in the line, and name no box.
    <!-- unwanted; the architecture's naming rule: a reserved label or the form of a box id counts as taken, so the box of a project in a directory named `self` is `self-1` -->
    tier:   T0
    verify: cargo nextest run -p minimal unattached_create_numbered_excluded_name_names_no_box
  - IF a numbered box's derived name is taken and the caller does not hold Gatehouse `BoxRead` on the box that has it THEN THE SYSTEM SHALL say in the line that the box took a number because the name is taken. The line SHALL still name the name the box took, and `min box prune` for the case that a stopped box has the name, and name no other box, no state and no verb for the box that has the name.
    <!-- unwanted; the architecture's shared-host rule, as for BCLI-069's refusal -->
    tier:   T0
    verify: cargo nextest run -p minimal unattached_create_numbered_without_box_read_names_no_box

- **BCLI-082** WHEN `min box start` or `min session start` attaches this terminal to a box that took a number THE SYSTEM SHALL print nothing about the box's name before the box shell.
  <!-- event-driven; gominimal/arch#195 point 2, decided in https://github.com/gominimal/arch/issues/195#issuecomment-7118352074 and not yet in `architecture.md`, and the AGENTS.md rule for the box shell: the shell's first paint replaces anything printed before it -->
  tier:     T0
  verify:   cargo nextest run -p minimal attached_start_numbered_prints_nothing_before_shell

- **BCLI-071** WHEN `min session start` runs with no entry THE SYSTEM SHALL start the `default` session entry, else the project's only session entry. When it counts session entries, it SHALL include the implicit `default` entry BOX-165 expands, except where BOX-165 starts another entry in its place.
  tier:     T0
  verify:   cargo nextest run -p minimal session_start_without_entry_picks_default_else_sole
  - IF `min session start` runs with no entry and the project declares several session entries, none of them `default`, THEN THE SYSTEM SHALL fail with exit 2. It SHALL list the session entries, with a hint naming `min session start <entry>`.
    tier:   T0
    verify: cargo nextest run -p minimal session_start_without_entry_ambiguous_exit2_lists_entries
  - IF a bare `min session start` finds zero session entries, and another type's entry blocks BOX-165's implicit `default`, THEN THE SYSTEM SHALL fail with exit 2. It SHALL name that entry, with a hint to declare a session entry or rename the blocking entry.
    tier:   T0
    verify: cargo nextest run -p minimal session_start_without_entry_blocked_default_exit2_names_fix

- **BCLI-072** WHEN `min box start` runs with no entry THE SYSTEM SHALL start the `default` entry, whatever its type, else the project's only entry. When it counts entries, it SHALL include the implicit `default` entry BOX-165 expands, except where BOX-165 starts another entry in its place.
  tier:     T0
  verify:   cargo nextest run -p minimal box_start_without_entry_picks_default_else_sole
  - IF `min box start` runs with no entry and the project declares several entries, none of them `default`, THEN THE SYSTEM SHALL fail with exit 2. It SHALL list the entries, with a hint naming `min box start <entry>`. Where BOX-165 expands an implicit `default` entry, or starts another entry in its place, the start SHALL take that entry and not fail.
    tier:   T0
    verify: cargo nextest run -p minimal box_start_without_entry_ambiguous_exit2_lists_entries
  - IF `min box start` runs with no entry and picks an entry whose attributes a start does not admit THEN THE SYSTEM SHALL refuse it as BCLI-029 states.
    tier:   T0
    verify: cargo nextest run -p minimal start_refuses_entry_with_run_command_exit2_hints_box_run

- **BCLI-089** WHEN `min box start <entry>` or `min session start <entry>` names an entry whose type is a project Box Type with the built-in root `session` THE SYSTEM SHALL start the entry as a session entry, and BCLI-071 SHALL count it as a session entry. `min box start` SHALL start an entry of any other type that this release creates boxes of when its attributes fit a start (BCLI-029).
  tier:     T0
  verify:   cargo nextest run -p minimal project_type_entry_starts_by_its_root
  <!-- event-driven; the architecture's Addressing: a built-in type noun narrows the search to entries whose type's built-in root is that type, and `min box` searches every entry regardless of type. The box's terminal, lifetime and network follow its expanded spec, the type's defaults included (BOX-064, BOX-233), and a start admits the entry by its attributes, not its root (BOX-160) -->
  - WHEN `min box start <entry>` or `min session start <entry>` starts an entry whose project Box Type's defaults set `network` THE SYSTEM SHALL send the create request with that network, as BOX-233 states.
    tier:   T0
    verify: cargo nextest run -p minimal project_type_entry_start_takes_its_type_network
  - IF `min box start` names an entry whose type has a built-in root other than `session`, `task` and `box` THEN THE SYSTEM SHALL fail with exit 3 before it creates the box, and create nothing. It SHALL name the entry's type, and say that a box of that type is not supported yet (BOX-063).
    tier:   T0
    verify: cargo nextest run -p minimal project_type_entry_starts_by_its_root
  - IF `min box start` or `min session start` needs the built-in root of an entry whose type resolves to none THEN THE SYSTEM SHALL fail with exit 3 and the error BOX-059's resolution gives, before it creates the box, and create nothing. A `[box_types]` type that does not resolve SHALL fail, with exit 3 and the first such error, the start of an entry of any `[box_types]` type, a type that resolves included, so the start of a typed entry and the pick that counts the entries refuse alike.
    tier:   T0
    verify: cargo nextest run -p minimal project_type_entry_starts_by_its_root
    <!-- unwanted; architecture.md Box Types (line 1502) and its exit-code table (line 371): a type that does not resolve, a cycle or an unknown `extends` is invalid configuration, exit 3, and an entry with no `type` has the type `box` (BOX-046), and a file with a broken `[box_types]` resolves no project type, as the expansion reads it (`BoxTypes::from_file`). An entry of type `session` or `task` still starts when the start names it; a start that names no entry and has to count the entries refuses on the broken one -->

- **BCLI-090** WHEN `min box run <entry>` names an entry declared as `[boxes.<entry>]` that sets an action key, and whose expansion (BOX-064) does not set `pty_enabled = true`, THE SYSTEM SHALL run the entry as it runs a `[tasks.<entry>]` entry, whatever the entry's type. `min task run <entry>` SHALL so run such an entry whose type is `task`, or a project Box Type with the built-in root `task`.
  tier:     T0
  verify:   cargo nextest run -p minimal task_type_entry_run_takes_its_type_network
  verify:   cargo nextest run -p minimal project_type_entry_starts_by_its_root
  verify:   cargo nextest run -p mfile boxes_task_entries_read_as_tasks
  verify:   cargo nextest run -p mfile boxes_entries_read_as_tasks_by_their_settings
  verify:   cargo nextest run -p minimal task_run_refuses_box_typed_entry_exit4
  <!-- event-driven; architecture.md design principle 8: what a box can do is read off its attributes, never its type. The file reads an entry as a task by what the entry sets, a run command and no terminal, and not by its type (BOX-063). The architecture's Addressing keeps one difference between the two verbs: `min task run` narrows the search to entries whose type's built-in root is `task`, and `min box` searches every entry regardless of type. `[tasks.<name>]` is sugar for `type = "task"` (BOX-046), so an entry of a type that extends `task` is declared as `[boxes.<name>]`. The box's command is read from the project's file on the client when the box is created. This ends the interim refusal of gominimal/minimal#3213 (gominimal/minimal#3996) -->
  - WHEN `min task run <entry>` or `min box run <entry>` runs an entry whose project Box Type's defaults set `network` THE SYSTEM SHALL send the create request with the network that BOX-064's layers resolve, the type's defaults under the entry's own tables and the command line's override flags (BCLI-024), as BOX-233 states, and the stored spec SHALL carry it.
    tier:   T0
    verify: cargo nextest run -p minimal task_type_entry_run_takes_its_type_network
  - WHEN `min task run <entry>` or `min box run <entry>` runs an entry whose project Box Type's defaults set `packages` THE SYSTEM SHALL send those packages with the box's entry, as BOX-064 unions them.
    tier:   T0
    verify: cargo nextest run -p minimal task_type_entry_run_takes_its_type_network
  - WHEN `min task run <entry>` or `min box run <entry>` runs an entry whose expansion (BOX-064) sets a `network` key THE SYSTEM SHALL apply that key to the box as a start of a session entry applies it. The key SHALL apply from each layer: the entry's own table, `[defaults.<type>]`, `[defaults]` and the defaults of each Box Type in its type chain. This SHALL hold for `ingress`, `quic443` and `bep`. The run SHALL accept `network.dynamic_ingress`, as a start does. The key sets no stance on a run or a start: only `--dynamic-ingress` sets one.
    tier:   T0
    verify: cargo nextest run -p minimal a_run_takes_every_network_key_of_its_layers
    verify: cargo nextest run -p minimal a_run_takes_own_ip_on_a_vm_host
    verify: cargo nextest run -p minimal network_none_flag_drops_file_egress_and_ingress_on_task_run
    verify: cargo nextest run -p minimal box_spec_task_entry_preview_applies_network_bep
    <!-- event-driven; architecture.md Box Types: a Box Type is a named bundle of defaults and constraints, and a box's behaviour follows the settings of its spec. A run and a start build the spec from one expansion, so a run's box gets every key that the expansion gives it. `[defaults]` is a layer of every entry (architecture.md line 1408), and a key meant for sessions only belongs in `[defaults.session]` (line 1409). `mode = "none"` in a more specific layer, and `--network none` as the last layer, clear the `ingress` that earlier layers set (gominimal/arch#188, BCLI-024) -->
  - IF a creation's spec has `pty_enabled = false` and the `own_ip` network mode on a host that runs boxes in a VM, and neither `--name` nor the entry's `[box] name` names the box, THEN THE SYSTEM SHALL fail and create nothing. The refusal SHALL say that the mode needs a written box name on that host, and SHALL name `min box run <entry> --name <name>` and the entry's `[box] name`.
    tier:   T0
    verify: cargo nextest run -p minimal an_unnamed_run_refuses_own_ip_on_a_vm_host
    <!-- unwanted; the rule reads the spec and the request, not the command that creates the box. On such a host an own-address box registers its host row before its create, under the name the client derives (BOX-163). The host gives a box with a derived name `<name>-<n>` when a retained record has `<name>` (BOX-211). Each run of an entry with no terminal creates a box, and the box stays, so the box of a repeat run would not carry the name of its row. A written name is refused when another box has it, so the row and the box carry one name. The refusal goes when such a box registers under the name the host gives it -->
  - WHEN `min task run <entry>` or `min box run <entry>` runs an entry whose expansion sets `env_vars`, rows of `attachments` or `lifecycle_hooks` THE SYSTEM SHALL send them with the box's entry, as a start sends them. WHERE the box's spec has `pty_enabled = false`, the `env_vars` of the entry's own table SHALL reach only the box's run command. The request that starts the command SHALL carry them. They SHALL win by name over the value of another layer.
    tier:   T0
    verify: cargo nextest run -p minimal a_run_takes_the_variables_and_hooks_of_its_layers
    <!-- event-driven; the same expansion as the sub-requirement above. The rule reads the spec and not the command that creates the box. A box with no terminal starts its run command when a client asks, and that request carries the command's own variables, which the user policy gates by name before a value is read. So the entry sent leaves out the names that the entry's own table sets, and no variable is gated twice. A variable sent with the entry reaches every process of the box, and the box host keeps its value with the box. A box with a terminal keeps the entry's own variables for every process -->
  - WHEN `min task run` or `min box run` creates a box without `--no-hooks` THE SYSTEM SHALL check the lifecycle hooks that the project declares for the created entry, as a start checks them. It SHALL refuse the creation, as a start does, where a skipped upload of the project tree drops one of them. The hooks SHALL be those of the entry's expansion. A hook of a table that the entry's expansion does not take SHALL NOT refuse the creation.
    tier:   T0
    verify: cargo nextest run -p minimal hooks_are_checked_for_every_box_unless_no_hooks
    verify: cargo nextest run -p minimal the_hook_check_reads_the_hooks_of_the_created_entry
    <!-- event-driven; a run takes `--no-hooks` (BCLI-076), so the refusal's remedy holds for it as for a start. Before, a run left the hooks unchecked and printed a warning for the skipped upload. A task box runs no hook of the session entries' table, so a broken hook there, or one in a `$HOME` project, does not refuse a run -->
  - WHEN a creation reads its entry's settings to decide a step of its own THE SYSTEM SHALL read `pty_enabled` and `lifetime` from the box's spec. It SHALL NOT read which command creates the box.
    tier:   T0
    verify: cargo nextest run -p minimal the_create_reads_the_terminal_and_lifetime_of_the_spec
    verify: cargo nextest run -p minimal a_created_box_holds_its_name_unless_it_ends_with_its_run
    <!-- ubiquitous; architecture.md Box Types: a Box Type is a named bundle of defaults and constraints. A box with no terminal prints the notes of its creation, since no box shell paints over them, and keeps a yes at the credential question as a rule (BEP-108). A box with no terminal whose lifetime is `until_complete` ends with the run that creates it: it holds no name on the VM host, and it is removed when its creation fails after the box exists, since no entrypoint starts in it. A box with no terminal whose lifetime is `until_stopped` holds its name as a box with a terminal does -->
  - IF, after a command checked a declared entry and before the spec of its box is built, `minimal.toml` stops declaring that entry, gives it another `pty_enabled` or `lifetime`, or gives an entry with no terminal a run command that does not resolve, THEN THE SYSTEM SHALL fail and create nothing. The refusal SHALL name the entry and say that it changed.
    tier:   T0
    verify: cargo nextest run -p minimal an_entry_that_changed_after_its_check_is_refused
    verify: cargo nextest run -p minimal an_entry_that_changed_only_for_the_variable_filter_is_refused
    <!-- unwanted; the checks of a run and of a start hold only for the settings they read. A run of an entry that becomes `until_stopped` would leave a box that nothing ends, and a removed entry would give the box the settings of another one. The rule compares settings, so it holds for every command -->
  - IF an entry with a terminal declares `args` with no `default` THEN THE SYSTEM SHALL refuse its start with exit 3, say that a start passes no arguments, and name the `default` to set.
    tier:   T0
    verify: cargo nextest run -p minimal a_start_refuses_an_entry_whose_run_command_does_not_resolve
    <!-- unwanted; no command passes arguments to an entry with a terminal, so a usage line would name a command that does not work -->
  - WHEN `min task run <entry>` or `min box run <entry>` creates a box whose expansion takes `env_vars` from a layer other than the entry's own table THE SYSTEM SHALL resolve and gate those variables as a start does. IF one of them inherits its value and the invoking shell does not set it, THEN THE SYSTEM SHALL fail the run and name the variable. IF the user policy decides nothing for one of them and the run cannot ask, THEN THE SYSTEM SHALL fail the run and print the rule that allows it.
    tier:   T0
    verify: cargo nextest run -p minimal a_run_resolves_and_gates_the_variables_of_its_defaults
    <!-- event-driven; the variables of `[defaults]`, `[defaults.<type>]` and a type's defaults reach a run's box through the composition that a start uses, so the same resolution and the same user policy apply. A project that sets a variable for sessions only writes it in `[defaults.session]` -->
  - IF `min task run` or `min box run` names an entry that sets an action key, and a table of its project Box Type sets a `attachments` table, or `attachments` written as a table, THEN THE SYSTEM SHALL fail with exit 3 and create nothing. It SHALL name the key, the table and the entry to move it to. The tables of the type are `[defaults.<type>]` and the defaults of each project Box Type in the entry's type chain.
    tier:   T0
    verify: cargo nextest run -p minimal a_run_refuses_the_mount_table_of_its_type
    <!-- unwanted; the box host mounts the `attachments` table that the entry's own table declares (BOX-245), so a type's table would mount nothing. `[defaults]` and `[defaults.task]` stay the open gap of gominimal/minimal#3266 -->
  - IF `min task run` or `min box run` names an entry of a `[box_types]` type, and a `[box_types]` type does not resolve, THEN THE SYSTEM SHALL fail with exit 3 and the first such error, as BCLI-089 states for a start, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal task_type_entry_run_refuses_a_broken_box_type
  - IF `min task run` or `min box run` names a `[boxes.<name>]` entry that sets an action key, has no terminal and does not read as a task, THEN THE SYSTEM SHALL fail with exit 3 naming the entry, and create nothing. The entry SHALL not stop the rest of `minimal.toml` from loading.
    tier:   T0
    verify: cargo nextest run -p mfile boxes_task_entries_read_as_tasks
    <!-- unwanted; an entry that does not read as a task, such as one whose `interactive` is not a bool, cannot fail the file's load -->
  - IF `min task run` or `min box run` names a `[boxes.<name>]` entry that does not set an action key, whatever its type, THEN THE SYSTEM SHALL refuse the run with exit 2 as BOX-160 states, naming the entry's table and the action keys, and create nothing. The entry SHALL not stop the rest of `minimal.toml` from loading.
    tier:   T0
    verify: cargo nextest run -p minimal task_type_entry_run_refuses_a_broken_box_type
    verify: cargo nextest run -p minimal task_type_entry_default_without_action_is_refused_for_its_command
    <!-- unwanted; one rule decides for every entry: the run needs a command. An entry of the type `task` with no action key was refused with exit 3 as a broken task, while an entry of the type `box` with none was refused with exit 2. `min init <entry> --type task` appends a placeholder `echo` action for the person to replace (#4006) -->

- **BCLI-030** THE SYSTEM SHALL provide `min session list|start|attach|logs|stop|rm` and `min task run|list|logs|stop|rm` as aliases of the `min box` forms, filtered to the boxes whose type is that type or a type whose built-in root is that type (BOX-059), `min session attach` included (BCLI-032).
  tier:     T0
  verify:   cargo nextest run -p minimal type_noun_verbs_alias_box_forms
  verify:   cargo nextest run -p minimal typed_records_cover_types_built_on_the_noun
  verify:   cargo nextest run -p minimal type_nouns_cover_project_types_built_on_them
  - WHERE a box's type is `box`, or a type whose built-in root is `box`, THE SYSTEM SHALL show it under `min box` and `min ls` only. `min session` and `min task` SHALL not list or address it. A `min session start` with no entry name that BOX-165 points at such an entry still starts it, and `min box` then addresses the box it creates.
    tier:   T0
    verify: cargo nextest run -p minimald create_records_box_type_and_root_for_typeless_entry
  <!-- owner ruling 2026-12-03, gominimal/minimal#3997 (Karl), pending in gominimal/arch#217 ("Type nouns filter by built-in root"), which amends the architecture's Type nouns paragraph (L482) that filters each noun to boxes of that type: a type noun covers the types that extend it, as `min session start` starts an entry of a session-rooted project type. A box records its own type (BOX-001), and the noun matches it by its built-in root, so recording `netsess` or `ci` hides no box from `min session` or `min task`. -->

- **BCLI-032** WHEN `min session attach <box>` runs THE SYSTEM SHALL behave as `min box attach <box>` (BCLI-068), filtered to the boxes of type `session` or of a type whose built-in root is `session` (BCLI-030).
  tier:     T0
  verify:   cargo nextest run -p minimal session_attach_is_box_attach_filtered_to_sessions
  verify:   cargo nextest run -p minimal type_nouns_cover_project_types_built_on_them
  - IF `min session attach` targets a box without `pty_enabled` THEN THE SYSTEM SHALL report BCLI-068's refusal for a box without a PTY.
    tier:   T0
    verify: cargo nextest run -p minimal session_attach_non_pty_reports_box_attach_refusal
  - WHEN `min session attach` runs with no address THE SYSTEM SHALL resolve the box as a bare `min box attach` does (BCLI-068), counting only boxes of type `session` or of a type whose built-in root is `session`.
    <!-- event-driven; the architecture's `min box attach` paragraph (L492): `min session attach` is the same verb filtered to sessions, with and without an address -->
    tier:   T0
    verify: cargo nextest run -p minimal session_attach_without_address_picks_project_else_sole
  - IF `min session attach` runs with no address and more than one session box is a candidate THEN THE SYSTEM SHALL fail with exit 2 listing them.
    <!-- unwanted; design principle 3 admits a prompt only for destructive or file-access decisions, so no picker on a TTY either -->
    tier:   T0
    verify: cargo nextest run -p minimal session_attach_without_address_ambiguous_exit2_lists
  - IF `min session attach` runs with no address and no session box is a candidate THEN THE SYSTEM SHALL fail with exit 4 and a hint naming `min session start`.
    tier:   T0
    verify: cargo nextest run -p minimal session_attach_without_address_none_exit4_hints_start
  - IF a bare `min session attach` meets an unreachable host while it looks up session boxes THEN THE SYSTEM SHALL fail with exit 7. It SHALL name each unreachable host and attach to nothing.
    <!-- unwanted; BCLI-002's rule for an incomplete cross-host lookup takes precedence, since an unreachable host can hold another candidate -->
    tier:   T0
    verify: cargo nextest run -p minimal session_attach_without_address_unreachable_host_exit7

- **BCLI-033** THE SYSTEM SHALL emit every object in `-o json` and `-o jsonl` output with a `schema` field `min/v1/<type>`, the types being `box`, `event`, `error`, `type`, `host`, `provider`, `spec`, `exec` (the exec listing in `box show`) and `wait` (how the boxes of `box wait` ended).
  <!-- bound to every object, as the architecture's Output conventions (L381) and design principle 4 (L334) state -->
  tier:     T0
  verify:   cargo nextest run -p minimal json_output_schema_per_object
  - IF a command fails in a machine output mode THEN THE SYSTEM SHALL write one JSON object to stderr carrying `code`, `message` and `hint`.
    tier:   T0
    verify: cargo nextest run -p minimal machine_mode_error_object_on_stderr

- **BCLI-063** WHEN a `min` command renders a spec, record, event or error object THE SYSTEM SHALL write each secret as a reference only. It SHALL do so in every output mode, and never write the secret's value.
  tier:     T1
  verify:   cargo nextest run -p minimal secrets_rendered_as_refs_in_every_output_mode
  property: pick any output mode and any secret-bearing field of a rendered object. The rendered output contains the secret's reference and never its value.

- **BCLI-064** IF a box address resolves to no box under BOX-005 THEN THE SYSTEM SHALL fail with exit 4, naming the address. This applies to every `min box`, `min session` and `min task` verb, and runs before any other check on the box. Parsing the command line comes before it, so a removed spelling (BCLI-042) fails with exit 2 before any address resolves. BCLI-002's unreachable-host refusal (exit 7) wins over it. A name that the reachable hosts lack can still exist on an unreachable one.
  <!-- unwanted; the architecture's exit-code table, row 4 -->
  tier:     T0
  verify:   cargo nextest run -p minimal unknown_box_address_exit4_names_address

- **BCLI-034** THE SYSTEM SHALL end each command with the exit code the architecture's exit-code table assigns to its outcome. The rows the table marks [proposed] are outside this requirement.
  <!-- ubiquitous; bound to the table as a whole so the spec restates no partial list; the [proposed] rows, exit 8 and exit 5's provider-quota case, belong to the resources spec proposed in gominimal/minimal#1762 (BRES, epic gominimal/inbox#698) -->
  tier:     T0
  verify:   cargo nextest run -p minimal exit_code_table

- **BCLI-035** WHEN a run-style command's entrypoint exits THE SYSTEM SHALL propagate its exit code.
  tier:     T0
  verify:   cargo nextest run -p minimal run_style_propagates_entrypoint_exit

- **BCLI-053** WHEN `min box exec <box> -- <cmd>` runs THE SYSTEM SHALL execute the command in the box as BOX-149 defines, and exit with the command's exit code. It SHALL report BOX-149's refusal of a box that is not running with exit 2, and BOX-153's `exec_enabled = false` refusal with exit 5.
  <!-- the presentation half of BOX-149's exec operation; the architecture's exit-code table puts the state refusal under 2 and the `exec_enabled` refusal under 5 (L363, L366) -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_exec_runs_command_and_exits_with_its_code
  - IF `min box exec` targets a stopped or exited box whose spec sets `pty_enabled` THEN THE SYSTEM SHALL name `min box resume --detach <box>` in its refusal. It SHALL NOT start the box.
    <!-- the hint names the command BCLI-007's `--detach` form gives a script. The exec itself does not start the box, so a script loop does not bring back a box the user stopped, and an exec does not run hooks or bind ports as a side effect -->
    tier:   T0
    verify: cargo nextest run -p minimal box_exec_refusal_names_resume_detached_for_a_box_that_can_resume
  - WHERE `min box exec` runs with `-t` THE SYSTEM SHALL request a PTY exec as BOX-149 defines and print its exec id to stderr. It SHALL write nothing but the exec's output to stdout.
    tier:   T0
    verify: cargo nextest run -p minimal box_exec_tty_prints_exec_id_to_stderr
  - WHERE `min box exec` runs with `--detach` THE SYSTEM SHALL start a detached exec as BOX-149 defines, print only its exec id to stdout, and return.
    tier:   T0
    verify: cargo nextest run -p minimal box_exec_detach_prints_id_and_returns
  - WHERE `min box exec` runs with `--timeout <duration>` THE SYSTEM SHALL request the exec's own timeout as BOX-149 defines.
    tier:   T0
    verify: cargo nextest run -p minimal box_exec_timeout_flag_requests_exec_timeout
  - IF an exec ends at its own timeout (BOX-149) THEN THE SYSTEM SHALL emit a machine-mode error with `code = "timeout"`. Both `min box exec` and `min box wait <box> --exec <id>` SHALL return 124.
    tier:   T0
    verify: cargo nextest run -p minimal exec_timeout_returns_124_from_exec_and_wait_exec

- **BCLI-067** WHEN `min box show <box>` runs THE SYSTEM SHALL list the box's live execs. Each row SHALL show the exec id, the argv, and whether the exec holds a PTY or runs detached.
  tier:     T0
  verify:   cargo nextest run -p minimal box_show_lists_live_execs

- **BCLI-068** WHEN `min box attach <box>` runs without `--exec` against a box whose spec sets `pty_enabled` THE SYSTEM SHALL re-attach the caller's terminal to the box's PTY.
  tier:     T0
  verify:   cargo nextest run -p minimal box_attach_reattaches_pty_box
  - IF `min box attach` runs without a client TTY THEN THE SYSTEM SHALL fail with exit 2. It SHALL fail before it resumes the box (BCLI-007), so the box's state and events stay unchanged.
    <!-- unwanted; the architecture's `min box attach` paragraph and design principle 3 -->
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_without_tty_exit2
  - IF `min box attach <box>` runs without `--exec` against a running box whose spec does not set `pty_enabled` THEN THE SYSTEM SHALL fail with exit 2, naming `min box logs <box>`. Against a stopped or exited box without `pty_enabled`, BCLI-009's restart refusal applies instead, with BCLI-009's hint by `lifetime`. `min session attach` (BCLI-032) inherits the same split.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_running_non_pty_box_exit2_names_logs
  - WHEN `min box attach <box> --exec <exec-id>` names a live PTY exec in the box THE SYSTEM SHALL re-attach the caller's terminal to that exec as BOX-149 defines. It SHALL resolve the exec id against the live exec ids BOX-159 returns.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_exec_reattaches_live_pty_exec
  - IF the exec id does not name an exec of the box, live or ended, THEN THE SYSTEM SHALL fail with exit 4, naming the exec id. This check comes first. The ended-exec refusal comes next, and the no-PTY refusal last.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_exec_unknown_id_exit4_names_id
  - IF the exec id names a live exec that did not request a PTY THEN THE SYSTEM SHALL fail with exit 2, naming `min box logs <box> --exec <exec-id>`.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_exec_non_pty_exit2_names_logs
  - IF the exec id names an exec that ended, with or without a PTY, THEN THE SYSTEM SHALL fail with exit 4, naming `min box logs <box> --exec <exec-id>` and `min box wait <box> --exec <exec-id>`.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_exec_ended_exit4_names_logs_and_wait
  - WHEN `min box attach` runs with no address THE SYSTEM SHALL attach to the current project's running box whose spec sets `pty_enabled`. Without one, it SHALL attach to the project's only retained box whose spec sets `pty_enabled`, and resume it as BCLI-007 does. The project root BOX-001 records identifies the project's boxes.
    <!-- event-driven; the architecture's `min box attach` line (L470) and paragraph (L492) -->
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_without_address_picks_running_else_sole_retained
  - IF `min box attach` runs with no address and more than one box is a candidate THEN THE SYSTEM SHALL fail with exit 2 listing them.
    <!-- unwanted; no picker, as design principle 3 admits a prompt only for destructive or file-access decisions -->
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_without_address_ambiguous_exit2_lists
  - IF `min box attach` runs with no address and no box is a candidate THEN THE SYSTEM SHALL fail with exit 4 and a hint naming `min box start`.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_without_address_none_exit4_hints_start
  - IF a bare `min box attach` meets an unreachable host while it looks up candidates THEN THE SYSTEM SHALL fail with exit 7. It SHALL name each unreachable host and attach to nothing.
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_without_address_unreachable_host_exit7
  - IF `min box attach` runs with `--exec` and no box THEN THE SYSTEM SHALL fail with exit 2.
    <!-- unwanted; a PTY exec can run in any box, not only the one the bare form finds -->
    tier:   T0
    verify: cargo nextest run -p minimal box_attach_exec_without_box_exit2
  - WHEN the caller detaches, or the box's entrypoint exits on its own, THE SYSTEM SHALL end the attach with exit code 0.
    <!-- event-driven; this covers `min box attach` and `min session attach`, with or without `--exec` -->
    tier:   T0
    verify: cargo nextest run -p minimal attach_detach_or_entrypoint_exit_returns_0
  - WHEN the box's entrypoint exits on its own during an attach and so ends the box THE SYSTEM SHALL say after the shell that the box exited, with the exit code its record keeps, and name `min box attach` to start it again. It SHALL say so whether the attach came from `min box start`, `min session start`, `min box attach` or a bare `min`, and SHALL NOT say that the box still runs.
    <!-- event-driven; gominimal/minimal#4278, #4282. The attach still exits 0, as the requirement above states; the line carries the code -->
    tier:   T0
    verify: cargo nextest run -p minimal attach_ended_from_other_side_notice_exit254
    verify: cargo nextest run -p minimald an_entrypoint_that_ends_its_box_tells_the_attached_client
    verify: cargo nextest run -p minimal an_attach_whose_box_exited_names_the_exit_on_every_path
  - IF the daemon ends an attach from the other side THEN THE SYSTEM SHALL exit with 254 after one stderr line that names the cause. The other side is a stop or removal of the box, or another client that takes its PTY. A stop or removal gives 254 although it also ends the entrypoint.
    tier:   T0
    verify: cargo nextest run -p minimal attach_ended_from_other_side_notice_exit254
  - IF the connection to the box's host fails during an attach THEN THE SYSTEM SHALL fail with exit 7 naming the host.
    tier:   T0
    verify: cargo nextest run -p minimal attach_connection_failure_exit7

- **BCLI-055** WHEN `min box stop <box> --exec <id>` runs THE SYSTEM SHALL stop that exec as BOX-151 defines.
  <!-- the presentation half of BOX-151's exec stop -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_stop_exec_stops_that_exec

- **BCLI-056** WHEN `min box logs <box> --exec <id>`, `min session logs <box> --exec <id>` or `min task logs <box> --exec <id>` runs THE SYSTEM SHALL print that exec's captured output as BOX-149 defines. A type noun SHALL find the box among the boxes BCLI-030 gives it.
  <!-- the presentation half of BOX-149's exec operation; the bound on the capture is gominimal/arch#159's, as for BCLI-012. The type nouns are aliases of the `min box` verb (architecture.md design principle 8), so they take its flags -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_logs_exec_prints_exec_output

- **BCLI-057** WHEN `min box wait <box> --exec <id>` runs THE SYSTEM SHALL return that exec's retained exit code as BOX-149 defines.
  <!-- the presentation half of BOX-149's exec operation -->
  tier:     T0
  verify:   cargo nextest run -p minimal box_wait_exec_returns_exec_code

- **BCLI-058** WHEN `min box rename <box> <name>` runs THE SYSTEM SHALL rename the box as BOX-010 defines. It SHALL report BOX-010's refusals in BOX-010's order: exit 2 when the new name breaks a rule of BOX-007, tested first, then exit 2 when a box on the host has the new name, in any state, naming that box where the caller holds Gatehouse `BoxRead` on it.
  tier:     T0
  verify:   cargo nextest run -p minimal box_rename_renames_as_box_010
  - IF `min box rename` is refused because the new name is taken and the caller does not hold Gatehouse `BoxRead` on the box that has it THEN THE SYSTEM SHALL say in the refusal only that the name is taken, and name no box, no state and no verb that goes back into it.
    <!-- unwanted; BOX-010 limits the holder's details to a caller with `BoxRead`, as BOX-163 does for a create (the architecture's shared-host rule) -->
    tier:   T0
    verify: cargo nextest run -p minimal box_rename_name_held_without_box_read_names_no_box

- **BCLI-059** WHEN `min box stop <box>` runs without `--exec` THE SYSTEM SHALL stop the box as BOX-013 defines, requesting BOX-013's forced stop under `--force`.
  tier:     T0
  verify:   cargo nextest run -p minimal box_stop_stops_as_box_013_force_forces

- **BCLI-060** WHEN `min box rm <box>` runs THE SYSTEM SHALL reap the box as BOX-019 defines, requesting BOX-019's forced reap under `--force`.
  tier:     T0
  verify:   cargo nextest run -p minimal box_rm_reaps_as_box_019_force_forces

- **BCLI-061** WHEN `min box prune` runs THE SYSTEM SHALL prune as BOX-021 defines, narrowed by the `older-than <d>` or `parent <box>` selector for `--older-than <d>` or `--parent <box>`.
  tier:     T0
  verify:   cargo nextest run -p minimal box_prune_flags_map_to_box_021_selectors
  - WHEN `min box prune` keeps a box that holds work, as BOX-021 keeps it, THE SYSTEM SHALL name the box with the work that `min box rm` names for it, in the prune and in `--dry-run`, and name `--force`, which reaps such a box too.
    <!-- gominimal/minimal#4276 -->
    tier:   T0
    verify: cargo nextest run -p minimal prune_names_the_boxes_it_keeps_with_their_work

- **BCLI-062** WHEN `min box cp <box>:<path> <local>` targets a stopped or exited box THE SYSTEM SHALL copy the file from the retained filesystem as BOX-017 serves it.
  tier:     T0
  verify:   cargo nextest run -p minimal box_cp_reads_stopped_box_as_box_017

- **BCLI-042** THE SYSTEM SHALL provide none of `min session activate`, `min session destroy`, `min session exec`, `min session rename`, `min session policy`, `min session hooks` and `min session run`, no `--path` flag on `min task run`, no `--new` flag on `min box start` or `min session start`, and no bare top-level `min stop`. Each of them SHALL fail as the argument parser fails for any unknown command or flag, with exit 2, and run nothing.
  <!-- ubiquitous; the owner ruled on 2026-11-09 that the old session verbs are removed with no alias and no window, and against compatibility shims for unfinished work. `min session list`, `min session attach` (BCLI-032), the filtered type-noun verbs (BCLI-030) and the shipped `--provider local-minimald` alias (BCLI-046) stay. The global `-C <dir>` takes the place of `task run --path`, and `min host stop` (BCLI-049) the place of bare `min stop`. The architecture removes `--new` (gominimal/arch#186): a second `start` of an entry whose name is derived makes a second box (BCLI-070), and `--name <other>` makes one from an entry whose name is written -->
  tier:     T0
  verify:   cargo nextest run -p minimal removed_session_verbs_fail_as_unknown_commands
  - IF a command line uses one of these spellings THEN THE SYSTEM SHALL add a tip to the parser's refusal that names the command that replaced the spelling, and SHALL still exit 2 and run nothing.
    tier:   T0
    verify: cargo nextest run -p minimal removed_spellings_name_their_replacement
    <!-- Owner ruling, Karl, 2026-12-02: the refusal names the replacement, and only names it; it never runs the new command, so the 2026-11-09 ruling against aliases and shims stands. The replacements are the ones the "Old command names" note in docs/concepts/domain-model.md lists. -->

- **BCLI-043** THE SYSTEM SHALL keep `session setup-zed` hidden and unchanged.
  tier:     T0
  verify:   cargo nextest run -p minimal setup_zed_unchanged

- **BCLI-044** THE SYSTEM SHALL document every verb BCLI-026 and BCLI-030 name in the CLI reference, `docs/reference/cli-min.md`.
  <!-- the reference-reading test form NET-036 and NET-111 use; the justfile has no doc-check recipe -->
  tier:     T0
  verify:   cargo nextest run -p minimal cli_reference_documents_box_grammar
  - THE SYSTEM SHALL name BCLI-046's `local-minimald` alias, with its replacement `local` and its removal in 0.9, only in one migration note in `docs/reference` and `docs/concepts`.
    tier:   T0
    verify: cargo nextest run -p minimal docs_name_aliases_only_in_one_migration_note

- **BCLI-046** THE SYSTEM SHALL name the well-known local providers `local`, `local-minvmd` and `local-box`, and name each of their hosts by its daemon instance (`local0..N`, `local-minvmd0..N`).
  <!-- one provider per local deployment style, and hosts carry the instance names (gominimal/arch#45) -->
  tier:     T0
  verify:   cargo nextest run -p minimal local_provider_and_host_names
  - WHERE a command's provider is `local-minimald`, from `--provider` or, on Linux, from `MIN_PROVIDER` or the `provider` key of `config.toml`, THE SYSTEM SHALL read it as `local`, print `local-minimald is now called local.` on stderr after the command ends, put that line in the `hint` of the error object instead when the command fails in a machine output mode with an error object, print it on stderr in every output mode when `min task run` relays a nonzero task status, print it for neither shell completion nor the git remote helper, and leave `local-minimald` out of the values `--provider` lists, in every release before 0.9. Release 0.9 removes the alias.
    <!-- optional-feature; the owner ruled on 2026-11-09 that shipped compatibility windows stay and are removed on schedule in 0.9 -->
    tier:   T0
    verify: cargo nextest run -p minimal local_minimald_alias_reads_as_local

- **BCLI-047** WHEN `min host list` runs THE SYSTEM SHALL render each local host with its name and state. The resources spec proposed in gominimal/minimal#1762 (BRES, epic gominimal/inbox#698) adds its resource figures beside them.
  tier:     T0
  verify:   cargo nextest run -p minimal host_list_name_and_state

- **BCLI-048** WHEN `min host show <host>` runs THE SYSTEM SHALL add the host-side socket path and the daemon version.
  tier:     T0
  verify:   cargo nextest run -p minimal host_show_socket_and_version
  - WHEN `min host show <host> -o json` runs THE SYSTEM SHALL write one `"schema": "min/v1/host"` object with the host's name, provider, state, socket and daemon version, and `hostname_proxy_port`, the port the host's daemon reports for its hostname proxy, or `null` when the daemon is not running or reports none.
    <!-- event-driven; Karl's ruling on gominimal/minimal#3937: `min ls --json` carried the port until `min ls` became the shortcut for `min box list --all`, and a script, the session e2e among them, reads the port the host's boxes dial (NET-026) here. On a VM host the box-names line at the end of `min ls -o wide` names the host ports the VM host serves on, which can differ -->
    tier:   T0
    verify: cargo nextest run -p minimal host_show_socket_and_version

- **BCLI-049** WHEN `min host stop <host>` runs THE SYSTEM SHALL stop each running box on that host as BOX-013 defines. It SHALL then stop that daemon, and its VM where one exists.
  tier:     T0
  verify:   ./scripts/session-e2e.sh host_stop_stops_boxes_then_daemon_and_vm
  <!-- the session e2e the VM lanes run, as NET-049 and NET-107 are verified: the behaviour exists only with the VM host daemon in the loop -->
  - WHERE `min host stop` runs with `--force` THE SYSTEM SHALL stop each running box with BOX-013's forced stop. It SHALL then stop the daemon without waiting for its clean shutdown.
    tier:   T0
    verify: cargo nextest run -p minimal host_stop_force_forces_boxes_and_daemon

- **BCLI-051** THE SYSTEM SHALL show the host of every box in `min box list`.
  tier:     T0
  verify:   cargo nextest run -p minimal list_shows_host_per_box

- **BCLI-052** WHEN `min provider list --all` runs THE SYSTEM SHALL list every well-known local provider present on the machine.
  tier:     T0
  verify:   cargo nextest run -p minimal provider_list_all_shows_local_providers

## Non-goals

- The box model belongs to `docs/specs/29-spec-box-local-first` (BOX). That covers the record with its states and retention, the expanded spec and the projection. It also covers stop, reap, resume, rename, events and the un-enrolled path. This spec renders and drives them, and does not add behaviour to them.
- Resource verbs and figures belong to the resources spec proposed in gominimal/minimal#1762 (BRES), from the epic gominimal/inbox#698. They include the capacity, allocatable, allocated, default box size and enforcement figures of `min host list|show`. They also include the 137 return on an OOM end.
- Volume verbs (`min volume list|show|rm|prune`): the volumes spec proposed in gominimal/minimal#1990 (BVOL), which carries them as BVOL-006, BVOL-007 and BVOL-012. BRES and BVOL keep their own verbs because they are small and move with the behaviour they render.
- The dash (epic story S14): an amendment to `docs/specs/07-spec-min-dash-tui`.
- The Box Provider API and its local providers (epic story S16): the Box Provider spec proposed in gominimal/minimal#2667 (BPA). For `local` and `local-minvmd`, `min` is the provider. It walks the per-host state directories and reads each host over that host's own socket. Only `local-box` has a daemon that serves it, the parent minimald inside a box (architecture L53). So `min host` and `min provider` read the local hosts directly, and this spec specifies no listener.
- `min box sync`, `min box port` and `min box add`: the architecture's `min box` reference names them, and no spec or epic schedules them yet (Open questions).
- `--all-providers`, and `--provider` naming a remote provider: they select remote providers, which need a provider that BPA serves. The global `--provider` flag stays. It selects one of the well-known local providers (BCLI-046) for any `min` command, and the `min box` verbs and the type nouns take it from there.
- The global flags and their environment variables, from `-o` and `--no-input` to `--host` and the `MIN_*` variables, belong to the architecture's Global flags table (L342). This spec neither adds a global flag nor removes one. Each global flag `min` has keeps its meaning.
- `min box list --using <pkg>[@<ver>]`: it reads a box's SBOM, which the SBOM epic owns (gominimal/inbox#582).
- `min box wait` on more than one box, and the list of how each ended box ended that the architecture's `wait_timeout` error carries in all mode: BCLI-013 waits on one box. They are deferred with `--parent` and `--any`, below.
- `min box wait --parent <box|self> [--any]`, and `self` as the value of `--parent` on the verbs this spec specifies: they manage a box's children, which needs nesting. Nesting has no owner yet (Open questions).
- `self` as the box argument of `min box spec`, `min box show` and `min box events`: only a `min` running inside a box can use it. The BOX spec leaves that out of scope, and these verbs take `self` with nesting. `min box audit` already takes `self` and `--parent self` (BEP-042), and this spec does not change that.
- `min host create|pause|resume|rm` and `min provider show|add|rm|login|use`: they drive the operations BPA defines, and no spec or epic schedules their verbs yet (Open questions). The architecture reserves `min host snapshot`, and no provider serves it.
- The `min agent` and `min service` nouns, including `min service restart`: the Agent Box epic gominimal/inbox#678.
- `min box audit`: the egress-proxy spec, `docs/specs/24-spec-box-egress-proxy` (BEP).
- One-release aliases for today's session verbs and bare `min stop`. The epic's migration story asked for them. The owner ruled on 2026-11-09 to remove the verbs with no alias (BCLI-042).
- A box verb that runs a task inside a running box, the residual of the removed `min session run`: gominimal/minimal#3216 tracks it, for example as `min box exec <box> --task <entry>`.
- A sync at box creation: `min box start`, `min box run` and the type nouns' `start` and `run` take no sync flag, and no alias keeps today's `min session activate --sync`. How the project tree reaches a box is open with gominimal/arch#163, and a sync flag waits on its ruling.
- Daily shortcuts (`min shell`, `min run`, `min attach`, `min ls` and any like them): user-experience design layered on this grammar, specified from design work and user journeys, not here. Today's `min ls` is left as it is.

## Design reasoning

**The grammar is a sibling of the model.** The grammar is a separate spec from BOX, for three reasons. First, the networking and egress-proxy specs bind to the box spec and record, which the model owns. They waited on the model, so BOX merged first. Second, the grammar gets its own schedule and review. Third, a client other than the CLI binds to the model. So BOX states its behaviour as operations, and this spec maps verbs onto them. The exec operations are daemon behaviour and live in BOX as BOX-149 to BOX-153. They cover the command run in the box and client loss. They also cover `exec_enabled`, and the stop and events of an exec. BCLI-053, BCLI-055 to BCLI-057 and BCLI-068 are only the verbs and flags that drive them.

**The grammar specifies the long forms, and leaves the daily shortcuts to design work.** This spec specifies the `min box` verbs and the type nouns, which tie to the domain model. It leaves out the daily shortcuts `min shell`, `min run`, `min attach` and `min ls`. Those are user-experience design built on this grammar from design work and user journeys. A requirement whose trigger included a shortcut keeps its long-form trigger. `min box attach` and its filtered form `min session attach` stand for `min attach` (BCLI-007, BCLI-009, BCLI-032, BCLI-068). `min task run` stands for `min run` (BCLI-010, BCLI-014). A shortcut with no long form, such as `min shell` or `min ls`, has no requirement here. Re-attaching a detached PTY exec gets a long form, `min box attach <box> --exec <exec-id>` (BCLI-068). Without it, nothing can re-attach a PTY exec whose client left. Without `--exec`, `min box attach <box>` re-attaches the box's own PTY, as the bare form of every other verb targets the box. With no address, it attaches the project's PTY box (BCLI-068). `min session attach` is its filtered form for the type noun (BCLI-032). The architecture's command tree has no shortcuts. It has `min box attach`, bare and with `--exec`, with `session attach` as its alias (gominimal/arch#114). It also has a per-exec `--timeout` on `min box exec` (BCLI-053). An exec can have its own timeout (BOX-149). A timed-out exec returns 124 from `min box exec` and `min box wait --exec`, the convention BCLI-014 uses for a task.

**The listing's columns are set.** BCLI-001 names the default columns, their order and what `-o wide` adds (Karl's ruling, 2026-12-02, gominimal/minimal#3937). A listing can add banners. The `-o json` schema stays exact, and gains fields only, so scripts can bind to it.

**`min init` names a type as the architecture does.** `--type <type>` is the general form and takes any type, a project-defined one included. `--session` and `--task` are its aliases, and BCLI-018 keeps them mutually exclusive with each other and with `--type`, as the architecture's `min init` reference states. `min type list` shows the project's types beside the built-in ones, each with its source (BCLI-019).

**A secret is never rendered, in any output mode.** BCLI-063 is T1, with a property over every output mode and every secret-bearing field. The invariant is a universal. One example test leaves every untested mode free to leak.

**The old session verbs are removed, with no alias.** The owner ruled on 2026-11-09 that the old spellings go with no alias and no window, against compatibility shims for unfinished work. So `min session activate|destroy|exec|rename|policy|hooks|run`, `min task run --path` and bare `min stop` are not commands (BCLI-042). Each fails as any unknown command fails, with exit 2. `min session list`, `min session attach` (BCLI-032) and the filtered type-noun verbs (BCLI-030) are the architecture's filtered aliases of the `min box` forms, not old spellings, and stay. The shipped `--provider local-minimald` alias stays until 0.9, which removes it (BCLI-046). T31 (gominimal/minimal#2917) removes the verbs and moves every caller in the same PR (Rollout).

**The create-time flags live on in `min session start`.** This spec takes the architecture's command tree verbatim, apart from the daily shortcuts. It adds `min box rename`, `min box attach` (BCLI-068), `min box exec --timeout` (BCLI-053), `--name` on the create verbs (BCLI-069) and `min host stop`. It also adds `min box prune --dry-run` (BCLI-006) and the create-time overrides: a flag for each `[network]` key and `--deny-all-egress` (BCLI-024), `--no-loadouts` (BCLI-075) and `--no-hooks` (BCLI-076). `min box spec <entry>` accepts those overrides too, so the pre-flight render is what the daemon receives (BCLI-021). The architecture has every one of them (gominimal/arch#117, gominimal/arch#124, gominimal/arch#166). So each flag of today's `session activate` has a home on `min session start`, except `--sync` (Non-goals). The architecture's `min box prune` has no `--stopped` (gominimal/arch#112), so BCLI-061 does not accept it.

**An alias hint follows the command, never an attached terminal.** A line before an attached shell goes under its prompt, or mixes with its output in the PTY stream. So the hint of BCLI-046 prints after the command ends and the shell gives the terminal back. The caller then reads it at their own prompt. `--provider local-minimald` is a global flag, and the same rule keeps its hint off a healthy `min session start`.

**The exec id never enters the exec's stdout.** `min box exec -t` prints the exec id to stderr, so stdout has only the exec's output. `--detach` has no other output, so it prints only the id on stdout. `min box show <box>` lists the live execs (BCLI-053, BCLI-067). The id stays off stdout under `-t`. There it ends up in the attached PTY stream and in any transcript that wraps it. That breaks the architecture's payload-only stdout (design principle 4).

**Resume restarts processes, and enrolled identity composes with it.** BCLI-007 and BCLI-009 drive the restart of a stopped or exited box's processes that BOX-025 and BOX-030 define. The refusal is only for restarting the processes of a non-PTY box. Its hint follows `lifetime`, not type (design principle 8). A box whose spec sets `lifetime = "until_stopped"` comes back with `min box restart` (BCLI-074). A box that runs to completion comes back with a new `min box run <entry>`. Under enrollment, the identity plane re-establishes the identity of any box, non-PTY included, and the architecture names `min box resume <box>` among its paths. That composes with this, as the Design reasoning of BOX states. A resume refused because a running box holds the name exits 2. The architecture's exit-code table puts a name that the target does not admit under 2. A resume refused because another box holds a volume the box declares belongs to BVOL, which sets its exit code. The name check runs before the spec and volume checks, so a resume that meets both refusals reports the name.

**A box's name lives in its record, and only a derived name takes a number.** The architecture's naming rule (gominimal/arch#186) has `start` and `run` always create a box, and one rule names it. gominimal/arch#195 makes the name a creation argument. `min` sends the requested name, `--name` before the entry's `[box] name`, or none, beside the project's name and the entry (BCLI-069, BCLI-079, BCLI-080, BCLI-083). The Box Host assigns the name and keeps it in the box record with its origin (BOX-220, BOX-228). Nothing reads a name from a stored spec (BOX-227), so a spec's bytes and projection digest do not depend on what a box is called, and a rename never leaves a stale name in a spec. Under a written name the box gets exactly that name, or the creation is refused (BCLI-069), because a script, a URL or another box's egress rule addresses it. Under a derived name the box takes a number when the name is taken (BCLI-070). So a second concurrent `min task run build` on one host succeeds as `build-1`, which is the CI case. That holds for a derived name only. An entry that sets `[box] name` gives a written name, so a second `min task run` of it exits 2 while a box on the host has that name, in any state (BCLI-069). Before this amendment, `run` always took a number. A CI script that runs one entry more than once at a time leaves `[box] name` unset, or passes its own `--name` for each run. That makes `--new` redundant, and BCLI-042 removes it with no alias. No surface marks a box that took a number: a trailing `-<n>` on a derived name shows it. `min box list` shows each box's entry beside its name. `min box show` and the `min/v1/box` object also say whether the name was written or derived. The line that says a box took a number prints only when the command does not attach (BCLI-081, BCLI-082), because the shell's first paint replaces anything printed before it.

**`run` follows the architecture's stdio contract and never allocates a PTY.** The architecture's `min box run` wires the box's stdio to the command and writes only the payload to stdout (design principle 4). An entry whose expanded `pty_enabled` is `true` fails with exit 2, with a hint naming `min box start <entry>` where a start admits it (BCLI-010). Each alternative fails. An attach makes `run` a copy of `start`. Plain pipes into a `pty_enabled` entry make a session box with no terminal, which the type requires. Interactive use of a PTY entry stays with `min box start` and `min box exec -t`.

**A bare attach resolves within the project, and an unreachable host refuses rather than guesses.** The architecture's `min box attach` takes an optional address, and so does `session attach`. With none, it attaches the project's running PTY box, else the project's only retained one (BCLI-068, BCLI-032). It resolves by the project root BOX-001 records. So a developer enters their project's session from its directory, and the bare form is permanent. An ambiguous match fails with exit 2 listing the candidates instead of opening a picker. Design principle 3 admits a prompt only for destructive or file-access decisions. Resolving an unqualified name across hosts refuses with exit 7 when a host does not answer (BCLI-002). A match on the hosts that answered is not known to be the only one, and picking it bypasses BOX-005's ambiguity refusal.

**A bare `start` picks `default`, else the only entry.** The architecture states this rule (gominimal/arch#124). `min session start` with no entry starts the `default` session entry, else the only session entry (BCLI-071). `min box start` with no entry starts the `default` entry, whatever its type, else the only entry (BCLI-072). Entry names are unique across a project (BOX-046), so at most one entry has the name `default`. More than one candidate is exit 2 listing them. `min box start` picks by name and never by type, as design principle 8 requires, and the preference for sessions lives in the type noun. A project with no session entry has BOX-165's implicit `default`, so bare `min session start` keeps working for every `[session]`-only project. A non-session `default` entry blocks the implicit one, and bare `min session start` then fails with exit 2 naming the fix.

**The verb checks an entry's attributes, and a type noun narrows by root.** A start creates a box that has a terminal and runs its shell there, or the entry's run command (BCLI-029). `min box run` instead gives the box a command to run until it completes, and no terminal (BCLI-010). Both verbs check the entry's expanded attributes and ignore its type's name. The CLI makes that check before it creates anything. The box host admits a creation from the spec alone, whichever verb sent it (spec 29 BOX-001). At an attach, the box host checks that the box has a terminal (spec 29 BOX-030). When a run relays a box, the box host checks that the box has none (spec 29 BOX-245). The naming rule makes a setting carry the difference between two boxes. An entry without a `type` has the built-in type `box` (BOX-046). That type sets only `loadout_mode`, so the entry's own settings decide which verb admits it. A type noun searches only the entries whose type's built-in root is that type. So `min session start` starts an entry of a project Box Type that extends `session` (BCLI-089). `min task run` refuses an entry of the type `box` (BCLI-010). A `[boxes.<name>]` entry declares a type that extends `task`, since `[tasks.<name>]` always has the type `task`. The file reads a `[boxes.<name>]` entry as a task by what it sets, a run command and no terminal, and not by its type (BCLI-090). The CLI's start and run commands create a box through one path. The box records its entry's own type (BOX-001). The type nouns list the boxes of the types that extend the noun, so a `box` box shows under `min box` only (BCLI-030). A start admits an entry's run command only with `pty_enabled = true`, and runs it on the box's terminal as its first process, as the architecture's own `exec = "bash --noprofile -l"` example does. A start refuses an entry with a run command and no terminal. The alternative is a start that runs it in the background. It makes one verb create two kinds of box, and a refusal is clearer than a hint. The Type nouns paragraph of the architecture filters each noun to boxes of that type, and gominimal/arch#217 corrects it.

**`min host stop` stops the boxes first.** BCLI-049 stops each running box as BOX-013 defines, then the daemon. `--force` forces both. So a host shuts down in one step. Each stopped PTY box can resume later, and an `until_stopped` box comes back with `min box restart`. The architecture's `host stop` paragraph says every record resumes later, and gominimal/arch#148 corrects it. Refusing while any box runs makes the caller stop each box by hand first, for no gain in safety. A record left `running` by a daemon that did not get to stop it becomes `stopped` on restart (BOX-154).

**`min box wait` returns 128 plus the stored signal.** A stop that a signal ended stores that signal (BOX-011, BOX-013). BCLI-013 returns 128 plus it, the shell convention: 143 for SIGTERM, 137 for SIGKILL. A fixed reserved code for every stop hides which signal ended the box. A record that BOX-154 set to `stopped` does not store a signal, because the daemon that ended it is gone. BCLI-013 returns 137 for it. That is the code of a process killed outright, which is what an unclean daemon end amounts to.

**One provider per local deployment style, with hosts named after the instances.** The architecture names one provider per local deployment style (gominimal/arch#45). The `0..N` suffix is the state-directory convention, so it names hosts, not providers. `local` serves the native daemons on this machine, `local-minvmd` serves its VMs, and `local-box` serves the parent daemon of the box `min` runs in. `local-minvmd/local-minvmd0/<box>` is a box on the first VM. The architecture's global `--host` flag names a host too, and it arrives with the global flags (Non-goals). `local-minvmd` is a canonical provider name and does not expire, so NET-049, NET-051 and TEL-034 cite the right spelling. `local-box` exists only inside a box, which needs nesting (Non-goals), so BCLI-052 lists it only where it is present. A local host's endpoint is `unix:<path>` with port 0. The socket's file mode is its access control, as §3 of the Box Provider API states.

**`min box spec` moves its path form to `--repo-dir` and adds the entry and box forms.** `min box spec [path]` renders the Box Egress Proxy rows for a project (BEP-038). This spec adds the architecture's `<entry>` and `<box>` forms and `-o` (BCLI-021, BCLI-022). A positional argument is an entry of the project that `--repo-dir` names, or of the current project without that flag, else a box (BCLI-022). The path form moves to `--repo-dir <dir>`, or the global `-C <dir>`, as the ruling on gominimal/minimal#2878 decides. Under a directory first rule, an entry such as `docs` or `scripts` cannot be reached by its own name. The bare directory form gets no alias, as the owner confirmed on 2026-11-09. A bare argument is never a path, so a box keeps its name when a directory has the same name. Each existing `min box spec <path>` call moves to `--repo-dir <path>` in the same change (Rollout). The entry form shows BEP-038's rows inside the expanded spec, beside the values they come from. Only the entry form takes the override flags. The project form keeps the `--network <mode>` it takes today (BCLI-021). The box form renders the spec as stored, and an override flag there is exit 2 (BCLI-022).

**`min host show` names the host-side socket only.** On the VM provider it is the host-side socket the client connects to (BCLI-048). The in-VM path is an in-VM fact the client never uses, so `min host show` leaves it out.

**Stopping a VM host runs on the VM lane.** It exists only with the VM host daemon in the loop. So BCLI-049's test is a case of `scripts/session-e2e.sh`, the session proof the VM lanes run, as NET-049 and NET-107 are.

**Generality:** the grammar binds to the operations BOX defines, and never to the internals of a daemon. So a second client, such as the dash or the client of a remote provider, drives the same operations without this grammar. The same `provider/host/name` addresses a second host. The deliberate exceptions are BCLI-046 and BCLI-052, which name the well-known local providers because those names are the behaviour.

## Security considerations

- **Invariant:** THE SYSTEM SHALL never write a secret value in any output mode.
  enforced by: every rendering shows a secret as a reference only (the architecture's Output conventions).
  covered by: BCLI-063

## Rollout

**BCLI-074 needs a restart operation that BOX does not define.** BCLI-074 drives the restart of a box whose spec sets `lifetime = "until_stopped"`. BOX resumes only a box whose spec sets `pty_enabled` (BOX-025, BOX-030). Its Non-goals send the `until_stopped` rules to the Agent Box epic gominimal/inbox#678. BCLI-074 needs a daemon operation that restarts an `until_stopped` box, and so do the hints of BCLI-009 and BCLI-068 that name `min box restart <box>`. That operation comes from an amendment to `docs/specs/29-spec-box-local-first` in its own PR, tracked by gominimal/minimal#2761. BCLI-074 and those hints depend on it.

**BCLI-006 needs a dry run and a disk figure that BOX does not define.** `min box prune --dry-run` needs a prune that lists what it matches and the disk each box holds, and reaps nothing. BOX-021 defines no such mode. gominimal/minimal#2834 tracks that mode and the BOX-021 amendment that names it. The `min box show` half needs the disk a stopped or exited box holds, and the record BOX-159 returns has no such figure. The same issue tracks the BOX-159 amendment that adds it. The figure counts what a reap frees and excludes Box Volumes, which a reap leaves in place (BVOL-008). BCLI-006 depends on gominimal/minimal#2834.

**BCLI-024 and BCLI-076 need a BOX-064 exception for the command-line layer.** BOX-064 unions lists in every layer and replaces tables wholesale. The architecture makes the command-line layer an exception (gominimal/arch#166). Each network flag changes only the key it names, and the rest of `[network]` stays in place. `--allow-protocols` replaces its list. `--deny-all-egress` empties every allow list in `egress` (NET-140, gominimal/arch#173). It refuses `--allow-subnets` and `--allow-dns-hosts`, and `--allow-protocols` and `--deny-subnets` apply after it. `--no-hooks` empties the composed lifecycle-hook list. Under BOX-064 as written, a list that the layer replaces or empties still holds the union of the layers below. An amendment to `docs/specs/29-spec-box-local-first` states these exceptions for the command-line layer. gominimal/minimal#3200 tracks it, and it is expected to land in the BOX spec PR gominimal/minimal#3177. BCLI-024's sub-bullets for `--allow-protocols` and `--deny-all-egress`, its key-only rule, and BCLI-076 depend on it.

**Spec 18's NET-140 is amended to BCLI-024's `--deny-all-egress` rule.** NET-140's comment on main says the flag conflicts with every `--allow-*` and `--deny-*` flag. The owner ruled on 2026-11-09 that only `--allow-subnets` and `--allow-dns-hosts` conflict with it. `--allow-protocols` and `--deny-subnets` only narrow, and apply after it. gominimal/minimal#3220 amends spec 18 to that rule, so the two specs agree on main.

**A loadout's literal value is not a secret, so `min box spec` renders it.** A loadout can set a variable to a literal value, and the box record stores it as written (BOX-230). Only a `[secrets]` value is a secret, and BCLI-063 writes it as a reference only. So `min box spec <entry>` and `min box spec <box>` render every `env_vars` value in clear, whichever layer or loadout set it. The risk is a secret written as a literal in error. BCLI-084 carries it: `min box spec <entry>` prints BOX-231's warning for a variable whose name looks like a secret's, and points to `[secrets]`. `min box spec <box>` prints no warning, so the check is the entry form, before a box starts.

**BCLI-022's declarer column needs a BOX field.** The ruling on gominimal/minimal#2877 keeps each lifecycle hook's declarer in the stored spec. Today BOX-064 merges every layer's `lifecycle_hooks` into one list, and BOX-161 reports provenance only at expansion, by layer. BOX-179 in gominimal/minimal#3177 names the field that keeps the declarer: a `declared_by` table in each stored hook. BCLI-022's hook rows depend on it.

**T31 removes the old session verbs and moves their callers in the same PR.** T31 (gominimal/minimal#2917) removes the spellings BCLI-042 names. In the same PR it moves every requirement, script and doc below that uses one of them, so no caller meets an unknown command. `scripts/session-e2e.sh` is the VM lane's session proof, and BCLI-049's verify line runs it.

- `min session activate`: NET-018, NET-020, NET-035, NET-040, NET-049, NET-051 and NET-122, the last in a sub-bullet's comment. A BOX-001 sub-bullet cites it too. The installer's closing card names `min session activate --attach .` (`docs/specs/07-spec-installer`, R10.4). The lifecycle-hooks spec cites `min session activate --no-hooks` (`docs/specs/11-spec-lifecycle-hooks`), whose new spelling is `min session start --no-hooks` (BCLI-076). Scripts: `scripts/session-e2e.sh`, `scripts/bulk-upload-e2e.sh`, `scripts/stress-session-e2e.sh` and `scripts/kernel-bump-review.sh`.
- `min session policy`: NET-044, NET-058, NET-061, NET-075, NET-130 (in a sub-bullet's comment), NET-140, NET-146 and a NET-160 sub-bullet's comment, and BEP-085's comment. The draft GWI-003 cites it too. Its successor is `min box show <box> --network` (BCLI-025), which renders the same effective policy and the same `-o json` document. T55 moved the steps of `scripts/session-e2e.sh` that read a box's policy to it, and `min session policy` calls the same render until T31 removes it. T60 (gominimal/minimal#3589) moved NET-058 and its two e2e steps to `min box show <box> --network`: the step for a name no VM holds and the step for a box on a stopped VM. T61 (gominimal/minimal#3634) gave the same refusal to the other verbs. Every `min box` verb that takes a box refuses a box on a stopped VM with NET-058's refusal, with exit 4. These verbs are `show`, `spec`, `exec`, `attach`, `rm`, `stop`, `wait`, `events`, `cp`, `rename`, `restart`, `logs` and `prune --parent`. The type-noun forms `min session|task stop`, `rm` and `logs` refuse it the same way. The step for a name no VM holds now checks the box verb's not-found refusal.
- `min session hooks`: the lifecycle-hooks spec. Its successor is `min box spec <box-id>` (BCLI-022). A caller addresses the box by its id, or by `provider/host/name`, because a bare name reads an entry of the same name first. Script: `scripts/session-e2e.sh`.
- `min session rename`: no requirement. Script: `scripts/session-e2e.sh`.
- `min session destroy`: NET-058 and BEP-043. Its successor is `min box rm --force` (BCLI-060), which still stops a live box and fires BEP-043's revoke-on-destroy. Scripts: `scripts/session-e2e.sh`, and `scripts/bulk-upload-e2e.sh`, whose cleanup runs `session destroy --all --force`.
- `min session exec`: NET-058, a NET-015 sub-bullet and TEL-031. Script: `scripts/session-e2e.sh`.
- `min session run`: the same NET-015 sub-bullet. It ran a task inside an existing session, which the daemon serves as `ExecRequest::TaskRun`. The owner ruled on 2026-11-09 that it is removed with no successor for now. `min task run` (BCLI-010) is not a successor, because it runs the task as its own box, with its own filesystem and network. A box verb that sends `ExecRequest::TaskRun` to a running box is the residual, tracked by gominimal/minimal#3216. T31 drops the in-session run step from `scripts/session-e2e.sh` and links gominimal/minimal#3216.
- `min task run --path <dir>`: its successor is the global `-C <dir>`.
- Bare `min stop`: TEL-011, and the installer's R5.5. The installer, `scripts/install.sh`, runs `min stop` and matches its refusal for live sessions by message. Without that match it runs `min stop --force`. `min host stop` does not refuse while boxes run (BCLI-049). So the installer moves to `min host stop` with a running-box check of its own, and keeps its choice of a forced stop. The owner ruled on 2026-11-09 how the installer upgrades an older client. If the installed client answers `min host stop` with an unknown command, the installer falls back to bare `min stop`. That fallback lives only in the installer, so the CLI keeps no alias (BCLI-042). Release 0.9 removes the fallback with the other compatibility windows. The installer belongs to `docs/specs/07-spec-installer`, and T31 (gominimal/minimal#2917) makes this change to `scripts/install.sh`. The end-to-end scripts `scripts/session-e2e.sh`, `scripts/stress-session-e2e.sh` and `scripts/bulk-upload-e2e.sh`, and the installer's tests in `scripts/install_test.sh`, call `min stop` too.
- `docs/reference` and `docs/concepts`: every page that names one of these spellings.

**The box-name requirements land with spec 29's amendment.** BCLI-069, BCLI-070, BCLI-079 to BCLI-083, and the name sub-bullets of BCLI-001, BCLI-003 and BCLI-022 cite BOX-158, BOX-159, BOX-163, BOX-211, BOX-212, BOX-220, BOX-221, BOX-227, BOX-228 and BOX-229 as spec 29's amendment for gominimal/arch#195 states them. That amendment is gominimal/minimal#3744, and the two amendments merge one after the other. gominimal/minimal#3196 and gominimal/minimal#3212 implement them, and they also remove `--new` from `min box start` and `min session start` (BCLI-042). The same change moves every caller of `--new`. `scripts/bulk-upload-e2e.sh` runs `min session start --detach --new` (line 326) and moves to `min session start --detach`, because the entry's derived name takes a number when it is taken (BCLI-070). `docs/concepts/sessions.md` and the `session start` and `box start` tables of `docs/reference/cli-min.md` drop the flag. The PTY-entry hint in `crates/minimal/src/task.rs` names `min box start <entry>` (BCLI-010). The idempotency key for a repeated creation waits on gominimal/arch#199, and is not in this amendment.

**`scripts/session-e2e.sh` moves to `--repo-dir` with BCLI-021.** The script renders the Box Egress Proxy demo project as `min box spec "$GRANT_SEED_DIR"`. No requirement uses the bare directory form. The change that implements BCLI-021 and BCLI-022 moves the script to `min box spec --repo-dir "$GRANT_SEED_DIR"`, because the bare form has no alias.

## Open questions

- [NEEDS CLARIFICATION (MEDIUM): nesting has no owner. The BOX Non-goals name gominimal/inbox#568, which closed as a duplicate, and gominimal/inbox#572 closed as not planned. `min box wait --parent` and `--parent self` wait on whichever spec or epic takes nesting up.]
- [NEEDS CLARIFICATION (MEDIUM): `min box sync`, `min box port`, `min box add`, `min host create|pause|resume|rm` and `min provider show|add|rm|login|use` have no owner. The architecture names them, BPA defines the provider operations under the host and provider verbs, and BPA names this spec for the grammar. gominimal/minimal#2868 decides which spec owns each verb and schedules them.]
