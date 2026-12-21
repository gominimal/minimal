---
id: BOX
title: Box — one record and one spec for every session and task on a stock install
owner: mitodrummer
epic: gominimal/inbox#731
arch: https://github.com/gominimal/arch/blob/4f2eb87d5d12485906e73e2dcaeeae1c56e76d66/architecture.md
arch_sha: "4f2eb87d5d12485906e73e2dcaeeae1c56e76d66"
updated: 2026-12-08
---

# BOX — Box — one record and one spec for every session and task on a stock install

## Context

A session and a task are the same kind of thing in the architecture of record: a box, described by one expanded spec, named by one grammar, retained after it ends. The daemon today holds a session model with three live states and no exit, a task that is an ephemeral session the client destroys, and a `minimal.toml` with a single `[session]` table. The networking and egress-proxy specs (NET, BEP) bind their configuration "in the box spec" and have no schema to bind to; the remote-host specs were parked until the local story is settled; the Box Provider API draft requires the built-in local providers to serve the same surface as a remote one.

After this ships, a developer on a stock install with no identity plane runs sessions and tasks as boxes: each has a stable id, a type, a spec they can read before it runs, and a record that survives its exit and can be resumed, inspected, or reaped. The record, spec and projection are the ones a remote host reads later, so nothing here is redone when boxes leave the laptop; the provider surface a remote host serves is specified separately (gominimal/arch#45). Surfaces: the daemon and the config expander. The `min` grammar that drives them is the sibling spec `docs/specs/28-spec-box-cli` (BCLI), which lands after this one.

**Success:** on one machine with no identity plane, every session and task is a box record with an id, a type and a `parent`, which is none for a box created from outside any box; a stopped session resumes with its files under the same id and name; a task leaves an exited box whose exit code, events and files are readable until it is reaped; and the same `minimal.toml` expands to identical bytes whether the host is enrolled or not.

**First slice:** every existing session becomes a box record with a stable id, type, parent and the `stopped`/`exited` states, and a stop retains it, on today's create path and before any schema change (BOX-001, BOX-003, BOX-011 and BOX-013). On that path no expanded spec reaches the daemon, so the record's type is `session` (BOX-001's sub-bullet), and its `parent` is none. A person sees the records by listing them with their states (BOX-158) and reading one (BOX-159), which BCLI-001 and BCLI-003, pulled forward into this slice, render. Creation then sends and stores the expanded spec (BOX-068), which resume follows (BOX-025).

## Users and stories


**Roles:** developers who run sessions and tasks on a stock install; developers and scripts that automate against the daemon; developers and platform engineers who declare boxes and Box Types in `minimal.toml`; reviewers who read a box's expanded spec; the networking and egress-proxy specs, which bind their configuration into that spec.

- AS A developer who scripts against Minimal, I WANT every box to carry a UUIDv7 `box_id`, a type, and a parent from creation, with its name as an alias, SO THAT a rename, a re-creation under the same name, or a second host never changes what my script refers to.
- AS A developer, I WANT `stop` to end a box's processes and keep its record and files, and `rm` and `prune` to be the only things that delete them, SO THAT I can read an exit code, pull results, and decide when disk is reclaimed.
- AS A developer, I WANT `min session attach` or `min box resume` on a stopped or exited session to bring it back with its files and name, SO THAT closing a laptop or stopping a box to free memory never means starting over.
- AS A developer or a script, I WANT `min task run <task>` to wire my stdio through, return the entrypoint's exit code, and leave an exited box with its files, SO THAT tasks compose in pipelines and their results are inspectable after they end.
- AS A developer or an orchestrating script, I WANT `min box events <box>` to replay and follow the lifecycle events minimald authored for that box, SO THAT I can see when it was created, started, stopped, or killed without reading a daemon log.
- AS A developer editing `minimal.toml`, I WANT to declare `[sessions.<name>]`, `[tasks.<name>]`, and `[boxes.<name>]` entries with `[defaults]` and `[defaults.<type>]`, and keep my existing `[session]` table working for one release, SO THAT one file describes every box I run, in the shape the architecture documents.
- AS A developer or platform engineer, I WANT the six shipped Box Types to exist as data, and to define my own with `[box_types.<name>] extends = …`, with defaults I can override and constraints that only narrow, SO THAT what a session or task is lives in one reviewable table, and a project can say what a box means without editing `min`.
- AS A developer or a reviewer, I WANT `min box spec <entry>` to render the fully expanded Box Spec, byte for byte what minimald receives and stores, with the same digest on both sides, SO THAT the review artifact is the runtime artifact, locally today and under an identity plane later.
- AS A developer declaring a box, and as the networking and egress-proxy epics, I WANT `[machine]`, `[io]`, `[execution]`, `[network]`, `[network.bep]`, `[secrets]`, `[params]`, and `[nesting]` accepted, validated, and rendered in the spec, whether or not this host enforces every key yet, SO THAT a key is declared once, in one file, and the epic that enforces it reads it from the spec instead of adding a flag.
- AS A developer on a stock install, I WANT everything above to work with no Gatehouse and no per-box identity, and the same `minimal.toml` to work unchanged when my host is later enrolled, SO THAT local-first costs nothing now and remote costs no rewrite later.


## Requirements


### O1 One box record

- **BOX-001** WHEN a box is created THE SYSTEM SHALL assign it a UUIDv7 `box_id` whose random fields come from the OS CSPRNG, the `box_id` alone minted outside the box's host VM and never supplied by the client (BEP-070; Gatehouse §5.2), record as its `box_type` the type the received expanded spec names (BOX-068), and record as its `parent` none when the caller runs outside any box, which on an un-enrolled host with no nesting is every caller (BOX-140), and otherwise the box the creating daemon stamps from the caller's per-box identity, never one the workload asserts (architecture Retention and reaping).
  tier:     T1
  verify:   cargo nextest run -p minimald create_assigns_uuidv7_id_type_and_parent
  property: For every store of retained records and every creation over it, the created record's `box_id` is a UUIDv7 that no other retained record names, its `box_type` equals the type the received spec names when creation sends an expanded spec and `session` when it sends none, and its `parent` is none whenever the caller runs outside any box, whatever the request body carries.
  - IF a minted `box_id` is named by any retained record THEN THE SYSTEM SHALL refuse the creation (BEP-070).
    tier:   T1
    verify: cargo nextest run -p minimald colliding_box_id_refuses_creation
    property: For every generated store of retained records and every minted `box_id` that one of them names, creation is refused and the store is unchanged.
  - WHERE the received spec names a project Box Type THE SYSTEM SHALL record that type as the box's `box_type`, store the spec with the type's built-in root as its `type.root` (BOX-059, BOX-071), and report that root with the box when the box is listed or read.
    tier:   T0
    verify: cargo nextest run -p mfile spec_names_project_box_type_and_root
    verify: cargo nextest run -p minimald create_records_the_project_type_its_spec_names
    <!-- owner ruling 2026-12-03, gominimal/minimal#3997 (Karl), pending in gominimal/arch#217 ("Type nouns filter by built-in root"), which amends the architecture's Type nouns paragraph (L482) that filters each noun to boxes of that type: a box of the entry `[boxes.net]` with `type = "netsess"`, which extends `session`, records `netsess`, not `session`. The type nouns match a box by its built-in root (spec 28 BCLI-030), so the record hides nothing from `min session` or `min task`. A record of a built-in type, the only kind an earlier release wrote, is its own root, and BOX-003's migration is unchanged. -->
  - WHERE the received spec names the built-in type `box` THE SYSTEM SHALL record `box` as the box's `box_type` and report `box` as its root when the box is listed or read.
    tier:   T0
    verify: cargo nextest run -p mfile typeless_entry_spec_names_box_type_and_root
    verify: cargo nextest run -p minimald create_records_box_type_and_root_for_typeless_entry
  - THE SYSTEM SHALL admit or refuse a creation from the received spec alone, whichever command sent it, and SHALL record the spec's type.
    tier:   T0
    verify: cargo nextest run -p minimald create_admits_a_spec_whatever_the_creating_verb
    <!-- ubiquitous; a Box Type is a named set of spec defaults and constraints, so the box host reads a box's terminal, command and lifetime from its spec and never from the command that created it. Each operation checks the settings it needs where it runs: an attach needs a terminal (BOX-030's sub-bullet), a run relays only a box with no terminal whose first process is its command (BOX-245's sub-bullet), a resume needs a terminal (BOX-030), and a restart needs `lifetime = "until_stopped"` (BOX-176). The client checks an entry against its verb before it creates anything (BOX-160's sub-bullet). The create request still has the field that named the creating command. No client sets it, and this box host does not read it. -->
  - IF a received spec does not set `io.pty_enabled` THEN THE SYSTEM SHALL refuse the creation with exit 3 and file no record.
    tier:   T0
    verify: cargo nextest run -p minimald create_refuses_a_spec_that_does_not_state_its_terminal
    verify: cargo nextest run -p minimald pty_unstated_refusal_reply_carries_exit_code
  - WHERE a box is created on a path that sends the daemon no expanded spec THE SYSTEM SHALL record `session` as its `box_type` and report the box as one with a terminal.
    tier:   T0
    verify: cargo nextest run -p minimald create_with_no_spec_files_a_session_with_a_terminal
    verify: cargo nextest run -p minimald record_with_no_stored_spec_has_a_terminal_whatever_its_type
    <!-- state-driven; every launch of a box with no stored spec starts its login shell on a terminal, so the record says what the box host does. A record that an earlier build filed with no spec under another type keeps its type and reads as a box with a terminal too. -->
  - WHEN a box is created THE SYSTEM SHALL record in it the project name and the project root, as the creating client reports them, and the name of the entry that the box's spec came from.
    tier:   T0
    verify: cargo nextest run -p minimald create_records_project_name_root_and_entry

- **BOX-002** WHERE the box host is a VM on an un-enrolled host THE SYSTEM SHALL mint the `box_id` in the VM host daemon and pass it to the in-VM daemon at creation.
  tier:     T0
  verify:   cargo nextest run -p minvmd vm_host_mints_box_id_before_in_vm_create
  <!-- runs on the VM lane (NET-107): the behaviour exists only with the VM host daemon in the loop -->

- **BOX-003** WHEN the daemon starts and finds a record without `box_type` or without a `parent` key THE SYSTEM SHALL migrate it once: a record without `box_type` takes `box_type = "session"`, a record that has a `box_type` keeps it, both record no parent, a fresh id is assigned only when the stored id is nil, and the record is left unchanged on any later start.
  tier:     T0
  verify:   cargo nextest run -p boxes restart_migrates_records_missing_type_or_parent_once
  verify:   cargo nextest run -p boxes heal_migrate_keeps_box_type_of_record_without_parent_key

- **BOX-004** THE SYSTEM SHALL give a box name on a host to at most one box that is created or renamed under this rule, from the creation or rename that gives it the name until the box is reaped or renamed, whatever the state of the box.
  tier:     T1
  verify:   cargo nextest run -p boxes name_belongs_to_one_box_on_host_until_reaped_or_renamed
  property: For every store of records made before this rule and every sequence of create (written or derived name), stop, exit, resume, restart, rename and reap operations on one host, no record that a creation or rename under this rule named has a name, compared without regard to case (BOX-217), that another retained record has, and a name becomes free exactly when the last retained record that has it is reaped, or is renamed to a name that differs from it without regard to case, or when the creation that took it fails before the box first runs (BOX-219).
  <!-- "created or renamed under this rule" carries gominimal/arch#187's exception for boxes created before this rule, which may still share a name (BOX-223, BOX-005). -->

- **BOX-163** WHEN a box is created THE SYSTEM SHALL name it with the requested name that the client sends, exactly as written, and otherwise with the derived name that BOX-211 to BOX-213 give.
  tier:     T0
  verify:   cargo nextest run -p minimald create_names_box_written_exactly_else_derived
  <!-- The name is a creation argument, never read from the spec (BOX-227; Karl's decision of 2026-11-23, with the architect's verbal agreement (gominimal/arch#195)). `min` sends `--name`, else the entry's `[box] name`, as the requested name (spec 28). -->
  - IF a creation under a written name finds that a box on the same host has that name, in any state, THEN THE SYSTEM SHALL refuse the creation with exit 2 and a message that says the name is taken, names that box and gives its state only where the caller may read that box (Gatehouse `BoxRead`) and otherwise says only that the name is taken, and SHALL create nothing.
    tier:   T0
    verify: cargo nextest run -p minimald create_under_written_name_any_box_has_refused_exit2_names_box
    <!-- The message carries only the situation. The remedies (the verb back into that box, `min box rm <name>`, `--name <other>`) are commands, so BCLI-069 carries them. The BoxRead limit is the architecture's (Box names, "A host that several people use"). -->

- **BOX-211** WHEN a box is created under no written name THE SYSTEM SHALL derive its name from the project name and the entry name, as `<project>` for the entry named `default`, declared or implicit (BOX-165), and as `<project>-<entry>` for any other entry.
  tier:     T0
  verify:   cargo nextest run -p minimald derived_name_is_project_for_default_else_project_dash_entry

- **BOX-212** IF the derived name, fitted as BOX-213 states, is one that a box on the host has, in any state, or is a reserved label or has the form of a box id, THEN THE SYSTEM SHALL name the box `<name>-<n>`, fitted as BOX-213 states, with `n` the smallest positive integer for which no box on the host has the fitted name, and SHALL never refuse the creation for its name.
  tier:     T0
  verify:   cargo nextest run -p minimald derived_name_taken_takes_smallest_free_number_never_refused
  <!-- T1 candidate: gominimal/arch#187 states the universal, "a creation under a derived name always gets a name, and never one that another box has". A project in a directory named `self` gives `self-1`. -->

- **BOX-213** WHEN a derived name or a `<name>-<n>` candidate is longer than 63 characters THE SYSTEM SHALL shorten it to 63 characters by cutting the project part from its end, to nothing if the entry part needs the room, and then the entry part from its end, leaving no `-` at a cut and never cutting the number.
  tier:     T0
  verify:   cargo nextest run -p boxes derived_name_fits_63_cutting_project_then_entry_never_number
  <!-- T1 candidate: every project and entry name gives a label of at most 63 characters. -->

- **BOX-220** WHEN a box is created THE SYSTEM SHALL assign its name in the `minimald` of the Box Host, from the requested name that the client sends, or else from the project name that the client sends and the `entry` of the expanded spec (BOX-229), whatever client sends the creation, and return the assigned name with the `box_id`.
  tier:     T0
  verify:   cargo nextest run -p minimald create_without_written_name_derives_from_project_and_entry_for_every_client
  <!-- The entry comes from the spec, so it has one source; only the project name is on the request (Karl's decision of 2026-11-23, with the architect's verbal agreement (gominimal/arch#195)). This is the daemon half of gominimal/minimal#3530. -->
  - WHERE the Box Host is a VM on an un-enrolled host THE SYSTEM SHALL assign the name in the in-VM daemon, not in the VM host daemon that mints the `box_id` (BOX-002).
    tier:   T0
    verify: cargo nextest run -p minvmd vm_host_mints_id_in_vm_daemon_assigns_name
    <!-- runs on the VM lane (NET-107) -->
  - WHERE a creation carries no requested name and no expanded spec (the path of BOX-001's sub-bullet) THE SYSTEM SHALL derive the name as BOX-211 states, taking the entry as `default` for a session box and as the task's name for a task box, and taking the project name from the request or, where the request carries none, from the project root's directory name converted as BOX-215 states, and `box` where the request carries neither a project name nor a project root.
    tier:   T0
    verify: cargo nextest run -p minimald create_without_spec_derives_name_from_default_entry_and_project_root
    <!-- The architecture's example: `min session start` in `~/src/research` creates `research` (Box names, "Written or derived"). -->

- **BOX-218** WHEN a box is created THE SYSTEM SHALL assign its name and write its record in `pending` in one step, before it materializes anything, testing the name against every record on the host in any state.
  tier:     T0
  verify:   cargo nextest run -p minimald concurrent_creations_never_share_a_name
  <!-- T1 candidate: for every interleaving of concurrent creations, no two get one name, and under one written name exactly one succeeds. -->
  - WHEN a box is renamed or reaped THE SYSTEM SHALL change or free its name in the step that BOX-218 assigns names in.
    tier:   T0
    verify: cargo nextest run -p minimald rename_and_reap_serialise_with_creation_naming

- **BOX-219** IF a creation fails before the box first runs THEN THE SYSTEM SHALL leave no record of the box and leave the name that the creation took free for the next creation.
  tier:     T0
  verify:   cargo nextest run -p minimald create_failure_before_run_leaves_no_box_and_frees_name

- **BOX-221** WHEN a creation under a derived name gives the box a number THE SYSTEM SHALL return, with the assigned name, the name that the box did not get and either the box on the host that has that name, with its state, where the caller may read that box (Gatehouse `BoxRead`), or else only that the name is taken, or the fact that the name is reserved or has the form of a box id.
  tier:     T0
  verify:   cargo nextest run -p minimald numbered_creation_returns_name_not_taken_and_reason
  <!-- The line `min` prints from this, only where the command does not attach, is BCLI's. -->

- **BOX-227** THE SYSTEM SHALL never take a box's name from its stored spec, and SHALL change only the box's record when it renames the box.
  tier:     T0
  verify:   cargo nextest run -p minimald box_name_never_read_from_stored_spec_rename_changes_record_only
  <!-- Karl's decision of 2026-11-23, with the architect's verbal agreement (gominimal/arch#195). The test covers a create whose spec carries `[box] name` and whose request carries another name, a rename, and a resume and a restart after the rename, each of which keeps the record's name. -->

- **BOX-228** WHEN a box is created or renamed THE SYSTEM SHALL keep in its record whether its name is written or derived, writing `written` for a requested name or a rename and `derived` for a name that BOX-211 to BOX-213 give.
  tier:     T0
  verify:   cargo nextest run -p minimald record_keeps_name_origin_written_or_derived
  <!-- Karl's decision of 2026-11-23, with the architect's verbal agreement (gominimal/arch#195). A record with no origin is one made before BOX-004's rule, and reads as `written`. -->

- **BOX-217** THE SYSTEM SHALL compare box names without regard to ASCII case wherever it tests whether a box on the host has a name.
  tier:     T0
  verify:   cargo nextest run -p boxes name_comparison_ignores_case
  - WHEN a box is created or renamed under a written name THE SYSTEM SHALL keep and return the name as it was written.
    tier:   T0
    verify: cargo nextest run -p boxes written_name_kept_as_written

- **BOX-223** WHEN the daemon starts and finds records made before BOX-004's rule THE SYSTEM SHALL keep the name of each, `default` included, and rename none of them.
  tier:     T0
  verify:   cargo nextest run -p boxes upgrade_keeps_legacy_names_including_default

- **BOX-005** WHEN an unqualified name is resolved against one host THE SYSTEM SHALL return the box on that host that has the name, and, where records made before BOX-004's rule share the name, the running one of them, else the most recently created.
  tier:     T1
  verify:   cargo nextest run -p boxes unqualified_name_resolves_to_the_box_that_has_it
  property: For every store state of one host and every name, resolution returns the one record that has the name where only one does, else the running one of the legacy records that share it, else the most recently created of them, else none.
  - IF an unqualified name matches a box on more than one host, in any state, THEN THE SYSTEM SHALL refuse the resolution with exit 2, listing each candidate with its host and state, and pick none (architecture Addressing; BCLI-002 renders it).
    tier:   T0
    verify: cargo nextest run -p boxes unqualified_name_on_two_hosts_refused_exit2_lists_candidates

- **BOX-007** IF a written box name is not a DNS label of 1 to 63 ASCII letters, digits and `-` with no `-` at either end, is `self` or another label that the local zone reserves (networking design §7.1), or has the form of a box id, THEN THE SYSTEM SHALL refuse the creation with exit 2 and a message that quotes the name and says which of these rules it breaks, and SHALL never convert the name.
  tier:     T0
  verify:   cargo nextest run -p mfile written_name_not_label_reserved_or_id_form_exit3
  <!-- A written name from `--name` is refused as one from `[box] name` is (Karl, 2026-11-23). Both exit 2, the architecture's code for a usage error (Karl, 2026-12-09, #4006). An entry named `self` stays refused by BOX-046's sub-bullet. -->
  - WHEN a creation reaches `minimald` with a requested name THE SYSTEM SHALL apply this requirement's rules to the name in `minimald`, whatever client sent the creation, and refuse a name that breaks one with exit 3 before it assigns any name (BOX-220).
    tier:   T0
    verify: cargo nextest run -p minimald daemon_refuses_requested_name_breaking_box007_exit3

- **BOX-010** WHEN a box is renamed THE SYSTEM SHALL change only the alias, leave `box_id`, spec, events and filesystem unchanged, and record a `renamed` event carrying the old and new names.
  tier:     T1
  verify:   cargo nextest run -p boxes rename_changes_only_alias_and_records_event
  property: For every box and every successful rename, rename leaves id, spec and filesystem path equal before and after, preserves every prior event, and appends exactly one `renamed` event.
  - IF the new name is one that another box on the same host has, in any state, THEN THE SYSTEM SHALL refuse the rename with exit 2 and a message that names that box and gives its state only where the caller may read that box (Gatehouse `BoxRead`) and otherwise says only that the name is taken, and SHALL leave the box, its name and its events unchanged.
    tier:   T0
    verify: cargo nextest run -p boxes rename_to_taken_name_refused_exit2_holder_only_with_box_read
  - IF the new name breaks a rule of BOX-007 THEN THE SYSTEM SHALL refuse the rename with exit 2 and a message that quotes the name and says which rule it breaks, as BOX-007 does for a creation, before it tests the name against the host's other boxes, and SHALL leave the box, its name and its events unchanged.
    tier:   T0
    verify: cargo nextest run -p boxes rename_to_name_breaking_box007_refused_exit3

- **BOX-011** THE SYSTEM SHALL hold every box record in exactly one of the states `pending`, `materializing`, `running`, `stopped` or `exited`, and give each `stopped` or `exited` record the `reason`, `exit_code` and `signal` that the table under this requirement states for how the box ended.
  tier:     T2
  verify:   cargo nextest run -p boxes record_state_is_one_of_five_with_exit_reason
  property: For every reachable store state, each record is in exactly one state, `stopped` records carry reason `stopped` and either an exit code when the entrypoint exited on its own, or no exit code and at most one ending signal, never both, and `exited` records carry one of `exit` (with the entrypoint's exit code), `timeout` (with no exit code) or `oom` (with exit code 137).
  harness:  boxes/src/core/record.rs `state_is_exactly_one` over `kani::any::<Record>()`, unwind 1

  | state | how the box ended | `reason` | `exit_code` | `signal` |
  |---|---|---|---|---|
  | `exited` | the entrypoint exited on its own | `exit` | the entrypoint's exit status | none |
  | `exited` | the box ran past its `timeout` (BOX-037) | `timeout` | none | none |
  | `exited` | an OOM kill ended it | `oom` | 137 | none |
  | `stopped` | a stop, the entrypoint having exited before a signal ended it | `stopped` | the entrypoint's exit status | none |
  | `stopped` | a stop whose signal ended the entrypoint (BOX-013) | `stopped` | none | that signal's number |
  | `stopped` | set at daemon start (BOX-154) | `stopped` | none | none |
  | `stopped` | the start of the box's first process failed for a reason other than its program (BOX-245) | `stopped` | none | none |

- **BOX-012** WHEN the daemon restarts THE SYSTEM SHALL reap only records in `pending` or `materializing`.
  tier:     T2
  verify:   cargo nextest run -p boxes restart_reaps_only_pending_and_materializing
  property: For every store state, restart reaping removes exactly the records in `pending` or `materializing` and no others.
  harness:  boxes/src/core/record.rs `restart_reaps_only_pending_or_materializing` over a bounded store of at most 4 records, unwind 4

- **BOX-154** WHEN the daemon starts and finds a record in `running` with no process left in the box, as BOX-013 defines the box's processes, THE SYSTEM SHALL set it to `stopped` with `reason = "stopped"`, no `exit_code` and no `signal`, since no signal from this daemon ended it, and record an `exited` event with that reason and no signal.
  tier:     T0
  verify:   cargo nextest run -p minimald restart_sets_orphaned_running_record_stopped_without_signal

- **BOX-013** WHEN a box is stopped THE SYSTEM SHALL send SIGTERM to every process in the box (the entrypoint and its descendants, every exec and its descendants, and every process any of them placed in its own session with `setsid`), wait the daemon's grace period, 10 s unless the daemon is configured otherwise, then send SIGKILL to those still running, set the state to `stopped`, and record an `exited` event with `reason = "stopped"`, storing in the event and the record the number of the signal that ended the entrypoint when a signal ended it.
  tier:     T0
  verify:   cargo nextest run -p minimald stop_sends_term_then_kill_and_records_exited_stopped_with_signal
  - WHERE a forced stop is requested THE SYSTEM SHALL kill every process in the box at once.
    tier:   T0
    verify: cargo nextest run -p minimald stop_force_kills_at_once

- **BOX-015** THE SYSTEM SHALL never stop a box for idleness or for the loss of a client.
  tier:     T0
  verify:   cargo nextest run -p minimald daemon_never_stops_for_idle_or_client_loss

- **BOX-016** WHEN a PTY client disconnects THE SYSTEM SHALL record a `detached` event and leave the box running.
  tier:     T0
  verify:   cargo nextest run -p minimald pty_client_loss_records_detach

- **BOX-017** WHILE a box is stopped or exited THE SYSTEM SHALL keep its filesystem on disk and serve reads of files from the retained filesystem with no running process.
  tier:     T0
  verify:   cargo nextest run -p minimald stopped_box_filesystem_served_by_cp

- **BOX-018** WHILE a box is stopped or exited THE SYSTEM SHALL keep its spec, exit code, ending signal, events and parent readable until it is reaped.
  tier:     T0
  verify:   cargo nextest run -p minimald stopped_box_record_readable_until_reaped

- **BOX-019** WHEN a stopped or exited box is reaped THE SYSTEM SHALL delete the record and its filesystem.
  tier:     T0
  verify:   cargo nextest run -p minimald rm_deletes_record_and_filesystem
  - IF a reap targets a running box and no forced reap is requested THEN THE SYSTEM SHALL refuse the reap and leave the box running.
    tier:   T0
    verify: cargo nextest run -p minimald reap_running_box_unforced_refuses
  - WHERE a forced reap of a running box is requested THE SYSTEM SHALL stop the box as BOX-013's forced stop defines, then delete the record and its filesystem.
    tier:   T0
    verify: cargo nextest run -p minimald forced_reap_stops_then_deletes

- **BOX-021** WHEN boxes are pruned, optionally narrowed by the `older-than <d>` and `parent <box>` selectors, THE SYSTEM SHALL reap every box in the `stopped` or `exited` state that matches all the given selectors, never a box in any other state, and print what it reaped.
  tier:     T0
  verify:   cargo nextest run -p minimald prune_selectors_reap_and_print
  - WHERE a prune is previewed THE SYSTEM SHALL list every box in the `stopped` or `exited` state that a prune with the same selectors reaps, each with the bytes on disk a reap of it frees, and reap none of them.
    tier:   T0
    verify: cargo nextest run -p minimald prune_dry_run_lists_matches_with_disk
    verify: cargo nextest run -p minimald prune_dry_run_reaps_none
    verify: cargo nextest run -p minimald prune_dry_run_matches_what_prune_reaps
  - IF a box that a prune or its preview matches holds work that reaping it deletes, or its work cannot be checked, by the check that `min box rm` makes, and the prune is not forced THEN THE SYSTEM SHALL keep that box and answer it with the work the check found.
    <!-- unwanted; gominimal/minimal#4276: a prune reaped boxes that `min box rm` refuses, so a box holding commits no remote has lost them. The prune and its preview keep the same boxes -->
    tier:   T0
    verify: cargo nextest run -p minimald prune_keeps_a_box_holding_work_unless_forced

- **BOX-024** THE SYSTEM SHALL run no automatic reaper of stopped or exited boxes.
  tier:     T0
  verify:   cargo nextest run -p minimald no_automatic_reaper_runs

- **BOX-025** WHEN a stopped or exited box whose spec sets `pty_enabled` is resumed THE SYSTEM SHALL start its processes again from the spec stored at its creation (BOX-068), carrying no change made to the spec while it ran, and from its retained filesystem, under the same `box_id` and name, and record a `resumed` event.
  tier:     T0
  verify:   cargo nextest run -p minimald resume_restarts_from_stored_spec_same_id_and_name
  - IF a resuming box's stored spec can no longer be satisfied THEN THE SYSTEM SHALL refuse with the exit code creation would give and leave the box's state unchanged, evaluating this check after the name check and before BVOL-013's volume-hold check in the order the next sub-bullet states.
    tier:   T0
    verify: cargo nextest run -p minimald resume_refuses_unsatisfiable_spec_keeps_state
  - IF a stopped or exited box is resumed while a running box on the same host holds its name THEN THE SYSTEM SHALL refuse the resume with exit 2, naming the running box, and leave the state unchanged, evaluating a resume's refusals in the order BOX-030's PTY check, then this name check, then the unsatisfiable-spec refusal above, then BVOL-013's volume-hold check, so the first that applies decides the refusal.
    tier:   T0
    verify: cargo nextest run -p minimald resume_refuses_when_name_held_by_running_box
    <!-- Under BOX-004 only records made before that rule can share a name, so only they can meet this refusal (gominimal/arch#187). -->

- **BOX-027** WHEN a box resumes THE SYSTEM SHALL run no lifecycle hook other than `on_attach` on attach, unless BOX-028 applies.
  tier:     T0
  verify:   cargo nextest run -p minimald resume_runs_only_on_attach_hook

- **BOX-028** WHERE an entry sets `hooks_on_resume = true` THE SYSTEM SHALL run `on_activate` again on resume and carry the key in the expanded spec.
  tier:     T0
  verify:   cargo nextest run -p minimald hooks_on_resume_reruns_on_activate

- **BOX-030** THE SYSTEM SHALL allow resume of any box whose spec sets `pty_enabled`, from `stopped` or `exited`.
  tier:     T0
  verify:   cargo nextest run -p minimald pty_box_resumes_from_stopped_and_exited
  - IF a resume that restarts the processes of a stopped or exited box targets a box whose spec does not set `pty_enabled` THEN THE SYSTEM SHALL refuse the resume and leave the box's state unchanged.
    tier:   T0
    verify: cargo nextest run -p minimald resume_non_pty_box_refuses_keeps_state
  - IF an attach targets a running box whose spec sets `pty_enabled` to `false` THEN THE SYSTEM SHALL refuse the attach with exit 2. The refusal SHALL say that the box runs without a terminal and SHALL name the command that shows the box's output. The box SHALL keep running.
    tier:   T0
    verify: cargo nextest run -p minimald attach_to_a_running_box_with_no_terminal_is_refused
    <!-- unwanted; an attach connects the caller's terminal to the box's, so the box host checks the box's spec at the attach, whatever the box's type and whatever the client checked (BCLI-068). A box with no stored spec has a terminal (BOX-001's sub-bullet). -->

- **BOX-176** WHEN a box whose spec sets `lifetime = "until_stopped"` is restarted THE SYSTEM SHALL stop its processes as BOX-013 states if they are running, then start them again from the spec stored at its creation (BOX-068), carrying no change made to the spec while it ran, and from its retained filesystem, under the same `box_id` and name.
  tier:     T0
  verify:   cargo nextest run -p minimald restart_until_stopped_box_from_stored_spec_same_id_and_name
  - IF a restart targets a box whose spec does not set `lifetime = "until_stopped"` THEN THE SYSTEM SHALL refuse the restart with exit 2 and leave the box's state unchanged.
    tier:   T0
    verify: cargo nextest run -p minimald restart_refuses_box_not_until_stopped_keeps_state
  - IF a restart meets one of the refusals BOX-025 states for a resume (the name check, which a running box's own name does not trip, the unsatisfiable-spec check, or BVOL-013's volume-hold check, which the box's own volume holds do not trip) THEN THE SYSTEM SHALL refuse the restart with that refusal's exit code and leave the box's state unchanged, a running box still running, evaluating the lifetime check above first and then those three refusals in BOX-025's order, all before the restart stops any process, and never applying BOX-030's PTY check, which a restart of a box without `pty_enabled` exists to pass.
    tier:   T0
    verify: cargo nextest run -p minimald restart_takes_resume_refusals_before_it_stops_anything
    <!-- Under BOX-004 only records made before that rule can share a name, so only they can meet the name check (gominimal/arch#187). -->
    <!-- BOX-001 admits no create of a box without `pty_enabled` whose spec sets `until_stopped`, so the restart of such a box serves a box stored by an earlier release. -->
  - IF a restart's start fails after the restart has stopped the box's processes THEN THE SYSTEM SHALL leave the box `stopped` with the `exited` event its stop recorded (BOX-013), record no `started` event, and fail the restart with the start's error, leaving no other change to the record.
    tier:   T0
    verify: cargo nextest run -p minimald restart_start_failure_leaves_box_stopped_with_its_stop_recorded

- **BOX-177** WHEN a restart starts a box's processes again THE SYSTEM SHALL run only the lifecycle hooks that BOX-027 and BOX-028 run on resume.
  tier:     T0
  verify:   cargo nextest run -p minimald restart_runs_only_resume_hooks

- **BOX-178** WHEN a box is restarted THE SYSTEM SHALL record the `exited` event BOX-013 states, with BOX-208's `stopped_by`, if the restart stops running processes, an `exec_exited` event as BOX-152 states for each exec that stop ends, then the `started` event BOX-040 states when the entrypoint starts again, and no event type of the restart's own.
  tier:     T0
  verify:   cargo nextest run -p minimald restart_records_exited_then_started_only

- **BOX-208** WHEN a restart stops a box's running processes THE SYSTEM SHALL write `stopped_by = "restart"` in the data of the `exited` event that stop records, beside `reason = "stopped"`, and a stop that is not a restart's SHALL write no `stopped_by`.
  tier:     T0
  verify:   cargo nextest run -p minimald restart_records_restart_reason_before_start
  <!-- gominimal/minimal#3661 (BCLI T62): a client whose attach ended reads the box `stopped`, and this key lets it name the restart before the restart's start runs; `reason` stays `stopped`, as BOX-011 gives it for every stopped record; gominimal/inbox#1297 -->

- **BOX-037** IF a box whose spec sets `lifetime = "until_complete"` runs past its declared `timeout` THEN THE SYSTEM SHALL send SIGTERM to every process in the box as BOX-013 defines them, running execs included, wait, then send SIGKILL to those still running, and end the box with `exited.reason = "timeout"`.
  tier:     T0
  verify:   cargo nextest run -p minimald until_complete_timeout_terms_then_kills_box_and_execs_reason_timeout

- **BOX-038** WHEN the entrypoint of a box whose spec sets `lifetime = "until_complete"` returns THE SYSTEM SHALL end the box from the daemon whether or not a client is connected, and retain the record.
  tier:     T0
  verify:   cargo nextest run -p minimald until_complete_ends_on_entrypoint_return_without_client

- **BOX-155** WHEN a box starts THE SYSTEM SHALL write its entrypoint's stdout and stderr to the box's log from that start, whether or not a client is attached, readable and followable by the box's id until the box is reaped, so that an attached client is a second reader and the log is complete after any client disconnect.
  tier:     T0
  verify:   cargo nextest run -p minimald box_output_logged_from_start_complete_after_disconnect

- **BOX-040** THE SYSTEM SHALL write each lifecycle event into the box record outside the box filesystem at its trigger, each event carrying `box` (the box's `box_id`), `parent`, a timestamp and its type: `created` when the record is created (BOX-001), `started` each time the box's entrypoint starts and the record enters `running`, `exec_started` and `exec_exited` as BOX-152 states, `oom_killed` when the kernel kills a process in the box for memory (per the resources spec (gominimal/inbox#698; BRES)), `exited` when the record enters `stopped` or `exited` (BOX-013, BOX-037, BOX-038, BOX-154, or the entrypoint's own exit), `renamed` as BOX-010 states, `resumed` as BOX-025 states, and `detached` as BOX-016 states.
  tier:     T0
  verify:   cargo nextest run -p minimald events_written_outside_box_filesystem_with_box_parent_ts_type

- **BOX-041** THE SYSTEM SHALL reject any append to a box's events stream that originates from a process inside the box's namespaces, including one running as root inside the box, enforced by `minimald`, which alone writes the record, outside the box's mount namespace, on the host side of TB2 (inside the guest on `local-minvmd0`, on the developer's machine on `local0`).
  tier:     T0
  verify:   cargo nextest run -p minimald in_box_root_cannot_append_events

- **BOX-164** THE SYSTEM SHALL reject any write to a box's record (its spec, state, `exit_code`, `signal`, `parent`, name, name origin, project name, project root and entry name) or to the log BOX-155 captures that originates from a process inside the box's namespaces, including one running as root inside the box, enforced by `minimald`, which alone writes the record and the log, outside the box's mount namespace, on the host side of TB2 (inside the guest on `local-minvmd0`, on the developer's machine on `local0`).
  tier:     T0
  verify:   cargo nextest run -p minimald in_box_root_cannot_write_record_or_log

- **BOX-232** THE SYSTEM SHALL write a box's stored spec readable and writable only by the user that runs `minimald`, under a box directory and a store directory that only that user can enter, whatever the user's umask.
  tier:     T0
  verify:   cargo nextest run -p boxes spec_json_is_written_owner_only
  <!-- Karl, 2026-11-24 (gominimal/minimal#3761): the stored spec holds every `env_vars` value as written (BOX-230), so on a shared host it must not be readable by another local user. On unix this is mode 0600 for the file and 0700 for the directories. -->
  - WHEN the store opens and finds a stored spec, or a box or store directory, that users other than the one running `minimald` can read or enter THE SYSTEM SHALL restrict it to that user before it serves any request.
    tier:   T0
    verify: cargo nextest run -p boxes store_open_tightens_an_existing_wide_spec_json

- **BOX-045** THE SYSTEM SHALL retain a box's events stream across stop and exit and delete it only when the box is reaped (BOX-019, BOX-021).
  tier:     T0
  verify:   cargo nextest run -p minimald events_survive_stop_deleted_on_rm

- **BOX-162** WHEN a box's events are read THE SYSTEM SHALL return every retained event of that box in the order it was written.
  tier:     T0
  verify:   cargo nextest run -p minimald events_read_returns_full_retained_stream_in_order
  - WHERE the read follows the stream THE SYSTEM SHALL return every retained event, then each new event as it is written, until the box is reaped or the reader stops.
    tier:   T0
    verify: cargo nextest run -p minimald events_follow_replays_then_tails_until_reaped

- **BOX-158** WHEN the boxes on a host are listed THE SYSTEM SHALL return every retained record on that host, in any state, with its `box_id`, name, entry name, project name, project root, `box_type`, `parent`, whether the name is written or derived (BOX-228), and state as BOX-011 defines it.
  tier:     T0
  verify:   cargo nextest run -p minimald list_returns_every_retained_record_with_state_project_and_entry
  <!-- The `min box list` table shows the entry, and its PROJECT column shows the project name (architecture.md line 1248, "a listing shows it as the box's project"; spec 28 BCLI-001 as gominimal/minimal#3742 amends it; Karl, 2026-11-24); it does not show the origin. The `min/v1/box` objects carry the entry, the project name and the origin, and their `project` stays the root (spec 28). No field says a name took a number (Karl, 2026-11-23); a trailing `-<n>` does not show it either, since a project or entry name can end that way. -->
  - WHERE a record was made before it carried a project name, an entry name or a name origin THE SYSTEM SHALL return a missing project name or entry name as absent and a missing name origin as `written` (BOX-228), in the listing and in BOX-159's read alike.
    tier:   T0
    verify: cargo nextest run -p minimald legacy_record_lists_and_reads_missing_name_fields_as_absent
  - WHEN the daemon starts and finds a record with no project root THE SYSTEM SHALL set its project root to the project path the record carries and its project name to the name a create derives from that root when the request carries no project name, set a missing entry name to `default` for a session and, for a task, to the one task the project's `minimal.toml` declares whose name gives the record's `task-<task>-<hex>` name, write the record, and leave absent each field it cannot fill.
    tier:   T0
    verify: cargo nextest run -p minimald upgrade_completes_record_of_box_from_0_7
  - WHERE a listing is scoped to a project THE SYSTEM SHALL return only the records whose project root, as BOX-001 records it, is that project's.
    tier:   T0
    verify: cargo nextest run -p minimald list_scoped_to_project_reads_project_root

- **BOX-159** WHEN one box record is read THE SYSTEM SHALL return its `box_id`, name, `box_type`, `parent`, project name, project root, entry name, whether the name is written or derived (BOX-228), state with the `reason`, `exit_code` and `signal` BOX-011 defines, its identity as BOX-140 reports it, and, for each live exec in it (BOX-149), the exec id, the argv and the one mode the exec was started in (BOX-149): `tty` for an exec started with a PTY, whether or not a client is attached to it now, `detached` for one started with no PTY and no client, or `attached` for one started on a client's pipes.
  tier:     T0
  verify:   cargo nextest run -p minimald show_returns_record_state_identity_and_live_execs
  - WHEN the record of a box in the `stopped` or `exited` state is read THE SYSTEM SHALL also return the bytes on disk a reap of the box frees, the same figure a prune preview lists for it, and return no figure, never zero, where it cannot measure them.
    tier:   T0
    verify: cargo nextest run -p minimald show_reports_disk_a_reap_frees
    verify: cargo nextest run -p boxes box_dir_disk_counts_what_a_reap_frees


### O2 The Box Spec in minimal.toml

- **BOX-046** THE SYSTEM SHALL read `[sessions.<name>]`, `[tasks.<name>]`, `[agents.<name>]` and `[services.<name>]` as `[boxes.<name>]` with the matching `type`, the last two refused per entry as BOX-063 states.
  tier:     T0
  verify:   cargo nextest run -p mfile type_noun_tables_are_boxes_sugar
  - IF an entry name is not DNS-safe, is not unique across the file, or is `self` THEN THE SYSTEM SHALL fail with exit 3 naming the entry.
    tier:   T0
    verify: cargo nextest run -p mfile entry_name_invalid_exit3_names_entry
  - WHERE a `[boxes.<name>]` entry sets no `type` THE SYSTEM SHALL give it the built-in type `box`: its own root, with no constraints and with BOX-168's default only.
    tier:   T0
    verify: cargo nextest run -p mfile typeless_boxes_entry_resolves_to_box_root

- **BOX-048** THE SYSTEM SHALL merge `[defaults]` into every entry and `[defaults.<type>]` into entries of that type, unioning lists and replacing scalars and tables with the more specific layer's, except `env_vars`, which BOX-180 merges by name, and `network`, which merges by key (gominimal/arch#188): each key below `network`, such as `mode`, `egress`, `ingress`, `bep` or `uses`, comes whole from the most specific layer that sets it, and a layer that sets `mode = "none"` clears the `egress`, `ingress` and `uses` that it inherits.
  tier:     T1
  verify:   cargo nextest run -p mfile defaults_merge_lists_union_scalars_replace
  verify:   cargo nextest run -p mfile network_merges_by_sub_table
  verify:   cargo nextest run -p mfile network_merges_by_sub_table_mode_none_clears_inherited_egress_and_ingress
  verify:   cargo nextest run -p mfile network_merges_by_sub_table_mode_none_with_own_egress_is_refused
  property: For every run of two to four layers, merging unions list values in layer order, merges `env_vars` by name with the more specific layer's value for a name both set, merges `network` by key with the more specific layer's value for a key both set, drops the inherited `egress` and `ingress` below a layer that sets `mode = "none"`, replaces every egress key, `egress` and the flat `egress_*` keys, below a layer that sets one of them, and replaces other scalars and tables with the more specific layer's.

- **BOX-049** THE SYSTEM SHALL accept per-entry keys written flat (`timeout`, `pty_enabled`, and the `[machine]` and `on_oom` keys as the resources spec (gominimal/inbox#698; BRES) defines them) and keep the meaning of `packages`, `attachments`, `env_vars` and `lifecycle_hooks`.
  tier:     T0
  verify:   cargo nextest run -p mfile flat_per_entry_keys_and_legacy_keys_keep_meaning
  - WHERE an entry or a layer sets a flat `name` THE SYSTEM SHALL write it to the expanded spec as `box.name`, the box's written name, as the architecture's example writes it.
    tier:   T0
    verify: cargo nextest run -p mfile flat_name_folds_into_box_name
    verify: cargo nextest run -p minimal flat_name_names_the_box_in_start_and_box_spec
  - IF the expanded spec sets a flat `name` and `box.name` to different values THEN THE SYSTEM SHALL fail with exit 3, naming both keys and the layer that set each.
    tier:   T0
    verify: cargo nextest run -p mfile flat_name_folds_into_box_name

- **BOX-050** WHERE a file carries a top-level `[session]` table THE SYSTEM SHALL read it as `[defaults.session]` for one release and print one hint each time the legacy table is read.
  tier:     T0
  verify:   cargo nextest run -p mfile legacy_session_table_reads_as_defaults_session_with_hint
  - IF a legacy table from BOX-050 or BOX-052, a legacy `[network] mode` spelling from BOX-079, or a flat `[network]` egress key from BOX-157, is present after the release that accepted it THEN THE SYSTEM SHALL fail with exit 3 carrying the hint's change to make, without the hint's sentence that names the release that refuses the old spelling.
    tier:   T0
    verify: cargo nextest run -p mfile legacy_tables_exit3_after_grace_release
    <!-- unwanted; the refusal already says that this release does not read the old spelling, so a sentence about a release that will refuse it reads as redundant and contradictory (Karl, 2026-12-10, on #4203) -->

- **BOX-165** WHERE a project declares no entry whose type, or whose type's built-in root, is `session`, and no entry named `default`, THE SYSTEM SHALL expand an implicit `[sessions.default]` entry from the project's other layers in BOX-064's order, with no entry layer of its own, including for a project with no `minimal.toml`.
  tier:     T0
  verify:   cargo nextest run -p mfile no_session_entry_expands_implicit_default_session
  - WHERE a project declares an entry named `default` whose type's built-in root is not `session` THE SYSTEM SHALL expand no implicit entry.
    tier:   T0
    verify: cargo nextest run -p mfile non_session_default_entry_blocks_implicit_default
  - WHEN a start runs without an entry name, WHERE the project has neither a session entry nor an entry named `default`, and has exactly one entry that a start admits (BOX-160), THE SYSTEM SHALL start that entry in place of the implicit `default` entry.
    tier:   T0
    verify: cargo nextest run -p minimal start_without_entry_picks_the_only_startable_entry
    verify: cargo nextest run -p minimal create_form_preselects_the_only_startable_entry
    <!-- a session entry is one whose type, or whose type's built-in root, is `session`. A start admits an entry by its attributes after BOX-064's layers up to and including the entry. The rule covers a bare `min`, `min session start`, `min box start` and the `min dash` create form. A project whose one shell is an untyped `[boxes.dev]` means that entry when a person types `min`. Two such entries leave the choice open, so the implicit `default` stays the pick, as it does for an entry that only runs a command. The implicit entry is still expanded and still answers to the name `default` -->

- **BOX-229** THE SYSTEM SHALL carry with the expanded spec that the client sends and the daemon stores, as the v0 key `entry` and outside the canonical `box.toml` bytes that BOX-145 pins, the name of the entry the spec comes from: `default` for the implicit default session (BOX-165), the declared name for a session entry, and the task's name for a task.
  tier:     T0
  verify:   cargo nextest run -p mfile expanded_spec_entry_names_its_entry
  <!-- BOX-220 reads it, and BOX-158 and BOX-159 return it as the entry name. `box.toml` has no top-level `entry` key, and `crates/mfile/src/spec.rs` lists `entry` among the v0 keys that gominimal/minimal#2410 removes. Until gominimal/arch#195 settles where `entry` lives, the v0 key is the carrier the daemon reads, and BOX-229 holds on it today. If arch#195 adds `entry` to `box.toml` and the Box Spec block, #2410 keeps it there when it removes the v0 keys; otherwise BOX-229 moves to the carrier arch#195 names. Until then the canonical bytes and BOX-145's golden vectors do not contain it; if arch#195 adds it, the vectors are re-pinned with that change. -->

- **BOX-214** THE SYSTEM SHALL take the project name from `[project] name` where the project's `minimal.toml` declares it, and otherwise from the name of the project root directory, converted as BOX-215 states.
  tier:     T0
  verify:   cargo nextest run -p mfile project_name_declared_else_root_directory

- **BOX-215** WHEN the project name comes from a directory name THE SYSTEM SHALL convert the directory name's bytes by lower-casing each ASCII letter, replacing each run of bytes that are not ASCII letters or digits with one `-`, cutting the result to 63 characters, and trimming `-` from both ends, and SHALL give `box` where nothing is left.
  tier:     T0
  verify:   cargo nextest run -p mfile project_name_from_directory_bytes_is_dns_label
  <!-- T1 candidate: every byte string gives a DNS label. gominimal/arch#187's examples are test cases: `My_App.v2` gives `my-app-v2`, `cafébar` gives `caf-bar`, `проект` gives `box`. -->

- **BOX-216** IF `[project] name` is not a DNS label THEN THE SYSTEM SHALL fail with exit 3 and a message that names `[project] name`, quotes its value and says that a DNS label holds 1 to 63 ASCII letters, digits and `-` with no `-` at either end, and SHALL never convert it.
  tier:     T0
  verify:   cargo nextest run -p mfile invalid_project_name_exit3_not_converted
  <!-- `[project] name` may be `self`: a derived name `self` then takes a number (BOX-212). -->
  - WHEN a creation reaches `minimald` with a project name THE SYSTEM SHALL refuse it with exit 3, in `minimald` and whatever client sent the creation, where the project name is not a DNS label, before it derives any name (BOX-211, BOX-220).
    tier:   T0
    verify: cargo nextest run -p minimald daemon_refuses_project_name_not_dns_label_exit3

- **BOX-224** IF a `minimal.toml` carries a top-level `[session.<name>]`, `[task.<name>]`, `[agent.<name>]`, `[service.<name>]` or `[box.<name>]` table, other than a sub-table of BOX-050's legacy `[session]` table whose name is a Box Spec key, THEN THE SYSTEM SHALL fail with exit 3 and a message that names the table and the plural table, such as `[sessions.<name>]`, that declares an entry.
  tier:     T0
  verify:   cargo nextest run -p mfile singular_entry_table_exit3_names_plural

- **BOX-051** WHERE a file sets `state_key` under top-level `[defaults]` THE SYSTEM SHALL give that key to every entry, of every type, as a value of BOX-064's `[defaults]` layer, without a hint.
  <!-- `[defaults]` is the project-wide key that `min init` writes, so every box of a new project shares one `/state`. A later layer of BOX-064 that sets `state_key`, such as `[defaults.task]` or the entry, gives the box its own key instead -->
  tier:     T0
  verify:   cargo nextest run -p mfile defaults_state_key_reaches_every_entry_with_no_hint
  - WHEN `min` creates a box from a session entry, a task or a `[boxes]` entry of a project whose `[defaults]` sets `state_key`, and no later layer of BOX-064 sets one, THE SYSTEM SHALL store that key on the box's spec as `execution.state_key`.
    tier:   T0
    verify: cargo nextest run -p minimal state_key_is_stamped_on_its_spec

- **BOX-052** WHERE a file carries a top-level `[params]` parameter schema THE SYSTEM SHALL read it as `[args]` for one release, print one hint, and leave per-task `args` keys unchanged.
  tier:     T0
  verify:   cargo nextest run -p mfile legacy_params_reads_as_args_with_hint

- **BOX-054** IF a `[tasks.*]` entry sets `interactive = true` THEN THE SYSTEM SHALL fail with exit 3 naming a `[sessions.*]` entry as the fix.
  tier:     T0
  verify:   cargo nextest run -p mfile interactive_task_exit3_names_session

- **BOX-059** THE SYSTEM SHALL resolve a `[box_types.<name>]` with `extends`, `defaults` and `constraints` transitively to a built-in root.
  tier:     T1
  verify:   cargo nextest run -p mfile box_type_resolves_to_builtin_root
  property: For every type graph whose chains terminate at a built-in, resolution yields that built-in as the root.
  - IF a project type lacks `extends`, forms a cycle, or redefines a built-in name THEN THE SYSTEM SHALL fail with exit 3 naming the type, and for a redefinition both definitions.
    tier:   T1
    verify: cargo nextest run -p mfile box_type_missing_extends_cycle_or_redefinition_exit3
    property: For every type graph with a missing extends, a cycle, or a built-in name redefinition, resolution fails naming the type, and for a redefinition both definitions.
    <!-- `box` (BOX-046) is a built-in name, so a `[box_types.box]` is a redefinition. -->
  - IF the project's `minimal.toml` declares `[box_types.box]` THEN THE SYSTEM SHALL refuse to load the file with exit 3. The refusal SHALL say that `box` is a reserved name, and tell the person to rename the table. It SHALL also tell the person to set `type` to the new name in each entry that has `type = "box"`. It SHALL tell the person to set `extends` to the new name in each project type that has `extends = "box"`.
    tier:   T0
    verify: cargo nextest run -p mfile reserved_box_type_name_refused_at_load
    verify: cargo nextest run -p mfile box_type_missing_extends_cycle_or_redefinition_exit3
    <!-- unwanted; a project that declared its own `box` type before `box` became the type of an untyped entry would otherwise have each `type = "box"` entry read silently as the built-in type. Refusing at load names the table before any entry changes meaning. The reader refuses other built-in names per entry, because no earlier release accepted them -->
  - WHERE `minimal.toml` declares `[defaults.box]` THE SYSTEM SHALL read it as the Box Spec's `[box]` table in the defaults of every entry, not as defaults of the type `box`.
    tier:   T0
    verify: cargo nextest run -p mfile defaults_box_is_the_box_table_for_every_entry

- **BOX-061** IF the expanded spec, checked as the final step of expansion after BOX-064's command-line override layer, carries a value that its type constrains to a different value THEN THE SYSTEM SHALL fail with exit 3 naming the type, the key and the layer that set the value.
  tier:     T1
  verify:   cargo nextest run -p mfile expanded_spec_violating_constraint_exit3_names_type_and_layer
  property: For every type, set of layers and set of command-line overrides, an expanded spec carrying a value outside the type's constraint set is rejected whichever layer set it, and an expanded spec inside every constraint is accepted.

- **BOX-156** IF a project type's constraint admits a value that the constraint its parent type declares on the same key excludes THEN THE SYSTEM SHALL fail with exit 3 naming the type, the key and the parent.
  tier:     T1
  verify:   cargo nextest run -p mfile derived_type_loosening_constraint_exit3_names_type_key_parent
  property: For every type chain, resolution fails iff some derived type's constraint on a key admits a value its parent's resolved constraint on that key excludes, so every resolved constraint is a subset of its parent's.

- **BOX-160** IF the expanded spec the daemon receives at creation carries a value that the constraints of its type's built-in root (the projection's `type.root`, BOX-071) exclude THEN THE SYSTEM SHALL refuse the creation with exit 3 naming the type, its root and the key, whatever client sent the spec, whatever expander version it reports (BOX-074), and whether or not the client's check (BOX-061) ran, enforced by `minimald` at admission, on the host side of TB2 (inside the guest on `local-minvmd0`, on the developer's machine on `local0`).
  tier:     T0
  verify:   cargo nextest run -p minimald admission_refuses_spec_breaching_builtin_root_constraint_exit3
  - IF an entry whose built-in root is `session` expands with `pty_enabled` or `io.pty_enabled` set to `false`, or an entry whose built-in root is `task` expands with either set to `true`, THEN THE SYSTEM SHALL refuse the expansion with exit 3, naming the key as the layer wrote it, the layer that set it and the root, in `min box spec` as in every start (gominimal/minimal#4044).
    tier:   T0
    verify: cargo nextest run -p mfile pty_enabled_against_built_in_root_exit3
    verify: cargo nextest run -p minimal pty_enabled_against_built_in_root_refused_by_start_and_box_spec
  - IF an entry's expanded attributes do not fit the verb that creates it, a start's entry without `pty_enabled = true`, or a run's entry setting `pty_enabled = true`, no run command, or `lifetime = "until_stopped"`, THEN THE SYSTEM SHALL refuse it with exit 2 before creating anything, naming the attribute and the layer that set it. A start's entry that sets a run command and `pty_enabled = true` fits the start (BOX-245). `min box spec` SHALL NOT apply this check: it renders the spec of the verb the entry's run command selects, a run where the entry sets one, else a start, whether or not that verb would admit the entry.
    tier:   T0
    verify: cargo nextest run -p minimal start_refuses_entry_with_run_command_exit2_hints_box_run
    verify: cargo nextest run -p minimal start_refuses_entry_without_terminal_exit2
    verify: cargo nextest run -p minimal bare_min_starts_a_picked_session_entry_with_a_run_command
    verify: cargo nextest run -p mfile create_verb_mismatch_order
    verify: cargo nextest run -p minimal run_refuses_entry_without_run_command_exit2
    verify: cargo nextest run -p minimal run_refuses_until_stopped_entry_exit2
    verify: cargo nextest run -p minimal box_spec_renders_an_entry_its_verb_would_refuse
    <!-- Karl, 2026-12-09 (#4175): a spec shows what a box would be, so it never refuses with a verb's admission; an unshipped type still gets BOX-063's refusal, as from min box start -->
    verify: cargo nextest run -p minimal dashboard_create_refuses_an_entry_with_a_run_command

- **BOX-062** THE SYSTEM SHALL never let a type constraint add a package, a port, or an egress entry.
  tier:     T1
  verify:   cargo nextest run -p mfile constraint_never_adds_package_port_or_egress
  property: For every type constraint and expanded spec, the constrained spec's package, port and egress lists are subsets of the unconstrained spec's.

- **BOX-063** THE SYSTEM SHALL expand and validate entries whose type, or whose type's built-in root, is `session`, `task` or `box`.
  tier:     T0
  verify:   cargo nextest run -p mfile session_and_task_entries_expand_and_validate
  - IF an entry being expanded or created has a type, or a type's built-in root, of `agent`, `service`, `build` or `container-build`, or comes from an `[agents.<name>]` or `[services.<name>]` table, THEN THE SYSTEM SHALL refuse that entry with exit 3 naming the type, and leave the file's other entries usable. The refusal says that a box of that type is not supported yet, for every type but `build`. The `build` refusal says that `min` makes build boxes itself.
    tier:   T0
    verify: cargo nextest run -p mfile other_builtin_type_entry_refused_exit3_other_entries_usable
  - IF the expanded spec the daemon receives at creation names a type whose built-in root is not `session`, `task` or `box` THEN THE SYSTEM SHALL refuse the creation with exit 3, naming the type and its root, and file no record, whatever client sent the spec.
    tier:   T0
    verify: cargo nextest run -p minimald create_refuses_a_spec_built_on_an_unsupported_root

- **BOX-209** WHEN a package is built for a box THE SYSTEM SHALL derive the Box Spec of a box of the `build` type from the Package Build Spec: its type `build`, its parent the requesting box, no PTY, `lifetime = "until_complete"`, `exec_enabled = false`, `loadout_mode = "sealed"`, no hooks, its packages the build's declared dependencies, and its egress as NET-167, NET-168 or NET-169 gives it.
  tier:     T0
  verify:   cargo nextest run -p boxes build_box_spec_derives_from_the_build_spec
  <!-- event-driven; architecture line 45 ("a hermetic box derived from a Package Build Spec ... Expanded by `min` rather than written by hand") and line 99 ("mechanically transformable"); the derivation is pure; the build box's record lives in the daemon's memory while it runs, and it leaves `min box list` when the build ends: a build box has no resume, no attach and no exec, and its log is the build's own (BOX-210). A box's CPU and memory limits do not cover its package builds, which run in build boxes of their own -->
  - IF a person names a running build box as the target of `min box exec`, an attach, a stop or a resume THEN THE SYSTEM SHALL find no box of that name.
    tier:   T0
    verify: cargo nextest run -p minimal build_box_is_no_target_of_a_box_verb
    <!-- unwanted; architecture: the hermetic `build` type constrains `exec_enabled` to `false`. A build box has no record and no id, so no box verb resolves it and no key needs to refuse it. A later box with a record refuses with exit 5, as the architecture says. -->
  - IF a hand-written entry has type `build`, or a type whose built-in root is `build`, THEN THE SYSTEM SHALL refuse it as BOX-063 states.
    tier:   T0
    verify: cargo nextest run -p mfile other_builtin_type_entry_refused_exit3_other_entries_usable
    <!-- unwanted; the architecture's "rather than written by hand": a hand-written entry names no package to derive from, so `min` derives every build box (this requirement) and expands no `build` entry. -->

- **BOX-210** WHILE a box of the `build` type runs THE SYSTEM SHALL list it in `min box list` with its type, its parent and its package, and SHALL not keep its record once the build ends.
  tier:     T0
  verify:   cargo nextest run -p minimal build_box_listed_while_it_runs
  <!-- state-driven; the listing is NET-171's surface too -->

- **BOX-064** THE SYSTEM SHALL expand an entry in the order `[upstream]`, type defaults, `[defaults]`, `[defaults.<type>]`, entry, selected loadouts, then command-line overrides where BCLI provides them, then the client configuration's `trusted_cas`, unioning lists in that order and replacing scalars and tables wholesale, except `env_vars`, which BOX-180 merges by name and except that the command-line override layer merges as the sub-bullets below state. `trusted_cas` is one of the unioned lists: before the union, THE SYSTEM SHALL read each layer's `keychain`, `file` and `pem` items into one `pem` item per certificate, in that certificate's canonical PEM form, and union them by value. It SHALL fail the expansion with exit 3, naming the item and its layer, where an item names other than exactly one of those sources as a string, where a source holds anything but certificates, where a certificate is not a CA's or is outside its validity, where a type's defaults or the command-line override layer sets `trusted_cas`, and where any layer sets `infrastructure_cas`.
  <!-- the trusted CAs (gominimal/inbox#1300). The client configuration's list (`config.toml`, user and organization) joins every box whatever its `loadout_mode`; a loadout's list joins at the selected-loadouts layer under BOX-167. A relative `file` path starts at the directory of the file that names it, and in a project layer the resolved path stays inside the project. `infrastructure_cas` is the provider's to add (BEP-011; spec 31) -->
  tier:     T1
  verify:   cargo nextest run -p mfile expansion_order_and_merge_rules
  property: For every set of layers, expansion equals the fold of the merge rule over the layers before the command-line overrides in the stated order, followed by the command-line override rules below.
  - WHERE the command-line override layer sets one or more `[network]` keys THE SYSTEM SHALL apply every one of those overrides, each to the key it names in the expanded `[network]` table, adding an override's values to a list key other than `egress.allow_protocols`, which the next sub-bullet replaces, and replacing a scalar key's value, and leave each `[network]` key that no override names with the value the earlier layers set.
    tier:   T0
    verify: cargo nextest run -p mfile command_line_network_override_changes_only_its_key
  - WHERE the command-line override layer sets `egress.allow_protocols` THE SYSTEM SHALL replace that list with the override's values.
    tier:   T0
    verify: cargo nextest run -p mfile command_line_allow_protocols_override_replaces_list
  - WHERE the command-line override layer denies all egress THE SYSTEM SHALL empty every allow list of the expanded spec's `egress` section, `egress.allow_dns_hosts`, `egress.allow_subnets` and `egress.allow_protocols`, and leave each present (NET-140), before it applies the layer's other overrides, so an `egress.allow_protocols`, `egress.deny_subnets` or `network.mode` override of the same layer then sets its key as the sub-bullets above state.
    tier:   T0
    verify: cargo nextest run -p mfile command_line_deny_all_egress_empties_allow_lists_then_applies_the_rest
  - IF the command-line override layer both denies all egress and has a separate override of `egress.allow_dns_hosts` or `egress.allow_subnets` THEN THE SYSTEM SHALL refuse the expansion with exit 2, naming both overrides and telling the person to drop one of them.
    tier:   T0
    verify: cargo nextest run -p mfile command_line_deny_all_egress_with_allow_list_override_exit2
  - WHERE the command-line override layer turns hooks off THE SYSTEM SHALL empty the expanded spec's composed `lifecycle_hooks`.
    tier:   T0
    verify: cargo nextest run -p mfile command_line_no_hooks_empties_lifecycle_hooks

- **BOX-180** THE SYSTEM SHALL merge the `env_vars` of BOX-064's layers by variable name, so that each name keeps the value of the most specific layer up to and including the entry that sets it, and each selected loadout adds the names it sets.
  tier:   T0
  verify: cargo nextest run -p mfile env_vars_merge_by_name_across_layers
  <!-- decided 2026-11-09: a wholesale replace would let a loadout's `env_vars`, such as the built-in default loadout's, erase an open entry's own; a loadout that sets a name to the same value adds nothing (docs/reference/loadouts.md, "Composition, conflicts, and policy") -->

- **BOX-183** IF a loadout that BOX-167 applies sets a variable name to a resolved value other than the one that the layers up to and including the entry, or another loadout that BOX-167 applies, resolve it to THEN THE SYSTEM SHALL fail the expansion with exit 3, so that the creation and `min box spec <entry>` both refuse it. The error SHALL name the variable and both sources, and name the remedy of adding the variable to the `ignore` list of the user policy.
  tier:   T0
  verify: cargo nextest run -p mfile conflicting_loadout_var_refused_exit3
  <!-- decided 2026-11-09: keeps the documented rule, with no override precedence between loadouts and the project (docs/reference/loadouts.md); a different value is a hard conflict, not a silent override; a sealed box applies no loadout (BOX-166), so it has no conflict to check; the check compares resolved values, so a literal and an `inherit` that resolve to one value are one variable, and a loadout's `inherit` that finds no value on the host is dropped with a warning, so it contributes nothing to compare (docs/reference/loadouts.md) -->

<!-- BOX-184 retired 2026-11-19 (owner ruling 2026-11-16, gominimal/arch#177, gominimal/minimal#3469): one `env_vars` table cannot set a key twice, so one layer cannot set a variable name twice. The ID is not reused. -->

- **BOX-205** THE SYSTEM SHALL read the environment variables of each BOX-064 layer that `minimal.toml` or a loadout file supplies from one table named `env_vars`.
  tier:   T0
  verify: cargo nextest run -p mfile env_vars_read_from_every_layer
  <!-- owner ruling 2026-11-16 (gominimal/arch#177): one table under one name at every layer, the task entry's included, replacing `vars`, `vars_lenient` and the task-only `env_vars` -->

- **BOX-206** WHERE a layer that a `minimal.toml` table or a loadout file supplies sets `vars`, a table of variables by name, or `vars_lenient`, a list of `{ name, value }` entries, as one of its own keys, not as a variable name inside its `env_vars`, THE SYSTEM SHALL read each of its variables as a variable of that layer's `env_vars` for one release, and print one hint each time it reads the key, which names the file, the table that sets the key, and the change to make.
  tier:   T0
  verify: cargo nextest run -p mfile legacy_project_var_keys_read_as_env_vars_with_hint
  <!-- owner ruling 2026-12-03, gominimal/minimal#3971: for 0.8 this partly supersedes the 2026-11-16 ruling (gominimal/arch#177) that no compatibility shim reads the old keys. 0.8 reads them with a hint, as BOX-050 reads a legacy table, and 0.9 refuses them. A loadout file's hint names the loadout file's path. A `vars_lenient` name that is not POSIX-shaped is still refused, by BOX-207: in 0.7 `vars_lenient` existed to admit such names, and no 0.8 key keeps them. Karl ruled on 2026-12-03 (gominimal/minimal#3971) to read every entry and let BOX-207 refuse a non-POSIX name, over refusing `vars_lenient` as a whole, so every POSIX-named entry keeps working. -->
  - WHERE a loadout that BOX-167 applies, from `--loadout` or from `default_loadouts`, sets `vars` or `vars_lenient` at its top level THE SYSTEM SHALL read it as BOX-206 states, so that the box takes its variables, and SHALL print the hint where it prints the hints of BOX-050.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_0_7_vars_read_as_env_vars_with_hint
  - IF one layer sets one variable name to two different values across its `env_vars`, `vars` and `vars_lenient` THEN THE SYSTEM SHALL fail with exit 3, and the error SHALL name the file, the table and the variable.
    tier:   T0
    verify: cargo nextest run -p mfile legacy_loadout_var_keys_read_as_env_vars_with_hint
  - IF a layer sets `vars` or `vars_lenient` after the release that accepted it THEN THE SYSTEM SHALL fail with exit 3 carrying the hint's change to make, as BOX-050's refusal does.
    tier:   T0
    verify: cargo nextest run -p mfile legacy_loadout_var_keys_exit3_after_grace_release

- **BOX-207** IF an `env_vars` table sets a variable whose name is empty, holds a character other than an ASCII letter, a digit or `_`, or starts with a digit, THEN THE SYSTEM SHALL fail the expansion with exit 3, so that the creation and `min box spec <entry>` both refuse it. The error SHALL name the variable and the file, and say which characters a name can hold.
  tier:   T0
  verify: cargo nextest run -p mfile non_posix_env_var_name_refused_exit3
  <!-- decided 2026-11-19: `[[vars_lenient]]` was the opt-in for other names and no shipped loadout or example uses it; a per-variable opt-in can be added later without breaking a project, while accepting every name now could not be narrowed later -->

- **BOX-230** THE SYSTEM SHALL store, for each `env_vars` name, the value that survives BOX-180's merge across the layers, a loadout's included, in the expanded spec as written, and SHALL treat it as a value that is not secret, since only a `[secrets]` entry carries a secret (BOX-080).
  tier:     T0
  verify:   cargo nextest run -p mfile loadout_env_var_literal_stored_as_written
  <!-- Karl's decision of 2026-11-24 (gominimal/minimal#3210): a literal is not a secret by definition. The record stores it. What `min box spec` shows of it is spec 28's (BCLI-077 withholds a loadout's values until gominimal/minimal#3255); this requirement does not change that. -->

- **BOX-231** WHEN an entry is expanded and BOX-180's merge keeps a variable in the expanded spec whose name contains, without regard to case, `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY`, `APIKEY`, `PRIVATE_KEY` or `CREDENTIAL` THE SYSTEM SHALL report a warning beside the spec that names the variable and the layer whose value survives BOX-180's merge, and the file of that layer, says that its value is stored in the box record as written, and says that a `[secrets]` entry keeps a secret out of the record, and SHALL continue the expansion.
  tier:     T0
  verify:   cargo nextest run -p mfile credential_like_env_var_name_warns
  <!-- The warning prints in `min box spec` only, so nothing prints before an interactive shell (AGENTS.md; Karl, 2026-11-24). BCLI-084 prints it (spec 28, gominimal/minimal#3760). -->

- **BOX-166** WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `sealed` THE SYSTEM SHALL apply no loadout at BOX-064's selected-loadouts layer.
  tier:     T0
  verify:   cargo nextest run -p mfile sealed_spec_applies_no_loadout
  <!-- architecture expansion order step 6, "selected loadouts (subject to loadout_mode)"; optional-feature on the setting; the gate reads the mode before the loadouts layer, so a loadout cannot open the gate that admits it; a loadout a flag names fails under BOX-173 before this layer; gominimal/minimal#3068 -->

- **BOX-167** WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `open` THE SYSTEM SHALL apply each selected loadout's packages, config-file attachments, `env_vars`, lifecycle hooks and `trusted_cas` at BOX-064's selected-loadouts layer, with its config-file attachments read under the client's `[loadout-file-rules]`.
  tier:     T0
  verify:   cargo nextest run -p mfile open_spec_applies_whole_loadout

- **BOX-239** THE SYSTEM SHALL accept in a loadout file a `[network]` table that holds `uses` and the two lists `egress.allow_dns_hosts` and `egress.allow_subnets`, and no other key.
  tier:     T0
  verify:   cargo nextest run -p mfile loadout_network_table_holds_uses_and_two_egress_lists
  <!-- ubiquitous; gominimal/inbox#1327, gominimal/arch#209 (Grants from a loadout, Egress from a loadout). The rulings of 2026-12-02 bring the hosts that a loadout's tool reaches with the tool. A loadout writes no `mode`, no `ingress`, no `bep` key, no `allow_protocols` and no `deny_subnets`, because a restriction is a limit that a project, a type or policy states -->
  - IF a loadout's `[network]` table holds another key THEN THE SYSTEM SHALL refuse the expansion with exit 3 and name the loadout and the key.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_network_other_key_refused_exit3
  - IF a loadout names a service that the library does not hold THEN THE SYSTEM SHALL refuse the expansion with exit 3 and name the loadout and the names the library holds.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_unknown_service_refused_exit3

- **BOX-240** WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `open` THE SYSTEM SHALL add the hosts and subnets that a selected loadout's `[network]` table gives to the box's egress at BOX-064's selected-loadouts layer, after the keys of every earlier layer and before the command-line overrides, and add to what the layers gave and replace none of it.
  tier:     T0
  verify:   cargo nextest run -p mfile open_loadout_network_joins_egress_after_last_layer
  <!-- optional-feature; the lists are no key of a layer, so BOX-064's rule for a key of `network` does not apply to them. An item joins its list unless the egress already admits it. A name is admitted by the test of BEP-102. A subnet is admitted where the egress admits every address or `allow_subnets` covers it. A project's `deny_subnets` holds against a subnet that a loadout allows -->
  - WHERE the `loadout_mode` is `sealed` or `upstream-only`, THE SYSTEM SHALL ignore the `[network]` table of every selected loadout.
    tier:   T0
    verify: cargo nextest run -p mfile non_open_loadout_mode_ignores_loadout_network
    <!-- optional-feature; the mode is the one lever a project file has over a loadout's network. BOX-166 covers `sealed`. `upstream-only` allows packages from the upstream registry and no more -->
  - THE SYSTEM SHALL give an item that a loadout adds the protocols that the box allows, and never widen `allow_protocols`.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_egress_item_never_widens_allow_protocols
    <!-- ubiquitous; where no layer sets the list, the box allows TCP and UDP. A tool that needs UDP in a box held to `tcp` waits on the project -->
  - THE SYSTEM SHALL leave out the lists of a loadout where the mode is `none` or the command line gives `--deny-all-egress`, and SHALL leave out only the hostnames of the lists where the box can declare no name rule, and still add the subnets.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_egress_lists_left_out_in_none_deny_all_and_names_only_without_name_rules
    <!-- optional-feature; the lists give reach with no credential. The reasons of BOX-241 that concern a grant, a layer that delivers the variable name and a host that cannot carry the grant, do not apply to them -->
  - THE SYSTEM SHALL join to the egress only the hosts and subnets of a loadout's `[network]` table that the user policy allows, and leave out an item that the policy ignores.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_egress_joins_only_what_user_policy_allows
    <!-- ubiquitous; spec 32 (UPOL-202, UPOL-204). The gate decides each item, and the verdict marks an ignored item, so the daemon leaves it out of the egress it applies (spec 32, UPOL-216). A command-line flag is the user's own act and makes no request -->

- **BOX-241** WHERE a selected loadout names a service, THE SYSTEM SHALL resolve the service as the box's own `uses` resolves it (BEP-102 and BEP-103), and leave the service out whole, with its hosts and its grant, where the box cannot take it.
  tier:     T0
  verify:   cargo nextest run -p mfile loadout_service_resolves_like_box_uses_or_is_left_out
  <!-- optional-feature; gominimal/arch#209. One rule separates what happens where a service does not fit. What the box cannot take is left out with a notice, and that refuses no creation. What the box could take and lacks leave for is refused, as for the box's own `uses`. The sub-bullets are the reasons to leave it out. The notice names the reason and the fix -->
  - THE SYSTEM SHALL leave the service out where a layer below the loadouts delivers the variable name of its grant, as a plain value, a `client_env` entry, or a declared or derived sealed grant, and say which layer.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_grant_yields_to_layer_that_delivers_the_name
    <!-- optional-feature; gominimal/inbox#1327 and the ruling of 2026-12-02. The ticket made a project's plain value of the name an exit 3. The project's value reaches the box whether or not a loadout offers the name, so a refusal protects nothing, and it stops a default loadout in every project that passes such a variable -->
  - THE SYSTEM SHALL leave the service out where the mode is `none` or the command line gives `--deny-all-egress`.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_service_left_out_in_none_or_deny_all_egress
  - THE SYSTEM SHALL leave the service out where it would add a name to a box that can declare no name rule.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_service_left_out_for_box_without_name_rules
  - THE SYSTEM SHALL leave the service out where the host cannot carry the grant: no proxy serves the box, a store reference needs a native store that the host lacks, or the steering is `dns` or `both` on a host with no box DNS resolver.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_service_left_out_where_host_cannot_carry_grant
    <!-- optional-feature; for the last case the fix is `steering = "proxy_env"` in a project layer -->
  - WHERE two selected loadouts name one service, THE SYSTEM SHALL give one host set and one grant.
    tier:   T0
    verify: cargo nextest run -p mfile two_loadouts_naming_one_service_give_one_grant
  - THE SYSTEM SHALL add each host of a service that a project or a loadout names, and that the egress does not already admit, whatever the user policy decides about the host. Where the policy ignores one host, the host stays in the expanded spec with an Ignored verdict, the daemon leaves it out, and the service's other hosts and its grant stay unless their own decisions leave them out.
    tier:   T0
    verify: cargo nextest run -p minimal service_host_added_only_where_user_policy_allows
    <!-- ubiquitous; spec 32 (UPOL-203, UPOL-205). The grant has its own request, and BEP-105 to BEP-108 decide it -->

- **BOX-242** THE SYSTEM SHALL treat `uses` as a key of `network`, as BOX-048 states, and let a layer that sets `uses = []` drop the services it inherits.
  tier:     T0
  verify:   cargo nextest run -p mfile uses_merges_as_a_whole_network_key
  <!-- ubiquitous; gominimal/arch#209 (Named services). BOX-048 merges `network` by key, and `uses` is one more key. BOX-048 also clears `uses` where a layer sets `mode = "none"`, so a `uses` that an earlier layer set never refuses a `none` entry. A layer that sets `uses` replaces the earlier list, and a layer that does not set it keeps it, as every key of `network` does. An entry that sets only `egress` keeps the services that an earlier layer named, so the creation output and `min box spec` name each host and grant that an inherited `uses` added. `[secrets]` is replaced whole by a later layer while `uses` is kept, so an entry that sets its own `[secrets]` drops a narrowed grant of `[defaults]`, and an inherited `uses = ["github"]` then derives the un-narrowed grant. The creation says so, and the approval asks again, because the wider scope is a different credential -->

- **BOX-243** IF the merged result holds a variable name in both `[env_vars]` and `[secrets]`, or the layers ask for it as a plain value and as a sealed grant, THEN THE SYSTEM SHALL refuse the expansion with exit 3 and name both. This requirement SHALL NOT refuse a grant that a selected loadout's service derives, because BOX-241 leaves that grant out in favour of the value of a layer.
  tier:     T0
  verify:   cargo nextest run -p mfile one_name_two_deliveries_refused_exit3
  <!-- unwanted; gominimal/arch#209 (One name, one delivery). A plain value is an `[env_vars]` variable or a `client_env` entry. A sealed grant is a `broker` or `store` entry, declared or derived. A plaintext value must never stand silently where a sealed one was meant. Today `min` expands a spec that names one variable in `[env_vars]` and in a `client_env` entry, and nothing checks it, so this refusal is new for a configuration that expands today. The author can ask for a warning in the first release and the refusal after it -->
  - IF a variable of a selected loadout has the name of a grant of a layer or of any loadout THEN THE SYSTEM SHALL refuse the expansion with exit 3 before it leaves any loadout grant out.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_variable_named_like_grant_refused_exit3
    <!-- unwanted; a grant that BOX-241 would leave out still holds its name against a loadout's variable -->
  - IF the expanded spec declares a credentialed upstream, and a run's declared `env_vars` name a variable that the box sets for its proxy or its git credential helper, THEN THE SYSTEM SHALL refuse the run with exit 3, name the variable, and create nothing.
    tier:   T0
    verify: cargo nextest run -p minimal task_run_refuses_a_variable_its_credentialed_box_keeps
    verify: cargo nextest run -p minimal task_run_refuses_a_variable_named_like_its_secret
    verify: cargo nextest run -p minimal a_box_with_no_credentialed_upstream_keeps_a_task_proxy_variable
    verify: cargo nextest run -p minimal a_dns_steered_box_keeps_a_task_proxy_variable
    verify: cargo nextest run -p minimal a_box_steered_at_the_proxy_refuses_a_task_proxy_variable
    <!-- unwanted; the run's command is the box's first process, so it starts with the box's proxy and git variables, and a run variable of the same name would replace them in silence. One list of these names serves the client's refusal and the box host's environment. A box with a credentialed upstream sets the git helper pairs, and sets the proxy variables only where its steering is `proxy_env` or `both`, or it sets `proxy_env`, and the upstream is in effect. A box with no credentialed upstream sets none of them, so a run may set them -->
  - WHERE two sealed grants of one name come from the layers, THE SYSTEM SHALL keep the declared grant, leave out the derived one and say so.
    tier:   T0
    verify: cargo nextest run -p mfile declared_sealed_grant_beats_derived_one

- **BOX-244** THE SYSTEM SHALL give the grant checks, the mint and the Box Spec that `min box spec` renders one expansion that includes the selected loadouts.
  tier:     T0
  verify:   cargo nextest run -p mfile grant_checks_mint_and_render_read_one_expansion
  <!-- ubiquitous; gominimal/inbox#1327. Three readers of two expansions would let the render show a grant that the mint does not issue, or the reverse -->

- **BOX-245** THE SYSTEM SHALL start a box's first process from the run command its stored spec names, or from the login shell when the spec names none, through one launch path for every box, so that the process gets the box's environment, trust store, sealed values and egress steering. A run's own variables SHALL NOT replace a variable the box sets for its network or its credentials, and no launch decision SHALL read the Box Type's name or root.
  tier:     none
  verify:   none, the launch path is shared by construction and BOX-243's run sub-requirement pins the variables
  <!-- ubiquitous; a task box is a box, not a box nested in another, so its command gets what the box holds: on a VM-backed host with `host_ip` egress, the sealed token, the proxy root certificate and the steering. A native host has no proxy, so it delivers none of them -->
  - WHEN a start creates a box from an entry whose own table sets an action key (`exec`, `bash` or `echo`) and whose expanded `pty_enabled` is `true` THE SYSTEM SHALL store the action's argv, resolved as a run resolves a task's with no arguments, as the spec's `execution.exec` with `io.pty_enabled = true`, and SHALL start that argv on the box's terminal as the box's first process in place of the login shell. The box SHALL keep the settings of a box with a terminal: its `env_vars`, `attachments` and `network.bep` from every layer, and its lifecycle hooks.
    tier:   T0
    verify: cargo nextest run -p mfile from_entry_puts_a_run_command_on_a_terminal_only_when_asked
    verify: cargo nextest run -p minimal dashboard_create_starts_an_entry_with_a_run_command_on_its_terminal
    verify: cargo nextest run -p minimald a_launch_runs_a_command_on_the_terminal_when_the_spec_has_one
    <!-- event-driven; the architecture's Box Spec example sets `[execution] exec = "bash --noprofile -l"` (architecture.md, the `[execution]` table), and its type table constrains only `pty_enabled` for `session`, so `exec` is an ordinary key of a session. `SHELL` does not choose a custom shell: the box host starts only the shells it knows. The command runs where the shell would have run, so it keeps the `TERM` it started with across a later attach: the per-attach refresh of `TERM` is a shell rc hook. Interim, as BoxSpec's builder is (#2410): the terminal is read from the entry's expanded attributes. -->
  - WHILE a box that runs a command on its terminal holds the shell its activate hooks ran in THE SYSTEM SHALL replace that shell with the box's command at the first attach or exec, so the command starts only after the activate hooks end and never as the shell. IF the box holds a host-side row (NET-138) that the VM host daemon does not confirm stands THEN THE SYSTEM SHALL refuse the attach or the exec, start nothing and keep the box's state. The refusal SHALL say that the box has its own network address, that the box's command must replace the shell that ran the activate hooks, and that the box's host did not confirm the box keeps the address when that shell ends, as a task run's refusal of the same case says.
    tier:   T0
    verify: cargo nextest run -p minimald an_attach_replaces_the_hook_shell_of_a_box_that_runs_a_command_on_its_terminal
    verify: cargo nextest run -p minimald a_plain_exec_replaces_the_hook_shell_of_a_box_that_runs_a_command_on_its_terminal
    verify: cargo nextest run -p minimald an_attach_behind_a_hook_shell_rejoins_a_standing_row
    verify: cargo nextest run -p minimald an_exec_behind_a_hook_shell_rejoins_a_standing_row
    verify: cargo nextest run -p minimald an_attach_behind_a_hook_shell_is_refused_when_the_row_is_not_confirmed
    verify: cargo nextest run -p minimald an_exec_behind_a_hook_shell_is_refused_when_the_row_is_not_confirmed
    verify: cargo nextest run -p minimald attach_refusal_of_a_command_behind_a_hook_shell_has_no_spawn_prefix
    verify: cargo nextest run -p minimald an_exec_refused_behind_a_hook_shell_has_no_spawn_prefix
    <!-- state-driven; a shell held at the start gate for the hooks would otherwise start at the attach that releases it, and the command would never run. A task run already replaces that shell with its entrypoint, rejoining a standing row (#3077); this is the same replacement for a command on a terminal -->
  - WHEN an attach starts the command a box runs on its terminal THE SYSTEM SHALL start the command only once that attach's terminal is connected to the box, and SHALL relay to the attached client everything the command writes to the terminal before it exits, also when it exits at once, unless the client is still behind when the host's wait at the reap ends (2 seconds) and is dropped.
    tier:   T0
    verify: cargo nextest run -p minimald an_attach_releases_the_command_it_launched_once
    verify: cargo nextest run -p minimald an_attach_with_no_binding_releases_no_command
    verify: cargo nextest run -p minimald a_terminal_program_released_after_the_attach_reaches_the_client
    <!-- event-driven; the program's gate otherwise opens when the box is wired onto the switch (#4184), before the attach's terminal is connected, and the host loop's reap otherwise ends the loop with the program's output unread on the terminal: a program that prints and exits at once showed nothing to the attach that started it. A start by an exec has no terminal to wait for, so its gate opens as before and its output goes to the box's log -->
  - WHEN the box host reaps a process that runs on a terminal THE SYSTEM SHALL first read what the terminal still holds into the box's output log and to the attached client, before it tells the client the process ended.
    tier:   T0
    verify: cargo nextest run -p minimald a_terminal_program_that_exits_before_the_loop_reads_keeps_its_output
  - WHEN the box host reaps a process that runs on a terminal while a client is attached THE SYSTEM SHALL hand the client what the terminal held and then the end of the process, in that order, waiting for a client that is behind for up to the host's probe bound (2 seconds) before it drops that client.
    tier:   T0
    verify: cargo nextest run -p minimald a_reap_hands_a_full_binding_every_byte_then_the_end
    <!-- event-driven; the client's mailbox holds four messages, and a send that did not wait dropped a client with earlier output still queued, and with it the tail and the end of a program that printed more than the free slots hold. At the reap the process is gone, so the host loop has nothing else to serve while it waits -->
  - WHEN the command a box runs on its terminal exits THE SYSTEM SHALL end the box as it ends a box whose login shell exits (BOX-038), recording the command's exit code. No task run SHALL relay such a box, and no launch of it SHALL mount a task's `attachments` table.
    tier:   T0
    verify: cargo nextest run -p minimald a_command_on_a_terminal_is_no_task_entrypoint
  - WHEN the box host launches the command a box runs on its terminal THE SYSTEM SHALL start it without the default `PS1` and the banner's `PROMPT_COMMAND` that the box host gives the login shell, and with every other variable the login shell gets, a `PS1` or `PROMPT_COMMAND` that `env_vars` set included.
    tier:   T0
    verify: cargo nextest run -p minimald a_launch_runs_a_command_on_the_terminal_when_the_spec_has_one
    verify: cargo nextest run -p sandbox withheld_names_leave_the_command_environment
    <!-- event-driven; the command brings its own prompt: `exec = "bash --noprofile -l"` asks for bash's own, which a composed `PS1` would replace. The command on pipes of a run keeps every variable -->
  - WHEN a box that runs a command on its terminal is stopped, or its timeout ends it, THE SYSTEM SHALL take the steps it takes for a box whose entrypoint is its login shell, the interim SIGHUP included (BOX-013).
    tier:   T0
    verify: cargo nextest run -p minimald a_command_on_a_terminal_is_no_task_entrypoint
    <!-- event-driven; the command may be an interactive shell, which ignores SIGTERM and ends on SIGHUP. A run's command on pipes keeps the design's SIGTERM, grace period, SIGKILL -->
  - WHEN the box host reads a session box's stored spec that predates run commands THE SYSTEM SHALL start the box's login shell.
    tier:   T0
    verify: cargo nextest run -p mfile spec_carries_entrypoint_lifetime_and_terminal_flag
  - IF a start or a resume names a task box whose stored spec predates run commands THEN THE SYSTEM SHALL refuse it with exit 3 and name the box and the command that removes it. It SHALL NOT start a process or change the box's state.
    tier:   T0
    verify: cargo nextest run -p minimald resume_of_a_pre_0_7_task_box_is_refused
    verify: cargo nextest run -p minimald a_launch_of_a_pre_0_7_task_box_is_refused
    <!-- unwanted; such a box's first process was an in-box helper that ran the task in a sandbox nested in the box, and the box host no longer serves that helper. No release from 0.7 on stores a task box that can start without a run command, so the refusal clears a stale record rather than migrating it. The refusal comes before the terminal check, whose text does not say how to clear the record. The stored spec's reading names the type's root once, as legacy type resolution; the launch decides from the entrypoint it reads -->
  - IF the program of a box's run command is not found THEN THE SYSTEM SHALL end the box `exited` with `exit_code` 127. IF the system finds the program and cannot execute it THEN THE SYSTEM SHALL end the box `exited` with `exit_code` 126.
    tier:   T0
    verify: cargo nextest run -p sandbox a_program_that_does_not_exist_exits_127
    verify: cargo nextest run -p sandbox a_program_that_cannot_be_executed_exits_126
    <!-- unwanted; the architecture's box record paragraph: an entrypoint that cannot be executed leaves an `exited` box with its code, not a failed creation. The exec's errno decides the code, and a program that runs and exits 127 or 126 keeps its own code -->
  - IF the start of a box's first process fails for a reason other than its program THEN THE SYSTEM SHALL set the record to `stopped` with no `exit_code` and no `signal`. It SHALL record an `exited` event with `reason = "stopped"` and keep the record.
    tier:   T0
    verify: cargo nextest run -p minimald a_task_run_whose_entrypoint_cannot_launch_says_it_did_not_start
    <!-- unwanted; the architecture's box record paragraph: such a start leaves the record as a daemon restart leaves one (BOX-154), and a `run` returns 125 (BCLI-010). A step of the sandbox's own setup that fails after the process forked exits 125 for a run, and the record keeps `exited` with that code, because the code alone cannot tell it from a program that exits 125 -->
  - WHEN the box host starts a run's first process THE SYSTEM SHALL mount the `attachments` table that the box's copy of `minimal.toml` declares for the entry's task. It SHALL NOT read that table from the stored spec. WHERE the box's record holds an entry that is not under `~/`, with the same kind and the setting the table declares, as one the user's `[patches]` policy allowed at the create, it SHALL mount that entry, and WHERE the record holds the entry as ignored it SHALL leave the entry out. IF any other entry of the table is not under `~/` THEN THE SYSTEM SHALL refuse the start with exit 3 and mount none of its attachments.
    tier:   T0
    verify: cargo nextest run -p minimald a_task_launch_mounts_its_tasks_own_attachment_table
    verify: cargo nextest run -p minimald a_run_entry_of_another_type_mounts_its_attachment_table_as_a_task_does
    verify: cargo nextest run -p minimald a_task_launch_mounts_an_entry_outside_home_only_as_its_record_holds_it
    verify: cargo nextest run -p minimal the_attachment_gate_holds_each_entry_outside_home_as_the_policy_decides_it
    <!-- event-driven; interim, beside BCLI-090's refusal of a type's `attachments` table for a run: the stored spec does not carry a run command's mounts, so the box host reads the table from the box's copy of the file. Anything in the box can edit that copy, so the host mounts a path outside the box's home only as the record holds it: `min task run` judges those entries of the host's file against the user's policy before the create and sends each decision with it, and a daemon in a VM, which does not see the host's paths, refuses a create that carries one to be mounted. The launch decides from the run entrypoint, never from the Box Type -->
  - WHEN a process in a box asks the box host to run a task of the box's copy of `minimal.toml`, and the box provides everything the task declares, THE SYSTEM SHALL run the task's command as a process of that box, in the box's namespaces, cgroup and network, with the box's variables under the task's `env_vars`. It SHALL give the command the asker's stdin when the asker forwards one, and an empty stdin otherwise. It SHALL relay the command's output and exit code to the asker, and the run SHALL end when the command exits, whether or not a process that the command left running still holds its output open. It SHALL NOT build a sandbox for the task, and it SHALL NOT install a package, mount a path, attach an address or grant a secret for it. The box host SHALL answer the box's other requests while the task runs.
    tier:   T0
    verify: cargo nextest run -p minimald an_in_box_task_runs_as_a_process_of_its_box_and_relays_its_exit_code
    verify: cargo nextest run -p minimald a_task_with_no_network_of_its_own_runs_in_the_box
    verify: cargo nextest run -p minimald a_task_with_the_boxs_network_runs_in_the_box
    verify: cargo nextest run -p minimald a_task_with_the_boxs_services_runs_in_the_box
    verify: cargo nextest run -p minimald an_in_box_task_reads_an_empty_stdin_when_none_is_forwarded
    verify: cargo nextest run -p minimald an_in_box_task_that_leaves_a_job_running_ends_with_its_command
    verify: cargo nextest run -p minimald the_channel_serves_a_request_while_an_in_box_task_runs
    verify: cargo nextest run -p minimald an_in_box_task_whose_shim_cannot_start_names_that_cause
    <!-- event-driven; the task is read from the box's copy of the file, which any process in the box can edit. That is safe, because a run that passes the checks below is given nothing the box does not already have: an edited task is one more command of the box. The settings that are checked and the command that runs come from one read of the file. The run takes no task address (NET-138). The box provides a task that declares no `network`, no secret, no attachment and no `state_key`, and lists only packages the box has. The task's `env_vars` go over the box's variables as the environment of any process of the box does: a process of the box can set any variable for itself, so this is no grant. The sentence above on a run's own variables binds the run that creates a box. A job the command leaves behind runs on as a process of the box, as a job of a `min box exec` command does -->
  - WHEN the task's `timeout`, written flat or as `execution.timeout`, runs out, the asker closes its connection, or the box is stopped while the task's command runs, THE SYSTEM SHALL send SIGTERM to the command's process group and SIGKILL to what is left of the group after its grace period. A timeout SHALL stop the command whether or not the asker reads the command's output, and the run SHALL then end with exit code 124 once the asker has read the output relayed to it. A timeout and a closed connection SHALL signal no other process of the box. A stop of the box SHALL signal the task's command before the box's other processes, and SHALL signal those as BOX-013 states.
    tier:   T0
    verify: cargo nextest run -p minimald an_in_box_task_ends_at_its_timeout
    verify: cargo nextest run -p minimald an_in_box_task_ends_at_its_nested_timeout
    verify: cargo nextest run -p minimald a_command_that_exits_before_its_timeout_keeps_its_exit_code
    verify: cargo nextest run -p minimald an_in_box_task_ends_at_its_timeout_while_its_helper_reads_nothing
    verify: cargo nextest run -p minimald an_in_box_task_ends_when_its_helper_goes_away
    verify: cargo nextest run -p minimald stop_signals_only_the_shim_of_an_in_box_task_run
    <!-- event-driven; a task is a process of its box, so a stop of the box ends it by design. The stop signals the process that started the command first, which ends the command's group, so the task's exit code reaches the asker before the box's other processes end. A process that the command moved out of its group with `setsid` runs on until the box stops -->
  - IF the task's own table, its type chain, `[defaults]` or `[defaults.<type>]` lists a package that the box does not have THEN THE SYSTEM SHALL refuse the run with exit 2 and install nothing. The refusal SHALL name the missing packages, the command that adds them in the box, and the host command that runs the task in a box of its own. IF the project defines a listed package as a build other than the one the box can install THEN the refusal SHALL name that package and the host command, and no command in the box.
    tier:   T0
    verify: cargo nextest run -p minimald an_in_box_task_with_a_missing_package_is_refused_with_min_add
    verify: cargo nextest run -p minimald a_task_with_a_missing_package_is_refused_with_min_add
    verify: cargo nextest run -p minimald an_in_box_task_whose_type_lists_a_missing_package_is_refused_with_min_add
    verify: cargo nextest run -p minimald a_task_package_is_held_only_as_the_build_the_project_defines
    verify: cargo nextest run -p minimald a_task_package_is_held_only_with_its_runtime_dependencies
    verify: cargo nextest run -p minimald a_task_with_a_package_the_project_redefined_is_refused_without_min_add
    <!-- unwanted; the box has a package when its root filesystem holds the builds that the project now defines of the package and of its runtime dependencies, and an install counts only once every file of it is in place. The host neither installs nor prompts -->
  - IF the `network` that the task's own table, its type chain, `[defaults]` and `[defaults.<type>]` give the task sets a key to a value other than the one the box runs with, or sets any `ingress`, THEN THE SYSTEM SHALL refuse the run with exit 2. The refusal SHALL name the key and the host command that runs the task in a box of its own. The system SHALL read what the box runs with from the box's record and stored spec, never from the box's copy of `minimal.toml`.
    tier:   T0
    verify: cargo nextest run -p minimald an_in_box_task_with_a_stricter_network_is_refused
    verify: cargo nextest run -p minimald a_task_with_a_stricter_network_is_refused
    verify: cargo nextest run -p minimald a_task_with_a_wider_network_or_an_ingress_is_refused
    <!-- unwanted; stricter rules are refused as wider ones are, because the box cannot hold one of its processes to rules of its own. `mode`, `egress`, `quic443` and `credentialed_upstream` are compared with the record: the lists of `egress` as sets, an `egress` the task does not set equals only a box with no egress rules, and a box that sets no `quic443` runs with `auto`. The stored spec carries no `uses`, so a task's `uses` is compared by what it gives a box: the hosts of its services are part of the task's `egress`, and their grants are among its secrets. Every other key is compared with the same key of the stored spec. Loadouts, flags and client configuration do not reach this expansion -->
  - IF the task declares a secret that the box's stored spec does not hold with the same settings, an `attachments.dir` or `attachments.file` entry, a `state_key` other than the stored spec's, or an empty `state_key` while the stored spec names one, THEN THE SYSTEM SHALL refuse the run with exit 2. The refusal SHALL name what the task declares and the host command that runs the task in a box of its own.
    tier:   T0
    verify: cargo nextest run -p minimald an_in_box_task_with_an_attachment_or_a_secret_is_refused
    verify: cargo nextest run -p minimald a_task_with_an_attachment_or_a_secret_is_refused
    verify: cargo nextest run -p minimald a_task_with_another_state_key_is_refused
    verify: cargo nextest run -p minimald a_task_whose_type_sets_another_state_key_is_refused
    verify: cargo nextest run -p minimald a_task_whose_type_sets_an_attachment_is_refused
    verify: cargo nextest run -p minimald a_task_that_opts_out_of_kept_state_is_refused_in_a_box_that_keeps_it
    <!-- unwanted; the stored spec carries no task's attachments, so every attachment entry is refused, under `~/` or not. A box with no stored spec holds no secret -->
  - IF the expansion of a run's entry gives it a `lifetime` other than `until_complete` THEN THE SYSTEM SHALL refuse the run with exit 2 before it creates a box. The refusal SHALL name the entry, its lifetime and the table of `minimal.toml` that sets it. WHERE no type of the entry's chain fixes `pty_enabled`, it SHALL name the change that lets `min box start <entry>` start the entry, which runs the command on the box's terminal: setting `pty_enabled = true` in the entry's own table. It SHALL offer only a change to `minimal.toml` that clears the refusal.
    tier:   T0
    verify: cargo nextest run -p minimal task_run_refuses_a_lifetime_other_than_until_complete
    verify: cargo nextest run -p minimal task_run_takes_an_unset_or_until_complete_lifetime
    verify: cargo nextest run -p minimal task_run_with_another_lifetime_creates_no_box
    verify: cargo nextest run -p minimal run_refuses_until_stopped_entry_exit2
    <!-- unwanted; the architecture's `min box run` paragraph refuses a run of an entry that `run` cannot take with exit 2. A start refuses an entry without `pty_enabled = true` (BOX-160), so a bare hint naming `min box start` would lead to a second refusal. The hint names the change that makes a start admit the entry, and the entry's own table ranks above every other layer, so the change there decides. A type that fixes `pty_enabled = false` admits no start, so that refusal gives no hint. The run's attribute check (BOX-160) gives this refusal, so one rule and one text cover the lifetime. A run ends with its command, and the box host ends a box with its command only under `until_complete` (BOX-038). A run's spec comes from the whole expansion, so `[defaults]`, `[defaults.<type>]` or a type's defaults can give a task another lifetime, and its box would outlive the command the run waits for. Setting `until_complete` in the entry's own table always clears the refusal, because every other layer of the file ranks under the entry. Removing the key from the named table clears it only when no other layer sets another lifetime -->

- **BOX-168** THE SYSTEM SHALL supply `loadout_mode = "open"` as the type default of the `session` and `box` built-in roots.
  tier:     T0
  verify:   cargo nextest run -p mfile builtin_roots_default_loadout_mode

- **BOX-169** THE SYSTEM SHALL supply `loadout_mode = "sealed"` as the type default of the `task` built-in root.
  tier:     T0
  verify:   cargo nextest run -p mfile builtin_roots_default_loadout_mode
  <!-- the architecture's shipped-types table; the agent, service, build and container-build defaults stay with gominimal/inbox#678, which defines those types (BOX-063) -->
  - WHERE an entry's type is built on `box` (BOX-046) and no layer up to and including the entry sets `loadout_mode` THE SYSTEM SHALL treat the box as open.
    tier:   T0
    verify: cargo nextest run -p mfile box_entry_without_loadout_mode_is_open
    verify: cargo nextest run -p mfile builtin_roots_default_loadout_mode

- **BOX-170** THE SYSTEM SHALL decide whether to apply a selected loadout from the `loadout_mode` that BOX-064's layers up to and including the entry set, whatever the box's type name.
  tier:     T0
  verify:   cargo nextest run -p mfile loadout_gate_follows_setting_not_type_name
  <!-- architecture design principle 8: a session entry set to sealed gets no loadout, and a type extending task that sets open gets its loadouts -->

- **BOX-171** WHEN BOX-166 skips a loadout during a box's creation THE SYSTEM SHALL print nothing about the skipped loadout.
  tier:     T0
  verify:   cargo nextest run -p minimal sealed_task_run_prints_nothing_about_loadouts
  <!-- a healthy start prints nothing new (AGENTS.md); `min box spec <entry>` shows `loadout_mode` and the layer that set it (BCLI-021) -->

- **BOX-172** IF a loadout that BOX-167 applies sets `loadout_mode` THEN THE SYSTEM SHALL fail the expansion with exit 3, so that the creation and `min box spec <entry>` both refuse it. The error SHALL name the loadout and the key, say that a loadout cannot set `loadout_mode`, and tell the person to remove the key from that loadout.
  tier:     T0
  verify:   cargo nextest run -p mfile loadout_setting_loadout_mode_refused_exit3
  <!-- decided 2026-11-05: the gate reads the mode before the loadouts layer (BOX-166), so a loadout's value would reach the stored spec and `min box spec` without the gate having used it; no command-line flag sets `loadout_mode`, so BOX-064's override layer cannot carry it either; the loadout loader reads the raw key, since `LoadoutFile` (crates/boxes/src/core/loadout.rs) today drops a key it does not know; refused in BOX-066's shape rather than dropped, so the loadout's author learns the key does nothing; a sealed box reads no selected loadout (BOX-175), so the check runs only on a box where BOX-167 applies loadouts -->

- **BOX-173** IF a flag names a loadout for a box whose `loadout_mode`, as BOX-064's layers up to and including the entry set it, is `sealed` THEN THE SYSTEM SHALL fail the expansion with exit 3, so that the creation and `min box spec <entry>` both refuse it. The error SHALL name the loadout, say that the box's `loadout_mode` is `sealed`, name the layer that set it, and name the remedy of running the command without `--loadout`. Unless a Box Type constraint holds `loadout_mode`, the error SHALL also name the remedy of setting `loadout_mode = "open"` in the entry. Where a constraint holds it, the error SHALL name that type instead.
  tier:     T0
  verify:   cargo nextest run -p mfile named_loadout_on_sealed_box_refused_exit3
  <!-- decided 2026-11-05: a loadout the person asked for by name never disappears silently; only the config's default_loadouts are skipped quietly (BOX-166, BOX-171) -->

- **BOX-174** IF the `loadout_mode` that BOX-064's layers up to and including the entry set is a value other than `sealed` or `open` THEN THE SYSTEM SHALL fail the expansion with exit 3, so that the creation and `min box spec <entry>` both refuse it. The error SHALL name the key, the value and the layer that set it, and name `sealed` and `open` as the accepted values.
  tier:     T0
  verify:   cargo nextest run -p mfile unknown_loadout_mode_refused_exit3
  <!-- decided 2026-11-05: any other value is refused, so no box runs under a mode the code does not implement; BOX-066's shape; the implementing task changes the mfile test that sets `loadout_mode = "merge"` as a session type default (crates/mfile/src/spec.rs) -->

- **BOX-181** IF a Box Type constraint holds `loadout_mode` at a value other than the one BOX-064's layers up to and including the entry set THEN THE SYSTEM SHALL fail the expansion with exit 3 as BOX-061 does, before the selected-loadouts layer and without reading any loadout.
  tier:   T0
  verify: cargo nextest run -p mfile constrained_loadout_mode_refused_before_loadouts
  <!-- a type that constrains `sealed` with an entry that sets `open` would otherwise open the gate, read the user's loadout files, and only then fail BOX-061's final check -->

- **BOX-182** IF a config-file attachment that BOX-167 reads meets an `ask` rule in the client's `[loadout-file-rules]` while the client has no terminal THEN THE SYSTEM SHALL deny the read and fail the expansion with exit 3, naming the file and the rule.
  tier:   T0
  verify: cargo nextest run -p minimal loadout_file_ask_without_terminal_denied
  <!-- architecture, "Loadouts and secrets": an `ask` is answerable only at a TTY, so an unattended creation gets a denial rather than a silent upload -->

- **BOX-175** WHERE the `loadout_mode` that BOX-064's layers up to and including the entry set is `sealed` THE SYSTEM SHALL expand the entry without reading any loadout that the client config's `default_loadouts` names, or the `default` loadout that applies when `default_loadouts` is empty.
  tier:     T0
  verify:   cargo nextest run -p minimal sealed_box_ignores_broken_default_loadout
  <!-- decided 2026-11-09: today the default selection reads every default loadout and fails on a missing or malformed one (crates/minimal/src/loadouts.rs, resolve_active_loadouts), so a broken default would fail a task that BOX-166 and BOX-171 say skips it silently -->

- **BOX-065** THE SYSTEM SHALL produce an expanded spec whose serialization is byte-identical across two runs over one file, one set of command-line overrides and one client `[secret-store-rules]` set.
  tier:     T1
  verify:   cargo nextest run -p mfile expansion_is_byte_identical_across_runs
  property: For every minimal.toml, every set of command-line overrides and every client `[secret-store-rules]` set, expanding twice yields identical bytes.

- **BOX-066** IF an expanded spec carries an invalid key or value THEN THE SYSTEM SHALL fail with exit 3 naming the key and the layer it came from.
  tier:     T0
  verify:   cargo nextest run -p mfile invalid_key_exit3_names_key_and_layer

- **BOX-161** WHEN an entry is expanded THE SYSTEM SHALL report, for every value in the expanded spec, the BOX-064 layer that set it and, where that layer is a type's defaults, the type that supplied it, kept beside the spec and never in the spec's bytes or its projection.
  tier:     T0
  verify:   cargo nextest run -p mfile expansion_reports_layer_and_type_per_value_outside_spec_bytes
  - WHEN the implicit `default` entry BOX-165 states is expanded THE SYSTEM SHALL report the entry as implicit.
    tier:   T0
    verify: cargo nextest run -p mfile implicit_default_entry_reported_as_implicit

- **BOX-238** WHEN an entry is expanded THE SYSTEM SHALL report, for every value that a project layer or a selected loadout set, the principal that set it, which is the project by its root path or the loadout by its name, kept beside the spec and never in the spec's bytes.
  tier:     T0
  verify:   cargo nextest run -p mfile expansion_reports_principal_per_value_outside_spec_bytes
  <!-- event-driven; decided 2026-12-01. BOX-161 names the layer and BOX-179 names the declarer of a hook. Neither says which project or loadout set an ordinary value. The root path is host-specific, so it stays beside the spec, as BOX-161 keeps the layer -->
  - WHEN a value comes from `[upstream]` or the defaults of a built-in Box Type THE SYSTEM SHALL report its layer and no principal.
    tier:   T0
    verify: cargo nextest run -p mfile expansion_reports_no_principal_for_upstream_and_builtin_type_defaults
    <!-- event-driven; neither layer has a project or a loadout. BOX-161's layer and type stay the report for these values -->

- **BOX-225** WHEN an entry is expanded whose `allow_dns_hosts` names `<entry>.min.internal` for an entry of the same file whose box asks for a different name THE SYSTEM SHALL warn with a message that names the rule, the entry it names and the name that entry's box asks for, and says that `[box] name` in that entry gives its box the name the rule uses.
  tier:     T0
  verify:   cargo nextest run -p mfile allow_dns_hosts_rule_for_sibling_without_that_name_warns
  <!-- The expander finds it. The line prints in `min box spec` and on a command that does not attach, never before an interactive shell (AGENTS.md; Karl, 2026-11-23). BCLI owns the line. -->

- **BOX-226** WHEN an entry is expanded THE SYSTEM SHALL report, beside the spec and never in the spec's bytes, the name its box asks for, whether that name is written or derived, the project name, and whether the file declared the project name or the directory gave it.
  tier:     T0
  verify:   cargo nextest run -p mfile expansion_reports_name_and_project_name_provenance
  <!-- "Never in the spec's bytes" follows BOX-161. BCLI-021 renders it. -->

- **BOX-068** WHEN a box is created THE SYSTEM SHALL send the daemon the expanded spec rather than the entry and store it in the record.
  tier:     T0
  verify:   cargo nextest run -p minimald-rpc create_sends_expanded_spec_and_stores_it

- **BOX-233** WHEN a box is created THE SYSTEM SHALL give the box the `network.mode`, `network.ingress` and `network.egress` of its expanded spec, from every layer that BOX-064 expands the entry from, a project Box Type's defaults included.
  tier:     T0
  verify:   cargo nextest run -p minimal project_egress_reads_the_type_chain_defaults
  <!-- Before this, the create read only `[defaults]`, `[defaults.<type>]` and the entry for `network`, so a project Box Type's egress reached the spec and its projection (BOX-071) but not the box. A selected loadout sets no `network` key (BOX-167). -->

- **BOX-239** WHEN an entry is expanded THE SYSTEM SHALL accept in `network.uses` a list of names of the Service Library's services, and merge `uses` like the other `network` keys. The `uses` of a more specific layer is the whole list, and `uses = []` drops the list.
  tier:     T0
  verify:   cargo nextest run -p minimal network_uses_merges_as_a_network_key
  <!-- gominimal/arch#209, Named services: the library is `boxes::core::services`, and BEP-079's `min secret set <name>` copies the stored-secret entry of that name into a rule. -->
  - IF `network.uses` is not a list of names, or names a service that the library does not hold, THEN THE SYSTEM SHALL fail with exit 3, naming `network.uses`, the name and the library's services.
    tier:   T0
    verify: cargo nextest run -p mfile network_uses_names_library_services

- **BOX-240** WHEN a box is created THE SYSTEM SHALL resolve the box's `network.uses` once, after every layer and every egress flag, by adding each host of each named service's host set to the box's `egress.allow_dns_hosts`, after the names already there, unless that list already holds the name in any letter case or with a trailing dot. The user policy decides each added host (spec 32, UPOL-203). A host that the policy ignores stays in the spec with an Ignored verdict and the daemon leaves it out alone, and the other items of the service keep their own decisions (UPOL-205). A service's host set is its own hosts, the host of each authority of its stored secret, and, for a deep module's secret, the module's hosts.
  tier:     T0
  verify:   cargo nextest run -p minimal session_start_takes_the_hosts_of_the_services_it_uses task_box_network_resolves_the_services_it_uses effective_egress_resolves_the_entry_services
  - WHERE the box's network mode is `host_ip` and the box has no `egress`, so that its egress admits every name, THE SYSTEM SHALL leave `egress.allow_dns_hosts` as it is.
    tier:   T0
    verify: cargo nextest run -p minimal resolve_services_adds_each_missing_host_once
  - WHERE the box's network mode is `none`, or `--deny-all-egress` is on the creating command, THE SYSTEM SHALL leave `egress.allow_dns_hosts` without the hosts of any service.
    tier:   T0
    verify: cargo nextest run -p minimal resolve_services_adds_each_missing_host_once effective_egress_resolves_the_entry_services
  - THE SYSTEM SHALL store the box's spec without `network.uses`, so that the projection (BOX-071) reads the resolved hosts from `egress.allow_dns_hosts`.
    tier:   T0
    verify: cargo nextest run -p minimal session_start_takes_the_hosts_of_the_services_it_uses

- **BOX-241** WHEN a box-creating command carries `--allow-service <name>` THE SYSTEM SHALL add the host set of that service to the box's egress as `--allow-dns-hosts` adds each of its hosts, and derive no secret grant from it.
  tier:     T0
  verify:   cargo nextest run -p minimal allow_service_writes_out_the_host_set
  - IF `--allow-service` names a service that the library does not hold, or comes with `--deny-all-egress`, THEN THE SYSTEM SHALL refuse the command as a usage error, exit 2, listing the library's services for an unknown name.
    tier:   T0
    verify: cargo nextest run -p minimal allow_service_writes_out_the_host_set

- **BOX-242** WHEN `min box spec <entry>` renders an entry that `uses` a service THE SYSTEM SHALL render the hosts BOX-240 adds in `network.egress`, never `network.uses`, and name as the source of each added host the service and the table that set `uses`.
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_entry_shows_the_hosts_each_service_added

- **BOX-179** WHEN an entry is expanded THE SYSTEM SHALL write into each table of the expanded spec's `lifecycle_hooks` a `declared_by` table naming who declared the hook: `{ kind = "loadout", name = "<loadout name>" }` for a hook that a selected loadout declares, and `{ kind = "project" }` with no host path for a hook that the project's `minimal.toml` declares in any of its layers (`[defaults]`, `[defaults.<type>]`, a project Box Type's defaults, or the entry), keeping one table for each declaration, so a hook that two declarers declare appears once for each.
  tier:     T0
  verify:   cargo nextest run -p mfile expanded_lifecycle_hooks_carry_declared_by

- **BOX-071** WHEN a box is created THE SYSTEM SHALL compute, in both the client and the daemon, the Gatehouse §6.3.2 Box Spec projection of the expanded spec, exactly the §6.3.2 field set (`v`; `type.name`, `type.source`, `type.root`, and `type.registry` when the source is `org`; `network.mode`, `egress_dns`, `egress_subnets`, `egress_deny_subnets`, `ingress_ports` and `quic443`; `bep.steering`; `registry_pinned`; `registry_commit`; `loadout_mode`; `pty_enabled`; `lifetime`; the `[nesting]` bounds; `secret_grants`; `trusted_cas`, as the deduplicated list of its canonical PEM strings ordered by the SHA-256 of each certificate's DER, empty when the spec has none, and never `infrastructure_cas`), under §6.3.2's field names, taking `network.egress_dns` from the spec's `egress.allow_dns_hosts`, `network.egress_subnets` from its `egress.allow_subnets` and `network.egress_deny_subnets` from its `egress.deny_subnets`, and projecting `egress.allow_protocols` nowhere, since the node enforces it unprojected; and digest it as SHA-256 over its RFC 8785 JCS bytes, encoded base64url.
  tier:     T1
  verify:   cargo nextest run -p mfile projection_is_the_6_3_2_field_set
  property: For every expanded spec, its store references' `authorities` and `inject` included, the digest equals the base64url encoding of SHA-256 over the RFC 8785 JCS bytes of the §6.3.2 record built from that spec by the stated field mapping: changing a field outside the §6.3.2 set, `egress.allow_protocols` included, leaves the digest unchanged, and changing one inside it changes the digest.
  - WHEN a box is created THE SYSTEM SHALL store the daemon's recomputed digest beside the client's in the record.
    tier:   T0
    verify: cargo nextest run -p minimald projection_digests_stored_side_by_side
  - WHEN an entry is expanded THE SYSTEM SHALL resolve each `[secrets]` reference with `source = "store"` to its authorities and injection form from the client's `[secret-store-rules]`, never from the project file, and write them into that reference's entry in the expanded spec as `authorities` and `inject`, so the daemon computes the projection's `secret_grants` from the spec it received.
    tier:   T0
    verify: cargo nextest run -p mfile store_reference_authorities_and_inject_written_into_spec
  - WHEN an entry is expanded THE SYSTEM SHALL fill, before the projection is canonicalised, each `github:*` grant in `secret_grants` that omits `mode` from the resolved type's `github_token_mode` (for the built-ins, `user` for `session`, `agent` and `task`, `installation` for `service`, `build` and `container-build`, and none for `box`; a grant that a service of `network.uses` derives carries the service's own `mode`, BEP-103), an omitted `network.quic443` with `auto`, and an omitted `bep.steering` with `dns`, so the digest binds the effective values.
    tier:   T0
    verify: cargo nextest run -p mfile expansion_fills_token_mode_quic443_steering_before_digest
    verify: cargo nextest run -p mfile box_root_fills_no_token_mode
  - IF an entry of the built-in root `box` declares a `github:*` grant with no `mode` THEN THE SYSTEM SHALL refuse the expansion with exit 3. The refusal SHALL name the grant and the layer that declares it, and say to set `mode` on it.
    tier:   T0
    verify: cargo nextest run -p mfile box_root_refuses_github_grant_without_mode
    <!-- unwanted; the type `box` supplies no `github_token_mode`, so it has no token mode to fill, and a grant stored with no `mode` cannot be redeemed. A grant that `network.uses` derives is not declared by a layer, and carries the service's `mode` -->

- **BOX-072** IF the client's and the daemon's projection digests differ THEN THE SYSTEM SHALL refuse creation.
  tier:     T1
  verify:   cargo nextest run -p minimald projection_digest_mismatch_refuses_create
  property: For every generated pair of expanded specs, one standing for the client's and one for the spec the daemon received, creation is refused iff their projection digests differ, and a refused creation leaves no record.

- **BOX-073** WHILE the host is un-enrolled THE SYSTEM SHALL evaluate no policy against the projection.
  tier:     T0
  verify:   cargo nextest run -p minimald unenrolled_evaluates_no_policy

- **BOX-074** THE SYSTEM SHALL report, from the daemon, the version of the expansion the daemon applies.
  tier:     T0
  verify:   cargo nextest run -p minimald-rpc get_version_reports_expander_version
  - IF the client's expander version differs from the daemon's THEN THE SYSTEM SHALL report both versions before creation and continue, leaving BOX-072's digest comparison and BOX-160's admission check as the checks that refuse.
    tier:   T0
    verify: cargo nextest run -p minimal expander_skew_reports_and_continues

- **BOX-145** THE SYSTEM SHALL expand the session and task entries of the architecture's example `minimal.toml`, each without the keys that this release does not support yet (BOX-076), and the implicit `default` entry (BOX-165) of a pinned file that declares only `[defaults.session]`, to canonical spec bytes and projection digests equal to the pinned golden vectors, and render the six built-in types' definitions equal to theirs.
  tier:     T0
  verify:   cargo nextest run -p mfile example_expansion_matches_golden_vectors

- **BOX-076** THE SYSTEM SHALL accept every Box Spec section with the keys and value types of the architecture's `box.toml`, plus the keys this spec adds, except that the `[machine]` keys and `[execution] on_oom` are as the resources spec (gominimal/inbox#698; BRES) defines them, `volumes` items are bare names as BVOL-001 defines them, and `[network]` egress keys take the nested `egress.*` shape the networking and egress-proxy specs bind, with the flat spellings BOX-157 canonicalises for one release. The keys this spec adds are listed under this requirement; the legacy locations BOX-050 and BOX-052 read are accepted for one release only.
  tier:     T0
  verify:   cargo nextest run -p mfile sections_follow_box_toml_with_nested_egress
  - IF a spec carries an unknown key, other than a flat egress key BOX-157 accepts, or a value of the wrong shape THEN THE SYSTEM SHALL fail with exit 3 naming the key.
    tier:   T0
    verify: cargo nextest run -p mfile unknown_key_or_shape_exit3
  - IF an entry or any layer sets a key that the architecture's `box.toml` defines and this release does not implement yet (`volumes`, `[nesting]`, `[[file_imports]]`, `[[github_imports]]`, `github_token_mode`, `[otel]`, `[machine]`, `on_oom`, `restart`, `[params]`, `install.raw_packages` or an `io.*_mimetype` key) THEN THE SYSTEM SHALL refuse it with exit 3, naming the key and the layer that set it, and saying that this release does not support it yet.
    tier:   T0
    verify: cargo nextest run -p mfile unimplemented_keys_exit3_not_a_box_setting
  - IF a layer sets `box.type`, `execution.exec` or `install.packages`, which an entry writes as its `type`, a task's `exec` and `packages`, or the entry key `loadouts`, `upstream` or `profile`, THEN THE SYSTEM SHALL fail with exit 3 naming the key and the layer. Where a release or a committed `minimal.toml` used the key, or another key replaces it, the error SHALL also say what to set in its place.
    tier:   T0
    verify: cargo nextest run -p mfile unimplemented_keys_exit3_not_a_box_setting
  - IF a `[tasks.<name>]` table, a `[boxes.<name>]` task entry or any layer sets `cmdcmd`, which the task schema no longer has, THEN THE SYSTEM SHALL fail with exit 3, naming the key and the table or layer, and saying to set the task's command in `exec` or `bash`.
    <!-- unwanted; a `[tasks.<name>]` table is refused when the file loads, a `[boxes.<name>]` task entry when a run names it, and any other layer at the expansion -->
    tier:   T0
    verify: cargo nextest run -p mfile task_with_cmdcmd_is_refused_at_load
    verify: cargo nextest run -p mfile from_dir_abridged
    verify: cargo nextest run -p minimal task_run_refuses_a_task_with_no_command_before_create
  - WHEN the daemon creates a box whose received spec carries `[[file_imports]]`, `[[github_imports]]`, `[otel]` or `[network] vpn_network_names`, none of which this spec enforces, THE SYSTEM SHALL carry the section in the stored spec, create the box, and warn once for each such section, naming it.
    tier:   T0
    verify: cargo nextest run -p minimald unenforced_sections_warn_once_each_naming_section
  - IF a project `minimal.toml` carries a `[secret-store-rules]`, `[package-file-rules]` or `[loadout-file-rules]` section THEN THE SYSTEM SHALL leave it out of the expanded spec and warn, naming it, as BEP-037 states for `[secret-store-rules]`.
    tier:   T0
    verify: cargo nextest run -p mfile project_secret_store_and_file_rules_left_out_of_spec_with_warning

  | key this spec adds | where | lifetime |
  |---|---|---|
  | `hooks_on_resume` (BOX-028) | an entry | permanent |
  | `[args]` (BOX-052) | top level | permanent |
  | `[project]`, one key `name` (BOX-214) | top level | permanent |
  | `args` (BOX-052) | a task entry | permanent |
  | `state_key` (BOX-051) | `[defaults]`, `[defaults.<type>]` or an entry | a box attribute (`execution.state_key`) that backs `/state` for any box whose spec carries it, whatever its type. Every concurrent box of the project that names the key, a session included, shares that `/state` read-write, with the state directories of its packages. No box is its only writer, so one box can change what another reads from it. With no key, `/state` belongs to the box and goes with its record. A Box Volume replaces the key when Minimal adds volumes, and the key is then retired |
  | `authorities`, `inject` (BOX-071) | a `source = "store"` entry in `[secrets]` | written by expansion from the client's `[secret-store-rules]`, never by the project |

- **BOX-079** THE SYSTEM SHALL accept `[network] mode` values `none`, `host_ip` and `own_ip`, and accept for one release the legacy spellings `no-net`, `host-net` and `own-ip` that NET-037 names for the `--network` flag, printing a hint naming the new value and writing the new value, never the legacy spelling, into the expanded spec and its projection.
  tier:     T0
  verify:   cargo nextest run -p mfile network_mode_legacy_spelling_hint_and_canonical_value

- **BOX-157** THE SYSTEM SHALL accept for one release the flat `[network]` keys `egress_allow_dns`, `egress_allow_subnets` and `egress_deny_subnets` that the architecture's `box.toml` and example `minimal.toml` write, printing a hint naming the nested key, and writing the nested `egress.allow_dns_hosts`, `egress.allow_subnets` and `egress.deny_subnets` respectively, never the flat spelling, into the expanded spec, from which BOX-071 maps them onto the projection's §6.3.2 field names.
  tier:     T0
  verify:   cargo nextest run -p mfile flat_egress_keys_hint_and_canonical_nested_keys

- **BOX-080** THE SYSTEM SHALL validate `[network] egress`, `[network] ingress`, `[network.bep]` and `[secrets]` and pass them to the daemon unchanged.
  tier:     T0
  verify:   cargo nextest run -p minimald-rpc network_bep_secrets_passed_unchanged
  - IF a spec sets `mode = "none"` and any `egress.*` key THEN THE SYSTEM SHALL fail with exit 3.
    tier:   T0
    verify: cargo nextest run -p mfile mode_none_with_egress_exit3

- **BOX-081** WHILE the host is un-enrolled and no node-local egress proxy is present, IF a spec carries `[secrets] source = "broker"` THEN THE SYSTEM SHALL fail with exit 5 and `code = "gatehouse_unenrolled_node"`.
  tier:     T0
  verify:   cargo nextest run -p minimald broker_secret_unenrolled_exit5

- **BOX-085** THE SYSTEM SHALL accept `[params]` on an entry as a key of the Box Spec, which BOX-076 refuses as not supported yet until a box reads it.
  tier:     T0
  verify:   cargo nextest run -p mfile entry_params_refused_exit3


- **BOX-185** WHEN a `min` command that waits for a box sees it end after its entrypoint started, or `min box wait` finds it already ended, whether its entrypoint exited with any code, it timed out, it ran out of memory or it was stopped, THE SYSTEM SHALL copy each path that its expanded spec's `[[file_exports]]` declares, from `/workbench/<path>` in the box's retained filesystem (BOX-017) to the same `<path>` under the project root, from the client, before the command exits. The commands that wait are an attached `min task run` or `min box run`, `min box attach`, a `min box start` that attaches, and `min box wait`.
  <!-- event-driven; decided 2026-11-12 and 2026-11-13 (gominimal/minimal#2668, gominimal/arch#180 ruling 1): the command that waits for the box copies, on the client, after the box ends, on every end, whatever the TTY; `run --detach` followed by `min box wait` gives the same files as `run`; an export path is relative to the project root as the architecture's box.toml states, and the box's copy of the project is /workbench, as `min box cp` already reads it -->
  tier:     T0
  verify:   cargo nextest run -p minimal waiting_command_copies_file_exports_after_box_ends

- **BOX-186** WHEN `min task run --detach`, `min box run --detach` or `min box start --detach` returns, or `min box stop` ends a box, THE SYSTEM SHALL copy no `[[file_exports]]` path.
  <!-- event-driven; gominimal/arch#180 ruling 1: a detached command and `min box stop` do not wait for the end, and no process stays on the client to copy later; `min box wait` copies for the box afterwards -->
  tier:     T0
  verify:   cargo nextest run -p minimal detached_start_or_stop_copies_no_exports

- **BOX-187** WHEN BOX-185 copies an export whose path is a directory in the box THE SYSTEM SHALL create each directory of the directory's tree, empty ones included, and copy each of its files, at the same paths under the project root, and delete no file there that the box's tree does not hold.
  tier:     T0
  verify:   cargo nextest run -p minimal directory_export_copies_its_tree_and_deletes_nothing

- **BOX-188** WHEN BOX-185 copies a file to a path under the project root THE SYSTEM SHALL write it beside that path under a temporary name and then rename it into place, whether or not a file is already there, so that the destination holds either the whole earlier file, no file, or the whole new one, even when two commands export the same path at once.
  <!-- event-driven; decided 2026-11-13: a task's declared output is its latest result, as `min box cp` replaces a file today -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_writes_each_file_atomically

- **BOX-189** IF a `[[file_exports]]` path is absolute, contains a `..` component, or names the project root itself (an empty path, `.` or `./`) THEN THE SYSTEM SHALL fail the expansion with exit 3 before any box is created, so that the creating command and `min box spec <entry>` both refuse it. The error SHALL quote the path, say that it points outside the folder that holds `minimal.toml` or names that folder itself, and ask for the path of a file or folder inside it.
  <!-- unwanted; decided 2026-11-13: a destination outside the minimal.toml subtree is a spec error, caught before a run is spent, as BCLI-078 refuses at expansion; the architecture limits exports to that subtree (TB1, AT11) -->
  tier:     T0
  verify:   cargo nextest run -p mfile export_path_outside_project_refused_exit3

- **BOX-190** IF an export's path does not exist in the box's retained filesystem THEN THE SYSTEM SHALL skip that export, print on stderr one line that names the export's path and says it was not found in the box, and still copy the other exports.
  <!-- unwanted; decided 2026-11-13: a declared output that is missing is a failure of the run's contract, not a warning; the box is kept, so the line names no remedy -->
  tier:     T0
  verify:   cargo nextest run -p minimal missing_export_named_and_others_copied

- **BOX-191** IF the copy of a file fails, reading the listing of a directory in the box fails, creating a directory fails, a file export meets an existing directory at its destination, or a directory export meets an existing file, THEN THE SYSTEM SHALL make no change at the file or directory whose write failed, leaving no partial file there and no change to what was already there, keep the files a directory export already wrote at its other destinations, print on stderr one line that names the export's path and the reason the system gave, and still copy the other exports. An export that wrote only part of its files counts as skipped, so BOX-193 and BOX-194 apply and BOX-195 records it as not copied.
  tier:     T0
  verify:   cargo nextest run -p minimal failed_export_file_leaves_its_destination_unchanged

- **BOX-192** IF the destination of any file or directory an export writes, the export's own path or a file or directory inside a directory export, resolves through a symlink to a path outside the project root THEN THE SYSTEM SHALL write nothing for that export, checking every destination of the export before it writes any of them, print on stderr one line that names the export's path and says it leads outside the project folder, and still copy the other exports.
  <!-- unwanted; a symlink can only be seen at copy time, so this is the copy-time half of BOX-189's containment -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_through_escaping_symlink_writes_nothing

- **BOX-234** IF a `[[file_exports]]` path has a component that the client's filesystem can read as `.git`, in any letter case or with a code point that macOS HFS+ ignores in a name, THEN THE SYSTEM SHALL fail the expansion with exit 3 before any box is created, so that the creating command and `min box spec <entry>` both refuse it, and a copy SHALL refuse such a path in a stored spec too. The error SHALL quote the path, say that it is inside a `.git` folder and that an export never writes into one, and ask for a path outside every `.git` folder.
  <!-- unwanted; gominimal/arch#209, owner ruling 2026-12-02: an export never writes into a git directory; git refuses to check out a path of that name, so a cloned repository cannot bring its own `.git` contents, and an export was the one way to write them on the client; any letter case, because a client's filesystem may fold case -->
  tier:     T0
  verify:   cargo nextest run -p mfile export_path_into_git_dir_refused_exit3

- **BOX-235** WHEN BOX-185 copies a directory export whose tree holds an entry that BOX-234 reads as `.git`, or a directory that lands on a git directory of BOX-236, THE SYSTEM SHALL leave out that entry and everything below it, print on stderr one line for each entry left out that names the export's path and the entry and says that an export never writes into a git folder, and copy the rest of the tree.
  <!-- event-driven; gominimal/arch#209, owner ruling 2026-12-02; the rest of the tree is the export's output, so the export still counts as copied -->
  tier:     T0
  verify:   cargo nextest run -p minimal directory_export_leaves_out_git_dirs

- **BOX-236** IF an export's path lands at or below a git directory of the project, or the destination of any file or directory it writes resolves through a symlink in the project to a path at or below one, THEN THE SYSTEM SHALL write nothing for that export, checking every destination of the export before it writes any of them, print on stderr one line that names the export's path and says it leads into a git folder, and still copy the other exports. THE SYSTEM SHALL also check each destination again as it writes it, and write nothing at one that then leads into a git directory: the files the export already wrote stay, and the export counts as skipped, as BOX-191 says for a write that fails. A git directory of the project is a directory under the project root that BOX-234 reads as `.git`, or one that the project's repository places under the project root under another name: the directory that a `.git` link leads to or that a `.git` file's `gitdir:` line names, or the common directory that the `commondir` file of the git directory names, a `.git` directory's own included.
  <!-- unwanted; gominimal/arch#209, owner ruling 2026-12-02, with the review of its cae81d1: a git directory under another name is covered, and the tree is checked as it stands at each write; the copy-time half of BOX-234, as BOX-192 is of BOX-189 -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_through_symlink_into_git_dir_writes_nothing

- **BOX-237** IF the copy of an export cannot read the project's `.git` file or the `commondir` file of its git directory, finds no path in it, or cannot resolve the directory that the path names because a part of it is missing, where that path would land inside the project root, THEN THE SYSTEM SHALL write nothing for that export, print on stderr one line that names the export's path and the file whose path it could not read or resolve, and still copy the other exports.
  <!-- unwanted; review of gominimal/minimal#3924: a pointer the copy cannot read would leave its git directory unprotected, so the copy refuses rather than guess; it counts as skipped, so BOX-193 and BOX-194 apply -->
  tier:     T0
  verify:   cargo nextest run -p minimal git_dir_named_by_a_link_or_a_spaced_path_is_covered

- **BOX-193** IF BOX-190, BOX-191, BOX-192, BOX-196, BOX-236, BOX-237, BOX-246 or BOX-247 skips an export of a box whose entrypoint exited 0 THEN THE SYSTEM SHALL end the command that copied with exit 125 in place of 0.
  <!-- unwanted; gominimal/arch#180 ruling 4: exit 1 was rejected, because a caller cannot tell it from an entrypoint that exited 1; the architecture's table gives 125 to a failure on `min`'s side of a run-style command, so no new code is added -->
  tier:     T0
  verify:   cargo nextest run -p minimal skipped_export_exit125_when_task_succeeded

- **BOX-194** WHEN BOX-190, BOX-191, BOX-192, BOX-196, BOX-236, BOX-237, BOX-246 or BOX-247 skips an export of a box whose entrypoint did not exit 0, or that timed out, ran out of memory or was stopped, THE SYSTEM SHALL end the command that copied with the exit code it returns without exports, so that a timeout still exits 124 (BCLI-014). BOX-199 and BOX-201 copy no export and change no exit code.
  tier:     T0
  verify:   cargo nextest run -p minimal skipped_export_keeps_failed_task_exit_code

- **BOX-195** WHEN BOX-185 finishes with one export, copied or skipped, THE SYSTEM SHALL append one `file_exported` event to the box's record, from a report the client sends the daemon, carrying the export's path, whether it was copied, and a `files` list. The list SHALL hold one entry for each file this command wrote under the project root, with its path, its size in bytes and its sha256, including the files a directory export wrote before one of its files failed, and none when the command wrote no file for the export.
  <!-- event-driven; decided 2026-11-13: the client copies and reports, the daemon appends, so the record holds the events as it holds every other; the architecture names the `file_exported` event type, and gominimal/inbox#678 extends it with schema-validation status -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_report_appends_file_exported_event


- **BOX-196** IF any component of an export's path in the box, or any file or directory inside a directory export, is a symlink that resolves outside the box's `/workbench` THEN THE SYSTEM SHALL write nothing for that export, checking every source of the export before it writes any file, print on stderr one line that names the export's path and says it leads outside the box's copy of the project, and still copy the other exports.
  <!-- unwanted; the source-side half of BOX-192: a task, possibly agent-run, must not copy files from outside its project into the project; `min box cp` reads through the box's file server, which already refuses a path that leaves the served directories -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_source_symlink_out_of_workbench_writes_nothing

- **BOX-246** IF an export's path in the box, or any file or directory inside a directory export, resolves through a symlink to a path at or below a directory in the box's `/workbench` whose name BOX-234 reads as `.git` THEN THE SYSTEM SHALL write nothing for that export, checking every source of the export before it writes any file, print on stderr one line that names the export's path and says it leads into a git folder, and still copy the other exports.
  <!-- unwanted; gominimal/minimal#4198: BOX-235 leaves out an entry named `.git`, but a link with another name led into the box's `.git` and the native copy wrote its hooks and config onto the host. Checked on the source side, so it holds whether or not the host's copy of the project has the link -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_follows_links_only_inside_its_tree_and_never_into_git

- **BOX-247** IF a file or directory inside a directory export resolves through a symlink to a path outside the export's own directory, after links, or an export's path resolves to a directory that holds that path THEN THE SYSTEM SHALL write nothing for that export, checking every source of the export before it writes any file, print on stderr one line that names the export's path and says where the link leads, and still copy the other exports.
  <!-- unwanted; gominimal/minimal#4198: a link to `..` copied the project into the export. BOX-187 still follows a link that stays inside the export's own directory -->
  tier:     T0
  verify:   cargo nextest run -p minimal export_follows_links_only_inside_its_tree_and_never_into_git


- **BOX-197** WHEN BOX-193 or BOX-194 sets the exit code of the command that copied THE SYSTEM SHALL keep the entrypoint's own exit code on the box's record, so that a later `min box wait` returns that code.
  <!-- event-driven; gominimal/arch#180 ruling 4: 125 is the code of the command, not of the box -->
  tier:     T0
  verify:   cargo nextest run -p minimal skipped_export_leaves_record_exit_code

- **BOX-198** WHEN a command that waits is about to copy the exports of a box's end THE SYSTEM SHALL first claim them from the daemon, and the daemon SHALL grant the command each export of that end that no other command holds or has reported, record the claim on the box's record before the copy starts, and refuse the rest, so that no two commands hold the claim on one export of an end at the same time.
  <!-- event-driven; gominimal/arch#180 ruling 2: one copy for each end; decided 2026-11-13: the claim is recorded before the copy, so two commands that wait on one end never hold the claim on one export at the same time, and a later `min box wait` cannot replace a newer file; decided 2026-11-14: a lost report (BOX-200) or a dropped connection (BOX-202) releases the claim, so the next waiting command may copy that export again from the same end; `min box cp` gets a file again on request; a resumed PTY box copies again at its next end -->
  tier:     T0
  verify:   cargo nextest run -p minimald export_claim_granted_once_for_each_end

- **BOX-199** IF the project root of the command that waits differs from the project root in the box's record THEN THE SYSTEM SHALL copy no export of that box, decide this before it asks for the claim of BOX-198 so that it never claims the end, and print on stderr one line that names the box and the project folder that created it and says that its exports were not copied here.
  <!-- unwanted; gominimal/arch#180 ruling 3: a box's exports are copied only in the project that created it -->
  tier:     T0
  verify:   cargo nextest run -p minimal exports_not_copied_from_another_project

- **BOX-200** IF the client's report of an export to the daemon fails THEN THE SYSTEM SHALL print on stderr one line that names the export's path and says that the client could not confirm that the box's record holds an entry for it, and leave the command's exit code as BOX-193 and BOX-194 set it. The export has no report, so BOX-202 releases its claim when the command's connection ends, and a later command that waits for that end may copy it again.
  <!-- unwanted; decided 2026-11-13: the copied files are what a caller needs, and the record is the audit trail; a lost report does not change the result; decided 2026-11-14: the daemon cannot tell a lost report from a crash, so the release of BOX-202 wins, at worst a second copy of the same end and never a lost export -->
  tier:     T0
  verify:   cargo nextest run -p minimal lost_export_report_named_exit_unchanged


- **BOX-201** IF the daemon refuses a command one or more of an end's exports, because other commands hold or reported them THEN THE SYSTEM SHALL copy none of the refused exports, print on stderr one line for each that names the box and the export's path and says that another command claimed it, and leave the command's exit code as it is without exports.
  <!-- unwanted; decided 2026-11-13: the claim of BOX-198 makes "once for each end" hold; a refused claim is not a failure of the command -->
  tier:     T0
  verify:   cargo nextest run -p minimal refused_export_claim_copies_nothing


- **BOX-202** IF the connection of a command that holds BOX-198's claim ends before the command has reported every export of that end THEN THE SYSTEM SHALL release the claim for each export with no report, so that the next command that waits for that end is granted and copies those exports under BOX-198, and keep the claim on each export already reported. The command whose connection ended SHALL stop copying and rename no further file into place.
  <!-- unwanted; decided 2026-11-14: a command that dies mid-copy (Ctrl-C, a closed terminal, a crash) must not leave the rest of an end uncopied for good; an export already reported is not copied again, so no file is replaced twice -->
  tier:     T0
  verify:   cargo nextest run -p minimald export_claim_released_for_unreported_exports_on_disconnect


- **BOX-203** WHEN one `min box wait` copies the exports of several boxes THE SYSTEM SHALL copy them box by box in the order the boxes ended, so that where two boxes export the same path, the file of the later end stays.
  <!-- event-driven; gominimal/arch#181: a wait on several boxes copies in the order of the ends -->
  tier:     T0
  verify:   cargo nextest run -p minimal multi_box_wait_copies_in_order_of_ends

- **BOX-204** WHILE a box that ended is resumed before any command claimed that end, WHEN a command later copies the exports of the box's next end THE SYSTEM SHALL copy what the retained filesystem holds at the time of the copy, and give the earlier end no copy of its own.
  <!-- state-driven compound; gominimal/arch#181: a command copies the retained filesystem as it is when it copies; a resumed PTY box copies at its next end -->
  tier:     T0
  verify:   cargo nextest run -p minimal resumed_box_copies_at_next_end_only


### O3 One grammar

Moved to the sibling spec `docs/specs/28-spec-box-cli` (BCLI) when the grammar was split out.

### O4 Exec

- **BOX-149** WHEN a command is executed in a box THE SYSTEM SHALL run the command's argv as given, never through a shell, inside the box's cgroup, namespaces and network posture and under its resource and `timeout` ceilings, connect its stdio to the client's pipes, and propagate its exit code.
  <!-- was BOX-099 -->
  tier:     T0
  verify:   cargo nextest run -p minimald exec_runs_argv_unshelled_in_box_namespaces_and_cgroup
  - IF the box is not in the `running` state THEN THE SYSTEM SHALL refuse the exec with exit 2, naming the box's state.
    tier:   T0
    verify: cargo nextest run -p minimald exec_into_non_running_box_refused_exit2_names_state
  - WHEN an exec starts THE SYSTEM SHALL give it a UUIDv7 exec id, whatever its mode.
    tier:   T0
    verify: cargo nextest run -p minimald every_exec_gets_uuidv7_id
  - WHERE an exec requests a PTY THE SYSTEM SHALL allocate a PTY inside the box, return the exec id that a later attach to that exec resumes, and capture its transcript for reading by that id until the box is reaped.
    tier:   T0
    verify: cargo nextest run -p minimald exec_tty_returns_reattachable_id_and_keeps_transcript
  - WHERE an exec is detached THE SYSTEM SHALL close its stdin at creation, return its exec id, capture its output for reading by that id, and retain its exit code for a wait on that id.
    tier:   T0
    verify: cargo nextest run -p minimald exec_detach_closes_stdin_captures_logs_and_wait_returns_code
  - WHERE an exec carries its own timeout and that timeout expires while the exec runs THE SYSTEM SHALL end the exec as BOX-151 ends one, SIGTERM to its process group, a wait, then SIGKILL, record its `exec_exited` event with reason `timeout`, and leave the box running.
    tier:   T0
    verify: cargo nextest run -p minimald exec_own_timeout_ends_exec_reason_timeout_box_keeps_running

- **BOX-150** WHEN the client of an exec that is neither a PTY exec nor detached disconnects THE SYSTEM SHALL end the exec as BOX-151 ends one, SIGTERM to its process group, a wait, then SIGKILL, and leave the box running.
  <!-- was BOX-100 -->
  tier:     T0
  verify:   cargo nextest run -p minimald exec_client_loss_ends_exec_keeps_box
  - WHEN the client of a PTY exec or a detached exec disconnects THE SYSTEM SHALL keep the exec running for a later attach, output read or wait by its exec id.
    tier:   T0
    verify: cargo nextest run -p minimald pty_or_detached_exec_survives_client_loss

- **BOX-151** WHEN an exec is stopped THE SYSTEM SHALL end that exec's process group with SIGTERM, a wait, then SIGKILL.
  <!-- was BOX-103 -->
  tier:     T0
  verify:   cargo nextest run -p minimald stop_exec_ends_process_group

- **BOX-152** WHEN an exec starts or exits THE SYSTEM SHALL record an `exec_started` event carrying principal, argv and PTY flag, and an `exec_exited` event carrying the same fields and the exit code.
  <!-- was BOX-104 -->
  tier:     T0
  verify:   cargo nextest run -p minimald exec_events_carry_principal_argv_pty_code

- **BOX-153** IF the stored spec sets `[io] exec_enabled = false` THEN THE SYSTEM SHALL refuse to execute a command in the box with exit 5 naming the key.
  <!-- was BOX-105 -->
  tier:     T0
  verify:   cargo nextest run -p minimald exec_disabled_refuses_exit5


### O5 Un-enrolled

- **BOX-140** WHILE no identity plane is configured THE SYSTEM SHALL perform creation, stop, resume, restart, rename, exec, reaping, pruning, listing and reading records, reading a box's events and reading a stopped box's files over the local socket's file-mode trust, omit `identity.sock` from the box, and report `identity: none` in the box's record.
  tier:     T0
  verify:   cargo nextest run -p minimald unenrolled_operations_over_file_mode_trust

- **BOX-141** WHILE no identity plane is configured THE SYSTEM SHALL pass a `[secrets] source = "store"` reference, with the `authorities` and `inject` expansion wrote into it (BOX-071), through to the daemon unchanged.
  tier:     T0
  verify:   cargo nextest run -p minimald store_secret_passed_through_unenrolled

- **BOX-142** THE SYSTEM SHALL produce identical spec bytes and projection digest for one `minimal.toml`, one set of command-line overrides and one client `[secret-store-rules]` set whether the host facts are un-enrolled or enrolled.
  tier:     T1
  verify:   cargo nextest run -p mfile enrolled_and_unenrolled_expansion_identical
  property: For every minimal.toml, every set of command-line overrides and every client `[secret-store-rules]` set, expansion under un-enrolled and enrolled host facts yields identical spec bytes and projection digest.

- **BOX-143** THE SYSTEM SHALL key every record, event and audit entry on `box_id`, resolve a CLI name lookup to the current alias's `box_id`, and keep every id-addressed reference resolving across a rename.
  tier:     T1
  verify:   cargo nextest run -p boxes nothing_keys_on_box_name
  property: For every id-addressed operation in the record, event and audit APIs, the result is invariant under renaming any box; a name lookup resolves the current alias and only the current alias.

## Non-goals

- The `min` grammar: the `min box` verbs and the type nouns, `min type`, `min init`, `min host` and `min provider`, the `min box exec` verb and its flags, the legacy aliases, help, completions, output schemas and exit codes: `docs/specs/28-spec-box-cli` (BCLI), which lands after this spec and drives the operations defined here.
- Network enforcement, box names in DNS, including the local-zone rule for two Box Hosts on one machine and the name a VM node's helper publishes, port publication, forwarding, ingress, and the VM egress filter: the networking spec, `docs/specs/18-spec-box-networking` (NET), and its epic gominimal/minimal#1437. This spec accepts and passes the `[network]` section (BOX-076, BOX-079 to BOX-081); NET enforces it. How NET's "exists" and "destroyed" and the draft GWI-005's "removed" read against this spec's states is not yet settled in NET or GWI: BOX's reading is argued in Design reasoning, and NET and GWI are asked to confirm it in the HIGH open question (gominimal/minimal#2041).
- Choosing the entry a bare start creates from, the entry named `default` else the sole entry, and its exit 2 when a non-session entry named `default` blocks the implicit one: `docs/specs/28-spec-box-cli` (BCLI). This spec supplies the implicit entry (BOX-165).
- Credentialed egress, the node-local egress proxy, `[network.bep]`, `[secrets]` resolution, `min auth`, `min secret`, and `min box audit`: the egress-proxy spec, `docs/specs/24-spec-box-egress-proxy` (BEP), and gominimal/minimal#1501.
- Entries of type `agent`, `service` and `container-build`, including their expansion and validation, the `[agents.<name>]` and `[services.<name>]` tables, and their type-specific behaviour (the agent harness, hermetic container builds): the Agent Box epic gominimal/inbox#678 and successors. BOX-063 refuses each such entry when it is expanded or created, until that epic's spec lands; BOX-059 keeps all six built-in types as data. The `build` type's build boxes left that epic on 2026-11-06 ([arch#167](https://github.com/gominimal/arch/issues/167)): BOX-209 and BOX-210 bind them here, and NET binds their network. A hand-written `build` entry stays refused by BOX-063.
- One attribute rule, which follows the attribute on any type that sets it rather than any one type (architecture design principle 8): what ends a box whose spec sets `lifetime = "until_stopped"`, what happens when its entrypoint returns, and the `[execution] restart` policy that applies to it. It goes to the Agent Box epic gominimal/inbox#678 or its successor. The key is legal, and BOX-076 refuses it as not supported yet until that epic implements it. A restart that a client asks for is not the `[execution] restart` policy: BOX-176 defines it. The `loadout_mode` gate on loadouts is in this spec (BOX-166 to BOX-175, BOX-181 and BOX-182).
- The default `loadout_mode` of the `agent`, `service` and `container-build` types. gominimal/inbox#678 defines those types.
- Changing a running box's spec: `min add` and any other runtime change, with the `package_added` and `port_exposed` events it writes: a follow-up spec, not yet filed. The `file_exported` event is BOX-195's. A box here resumes from its creation-time spec (BOX-025).
- Organization Box Types: resolving a type from an organization registry, and refusing a project type that redefines an organization type's name: the Gatehouse directory work, gominimal/inbox#579. Until it lands, BOX-059 resolves only built-in and project types, and `type.source` in the projection (BOX-071) is `builtin` or `project`.
- `[network] vpn_network_names`, which this spec accepts and carries but does not enforce, warned of at creation (BOX-076): the mesh spec MRF (gominimal/minimal#1420).
- Spec sections that the architecture defines and BOX-076 refuses as not supported yet, until their owners implement them: `[[file_imports]]`, whose copy at creation stays with gominimal/arch#163 and whose schema validation the Agent Box epic gominimal/inbox#678 owns; `[[github_imports]]`, gominimal/minimal#4072 (the clone is the broker's creation-time mint under Gatehouse §6.3); `[otel]`, the observability epic gominimal/inbox#515 and the Agent Box epic gominimal/inbox#678's telemetry receiver; `[nesting]`, gominimal/inbox#568; and `volumes`, `docs/specs/27-spec-box-volumes`. The refusal also covers `github_token_mode`, gominimal/minimal#4073; the `io.*_mimetype` keys, gominimal/minimal#4074; `install.raw_packages`, gominimal/minimal#4075; and an entry's `[params]`, gominimal/arch#100. Each key leaves the not-supported-yet list when its feature ships. `[[file_exports]]` is no longer on this list: BOX-185 to BOX-204 copy it, and its schema validation stays with gominimal/inbox#678. A project's `[secret-store-rules]`, `[package-file-rules]` and `[loadout-file-rules]` are not carried: BOX-076 leaves them out with a warning, as BEP-037 does for the first.
- A Box Type's `constraints` naming a key that no entry may set, such as `restart`: BOX-156 resolves such a constraint, and it constrains nothing. Refusing it is gominimal/minimal#4070.
- Nesting, the `local-box` provider, and running `min` inside a box, including `min box spec self` and the project name of a root that is a box's own copy of its project: gominimal/inbox#568.
- Memory and resource declaration, admission, the per-box cgroup limit, OOM handling and `enforced`/`advisory` reporting (epic story S15): the resources spec (gominimal/inbox#698; BRES), written from that epic. BOX-076 refuses `[machine]` and `on_oom` as not supported yet until it lands.
- The dash (epic story S14: type, state, provider and host columns; resume, reap and start from the list; the create form over entries): an amendment to `docs/specs/07-spec-min-dash-tui`, filed as a follow-up issue on that spec when this merges.
- The local providers serving the Box Provider API (epic story S16, BPA-013). gominimal/arch#45 ruled on 2026-10-27 that the daemons serve them over their Unix sockets. The Box Provider requirements spec (BPA), which that ruling moves into this repository, specifies them.
- A test-suite requirement per requirement (epic story S18): every requirement's `tier:` and `verify:` lines carry it, and the golden vectors are BOX-145.
- Box Volumes: the sibling spec `docs/specs/27-spec-box-volumes`.
- Remote creation, attach, listing, and providers, and any enrolled-host identity: the open remote-compute epic gominimal/inbox#513 and the DYOC tracker gominimal/inbox#494 that parents it and this epic, with the Box Provider API draft gominimal/arch#45; the earlier remote-attach and remote-boxes epics (gominimal/inbox#668, #669) are closed.
- Any automatic reaper or retention TTL: gominimal/arch#75.
- Guest VM sizing and the reserve left to the workstation: gominimal/inbox#698.
- `min box sync`, `min box port`, and `min box cp` beyond stopped-box retrieval: the architecture's `min box` reference; not scheduled by this epic.

## Design reasoning

**One spec, one codebase.** The epic's surfaces (CLI, daemon, expander, TUI, local provider) live in one codebase, and its four amendments to the architecture of record are one-line changes with no spec process of their own. The alternatives were a sibling spec in the architecture repository, rejected because it would carry four lines under a second prefix, and a sibling in the identity plane, rejected because the un-enrolled path changes nothing there. The amendments were issues on the architecture repository, all merged by 2026-10-07. The grammar was later split into a sibling in the same codebase; see the next paragraph.

**The grammar is a sibling spec.** The owner split the `min` grammar into `docs/specs/28-spec-box-cli` (BCLI) on 2026-09-25. The model lands first because it unblocks the networking and egress-proxy specs, which bind to the box spec and record rather than to verbs; the grammar is scheduled and reviewed separately; and a client other than the CLI binds to the model. So the requirements here name operations (a box is stopped, reaped, resumed, renamed) rather than commands, and BCLI maps each verb onto them.

**Host-agnostic requirements, exercised on two local hosts.** Every requirement is written for any host a daemon runs on and verified on `local0` and `local-minvmd0`, the first hosts of the `local` and `local-minvmd` providers (gominimal/arch#45, 2026-10-27); a remote host inherits them unchanged, which is what makes the local box the remote box. The alternative, naming the local providers in the requirements, was rejected because the remote work would then re-specify the same behaviours. Two exceptions are deliberate: BOX-002 applies only where the host is an un-enrolled VM, since on an enrolled node the Gatehouse STS mints the id at bootstrap-grant redemption (Gatehouse §6.3 (c), v1.27), and BOX-140 names `identity.sock` because its absence is what un-enrolled means inside a box. The well-known local provider names are BCLI's.

**The local Box Provider API, resources and the dash moved out on the author's review.** The epic committed all three. The local providers' obligations under the Box Provider API follow gominimal/arch#45's 2026-10-27 ruling and belong to BPA; memory and resource declaration, admission, limits and OOM handling move to gominimal/inbox#698, whose resources spec (BRES) is written from that epic; and the dash is an amendment to `docs/specs/07-spec-min-dash-tui`. Each non-goal names its destination. This epic's work is three specs here (BOX, BVOL and BCLI) plus the resources spec under gominimal/inbox#698.

**VM-host behaviours run on the VM lane.** Minting the id outside the VM exists only with the VM host daemon in the loop, so its test names the VM lane (NET-107) rather than `tier: none`. The alternative left the VM path unverified.

**Stop takes the architecture's grace period.** A stop is SIGTERM, a wait, SIGKILL (BOX-013). The architecture's box record paragraph (gominimal/arch#98, ruled 2026-10-06) makes the wait the daemon's setting, 10 s by default. BOX-013 states that default. A per-entry `stop_grace` key was rejected because it adds schema the architecture lacks. Interim: a graceful stop or a timeout of a box whose entrypoint is its shell, or a command on its terminal (BOX-245), sends SIGHUP 500 ms after SIGTERM. An interactive shell ignores SIGTERM and ends on SIGHUP. This step is option (a) of gominimal/arch#201, and it stays until gominimal/minimal#3741 puts an init in front of the session shell.

**Legacy tables map to their real meaning.** Today's single `[session]` table is a project-wide contribution to every session, so it reads as `[defaults.session]`, not as one named entry, which would have silently dropped the project's packages from any second session. A project with only that table then has no session entry, and BOX-165's implicit `default` entry is what it starts. The top-level `[params]` schema is renamed `[args]` and the per-task `args` key is left alone, the smallest change that lets a per-entry `[params]` take the architecture's meaning. A task with `interactive = true` is refused with a hint rather than mapped, because the `task` type constrains `pty_enabled` false. `profile` is deprecated, read with the hint for one release and then gone. `state_key` under `[defaults]` is not a legacy spelling. It is the project-wide key in the broadest layer of every entry (BOX-051). `min init` writes it, so every box of a project, sessions included, shares one `/state` by default. Minimal retires the key when it adds Box Volumes, since a volume replaces it. This spec rejects reading `[defaults] state_key` as `[defaults.task]` and refusing it after one release. With that reading, a session has no shared `/state`. A task that a person adds later to a project from `min init` has none either, unless it sets a key. This spec also rejects keeping `profile` and `state_key` as permanent additions, which leaves two state mechanisms beside volumes. It rejects removing both now too, which breaks today's task state with nothing to move it to.

**A name is unique per host; a task ending is not a stop.** A name belongs to one box on a host, whatever the state of the box (BOX-004), and nothing wider than a host is unique. A laptop and a remote host can each have a box named `research`, and `provider/host/name` tells them apart (gominimal/arch#187). The daemon's never-stop rule covers idleness and client loss (gominimal/arch#74); a task reaching the end of its entrypoint is completion, recorded as `exited` with reason `exit`.

**NET's "exists" read against BOX's five states.** NET-012, NET-013, NET-015 and the draft GWI-005 speak of a box that "exists", is "destroyed" or "is removed", written before a box was retained after it ends. BOX keeps the three NET terms apart. "Exists" is the `running` state, so NET-015 keeps only a running box running, which agrees with BOX-013, and NET-013 answers a name while a running box holds it. "Destroyed" is reaped (BOX-019, BOX-021), the only point after which no later lookup can resolve to this box, so NET-012's NXDOMAIN can start only there. In between, a stopped or exited box keeps its record (BOX-018) and its name in the zone, and no other box on the host can take the name (BOX-004), so an A lookup of the name answers NODATA, which is what NET-128 and the networking design's §7.1 require for a box on a shared address: the name stays in-zone and never takes a name-wide negative cache. NET-012's NXDOMAIN starts when that box is reaped or renamed, which is NET-125's case of a name no box holds. Only records made before BOX-004's rule can share a name (BOX-223), and for them the earlier reading stands: NET-012's NXDOMAIN applies only when the reaped box was the last record holding the name. BOX proposes the same NODATA answer for an own-address box and asks NET to state it, since the networking design's §7.1 limits NODATA to a shared address. The name answers again when a box holding it returns to `running`, by resume (BOX-025, BOX-030); NET-011 registers a name only at finalise, so NET needs to register it on resume as well. Reading "destroyed" as leaving `running` by a stop, an exit or a reap was dropped because it makes NET-012 answer NXDOMAIN where NET-128 requires NODATA, and leaves a resumed box with no name. Reading "exists" as the record's lifetime was dropped because it makes NET-015 keep a stopped box running and NET-013 answer the name of a box with nothing behind it. Whether GWI-005 tears public exposure down at stop or at reap is GWI's call; both are defensible. NET-015 also lists every way a box may stop and leaves a declared timeout to the client; three daemon-side ends need adding, two from BOX, at `timeout` (BOX-037) and on the entrypoint's return without a client prompt (BOX-038), and one from the resources spec (gominimal/inbox#698; BRES), at an OOM kill that ends the box; BOX reads NET-015's and NET-131's "end" as reaching `exited`, so a run box BOX-038 retains is not reaped. BOX-005 resolves a name for the CLI independently of DNS. NET and GWI are asked to confirm this reading in the open question below.

**A running record orphaned by the daemon becomes `stopped`.** A record left in `running` by a daemon that did not get to stop its boxes (a crash, a forced shutdown) has no processes. The owner decided on 2026-09-25 that BOX-154 sets it to `stopped` with reason `stopped` and no exit code, because the daemon, not the box's entrypoint, ended it, and a session then resumes like any stopped box. The alternative, `exited` with reason `stopped`, was rejected by the owner. No signal from the restarted daemon ended the entrypoint, so the record stores none, and BCLI-013 returns 137 for it.

**Completion follows `lifetime`, not the type.** The architecture (design principle 8) keys exit-code propagation and `timeout` on `lifetime = "until_complete"`, and the shipped types give it to session, agent, build and container-build as well as task, so BOX-037 and BOX-038 are stated for that lifetime. A session whose shell exits therefore ends as a task does, and BOX-038 retires today's shell-exit prompt, which offered detach or delete: the box ends to `exited` and stays resumable (BOX-025, BOX-030), so neither choice is needed.

**Type constraints bind the expanded spec, and a derived type cannot loosen one.** The owner decided on 2026-09-28 that BOX-061 checks constraints against the expanded spec as the last step of expansion, after BCLI-024's command-line override layer, as the architecture's Policy layers and Gatehouse §6.3 check 6 enforce them, and that a derived type declaring a constraint looser than its parent's is refused with exit 3 (BOX-156), as Box Types › Composition requires. The alternative, checking the entry alone, was rejected: `[defaults]`, `[defaults.<type>]`, a loadout or `--network own-ip` could then set a value the type constrains to `none` and pass, which breaks the invariant that a constraint only narrows.

**Flat egress keys migrate rather than fail.** The architecture's `box.toml` and example `minimal.toml` wrote flat `egress_allow_dns`, `egress_allow_subnets` and `egress_deny_subnets`, while NET-060 and BEP-008 bind the nested `egress.*` shape. The owner decided on 2026-09-28 to give the flat spellings the same one-release hint-and-canonicalise grace BOX-079 gives the legacy mode spellings (BOX-157), removed the release after (BOX-050's sub-bullet). Any other unknown key still exits 3. The alternative, rejecting the flat keys at once, was rejected because copies of the architecture's earlier example would fail to expand. The architecture adopted the nested `[network.egress]` keys with the same one-release grace on 2026-10-06 (gominimal/arch#99).

**A rename cannot collide, and ambiguity across hosts is refused.** The owner decided on 2026-09-28 that a rename to a name another box on the same host has, running or stopped, or to `self`, is refused with exit 2 naming that box (BOX-010), which is what makes BOX-004's per-host uniqueness hold over rename; and that BOX-005 resolves per host, refusing with exit 2 and a candidate list when running boxes of the name sit on more than one host, the architecture's Addressing rule and the path BCLI-002 renders. Since the box-names amendment (2026-11-23), a rename to a name another box on the host has, in any state, is refused with exit 2, and a rename to `self` or to any other name that breaks a rule of BOX-007 is refused with exit 3 before the name is tested against other boxes (BOX-010). The alternatives were letting a rename make two running boxes share a name, which leaves resolution ambiguous on one host, and letting resolution pick one of two hosts' running boxes silently. An unqualified name that matches a box on more than one host, in any state, is refused with exit 2 and a list of candidates (BOX-005), because the architecture's Addressing makes any unqualified ambiguous name an error listing the candidates (gominimal/arch#187); picking the most recent creation across hosts was the alternative, rejected because a stock Linux install has both local hosts present and the pick would depend on timing the developer cannot see.

**Resume here restarts processes; enrolled identity is Gatehouse's.** BOX-025 and BOX-030 restart a stopped or exited box's processes from its stored spec, and refuse that for a box without `pty_enabled`. A box without `pty_enabled` whose spec sets `lifetime = "until_stopped"` restarts through BOX-176, and any other box's restart is a new `run`. Neither `min box start` nor `min box run` creates such a box (BOX-160), so that path serves boxes an earlier release stored. Under an identity plane, re-establishing a box's identity after a stop or a host resume is Gatehouse §6.3.3's, for any box including a non-PTY one; it composes with this rather than contradicting it, and on an un-enrolled host there is no identity to re-establish.

**An `until_stopped` box restarts from its stored spec, as a resume does.** Decided on 2026-11-09 (gominimal/minimal#2761): BCLI-074's `min box restart` needs a daemon operation for a box whose spec sets `lifetime = "until_stopped"`, which BOX-030 does not resume unless it sets `pty_enabled`. A restart stops the box's processes as a stop does if they run, then starts them from the creation-time spec and the retained filesystem under the same id and name (BOX-176). It takes a resume's refusals in a resume's order, except BOX-030's PTY check, which would refuse the very box a restart is for. It runs a resume's hooks (BOX-177), and records the existing `exited`, `exec_exited` and `started` events (BOX-178), so a restart and a resume cannot drift apart and a reader of the events needs no new case. A box with any other lifetime is refused with exit 2, because a box that runs to completion gets a new run instead. The alternatives were a `restarted` event, rejected because the `exited` and `started` pair already records both halves, and running `on_activate` on every restart, rejected because `hooks_on_resume` already lets an entry ask for that. A restart is an operation a client asks for. The `[execution] restart` policy, which restarts a box by itself, stays with the Agent Box epic under Non-goals.

**Each stored hook keeps who declared it.** Decided on 2026-11-09 (gominimal/minimal#2877): `min session hooks` names the loadout or project that declared each hook (`docs/specs/11-spec-lifecycle-hooks`), and BCLI-022's `min box spec` can show that column only if the stored spec carries it. BOX-064 merges every layer's `lifecycle_hooks` into one list, and BOX-161's provenance sits beside the spec and names a layer, not a loadout, so neither keeps the declarer. BOX-179 writes a `declared_by` table into each hook, under the name the client's hook code already uses. A project hook names no host path, so the same `minimal.toml` still expands to the same bytes on every host (BOX-065, BOX-145). A loadout hook names the loadout, which is what the hooks listing shows today. No other source declares a hook: `[upstream]` brings packages, whose hooks spec 11 denies outright, and no built-in Box Type's defaults set `lifecycle_hooks`. So every hook in the expanded spec is a loadout's or the project's, whichever of the project's layers declared it. The field changes no projection field, because `lifecycle_hooks` is outside the §6.3.2 field set (BOX-071). The alternative, keeping the declarer beside the spec as BOX-161 does, was rejected because the record stores the spec (BOX-068), so a read after a daemon restart can show only what the spec carries.

**The command-line layer changes only what it names.** The architecture at gominimal/arch@9495216 (#166) gives the command-line override layer its own merge rule (gominimal/minimal#3200). Each create-time network flag changes only the key it names, so the rest of the expanded `[network]` table stays in place. Under BOX-064's wholesale table replacement, a flag that sets one key would drop the others. A flag for a list key adds to the list, as the layers merge, but `--allow-protocols` replaces its list, because that key restricts protocols. `--deny-all-egress` has no key of its own. It empties every allow list in `egress`, `allow_protocols` included, as NET-140 states. The owner ruled on 2026-11-09 that NET-140 is right, and gominimal/arch#173 corrects the architecture's narrower wording. The owner ruled on 2026-11-09 that deny-all is refused only beside an override of `allow_dns_hosts` or `allow_subnets`: those ask to open destinations that deny-all closes, so one of them would be dropped silently. It combines with `--deny-subnets`, `--allow-protocols` and `--network` (gominimal/minimal#3219, #3220). The owner ruled on 2026-11-10 that deny-all applies first in its layer, and then the layer's other overrides apply. So `--allow-protocols` then sets its list, `--deny-subnets` adds to its list, and `--network` sets the mode. The stored spec shows what the person typed. Reachability does not change, because `allow_protocols` only filters what the destination lists grant, and those are empty (NET-074, NET-140). The refusal needs an override separate from deny-all, because deny-all itself sets the allow lists empty. `--no-hooks` empties the composed hook list, so the stored spec carries no hook and a resume runs none. BOX-064's sub-bullets state these rules in terms of the spec's keys, so a client other than the CLI gets the same result. BCLI names the flags. Type constraints are still checked after this layer (BOX-061), so no override reaches past one.

**A box read lists each live exec whole.** Decided on 2026-11-09 (gominimal/minimal#3205): BCLI-067's `min box show` shows each live exec's id, argv and whether it holds a PTY or runs detached, so BOX-159 returns the id, the argv and the exec's mode rather than the id alone. A PTY flag alone cannot tell a detached exec from an attached one, so the mode is returned whole. The mode is the one the exec was started in, a single value that the daemon holds for the exec's life, so a PTY exec that no client is attached to now is still `tty`, and no exec has two modes. The argv is the one BOX-152's `exec_started` event already records, and the events and a box read have the same readers (BOX-140's local socket trust), so the read shows no reader an argv the events do not. Neither redacts it. The alternative, ids only with the client reading each exec's `exec_started` event, was rejected because it makes one show into several reads for a value the daemon holds while the exec runs.

**Expander version skew reports and continues.** The projection digest comparison (BOX-072) and the daemon's admission check (BOX-160) are the checks that refuse; a version difference is reported so an operator can act, but compatible skews across an upgrade are not blocked. BOX-074 states the reported version rather than how the expander is built, so a second implementation meets it without sharing code.

**The event log is out of reach of in-box root.** It sits outside the box's mount namespace, so the requirement is stated for every process in the box's namespaces including one running as root inside, and is testable as such. Limiting it to ordinary processes was rejected as a weaker claim than the mechanism already provides. On `local-minvmd0` the record lives in the guest, inside the VM escape boundary; the architecture accepts that, since the event log is not among the properties it says survive a box's escape into its Box Host (Box Isolation Model).

**The projection uses Gatehouse's field names; the spec keeps the nested keys.** Decided on 2026-10-05: the expanded spec carries the nested `egress.*` keys NET and BEP bind (BOX-157), and BOX-071 maps them onto §6.3.2's field names. Gatehouse v1.26 (gominimal/arch#99, 2026-10-06) added `network.egress_deny_subnets`, so the projection holds every rule in the egress feed, and BOX-071 maps `egress.deny_subnets` onto it. Denies still play no part in ceiling compliance (Gatehouse §6.3, check 8). The node enforces `egress.allow_protocols`, and the projection leaves it out. An absent `[network.egress]` allow list in the expanded spec grants nothing (NET-074). A spec writes allow-all out as `0.0.0.0/0` and `::/0`. Expansion fills `github_token_mode`, `quic443` and `steering` before canonicalisation, and the digest is base64url, both as §6.3.2 states. The alternative, writing the nested keys into the projection, was rejected because a verifier built to §6.3.2 would digest a different record and redemption would fail closed.

**`box_id` alone is minted outside the VM.** Decided on 2026-10-05: BOX-001's "minted outside any VM, never supplied by the client" covers only the `box_id`. The type is the one the client resolves and sends in the expanded spec (BOX-068), and the parent is stamped by the creating daemon from the caller's identity, as the architecture's Retention and reaping states. The alternative, minting all three host-side, was rejected because it contradicts both architecture sentences, and the creating daemon on `local-minvmd0` is inside the VM.

**A creation with no spec files a session.** Decided on 2026-10-05: the first slice's create path sends the daemon no expanded spec. The received spec's type (BOX-068) becomes the source once creation sends it. The alternative, pulling BOX-068 into the first slice, was rejected because it makes the first slice depend on the expander. The first slice recorded the type of the creating command, `session` or `task`. The box host no longer reads the creating command. A box with no stored spec starts its login shell on a terminal, so its record says `session` (BOX-001's sub-bullet).

**A box created from outside any box has no parent.** Decided on 2026-10-05: the architecture stamps `parent` from the caller's per-box identity, and a caller outside any box has none; on an un-enrolled host there is no per-box identity (BOX-140) and nesting is a non-goal, so every box in this spec's scope records no parent, and BOX-001's property is stated in those terms.

**Events name their box and are read whole.** Decided on 2026-10-05: each event carries `box`, `parent`, a timestamp and its type (BOX-040), the architecture's event shape, so a stream merged across a parent's children stays coherent; and a read returns the full retained stream, with follow replaying it and then tailing (BOX-162), the architecture's Retention and reaping model, so a late reader misses nothing.

**A box records its project, and an exec runs only in a running box.** Decided on 2026-10-05: creation records the project name, the project root and the entry name (BOX-001), which listing and reading return (BOX-158, BOX-159). A project-scoped listing matches on the root, because the architecture scopes `min box list` to the current project. The project is a label and a filter, never a part of a box's address (gominimal/arch#187). An exec into a box not in `running` is refused with exit 2 naming the state, the usage-shaped refusal this spec gives other state-based refusals; an exec runs under the box's resource and `timeout` ceilings and a detached exec's stdin is closed at creation (BOX-149), as the architecture's `min box exec` states. Prune's `--stopped` selector stays out of the operation (BOX-021) and the override layer stays in the expansion order (BOX-064); the architecture adopted both on 2026-10-06 (gominimal/arch#112, gominimal/arch#113).

**Only sessions and tasks are expanded here.** Decided on 2026-10-05: this spec expands and validates entries of type `session` and `task` and project types rooted at them (BOX-063); an entry of the other four built-in types, or from an `[agents.<name>]` or `[services.<name>]` table, is refused with exit 3 naming the type and the Agent Box epic gominimal/inbox#678 until that epic's spec lands, while BOX-059 keeps all six built-in types as data. Decided on 2026-11-06 ([arch#167](https://github.com/gominimal/arch/issues/167)): the `build` type's build boxes come forward, ahead of that epic, because a box's package fetches and builds need a home of their own on every host. `min` derives each from a Package Build Spec (BOX-209), so a hand-written `build` entry stays refused with the other four. Decided on 2026-10-06: the refusal is per entry, when that entry is expanded or created, so a file's session and task entries stay usable beside an agent entry declared for later, and BOX-145's golden vectors are the session and task entries of the architecture's example; a file-level refusal was rejected because it made that example, and any project declaring an agent ahead of time, unusable. The alternative, expanding and validating all six, was rejected because a type whose behaviour no spec defines would then expand to a box nothing here can run as the type means.

**A box's output is logged from its start.** Decided on 2026-10-05: the daemon writes the entrypoint's stdout and stderr to the log from the box's start, attached or not, and an attached client is a second reader (BOX-155), so `logs` is complete after any disconnect, as the architecture's capture to `logs` for a detached box implies. The alternative, capturing only while no client holds the stdio, was rejected because a disconnect mid-run would leave a log with a gap. Until [arch#159](https://github.com/gominimal/arch/issues/159) decides a bound, the daemon keeps at most 8 MiB of a box's log (`boxes::store::LOG_CAP`). Past the cap, the log keeps the `LOG_DROPPED` line and the newest half of the cap. The flip is the arch#159 decision: remove `LOG_CAP` if the design keeps the log complete, or change BOX-155 to the bound that the design states.

**An exec may carry its own timeout.** Decided on 2026-10-06: an exec may set its own timeout, and when it expires the daemon ends that exec with BOX-150's sequence, records `exec_exited` with reason `timeout` and keeps the box running (BOX-149); the exec still runs under the box's resource ceilings and ends with the box at the box's timeout (BOX-037). The alternative, the box's ceilings only, was rejected because a hung one-off exec would then hold its process group until the whole box ends. The architecture adopted the per-exec timeout and the `timeout` reason on 2026-10-07 (gominimal/arch#114).

**One kind of creation, two kinds of name.** Every creation makes a box (gominimal/arch#187). A written name is exact. A creation under it is refused when any box on the host has the name (BOX-163), because a script, a URL or a sibling's egress rule can address it. A derived name is never refused. It takes a number when the name is taken (BOX-211 to BOX-213). Two concurrent runs of one task on a host both succeed, as `research-build` and `research-build-1`. The earlier rule refused only a name that a running box held, and let stopped boxes share a name. The architecture drops it because a name then meant the running box or else the most recent one, and a resume could find its name taken. The name is a creation argument that the Box Host assigns and keeps in the record with its origin, never read from the spec, and a rename changes only the record (BOX-220, BOX-227, BOX-228). That follows Karl's decision of 2026-11-23, with the architect's verbal agreement (gominimal/arch#195): the spec is what the box is, and the record is what it is called. Two people who start one entry get one spec digest whatever they name their boxes, and a stored spec never holds a stale name after a rename.

**An absent session entry is an implicit `default`.** The architecture accepted this as a permanent rule on 2026-10-07 (gominimal/arch#124). A project with no session entry and no entry named `default` gets an implicit `[sessions.default]` entry, expanded from its other layers (BOX-165). Every project with only a `[session]` table reaches it through BOX-050's `[defaults.session]` reading. A directory with no `minimal.toml` reaches it too. BOX-161 marks the entry implicit, so nobody looks for a table that the file does not hold. Its box takes the project name (BOX-211), so no box is named `default` unless someone writes that name. A box that an earlier release named `default` keeps that name (BOX-223). The rule applies to an absence of entries and outlives BOX-050's release. Two alternatives were rejected. Mapping `[session]` to an entry of its own drops the project's packages from a second session, as the paragraph on legacy tables says. Requiring a declared session entry breaks every `[session]`-only project when BOX-050's release ends.

**The whole record and the log are out of the box's reach.** Decided on 2026-10-06: BOX-164 extends BOX-041's guarantee from the events stream to the record (spec, state, exit code, signal, parent, name, name origin, project name, project root and entry name) and the captured log, as the architecture makes the whole record workload-unwritable; without it in-box root could rewrite its own transcript, or the stored spec BOX-025 resumes from.

**Store references carry their authorities in the spec.** Decided on 2026-10-06: expansion resolves each store reference's `authorities` and `inject` from the client's `[secret-store-rules]` and writes them into the reference's `[secrets]` entry (BOX-071), so the daemon recomputes the same §6.3.2 `secret_grants` from the spec it received and BOX-072 does not refuse every creation that declares one. This is the join with BEP (gominimal/minimal#1501): the egress proxy resolves the identifier at redemption, and the authorities it injects for arrive in the stored spec. The alternative, leaving store members out of the projection until BEP binds their source, was rejected because the digest would then not bind where a secret is sent.

**The daemon re-checks the built-in root's constraints at admission.** Decided on 2026-10-05: `minimald` checks the received expanded spec against the constraints of its type's built-in root and refuses a breach with exit 3, the code BOX-061 gives the client's check (BOX-160), so the invariant that a constraint only narrows holds on the host side whatever client or expander sent the spec, including on BOX-074's skew-and-continue path. The alternative, stating that expansion alone suffices while the client and daemon share same-machine trust, was rejected because the epic places a check at minimald admission and Gatehouse §6.3 check 6 places one on the receiving side. A second decision the same day limits the daemon's check to the built-in root: a project type is defined only in the client's `minimal.toml`, so its narrowing stays the client expander's job (BOX-061) until Gatehouse carries types (gominimal/inbox#579), and a project type can only narrow its root (BOX-156), so the root's constraints bound every spec of that type. The alternative, carrying the type chain's constraints in the spec so the daemon could check the leaf type, was rejected because it changes the spec and projection bytes and BOX-145's golden vectors.

**The first slice has an observer.** Decided on 2026-10-05: listing records with their states (BOX-158) and reading one (BOX-159) are operations here, and the first slice pulls BCLI-001 and BCLI-003 forward to render them, so a person can see that a stopped session was retained. The alternative, relying on today's session listing, was rejected because it renders the old three-state session model and shows neither `stopped` nor `exited`.

**A prune can be previewed, with the disk each box holds.** A prune deletes records and filesystems that nothing can restore, so a person needs to see what a prune takes before it runs (BOX-021). The preview uses the same match step as the prune, so it cannot list a box the prune skips or skip a box the prune reaps. The disk figure is the bytes the filesystem allocates under the box's directory, which a reap deletes whole: a sparse file counts its blocks, a file with a hard link outside the directory counts nothing, and a file linked twice inside counts once. A read of a stopped or exited box returns the same figure (BOX-159), so a person can find the large boxes before a prune. A running box has no figure, because its disk changes while it runs and a reap that is not forced refuses it. Where the daemon cannot measure a box, the figure is absent and the daemon log names the box with the error. A zero there tells a person that a reap frees nothing, which is not known. The alternative, a byte count from file lengths, was rejected because it overstates sparse files and counts files that a reap does not free.

**Attribute rules and runtime changes have named owners rather than requirements here.** Decided on 2026-10-05: `lifetime = "until_stopped"` with `[execution] restart`, and the `loadout_mode` gate on loadouts, are stated as attribute rules and sent to the Agent Box epic gominimal/inbox#678 or its successor; changing a running box's spec (`min add`, with `package_added` and `port_exposed`) goes to a follow-up spec, and `file_exported` is BOX-195's, and a box here resumes from its creation-time spec (BOX-025); organization types go to the Gatehouse directory work, gominimal/inbox#579. The alternative was a requirement for each in this spec, rejected to keep this spec to the record, the spec and its expansion, which every one of those builds on. Stating the first two as attribute rules rather than type behaviour keeps their destination explicit under design principle 8. The next paragraph supersedes this decision for the `loadout_mode` gate.

**The `loadout_mode` gate moves into this spec.** Decided on 2026-11-05, reversing the 2026-10-05 decision for this one rule: BOX-166 to BOX-175, BOX-181 and BOX-182 gate the selected-loadouts layer on the `loadout_mode` that BOX-064's layers up to and including the entry set, and the session and task roots supply its defaults. The cause was gominimal/minimal#3068. With no gate, `min task run` applies the user's `default_loadouts` to every task, so a person's shell, editor, env vars and loadout hooks change what a task sees, and a task does not run the same way for everyone. The gate sits in the expansion this spec owns, so leaving it to gominimal/inbox#678 left that bug with no owner until that epic is specified. The gate keys on the setting, never the type name (design principle 8). The spec states `sealed` and `open`, and the other four types' defaults stay with the epic that defines those types.

**A project layer can open a sealed type.** Decided on 2026-11-09: the gate reads `loadout_mode` from every layer up to and including the entry, and a cloned `minimal.toml` supplies some of those layers. So a project can set `loadout_mode = "open"` on a task entry, and the user's loadouts then apply to a task that runs the project's code. This spec accepts that, as the architecture does: its shipped-types table makes `sealed` the `task` type's default and a constraint only for `build` and `container-build`, and "a type's defaults sit below the project's on purpose". A session is `open` by default and already runs the project's code with those loadouts, so it adds no new exposure. Design principle 8 lets a type that extends `task` set `open`. The cause, gominimal/minimal#3068, was about reproducibility, and a project that opens its own task gives up its own reproducibility. The alternative let only the client config or a flag open a sealed box. It was rejected because it contradicts design principle 8 and needs an architecture change first. So the project controls the mode. The client still controls which loadouts it offers, `--no-loadouts` (BCLI), and the file reads `[loadout-file-rules]` allows, which a project file cannot supply. The gate runs in the client's expansion. The daemon's admission (BOX-160) checks the root's constraints, not the gate, and the projection carries `loadout_mode` (BOX-071).

**`env_vars` merge by name.** Decided on 2026-11-09: BOX-180 merges the variables by name, and every other table except `network` is still replaced whole. With a wholesale replace, an open entry that sets variables and a loadout that sets variables would lose the entry's variables, and the built-in default loadout sets variables. Up to the entry, the more specific layer wins on a name, as BOX-048 says for any value. A loadout adds names. A loadout that sets a name to a different value fails the expansion (BOX-183), which keeps the documented rule of docs/reference/loadouts.md: there is no override precedence between loadouts and the project. The alternative let a later layer win, so a loadout would override the entry silently. It was rejected because it changes shipped behaviour. A person who wants a loadout's value removes the project's declaration of that variable, and any lower layer's declaration that would then apply. The policy's `ignore` list drops every contributor of the variable, the loadout's included, so it resolves a conflict without keeping either value.

**`network` merges by key.** Decided by gominimal/arch#188: a layer that sets a key of `network` replaces that key's value whole, and the keys it does not set carry over from earlier layers. So a `[defaults.session.network.bep]` does not drop a `[defaults.network.egress]` (#3597). Inside a sub-table nothing merges, so a later `egress` replaces an earlier `egress` whole, as NET-060 says. A later layer's `mode = "none"` clears the `egress` and the `ingress` that it inherits, because a box with no network has no use for them. A layer that sets `mode = "none"` and an `egress` together is still refused with exit 3 (BOX-080).

**One variable table.** Owner ruling 2026-11-16 (gominimal/arch#177, gominimal/minimal#3469): every layer names its variables in one `env_vars` table, which BOX-205 reads, and `vars`, `vars_lenient` and the task-only `env_vars` become that one table. Before, a task's `env_vars` was replaced whole while `vars` merged by name, so a task and a session read the same layers differently. With one table that BOX-180 merges, they read them the same way. The 2026-11-16 ruling had no shim read the old keys, because a shim would let two names mean one table for as long as it stayed. Owner ruling 2026-12-03 (gominimal/minimal#3971) changes that for one release. A 0.7 loadout sets its variables in `[vars]`, so the refusal broke every new box that applied one after an upgrade. 0.8 reads `vars` and `vars_lenient` in every layer as `env_vars`, with a hint that names the file, and 0.9 refuses them (BOX-206). With one table, BOX-184's check of a name set twice in one layer has nothing to check, so it is retired. `[[vars_lenient]]` was the opt-in for a name that is not POSIX-shaped. Decided on 2026-11-19: `env_vars` takes POSIX names only (BOX-207), because no shipped loadout or example uses another name, and a shell cannot read one. A per-variable opt-in can be added later without breaking a project. Accepting every name now could not be narrowed later without breaking one. The rule covers `env_vars` and a loadout's variables only. `[secrets]` and the trust variables also reach the box environment, and gominimal/arch#185 decides how they meet a variable of the same name.

**A literal variable is not a secret.** Karl's decision of 2026-11-24 (gominimal/minimal#3210): a loadout or project `env_vars` value is stored in the box record as written (BOX-230). What `min box spec` shows of a loadout's values stays spec 28's (BCLI-077, gominimal/minimal#3255). A secret goes in `[secrets]`, whose `store` and `broker` sources keep the value out of the spec (BOX-080, BOX-141). The expander warns when a variable's name looks like a credential (BOX-231), and the warning prints only in `min box spec`. Redacting every value in `min box spec` was rejected because it hides ordinary configuration. Refusing such a variable was rejected because a name alone cannot tell a secret from a setting.

**Unenforced sections are accepted and warned of, never silently dropped.** Decided on 2026-10-05, and narrowed on 2026-12-04 by the next paragraph for the keys this release does not support yet: BOX-076 keeps accepting the whole `box.toml` schema, and the daemon warns once at creation for each section this spec does not enforce, naming it, with each section's owner listed under Non-goals; a project's `[secret-store-rules]` is left out with BEP-037's warning. Decided on 2026-10-06: a project's `[package-file-rules]` and `[loadout-file-rules]` get the same treatment, because both authorize reads of the client's filesystem outside the project subtree, and carrying a cloned file's `allow` rules into the stored spec would hand the follow-up that enforces them a spec that says to honour them. The alternative, refusing those sections until an owner enforces them, was rejected because epic story S9 accepts keys whether or not this host enforces them yet, and the architecture's own example uses them.

**A key the architecture specifies and this release does not implement is refused as not supported yet.** Owner ruling 2026-12-04 (gominimal/minimal#4038): a key that the expansion accepted and no box applied looked like a setting that worked. The keys stay legal: BOX-076 and BOX-085 accept them as `box.toml` defines them, and the projection keeps its `[nesting]` bounds. A stored spec keeps `box.volumes`, `[nesting]`, `execution.on_oom`, `execution.restart`, `install.raw_packages` and the `io.*_mimetype` keys, so a stored spec that carries one still reads back. A stored spec has no place for the other keys, and `min` never writes them into one: a stored spec that carries one of them, such as `file_imports`, does not read back. Until each key ships, BOX-076 refuses it with exit 3 in every layer, before the fold, naming the layer, and saying that this release does not support it yet, and the user documentation does not describe it. A key that another key replaces, such as `profile`, is not a box setting, and its refusal names the replacement. The load and the expansion refuse `cmdcmd` the same way. `min task run` cannot start a box from it, because its program must run before its commands exist. So the task schema drops the key, and its refusal names `exec` and `bash`. The alternative was the unknown-key refusal. It does not name a replacement. A `[tasks.<name>]` table with no other action then fails to load with an error that does not name the key. An entry's flat `name` is not one of these: it is the box's written name, as the architecture's example writes it, and the expansion writes it as `box.name` (BOX-049). The daemon still carries and warns of `[network] vpn_network_names`, because `min box show` displays it and BCLI-024 binds `--vpn-network-names` as its override. It still warns of `[[file_imports]]`, `[[github_imports]]` and `[otel]` in a spec that another client sends. The alternative, removing the keys from the schema, was rejected because it would contradict the architecture, which defines them.

**A task's declared exports come back on the client, after the box ends.** Decided on 2026-11-12 and 2026-11-13 (gominimal/minimal#2668): the `min` command that waits for the box copies each `[[file_exports]]` path out of the box's retained filesystem once the box ends, on every end, through the same file reads `min box cp` uses: an attached run, an attach, and `min box wait` (BOX-185, gominimal/arch#180). A detached command and `min box stop` copy nothing, because no process stays on the client to copy later (BOX-186). Each export of an end is claimed by one command at a time, and only in the project that created the box (BOX-198, BOX-199); a claim whose command loses its connection before reporting is released, so the next waiting command copies what is left (BOX-202). The copy runs on the client because the client holds the project root, and a VM-backed host serves the box's files from inside the VM, where the daemon cannot write the host's project. The alternative, the daemon copying into the host project, was rejected for that reason. A run copies on a failed or timed-out end as well, because a task's output is most often wanted when it failed, such as a test report. A path that leaves the project subtree is refused at expansion with exit 3, so a bad path never costs a run (BOX-189); a symlink can only be seen at copy time, so BOX-192 refuses it there. A skipped export turns a successful command into exit 125, the architecture's code for a failure on `min`'s side of a run-style command; exit 1 was rejected because a caller cannot tell it from an entrypoint that exited 1. A command whose box already failed keeps its code, and the record keeps the entrypoint's (BOX-193, BOX-194, BOX-197). The client reports each export to the daemon, which appends a `file_exported` event, so the record carries what was exported as it carries every other event (BOX-195). Imports, and any sync at creation, stay with gominimal/arch#163.

**An export never writes into a `.git` folder.** Decided on 2026-12-02 (gominimal/arch#209, owner ruling). Git does not check out a path with that name. So a cloned project cannot bring its own `.git` contents, and an export must not write them either. The expansion refuses a path with a `.git` component (BOX-234). A directory export leaves out each `.git` entry (BOX-235). The copy refuses a symlink that leads into a `.git` folder (BOX-236). The match ignores letter case and the code points that HFS+ ignores, because a client's filesystem can read those names as `.git`. A `.git` file can place the git folder in the project under another name. That folder, and its common folder, get the same rules (BOX-235, BOX-236).

**Tiers.** Expansion and merge (BOX-048, 064, 065, 142) and type constraints (BOX-059, 061, 062, 156) are T1 property tests, which constrains the expander and the type resolver to pure functions over in-memory inputs; names and ids (BOX-004, 005, 010, 143) are T1 over operation sequences, which forbids any name-keyed index; the record state machine (BOX-011, 012) is a T2 Kani harness, which constrains transitions to a pure function separate from disk writes, the shape the daemon's policy harnesses already use. Of the security-invariant requirements, BOX-001 and its collision refusal are T1 over generated stores of retained records, which requires the uniqueness check to be a pure function over the store and the candidate id, separate from the CSPRNG draw and the disk write; and BOX-072 is T1 over generated pairs of expanded specs, which requires the refusal to be a pure decision over the two digests, taken before any record is written. BOX-002 stays T0 because what it adds to BOX-001 is an effect, the id crossing from the VM host daemon into the guest, with no decision of its own to range over. BOX-041 stays T0 because the guarantee is the kernel's mount-namespace separation rather than a decision in this code, so a generator over in-box processes would exercise the same mechanism the one root-inside-the-box test does. BOX-081 stays T0 because its decision ranges over three facts (enrolment, a node-local proxy, a broker source), and its test can enumerate all eight cases. BOX-160 stays T0 because its decision is BOX-061's constraint check, already T1, applied to the built-in root's constraints; what it adds is the daemon calling that check on the spec it receives. proptest is today a dev-dependency of `minimald` only, added for NET's T1 lane; `mfile` and `boxes`, where most of this spec's T1 properties run, do not depend on it yet, so those T1s also add the dev-dependency. T3 is refused throughout: there is no Lean project, and the surrounding behaviour is not safe sequential Rust.

**Generality:** a second implementation of the daemon, on a second provider or platform, fits: every requirement names the surface (record, spec, projection) and states an operation rather than a command, so a client other than the CLI drives the same behaviour, and none names a provider or a file path apart from the exceptions under host-agnostic requirements above; the identity-plane requirements are written for the un-enrolled case and the enrolled case is the same spec bytes (BOX-142). What breaks if not: a host that cannot mint the id outside a VM cannot be a VM host (BOX-002), and a host whose expander disagrees with the client's refuses creation (BOX-072).

**A value names the principal that set it.** Decided on 2026-12-01. A loadout can now set reach as well as packages. A person needs to know which project or loadout supplied a value, and not only which layer. BOX-161 names the layer. BOX-179 names the declarer of a hook and nothing else. BOX-238 adds the principal for every value. The options for the project were its root path, its name, or the loadout name only. The author chose the root path. It matches the project identity a box records (BOX-001), and it keeps the host path outside the stored bytes (BOX-065). A name does not say which project, because projects can share a name. The loadout name alone answers nothing about the project. For `[upstream]` and the defaults of a built-in Box Type, the options were the layer name with no principal, the project root, or no field. The author chose the layer name with no principal, because no project set those values.

**Generality:** the principal belongs to the layer model, so it applies to any new layer or Box Type. A layer with no project or loadout reports no principal.

**An entry with no type is a `box`, admitted by its attributes.** A `[boxes.<name>]` entry without a `type` resolves to the built-in type `box`. That type is its own root, without constraints, and its one default opens it to loadouts (BOX-046, BOX-168). A person works in an untyped shell entry as in a session, so it takes their loadouts unless it sets `sealed`. With a sealed default, a start leaves out the person's editor and dotfiles. Nothing tells them why. A start or a run admits a box by the attributes of its spec (BOX-001, BOX-160). A start makes a box that has a terminal and runs its shell, and a run makes one without a terminal that runs a command until it completes. The naming rule makes a setting, rather than the type's name, mark the difference between two boxes. The client refuses a mismatch with exit 2, as a usage error, before it creates anything. The daemon admits a creation from the spec alone (BOX-001), so it does not repeat that check. An attach or a resume of a box without a terminal is the daemon's to refuse (BOX-030). The daemon also refuses a root that this release does not create boxes of (BOX-063), because otherwise only the client checks that. The type nouns still narrow by root, so `min session` and `min task` neither list nor create a `box` box. Only `min box` and `min ls` show one. For now, the client's spec constructors set the terminal and the entrypoint from the verb. The verb check makes those values the entry's own until one constructor builds the spec from the attributes. The other option kept admission by root and gave `box` a default verb. This spec rejects it, because it puts back the branching on the type that the naming rule removes.

## Security considerations

- **Invariant:** THE SYSTEM SHALL identify a box by its `box_id` and never by its name.
  enforced by: the record store keys every record, event, and audit entry on the id and resolves a name to the current alias's id; rename changes one field (Gatehouse §5.2; BEP-070 for entropy and collision refusal)
  covered by: BOX-001, BOX-010, BOX-143
- **Invariant:** THE SYSTEM SHALL mint every `box_id` by a party outside the box's host VM, in every mode.
  enforced by: un-enrolled, the host-side creator: the native daemon on `local0`, the VM host daemon on `local-minvmd0` (BEP-070; Gatehouse §6.10); enrolled, the Gatehouse STS at bootstrap-grant redemption, which the node adopts (Gatehouse §5.2, §6.3 (c))
  covered by: BOX-001, BOX-002
- **Invariant:** THE SYSTEM SHALL refuse creation when the client's and the daemon's Box Spec projections differ.
  enforced by: independent recomputation in the daemon over the received spec (Gatehouse §6.3.2, T21)
  covered by: BOX-071, BOX-072
- **Invariant:** THE SYSTEM SHALL let a Box Type constraint only narrow a spec, never widen it.
  enforced by: constraint intersection at expansion in the client's expander (architecture design principle 9; Policy layers and precedence), and `minimald`'s admission re-check of the received spec against its type's built-in root constraints, on the host side of TB2 (inside the guest on `local-minvmd0`, on the developer's machine on `local0`) (Gatehouse §6.3 check 6)
  covered by: BOX-061, BOX-062, BOX-156, BOX-160
- **Invariant:** THE SYSTEM SHALL keep a box's record, events stream and captured log unwritable from any process in the box's namespaces.
  enforced by: `minimald`, which alone writes the record, outside the box's mount namespace, on the host side of TB2 (inside the guest on `local-minvmd0`, on the developer's machine on `local0`); on `local-minvmd0` the record is inside the VM escape boundary, which the architecture accepts (Box Isolation Model)
  covered by: BOX-041, BOX-164
- **Invariant:** THE SYSTEM SHALL fail a brokered secret reference on an un-enrolled host with no node-local proxy rather than resolve it by other means.
  enforced by: minimald's `gatehouse_unenrolled_node` refusal at creation, not the expander, so expansion stays identical across host facts (Gatehouse §6.2; BOX-142)
  covered by: BOX-081

## Open questions

- [NEEDS CLARIFICATION (HIGH): the architecture text for gominimal/arch#195. Karl decided its model on 2026-11-23 (gominimal/arch#195, comment 7118352074), and the architect has not yet written it into `architecture.md`. BOX-220, BOX-227, BOX-228 and BOX-229 wait on that text, BOX-229 for whether `box.toml` and the Box Spec block gain a top-level `entry`.]
- [NEEDS CLARIFICATION (MEDIUM): idempotent creation. The architecture makes every creation carry an idempotency key, so that on one Box Host one key makes one box. A derived name is never refused (BOX-212), so a repeated creation would otherwise make a second, numbered box, which is why the key is needed. BOX-222 is reserved for it. It waits on gominimal/arch#192, the issue the architecture names, and gominimal/arch#199.]
- [NEEDS CLARIFICATION (HIGH): NET-012 ("WHEN a box is destroyed THE SYSTEM SHALL answer every later lookup of its name with NXDOMAIN"), NET-013 ("WHILE a box exists THE SYSTEM SHALL answer its name"), NET-015 ("WHILE a box exists THE SYSTEM SHALL keep it running") and the draft GWI-005 (public exposure torn down when a box "is removed") predate retained boxes and do not say which BOX state their "exists", "destroyed" or "removed" means. BOX's reading, argued in Design reasoning under NET's "exists" read against BOX's five states, is that a box exists while it is `running` and is destroyed when it is reaped (BOX-019, BOX-021), not when it stops or exits; the rest of the reading (the NODATA answer for a retained box, NET-012's NXDOMAIN at the reap or rename of the box that has the name, and only for the last record holding it among records made before BOX-004's rule, registration on resume, the stop cases NET-015 lacks, and "end" as reaching `exited`) is stated there. NET needs to confirm that reading, extend NET-015's list, state the own-address answer, add the registration-on-resume step, and state that NET-012's NXDOMAIN applies when the box that has the name is reaped or renamed, and, among records made before BOX-004's rule, only when the reaped box was the last record holding the name; GWI (the draft on gominimal/minimal#1419) needs to confirm it and say whether "removed" means stopped or reaped. Asked on gominimal/minimal#2041.]
- [NEEDS CLARIFICATION (LOW): how the host surfaces `[params]` values to the entrypoint (file, path, format key); BOX-085 accepts and renders only, and `box.toml` says only JSON/YAML/TOML (gominimal/arch#100).]
- [NEEDS CLARIFICATION (LOW): `[io] exec_enabled` is still marked proposed in the architecture; BOX-153 honours it from the stored spec and follows whatever the architecture rules.]
