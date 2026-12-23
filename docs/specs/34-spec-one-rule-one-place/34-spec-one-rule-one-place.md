---
id: ORP
title: One rule, one place
owner: norrietaylor
epic: gominimal/inbox#1375
arch: https://github.com/gominimal/arch/blob/5cfb8febb353ba6fd6785f298868c0842a4f393b/specs/networking/deployment-and-egress-gateway.md
arch_sha: "5cfb8febb353ba6fd6785f298868c0842a4f393b"
updated: 2026-12-16
---

# ORP — One rule, one place

## Context

Several parts of Minimal carry their own version of the same rule. The decision on a box's network connection exists twice. The steps that start a box exist three times, and the steps that end one exist twice. A fix has to be made in every copy, and a copy that is missed becomes a difference that a user finds.

Boxes, box networking and the credential proxy shipped in 0.8.0. The copies are now the main cost of changing them.

After this ships, the command line, the dashboard, the daemon, the VM program, the name service and the credential proxy ask one implementation for each rule. A box gets the same network rules on native Linux and in a VM, the same settings wherever it is started, and the same ending whether it is stopped or runs past its timeout. This document adds to the [box networking](../18-spec-box-networking/18-spec-box-networking.md) (NET), [box CLI](../28-spec-box-cli/28-spec-box-cli.md) (BCLI) and [local-first box](../29-spec-box-local-first/29-spec-box-local-first.md) (BOX) specs, and links their requirements where they already bind.

**Success:** every case in the published table of network decisions gets the same answer on native Linux and in a VM, and the layer report lists no exception.

**First slice:** A box whose allow list holds one name in its `xn--` form looks that name up and connects to it, on native Linux and in a VM, decided by one shared rule.

## Users and stories

**Roles:** developer, maintainer, contributor

- AS A developer, I WANT my box to have the same fixed blocks on native Linux as in a VM, SO THAT a box behaves the same on both.
- AS A developer, I WANT one allow list to permit and refuse the same connections on native Linux and in a VM, SO THAT I write and test the list once.
- AS A developer, I WANT to allow a name with non-ASCII letters, SO THAT my box reaches a service whose name is not in English.
- AS A developer, I WANT name lookups from my box to follow one set of rules on every host, SO THAT a lookup that works on one host works on the other.
- AS A maintainer, I WANT the new and the old network decision to run on the same traffic before the new one takes effect, SO THAT I see which connections change before a user does.
- AS A developer, I WANT an entry to give the same box wherever I start it, SO THAT the preview tells me what will run.
- AS A developer, I WANT a box that reaches its time limit to end in the same steps as a box I stop, SO THAT nothing from the box keeps running and I am told why it ended.
- AS A contributor, I WANT the command line and the name service to build without the VM program, SO THAT a change to the VM program cannot break them.
- AS A contributor, I WANT the daemon's networking to not depend on the code that runs boxes, SO THAT a change to how boxes run cannot break networking.
- AS A maintainer, I WANT the tests that send requests to the credential proxy to use the proxy that users get, SO THAT a passing test says something about the product.
- AS A contributor, I WANT code that no default build uses to be removed, SO THAT I do not read, build or fix code that never runs.
- AS A developer, I WANT settings that release 0.8 said would end in 0.9.0 to be refused with their replacement, SO THAT I know what to write instead.
- AS A contributor, I WANT to add or change a daemon request or an in-box command in one definition, SO THAT I cannot update one copy and miss the other.

## Requirements

### The same network rules on every host

- **ORP-001** WHILE a box runs with an address of its own, IF a connection that leaves the box goes to an IPv4 link-local address, to an IPv4 loopback address, to an address in `100.64.0.0/10` outside its box network, or to the node address of its box network THEN THE SYSTEM SHALL refuse the connection, whatever the box's allow list says, except at the openings of ORP-003.
  tier:     T3
  verify:   cargo nextest run -p minimald own_address_box_never_reaches_always_refused_ranges
  verify:   cargo nextest run -p minvmd own_address_box_never_reaches_always_refused_ranges_outside_vm
  property: for every box rule set and every IPv4 destination in the always-refused ranges that is not one of the openings of ORP-003, the decision is to refuse
  proof:    crates/netcore/src/row.rs#theorem_always_refused_is_never_admitted
  <!-- S1/AC1; unwanted; the same ranges as NET-067, applied to a connection opened by address; link-local and loopback are proved today, and the theorem adds the shared range; the node address, a switch address of the box network, is refused today by a check of the shared decision's own (crates/minimald/src/net/shared_decision.rs) because the kernel's decide_row has no arm for it, and neither the cited theorem nor either verify test covers it: the theorem's shared-range arm requires a destination outside the plan's block, and the node address is inside it, and the tests send only to always_refused(SUBNET); the node address therefore has its own sub-requirement below, whose proof and test come with #4596; a connection to the box's own localhost never leaves the box -->
  - WHILE a box runs with an address of its own, IF a connection that leaves the box goes to the node address of its box network THEN THE SYSTEM SHALL refuse the connection, whatever the box's allow list says, except at the openings of ORP-003.
    tier:     T3
    verify:   cargo nextest run -p netcore node_address_is_refused
    property: for every box rule set and every plan, a connection to the node address of the plan's box network that is not one of the openings of ORP-003 is refused
    proof:    crates/netcore/src/row.rs#theorem_node_is_never_admitted
    <!-- the one opening of ORP-003 at the node address is TCP at the node's hostname proxy port; the row_spec arm that refuses the node address except there, the theorem and the test are planned in #4690 (which carries #4596) and are not in the tree yet -->
  - WHILE a box runs with an address of its own, IF an IPv6 packet leaves the box THEN THE SYSTEM SHALL refuse it, whatever its destination.
    tier:   T0
    verify: cargo nextest run -p minimald own_address_box_sends_no_ipv6
    verify: cargo nextest run -p minvmd own_address_box_sends_no_ipv6_outside_vm

- **ORP-002** WHERE the host decides for each box, WHILE a box shares the host's address, IF it opens a connection to an IPv4 or IPv6 link-local address, to an address in `100.64.0.0/10` outside the host's box network, or to the IPv6 metadata address of a cloud provider THEN THE SYSTEM SHALL refuse the connection, whatever the box's allow list says, except at the openings of ORP-003.
  tier:     T0
  verify:   cargo nextest run -p minimald host_address_box_never_reaches_link_local_or_shared_range
  <!-- S1/AC1; unwanted; the classifier of NET-079 decides it on a native host -->
  - THE SYSTEM SHALL treat fd00:ec2::254, fd20:ce::254 and fd00:c1::a9fe:a9fe as the IPv6 metadata addresses of this requirement.
    tier:   T0
    verify: cargo nextest run -p minimald ipv6_metadata_addresses_are_refused
  - WHERE the host decides for each box, WHEN a box that shares the host's address sends a DNS query to a DNS server the host itself is configured to use THE SYSTEM SHALL admit the query on the DNS port, wherever that server's address is, unless the box is declared deny-all.
    tier:   T0
    verify: cargo nextest run -p minimald host_address_box_reaches_the_hosts_dns_server
  - WHILE a box shares the host's address THE SYSTEM SHALL apply no refusal of this requirement to a loopback address.
    tier:   T0
    verify: cargo nextest run -p minimald host_address_box_keeps_loopback
  - WHERE the host cannot decide for each box, WHEN a box that shares the host's address starts THE SYSTEM SHALL start it as NET-079 states for that host.
    tier:   T0
    verify: cargo nextest run -p minimald host_address_box_starts_where_host_cannot_decide

- **ORP-003** THE SYSTEM SHALL admit a box's connections to the host ports the box declares, to the DNS resolver Minimal gives the box, and, for a box that declares a credentialed upstream, to the credential proxy.
  tier:     T0
  verify:   cargo nextest run -p minimald declared_openings_stay_reachable
  verify:   cargo nextest run -p minvmd declared_openings_stay_reachable_outside_vm
  <!-- S1/AC2; ubiquitous; the openings of the architecture, networking design 5.3 -->
  - WHILE a box runs with an address of its own, WHEN it opens a TCP connection to the node address of its box network at the port of the node's hostname proxy THE SYSTEM SHALL decide the connection by the box's rules.
    tier:     T0
    verify:   cargo nextest run -p netcore node_proxy_port_is_decided_by_rules
    verify:   bash scripts/session-e2e.sh proxy_refuses_like_direct
    <!-- interim: boxes reach the hostname proxy at the node address on native and VM hosts until host-OS name resolution is deployed, and #4650 removes this opening then; the port is the node's configuration (MINVMD_NODE_PROXY_PORT for each VM boot, the shared decision's rules on native hosts), not a constant; the e2e case sends to the node address at the proxy port and expects the proxy's own 403; planned in #4690 -->

- **ORP-004** IF a name on a box's allow list resolves to an address that ORP-001 or ORP-002 refuses THEN THE SYSTEM SHALL refuse the connection with the reason name it gives when the box connects to that address directly.
  tier:     T0
  verify:   cargo nextest run -p minimald refused_by_name_and_by_address_share_a_reason
  <!-- S1/AC3; unwanted; NET-067 carries the refusal, this adds the equal reason -->

- **ORP-005** WHILE a box's allow list names only subnets, IF the box opens a connection to a private address that no listed subnet covers THEN THE SYSTEM SHALL refuse the connection.
  tier:     T0
  verify:   cargo nextest run -p minimald private_address_needs_a_covering_subnet
  <!-- S1/AC4; state+unwanted -->

- **ORP-006** THE SYSTEM SHALL list in the guide for upgrading to 0.9 each kind of connection that ORP-001, ORP-002 and ORP-005 can refuse, with the allow list entry that permits it where one can.
  tier:     T0
  verify:   cargo nextest run -p minimal upgrade_guide_lists_refused_connections
  <!-- S1/AC5; ubiquitous; a test reads the guide, as BCLI-044 does -->

- **ORP-007** THE SYSTEM SHALL give, on native Linux and in a VM, the answer that one published table of cases states for each case's box rules and connection.
  tier:     T0
  verify:   cargo nextest run -p minimald every_decision_case_holds_in_the_daemon
  verify:   cargo nextest run -p minvmd every_decision_case_holds_outside_the_vm
  <!-- S2/AC1; ubiquitous; the table is a fixed, listed domain, so T0 -->
  - THE SYSTEM SHALL include in the table a reply to an admitted connection, a port opened while the box runs (NET-016), a refused subnet (NET-067), a rule applied outside the VM (NET-081), a forged source address (NET-084) and a connection to the credential proxy (NET-134).
    tier:   T0
    verify: cargo nextest run -p minimald decision_cases_cover_the_listed_requirements

- **ORP-008** WHEN a box's connection is refused THE SYSTEM SHALL log the same reason name on native Linux and in a VM.
  tier:     T0
  verify:   cargo nextest run -p minimald refusal_reason_names_match_the_table
  verify:   cargo nextest run -p minvmd refusal_reason_names_match_the_table_outside_vm
  <!-- S2/AC3; event-driven -->

- **ORP-009** WHEN a box looks up a name that its allow list holds in the `xn--` form THE SYSTEM SHALL answer the lookup, and admit the box's connection to the answered address unless ORP-001, ORP-002 or another rule of the box refuses that address.
  tier:     T0
  verify:   cargo nextest run -p minimald allowed_xn_name_resolves_and_connects
  verify:   cargo nextest run -p minvmd allowed_xn_name_resolves_and_connects_outside_vm
  <!-- S3/AC1; event-driven; the first slice; gominimal/minimal#3942 -->

- **ORP-010** IF a box with an allow list looks up a name with non-ASCII letters that the list does not hold THEN THE SYSTEM SHALL refuse the lookup and log the name in its `xn--` form.
  tier:     T0
  verify:   cargo nextest run -p minimald refused_xn_name_is_logged_in_ascii
  <!-- S3/AC2; unwanted; NET-141 carries the refusal -->

- **ORP-011** WHEN a DNS answer reaches a box THE SYSTEM SHALL admit the answer's addresses only when the answer matches the name, the id and the port of a question that the box sent and that has had no answer.
  tier:     T3
  verify:   cargo nextest run -p minimald answer_admits_only_for_its_own_question
  property: for every sequence of questions and answers, an address is admitted only if an earlier unanswered question of the same box has the name, id and port of the answer
  proof:    crates/netcore/src/pins.rs#theorem_gd_a_admitted_only_by_its_question
  <!-- S4/AC1; event-driven; the theorem exists -->

- **ORP-012** WHEN `curl`, `git`, `npm` or `pip` in a box looks up a name on the box's allow list THE SYSTEM SHALL answer it on native Linux and in a VM.
  tier:     T0
  verify:   bash scripts/session-e2e.sh common_clients_resolve_an_allowed_name
  <!-- S4/AC2; event-driven -->

- **ORP-013** IF a box sends a DNS question that uses name compression THEN THE SYSTEM SHALL refuse the question and log a reason name of its own.
  tier:     T0
  verify:   cargo nextest run -p minimald compressed_question_is_refused
  <!-- S4/AC3; unwanted; a query of one question has no earlier name for a pointer to reach, so only a query of two or more questions can compress one, and the stub resolvers boxes run (glibc, musl, Go, hickory) send one question per query; such a query is refused as a whole, including one whose questions are in the local zone -->

- **ORP-014** WHERE the host is VM-backed THE SYSTEM SHALL refuse outside the VM every connection the box's rules refuse, whether or not the check inside the VM ran.
  tier:     T0
  verify:   cargo nextest run -p minvmd refusal_outside_vm_does_not_need_the_inner_check
  <!-- epic scope rule; optional-feature; NET-081 carries the outer check, this keeps it when the two checks share an implementation -->

### The switch to one network decision

- **ORP-015** WHEN the comparison test runs the replaced and the replacing network decision on one connection and they differ THE SYSTEM SHALL list the box's rules, the connection and both answers.
  tier:     T0
  verify:   cargo nextest run -p minimald decision_comparison_lists_each_difference
  <!-- S5/AC1; event-driven; generated connections and recorded test traffic only -->
  - IF a listed difference matches no entry of the list of expected differences kept with the test THEN THE SYSTEM SHALL fail the comparison test.
    tier:   T0
    verify: cargo nextest run -p minimald decision_comparison_fails_on_an_unnamed_difference
  - THE SYSTEM SHALL state in each entry of that list the connections it covers, both answers, and the one requirement of this document that gives the new answer.
    tier:   T0
    verify: cargo nextest run -p minimald expected_differences_each_name_one_requirement

- **ORP-016** THE SYSTEM SHALL release no program that contains the comparison.
  tier:     T0
  verify:   bash scripts/check-release-contents_test.sh released_programs_hold_no_comparison
  <!-- S5/AC3; ubiquitous -->

### One way to start and end a box

- **ORP-017** WHEN a person starts an entry from the command line, or from the dashboard with its form unchanged, THE SYSTEM SHALL start the box with the settings that `min box spec` prints for that entry.
  tier:     T0
  verify:   cargo nextest run -p minimal every_start_uses_the_previewed_settings
  <!-- S6/AC1; event-driven; "with its form unchanged" is a sharpened reading -->

- **ORP-018** IF an entry cannot start because of its settings THEN THE SYSTEM SHALL give the same refusal message in `min box spec`, in the command that starts it and in the dashboard.
  tier:     T0
  verify:   cargo nextest run -p minimal unstartable_entry_gets_one_refusal_message
  <!-- S6/AC2; unwanted -->

- **ORP-019** WHEN a start is requested THE SYSTEM SHALL take every setting of the box from one reading of the project file.
  tier:     T0
  verify:   cargo nextest run -p minimal an_edit_during_a_start_mixes_no_settings
  <!-- S6/AC3; event-driven -->

- **ORP-020** WHEN a box runs past its timeout THE SYSTEM SHALL tell each person attached to it, in their terminal, that the box ran past its timeout and ended, that its files are kept, and the command that starts it again.
  tier:     T0
  verify:   cargo nextest run -p minimal attached_terminal_says_the_box_ran_past_its_timeout
  <!-- S7/AC1; event-driven; the content the attach already prints for some endings -->

- **ORP-021** WHEN a box runs past its timeout THE SYSTEM SHALL end every task that runs inside it before it ends the box's other processes, as a stop does.
  tier:     T0
  verify:   cargo nextest run -p minimald timeout_ends_tasks_inside_the_box_first
  <!-- S7/AC2 and the story; event-driven; BOX-013 carries the stop -->

- **ORP-022** WHEN a box runs past its timeout THE SYSTEM SHALL list it as exited with the reason `timeout` and return 124 from the command that ran it.
  tier:     T0
  verify:   cargo nextest run -p minimald timeout_after_shared_ending_keeps_reason_and_code
  <!-- S7/AC3; event-driven; freezes BOX-037 and the exit-code table because scripts read both -->

### A rule changed once

- **ORP-023** THE SYSTEM SHALL build and test the command line and the name service without compiling the VM program.
  tier:     T0
  verify:   bash scripts/metrics_test.sh cli_and_name_service_build_without_the_vm_program
  <!-- S8/AC1; ubiquitous -->

- **ORP-024** THE SYSTEM SHALL report no exception in the layer report.
  tier:     T0
  verify:   bash scripts/metrics_test.sh layer_report_has_no_exceptions
  <!-- S8/AC2; ubiquitous; three today -->

- **ORP-025** THE SYSTEM SHALL read and write the messages that answer box names through one definition of their format in every program.
  tier:     T0
  verify:   bash scripts/metrics_test.sh box_name_messages_have_one_definition
  <!-- S8/AC3; ubiquitous -->

- **ORP-026** IF the daemon's networking, in-box helper, audit or hook part joins the daemon's largest import cycle THEN THE SYSTEM SHALL fail the CI check and name the part.
  tier:     T0
  verify:   bash scripts/metrics_test.sh named_parts_stay_outside_the_largest_cycle
  <!-- S9/AC1 and the story; unwanted -->
  - IF the daemon's networking part imports, outside its tests, a part of the daemon that creates, runs or ends boxes THEN THE SYSTEM SHALL fail the CI check and name both parts.
    tier:   T0
    verify: bash scripts/metrics_test.sh networking_imports_no_box_running_part

- **ORP-027** THE SYSTEM SHALL pass the tests of the network rules on a machine that can start no box.
  tier:     T0
  verify:   bash scripts/metrics_test.sh network_rule_tests_start_no_box
  <!-- S9/AC2; ubiquitous -->

- **ORP-028** WHEN a test sends a box's request to the credential proxy THE SYSTEM SHALL receive it through the entry that the released proxy uses.
  tier:     T0
  verify:   cargo nextest run -p minvmd proxy_tests_use_the_released_entry
  <!-- S10/AC1; event-driven -->

- **ORP-029** THE SYSTEM SHALL offer no build option for a mesh between hosts.
  tier:     T0
  verify:   bash scripts/metrics_test.sh no_mesh_build_option
  <!-- S11/AC1; ubiquitous -->

- **ORP-030** THE SYSTEM SHALL release no program that contains a test hook.
  tier:     T0
  verify:   bash scripts/check-release-contents_test.sh released_programs_hold_no_test_hook
  <!-- S11/AC2; ubiquitous -->

- **ORP-031** IF a command or a project file uses a spelling that release 0.8.0 warns about THEN THE SYSTEM SHALL refuse it from release 0.9.0 with a message that names the old spelling and the spelling to use.
  tier:     T0
  verify:   cargo nextest run -p mfile legacy_tables_exit3_after_grace_release
  verify:   cargo nextest run -p minimal add_session_flag_is_refused_from_0_9
  <!-- S13/AC1; unwanted; the project file half is on main -->
  - IF a command runs with `--provider local-minimald` THEN THE SYSTEM SHALL refuse it from release 0.9.0 with a message that says the name is now `local`.
    tier:   T0
    verify: cargo nextest run -p minimal local_minimald_is_refused_from_0_9

- **ORP-032** THE SYSTEM SHALL accept in release 0.9.0 each project file that release 0.8.0 accepts with no warning.
  tier:     T0
  verify:   cargo nextest run -p mfile projects_accepted_by_0_8_are_accepted
  <!-- S13/AC2; ubiquitous; checked on a kept set of project files -->

- **ORP-033** IF a daemon request is missing from the list of requests THEN THE SYSTEM SHALL fail the build.
  tier:     T0
  verify:   cargo nextest run -p minimald every_request_is_in_the_one_list
  <!-- S14/AC1; unwanted -->

- **ORP-034** WHEN a person runs a `min` command that is offered inside every kind of box THE SYSTEM SHALL give the same output and exit code in each kind.
  tier:     T0
  verify:   cargo nextest run -p minimald in_box_commands_answer_alike_in_every_box
  <!-- S14/AC2; event-driven -->

- **ORP-035** THE SYSTEM SHALL use one implementation for each of these, unless the list that the check reads states why two are kept: control of the network switch, line-by-line JSON over a socket, reading the host's table of open sockets, HTTP parsing in the hostname proxy, safe replacement of a file, the daemon's access to its box store, and the table of boxes that the credential proxy reads.
  tier:     T0
  verify:   bash scripts/metrics_test.sh listed_internals_have_one_implementation
  <!-- S14/AC3; ubiquitous -->

- **ORP-036** THE SYSTEM SHALL read each box record that release 0.8.0 wrote, and keep the encoding of each message between the command line and the daemon that no requirement of a merged spec changes.
  tier:     T0
  verify:   cargo nextest run -p minimald reads_box_records_written_by_0_8
  verify:   cargo nextest run -p minimald-rpc message_encodings_are_unchanged
  <!-- epic hard constraint; ubiquitous -->

- **ORP-037** THE SYSTEM SHALL encode the ConfigureLoadout request, the ConfigureLoadout response and the SubmitVerdict request with the field `attachments` where release 0.8.0 encoded the field `patches`, and refuse an encoding of these messages that carries `patches`.
  tier:     T0
  verify:   cargo nextest run -p minimald-rpc message_encodings_are_unchanged
  <!-- accepted 0.8.0 wire break; ubiquitous -->

## Non-goals

- Removal of the two commands that use a remote build server: they stay, because a remote build server is in use.
- New verified decisions for starting a box, for its lifetime and for credential use: gominimal/inbox#1336.
- Converting a name written in its own alphabet on an allow list: not planned. The list takes the `xn--` form, as today.
- A mesh between hosts: the architecture of record plans it. This document removes only the code that no default build uses.
- A search for duplicated rules in the sandbox code: gominimal/inbox#1407.
- Merging the checks that look alike and have different jobs: the check inside the VM and the one outside it, the box check in the client and the one in the daemon, and the two list formats that older clients read. They stay.

## Design reasoning

One document links the existing specs, rather than editing each of them. The contributor stories have no home in the existing specs, and the work is planned as one piece. Leaving the existing specs untouched was rejected because two documents could then disagree on which addresses are always refused.

The always-refused addresses cover boxes that share the host's address as well as boxes with their own. Covering only boxes with their own address was the simpler choice. It was rejected because the two kinds of box would then differ on addresses that neither needs. Loopback is the exception, because for a box that shares the host's address it is the host's own loopback and ordinary local use depends on it.

A box that shares the host's address keeps the host's DNS server, on the DNS port, because some cloud machines place that server at a link-local address. It does not keep the rest of the shared range, so it cannot reach peers of a private network that uses that range, such as Tailscale. Keeping the whole range was rejected because the two kinds of box would differ.

A box with an address of its own has no IPv6 path, so it is refused all IPv6. A box that shares the host's address can use the host's IPv6. It is therefore refused IPv6 link-local addresses and the IPv6 metadata addresses that three cloud providers document. Refusing the whole private IPv6 range was not chosen, because private networks use it.

On a native host where `min finalize-install` has not run, a box that shares the host's address starts as it does today, and the existing note prints only when the box declares network rules. A note at every start was rejected because it would repeat until the command is run. Refusing the start was rejected because it breaks existing users and the architecture already rules against it.

The old and the new network decision are compared only in tests, on generated connections and recorded test traffic. Comparing them in a released version would find patterns that tests miss. It was rejected because it adds a release of waiting and writes users' destinations to a log.

The first slice is one allowed name, because a user can see it and it needs the shared rule that the rest of the networking work builds on. Starting with the timeout would prove nothing about sharing a rule between programs, and removing unused code first gives nobody anything to try.

The name `local-minimald` is refused in 0.9.0, as 0.8 announced and as BCLI-046 states. Keeping it as an alias would spare some scripts and leave announced text wrong.

All seven listed internal copies are in scope, although no user sees them. Merging a copy only when other work touches it was rejected because some copies would stay with no recorded reason.

A DNS question admits the addresses of one answer, the first that matches. Admitting every matching answer until the question expires would tolerate a resolver that answers twice. It was rejected because it leaves a window for a forged answer.

The preview promises the settings of a start from the dashboard only when the person leaves the form unchanged. Promising the preview plus the edited fields was rejected as more than the stories ask.

This work changes no message between the command line and the daemon, and it makes no promise that different releases of the two work together. The architecture of record leaves that window undecided.

ORP-001 and ORP-011 carry a full proof. A check up to a bound and named examples were the cheaper choices. The host-side decision is already proved, so the proof of ORP-011 exists and ORP-001 needs one more theorem. The proof covers the decision. The tests named beside it cover the code that applies the decision, and the checks of ORP-002 are outside the proof.

**Generality:** The rules hold for every kind of host that Minimal runs boxes on today, native Linux and a VM host on macOS or Linux. A third kind of host fits if it runs the same table of cases. The one difference is a native host that cannot decide for each box, where ORP-002 does not apply.

## Security considerations

- **Invariant:** THE SYSTEM SHALL admit no connection from a box with an address of its own to an always-refused address, apart from the openings of ORP-003.
  checked by: ORP-001, ORP-003, ORP-004
- **Invariant:** WHERE the host decides for each box THE SYSTEM SHALL admit no connection from a box that shares the host's address to an address that ORP-002 names, apart from the openings of ORP-002 and ORP-003.
  checked by: ORP-002, ORP-003
- **Invariant:** WHERE the host is VM-backed THE SYSTEM SHALL keep a refusal in force when a process with root inside the VM bypasses the check there.
  checked by: ORP-014
- **Invariant:** THE SYSTEM SHALL admit an address from a DNS answer only for a question the box asked.
  checked by: ORP-011

## Open questions

