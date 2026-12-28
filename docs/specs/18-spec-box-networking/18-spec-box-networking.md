---
id: NET
title: "Box networking on the local host: preview by name and bounded egress"
owner: norrietaylor
epic: gominimal/inbox#646
arch: https://github.com/gominimal/arch/blob/8640f85e193d11b8feb1ae64a0d4db287e67f064/specs/networking/deployment-and-egress-gateway.md
arch_sha: "8640f85e193d11b8feb1ae64a0d4db287e67f064"
updated: 2026-12-08
---

# NET — Box networking on the local host: preview by name and bounded egress

## Context

A developer on a stock install reaches a box through one surface today, the
Host-header hostname proxy, and nothing else the networking design promises
exists: no box name in a browser without proxy configuration, no egress
enforcement, hidden network-mode and ingress flags, and no proof that a fresh
Linux install with KVM activates a VM-backed box. The architecture of record
defines what a box host must enforce in every deployment style and, for
un-enrolled local hosts, a degraded-mode profile that is buildable with no
identity plane ([design §7.1 and §7.4][design]). This document binds that
profile on the box host: the `min` CLI, the session daemon, the VM host daemon,
the installer, and the release manifests, on a laptop running VM-backed boxes
and on a Linux machine where the client and the box host share the machine. On
that host the default path carries no WireGuard: the pin, the Egress Gateway
contract, and the Box Egress Proxy are all machine-internal ([design §7.1 and
§11][design]).

The scope is local by decision (local-first ordering, 2026-09-15): the
un-enrolled local host is the deployment target first, and the architecture
does not change with it, only what is built first. The box host's obligations
that exist only once a host is enrolled, holds a gateway association, has
joined a mesh, or serves a remote session belong to three sibling documents,
not yet written: EHE for the enrolled host's egress, GWI for gateway ingress,
and MRF for the mesh and the remote forward. The identity plane's side of all of it is
[NPOL](https://github.com/gominimal/gatehouse/blob/main/docs/specs/02-spec-network-policy-plane/02-spec-network-policy-plane.md).

After this ships, a developer previews a box's server at `<name>.min.internal`
in any browser on the machine, chooses a box's network posture on the command
line, declares what the box may reach and has that enforced outside the box
even after an escape into the VM, and forwards a box port to the laptop over
the session, all through one `min net` grammar. The constraint holds in both
directions: nothing reaches a box and nothing leaves it unless declared, and a
hostname-routing surface is never a policy side door.

The node-local Box Egress Proxy ([architecture D6][arch]; [Gatehouse
§6.10][gatehouse], v1.20.1), which on a local host runs beside the switch
outside the VM and, un-enrolled, redeems store references from the host's own
secret stores and GitHub grants the `min` client minted from its own GitHub
sign-in (no Gatehouse-brokered grants; Gatehouse §6.10's un-enrolled bullet,
ruled 2026-09-17), is the next thing built and is a separate document,
[BEP](../24-spec-box-egress-proxy/24-spec-box-egress-proxy.md), that cites this one. It
depends on these behaviours bound here: box-zone resolution (NET-072, NET-073)
and the opt-in host setup that makes its default `dns` steering buildable
(NET-122), `egress.allow_dns_hosts` with DNS-pinned admission (NET-066,
NET-067), the hostname-proxy parity rule (NET-069 to NET-071), the relay's
source-address check (NET-084), which on a VM-backed host makes a box's switch
address its identity, each own-address box holding one lease there; the leg
that delivers a box's connection to the proxy from that address and nothing
else from it (NET-132); the attachments that tell the proxy which live box
holds which address (NET-133); and the proxy's address as infrastructure for a
box with a credentialed lane, reachable whatever its other egress (NET-134). On a co-resident host the host-address boxes share the host's
address and are attributed as one cohort outside the box host (NET-078), while
each box's own declaration is enforced inside it (NET-079) on the box's own
cgroup ([design §4.1][design]). HTTP/3 to a steered host is rejected in every
stance, and the resolver-bypass stance is `quic443`'s ([design §5.3][design],
v0.9), bound in the proxy document; NET-064 covers the box that declared TCP
only. Which HTTP versions each proxy surface carries
is [design §5.7][design]'s matrix: the `:7654` proxy is HTTP/1.1 (NET-135),
published-address forwarders are TCP pass-through, and the Box Egress Proxy's
row is bound in its document.

**Success:** on a stock install, a browser opens
`http://<name>.min.internal:<port>` with no proxy configuration; an own-address
box declared deny-all reaches nothing; and a process that gains root inside the
VM and spoofs another box's address reaches nothing outside the union of
resident boxes' declared egress.

**First slice:** on a macOS host, `http://<name>.min.internal:<port>` opens
a port a box publishes, at its name and through the hostname proxy alike,
and an activation whose declared port cannot be published is refused
(NET-010, NET-016, NET-123, NET-144).

## Users and stories

**Roles:** developer previewing a box on my own machine, developer running a dev server in a box on my own machine, developer running two boxes that both listen on port 3000, developer previewing a box by name, developer who just started a server inside a box, developer on a host where names resolve natively and box ports are published by identity, developer relying on box hostnames, developer running a native box host and a VM box host on the same machine, developer activating a session, developer on a fresh macOS or Linux install, developer who just started a server inside a box I am attached to, developer on a Linux workstation, developer on an arm64 Linux machine, developer who wants strong isolation between two projects, developer with two VMs, developer running an agent in a box, developer who wants to allow `github.com` and nothing else, developer who has restricted a box's ingress, platform engineer, developer on macOS or Linux running VM-backed boxes, developer with a service in a remote box, maintainer, platform engineer running box hosts for several teams

- AS A developer previewing a box on my own machine, I WANT boxes to answer at `<name>.min.internal` and the host at `host.min.internal` on an un-enrolled laptop, with the same names carrying over when the host enrols, SO THAT the names in my recipes stay valid from first install through enrolment.
- AS A developer running a dev server in a box on my own machine, I WANT `http://<name>.min.internal:<port>` to resolve in any browser without a proxy, PAC file, or `HTTP_PROXY`, SO THAT previewing my work is one URL, not a browser-profile recipe.
- AS A developer running two boxes that both listen on port 3000, I WANT each box to be published at its own `127.0.0.N` address at the box's own port, SO THAT `http://web.min.internal:3000` and `http://api.min.internal:3000` both work with no translation and no collision.
- AS A developer previewing a box by name, I WANT `<name>.min.internal` to answer the box's loopback address from `activate` until `destroy`, SO THAT the name works whether or not a client is attached right now.
- AS A developer who just started a server inside a box, I WANT its port published on the box's address the moment it listens, subject to the box's ingress rules, SO THAT I never type an `--ingress` mapping for a port I am allowed to expose.
- AS A developer on a host where names resolve natively and box ports are published by identity, I WANT the proxy to stop being the UC2a surface on that host, SO THAT there is one way to reach a box by name, not two.
- AS A developer relying on box hostnames, I WANT routing to come back by itself when the port it needs frees up, and to be told at `activate` and `ls` while it is down, SO THAT I never have to `min host stop` and restart to get hostnames back.
- AS A developer running a native box host and a VM box host on the same machine, I WANT each daemon to keep a working hostname surface, SO THAT the second daemon to start does not silently lose routing.
- AS A developer activating a session, I WANT `--network none|host_ip|own_ip` and `--ingress` in `--help` and the CLI reference, SO THAT I can find them without reading the source.
- AS A developer on a fresh macOS or Linux install, I WANT `--network own_ip --ingress 8080:8080` to publish `127.0.0.1:8080` on the host, SO THAT I can isolate a box without a dev checkout.
- AS A developer who just started a server inside a box I am attached to, I WANT `min net expose <port>` from inside the box to publish it on the host loopback, subject to policy, SO THAT I stay in flow instead of re-activating with a new `--ingress`.
- AS A developer on a Linux workstation, I WANT the stock install to include the VM stack so I can run boxes in a microVM like macOS users do, SO THAT the strongest isolation tier is not a macOS-only feature.
- AS A developer on an arm64 Linux machine, I WANT the same VM stack the amd64 install gets, SO THAT architecture does not decide my isolation tier.
- AS A developer who wants strong isolation between two projects, I WANT to create a second named VM box host with its own state, socket, and daemon, SO THAT one project's boxes cannot see the other's network or files.
- AS A developer with two VMs, I WANT `min ls`, attach, and `min net` commands to address boxes across VMs without a global flag, SO THAT one grammar covers both.
- AS A developer running an agent in a box, I WANT to declare an egress allowlist of subnets and protocols for the box and have it enforced, SO THAT a prompt-injected agent cannot exfiltrate to undeclared destinations.
- AS A developer who wants to allow `github.com` and nothing else, I WANT hostname allow rules enforced as the addresses the name actually resolved to, SO THAT an attacker cannot use DNS rebinding to turn an allowed name into an arbitrary destination.
- AS A developer who has restricted a box's ingress, I WANT the `:7654` proxy to honour the target box's ingress rules and the caller's egress rules, SO THAT a peer session cannot reach my box's undeclared ports by going through the proxy.
- AS A platform engineer, I WANT `own_ip` boxes to deny all egress and ingress unless declared, SO THAT isolation is the safe default and every allowed destination is in the reviewed spec.
- AS A platform engineer, I WANT `host_ip` boxes with a deny-all egress declaration to reach nothing, while the host's own maintenance traffic still flows, SO THAT sharing the host's network namespace does not mean inheriting the host's reach.
- AS A developer on macOS or Linux running VM-backed boxes, I WANT per-box egress rules applied by the switch and filter on my laptop's host OS, outside the VM, SO THAT a workload that breaks out of its box into the VM still reaches only what the resident boxes declared.
- AS A developer with a service in a remote box, I WANT `min net forward <box> <local>:<port>` to open a local listener that tunnels to the box over my existing SSH session, SO THAT I can hit a remote service on `localhost` with nothing else installed or configured.
- AS A maintainer, I WANT every VM lane to assert that a session can reach the network and that a box's egress policy is enforced, SO THAT a lane that silently loses its switch or filter can no longer report green.
- AS A platform engineer running box hosts for several teams, I WANT box and host addresses allocated per tenant from a plan that cannot collide with my RFC 1918 networks and can be renumbered without breaking identity or audit, SO THAT two teams' hosts never collide and a renumbering never invalidates a certificate or an audit trail.
- AS A maintainer, I WANT the retired per-daemon mTLS/OIDC reverse proxy and its CLI removed from the tree, with the `direct-tcpip` handler kept, SO THAT a surface the architecture has ruled out does not persist unowned behind a feature gate.

## Requirements

Terms for box lifetimes, read against the five box states of the
[BOX spec](../29-spec-box-local-first/29-spec-box-local-first.md) (BOX-011).
A box *exists* from its creation until `rm` or `prune` removes its record,
in all five states, so a `stopped` or `exited` box still exists. A box is
*destroyed* when it is removed. A box is *removed* when `rm` or `prune` reaps
its record, its events and its filesystem (BOX-019, BOX-021). A forced `rm`
of a running box stops it first. A box *ends* when it leaves `running` for
`stopped` or `exited`. A `stopped` or `exited`
box keeps its record, its name in the zone and its loopback address until the
reap. For a box on a shared address, while no running box holds that name, an
A lookup of the name answers NODATA (NET-128). The name answers again when a
box that holds it returns to `running`. These terms follow the decision in
[gominimal/minimal#2041](https://github.com/gominimal/minimal/issues/2041#issuecomment-6525152822).

- **NET-001** WHEN a request arrives at the hostname proxy for the `<name>.min.internal` name of an active box THE SYSTEM SHALL route it to that box, own-address sessions on the VM host included.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_routes_min_internal_for_own_ip_box_on_vm_host
  <!-- S1a/AC1; prose 1; event-driven -->
  - IF the hostname proxy refuses a request THEN THE SYSTEM SHALL log the refusal with its reason.
    tier:   T0
    verify: cargo nextest run -p minimald proxy_refusal_is_logged_with_reason
    <!-- S1a/AC1; prose 1; unwanted -->

- **NET-002** WHEN a request arrives for `<name>.<host-id>.min.internal`, the shipped zone whose default host id is `local` THE SYSTEM SHALL route it as `<name>.min.internal` and emit a deprecation notice.
  tier:     T0
  verify:   cargo nextest run -p minimald legacy_local_zone_routes_with_deprecation
  <!-- S1a/AC1; prose 2; event-driven; "for one release" is a plan fact -->

- **NET-003** THE SYSTEM SHALL resolve `host.min.internal` from host-address, own-address, and VM-backed boxes to the address that reaches the host's loopback: `127.0.0.1` on the host, the switch's host-gateway address inside boxes.
  tier:     T0
  verify:   cargo nextest run -p minimald host_min_internal_resolves_to_host_reach_address_per_mode
  <!-- S1a/AC2; prose 3; ubiquitous; "inside boxes" per design §7.1 without qualification: an own-address box on a native host sits on the switch too; a host-address box on a native host shares the host's namespace and its answer; resolution only: box→host reach over the name is default-deny except configured host exposures (design §7.1), and an exposure is local reach under the box's egress rules (NET-079; design §7.1 local names), so an allow-all box reaches only the exposures and a deny-all box resolves the name and reaches nothing -->
  - WHERE the host is VM-backed, WHILE a box is a host-address box THE SYSTEM SHALL resolve its lookups through the node's DNS layer and never through the host's own resolver.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_box_resolves_through_node_dns_layer
    <!-- design §5.3; state-driven; the node's DNS layer forwards the box's allowed names under its rules (NET-066), so the resolver Minimal owns is also the one that enforces names -->

- **NET-004** WHEN a box connects to the literal `100.64.255.254` THE SYSTEM SHALL route the connection as `host.min.internal` and emit a deprecation notice.
  tier:     T0
  verify:   cargo nextest run -p minimald legacy_host_literal_routes_with_deprecation
  <!-- S1a/AC2; prose 3; event-driven; "for one release" is a plan fact; routing as `host.min.internal` means the literal reaches what that name reaches: box→host default-deny except configured host exposures (design §7.1), so the deprecated spelling grants nothing the name does not -->

- **NET-006** THE SYSTEM SHALL answer `*.min.internal` names only to lookups that originate on the machine.
  tier:     T0
  verify:   cargo nextest run -p minimald min_internal_zone_not_served_off_host
  <!-- S1a/AC3; prose 4; ubiquitous; "local-only" sharpened to "not served to other hosts" -->

- **NET-007** THE SYSTEM SHALL issue no certificate and write no audit record that names a `*.min.internal` name.
  tier:     T0
  verify:   cargo nextest run -p minimald min_internal_absent_from_certs_and_audit
  <!-- S1a/AC3; prose 4; ubiquitous -->

- **NET-009** WHERE the host's native resolver is configured for the box zone THE SYSTEM SHALL resolve `<name>.min.internal` for any process on the host with no proxy, PAC file, or proxy environment variable.
  tier:     T0
  verify:   ./scripts/session-e2e.sh native_resolution_without_proxy_env
  <!-- S1b-1; prose 5; optional-feature; "any browser" sharpened to "any process resolving through the host resolver" -->

- **NET-010** WHERE the reserved local range is present on the host, WHEN an own-address or `none` box is published THE SYSTEM SHALL assign it a host loopback address of its own from the host-global allocation and publish its ports at the box's own port numbers.
  tier:     T2
  verify:   cargo nextest run -p minimald each_box_gets_own_loopback_address
  property: for every host with the reserved local range present and every sequence of publish and withdraw operations from every allocator on it, up to 8 retained boxes, no two retained own-address or `none` boxes hold the same loopback address
  harness:  kani_loopback_alloc_injective, exhaustive to 8 retained boxes across allocators; requires the allocator to be a pure function over one host-wide owned set of leased addresses, separate from the publish call and from any allocator's own state
  <!-- S1b-2a; prose 6; event-driven; a box holds its address from the publish until it is destroyed, which is its reap (Requirements terms; gominimal/minimal#2041): a stopped or exited box keeps its grant, so a resume publishes at the same address, and only the reap frees it to the allocator below; the no-collision clause is the universal for spec-tiers; "host-global" per design §7.1: allocation is host-global through the answerer's authenticated channel for every allocator, the helper for each VM (NET-138) and each native daemon, and no in-VM daemon self-assigns; host-address boxes mirror their node's address (NET-129); a host without the range publishes at `127.0.0.1` under NET-123's interim, outside this requirement -->
  - WHEN the allocator frees a box's host loopback address THE SYSTEM SHALL hold it back from allocation for the positive answer TTL.
    tier:   T0
    verify: cargo nextest run -p minvmd released_address_is_not_reused_within_the_answer_ttl
    <!-- design §7.1; event-driven; allocation runs through the answerer's authenticated channel from `.2` upward within the reserved range, and co-resident nodes never self-assign; a client that resolved the released name can still connect for the answer's 15 s positive TTL, so an early reuse would hand that connection to a different box; this hold is one of two on the address: NET-138's withdrawal path holds it too, from the row's withdrawal until the host has unbound every forward the withdrawn box published there, and refuses a registration at it meanwhile, so the allocator hands out an address only after both holds have cleared, whichever clears later -->

- **NET-147** THE SYSTEM SHALL show each published box's host loopback address in `min box list -o wide` and in its machine-readable output.
  tier:     T0
  verify:   cargo nextest run -p minimal box_list_shows_project_address_and_egress
  <!-- S1b-2a/AC1; ubiquitous; moved from `min ls` to `min box list`, which `min ls` delegates to (gominimal/minimal#3937, Karl's ruling 2026-12-02); the address is the one NET-010 assigns, or the `127.0.0.1` fallback of NET-123 where the range is absent, so the listing names where the box's ports actually answer; a host-address box shows its node's address (NET-129); gominimal/minimal#4006 (RC3 output pass): the address moved to `-o wide`, so the default table fits 80 columns -->

- **NET-144** IF a box's declared ingress port cannot be bound on the host when the box is activated THEN THE SYSTEM SHALL fail the activation before it reports the box active, name the port and what holds it, and create no box.
  tier:     T0
  verify:   cargo nextest run -p minimald activation_refused_when_declared_port_is_held_by_a_host_program
  verify:   cargo nextest run -p minimald activation_refused_when_declared_port_is_held_by_another_box_at_the_fallback
  verify:   cargo nextest run -p minimald activation_refused_when_declared_port_is_held_reported_when_the_verdict_lands_absent
  <!-- S1b-2a/AC3; unwanted; the holder is either another box, named, or a program on the host outside Minimal; the refusal's next step is a different external port in the box's `--ingress` mapping or `[network]` ingress; covers both a port another box publishes at the same address, which happens only where boxes share the `127.0.0.1` fallback (NET-123), and a port a host program holds; a box that activates with a declared port dead is the failure this replaces, since nothing on its later commands says why they fail; NET-121's sub-requirement governs a forwarder that cannot bind after the box is active -->

- **NET-011** WHEN a session is finalised THE SYSTEM SHALL register `<name>.min.internal` for the box's loopback address.
  tier:     T0
  verify:   cargo nextest run -p minimald name_registered_at_finalize
  <!-- S1b-2b/AC1; prose 7; event-driven -->

- **NET-012** WHEN a box is destroyed and no other retained box record holds its name THE SYSTEM SHALL answer every later lookup of its name with NXDOMAIN.
  tier:     T0
  verify:   cargo nextest run -p minimald destroyed_box_name_is_nxdomain
  <!-- S1b-2b/AC1+AC3; prose 7, 9; event-driven; destroyed is reaped (Requirements terms; gominimal/minimal#2041); the NXDOMAIN is NET-125's case of a name no box holds; while another record holds the name, the name follows that record: it answers A if a running box holds it, and NODATA if only stopped or exited boxes do, on a shared address (NET-128); without the condition, a stopped box `dev` beside a running `dev` (BOX-004) would take the running box's name with it at its reap, against NET-013 -->

- **NET-013** WHILE a box exists THE SYSTEM SHALL answer its name whether or not a client is attached.
  tier:     T0
  verify:   cargo nextest run -p minimald name_answers_without_attached_client
  <!-- S1b-2b/AC1; prose 7; state-driven -->

- **NET-014** IF a connection targets a port a box has not published THEN THE SYSTEM SHALL refuse it with a connection-refused error rather than a timeout.
  tier:     T0
  verify:   cargo nextest run -p minimald unpublished_port_connection_refused
  <!-- S1b-2b/AC2; prose 8; unwanted; "in 0 ms" sharpened to "refused, not timed out" -->

- **NET-015** WHILE a box exists THE SYSTEM SHALL keep it running whether or not a client is attached.
  tier:     T0
  verify:   cargo nextest run -p minimald box_survives_without_client
  <!-- S1b-2c; prose 10; state-driven; interview decision -->
  - IF the attached client of a PTY box is lost abruptly THEN THE SYSTEM SHALL keep the box's entrypoint running and accept a later attach.
    tier:   T0
    verify: cargo nextest run -p minimald abrupt_client_loss_keeps_task
    <!-- S1b-2c; prose 10; unwanted; client loss splits on the PTY, not on the verb: a lost PTY attach is a detach; in this tree the entrypoint is the session's shell -->
  - IF the client of a non-PTY exec (`min box exec`) is lost abruptly THEN THE SYSTEM SHALL end the command that exec spawned and keep the box running. The client of a non-detached run is the stdio of the box's entrypoint, and losing it ends only the relay.
    tier:   T0
    verify: cargo nextest run -p minimald lost_exec_client_kills_only_its_own_process
    <!-- S1b-2c; unwanted; a pty-req on the exec channel is refused at the channel, so no exec in this tree runs with a PTY and the rule as scoped is the shipped behaviour; the PTY exec the architecture defines is a re-attachable attach and falls under the sub-requirement above -->
  - THE SYSTEM SHALL stop a box only when its client issues stop, destroy, or delete, when its entrypoint exits (subject to the exit prompt), or, for a box created for a run, when the run's command exits (NET-131), or when the box host tears it down by force: daemon shutdown, an abandoned launch, or the host reclaiming the VM.
    tier:   T0
    verify: cargo nextest run -p minimald box_has_no_idle_stop
    <!-- S1b-2c; ubiquitous within the WHILE; the idle and stop policy is the client's (Design reasoning); a declared execution timeout is the client's policy, set at creation, and is not built here; "end" is this tree's destroy, and the architecture retains a completed box's record until reaped so a wait can read the exit code after the client is gone -->

- **NET-131** WHILE a box was created for a non-detached run, WHEN the box's entrypoint returns THE SYSTEM SHALL end the box, whether or not the client that started the run is still present.
  tier:     T0
  verify:   cargo nextest run -p minimald run_box_ends_when_its_run_ends
  <!-- S1b-2c; event-driven within the WHILE; the run's command is the box's entrypoint, so the box ends on the box host when it returns and a lost client strands no box; the abandoned-launch reap covers only un-finalized boxes and does not reach this case -->

- **NET-143** WHEN an activation targets a host whose user-namespace verdict refuses the sandbox THE SYSTEM SHALL fail the activation before the session is created, name the cause, exit non-zero, and leave no session behind.
  tier:     T0
  verify:   cargo nextest run -p minimal activate_refuses_unconfinable_sandbox_before_session_creation
  verify:   cargo nextest run -p minimald create_reply_carries_user_namespace_verdict
  <!-- event-driven; the verdict is the host's; the daemon decides it and carries it in the create reply, so the client fails the activation on that reply and a refused create persists nothing; the remedy depends on the cause, below, because `min finalize-install`'s user-namespace item installs the AppArmor profile and nothing else -->
  - WHERE the cause is an AppArmor restriction on unprivileged user namespaces THE SYSTEM SHALL name `min finalize-install` as the remedy, with `--show` for the step it runs.
    tier:   T0
    verify: cargo nextest run -p minimal activate_refusal_names_finalize_install_for_apparmor_restriction
    <!-- optional-feature; the profile is the step's user-namespace item, so this is the one cause the step fixes -->
  - WHERE the cause is `user.max_user_namespaces=0` or a kernel without user-namespace support THE SYSTEM SHALL name the sysctl key and the persistent change, a `sysctl.d` drop-in setting `user.max_user_namespaces` or a kernel built with `CONFIG_USER_NS`, and not name `min finalize-install`.
    tier:   T0
    verify: cargo nextest run -p minimal activate_refusal_names_sysctl_for_max_user_namespaces_zero
    <!-- optional-feature; the step has no item for this cause, so pointing at it would send the operator to a run that changes nothing; a `sudo sysctl` typed by hand is lost at boot, so the refusal names the change that survives one -->

- **NET-016** WHILE a box is running, WHEN a process in it starts listening on a port its ingress rules permit and no declaration names THE SYSTEM SHALL publish that port on the box's address.
  tier:     T0
  verify:   cargo nextest run -p minimald listen_publishes_permitted_port
  <!-- S1b-2c/AC1-2; prose 11; state+event; declared ports are bound at publish (NET-121) -->
  - IF a process in a box listens on a port its ingress rules do not permit THEN THE SYSTEM SHALL leave the port unpublished.
    tier:   T2
    verify: cargo nextest run -p minimald listen_on_undeclared_port_not_published
    property: for every box and every port its ingress rules do not permit, a listener on that port is never published
    harness:  kani_listen_verdict_publishes_only_permitted_ports, exhaustive to an unwind bound of 6 over at most two declared ports; purity constraint under Tiers in Design reasoning
    <!-- S1b-2c/AC2; prose 11; unwanted -->

- **NET-017** WHEN a published listener closes THE SYSTEM SHALL withdraw its publication.
  tier:     T0
  verify:   cargo nextest run -p minimald listener_close_withdraws_publication
  <!-- S1b-2c/AC3; prose 11; event-driven -->

- **NET-018** WHERE host-OS resolution and published addresses are both deployed on the host THE SYSTEM SHALL report native DNS as the live name surface in `min session start` and `min ls -o wide`.
  tier:     T0
  verify:   cargo nextest run -p minimal activate_and_ls_report_native_surface
  <!-- S1b-3; prose 12; optional-feature; WHERE per design §7.1 v0.5 supersession condition; the line and row that report it are NET-142's -->

- **NET-142** WHEN a start that does not attach a terminal activates a box THE SYSTEM SHALL name the box and its address on the start's result line, and print one host line under it that gives the hostname-proxy port when the proxy is the path that opens the box by name.
  tier:     T0
  verify:   cargo nextest run -p minimal activate_prints_one_host_line_per_install_state
  <!-- event-driven; the address on the result line is how to open the box where its name opens directly, so the host line prints only when it has more to say: the proxy's port, a proxy-down cause (NET-020) or the finish-setup pointer; one line, never a block, so the activation's own output stays what the operator reads; the line is keyed on the host-DNS state (below) and on the rest of the install, independently, since a host can have native DNS and still lack the classifier, or the reverse; the port is the one NET-026 discovers; a start that attaches prints neither line before the shell, whose first paint would replace them; the exact wording lives with the test that pins it, not in this spec -->
  - WHERE host-OS resolution and published addresses are both deployed on the host THE SYSTEM SHALL state in the host line that the name resolves on this machine and opens through the hostname proxy at its port when the box's ports answer only at the `127.0.0.1` fallback, and print no host line about how the name opens when they answer at the box's own address.
    tier:   T0
    verify: cargo nextest run -p minimal activate_host_line_names_native_dns_when_deployed
    <!-- optional-feature; the WHERE is NET-018's; the lines name the path that works on this host: where the box's ports answer at its own address (NET-010) the name on the result line opens directly, and where they answer only at the `127.0.0.1` fallback (NET-123) the proxy NET-019 keeps serving is the path; the lines never promise a connection the host cannot make -->
  - WHILE any `min finalize-install` item is missing THE SYSTEM SHALL end the host line by naming `min finalize-install` as the step that finishes setup.
    tier:   T0
    verify: cargo nextest run -p minimal activate_host_line_carries_finish_setup_clause_while_items_missing
    <!-- state-driven; the pointer NET-122 owes an unfinished host, so a session start and `min finalize-install --show` agree on whether anything is left; the host line prints for the pointer alone when it has nothing else to say; a finished host has no pointer -->
  - WHEN `min ls -o wide` runs THE SYSTEM SHALL state the same naming surface and the same way to open a box as the start's result line and host line, on the box-names line that ends its footer, which gives the address of each port the hostname proxy serves and, where host-OS resolution answers box names, the address of the DNS service.
    tier:   T0
    verify: cargo nextest run -p minimal ls_footer_matches_activate_host_line
    <!-- event-driven; the listing is per daemon and names no box, so it states the surface for any box name; the two surfaces state one fact, so a reader of either learns the same path; the finish-setup pointer is shared with the host line while any item is missing; the footer of `-o wide` is the counts line, then each host's resources on a line of its own, then the box-names line (gominimal/minimal#4258); a listener failure (NET-020) is a warning line above the list, and the box-names line names no proxy that does not serve -->

- **NET-019** WHERE host-OS resolution and published addresses are both deployed on the host THE SYSTEM SHALL keep the hostname proxy serving.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_keeps_serving_after_supersession
  <!-- S1b-3; prose 12; optional-feature; interview decision; WHERE per design §7.1 v0.5 -->

- **NET-020** IF the host-side hostname listener cannot bind or publish THEN THE SYSTEM SHALL print the reason and the remedy in `min session start`, in place of the host line's statement of how to open the box, with the finish-setup pointer after it when one applies, and in `min ls -o wide` on a warning line above the list.
  tier:     T0
  verify:   cargo nextest run -p minimal listener_failure_reported_with_remedy
  <!-- S2a/AC1; prose 13; unwanted; the host line stays one line (NET-142): the cause stands in for how to open the box whether that path was the proxy or native DNS, since native DNS answers through the same listener, and the finish-setup pointer is decided on its own; in `min ls -o wide` the cause is one `!` warning line on stderr above the list, the line the default view prints, and the box-names line keeps stating the surface (NET-142) without the proxy that is down, since the surface is unchanged and only its listener is down (gominimal/minimal#4258); gominimal/minimal#4211 (Karl's ruling): the default `min ls` prints no host rows, and says in one line above its list when the host's own status says box names will not resolve or open -->

- **NET-154** WHEN the hostname proxy serves on a port other than its preferred port THE SYSTEM SHALL log a warning that names the preferred port, the reason it was skipped, and the port in use.
  tier:     T0
  verify:   cargo nextest run -p minvmd proxy_substitute_port_logs_warning
  <!-- S2a; event-driven; a log record for whoever debugs the host, not a message for the user; the user learns the port in use from `min ls` (NET-026, NET-151) -->

- **NET-150** WHILE the hostname proxy serves on a substitute port because its preferred port was busy, WHEN the preferred port becomes free THE SYSTEM SHALL serve the proxy on the preferred port as well, without a VM restart.
  tier:     T0
  verify:   cargo nextest run -p minvmd proxy_reclaims_preferred_port_when_free
  <!-- S2a/AC1-2 ("routing comes back by itself when the port it needs frees up"); state+event; the substitute port keeps serving, so a client that read it from `min ls` is not cut off; the preferred port is the configured one (NET-024) or the default -->

- **NET-151** THE SYSTEM SHALL report in `min ls -o wide` every port the hostname proxy serves.
  tier:     T0
  verify:   cargo nextest run -p minimal ls_reports_every_proxy_port
  <!-- S2a/AC2, S2b/AC1; ubiquitous; one port normally, two while NET-150 holds both the substitute and the preferred port; gominimal/minimal#4006 (RC3 output pass): the host facts print with `min ls -o wide` only, since host state is not box state; the ports are on the box-names line that ends its footer (gominimal/minimal#4258) -->

- **NET-021** IF the host-side hostname listener cannot bind or publish THEN THE SYSTEM SHALL retry with backoff until it succeeds.
  tier:     T0
  verify:   cargo nextest run -p minimald listener_retries_with_backoff
  <!-- S2a/AC1; prose 13; unwanted; the VM host daemon retries a held proxy port too: a pinned port that another program holds, or a draw that ran out of tries, starts the VM with its proxy down, and the daemon publishes the port when it frees; meanwhile the VM runs and nothing tells the user to run `min host stop` -->

- **NET-022** WHEN the hostname listener recovers THE SYSTEM SHALL clear the warning from `min ls -o wide` without a daemon restart.
  tier:     T0
  verify:   cargo nextest run -p minimal ls_warning_clears_on_recovery
  <!-- S2a/AC2; prose 14; event-driven -->

- **NET-023** IF the switch datapath inside a running VM is lost THEN THE SYSTEM SHALL emit a daemon warning within one minute.
  tier:     T0
  verify:   cargo nextest run -p minvmd lost_datapath_warns_within_one_minute
  <!-- S2a/AC3; prose 15; unwanted -->

- **NET-024** WHEN a daemon starts with a configured hostname-proxy port THE SYSTEM SHALL listen on that port.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_listens_on_configured_port
  <!-- S2b/AC1; prose 16; event-driven -->

- **NET-025** WHERE the daemon is not VM-hosted, WHEN it starts with no hostname-proxy port configured THE SYSTEM SHALL select a free port.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_auto_selects_free_port
  <!-- S2b/AC1; prose 16; event-driven; on a VM-backed host the helper assigns the port (NET-138) -->

- **NET-026** WHEN `min` connects to a daemon THE SYSTEM SHALL discover the hostname-proxy port in use and print it.
  tier:     T0
  verify:   cargo nextest run -p minimal min_prints_discovered_proxy_port
  <!-- S2b/AC1; prose 16; event-driven; `min ls -o wide` gives the port on the box-names line that ends its footer on every host, and that line is where the test reads it; the activate host line (NET-142) carries it only in its proxy form, since on a host with native DNS deployed the line names no port; for a script, the port the daemon reports (the one its boxes dial) is `hostname_proxy_port` in `min host show <host> -o json`, which spec 28 defines under BCLI-048 (gominimal/minimal#3937) -->

- **NET-027** WHILE two daemons run on one machine THE SYSTEM SHALL route both daemons' box hostnames at the same time.
  tier:     T0
  verify:   cargo nextest run -p minimald two_daemons_route_hostnames_concurrently
  <!-- S2b/AC2; prose 17; state-driven; both daemons' addresses come from the host-global allocation NET-010 binds -->

- **NET-035** THE SYSTEM SHALL show `--network none|host_ip|own_ip` and `--ingress` in `min session start --help`.
  tier:     T0
  verify:   cargo nextest run -p minimal activate_help_shows_network_flags
  <!-- S4a/AC1; prose 23; ubiquitous -->

- **NET-036** THE SYSTEM SHALL document `--network` and `--ingress` in the CLI reference.
  tier:     T0
  verify:   cargo nextest run -p minimal cli_reference_documents_network_flags
  <!-- S4a/AC1; prose 23; ubiquitous -->

- **NET-037** WHEN `--network no-net`, `--network host-net`, or `--network own-ip` is given THE SYSTEM SHALL accept it as a legacy spelling and print a hint naming the new spelling.
  tier:     T0
  verify:   cargo nextest run -p minimal legacy_network_spellings_parse_with_hint
  <!-- S4a/AC2; prose 24; event-driven; "for one release" is a plan fact -->

- **NET-038** WHILE a box runs with `--network none` THE SYSTEM SHALL refuse every socket the box opens to a destination outside itself.
  tier:     T0
  verify:   cargo nextest run -p minimald network_none_blocks_all_outside_sockets
  <!-- S4a/AC3; prose 25; state-driven -->

- **NET-039** WHILE a box runs with `--network none` THE SYSTEM SHALL accept attach.
  tier:     T0
  verify:   cargo nextest run -p minimald network_none_attach_works
  <!-- S4a/AC3; prose 25; state-driven -->

- **NET-040** WHEN `min session start --network own_ip --ingress 8080:8080` is run on a fresh install THE SYSTEM SHALL publish the box's port 8080 on the host at the loopback address its name resolves to, its own reserved-range address (NET-010) or `127.0.0.1` under NET-123's interim, so that a request to it returns the in-box server's response.
  tier:     T0
  verify:   ./scripts/session-e2e.sh fresh_install_own_ip_ingress_publishes_loopback
  <!-- S4b/AC1-2; prose 26; event-driven; Linux and macOS both; the address is the box's own (NET-010) where the reserved local range is present, or `127.0.0.1` under NET-123's fallback where it is not; `min ls` names it (NET-147) -->

- **NET-148** IF `min session attach` ends with an error THEN THE SYSTEM SHALL restore the terminal before it prints the error.
  tier:     T0
  verify:   cargo nextest run -p minimal attach_error_printed_after_terminal_restore
  <!-- unwanted; an error that ends a command stays on screen after it exits non-zero; restoring the terminal after the error clears it, so the user sees a failed attach and no reason; one cause is a box on another VM (NET-058) -->

- **NET-041** WHEN the installer completes THE SYSTEM SHALL verify that the switch binary is present and executable.
  tier:     T0
  verify:   just test-installer installer_switch_binary_executable
  <!-- S4b/AC3; prose 27; event-driven -->

- **NET-043** WHERE the host is un-enrolled, WHEN `min net expose <port>` is run inside a box THE SYSTEM SHALL send the same request shape to the local daemon and evaluate it against the box's `dynamic_ingress` setting.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_unenrolled_local_rpc_evaluates_dynamic_ingress
  <!-- S5/AC1; prose 28; feature+event; `dynamic_ingress` is design §7.1's name and supersedes the earlier name `dynamic_allowed_ports`, which no crate implements (Design reasoning, field names) -->

- **NET-044** WHEN a dynamic ingress request is decided `allow` THE SYSTEM SHALL publish the port and show the mapping in `min box show <box> --network`.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_allow_publishes_and_lists
  <!-- S5/AC2; prose 29; event-driven; "publish" means reachable, as in NET-040 and NET-016: the box's relay gate admits the port in the same step the forward is bound, for an `allow` and for a yes-answered `ask` (NET-045) alike, and no pending window exists; with nothing listening on the port yet, the box's own kernel answers with a reset; the admission is kept apart from NET-016/NET-017's listen-published set, so a listener closing never withdraws it, and the expose's revocation (the box's stop) does -->
  - IF a dynamic ingress request is decided `deny` THEN THE SYSTEM SHALL refuse it with a typed error.
    tier:   T0
    verify: cargo nextest run -p minimald expose_deny_typed_error
    <!-- S5/AC2; prose 29; unwanted -->

- **NET-045** WHEN a dynamic ingress request is decided `ask` THE SYSTEM SHALL prompt the attached human and apply their answer.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_ask_prompts_attached_human
  <!-- S5/AC2; prose 29; event-driven -->
  - IF a dynamic ingress request is decided `ask` while no client is attached THEN THE SYSTEM SHALL refuse it with a typed error saying no one is attached to answer.
    tier:   T0
    verify: cargo nextest run -p minimald expose_ask_without_client_refused
    <!-- S5/AC2; prose 29; unwanted; a box outlives its client (NET-015), so `ask` can arrive with nobody to prompt; fail closed, NET-046 records it -->

- **NET-046** WHERE the host is un-enrolled THE SYSTEM SHALL record each dynamic ingress decision in the local audit log.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_unenrolled_decision_audited
  <!-- S5/AC3; prose 30; optional-feature -->

- **NET-047** IF a dynamic ingress request is out of range or not permitted THEN THE SYSTEM SHALL leave no partial mapping.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_rejected_leaves_no_partial_mapping
  <!-- S5/AC4; prose 31; unwanted -->
  - IF `min net expose` asks for a port outside the box's dynamic range THEN THE SYSTEM SHALL refuse the request with a message that names the range the box allows.
    tier:   T0
    verify: cargo nextest run -p minimald expose_out_of_range_refusal_names_range
    <!-- S5/AC4; unwanted; the message names the user's flag `--dynamic-range` and the range, never a host component; no prompt is shown for an out-of-range request, so the message does not call it one -->

- **NET-145** IF `min net expose` asks for public exposure on a host that offers none THEN THE SYSTEM SHALL refuse the request, tell the user that public exposure is not available on this host, exit non-zero, and publish nothing.
  tier:     T0
  verify:   cargo nextest run -p minimald expose_public_refused_without_public_surface
  <!-- S3a/AC1; unwanted; an un-enrolled host offers no public exposure (design §7.1), so on every host this spec binds the request is refused; publishing it where a deployment can is the gateway-ingress work, outside this spec (Non-goals); the refusal publishes no local mapping either, so the user is never left guessing whether something was exposed -->

- **NET-048** THE SYSTEM SHALL ship the VM host daemon and the guest payload in the Linux amd64 install.
  tier:     T0
  verify:   just test-installer linux_amd64_manifest_ships_vm_stack
  <!-- S6a/AC1; prose 32; ubiquitous -->

- **NET-049** WHEN `min session start --provider local-minvmd` is run on a fresh Linux install with KVM THE SYSTEM SHALL start the session.
  tier:     T0
  verify:   ./scripts/session-e2e.sh fresh_linux_kvm_activate_local_minvmd
  <!-- S6a/AC2; prose 32; event-driven -->

- **NET-050** THE SYSTEM SHALL ship the VM host daemon and the guest payload in the Linux arm64 install.
  tier:     T0
  verify:   just test-installer linux_arm64_manifest_ships_vm_stack
  <!-- S6b; prose 34; ubiquitous -->

- **NET-051** WHEN `min session start --provider local-minvmd` is run on a fresh arm64 Linux install with KVM THE SYSTEM SHALL start the session.
  tier:     T0
  verify:   ./scripts/session-e2e.sh fresh_arm64_kvm_activate_local_minvmd
  <!-- S6b; prose 34; event-driven -->

- **NET-052** WHEN `min` is asked to create a named VM THE SYSTEM SHALL give it its own state directory, socket, and box-host daemon.
  tier:     T0
  verify:   cargo nextest run -p minvmd named_vm_has_own_state_socket_daemon
  <!-- S7a/AC1; prose 35; event-driven -->

- **NET-053** THE SYSTEM SHALL keep every path of the `default` VM unchanged.
  tier:     T0
  verify:   cargo nextest run -p minvmd default_vm_paths_unchanged
  <!-- S7a/AC2; prose 35; ubiquitous -->

- **NET-054** THE SYSTEM SHALL place a named VM's state under a per-name subdirectory of the provider directory.
  tier:     T0
  verify:   cargo nextest run -p minvmd named_vm_under_per_name_subdirectory
  <!-- S7a/AC2-3; prose 35; ubiquitous -->

- **NET-055** WHEN one VM is stopped THE SYSTEM SHALL leave every other VM running.
  tier:     T0
  verify:   cargo nextest run -p minvmd stop_one_vm_leaves_other_running
  <!-- S7a/AC4; prose 36; event-driven -->

- **NET-056** THE SYSTEM SHALL scope process reaping to the checkout's own VMs.
  tier:     T0
  verify:   just test-shell
  <!-- S7a/AC4; prose 36; ubiquitous -->

- **NET-057** WHILE two VMs run THE SYSTEM SHALL show the VM per box in `min box list -o wide` and in its machine-readable output.
  tier:     T0
  verify:   cargo nextest run -p minimal ls_shows_vm_per_box
  <!-- S7b/AC1; prose 37; state-driven; the VM is the box's host, shown in the HOST column of `-o wide` and always as `host` in `-o json`. `min ls` shows the `min box list --all` table, so the same holds there (Karl's ruling on gominimal/minimal#3937, 2026-12-02). `min ls -o wide` also names the VM on each VM's box-names line when more than one VM runs -->

- **NET-152** THE SYSTEM SHALL list in `min box list --all` the boxes of every VM the user created, a stopped VM included, and mark each box on a stopped VM as stopped.
  tier:     T0
  verify:   cargo nextest run -p minimal box_list_lists_boxes_on_stopped_vm box_list_lists_exited_box_on_stopped_vm
  <!-- S7a, S7b; ubiquitous; every box includes one that exited before its VM stopped (gominimal/minimal#3985): the VM host daemon keeps each box in its state dir until the box is destroyed, an own-address box in its registry and a box with no row in its kept boxes file, and the listing reads both. A box with no row is kept from the id the VM host daemon mints for it, with no name until a hold names it, so an unnamed `host_ip` or `none` box is listed too (gominimal/minimal#3988). A reconcile, which runs for every VM that keeps such a box, forgets a kept box the guest no longer lists, once the grace for its create has passed, so a box the guest reaped on its own, a create that failed after its mint, and an unused mint are not listed (gominimal/minimal#3989); moved from `min ls` to `min box list --all`, whose table `min ls` shows (Karl's ruling B on gominimal/minimal#3937, 2026-12-02); a listing scoped to one project has no project root to match a stopped VM's records against, so it leaves them out; a box whose VM is stopped still exists and still holds its name and files, so leaving it out of the listing hides state the user must act on to start or destroy it -->

- **NET-058** WHEN `min session attach`, `min box exec`, `min box show <box> --network`, `min box rm --force` or `min net forward` names a box THE SYSTEM SHALL resolve the VM that holds the box from the box name, without a global flag.
  tier:     T0
  verify:   cargo nextest run -p minimal box_name_resolves_vm_without_flag
  <!-- S7b/AC1; prose 37; event-driven; the parent binds with one VM as with several, so the two refusals below bind whatever number of VMs runs; the statement names the host-side commands that take a box name, which `box_name_resolves_vm_without_flag` exercises; BCLI-042 removed `min session exec`, `min session policy` and `min session destroy` with no alias, and the statement names their successors; `min net expose` runs inside the box and names no box; `min host stop` names a host, not a box -->
  - IF a `min session` verb or `min net forward` names a box that no VM holds THEN THE SYSTEM SHALL say that no VM holds a box of that name and name the `--vm` flag.
    tier:   T0
    verify: cargo nextest run -p minimal unknown_box_names_vm_flag
    <!-- S7b; unwanted; the flag is the remedy only for a box on a VM the user knows by name; a box on a stopped VM is answered by the sub-requirement below instead -->
  - IF a `min box` verb names a box that no local host holds THEN THE SYSTEM SHALL say that no box has that name, name `min box list --all`, and exit 4.
    tier:   T0
    verify: cargo nextest run -p minimal box_verb_on_stopped_vm_box_refuses_with_start_hint
    <!-- S7b; unwanted; the box verbs take `--provider` and `--host`, not `--vm` (design addressing section), so their not-found answer points at the listing instead of a flag; a box on a stopped VM is answered by the sub-requirement below instead -->
  - IF a command names a box on a stopped VM THEN THE SYSTEM SHALL say which stopped VM holds the box and give the command that starts that VM.
    tier:   T0
    verify: cargo nextest run -p minimal box_on_stopped_vm_names_start_command box_verb_on_stopped_vm_box_refuses_with_start_hint
    <!-- S7b; unwanted; the companion of NET-152's listing: a box the listing shows as stopped is never answered as not found -->

- **NET-059** WHILE two VMs run THE SYSTEM SHALL route hostnames from both through the host's hostname surface at the same time.
  tier:     T0
  verify:   cargo nextest run -p minimald two_vms_hostnames_route_concurrently
  <!-- S7b/AC2; prose 38; state-driven -->

- **NET-060** THE SYSTEM SHALL accept `egress.allow_subnets`, `egress.allow_protocols`, `egress.allow_dns_hosts`, and `egress.deny_subnets` in the box spec.
  tier:     T0
  verify:   cargo nextest run -p boxes spec_accepts_egress_fields
  <!-- S8a/AC1 + S8b/AC1; prose 39; ubiquitous; NET-066 and NET-067 require `allow_dns_hosts` and the local Box Egress Proxy validates its grants against it; `deny_subnets` is the box's half of NET-067's denied range (design §5.3) -->

- **NET-061** THE SYSTEM SHALL show a box's effective egress rules in `min box show <box> --network`.
  tier:     T0
  verify:   cargo nextest run -p minimal policy_shows_effective_egress
  <!-- S8a/AC1; prose 39; ubiquitous -->

- **NET-146** THE SYSTEM SHALL show in `min box list -o wide`, for every box, the effective egress posture that `min box show <box> --network` shows for that box.
  tier:     T0
  verify:   cargo nextest run -p minimald list_sessions_reports_box_address_and_posture
  <!-- S8a/AC1, S9a; ubiquitous; moved from `min ls` to `min box list`, which `min ls` delegates to (gominimal/minimal#3937, Karl's ruling 2026-12-02); the daemon fills each `ListBoxes` entry from the same facts `ListSessions` reports, and the test checks that they agree with the effective policy; the posture is the named default, deny-all, or declared rules, in the words `min box show <box> --network` uses; the listing never shows an internal enforcement value in their place, and never a blank for a box whose egress the daemon decided; where a host-address box runs with its rules unenforced (NET-079), the listing says so in the same words as `min box show <box> --network`; gominimal/minimal#4006 (RC3 output pass, Karl's layout 2026-12-10): the NETWORK column is in `-o wide` only, which shows every box's posture, and the default table has no network column, so a listing fits 80 columns -->

- **NET-062** WHILE a box runs with an own address, IF it opens a connection to a destination its egress rules do not allow THEN THE SYSTEM SHALL drop the connection without resetting it.
  tier:     T0
  verify:   cargo nextest run -p minimald disallowed_egress_dropped_not_reset
  property: for every own-address box and every destination its rules do not allow, the connection is dropped and never reset
  <!-- the Kani harness this cited was retired with `boxes::core::egress::verdict` (#4532); no netcore theorem states this property yet (#4691); S8a/AC2; prose 40; state+unwanted -->
  - IF a box's connection is dropped by its egress rules THEN THE SYSTEM SHALL log a rate-limited structured warning.
    tier:   T0
    verify: cargo nextest run -p minimald egress_drop_logged_rate_limited
    <!-- S8a/AC2; prose 40; unwanted -->
  - WHILE a box runs with an own address, IF it opens a flow to one of the switch's own addresses THEN THE SYSTEM SHALL drop it whatever the box's `egress.allow_subnets` says, except at four port-scoped openings: the resolver's port on the gateway address, the proxy's address for a box on a credentialed lane (NET-134), configured host exposures over the host alias (reached as local reach under the box's rules), and the hostname proxy's port on the node address while the node serves the interim proxy (design §7.1, NET-070).
    tier:   T0
    verify: cargo nextest run -p minvmd box_cannot_reach_switch_api
    <!-- S8a/AC2; prose 40; state+unwanted; a frame-level decision on every plane: design §5.3 (direct-to-IP flows admitted by CIDR rules are always intersected with the infrastructure deny set) and §4.3 rule 2 applied to every box-plane packet, not only DNS answers (NET-067 carries the DNS-answer intersection); the switch's gateway serves its own forwarder and zone configuration from inside the VM, so a CIDR rule covering the switch subnet must not reach it; on a VM-backed host the host-side gate enforces it outside the boundary and the in-VM relay carries the same verdict; on a native host the daemon's relay is the only leg and its switch gateway is the same control surface -->

- **NET-063** WHILE a box runs with an own address, WHEN it opens a connection its egress rules allow THE SYSTEM SHALL complete it.
  tier:     T0
  verify:   cargo nextest run -p minimald allowed_egress_succeeds
  <!-- S8a/AC2; prose 40; state+event -->

- **NET-064** WHILE a box's egress allows only TCP, IF the box sends UDP THEN THE SYSTEM SHALL drop it.
  tier:     T0
  verify:   cargo nextest run -p minimald udp_dropped_when_only_tcp_allowed
  property: for every rule set allowing only TCP and every UDP datagram, the datagram is dropped
  <!-- the Kani harness this cited was retired with `boxes::core::egress::verdict` (#4532); no netcore theorem states this property yet (#4691); S8a/AC2; prose 40; state+unwanted -->

- **NET-065** IF a box spec declares `egress` on a `none` box THEN THE SYSTEM SHALL reject it as a validation error.
  tier:     T0
  verify:   cargo nextest run -p boxes egress_on_none_box_is_validation_error
  <!-- S8a/AC3; prose 41; unwanted; `none` only: a host-address box's `egress` is accepted (NET-120) -->

- **NET-066** WHEN a box resolves a name matched by its `egress.allow_dns_hosts` THE SYSTEM SHALL admit the answer's addresses for that box for the admission window the architecture defines.
  tier:     T0
  verify:   cargo nextest run -p minimald dns_pinned_admission_window
  <!-- S8b/AC1; prose 42; event-driven -->

- **NET-141** WHEN the resolver Minimal owns for a box receives a query for a name that its `egress.allow_dns_hosts` does not match, as NET-066 matches names, and that is not in the box zone (NET-072, including `host.min.internal`), THE SYSTEM SHALL answer NXDOMAIN, citing in the authority section an SOA owned by the root whose minimum is 15 s, and forward the query to no resolver beyond it.
  tier:     T1
  verify:   cargo nextest run -p minimald unmatched_name_nxdomain_with_zone_negative_ttl
  property: for every name, every allow-pattern set, and every zone, the resolver forwards the query beyond the one Minimal owns for the box only if the name matches a pattern or is in the zone, and it never forwards a name that matches none and is not in the zone
  <!-- design §5.3 ("Non-matching names are refused"); event-driven; the complement of NET-066, decided by the same matcher, so admission and refusal never disagree on a name: case-insensitive, a trailing dot ignored, the same wildcard rule. "Beyond the one Minimal owns" covers every onward hop: the gateway resolver, the host's resolvers, and the Egress Gateway when enrolled. The refusal is NXDOMAIN (rcode 3), answered at once, and never a timeout. It is not REFUSED (rcode 5): glibc reads REFUSED as a temporary failure (EAI_AGAIN), so clients such as npm retry it for a minute before they stop, where NXDOMAIN reads as not found and fails at once. The NXDOMAIN cites an SOA owned by the root, so the record covers the asked name. Its minimum and its own TTL are the zone's answer TTL, 15 s (NET-126), so a resolver caches the negative no longer than a positive zone answer, and a name added to the allow list resolves within that bound. The box zone's own negatives are unchanged: they cite the zone's SOA (NET-125 and NET-128). The refusal comes before any onward query, because a forwarded query carries data out in the queried name even when the connection that follows is dropped (NET-062). Names steered to the Box Egress Proxy need no exemption: the credentialed set stays inside the allow list, so they always match. Scope: the requirement binds queries that reach the resolver Minimal owns for the box. For an own-address box, on a native host and inside a VM-backed host alike, that is the relay's DNS gate: the box's `resolv.conf` names the switch gateway, every one of its frames passes the relay (NET-081), and the gate intercepts every standard query to that resolver before it reaches the switch, which is where the refusal is made. For a host-address box inside a VM-backed host it is the node's DNS layer once NET-003's sub-bullet holds; until that routing lands, a host-address box's queries go to the switch gateway without passing a per-box gate, and NET-141 binds nothing for it. A native host-address box shares the host's network namespace, so if its egress rules allow the host's own resolver it can query that resolver directly, and no Minimal resolver sees the query; that is the reduced tier the design concedes for host-address boxes, and closing it needs a native routing rule this spec does not yet state. On a VM-backed host the refusal follows NET-066's two legs: the deciding copy is host-side, in minvmd's DNS gate outside the VM escape boundary, and the in-VM gate is the precision copy, so the VM-host proof must show the refusal at the host-side leg. For an own-address box, the host-side copy decides the box's UDP queries to that resolver. A deny-all box's query passes only when every question is in class IN and is for a box-zone name. The query of a box that declares `egress.allow_dns_hosts` passes only when every question is in class IN and names a declared name, matched as NET-066 matches names, or a box-zone name. The host-side copy drops any other query, and any datagram that is not a readable standard query, before the switch and silently toward the guest. So the box meets the in-VM gate's NXDOMAIN, and no resolver beyond the box's own is asked the name. For a deny-all box or one that declares `egress.allow_dns_hosts`, the host-side copy drops every TCP segment to that resolver on port 53, whatever it carries. A box sends a query over TCP only after a truncated UDP answer, and for such a box that lookup is not served. The host-side copy is a narrowing the daemon applies after the network kernel's decision: tests check it, and no theorem covers it (netcore registry row NC46). It does not decide the queries of an own-address box that declares no names and is not deny-all. A host-address box inside a VM-backed host rides the node's row, which declares no names, so the host-side copy does not decide its queries either; https://github.com/gominimal/minimal/issues/3595 tracks that. The T1 property is the proof that no onward query is made. The session e2e has three legs for names outside the allow list, and one for TCP. The deny-all box's leg asserts rcode 3 with the root-owned SOA on the wire, and a fast resolution failure: its lookup fails inside 5000 ms, and its connection fails at resolution. The disallowed-name leg of the box with a partial allow list asserts rcode 3 with the root-owned SOA too, and a fast resolution failure: its connection fails at resolution, inside 5000 ms. The hostname-only box's leg asserts that its connection to an undeclared name fails at resolution, inside 5000 ms. On a VM-backed host, a box that declares one DNS host and allows every subnet asserts that its query over TCP for that name to that resolver gets no answer: its rules admit the resolver's port, so only the host-side copy drops the query. None of the legs observes whether an onward query occurs. -->

- **NET-172** WHEN the resolver Minimal owns for a box refuses a name under NET-141 THE SYSTEM SHALL record the name, the query's record type and the time against the box, and `min box show <box> --network` SHALL show the box's recorded names, each with how many queries for it were refused and when the last one was, in the text and in the `-o json` document.
  tier:     T0
  verify:   cargo nextest run -p minimald refused_name_recorded_for_box
  <!-- issue #3970; event-driven; a refusal answered inside the box leaves the user nothing to read on the host, so a tool that fails behind an allow list gives no hint of the name to add. The record is the box host daemon's, kept in memory under the box id by the DNS gate that refuses the name, and read over the runtime facts reply. It outlives the box's relay, so a stopped box still shows the names refused while it ran. A daemon restart forgets it. The same daemon serves the show on a native host and inside a VM-backed host, so both read one record. A build's relay has no box id at attach and records nothing. The text form shows the names under the policy, the most recent refusal first, and shows nothing for a box refused no name. Refused connections (NET-062) are not shown here: their drop line is rate-limited per rule, not per destination, so it cannot list them by destination. -->
  - IF a box's resolver refuses a name the box's record already holds THEN THE SYSTEM SHALL count the refusal on the name's record and update its last time, and add no record.
    tier:   T0
    verify: cargo nextest run -p minimald refused_name_repeats_are_counted_not_recorded_again
    <!-- unwanted; a chatty client (telemetry retries) asks for one name again and again, so a repeat is a count, never a new row -->
  - IF a box's resolver refuses a new name while the box's record holds the most names it keeps THEN THE SYSTEM SHALL replace the name refused longest ago, and `min box show <box> --network` SHALL show how many names it no longer keeps.
    tier:   T0
    verify: cargo nextest run -p minimald refused_names_past_the_bound_replace_the_oldest
    <!-- unwanted; the box chooses its names, so the record is bounded per box (32 names), and the daemon keeps the records of a bounded number of boxes (1024), forgetting the one whose last refusal is oldest -->
  - WHILE a box runs inside a VM-backed host, WHEN its refusal of a name is logged THE SYSTEM SHALL append a record naming the box and the name to the VM host daemon's audit log, under the per-box cap and window that NET-062's refused flows use.
    tier:   T0
    verify: cargo nextest run -p minvmd refused_name_logged_on_host
    <!-- event-driven; the in-VM daemon reports the refusal when NET-141's rate-limited refusal line fires, once a name a minute, over the channel the refused flows ride, so the host keeps a copy outside the VM beside them; a repeat of the name in the host's window writes nothing more -->

- **NET-067** IF an allowed name resolves into the box's `egress.deny_subnets` or the infrastructure deny set THEN THE SYSTEM SHALL refuse the connection.
  tier:     T2
  verify:   cargo nextest run -p minimald denied_range_resolution_refused
  property: for every resolved answer set and every allow, deny, and infrastructure-deny CIDR set, the admitted set contains no denied address
  harness:  kani_rebinding_intersection_admits_no_denied_address, exhaustive to an unwind bound of 4 over IPv4 answers with at most 4 CIDRs per set; requires the intersection to be a pure function over owned addresses and CIDRs, separate from resolver I/O
  <!-- S8b/AC2; prose 43; unwanted; the infrastructure deny set is design §5.3's: link-local and metadata ranges, loopback space, the `100.64.0.0/10` plane, the gateway's own addresses (un-enrolled, the helper's and the answerer's), and RFC 1918 unless `egress.allow_subnets` covers the answer -->
  - IF an allowed name resolves into a denied range THEN THE SYSTEM SHALL log the name and the answer.
    tier:   T0
    verify: cargo nextest run -p minimald denied_range_resolution_logged
    <!-- S8b/AC2; prose 43; unwanted -->

- **NET-136** WHEN a box asks the node's DNS layer for an AAAA, HTTPS (type 65) or SVCB (type 64) record THE SYSTEM SHALL answer NODATA.
  tier:     T0
  verify:   cargo nextest run -p minimald aaaa_https_and_svcb_queries_are_nodata
  <!-- design §5.3 (v0.9); event-driven; the gateway resolver's rule for every name in v1: AAAA because no IPv6 admission path exists yet, so happy-eyeballs degrades cleanly to IPv4 instead of timing out (an interim the IPv6 dual-stack epoch replaces, design §12 item 5); HTTPS and SVCB because an address hint would be either unadmitted, a silent stall for a client racing it, or a new admission path outside NET-067's intersection; `alpn="h3"` would invite the QUIC probes design §5.7 suppresses; and an ECH configuration would hide the SNI the gateway's monitoring reads -->

- **NET-068** WHILE a box's egress is a hostname-only allowlist naming every host that `git clone`, `npm install`, `pip install`, and a container pull contact THE SYSTEM SHALL complete those operations.
  tier:     T0
  verify:   cargo nextest run -p minvmd hostname_allowlist_toolchain_completes
  verify:   cargo test -p minimald hostname_allowlist_box_loopback_connect_is_admitted
  <!-- The guest table does not refuse a box's own loopback traffic, such as
       git's connect to 127.0.0.1. An own-IP box has a network namespace of
       its own and no classifier leaf, and a hostname allowlist is not
       deny-all. Every refusing rule of the guest table needs a socket of the
       boxes subtree. The one refusal on lo that a guest boot log carries is
       the effect probe's, from its deny leaf at boot, so the verify reads the
       log only from the first tool on and fails on a refusal on lo there. -->
  <!-- S8b/AC3; prose 44; state-driven; the story's list also names apt, which the composed base (the gominimal/pkgs base, no Debian userland) does not ship, so no box can run it; the container pull keeps the rotating-CDN shape apt stood for, and git, npm and pip cover the pinned-name shape; the five-tool list came from the egress-gateway spike as an illustration, not as a requirement in itself. The
       allowlist the verify uses names all three hosts Docker Hub's blob redirect
       lands on (the cloudflare and cloudfront CDNs, and the S3 bucket
       docker-images-prod.s3.dualstack.us-east-1.amazonaws.com): every host the
       pull may contact is a host it contacts, and exact names are preferred to
       a CIDR fallback, so the list is the union and must not be trimmed to one
       of them. The proof is a
       local VM run until the VM lanes export the switch binary to the harness
       step; then it is verified in CI. -->

- **NET-069** IF a request through the hostname proxy targets a port the target box has not published THEN THE SYSTEM SHALL refuse it with the same refusal as a direct connection.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_undeclared_port_refused_like_direct
  verify:   cargo nextest run -p minimald proxy_forwards_runtime_published_port
  property: for every target box, every port it has not published, and every proxied request to it, the refusal equals the direct-connection refusal
  <!-- the Kani harness this cited was retired with `boxes::core::egress::verdict` (#4532); no netcore theorem states this property yet (#4691); S8c/AC1; prose 45; unwanted; "published" covers a declared port and a port published while the box runs (NET-016, NET-044), so a port a direct connection reaches is never refused through the proxy (NET-071); for a host-address box, published means bound: the host-address lane does not filter (design §7.1 parity bullet), so its verdict admits every port and a port nothing listens on is unreachable, not refused -->

- **NET-070** IF a request through the hostname proxy comes from a caller whose egress rules deny the target THEN THE SYSTEM SHALL refuse it.
  tier:     T0
  verify:   cargo nextest run -p minimald proxy_caller_egress_denied
  property: for every caller whose egress rules deny the target, every proxied request is refused
  <!-- the Kani harness this cited was retired with `boxes::core::egress::verdict` (#4532); no netcore theorem states this property yet (#4691); S8c/AC1; prose 45; unwanted -->

- **NET-071** THE SYSTEM SHALL apply the hostname proxy's ingress and egress refusals to host-address and own-address targets alike.
  tier:     T1
  verify:   cargo nextest run -p minimald proxy_parity_across_network_modes
  property: for every network mode, every rule set, and every request, the hostname proxy's verdict equals the direct connection's verdict, except on a host that cannot decide a host-address box's egress per box, where the proxy refuses what the caller's egress rules deny or what it cannot attribute, and the box's direct connections run unenforced
  <!-- S8c/AC2; prose 45; ubiquitous; the verdict, not the HTTP status, is what equals the direct connection's: a refused verdict reads 403 Forbidden naming the reason; an admitted request whose upstream refuses the connection or times out reads 502 Bad Gateway, in every network mode; the one exception to parity: on a host that cannot decide a host-address box's egress per box, the proxy still refuses that box's request when its rules deny the target or when the proxy cannot attribute it, while its direct connections run unenforced -->
  - IF a request through the hostname proxy targets a host-address box's port that a listener holds only at 127.0.0.1 THEN THE SYSTEM SHALL refuse it and tell the user to bind the port to 0.0.0.0.
    tier:   T0
    verify: cargo nextest run -p minimald proxy_refuses_loopback_only_host_address_port
    <!-- unwanted; a host-address box shares loopback with its host, so a 127.0.0.1 listener can be a host service; the proxy reads the listeners from the daemon's own /proc/net/tcp, on a native daemon and inside a VM alike, and refuses before it dials; a port that a 0.0.0.0 or :: listener holds is forwarded, unless a 127.0.0.1 listener also holds it, since a dial to 127.0.0.1 reaches that one first; a listener at another specific address never makes the port reachable, and a port that nothing holds is unreachable, not refused -->

- **NET-135** THE SYSTEM SHALL route through the hostname proxy only HTTP/1.1 requests and CONNECT tunnels, and close a connection that opens with the HTTP/2 prior-knowledge preface.
  tier:     T0
  verify:   cargo nextest run -p minimald hostname_proxy_closes_h2_preface
  <!-- design §5.7 (v0.9); ubiquitous; the preface is designed to read as an invalid HTTP/1.1 head, so it fails fast rather than stalling; the proxy has no TLS socket of its own, and h2 inside an accepted CONNECT tunnel is pass-through, parity-checked at connect -->
  - IF a request through the hostname proxy carries `Upgrade: h2c` THEN THE SYSTEM SHALL remove it, its `Connection` token and `HTTP2-Settings`, and route the request as HTTP/1.1.
    tier:   T0
    verify: cargo nextest run -p minimald hostname_proxy_strips_h2c_upgrade
    <!-- design §5.7; unwanted -->

- **NET-072** THE SYSTEM SHALL resolve box-zone names with no `egress.allow_dns_hosts` entry.
  tier:     T0
  verify:   cargo nextest run -p minimald box_zone_resolution_needs_no_allow_entry
  <!-- S8c/AC3; prose 46; ubiquitous; one spelling for the field throughout; the architecture's canonical Box Spec spelling is `egress_allow_dns` (box.toml), reconciled by the box-spec schema work (Design reasoning) -->

- **NET-073** WHEN a box connects to a box-zone name THE SYSTEM SHALL enforce the target's ingress rules and the source's egress rules at connection time.
  tier:     T0
  verify:   cargo nextest run -p minimald box_zone_connection_enforced_at_connect
  <!-- S8c/AC3; prose 46; event-driven -->

- **NET-163** WHILE the box host is VM-backed or the box is an own-address box, IF a box's `egress.allow_dns_hosts` names the name of another box THEN THE SYSTEM SHALL admit the box's flows to that box's address under that box's ingress rules.
  tier:     T0
  verify:   cargo nextest run -p minimald zone_name_in_allow_dns_hosts_admits_the_named_box
  verify:   cargo nextest run -p minvmd zone_name_rule_admits_sibling_lease_under_its_ingress
  <!-- S8c/AC3; design v0.9.2 §7.1: a box-zone name in `allow_dns_hosts` admits the address the name answers with, for `<name>.min.internal` the named box's lease under that box's ingress; `host.min.internal` is not a box's name, and NET-160 alone governs it, at the exposed ports; the entry governs reach alone, and resolution stays unconditional (NET-072); the name is the box's name as the architecture's Addressing defines it, the entry name unless `[box] name` or `--name` sets one, so two entries can name each other before either box exists; names are per host, not per project, so the rule matches the box that holds the name on the host; CIDR coverage of the plane stays the fall-through and is never the documented spelling (gominimal/inbox#586); a native host-address box has no interposition point that reads names, so a name rule admits nothing for it (NET-079: the classifier covers addresses, never names); state+unwanted -->
  - WHILE the box host is VM-backed or the box is an own-address box, IF a box's `egress.allow_dns_hosts` names `<name>`, and a flow from the box targets a parallel instance `<name>-<n>` that no entry of the list names, and its `egress.allow_subnets` does not cover the instance's address THEN THE SYSTEM SHALL refuse the flow.
    tier:   T0
    verify: cargo nextest run -p minimald zone_name_rule_does_not_cover_a_parallel_instance
    <!-- S8c/AC3; design v0.9.2 §7.1 and architecture Addressing (`run` and `--new` create `<name>-<n>`); exact names, never a prefix; the `allow_subnets` fall-through stays, as in NET-160; unwanted -->

- **NET-074** WHERE the deny-all default is in force and the opt-out flag is not set, WHEN a box is created with an `egress` section, or an own-address box with none, THE SYSTEM SHALL give each destination allow list the expanded section leaves absent, `allow_subnets` and `allow_dns_hosts`, no reach in that dimension, so that an own-address box with no `egress` section reaches no external address.
  tier:     T0
  verify:   cargo nextest run -p minimald own_ip_default_deny_all
  verify:   cargo nextest run -p boxes absent_destination_lists_grant_nothing_once_merged
  <!-- S9a/AC1; prose 47; feature+event; stated per list, not per section: an absent list in the expanded spec grants nothing (the `network` table merges by key between layers, and a later layer's `egress` table replaces an earlier one whole, as gominimal/arch#188 rules, so an absent list is simply absent; a later layer's `mode = "none"` clears the inherited `egress` and `ingress`), so a section that names only `allow_dns_hosts` reaches its names and no address directly, and allow-all is written out (`0.0.0.0/0` and `::/0` in `allow_subnets`), never left to an absent list; the per-list rule is not mode-qualified, as the architecture's default-deny rule is not: a declared section on a host-address box resolves the same, a host that decides per box reads the resolved shape (NET-079) and refuses a narrowing list it cannot enforce, and only the absent-section default is an own-address box's; `allow_protocols` is a filter over the reach the two destination lists grant and grants none itself, so its absence narrows nothing and `allow_subnets = ["0.0.0.0/0"]` alone is allow-all; `::/0` grants nothing until an IPv6 path exists (NET-082) and is written as the forward-compatible spelling; supersedes the earlier shipped meaning of an absent `allow_subnets` or `allow_dns_hosts` list, allow-all, in a declared section, and with it the earlier allow-all for an own-address box with no `egress` section; NET-076 binds the announcement window and NET-077 the opt-out -->
  - WHERE the opt-out flag is not set, WHEN the user activates an own-address box with no `egress` section THE SYSTEM SHALL print one line that names the deny-all default and the flags that declare reach.
    tier:   T0
    verify: cargo nextest run -p minimal deny_all_in_force_note_printed
    <!-- S9a/AC2; prose 48; optional-feature+event; the in-force note that replaces NET-076's announcement; the verify test is Linux-only (`#[cfg(target_os = "linux")]`), as it drives the compiled binary against a local daemon -->

- **NET-075** WHERE the deny-all default is in force and the opt-out flag is not set, WHILE an own-address box has no `egress` section THE SYSTEM SHALL show `deny-all` in `min box show <box> --network`.
  tier:     T0
  verify:   cargo nextest run -p minimal policy_shows_deny_all_default
  <!-- S9a/AC1; prose 47; feature+state -->

- **NET-076** WHILE the deny-all default is announced but not yet in force THE SYSTEM SHALL print the coming change at activate.
  tier:     T0
  verify:   cargo nextest run -p minimald own_ip_default_deny_all
  <!-- S9a/AC2; prose 48; state-driven; interview decision; window ended: the default is in force as of the change that flips both phase constants, so this requirement's condition no longer holds; the verify test proves that, asserting the shipped phase is `InForce`; the note printed in force is NET-074's child requirement -->

- **NET-077** WHERE the deny-all opt-out flag is set THE SYSTEM SHALL keep the shipped allow-all meaning of an absent `egress` section and of an absent allow list in a declared one.
  tier:     T0
  verify:   cargo nextest run -p minimald deny_all_opt_out_keeps_prior_default
  <!-- S9a/AC2; prose 48; optional-feature; the shipped meaning is the earlier one, where an absent `egress` section and an absent `allow_subnets` or `allow_dns_hosts` list allow all; the opt-out is one flag for the section and its lists, since NET-074 is the one rule it defers -->

- **NET-078** THE SYSTEM SHALL classify node-plane traffic and the host-address cohort separately with distinct source identities.
  tier:     T0
  verify:   cargo nextest run -p minimald node_plane_and_cohort_distinct_sources
  <!-- S9b/AC1; prose 49; ubiquitous -->
  - WHERE the host is not VM-backed, WHILE no association exists THE SYSTEM SHALL decide the two identities as distinct classifier matches with no source translation: a process in the boxes cgroup subtree is the host-address cohort, and a process outside it is the node-plane set.
    tier:   T0
    verify: cargo nextest run -p minimald unenrolled_native_identities_are_cgroup_matches_without_snat
    <!-- design §7.4 (v0.8) and §4.1; state-driven within the WHERE; the ruling on an un-enrolled host: no gateway reads a source address until an association exists, so the identities are the classifier's own matches and nothing is translated; they stay in this document rather than moving to the enrolled-host egress document, because the matches are what the deny-all verdict (NET-079) and the node-plane record (NET-080) are decided on, with or without a gateway -->
  - WHERE the host is not VM-backed, WHEN an association is established THE SYSTEM SHALL apply the reserved SNAT addresses, the node-plane address and the host-ip cohort address, the two reserved addresses of the egress-plane block (design §4.2), to the same two matches without reinstalling the classifier.
    tier:   T0
    verify: cargo nextest run -p minimald association_applies_reserved_snat_without_classifier_reinstall
    <!-- design §7.4 (v0.8) and §4.2; event-driven within the WHERE; the privileged step installs the matches once and the association adds the translation to them, so the operator takes no second step; on a VM-backed host the SNAT rules stay in force while un-enrolled, since the host-side helpers are the egress gateway there (design §7.1) -->

- **NET-079** WHILE a host-address box is declared deny-all THE SYSTEM SHALL refuse every outbound connection it opens, deciding inside the box host on the box's own declaration.
  tier:     T0
  verify:   cargo nextest run -p minimald host_ip_deny_all_no_outbound
  <!-- S9b/AC2; prose 50; state-driven; the per-box decision for host-address boxes is the box host's classifier (design §4.1, UC3), matching the box's own cgroup before any source translation; outside the box host the cohort is one identity (NET-078) and the resident union is the floor; the last sub-requirement below states the one host where no per-box decision exists and what the box does there -->
  - WHILE a host-address box is declared deny-all THE SYSTEM SHALL admit the box's connections to the resolver Minimal owns for it, at that resolver's address and port, and to no other loopback destination.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_deny_all_reaches_only_the_answerer
    <!-- design §4.1; state-driven; the one carve-out from a deny-all verdict, by address and port, never loopback-wide: a loopback baseline exception for every box is rejected in the design reasoning; with the resolver rule below (and NET-003's inside a VM-backed host) a deny-all box resolves exactly the names that resolver holds and reaches nothing else -->
  - WHERE the host is not VM-backed, WHILE a host-address box is declared deny-all THE SYSTEM SHALL resolve its lookups through the box zone's answerer and never through the host's own resolver.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_box_resolves_through_answerer
    <!-- design §4.1 (the deny-all carve-out) and §7.1; state-driven; sits here rather than under NET-003 because it is the deny-all carve-out's other half and lands with the classifier, not with host name resolution; on a native host the stub a host-address box would otherwise reach is the host's resolver, which forwards any name upstream, so a deny-all box would resolve arbitrary names through the carve-out; the answerer forwards nothing and holds only the zone, which is the whole answer for a deny-all box; the native answerer answers a name outside the box zone NXDOMAIN citing the root-owned SOA with a 15 s minimum, not REFUSED, so such a name fails at once on a native deny-all box too; inside a VM-backed host the in-VM guest resolver a deny-all box's lookups are steered to answers a name outside the box zone the way NET-141 does, NXDOMAIN citing the root-owned SOA with a 15 s minimum and forwarded nowhere, not REFUSED, which glibc reads as a temporary failure that clients retry; a native host-address box that is not deny-all (NET-074 scopes the deny-all default to own-address boxes) is bound by nothing here and belongs to the open question on native forwarding, whose interim is the host's resolver -->
  - WHILE a box is a host-address box, whatever its declaration, THE SYSTEM SHALL keep every process of that box inside the cgroup its verdict is decided on, so that no process in the box can move itself or a child out of it.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_box_cannot_leave_its_cgroup
    <!-- design §4.1; state-driven, and not inherited from the deny-all WHILE above: the classifier decides every host-address box's verdict on its cgroup, so an allow-list box that could leave its leaf would take a sibling's verdict; the box host's obligation, not a property of the kernel: the box is confined by a cgroup namespace rooted at its own placement on a mount that treats namespaces as delegation boundaries, with the host's cgroup mount kept out of the box's mount namespace; a box as the daemon's user with write access to a common ancestor can otherwise migrate itself -->
  - WHEN the daemon starts a process inside a host-address box that has a classifier leaf by joining its namespaces (an exec, a lifecycle hook, the dial of a forwarded port) THE SYSTEM SHALL run that process in the box's leaf, and never in the daemon's own.
    tier:   T0
    verify: cargo nextest run -p minimald an_exec_and_a_hook_into_a_placed_box_join_its_leaf
    verify: cargo nextest run -p minimald a_hook_injection_joins_the_box_leaf
    verify: cargo nextest run -p minimald a_hook_into_a_host_address_box_takes_the_udp_443_check
    <!-- design §4.1; event-driven; an attach starts nothing by joining namespaces: the attach shell is the box's launch, placed with the box; the daemon's leaf carries the node plane's identity (NET-078), so a box's code that ran there would be decided as node-plane traffic rather than on the box's own verdict; a process inherits its cgroup at fork and joining a cgroup namespace moves nothing, so the joined process takes the leaf from a write made before it joins the namespaces, the only place that write can happen from; while the cohort blocks UDP 443 the leaf is the cohort's blocked one (BEP-018), which carries the same verdict -->
  - IF a process the daemon starts inside a host-address box by joining its namespaces cannot join the box's classifier leaf THEN THE SYSTEM SHALL stop it before its program runs, whatever the box's declaration, and end it with an exit code of its own, which `min box exec` reports as a refusal. The refusal says that the box stopped when the leaf is gone, and otherwise that the box's network rules do not apply to the command.
    tier:   T0
    verify: cargo nextest run -p minimald an_injection_that_cannot_join_its_box_leaf_is_refused_for_every_verdict
    verify: cargo nextest run -p minimald an_injection_whose_box_leaf_is_gone_says_the_box_stopped
    verify: cargo nextest run -p minimal box_exec_reports_an_injection_that_never_started_as_a_refusal
    <!-- design §4.1; unwanted; not scoped to deny-all: a process of an allow-all box left in the daemon's leaf runs under the node plane's identity and outside the UDP 443 block its leaf carries, so no declaration makes the failure safe to run through; a box this host placed in no leaf is NET-079's exception above and joins nothing -->
  - WHERE the host is not VM-backed, WHILE the box host cannot decide per box, WHEN a session starts THE SYSTEM SHALL record that host-address boxes have no per-box enforcement on that host, and, WHILE the box declares egress (deny-all, any allow or deny flag, or an `egress` section), print an advisory naming the cause, with `min finalize-install` as the command that installs the classifier's privileged step when that step is what is missing, with no privilege prompt, at session start and in the in-box banner alike.
    tier:   T0
    verify: cargo nextest run -p minimald native_host_advises_classifier_install_without_prompt
    verify: cargo nextest run -p minimald classifier_advisory_prints_only_while_box_declares_egress
    <!-- design §7.4; state+event; the deny-all copy is `note: you asked this box for no network access, but this machine can't enforce it yet, so the box can still reach the network.` followed by `  Enforce it: min finalize-install   (or start the box with --network own_ip, which enforces it now)`; a box that declares nothing is told nothing, since it has no declaration to go unenforced, and the in-box banner follows the same rule; the command is the installed CLI's own verb, never a placeholder and never a remote fetch; the causes are the privileged step not installed, or the host unable to confine a box as above (cgroup2 mounted without delegation-boundary namespaces, or the host's cgroup mount not keepable out of the box's mount namespace); installing the step clears only the first, so the command is named only for it; the ruleset needs a capability the native daemon lacks, so a native host takes one privileged install step in NET-122's advisory pattern; until then the host has no per-box host-address enforcement and says so at session start, visible to policy; refusing host-address egress declarations until then, and scoping the classifier to VM-backed hosts, are the shapes the architecture's ruling on the native install step rejected (design §7.4 and its v0.8 change history); the enforcement the host records covers addresses, never names, while the open question on native forwarding is open -->
  - WHERE the host is not VM-backed, WHILE the box host cannot decide per box, WHILE a host-address box is declared deny-all or carries an `egress` section, THE SYSTEM SHALL run the box with no per-box verdict and its declaration unenforced, recorded as such, and never refuse the box or its connections on that ground.
    tier:   T0
    verify: cargo nextest run -p minimald unenforcing_native_host_runs_host_ip_box_unenforced
    <!-- design §7.4; state-driven; the explicit exception to this requirement's deny and to NET-080's node-plane record: on that host there is no classifier, so there is no verdict to fail closed on, and the architecture's ruling on the native install step rejected turning the missing step into a hard failure for a mode whose chooser accepted the reduced tier; whether such a box may run there is policy's call on the recorded attribute, not the box host's; the box's declaration is enforced the moment the host can decide per box -->
  - WHILE the box host decides per box, WHEN a host-address box is created or launched with an `egress` declaration the box host's classifier cannot enforce THE SYSTEM SHALL refuse the creation or launch with an error naming each unenforced rule.
    tier:   T0
    verify: cargo nextest run -p minimald per_box_host_refuses_unenforceable_host_ip_declaration
    <!-- design §4.1 and §7.4; state+event; interim, retired when the classifier enforces a host-address box's declared address rules on its cgroup; the classifier decides addresses, never names, and enforces only the deny-all verdict, so any `deny_subnets` entry and any allow list short of every allow list present and empty is a rule it cannot enforce; reporting per-box enforcement over an unenforced declaration is a false claim, and the refusal replaces it with an honest one while own-address boxes stay the restricted mode; distinct from the sub-requirement above, which governs a host that cannot decide per box, where the box runs unenforced and is never refused on that ground: this one governs a host that decides per box but not for this declaration's shape; launch is covered as well as creation because the host's fact is read again at each launch, so a box created on a host that could not decide, or persisted before this rule, can reach a host that now decides per box; the launch record never claims per-box enforcement for such a declaration -->

- **NET-080** WHILE a host-address box is declared deny-all THE SYSTEM SHALL complete the daemon's own registry, cache and control-plane lookups on the same host and record them as node-plane traffic.
  tier:     T0
  verify:   cargo nextest run -p minimald daemon_fetch_survives_cohort_deny
  <!-- S9b/AC2; prose 50; state-driven; un-enrolled, the node-plane set is NET-130's. The node plane's own lookups are the registry, the cache and the control plane only. A source a package declares is never node-plane traffic: its fetch runs in a build box (NET-155), and the node-plane record does not list it (`a_source_fetch_is_not_recorded_as_node_plane_traffic`). [#2802](https://github.com/gominimal/minimal/issues/2802) tracks this. -->

- **NET-155** WHEN `minimald` runs a package build for a box THE SYSTEM SHALL run the build in a build box, in a network namespace of that build box, and never in the host's or the daemon's network namespace.
  tier:     T0
  verify:   cargo nextest run -p op box_build_never_gets_the_host_plan
  verify:   cargo nextest run -p minimald box_package_build_runs_in_a_build_box
  <!-- event-driven; a build box is a box of the `build` Box Type (BOX-209); the build's sandbox has no route but the build box's own, so the build box's egress decides every connection the build opens, whatever the requesting box's network mode. `mip`, which runs outside any box, keeps its host network plan. A build box that needs no network stays in an empty network namespace (the first sub-requirement). A build box with a network has an address of its own, never the host's. Which rules the build box has is NET-165's and NET-169's. The positive path, a cold source fetch in a deny-all box's build box, has its live proof in `a_build_box_fetches_its_source` in `scripts/session-e2e.sh`. -->
  - WHILE a package's build steps declare neither `needs.dns` nor `needs.internet`, on the package or in its dependencies, THE SYSTEM SHALL run the build steps in an empty network namespace, even when the build box has a network for its source fetch.
    tier:   T0
    verify: cargo nextest run -p op build_that_needs_no_network_stays_in_an_empty_namespace
    <!-- state-driven; decision 5: a build that needs no network stays hermetic. A dependency's `needs` counts, as `SpecBuild` has always read it. A package that uses the network in its build steps declares it in `needs`, in gominimal/pkgs. A patched build keeps its network and counts as workspace (NET-169). -->
  - IF a package build for a box needs the network and its build box has no network, or its build box follows the box's rules and those rules do not admit a source's host, THEN THE SYSTEM SHALL refuse the build before its first step and before any packet of it leaves, name the package and the box, and name as the next step the command options and the `minimal.toml` setting that give the box that reach, with the source's host when the build names one.
    tier:   T0
    verify: cargo nextest run -p op build_box_with_no_network_refuses_before_any_packet
    verify: cargo nextest run -p op source_fetch_runs_in_the_build_box
    verify: cargo nextest run -p minimald box_package_build_runs_in_a_build_box
    verify: cargo nextest run -p minimald a_box_refuses_a_source_host_it_does_not_list
    verify: cargo nextest run -p minimald admits_name_answers_as_the_gate_does
    verify: cargo nextest run -p minimald unreachable_source_names_the_package_and_the_host
    <!-- unwanted; a `none` box's workspace build, and a deny-all box's; the name lookup of a source host counts as a packet, so nothing resolves first. Whether the rules admit a host is the answer the box's own name query would get (NET-141): a partial `allow_dns_hosts` list refuses a host it does not name. Rules that admit a host only by `allow_subnets` are decided on the build box's network, so such a failure names the host and the reason, as the next sub-requirements state. The daemon writes the error line for every path that starts a box's build: the box's launch, `min package build`, `min add`, a patched build and `materialize`. A `none` box's next step is `--network host_ip`. A deny-all box's names `--allow-dns-hosts` with the source's host, or with a placeholder when the build names none. Where `--allow-dns-hosts` is the step, the refusal also names the `network.egress.allow_dns_hosts` key in `minimal.toml`. [#2802](https://github.com/gominimal/minimal/issues/2802) asks for this on `gs://` sources first. -->
  - WHERE the host is not VM-backed, IF a build box needs a network that the host cannot make THEN THE SYSTEM SHALL refuse the build, name what is missing and one next step, and keep the build off the host's network.
    tier:   T0
    verify: cargo nextest run -p minimald a_build_without_its_own_network_stack_is_refused
    <!-- unwanted; the host makes the network with `/dev/net/tun` and the daemon's network switch, and either can be missing. A host-address box's builds on a native host took the host's network before build boxes. A build box's network is its own on every host, so a host without the own-address stack refuses those builds and uncached source fetches, and states the requirement, rather than widen the build to the host. -->
  - WHEN a build box needs a declared web source or `gs://` source that the download cache does not hold THE SYSTEM SHALL fetch it in a process inside the build box's network namespace, resolve the source's host name through that namespace's resolver, and check its content hash outside the build box before the build uses it.
    tier:   T0
    verify: cargo nextest run -p op source_fetch_runs_in_the_build_box
    verify: cargo nextest run -p op gs_source_fetches_over_https_in_the_build_box
    <!-- event-driven; [#2802](https://github.com/gominimal/minimal/issues/2802): every source fetch of a box build runs in its build box. The fetch process is the daemon's own program, run as `__build-fetch` with one URL and one hash; it holds no session data and writes one file. A `gs://bucket/object` source is fetched anonymously from `https://storage.googleapis.com/bucket/object`, and `storage.googleapis.com` is the source's host for rules and display. The name query leaves from the build box, under the build box's rules (NET-141). The download cache and its re-hash on every read stay as they are. -->
  - IF the fetch of a package's source cannot connect, or its connection does not get an answer within 15 seconds, THEN THE SYSTEM SHALL fail the build without a retry and name the package, the host and the reason.
    tier:   T0
    verify: cargo nextest run -p common a_failed_connect_names_the_host
    verify: cargo nextest run -p common a_refused_connect_is_not_retried
    verify: cargo nextest run -p common an_unanswered_connect_is_not_retried
    verify: cargo nextest run -p common an_unplaced_connect_to_a_dropping_address_times_out
    verify: cargo nextest run -p common a_failed_build_box_fetch_names_the_host
    verify: cargo nextest run -p common a_gs_source_fails_when_no_answer_comes
    verify: cargo nextest run -p common only_the_bounds_timeout_reads_as_no_answer
    verify: cargo nextest run -p op source_fetch_failure_strips_url_credentials
    verify: cargo nextest run -p minimald unreachable_source_names_the_package_and_the_host
    <!-- unwanted; [#2802](https://github.com/gominimal/minimal/issues/2802): a source that the rules refuse fails its build in seconds, so a refusal, a name the build box's resolver does not answer, and a connection with no answer are never retried. -->
  - IF a build box's fetch of a source fails after its connection opened, with a server error status, a 429 status or a body cut off, THEN THE SYSTEM SHALL fetch the source again, at most three more times with a wait that doubles before each, and fail the build with the last attempt's error when no attempt succeeds.
    tier:   T0
    verify: cargo nextest run -p common a_transient_fetch_failure_is_retried_until_it_succeeds
    verify: cargo nextest run -p common a_persistent_server_error_gives_up_after_the_retries
    verify: cargo nextest run -p common a_client_error_or_a_hash_mismatch_is_not_retried
    <!-- unwanted; the remote cache retries a transient fetch with the same count and backoff (`rcache::DEFAULT_FETCH_RETRIES`). Any other status, and a hash mismatch, fail the first attempt, because another attempt gets the same answer. -->
  - IF a source's host is a literal address THEN THE SYSTEM SHALL state no command options and no `minimal.toml` setting in the refusal.
    tier:   T0
    verify: cargo nextest run -p minimald unreachable_source_names_the_package_and_the_host
    <!-- unwanted; `--allow-dns-hosts` and `allow_dns_hosts` take a name, so neither admits a literal address. -->

- **NET-165** WHEN `min` creates a box THE SYSTEM SHALL make the box's table outside the box host, holding for each spec hash at the pins in the client's own `minimal.toml` that earns a grant (NET-166) its declared sources and whether its build steps get the internet, and SHALL hand that table to the host-side creator before any process of the box exists.
  tier:     T0
  verify:   cargo nextest run -p op build_table_reads_the_pinned_commit_only
  verify:   cargo nextest run -p op package_with_nothing_to_reach_has_no_entry
  verify:   cargo nextest run -p minimal a_long_table_files_under_the_request_line_limit
  verify:   cargo nextest run -p minvmd a_table_files_in_parts
  verify:   cargo nextest run -p common a_box_builds_for_linux_on_the_hosts_architecture
  <!-- S10a/AC4; event-driven; the trust root, and architecture line 45 ("Expanded by `min`"): the client reads the pin from the project on the client's own filesystem, evaluates each upstream and sideload at that pin in the client's own checkout, for the target the box builds for and not the client's own, and makes the table from that evaluation. A box's `/workbench` is a copy made at creation (`--sync tarball`), so no box process writes the client's `minimal.toml` or the client's checkout. The table holds every package at the pins, not only what a box declares, because a person can add a package to a running box. A Packages Directory package never enters it. A failure to make or hand over the table stops nothing: the box's builds follow NET-169. On a host with no VM the daemon keeps the table in its own state, which no box reaches, and design §7.4 says that host has no point outside the box host. A box on an enrolled host takes an ordinary authorized creation, and the signed feed carries the rules (design §4.3); until EHE lands no enrolled host runs a build box. A start whose evaluation runs past its bound files no table, and nothing files one later: that box's builds follow NET-169. A host-address box that has no build row gets one at its next attach or restart, from the rules the VM host daemon holds for it, and no table, so its builds follow NET-169. The attach or restart admits the box's rules first, because a VM host daemon that restarted or was upgraded holds none until the box starts. A box's CPU and memory limits do not cover its package builds, which run in build boxes of their own. -->
  - WHEN a build for a box needs the network THE SYSTEM SHALL send the host-side creator the build's spec hash and nothing else, find that hash in the box's table on the host side, and give the build box an address of its own with the egress of NET-167 or NET-168.
    tier:   T0
    verify: cargo nextest run -p minvmd a_grant_opens_from_the_table_on_a_hash_alone
    verify: cargo nextest run -p minvmd a_hash_outside_the_table_opens_no_grant
    verify: cargo nextest run -p minimald install_through_minenv_sock_takes_the_same_lookup
    <!-- event-driven; the owner's ruling on [arch#167](https://github.com/gominimal/arch/issues/167), rules 2 and 4. The lookup is the same at a box's first launch and for `min add` in a running box, and its output is hardlinked as `install` does. -->
  - WHILE a box has the network mode `none` THE SYSTEM SHALL refuse every grant for its builds, whatever its table holds.
    tier:   T0
    verify: cargo nextest run -p minimald a_none_box_build_opens_no_grant
    <!-- state-driven; `min` files a table for every box, whatever its mode, so the refusal is the daemon's: a build in a `none` box never asks the host side, and a registry package that declares `needs.internet` gets no network there either. -->
  - WHERE the host is VM-backed, THE SYSTEM SHALL take a box's table only from the client on the host's control socket, and IF the in-VM daemon names a package, a host or an egress rule for a build box THEN THE SYSTEM SHALL keep it out of the table.
    tier:   T0
    verify: cargo nextest run -p minvmd build_box_row_never_sourced_from_guest
    verify: cargo nextest run -p minvmd a_grant_opens_from_the_table_on_a_hash_alone
    <!-- S10a/AC4; design §7.6: the helper accepts no rule or pin change from a guest; NET-138's discipline. The guest door refuses `register` and the table's filing. -->
  - WHEN a grant opens THE SYSTEM SHALL end it at a time limit the host side holds, one hour for a source fetch and six hours for a build with the internet, and WHEN the build ends first THE SYSTEM SHALL end it on the guest's signal, and SHALL never extend a grant on a guest's signal.
    tier:   T0
    verify: cargo nextest run -p minvmd a_grant_ends_at_its_deadline_or_earlier
    <!-- event-driven; the build box's wider reach lasts for one build. Each grant is a row of its own, so the gate holds it to its own hosts. At most 32 grants stand open on one VM, and a build past that follows NET-169. -->
  - WHEN a box ends THE SYSTEM SHALL end its table, and WHILE the box lives THE SYSTEM SHALL keep its table across a restart of the host-side creator.
    tier:   T0
    verify: cargo nextest run -p minvmd a_table_survives_a_restart
    verify: cargo nextest run -p minvmd a_hash_outside_the_table_opens_no_grant
    <!-- state+event -->

- **NET-166** THE SYSTEM SHALL give a package a table entry only when it, and every package in its transitive closure, come from an upstream or a sideload at the pin a person set outside the box, and SHALL treat every other package as a workspace package.
  tier:     T0
  verify:   cargo nextest run -p op an_origin_earns_grants_only_as_the_predicate_says
  verify:   cargo nextest run -p op workspace_shadow_of_a_registry_name_is_workspace
  verify:   cargo nextest run -p op registry_package_over_a_workspace_dep_is_workspace
  <!-- ubiquitous; the owner decided on 2026-11-06 that an upstream earns grants as long as a person set it outside the box, so no list of trusted registries and no default-branch check applies. A person merging a box's edit to `minimal.toml` counts as a person setting it: the next creation reads that pin. A box cannot change what the next creation reads: `/workbench` is a copy going in, and `min box cp` and `git fetch min://` run only when a person runs them. The origin is the layer that defined the spec (`SpecOrigin::Repo`), never the package's name, so `packages/x/build.ncl` in a workspace shadows a registry name and is a workspace package. A package over a workspace dependency is a workspace package too, because the dependency's code runs in its build. An upstream given as a path is not a pinned commit and is workspace. -->
  - WHEN a box changes an upstream, a pin or a spec THE SYSTEM SHALL give the builds of the changed specs no grant, and they follow NET-169, however the change reaches the build, `refresh` and `min package patched-build` included.
    tier:   T0
    verify: cargo nextest run -p op a_box_editing_its_upstream_gets_no_grant
    verify: cargo nextest run -p minimald grant_applies_only_to_the_expanded_spec_hash
    <!-- event-driven; rule 5 of the ruling. The table comes only from the client's file at creation, and the daemon's graph reads `/workbench`, which a box process can write. The spec hash folds in the spec's URLs and hashes and every dependency's hash, so a shadow, a patched dependency or a changed `[upstream]` changes the hash of what it touches, and the lookup finds nothing. It leaves out the origin: a spec that a changed pin leaves identical keeps its hash and its entry after a `refresh`, because it is the spec the person pinned, with the same sources and the same steps. A patched build does not look at all. -->

- **NET-167** WHILE a package with a table entry declares neither `needs.dns` nor `needs.internet`, on the package or in its closure, THE SYSTEM SHALL give its build box the hosts of its declared sources, and the hosts those sources redirect to, as its only egress, for its source fetch only.
  tier:     T0
  verify:   cargo nextest run -p op registry_build_box_reaches_only_its_declared_hosts
  verify:   cargo nextest run -p common source_redirect_hosts_join_the_build_box_egress
  verify:   cargo nextest run -p common a_redirect_off_the_public_internet_adds_no_host
  verify:   cargo nextest run -p common a_declared_source_off_the_public_internet_adds_no_host
  <!-- state-driven; rule 3 of the ruling: the requesting box's rules do not narrow this, so a deny-all box's registry package still builds, and the box stays deny-all. Only the fetch process (NET-155) runs on this network, and the grant ends when the fetch ends, so a build step never sees it. The redirect hosts are an owner decision of 2026-11-06 that goes beyond rule 3's text, which names declared hosts: a source can redirect, as `github.com` answers `codeload.github.com`. The host-side creator follows each declared source at grant time, reading response heads only, and adds each hop's host, for the fetch only. It probes a declared source, and follows a hop, only to an `http` or `https` address on the public internet, checked on the addresses the name resolves to, and probes it at those addresses; a declared source off the public internet adds no host, and any other hop ends the walk and adds nothing. What it widens: a host the declared source's server names at that time, for one fetch process running the daemon's own code, with the content still bound by the declared hash. A hop at fetch time that the creator did not see is dropped, and the build fails with that host named. A source fetch is never node-plane traffic (NET-078). A host-side mirror is future work: it would serve sources where the build box's fetch runs today, at `BuildBox::fetch`, and then the fetch needs no address. A source host that is a literal address is that one address, under the same deny list as an internet grant. -->

- **NET-168** WHILE a package with a table entry declares `needs.dns` or `needs.internet`, on the package or in its closure, THE SYSTEM SHALL give its build box egress to the public internet for its fetch and its build steps, and SHALL refuse it every private, shared and link-local address.
  tier:     T0
  verify:   cargo nextest run -p op registry_needs_internet_build_box_gets_internet
  verify:   cargo nextest run -p minvmd an_internet_grant_reaches_no_private_destination
  verify:   cargo nextest run -p minimald-rpc build_box_egress_is_its_hosts_or_the_internet
  <!-- state-driven; rules 3 and 9 of the ruling: `needs.internet` means only that build steps need the internet, and a `needs` through the build closure still counts until the sequence in gominimal/pkgs#1370 ends. The always-on infrastructure deny set (NET-067) still applies, and it lets a row that allows `0.0.0.0/0` reach RFC 1918 space and the host alias, so the grant also denies RFC 1918 space, the shared address space `100.64.0.0/10` that the switch's subnet, box leases and host alias are carved from, and link-local space. The box's own resolver stays reachable, because a box's resolution is admitted ahead of its deny rules. The open internet is the interim of design §7.1 and §8, not the end state: it lasts until per-package host lists replace it (design §12 item 15), and then the build box gets its package's listed hosts instead. The flip is tracked in [gominimal/arch#158](https://github.com/gominimal/arch/issues/158). The grant denies the same ranges in IPv6, the IPv4-mapped form of each IPv4 range and the NAT64 prefixes. -->

- **NET-169** WHEN `minimald` runs a build for a box whose spec hash the box's table does not hold THE SYSTEM SHALL give the build box the egress rules of the requesting box, whatever the package's origin.
  tier:     T0
  verify:   cargo nextest run -p minimald workspace_build_box_follows_the_requester
  verify:   cargo nextest run -p minimald install_through_minenv_sock_takes_the_same_lookup
  <!-- event-driven; rule 5 of the ruling: a package written in the workspace, a patched build, and a spec the box changed take this path. A build a box asks for gets the box's own rules, in a build box, and a `none` box's build gets no network, whether its table holds the build's spec hash or not (NET-165). The rules are the requesting box's effective egress (NET-074). On a VM-backed host the build attaches at a task address of the box (NET-138); a host-address box registers one such row set at activation with its own effective egress, retired with its residency, so its build has an address of its own. Never node-plane identity (NET-078). -->
  - IF a build box on the requesting box's rules is deny-all or the requesting box's network mode is `none`, and the package needs the network, THEN THE SYSTEM SHALL refuse the build as NET-155 states.
    tier:   T0
    verify: cargo nextest run -p minimald workspace_build_refused_in_deny_all_box
    <!-- unwanted; the refusal names the package, the box, and the next step; the live proof is that no frame of the build reaches the gate -->

- **NET-170** THE SYSTEM SHALL give a build box only the package's declared inputs and dependency outputs, and nothing of the box it builds for.
  tier:     T0
  verify:   cargo nextest run -p op build_box_carries_no_session_data
  <!-- ubiquitous; decision 5: the box's part is its `/workbench`, its session home, its session environment and its session secrets. A build box's inputs are the pinned spec, its build args are the spec's, and its environment is the sandbox's own. A build box has no output channel: after every process of the build stops, `minimald` reads the build's directory and takes only what the output globs select, into the local cache under the spec hash, and hardlinks it as `install` does. -->

- **NET-171** WHILE a build box runs THE SYSTEM SHALL list it in `min box list` as a box of type `build` under its requesting box, and WHEN `min session policy` or `min box show` shows a box THE SYSTEM SHALL show the egress its build boxes hold.
  tier:     T0
  verify:   cargo nextest run -p minimal build_box_listed_while_it_runs
  verify:   cargo nextest run -p minimald a_running_build_box_lists_until_its_build_ends
  verify:   cargo nextest run -p minimal policy_shows_build_box_egress
  <!-- state+event; the surface that stays, since a healthy start adds no line before the shell (AGENTS.md). The listing names the package; `min session policy` and `min box show` show what each running build box may reach, and that it is the build box's, not the box's: the box's own rules do not change. Nothing prints on a healthy start. -->

- **NET-081** WHERE the host is VM-backed THE SYSTEM SHALL apply per-box source-addressed egress rules derived from the expanded box specs outside the VM.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_side_rules_applied_outside_vm
  <!-- S10a/AC1; prose 51; optional-feature. The verify covers rows whose
       egress is CIDR-only: for a row that resolves names, the destination
       rule is decided inside the VM until the host pins from the answers the
       box's own queries received; the other drop classes are host-side for
       every row. -->
  - IF a frame leaves the VM from a source address that belongs to no box THEN THE SYSTEM SHALL drop it.
    tier:   T3
    verify: cargo nextest run -p minvmd unknown_source_default_deny
    property: for every frame leaving the VM whose source belongs to no box, the frame is dropped
    proof:  crates/netcore/src/route.rs#route
    <!-- S10a/AC1; prose 51; unwanted -->
  - WHERE the host is VM-backed, WHEN the in-VM daemon asks the switch to publish a port or a name THE SYSTEM SHALL apply the request only when the table NET-138 holds the request's switch address for a live box or the node and admits that port or that name for it.
    tier:     T2
    verify:   cargo nextest run -p boxes switch_request_applied_only_when_table_admits
    property: for every switch request and every table, the request is applied exactly when the table holds its switch address for a live box or the node and admits every port and name it carries for that holder
    harness:  kani_switch_request_applied_iff_table_admits; bound and purity constraint under Tiers in Design reasoning
    <!-- S10a/AC1; prose 51; feature+event; the switch's forwarder and zone verbs ride the same channel as the frame relay, so without this rule a process inside the VM publishes any guest address on the host or shadows a zone name; the host-side gate is the one writer toward the switch; a request from a resident address to re-point a sibling's entry among the table's addresses is in-boundary attribution noise, conceded by design §8 item 3; a withdrawal is bound below -->
    - IF a request's switch address, or a port or name it carries, is not so held THEN THE SYSTEM SHALL refuse the whole request and log the refusal with its reason.
      tier:   T0
      verify: cargo nextest run -p minvmd switch_request_refused_and_logged
      <!-- S10a/AC1; prose 51; unwanted; a zone request carrying several records is one request (NET-001's refusal form) -->
    - IF a request from the in-VM daemon withdraws a port THEN THE SYSTEM SHALL apply it only for a port in the row's runtime-published set, and SHALL leave a declared port's forward in place whatever the request.
      tier:   T0
      verify: cargo nextest run -p minvmd retract_of_declared_port_refused
      <!-- S10a/AC1; prose 51; unwanted; design §7.1 bind discipline (sockets held for the session's lifetime, unbound only by host-side ingress revocation) and NET-121; the runtime-published set is NET-016/NET-017's listen-published ports; until listen-publishing lands the set is empty and every withdrawal of a declared port is refused -->

- **NET-156** WHILE the box host is VM-backed, IF a flow from a box or from the host-address cohort targets the host-gateway alias at a destination that is not a configured host exposure, not the gateway resolver's port, and not a credentialed-lane box's steered flow to the node-local Box Egress Proxy THEN THE SYSTEM SHALL refuse the flow.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_alias_refused_outside_exposures_for_boxes
  <!-- S10a; design §7.1 ("box→host reach over that alias is default-deny except explicitly configured host exposures"; the resolver port, the steered Box Egress Proxy and configured exposures are the only machine-internal reach); state+unwanted; decided outside the VM, so a root escapee cannot widen it; box-plane rules never grant the baseline set (design §5.1), and the cohort does not inherit it (§4.3 rule 2), so a box or cohort flow to a baseline destination at the alias is refused; NET-159 configures a host exposure (the host's half), and NET-160 adds the box's half (design v0.9.2 §7.1, gominimal/arch#110) -->

- **NET-158** WHILE the box host is VM-backed, IF a flow with the node-plane identity targets the host-gateway alias at a destination that is not a configured host exposure, not the gateway resolver's port, not the node-local Box Egress Proxy, and not in the node-plane baseline set THEN THE SYSTEM SHALL refuse the flow.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_alias_admits_baseline_for_node_plane_only
  <!-- S10a; design §7.1 and §5.1; state+unwanted; the node-plane baseline set (NET-130) keeps the daemon's registry and cache fetches working, and only the node-plane identity carries it; the test sends one flow to a baseline destination at the alias from the node-plane identity, admitted, and the same flow from the host-address cohort, refused (NET-156) -->

- **NET-159** THE SYSTEM SHALL take the host exposures of a box host from the `[host-exposures]` table of the client's `config.toml` alone, where each entry names one exposure, its host-loopback port and its protocol, and an entry that names no protocol is `tcp`.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_exposures_read_from_client_config
  <!-- S10a; design v0.9.2 §7.1: the host's half of an exposure; user or organization configuration beside `[secret-store-rules]`, `[loadout-file-rules]` and `[package-file-rules]`; one table per user per machine, because an exposure is a fact about the host's loopback that every VM and native node on the host shares; the protocol defaults to `tcp`; ubiquitous -->
  - IF a project `minimal.toml` carries a `[host-exposures]` section THEN THE SYSTEM SHALL ignore the section and warn that a project file cannot configure a host exposure.
    tier:   T0
    verify: cargo nextest run -p boxes project_host_exposures_ignored_with_warning
    <!-- S10a; design v0.9.2 §7.1 and architecture AT7: a cloned repository cannot open the host's loopback to its boxes; unwanted; `min` prints the warning when it expands the spec; the exact text goes in the task and the test that pins it -->

- **NET-160** WHILE the box host is VM-backed or the box is an own-address box, IF a flow from a box targets the host-gateway alias at a configured host exposure, and the box's `egress.allow_dns_hosts` does not name `host.min.internal`, and its `egress.allow_subnets` does not cover the alias THEN THE SYSTEM SHALL refuse the flow.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_alias_exposure_needs_the_box_to_name_the_host
  verify:   cargo nextest run -p minimald native_own_ip_host_exposure_needs_the_box_to_name_the_host
  <!-- S10a; design v0.9.2 §7.1: the box's half of an exposure, with no new key; reach needs both halves, the host's exposure (NET-159) and the box's egress rule; a box-zone name in `allow_dns_hosts` governs reach, not resolution, so the name resolves whatever the list says (NET-072); coverage of the alias by `allow_subnets` stays the fall-through, so an allow-all box reaches an exposure as it reaches a sibling box, but the documented spelling is the name; the host-address cohort decides by the union of its live boxes' rules (design §4.3 rule 2); on a native host the rule binds an own-address box, and a native host-address box shares the host's network namespace, so the table is not applied to it and the §4.1 classifier under its own rules bounds its loopback reach (design §7.1 Lanes, NET-079); state+unwanted -->
  - WHERE the box host is native, WHEN `min box show --network` reports a host-address box THE SYSTEM SHALL state that the host's `[host-exposures]` table does not apply to the box, in place of a list of exposures.
    tier:   T0
    verify: cargo nextest run -p minimal native_host_ip_network_view_says_host_exposures_do_not_apply
    <!-- S10a; design v0.9.2 §7.1 Lanes: a native host-address box shares the host's network namespace, so the table is not applied, and the box's network view says so rather than listing exposures; `min box show <box> --network` (BCLI-025) prints the same view; the message states the situation alone, with no remedy, because no setting applies the table to such a box; the exact text goes in the task and the test that pins it; event-driven -->

- **NET-161** WHILE the box host is VM-backed or the box is an own-address box, WHEN the `[host-exposures]` table changes THE SYSTEM SHALL decide each later flow to the host-gateway alias by the changed table.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_alias_admits_a_port_the_current_table_opens
  verify:   cargo nextest run -p minimald native_own_ip_follows_the_current_host_exposures_table
  <!-- S10a; design v0.9.2 §7.1: the host-side creator and helper read the table as the current table for each decision, so an exposure added after a box was created is reachable at once by each box that names the host; state+event; the test adds an entry and removes it, and checks one later flow after each change -->
  - WHEN a change to the `[host-exposures]` table removes an exposure THE SYSTEM SHALL end each established flow to that exposure.
    tier:   T0
    verify: cargo nextest run -p minvmd host_exposure_removal_ends_established_flows
    verify: cargo nextest run -p minimald native_own_ip_exposure_removal_ends_established_flows
    <!-- S10a; design v0.9.2 §7.1: a removed exposure is revoked and its established flows end, the revocation discipline of the parity bullet in the other direction; event-driven -->

- **NET-162** IF an entry of the `[host-exposures]` table names a port that a listener or socket of Minimal's own holds, such as the box-name answerer, the hostname proxy, the node-local Box Egress Proxy, a node-plane baseline endpoint at the host-gateway alias or a daemon socket, THEN THE SYSTEM SHALL refuse that entry when it loads the table and name the listener that holds the port.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_exposure_on_minimal_listener_port_refused
  <!-- S10a; design v0.9.2 §7.1: Minimal's own listeners are never exposures, the fixed-deny pattern that `[secret-store-rules]` applies to Minimal's own infrastructure; a node-plane baseline endpoint at the alias is infrastructure for the node-plane identity alone (NET-158); unwanted; the refusal must say which entry it refused and which listener holds the port; it goes where the loader reports, the host's log for the VM host daemon and `min`'s output when it reads the table at expansion; the design names a `min host show` that lists exposures, which no command provides yet, so this requirement does not bind that surface -->
  - WHILE the `[host-exposures]` table holds an entry, WHEN a listener or socket of Minimal's own binds the entry's port THE SYSTEM SHALL refuse each later flow from a box to that port at the host-gateway alias and record in a log on the host that the listener shadows the entry.
    tier:   T0
    verify: cargo nextest run -p minvmd host_exposure_shadowed_by_a_later_minimal_listener
    <!-- S10a; design v0.9.2 §7.1: the exclusion holds for the entry's lifetime, decided at each flow ahead of the exposure openings, as the switch's own services already are; state+event; the log record names the entry and the listener; a log record, not a message for the user; the design also names `min host show` and the session-start line as surfaces that report a shadowed entry, and this requirement binds neither: no command provides `min host show` yet, and a line before the box shell on an interactive attach is not readable (AGENTS.md, user-facing text); gominimal/arch#162 asks the design to name a surface that stays -->

- **NET-157** WHILE the box host is VM-backed, WHEN the system refuses an own-address box's egress THE SYSTEM SHALL record the refusal in a log on the host, outside the VM.
  tier:     T0
  verify:   cargo nextest run -p minvmd egress_refusal_logged_on_host
  <!-- S8a/AC2 ("a disallowed connection drops and is logged"); state+event; the guest keeps its own record too; the host record is the one a root escapee in the VM cannot edit, and the one a person debugging a refused connection reads without entering the VM; one record per refused flow, never per frame, rate-capped with a line counting the records suppressed (design §9); a log record, not a message for the user -->

- **NET-138** WHERE the host is VM-backed THE SYSTEM SHALL hold, outside the VM, one table of every published namespace on the node — each live box, the node itself and the host-address cohort — with its switch address, its host loopback address, its name, its admitted port set and its egress rules, filled from the host-side creator's expanded spec and the host-side helper's own allocation.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_table_holds_every_published_namespace
  <!-- S10a/AC1; prose 51; optional-feature; design §7.1 (un-enrolled: the client-side helpers self-allocate locally; rules derive from the expanded specs the creator made), §7.6 (the helper accepts no rule change from a guest) and Gatehouse §6.10 (address-to-box facts from the host-side creator); the table is what the gate NET-081 decides by and what NET-133's attachments are read from; a box's admitted port set is its declared ports plus its runtime ports: under `dynamic_ingress = allow`, the ports it listens on (NET-016/NET-017's listen-published set) and the ports `min net expose` publishes (NET-044); under `ask`, the ports the attached human answered yes to (NET-045); every runtime port lies inside the row's range; only the in-VM daemon observes a listener or an expose, so it reports each `allow` port and the helper records it only inside the box's `dynamic_ingress` grant, the stance and range the host-side creator registered with the row; under `ask` the in-VM daemon's report only raises the question: the helper holds the pending ask, offers it to the attached host clients with facts read from the host row, records the first answer itself and audits it, so an `ask` port enters the row only on a yes the host recorded, and a guest report under `ask` is refused; the report is §7.6's fixed, size-bounded status message (row key, port, protocol, admit or withdraw) and carries no address, name or rule, so it selects a member of a set the host already holds and never changes a rule, the same shape as Gatehouse §6.11's one node-asserted input, where a lying node can only select within the union it already holds; one residual follows and is accepted: the in-VM daemon reports for every box in the VM, so the row key is guest-chosen and an escapee can select within a sibling's `allow` grant, or raise an ask on a sibling's row that the offer names by the sibling's host-row facts, the resident-union bound the threat assumption already concedes (Gatehouse §6.11), never a host-attributed claim; the node's admitted set is the hostname proxy at the port the helper assigned, and any port while a host-address box is published; on a VM-backed host the helper publishes this table's rows into the host's answerer, bound on the host loopback (design §7.1: a host service, never a session-daemon child), so the answerer needs no forwarder and no row; the cohort row admits a flow when any live member's rules admit it, and one member's denies never narrow a sibling's allows, so the row keeps each member's rules and is never a computed aggregate (design §4.3 rule 2) -->
  - WHEN a box is created on a VM-backed host THE SYSTEM SHALL allocate its switch address and its host loopback address in the host-side helper and hand them to the in-VM daemon before the box's first connection.
    tier:   T0
    verify: cargo nextest run -p minvmd box_addresses_allocated_on_host_and_handed_to_daemon
    <!-- S10a/AC1; prose 51; event-driven; the helper hands the lease and the gate admits only that address (design §4.2, un-enrolled self-allocation); the in-VM daemon configures the tap with the address it was handed and selects none; a box's task addresses are registered with it: the helper allocates up to one per task slot (`TASK_SLOTS_PER_BOX`, 4) after the box's own, best-effort: it stops while its hand-out run is at `TASK_SLOT_FLOOR` (16) so task addresses never starve a new box's own, and never refuses a box for want of them (`a_box_registers_with_fewer_task_slots_when_the_book_is_short`, `task_slots_never_starve_a_new_box`); it files each as a task row carrying the box's id and egress and no ingress, names or credentialed lane, so a package build that runs on the box's own rules attaches at a free one, a build that the host side grants attaches at the addresses of its grant's own row and never at the box's, a task run inside the box attaches nowhere because it is a process of the box (BOX-245), and the in-VM daemon draws nothing once a control socket exists (`task_addresses_registered_with_box_and_handed`); a native host has no helper and its daemon is the creator (NET-010's allocator, unchanged); when the helper withdraws a box's row after its attachment ends, the in-VM daemon refuses an interactive attach with its own exit status and never relaunches the box rowless, and the creator asks the helper for the row back once, which the helper reinstates from its own record of the box's creation under the same box id and addresses, never from a rule the guest supplies, and retries the attach once; that is a resume of the creation registered before the box's first connection, not a new registration (`attach_after_row_withdrawn_resumes_the_same_creation`); only the interactive attach retries -->
    - WHEN the in-VM daemon refuses an interactive attach because the host-side helper withdrew the box's row THE SYSTEM SHALL ask the helper for the row back once, reinstate the row under the same box id and addresses, and retry the attach once.
      tier:   T0
      verify: cargo nextest run -p minimal attach_after_row_withdrawn_resumes_the_same_creation
      <!-- event-driven; the rationale is in the parent's comment: a resume of the box's own creation, not a new registration; the helper reinstates the row from its own record, never from a rule the guest supplies -->
  - WHEN the VM boots THE SYSTEM SHALL assign the hostname-proxy port in the host-side helper, hand it to the in-VM daemon before it listens, and bind the daemon's hostname proxy to that port and no other.
    tier:   T0
    verify: cargo nextest run -p minvmd node_port_assigned_on_host_and_handed_to_daemon
    <!-- S10a/AC1; prose 51; event-driven; NET-025's free-port selection stays the native daemon's; on a VM-backed host the selection moves to the helper so the node's row is host-authored, and the helper publishes its node's rows into the host's one answerer over its authenticated channel (design §7.1: one always-on answerer per host, its listener socket held by the service manager, never a session-daemon child; co-resident nodes write into one answerer, never two); NET-124 to NET-128 hold in that answerer wherever it is hosted; until the host answerer service exists (NET-122's privileged step installs it), the helper that binds the hook port hosts the answerer as a recorded single-operator interim (the port held by a session process, not the manager), a second helper writes into it over the same channel instead of binding, and the interim is surfaced at session start; the interim's channel is per user, so a helper under another state dir of the same operator publishes into it instead of binding, and the channel admits peers of the same user, and root for the release verbs only; NET-026's discovery is unchanged, `min` still reads the port in use from the daemon -->
  - IF the in-VM daemon reports an address, a name, a declared port or a rule for any row THEN THE SYSTEM SHALL keep it out of the table.
    tier:   T0
    verify: cargo nextest run -p minvmd host_table_never_sourced_from_guest
    <!-- S10a/AC1; prose 51; unwanted; NET-133's discipline for the proxy's attachments, applied to the table the gate decides by; the daemon is what an escapee controls; a row's liveness is the host's own observation of the attachment, not a report; runtime ports are the one report the table takes, and only inside the host-held grant (the next two requirements) -->
  - WHEN the in-VM daemon reports a runtime port for a live box whose row's `dynamic_ingress` grant admits it THE SYSTEM SHALL add the port to the row's admitted port set, and remove it when the daemon reports its withdrawal or the row is withdrawn.
    tier:   T0
    verify: cargo nextest run -p minvmd admit_report_recorded_within_host_grant
    <!-- S10a/AC1; prose 51; event-driven; the grant is the `dynamic_ingress` stance and `dynamic_allowed_range` the host-side creator registered with the row, never a value the report carries; `allow` admits a reported port inside the range; `ask` admits a port inside the range only after the attached human's yes recorded by the host (NET-045), never on the in-VM daemon's report; the helper appends a host-side line to the `audit/box-admissions.log` in its state dir for each port it records under `allow` (minvmd `control.rs`, `admit_report_and_reply` through `append_audit_copy`) and for each ask event, the ask's outcome included (`serve_guest_ask` through `audit_ask`), so the record survives an escapee erasing the in-VM log (NET-046); a refused `allow` report is a warn line in the helper's log, not an audit line -->
  - IF the in-VM daemon reports a runtime port that its row's `dynamic_ingress` grant does not admit, or for a row the table does not hold, THEN THE SYSTEM SHALL refuse the report and keep the port out of the table.
    tier:   T0
    verify: cargo nextest run -p minvmd admit_report_refused_outside_range_or_under_deny
    <!-- S10a/AC1; prose 51; unwanted; an absent or `deny` stance, an `ask` stance (an `ask` port enters only on the host-recorded yes), an absent range, or a port outside the range refuses; the in-VM daemon unwinds the publish it reported, so the refusal leaves no partial mapping (NET-047) -->
  - WHILE a row's `dynamic_ingress` stance is `ask`, THE SYSTEM SHALL add a runtime port to the row's admitted port set only when the attached human's yes is recorded by the host, and IF the in-VM daemon reports the port THEN THE SYSTEM SHALL refuse the report.
    tier:   T0
    verify: cargo nextest run -p minvmd ask_admit_from_guest_refused_without_host_record
    <!-- NET-045; state-driven with an unwanted-behaviour clause; the security property of the runtime path: an escapee inside the VM cannot turn an `ask` stance into an admission by reporting the port, because only the host's own record of the human's yes admits it; the admit half is also proven by `ask_yes_recorded_by_client_admits` -->

  - IF the in-VM daemon reports a runtime port for admission to a row that already holds the per-row cap of runtime ports, or reports admissions for a row faster than the per-row report rate THEN THE SYSTEM SHALL refuse the report and keep the port out of the table.
    tier:   T0
    verify: cargo nextest run -p minvmd admit_report_refused_past_row_cap_or_rate
    <!-- S10a/AC1; prose 51; unwanted; design §7.6 bounds the guest-to-host channel to fixed, size-bounded status messages; a range can span tens of thousands of ports, so the cap bounds what one row's reports can grow the table to; working values: 256 runtime ports per row (`RUNTIME_PORT_CAP`) and 10 recorded admit reports per trailing second per row (`ROW_ADMIT_RATE_PER_SECOND`); a re-admit of a port the row already holds is answered as recorded and counts toward neither; a withdrawal report is never refused by the cap or rate, because it can only narrow; a yes the host records under `ask` is bounded by the ask queue and the human's dialog, not by the cap or rate; the in-VM daemon unwinds the refused publish, so the refusal leaves no partial mapping (NET-047) -->
  - WHEN a box's attachment ends during the VM host daemon's run or its creator destroys it THE SYSTEM SHALL withdraw its row within 60 seconds.
    tier:   T0
    verify: cargo nextest run -p minvmd host_table_row_withdrawn_within_60s_of_box_end
    verify: cargo nextest run -p minvmd a_reloaded_row_awaits_its_box_under_the_resume_bound
    <!-- S10a/AC1; prose 51; event-driven; liveness is read at the host's end of the box's attachment, never from a daemon report; NET-133's withdrawal reads this row; the attachment's end detaches the row and the row is withdrawn after a grace (`DETACH_GRACE`, 45 s, swept every second) unless the box's shuttle carries a frame from its address again first — while detached the row decides frames as before and keeps its addresses; the creator's registrations persist host-side in the VM host daemon's state dir (`box-registry.json`, mode 0600, written by rename, versioned) and reload at start awaiting their box's first frame under `RESUME_ATTACH_BOUND`, as a reinstated row does — a minvmd restart is a VM restart, so a reloaded row has no attachment left to end in the new run, and a cold boot outlasts the detach grace; the reload also keeps the creator's records so a resume can be checked; a creator resumes a row withdrawn after its grace from that host-side record, never from a guest report, found by its box id so a renamed session still resumes it (`a_resume_by_box_id_survives_a_rename`); a resume never extends a row that stands: a detached row's grace keeps running from its attachment's end, so a resume never holds it past 60 s from that end (`NET_138_WITHDRAWAL_BOUND`, asserted at compile time against the grace and the sweep; `a_standing_resume_leaves_the_detached_rows_grace`), and a resume racing the grace's end reinstates the row rather than answering with one about to go; only a reinstated or reloaded row, which has no attachment left to end, takes `RESUME_ATTACH_BOUND` (5 min, a cold boot plus a box host's launch) and is withdrawn as at the grace's end when no relay carries its unit (its box row or a task row) within it, its record kept; a relay already carrying the source re-attributes a reinstated row on its next frame; a creation keeps its addresses reserved while dormant, its switch and task addresses across a reload too and its published loopback address with the answerer, so no other box is handed them, until its creator's destroy releases them, but holds no name: a new registration under the name supersedes it (BOX-004), and it resumes by its box id only while no live row holds the name; an exhausted hand-out run stays an explicit refusal; the row-standing read and the attach of a build that runs on the box's own rules check the box id, and a granted build attaches under its grant's own row, so a row of another box at the address never stands for this one, and a record naming no box id is answered as not standing; a registry file this build cannot read, parse or version is set aside under an `.unusable-<seconds>` suffix and said as an error line, never written over; a box and its task rows are one liveness unit: the box row detaches only once no relay carries its own address nor any task address, a relay carrying either re-attaches it, and the grace's end withdraws the unit (`a_running_task_keeps_its_box_row_past_the_grace`); a task row is withdrawn with its box's row on every path that removes it, never alone, and is persisted, reloaded and resumed with it (`task_rows_withdrawn_with_their_box`) -->
  - WHILE a host-address box is published THE SYSTEM SHALL admit the node's mirrored binds for it at the node's address at any port a host-address box binds.
    tier:   T0
    verify: cargo nextest run -p minvmd host_address_mirrored_binds_admitted_unfiltered
    <!-- S10a/AC1; prose 51; state-driven; design §7.1: on the host-address lane the parity rule does not filter, the node's forwarder mirrors the shared namespace's box binds (NET-129); the cohort's reach is bounded by its NET-138 row and NET-078, never by port filtering -->
  - IF a process of the node's own binds a listener in the host-address namespace THEN THE SYSTEM SHALL leave the listener unmirrored at the node's address.
    tier:   T0
    verify: cargo nextest run -p minvmd node_own_listener_never_mirrored
    <!-- S10a/AC1; design §7.1: the forwarder mirrors box binds only, so a node listener, such as the hostname proxy or the in-VM daemon's own sockets, never becomes reachable at the node's address through the mirror; unwanted -->

- **NET-082** WHERE the host is VM-backed THE SYSTEM SHALL boot the guest with IPv6 disabled so that no IPv6 route ever appears in the guest.
  tier:     T0
  verify:   cargo nextest run -p minvmd guest_ipv6_disabled_no_v6_route
  <!-- S10a/AC2; prose 52; optional-feature; the v1 posture: design §4.2 keeps IPv6 ULA dual-stack as a later additive (design §12 item 5), which retires this requirement when it lands -->

- **NET-083** THE SYSTEM SHALL run every box without `CAP_NET_RAW`.
  tier:     T0
  verify:   cargo nextest run -p sandbox boxes_lack_cap_net_raw
  <!-- S10a/AC3; prose 53; ubiquitous -->

- **NET-137** THE SYSTEM SHALL refuse a process in a box every socket whose family the box's network namespace does not confine, `AF_VSOCK` included, whatever the box's network mode.
  tier:     T0
  verify:   cargo nextest run -p sandbox every_box_refuses_namespace_bypass_families
  <!-- S10a/AC3; prose 53; ubiquitous; design §4.1's precision rule (no reachable switch or tunnel control surface, by socket permissions) as the box-level seal: a vsock socket is not scoped by the box's network namespace and reaches the host-side helper's listeners directly, which is the seal a `none` box already carries (NET-038); every box whose network namespace confines the inet families keeps them, a `none` box included, because its fresh namespace holds only loopback -->
  - WHEN the daemon starts a process inside a running box by joining its namespaces (exec, attach, a hook) THE SYSTEM SHALL apply the same refusal to that process.
    tier:   T0
    verify: cargo nextest run -p minimald joined_process_refuses_namespace_bypass_families
    <!-- S10a/AC3; prose 53; event-driven; a seal set only at box start does not reach a process the daemon injects from outside -->
  - IF a path other than `socket(2)` or `socketpair(2)` can create such a socket for a process in a box, `io_uring` included, THEN THE SYSTEM SHALL refuse that path to the box.
    tier:   T0
    verify: cargo nextest run -p sandbox box_io_uring_socket_refused
    <!-- S10a/AC3; prose 53; unwanted; the SHALL above names every socket, not every `socket(2)`: a socket an `io_uring` operation creates reaches the same families, so the seal refuses the creating path (`io_uring_setup`) inside the box; the published profile for box processes (architecture AT9, open gap 2) is a default-deny syscall allowlist, which refuses a new socket-creating path by construction, and on a VM-backed host a `socket_create` LSM hook keyed on the box's cgroup, which decides every creation path at once; guest-local vsock is removed from the guest kernel as well, so no reach survives a seal that fails -->

- **NET-139** WHILE the daemon is VM-hosted THE SYSTEM SHALL accept a vsock connection to its RPC listener only from peer CID 2 (`VMADDR_CID_HOST`), deciding at accept before any request byte is read, and SHALL refuse every other CID with one rate-limited audited line naming the peer CID.
  tier:     T0
  verify:   cargo nextest run -p minimald vsock_rpc_refuses_non_host_cid
  <!-- S10a/AC3; prose 53; state-driven; the vsock channel into a VM is host→guest only (architecture.md, Deployment Styles, BareMetalVM; the boot READY marker already works this way: the guest connects to CID 2 port 7350 and writes `READY`); local trust rides the host-side helper's UDS authentication, never the transport (lines 1187 and 757); a guest-local peer — loopback CID 1, the VM's own CID, or any sibling — is not the host and is refused whatever the seal's state (NET-137); `Auth::Local` over vsock therefore means "the host-side helper authenticated this peer", nothing more -->

- **NET-084** IF a frame on the egress relay carries a source address other than the box's lease THEN THE SYSTEM SHALL reject it.
  tier:     T0
  verify:   cargo nextest run -p minimald relay_rejects_non_lease_source
  property: for every frame and every lease, a frame whose source is not the lease is rejected
  <!-- the Kani harness this cited was retired with `boxes::core::egress::verdict` (#4532); no netcore theorem states this property yet (#4691); S10a/AC3; prose 53; unwanted -->

- **NET-085** WHERE the host is VM-backed, IF a process with root inside the VM spoofs another box's address THEN THE SYSTEM SHALL confine its reach to the union of resident boxes' declared egress plus the node-plane baseline set the architecture enumerates in design §5.1.
  tier:     T0
  verify:   cargo nextest run -p minvmd vm_escape_bounded_to_resident_union
  <!-- S10a/AC4; prose 54; feature+unwanted; the union bound is design §4.3 rule 0 and §8; un-enrolled, the baseline set is NET-130's. A running build box is a resident box: its row is host-authored (NET-165), box-plane, and counts in the union for as long as its grant stands. On a VM-backed host the union includes the build box's declared hosts for that fetch, or the internet for a package NET-168 covers, for that build. The cost is the ruling's rule 8: on a one-box host, build boxes run on that host, do not count against UC11's limit, and the host's lifetime follows the one box. The window stays. A later Box Spec key for it stays open. A native host has no point outside the box host (design §7.4), so its bound is the honesty attribute's. Box-plane rules stay under the host's ceiling where one exists (design §4.3 rule 4); the ceiling can only narrow a build box. The baseline does not change. -->

- **NET-132** WHERE the host is VM-backed and runs a node-local Box Egress Proxy THE SYSTEM SHALL deliver a box's connection to the proxy at the proxy's own infrastructure address on the switch, beside the gateway, with the box's own switch address as its source.
  tier:     T0
  verify:   ./scripts/session-e2e.sh proxy_sees_each_vm_box_by_its_switch_address
  <!-- design §7.1 (v0.8.3) and Gatehouse §6.10 (v1.24): the machine-internal path MUST preserve each box's own source address, a v1 conformance requirement of the un-enrolled profile; a node-local BEP's steered destination is the BEP's own address on the host side of the switch (design §7.1 line 240), a second infrastructure address beside the gateway rather than the gateway itself, because the gateway address terminates in the switch's own stack, which cannot hand a connection off; a leg that translated every box to the host's loopback would give the proxy one source for every box and every host process, and the Box Egress Proxy document's cross-box and host-shell refusals rest on the source; the proxy's address follows the switch's subnet, the second infrastructure address above the lease run; the proxy's listener answers on port 8118, a working value; the per-source cap is tuned to 128: a box may hold at most 128 connections to the proxy at once, because one Pulumi preview opens dozens of parallel connections and the earlier working value of 16 reset them; an operator sets the cap per Box Host with `minvmd config set --bep-per-box-cap`, saved to `config.toml` and read at the next boot, and the `MINVMD_BEP_PER_BOX_CAP` environment variable overrides it for one boot; `minvmd config show` prints the effective cap and its source; the delivery's listener pool is partitioned per registered box so each box's share is that per-source cap, added at its registration and withdrawn with its row -->
  - IF a process outside every box connects to the proxy's listener THEN THE SYSTEM SHALL present it from no box's address.
    tier:   T0
    verify: cargo nextest run -p minvmd host_process_never_arrives_from_a_box_address
    <!-- unwanted; what lets the proxy refuse a connection from the host shell -->
  - WHERE the host is VM-backed THE SYSTEM SHALL hold the switch's infrastructure addresses, the gateway and the proxy peer, at the top of each node block below the broadcast address and outside the PTask lease run, with one source for the run's end that the lease book, the gate's run, and the rendered switch configuration all read.
    tier:   T0
    verify: cargo nextest run -p minvmd lease_run_gate_run_and_rendered_pool_agree
    <!-- design §7.1 working value; ubiquitous; the same plan-wide carve-out shape as the resolver-hook reservation above: a lease minted at the proxy's address would collide with the peer, its publishes refused as out of run and its frames answered by the peer, so the run's end is derived once, in the switch crate, and never recomputed by a consumer; a working value until the design's §4.2 carries the block-top carve-out; the enrolled allocator binds to §4.2, not to this clause -->

- **NET-133** WHEN a box is created on a host running a node-local Box Egress Proxy THE SYSTEM SHALL give the proxy, from the host-side creator outside the VM and before the box's first connection, an attachment naming the box by its box id, with its addressing and the source address it arrives from.
  tier:     T0
  verify:   cargo nextest run -p minvmd proxy_attachment_given_before_first_connection
  <!-- event-driven; design §7.1 (v0.8.3) and Gatehouse §6.10 (v1.24): the local analogue of the feed's `bep` audience, a v1 conformance requirement; the facts come from outside the VM escape boundary and never from the in-VM daemon, which an escapee controls; the proxy attributes a connection only to a live box it holds an attachment for; host-address boxes share one attachment as their cohort (NET-078); on a VM-backed host the attachment is the box's NET-138 row, withdrawn with it; a task row carries its box's id and gets no attachment of its own, since it declares no credentialed lane -->
  - IF the in-VM daemon reports an address-to-box fact THEN THE SYSTEM SHALL keep it out of the proxy's attachments.
    tier:   T0
    verify: cargo nextest run -p minvmd proxy_attachment_never_sourced_from_guest
    <!-- unwanted -->
  - WHEN the box ends THE SYSTEM SHALL withdraw its attachment within 60 seconds.
    tier:   T0
    verify: cargo nextest run -p minvmd proxy_attachment_withdrawn_within_60s_of_box_end
    <!-- event-driven; a withdrawn attachment refuses an ended box's values even when its revocation was not recorded -->

- **NET-134** WHILE a box declares a credentialed upstream THE SYSTEM SHALL admit its connections to the node-local Box Egress Proxy's listener as part of its infrastructure set, whatever its egress rules, and its connections to any other host destination only as those rules admit them.
  tier:     T0
  verify:   ./scripts/session-e2e.sh deny_all_box_reaches_proxy_and_no_other_host_port
  <!-- state-driven; design §7.1 (v0.8.3) and Gatehouse §6.10 (v1.24): the steered proxy address is infrastructure, the machine-internal analogue of the fabric pin's infrastructure set (design §4.4), never an egress carve-out, never spec-declared, and it grants nothing: the proxy's own checks and the box's egress still govern every upstream; the resolver stays the one carve-out from a deny-all verdict (NET-074, NET-079); `host.min.internal` stays default-deny except configured host exposures, each local reach under the box's rules (NET-003) -->
  - WHILE a box declares no credentialed upstream THE SYSTEM SHALL steer none of its flows to the proxy's listener and refuse its direct connections to it under the box-to-host default-deny.
    tier:   T0
    verify: ./scripts/session-e2e.sh box_without_credentialed_lane_cannot_reach_proxy
    <!-- state-driven; the listener's parser surface is exposed to credentialed-lane boxes alone (Gatehouse T31) -->

- **NET-102** WHERE the host is un-enrolled THE SYSTEM SHALL self-allocate box addresses from the default plan.
  tier:     T0
  verify:   cargo nextest run -p switch unenrolled_self_allocates_default_plan
  <!-- S17/AC1, its un-enrolled clause; prose 64; optional-feature; the enrolled clauses are EHE's (formerly NET-100, NET-101, NET-103); native and un-enrolled hosts only: on a VM-backed host the helper allocates every box and task address and the in-VM daemon self-allocates none (NET-138) -->

- **NET-104** WHEN `min net forward <box> <local>:<port>` is run THE SYSTEM SHALL open a local listener relayed over the session's SSH channel so that a request to `localhost:<local>` returns the in-box server's response.
  tier:     T0
  verify:   cargo nextest run -p minimal net_forward_relays_over_ssh_channel
  <!-- S12/AC1-2; prose 66; event-driven -->

- **NET-105** WHEN the session closes THE SYSTEM SHALL close the forward's listener.
  tier:     T0
  verify:   cargo nextest run -p minimal net_forward_closes_with_session
  <!-- S12/AC2; prose 66; event-driven -->

- **NET-107** WHILE a session runs with network access THE SYSTEM SHALL complete an outbound request from inside it.
  tier:     T0
  verify:   ./scripts/session-e2e.sh session_outbound_request
  <!-- S16/AC1-2; prose 68, 69; state-driven; the lanes also run the per-mode allow and deny tests NET-038, NET-062, NET-063, and NET-079 name -->

- **NET-109** THE SYSTEM SHALL offer no HTTPS reverse proxy, no daemon-issued client certificate, and no `min ssh-forward`.
  tier:     T0
  verify:   cargo nextest run -p minimal retired_surfaces_absent
  <!-- S18/AC1; prose 70; ubiquitous; retires the surface, not a verb: `min login` is the GitHub sign-in, the alias for `min auth login` the Box Egress Proxy document binds; identity-plane certificates for remote attach are CRA's -->
  - WHEN `min` runs on a host whose Minimal config directory holds the retired proxy's `client.pem`, `client.key` or `ca.pem` THE SYSTEM SHALL delete them, recording each deletion in the log and printing nothing.
    tier:   T0
    verify: cargo nextest run -p paths retired_proxy_credentials_removed_from_config_dir
    <!-- S17; event-driven; the CLI runs the removal beside the legacy host-dir migration on every command, so the first command after an upgrade deletes the files and later commands find nothing to delete -->

- **NET-110** THE SYSTEM SHALL serve SSH direct-tcpip channel requests in release builds.
  tier:     T0
  verify:   cargo nextest run -p minimald direct_tcpip_served_in_release
  <!-- S18/AC2; prose 71; ubiquitous -->

- **NET-111** THE SYSTEM SHALL document no retired command in the CLI reference.
  tier:     T0
  verify:   cargo nextest run -p minimal cli_reference_has_no_retired_commands
  <!-- S18/AC3; prose 72; ubiquitous; "just ci passes" is process -->

- **NET-120** THE SYSTEM SHALL accept an `egress` section on a host-address box.
  tier:     T0
  verify:   cargo nextest run -p boxes egress_on_host_ip_box_accepted
  <!-- S9b/AC2; ubiquitous; supersedes the earlier shipped rule that `egress` on a HostNet PTask is a parse-time error, which the daemon's session RPC still enforces; NET-079 and NET-080 presuppose this; NET-065 keeps the `none` rejection -->

- **NET-140** WHEN a box is activated with `--deny-all-egress` THE SYSTEM SHALL declare every allow list in its `egress` section present and empty.
  tier:     T0
  verify:   cargo nextest run -p minimal deny_all_egress_flag_declares_every_allow_list_empty
  <!-- S9b/AC2; event-driven; one argument group defines the flag for every command that takes the egress flags, with one meaning, and it conflicts with every `--allow-*` and `--deny-*` flag; an empty value for any of those flags stays a validation error and never becomes an empty list; in the box spec form deny-all is every allow list present and empty, and an absent list in the expanded spec grants nothing in its dimension (NET-074), so the spec loader keeps the two apart and resolves neither early; the predicate that reads a resolved section as deny-all consults the two destination lists, `allow_protocols` being a filter over what they grant; an unset section on a host-address box admits everything because no requirement narrows it (NET-120), which makes this flag the CLI's one deny-all declaration for that mode; mixed forms such as no addresses but some names are not offered, since the classifier decides addresses, never names -->
  - WHILE a box's `egress` section is declared deny-all THE SYSTEM SHALL show `deny-all` in `min box show <box> --network`.
    tier:   T0
    verify: cargo nextest run -p minimal policy_shows_declared_deny_all
    <!-- state-driven; the display NET-075 requires for the own-address default, here for a declaration; on a host-address box it sits beside the box's per-box enforcement value -->
  - WHILE a box has no `egress` section THE SYSTEM SHALL show its effective default by name in `min box show <box> --network`, marked as a default and not as a declaration.
    tier:   T0
    verify: cargo nextest run -p minimal policy_shows_unset_egress_as_named_default
    <!-- state-driven; the effective default is `deny-all` for an own-address box under the deny-all default (NET-075) and `allow-all` for a host-address box or under the opt-out (NET-077); the policy view never shows an unset section as nothing, since a declared deny-all and an unset section admit opposite things -->

- **NET-121** WHEN a box is published THE SYSTEM SHALL bind a forwarder for each ingress port its declaration names before its name is registered, and hold that forwarder until the box stops.
  tier:     T0
  verify:   cargo nextest run -p minimald declared_ports_bound_before_name_registered
  <!-- S1b-2c; design §7.1 (enforcement parity, bind discipline); event-driven; NET-016 covers ports a permit range allows and no declaration names; on a native host whose switch does not start at activation, the finalize binds nothing and the first attach binds the declared ports, and gominimal/minimal#3716 tracks failing that finalize instead -->
  - WHILE the box host is VM-backed, WHEN a box is activated THE SYSTEM SHALL bind the forwarder for each ingress port its declaration names, and SHALL treat a forwarder that a later attach finds already bound as the box's own.
    tier:   T0
    verify: cargo nextest run -p minimald declared_ingress_bound_at_activation
    verify: cargo nextest run -p minimald a_vm_backed_activation_binds_declared_forwards_before_active
    <!-- S1b-2c; design §7.1 bind discipline; state-driven and event-driven; the bind is at activation, not at each attach, so a port that something takes after the activation does not fail a later attach; residuals on a VM-backed host, tracked in https://github.com/gominimal/minimal/issues/3689: at box stop the forwards go only when minvmd withdraws the row after its detach grace, not at once, and a box that the host hands no switch address binds nothing at activation, so its first attach binds after the name is published; the `(true, None)` arm of `finalize` in crates/minimald/src/box_actor/setup.rs is that case, and it does not meet design §7.1 line 255 -->
  - IF a declared port's ingress is revoked THEN THE SYSTEM SHALL unbind its forwarder and terminate the connections it holds.
    tier:   T0
    verify: cargo nextest run -p minimald ingress_revocation_unbinds_forwarder_and_terminates_connections
    <!-- design §7.1: "ingress revocation unbinds and terminates established connections"; unwanted -->
  - IF a declared port's forwarder cannot bind after the box is active THEN THE SYSTEM SHALL report the failure with the reason and publish neither the name nor a substitute address for that port.
    tier:   T0
    verify: cargo nextest run -p minimald failed_forwarder_bind_is_reported_not_substituted
    <!-- design §7.1: a failed bind is "a surfaced error, never a silent fallback or a standing-capability grant"; unwanted; NET-020 covers the hostname listener; a bind that fails while the box is being activated refuses the activation instead (NET-144) -->

- **NET-122** WHILE a part of the install is missing on this host, WHEN the operator runs `min finalize-install` THE SYSTEM SHALL name what is missing and run the exact script that installs it, with the script's one privilege elevation as the only prompt.
  tier:     T0
  verify:   cargo nextest run -p minimal finalize_install_names_missing_items_and_runs_the_script
  <!-- S1b-1; design §7.1 (host-OS resolution per OS) and §7.4 (the classifier's privileged step); state+event; `min finalize-install`; the script holds only what this host is missing from: the AppArmor user-namespace profile, names (the resolver link and the box-zone answerer, plus the reserved range on macOS), the classifier tree, and membership of the KVM group only where the configured provider is the Linux VM provider; host DNS is opt-in: the proxy is the name surface until the operator takes the step; `/etc/resolver/min.internal` with its `port` directive on macOS, the systemd-resolved routing-domain link on Linux; NET-009's WHERE presupposes it and the Box Egress Proxy document's default `dns` steering needs it -->
  - WHILE any item is missing, WHEN a session starts THE SYSTEM SHALL point at `min finalize-install` by the host line's install clause (NET-142) without printing the privileged script or prompting for privilege.
    tier:   T0
    verify: cargo nextest run -p minimal session_start_points_at_finalize_install_without_the_advisory
    <!-- state+event; the CLI test `activate_and_ls_report_native_surface` checks both verbs' output; the clause is `; finish setup: min finalize-install`, the tail of NET-142's host line, so `min session start` and `min ls` print the same words; a finished host has no clause; a scripted or agent start that repeats on every activation carries one clause, never a script block that buries the session's own errors -->
  - WHEN the operator runs `min finalize-install` THE SYSTEM SHALL write the script for this host's current state to a file with mode `0600` that only the operator can read, run it as root with one privilege elevation, remove the file, exit with the script's status, and end a completed run that installed any item other than the KVM group with the line `Running boxes pick this up on their next start.`, before the KVM group line when that one prints too.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_runs_the_script_with_one_elevation
    <!-- event-driven; `min finalize-install` runs `sudo sh <file>`; the operator's request is the consent, so that `sudo` is the only prompt; the summary of what is missing goes to stderr; the closing line tells the operator that no running box changes under them, since each picks the step up when it next starts -->
  - WHEN a completed run added the operator to the KVM group THE SYSTEM SHALL end with the line `KVM group membership starts at your next login: log out and back in, or restart the daemon from a new login.`, as the last line, after the other items' line when that one prints too.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_kvm_group_closing_line_names_a_new_login
    <!-- event-driven; a run that installed the classifier tree and the group prints both lines, each true of its own items, and the group line is last because it is the one that asks something of the operator; group membership reaches only the processes of a new login, so a daemon started from the current one keeps its old groups and no box start picks the change up; the other items' closing line is not true for this one -->
  - WHILE every part of the install is finished on this host, WHEN the operator runs `min finalize-install` THE SYSTEM SHALL print `Every part of the install is finished on this machine; there is nothing to run.`, run nothing, and exit zero.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_finished_host_runs_nothing_and_exits_zero
    <!-- state+event; a finished host is the common case after the first run, so it is a success and never an error -->
  - IF a host fact that no script can change blocks an item THEN THE SYSTEM SHALL list that item with its cause under `can't do on this machine:` and run the remaining items.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_lists_unfixable_facts_and_runs_the_rest
    <!-- unwanted; cgroup2 mounted without delegation-boundary namespaces is one such fact (NET-079); an item no script can fix is no reason to withhold the ones a script can, so the run is never refused on it while another item can run -->
  - WHILE a host fact that no script can change blocks every missing item, WHEN the operator runs `min finalize-install` THE SYSTEM SHALL list them under `can't do on this machine:`, run nothing, and exit non-zero.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_all_blocked_runs_nothing_and_exits_non_zero
    <!-- state+event; that host is not finished, so it is not the zero-exit finished case, and nothing can be run on it, so it is not a run either; the non-zero exit is what a script reads -->
  - WHILE no daemon is reachable, WHEN the operator runs `min finalize-install` THE SYSTEM SHALL list the names item as `waiting on a daemon` under the summary and run the remaining items.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_without_daemon_runs_the_items_that_need_none
    <!-- state+event; the names item points the resolver at the port the daemon's answerer binds, so it waits on one; the user-namespace profile, the classifier tree and the KVM group need no daemon and are not held back by one; the names item is retried on the next run, or by an activation, and the host line carries the install clause until then; the command starts no daemon -->
  - WHILE no TTY is attached, WHEN the operator runs `min finalize-install` THE SYSTEM SHALL run the script through `sudo -n`, and IF `sudo -n` cannot run it without a prompt THEN print the summary and the pointer `f=$(mktemp) && min finalize-install --show --script > "$f" && sudo sh "$f"`, run nothing, and exit 1.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_without_tty_exits_one_with_script_pointer
    <!-- state+event; a prompt with no terminal to answer it hangs the caller, so an agent or a script gets the file route instead; a cached `sudo` credential still runs the step -->
  - WHEN the operator runs `min finalize-install --show` THE SYSTEM SHALL print the summary of what this host is missing, without running anything and with no privilege prompt, and exit zero whatever the items' states.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_show_names_missing_items_without_prompt
    <!-- event-driven; the summary is the one a run prints before it elevates, so what `--show` names is what a run installs; the exit status says only that the summary printed, since `--show --json` is the form that answers whether anything is left -->
  - WHEN the operator runs `min finalize-install --show --script` THE SYSTEM SHALL print, without running it and with no privilege prompt, the same script that a run executes on stdout, with the summary on stderr, and exit zero whatever the items' states. The script is POSIX shell that stops at its first failed statement. Its header says what it configures and that it runs as root, and a comment introduces each step.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_show_script_is_an_annotated_posix_script
    <!-- event-driven; one renderer is the script's only source, so the shown script and the run script never disagree; the script on stdout and the summary on stderr, for an operator who reviews or adapts it and for the session e2e, which runs the shown file; no statement elevates on its own and no outer quoting layer wraps it; the zero exit is what lets the no-TTY pointer chain `&& sudo sh` after it -->
  - WHEN the operator runs `min finalize-install --show --json` THE SYSTEM SHALL print one JSON document under the schema `min/v1/finalize-install` whose items carry stable ids and each item's state, and exit non-zero while any item is missing, in whichever state: ready to install, waiting on a daemon, or blocked by a host fact.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_show_json_carries_stable_item_ids_and_exit_status
    <!-- event-driven; the ids are the contract a caller matches on, never the summary's words; the exit status is the one-bit answer for a script that only needs to know whether anything is left -->
  - IF a box-name service installed for another user is present THEN THE SYSTEM SHALL refuse to run anything, name that user, and exit non-zero.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_refuses_another_users_service
    <!-- unwanted; the operator is the `UserName` of the installed launchd plist on macOS, the `User=` of the installed systemd service on Linux; replacing it would hand the one machine-wide service to a different user and cut the first user's daemons off; `--show` is not refused, and neither is removal -->
  - WHERE the host is hooked THE SYSTEM SHALL install, by the privileged step, the box-zone answerer as a host service whose listener and channel sockets the service manager holds, running as the operator, from a root-owned non-user-writable program.
    tier:   T0
    verify: cargo nextest run -p minimal advisory_installs_manager_held_answerer
    <!-- design §7.1 (one always-on answerer per host, its sockets held by the service manager, the answerer running as the operator and never root); state-driven; a launchd plist with socket activation on macOS, a systemd system socket and service pair on Linux, never a user-session unit; the step copies the answerer program to a root-owned path and the unit names that copy, never a user-writable binary; the copy carries the channel protocol version, and `min finalize-install` reinstalls it when it differs from the daemon's, so an upgrade re-runs the step -->
  - WHERE the host is not VM-backed, WHEN the classifier step runs THE SYSTEM SHALL install, beside the classifier tree, a root-owned placement unit that the daemon asks, once its listening socket is bound, to place that socket's holder into the daemon leaf on every daemon start, moving no process that already stands inside the classifier tree, and record a launch made before placement as not decidable per box.
    tier:   T0
    verify: cargo nextest run -p minimal classifier_step_places_the_daemon_on_every_start
    verify: cargo nextest run -p minimald launch_before_placement_reads_not_per_box
    verify: just test-installer host_classifier_tree_installed
    <!-- design §7.4 and §4.1; event-driven within the WHERE; the placement unit is an artefact of the one-time privileged install, so a daemon restart needs no root step to land in its leaf again, while box placement stays with the daemon; a process already inside the tree is a box or the daemon's own leaf and is never moved; a launch that outruns placement reads as not decidable per box (NET-079) rather than as enforced; one unit per host today, and a unit per account and socket is a later step; the request is a connection to a socket the service manager holds in `/run`, never a watch on the daemon's own socket, because an SELinux policy can deny the manager a watch on a socket under the account's home (gominimal/inbox#1206) -->
  - WHEN the operator runs `min finalize-install --undo` THE SYSTEM SHALL remove everything the step installed on this host, without a daemon, and exit zero on a host that holds none of it.
    tier:   T0
    verify: cargo nextest run -p minimal finalize_install_undo_removes_what_the_step_installs
    verify: cargo nextest run -p minimal finalize_install_undo_succeeds_on_a_clean_host
    <!-- event-driven; `--undo` runs the removal script as root, `--undo --show --script` prints it; it removes what the step installed: the user-namespace profile, the classifier tree, the group membership the step added, and on macOS the answerer unit, its program copy and channel, the range unit, its program and the aliases in its reserved range on the loopback (kept, with a note, while any VM is running, since its boxes use them), and the resolver file with its directory when it is empty, on Linux the answerer socket and service units, the program copy and channel, and the routing-domain link; the installer's uninstall names this step while any of those paths exist -->
  - WHEN the installer completes on a TTY and the host lacks a step that the step's script installs THE SYSTEM SHALL offer to run `min finalize-install`, with yes as the default.
    tier:   T0
    verify: just test-installer installer_offers_finalize_install_on_a_tty
  - WHEN the installer offers the step THE SYSTEM SHALL name `min finalize-install --show --script` before the question.
    tier:   T0
    verify: just test-installer installer_offers_finalize_install_on_a_tty
  - IF the operator declines the step THEN THE SYSTEM SHALL name `min finalize-install` as the way to finish later.
    tier:   T0
    verify: just test-installer installer_prints_the_pointer_when_declined_or_without_tty
  - WHEN the installer completes without a TTY and the host lacks a step that the step's script installs THE SYSTEM SHALL print the one line that runs that script with sudo, and ask nothing.
    tier:   T0
    verify: just test-installer installer_prints_the_pointer_when_declined_or_without_tty
  - WHEN the installer completes and the only step the host lacks waits on the first daemon THE SYSTEM SHALL name `min finalize-install` as the step to run after the first `min`, and print no question and no sudo command.
    tier:   T0
    verify: just test-installer installer_does_not_prompt_on_a_finished_host
    <!-- event-driven; the offer is the installer's one chance to finish the host while the operator is present; the install itself stays unprivileged, so the question names what a yes costs -->
  - WHILE the host needs nothing THE SYSTEM SHALL complete the installer without the offer.
    tier:   T0
    verify: just test-installer installer_does_not_prompt_on_a_finished_host
    <!-- state-driven; a question whose answer changes nothing is noise on every re-run -->

- **NET-123** WHEN a session starts THE SYSTEM SHALL verify by a bind probe that the reserved local range is present before publishing.
  tier:     T0
  verify:   cargo nextest run -p minimald session_start_probes_reserved_range
  <!-- S1b-2a; design §7.1 (macOS per-box addresses, the privileged step); event-driven; on Linux the range is always present on `lo` and the probe is a macOS concern; the routing-domain link carries the §4.2 hook carve-out address, not the range -->
  - IF the reserved range is absent THEN THE SYSTEM SHALL publish the box at `127.0.0.1`, point at `min finalize-install` by the host line's install clause (NET-142), and neither prompt nor hang.
    tier:   T0
    verify: cargo nextest run -p minimald absent_range_publishes_interim_and_readvises
    <!-- design §7.1; unwanted; the interim is a per-host state that the privileged step supersedes -->
  - WHERE the host is macOS THE SYSTEM SHALL carry, in the script `min finalize-install` (NET-122) runs, a privileged step that installs a boot-time service, from root-owned non-user-writable paths and reading no configuration, which applies exactly the reserved local range to the host loopback at install and at every boot.
    tier:   T0
    verify: cargo nextest run -p minimal advisory_command_reserves_the_range_on_macos
    <!-- design §7.1 (the privileged step, one script with one privilege elevation shared with the answerer unit); state+event; Linux takes no range step — the whole 127/8 binds on `lo` — and its script keeps the routing-domain link's routable-scope address, without which resolved never consults the routing domain -->

- **NET-124** WHEN a lookup asks for a record type other than A for a name a box or node holds in the box zone THE SYSTEM SHALL answer NODATA.
  tier:     T0
  verify:   cargo nextest run -p minimald non_a_in_zone_query_is_nodata
  <!-- S1b-2b; design §7.1 (answer semantics); event-driven; never NXDOMAIN, since negative caching is name-wide and browsers pair A with HTTPS-type queries -->
  - WHEN the answerer returns NODATA or NXDOMAIN THE SYSTEM SHALL carry the zone's SOA record in the authority section of the response so that the host resolver can cache the negative.
    tier:   T0
    verify: cargo nextest run -p minimald negative_answers_carry_zone_authority
    <!-- design §7.1; event-driven; a scoped answerer whose negatives the host resolver cannot cache stalls every lookup on a macOS host, scoped or not, for the resolver's timeout per query, and reloading the resolver does not clear it; the host resolver also asks for AAAA, HTTPS and its discovery names, so every such negative needs the record -->

- **NET-125** WHEN a lookup asks for a name in the box zone that no box or node holds THE SYSTEM SHALL answer NXDOMAIN.
  tier:     T0
  verify:   cargo nextest run -p minimald unknown_in_zone_name_is_nxdomain
  <!-- S1b-2b; design §7.1; event-driven; NET-012 is the destroyed-box case -->

- **NET-126** THE SYSTEM SHALL answer box-zone lookups with a TTL of at most 15 seconds.
  tier:     T0
  verify:   cargo nextest run -p minimald zone_answers_carry_short_ttl
  <!-- S1b-2b; design §7.1 working value; ubiquitous -->

- **NET-127** WHEN a lookup originates on the host OS THE SYSTEM SHALL answer an A lookup in the box zone only with addresses in the reserved local range, the node's addresses, or `127.0.0.1`.
  tier:     T0
  verify:   cargo nextest run -p minimald host_zone_a_answers_confined_to_local_addresses
  <!-- S1a/AC3; design §7.1 (host-OS resolution of the local zone): the host answerer's rule; event-driven; in-guest the node's DNS layer answers the zone with switch addresses, the host-gateway address for `host.min.internal` (NET-003) and sibling boxes' switch addresses (NET-072, NET-073) -->

- **NET-128** WHILE a box published on a shared address is not running THE SYSTEM SHALL answer an A lookup of its name NODATA.
  tier:     T0
  verify:   cargo nextest run -p minimald stopped_shared_address_box_is_nodata
  <!-- S1b-2b; design §7.1; state-driven; the host-address lane and the macOS interim; the name stays in-zone, so no name-wide negative caching -->

- **NET-129** WHEN a host-address box is published THE SYSTEM SHALL answer its name with its node's published host-loopback address at the box's own port numbers.
  tier:     T0
  verify:   cargo nextest run -p minimald host_ip_box_answers_node_loopback_address
  <!-- S1b-2a; design §7.1 (namespace-mirror rule); event-driven; `127.0.0.1` on a native node, one allocated address per VM node; NET-010 covers own-address and `none` boxes -->
  - IF two boxes on one shared address publish the same port THEN THE SYSTEM SHALL report the collision at session start and in listings, and translate neither port.
    tier:   T0
    verify: cargo nextest run -p minimald shared_address_port_collision_reported_not_translated
    <!-- design §7.1; unwanted; same-port collisions are intrinsic to the mode -->

- **NET-130** WHERE the host is un-enrolled THE SYSTEM SHALL take the node-plane baseline set from the host-side helper's built-in enumeration of the categories design §5.1 names, configurable on the host within those categories.
  tier:     T0
  verify:   cargo nextest run -p minvmd unenrolled_baseline_set_from_helper_enumeration
  <!-- S9b/AC2, S10a/AC4; design §5.1 (the set is carried in the feed) and §7.1 (no feed un-enrolled); optional-feature; NET-080 and NET-085 presuppose it; the set has no per-box entry and no declared-fetch entry: a package's sources are box-plane reach of its build box (NET-155, NET-165; [arch#167](https://github.com/gominimal/arch/issues/167)) -->
  - THE SYSTEM SHALL keep the daemon's own registry and cache endpoints in the enumeration, configurable as to which registry and never absent.
    tier:   T0
    verify: cargo nextest run -p minvmd baseline_enumeration_always_carries_registry_and_cache
    <!-- ubiquitous within the WHERE; NET-080's cache fetch is node-plane traffic under a deny-all host-address box only because these endpoints are always members -->
  - WHEN a box's effective egress is shown THE SYSTEM SHALL show the baseline set beside it.
    tier:   T0
    verify: cargo nextest run -p minimal policy_shows_baseline_set
    <!-- event-driven; `min box show <box> --network` (NET-061) -->

## Non-goals

- Public exposure, gateway ingress, and the enrolled dynamic-ingress path over
  the box's identity socket (formerly NET-028 to NET-034 and NET-042): the
  gateway-ingress spec (GWI), not yet written. The refusal on a host that
  offers no public exposure is bound here (NET-145).
- The gateway association, the signed policy feed, the pin and the ceiling,
  address blocks from the control plane and their heartbeat reporting, relay
  reach and WireGuard over WebSocket, renumbering, and local names under
  enrolment (formerly NET-005, NET-008, NET-086 to NET-101, and NET-103): the
  enrolled-host egress spec (EHE), not yet written.
- Mesh join, peer documents, remote box names, and `min net forward` against a
  remote session (formerly NET-106 and NET-112 to NET-119): the mesh and
  remote-forwarding spec (MRF), not yet written.
- Box-to-box reach across hosts by named-network grant: MRF's non-goal, blocked
  on an architecture ruling that has not been made.
- An operator recipe for pods as box hosts: EHE's non-goal, destined for the Box
  Provider API's operator documentation.
- Choosing how a box's credentialed traffic finds the Box Egress Proxy (steering
  mode and HTTP/3 posture), store references, and the client's
  `[secret-store-rules]` consent: the node-local Box Egress Proxy document; the
  fields live in the box spec's `[network]` and `[secrets]` sections but the
  behaviour is the proxy's ([Gatehouse §6.10][gatehouse]). The leg that carries
  that traffic to the proxy, the attachments the proxy attributes it by, and the
  proxy's address as a credentialed-lane box's infrastructure are bound here
  (NET-132 to NET-134).
- Host enrolment, the node record's creation, host listing, and revocation: the
  host-enrolment work
  ([gominimal/inbox#648](https://github.com/gominimal/inbox/issues/648)). No
  requirement here assumes an enrolled host.
- Certificate-authenticated remote attach from the CLI: the remote-attach
  spec (CRA), not yet written.
- The daemon as a mesh-reachable session host, the relay tier, and the browser
  client: the mesh-ingress (MMI) and browser-client (MCC) specs, not yet
  written.
- Sealed secrets and the hosted Box Egress Proxy: the broker document
  ([gominimal/inbox#625](https://github.com/gominimal/inbox/issues/625)).
- BareMetalVM, the sixth deployment style ([architecture, Deployment
  Styles][arch]): a metal host's obligations are EHE's; the host-side
  enforcement this document binds (NET-081 to NET-085) is what such a host
  reuses per VM.
- The schema of the box spec's `[network]` fields: the box-spec document
  ([gominimal/inbox#570](https://github.com/gominimal/inbox/issues/570)).
  NET-060 binds acceptance of four fields, not the schema.
- Creating, listing, and choosing VMs as box providers: the Box Provider
  abstraction ([gominimal/arch#45](https://github.com/gominimal/arch/pull/45)).
  NET-052 to NET-059 bind only the box-host obligations of a named VM.
- The policy feed, ingress-entry authorization, node attributes, address
  allocation, mesh bindings, and peer documents on the identity plane:
  [NPOL](https://github.com/gominimal/gatehouse/blob/main/docs/specs/02-spec-network-policy-plane/02-spec-network-policy-plane.md).
- Release notes stating the install-size growth, and documentation naming the
  exact outbound destinations a box host needs: deliverables of the plan for the
  VM-stack slices.
- Retiring the `<name>.<host-id>.min.internal` zone (`<name>.local.min.internal`
  by default), the literal host address, the legacy flag spellings, and the
  deny-all opt-out after one release: ordering facts recorded in the plan; the
  requirements here bind the compatibility behaviour while it exists.

## Design reasoning

**Four documents from one epic.** Local-first ordering (2026-09-15): the
un-enrolled local host, a laptop with VM-backed boxes or a Linux machine where
the client and the box host are co-resident, is the deployment target for the
near term, and the local Box Egress Proxy that follows depends on the resolver
and DNS-pinned egress work here. The previous shape, every deployment style in
one document scoped by WHERE, was replaced: it made the local slices wait on an
association contract the architecture still marks as a working shape, and it
put a CRITICAL open question in the document the proxy cites. The cut is by
precondition: a requirement whose WHERE or WHILE names enrolment, a gateway
association, a mesh, a remote session, or a cloud style moved to a sibling;
everything buildable with no identity plane stayed, with its ID unchanged. The
identity plane's halves remain in
[NPOL](https://github.com/gominimal/gatehouse/blob/main/docs/specs/02-spec-network-policy-plane/02-spec-network-policy-plane.md)
for the reason they always did: a single document would bind identity-plane
behaviour in a repository that does not implement it.

**Ordering after the first slice.** Egress enforcement (NET-060 to NET-085)
precedes named VMs (NET-052 to NET-059): the Box Egress Proxy depends on the
former, and the work that creates and manages VMs as providers is owned
elsewhere, so this document keeps only the box-host obligations of a named VM.

**Host-OS resolution is decided in the architecture.** NET-009 binds the
outcome and NET-122 to NET-128 bind the answerer's contract; the mechanism is
[design §7.1][design]: a per-OS resolver hook routes the zone to an always-on
loopback answerer held by the host's service manager, published addresses come
from a reserved local range (`127.0.64.0/24`), Linux uses a systemd-resolved
routing domain on a dedicated link of routable scope, and macOS uses
`/etc/resolver/min.internal` with a `port` directive, written once by the
script `min finalize-install` (NET-122) runs, or shows, on the operator's
request. Host DNS is opt-in, and a session start only points at it. On macOS the same script
reserves the local range: it installs a root-held boot step that re-applies
exactly the reserved range at each start, at root-owned paths no user can
write, so the range is present before any session starts and no daemon
re-applies it. NET-123's bind probe with its `127.0.0.1` interim is what holds
on a host until that step is installed, so session start never prompts. The
same command removes the step again, on both platforms. The
answerer's negatives are cacheable by the host resolver (NET-124): an
uncacheable negative stalls every lookup on a macOS host, not only the zone's.
NET-018 and NET-019 take their WHERE from the same ruling: the proxy
is superseded only when host-OS resolution and published addresses are both
deployed on that host, and identity plays no part in the condition. Allocation
from the reserved range is host-global, arbitrated through the answerer's
authenticated channel, and no daemon self-assigns (design §7.1); that is why
NET-010's no-collision property ranges over every allocator on the host and why
NET-027 and NET-059 can route two daemons' names at once. Host-address boxes
mirror their node's address instead (NET-129), which is why NET-010 ranges over
own-address and `none` boxes only: same-port collisions on a shared address are
intrinsic to the mode and are reported, never translated. **Declared ports are
bound before the name; permitted ports follow the listener.** Design §7.1's
bind discipline holds for every port a declaration names: NET-121 binds its
forwarder before the name is registered and holds it until stop or revocation,
so a connection to a declared port that nothing is listening on yet is refused
by the box, not timed out at the host. A permit range that names no port cannot
be pre-bound, so there the story's port-on-listen shape applies: NET-016
publishes when the process listens and NET-017 withdraws when it closes. Two
alternatives were considered. Binding only declared ports narrows the story to
ports the developer typed. Letting publication follow the listener in every
case registers a name before its forwarder exists and turns NET-014's refusal
into a timeout for declared ports.

**A box outlives its client.** NET-015 states that a box runs from activation
until destroy whether or not a client is attached. Two alternatives were
considered: leaving box lifetime an open question and scoping port-on-listen to
a running box, or tying box lifetime to the attached client as today. The first
would have left the unattended-box story unsized; the second makes "the name
works whether or not a client is attached" narrower than the epic wrote it. The
chosen shape makes port publication unconditional and coheres with the
closed-laptop story elsewhere. **Idle and stop are the client's.** A box ends
only when its client issues stop, destroy, or delete, when its entrypoint exits
subject to the exit prompt, when the run it was created for ends (NET-131), or
when the box host tears it down by force: daemon shutdown, an abandoned launch,
or the host reclaiming the VM. A declared
execution ceiling is the client's policy, set at creation. There is no
daemon-side idle timeout. A daemon idle timeout was
considered and rejected: it stops a box nobody asked to stop, and it breaks the
closed-laptop story, which composes with the chosen shape with no extra rule
because a closed laptop issues no stop. Client loss splits on the terminal,
not on the verb: a lost PTY attach is a detach and the entrypoint keeps
running; a lost non-PTY exec ends the command it spawned, which would otherwise
block on a pipe nobody reads, and leaves the box untouched. In this tree each
exec is its own sandboxed process with its own lease, and a single argument is
reshelled; the architecture places an exec inside the box under the box's
identity, ceilings, and network posture, argv only, with a re-attachable PTY
form. Nothing bound here depends on the sibling-sandbox shape, and the exec
requirement is worded for the non-PTY exec so the PTY exec does not contradict
it when it lands. A box created for a run ends when the run ends, from the
daemon's side of the exec's exit (NET-131). Leaving the destroy to the client,
as the tree does today, was considered and rejected: a `min task run` client
lost mid-run would strand its session, since the abandoned-launch reap covers
only un-finalized sessions and there is no idle stop to catch it.

**The proxy keeps running after native resolution supersedes it.** NET-018 and
NET-019 make tooling report native DNS as the live surface while the hostname
proxy keeps serving. Stopping the listener was considered and rejected: it
breaks anything that captured a proxy URL, and two-daemon hosts would need port
discovery to handle an absent listener. The enforcement-parity rule applies to
the proxy for as long as it serves ([design §7.1][design]).

**Names through the shipped proxy are the first slice.** Retiring the reverse
proxy first was considered because it heads the epic's order of work, but a
removal runs nothing end to end. Unhiding the flags on a stock install was the
other candidate; the naming story is what the epic's summary leads with.

**The rollout window is bound, not just the end state.** NET-076 and NET-077
bind the announcement and the opt-out flag for the deny-all default because
both are observable; recording the window only in the plan was considered and
rejected as leaving the opt-out flag unbound. Precedence: before the default is
in force, and whenever the opt-out flag is set, an absent `egress` section, and
an absent allow list in a declared one, keep the earlier shipped allow-all
meaning; once in force without the opt-out, NET-074 and NET-075 apply. The
default is now in force, so the announcement window NET-076 bound is over.

**Bounds that were chosen here.** "Local-only" for `*.min.internal` means the
zone is answered only to lookups that originate on the machine (NET-006);
answering only loopback addresses was the weaker reading considered.
`host.min.internal` resolves from every box (NET-003) and reach over it is
local reach evaluated under the box's egress rules, default-deny except
configured host exposures ([design §7.1][design] local names; the two halves of an
exposure in design v0.9.2 §7.1, NET-159 to NET-162): a deny-all box
resolves the name and reaches nothing (NET-079), and the daemon's own cache
fetch is node-plane traffic, not the box's (NET-080). Making the host's
loopback a baseline exception for every box was considered and rejected: it
would give the shared-namespace lane a reach the box never declared. The name
answers the address that reaches the host's loopback from where the box stands
(NET-003): `127.0.0.1` on the host, the switch's host-gateway address inside a
VM-backed box, where `127.0.0.1` is the box's own loopback. A host-address
box's own declaration is enforced inside the box host by its classifier
([design §4.1][design], UC3): the box host places each host-address box in a
cgroup leaf of its own, beside the daemon's own leaf, and the packet filter
matches the box's cgroup before any source translation; the placement holds
because the box is confined by a cgroup namespace on a mount that treats
namespaces as delegation boundaries, which is the box host's obligation
(NET-079), not the kernel's default. The one carve-out from a deny-all verdict
is the address and port of the resolver Minimal owns for the box, and a
host-address box resolves through that resolver rather than the host's
(NET-003 inside a VM-backed host, NET-079 natively), so a deny-all box resolves exactly the names it holds and reaches
none of them. Inside a VM-backed host that resolver is the node's DNS layer,
which forwards a box's allowed names under its rules (NET-066), for every
host-address box. On a native host the resolver Minimal owns is the box zone's
answerer, which forwards nothing, so the rule binds only the deny-all box
there: a native host-address box that is not deny-all, which is any without an
`egress` section (NET-074) as much as one with a name allow list, has no
Minimal component that resolves its upstream names today. The open question
below names that gap and its interim: such a box resolves through the host's
resolver, the classifier decides its address rules, a name rule admits nothing
on that host, since admission comes only from resolution through the resolver
Minimal owns and a direct-to-address flow is admitted by address rules alone
([design §5.3][design]), and the per-box enforcement the host records covers
addresses, never names.
Host-address boxes on a co-resident Linux host are in scope: the ruleset needs
a capability the native daemon lacks, so a native host takes one privileged
install step in the resolver advisory's pattern and has no per-box enforcement
until then ([design §7.4][design]). Outside the box host the cohort is one
identity (NET-078) and the escape floor is the resident union. That is the split between
the first security invariant, per-box precision for traffic that leaves a box,
and the third, the floor for anything inside the escape boundary; the
invariants are not qualified by each other because the design splits them the
same way.

**An unanswered `ask` is a refusal.** A box outlives its client (NET-015), so a
dynamic ingress request decided `ask` can arrive with nobody attached to
prompt. NET-045's failure case refuses it with a typed error, and NET-046
records the refusal like every other decision. Queueing the request until a
client attaches was considered and rejected: the request would sit with no
owner and no bound on how long, and a port would appear on the host at a
moment nobody asked for it. The caller retries once a human is attached.

**Field names follow the shipped crate, and three shipped rules are
superseded.** `dynamic_ingress` (NET-043 to NET-047) is [design §7.1][design]'s
name for the setting the earlier networking spec called `dynamic_allowed_ports`; no
crate implements either, so the architecture's name is taken with no
compatibility clause. Three egress fields are bound in the nested spelling the
session crate's `EgressPolicy` carries, `egress.allow_subnets`,
`egress.allow_protocols` and `egress.allow_dns_hosts` (NET-060, NET-066,
NET-072); `egress.deny_subnets` (NET-060, NET-067) has no crate counterpart and
is introduced here, in the same spelling, from design §5.3's
`egress_deny_subnets`. The architecture's canonical Box Spec fields are the flat
`egress_allow_dns`, `egress_allow_subnets` and `egress_deny_subnets`
([box.toml](https://github.com/gominimal/arch/blob/8640f85e193d11b8feb1ae64a0d4db287e67f064/box.toml); design §4.3,
§5.3, §7.1), and the box-spec schema work
([gominimal/inbox#570](https://github.com/gominimal/inbox/issues/570)) owns the
reconciliation. Three shipped rules are superseded: the parse-time
error for `egress` on a HostNet PTask (NET-120), because the two-address
classifier (NET-078, design §4.1) gives the host-address cohort an enforcement
identity and the deny-all story for those boxes (NET-079, NET-080) needs the
declaration, while NET-065 keeps the rejection for `none` boxes, where there is
nothing to enforce; the allow-all meaning of an absent `allow_subnets` or
`allow_dns_hosts` list in a declared section on any box, and so of an absent
`egress` section on an own-address box (NET-074, inside the window NET-076 and
NET-077 bind), `allow_protocols` keeping its meaning as a filter; and the name
`dynamic_allowed_ports` (NET-043). **Command tree.** This document binds
`min session start` and `min box show <box> --network`, the architecture's
command tree's names. BCLI-042 removed the earlier spellings,
`min session activate` and `min session policy`, with no alias. The tree adds
`min box port`, and `min net status [<box>]` for effective rules. `min ls` is the tree's
own alias for `min box list` and needs no migration. `min net expose` and `min
net forward` are the tree's own names and are new surfaces here. NET-109 retires
a surface, not a verb: the reverse proxy's daemon-issued client certificates and
`min ssh-forward` go, `min login` becomes the GitHub sign-in, the alias for `min
auth login` that the Box Egress Proxy document binds, and identity-plane
certificates for remote attach are CRA's.

**Lane stories are product behaviours.** The maintainer's lane-assertion story
became NET-107, whose named test is the lane's outbound-reach assertion; the
per-mode allow and deny assertions are the tests NET-038, NET-062, NET-063 and
NET-079 already name, and NET-107's comment records that the lanes run them. A
second requirement restating those four was considered and removed. Keeping the
story as a test-suite obligation outside the requirements was considered and
rejected because nothing in the document would then bind that the lanes assert
it.

**Tiers.** The rebinding intersection (NET-067), loopback allocation (NET-010)
and the listener decision (NET-016's failure case) are T2: each is a decision
separable from its I/O, and the tier constrains the daemon to keep it a pure
function so a Kani harness can exhaust it on the lane that runs today. The
listener decision's harness is `kani_listen_verdict_publishes_only_permitted_ports`,
exhaustive to an unwind bound of 6 over at most two declared ports. The other
frame-level admit-or-drop decisions cited one harness,
`kani_frame_verdict_admits_nothing_undeclared`, which was retired with
`boxes::core::egress::verdict` when the frame decision moved to netcore (#4532).
NET-081's failure case is T3: netcore's `route::route` carries the Verus
contract RT1, under which a frame from a source that belongs to no box reaches
no decision that can admit it. NET-062, NET-064, NET-069, NET-070 and NET-084
are T0 until a netcore theorem states each property (#4691). The switch-request decision
(NET-081's publish rule) is T2 on the same reasoning and has its own harness,
`kani_switch_request_applied_iff_table_admits`, in the `boxes` lane beside
the listener harness: exhaustive over a request summary of one verb, one switch
address and at most 4 records, each a port or an index into the table's name
set, against a table of at most 4 rows with at most 4 admitted ports and 4
names each; it requires the decision to be a pure function over an owned
request summary and an owned table, separate from the request relay. Proxy parity (NET-071) is T1 and adds a property-test dependency
the workspace does not have; that cost was accepted. T3 was refused for every
candidate when this section was written: the effect shells are async relay tasks, sockets, and a VM boundary,
which fail the no-concurrency constraint, and the repository had no Lean
project. netcore's Verus contracts came later and decide a frame as a pure
function outside those shells, which is what lets NET-081's failure case be T3. The escape bound (NET-085) stays a T0 system test with a root-in-VM
spoofer; its universal is the invariant below, covered by the frame core. The
feed-regression harness moved to EHE with the requirement that owns it.

**Cross-cutting decisions live in the architecture.** The two-address
node-netns split, the residency clamp, DNS-pinned FQDN rules with the rebinding
defence, the degraded-mode profile with its host-OS resolution and
published-address rules, and the rule that on a host with a VM the node side of
any association is the VM together with its host-side helper are [design §4.1,
§4.3, §5.3, §7.1, and §7.4][design]; the WireGuard-free local path is [design
§11][design]. This document binds the box host's observable behaviour under
them and restates none of them.

**Generality:** a second local provider or platform fits without rewording:
every requirement names the box host, the daemon, the `min` client, or the
installer, and VM-specific behaviour is scoped WHERE the host is VM-backed.
What a native co-resident host cannot offer is an enforcement point outside its
escape boundary ([design §7.4][design]); its egress rules hold only while the
daemon does, and the attribute that makes that gap visible to policy is EHE's.

The invariant that no unmatched name travels beyond the resolver Minimal owns
for a box (NET-141) has two stated limits. A native host-address box shares the
host's network namespace. If its egress rules allow the host's own resolver,
it can query that resolver directly, and no Minimal resolver sees the query.
The design concedes this reduced tier for host-address boxes. On a VM-backed
host, the host-side gate sits outside the escape boundary. It decides the UDP
queries of an own-address box that is deny-all or declares
`egress.allow_dns_hosts`. Such a query passes only when every question is in
class IN and names a declared name or a box-zone name. For such a box it also
drops TCP to that resolver on port 53. A box sends a query over TCP only after
a truncated UDP answer, and for such a box the gate does not serve that lookup.
So a declared name does not resolve when the resolver truncates its UDP answer.
Its lookup fails only when the client's timeout expires. There, the queries of
a host-address box ride the node's row, so the host-side gate does not decide
them. For a deny-all host-address box, the guest resolver that answers its
lookups refuses the name inside the VM, below the escape boundary. An
allow-list host-address box passes no per-box gate until the sub-bullet of
NET-003 holds. https://github.com/gominimal/minimal/issues/3595 tracks that.

## Security considerations

- **Invariant:** THE SYSTEM SHALL admit no connection to a box, and no
  connection from a box, that the box's declared rules do not permit.
  enforced by: the frame-level admit-or-drop decision applied at the switch,
  the relay, and every hostname-routing surface
  covered by: NET-016, NET-038, NET-062, NET-064, NET-069, NET-070, NET-074,
  NET-079, NET-121
- **Invariant:** THE SYSTEM SHALL give a hostname-routing surface no reach that
  a direct connection would not have.
  enforced by: one decision function shared by the proxy and the relay
  covered by: NET-071, NET-073
- **Invariant:** THE SYSTEM SHALL bound the reach of any process inside the
  escape boundary, root included, to the union of resident boxes' declared
  egress plus the node-plane baseline set (design §5.1).
  enforced by: per-box source-addressed rules applied outside the VM, boxes
  without `CAP_NET_RAW`, the relay's source-address check, guest IPv6
  disabled, the host-side gate as the one writer toward the switch from a
  host-authored table, and the namespace-bypass seal on every box
  ([design §4.3 rule 0 and §8][design])
  covered by: NET-081, NET-082, NET-083, NET-084, NET-085, NET-130, NET-137, NET-138, NET-139
- **Invariant:** THE SYSTEM SHALL give a build box more egress than its
  requesting box only from the table the client made at that box's creation,
  from the pins a person set outside the box.
  enforced by: the client-only filing on the host's control socket, a lookup
  by spec hash alone, and origin-based classing that a workspace name cannot
  shadow
  covered by: NET-165, NET-166, NET-167, NET-168, NET-169
- **Invariant:** THE SYSTEM SHALL present each box to the node-local Box Egress
  Proxy from its own source address, and no other process from a box's.
  enforced by: the relay's source-address check, a proxy leg that keeps the
  switch source, and attachments from the host-side creator that follow each
  box's lifecycle
  covered by: NET-084, NET-132, NET-133
- **Invariant:** THE SYSTEM SHALL give a box reach to the node-local Box Egress
  Proxy's listener only as infrastructure of a box with a credentialed lane.
  enforced by: steering and routing to the listener only for credentialed-lane
  boxes; the box-to-host default-deny for every other box
  covered by: NET-134
- **Invariant:** THE SYSTEM SHALL admit for a name only addresses that name
  resolved to, intersected with the box's denies and the infrastructure deny
  set.
  enforced by: the rebinding intersection
  covered by: NET-066, NET-067
- **Invariant:** THE SYSTEM SHALL carry no name that a box's allow list does
  not match, outside the box zone, beyond the resolver Minimal owns for the
  box, for every query that reaches that resolver.
  enforced by: the refusal at the resolver Minimal owns for the box. On a
  VM-backed host the in-VM gate makes it. For an own-address box that is
  deny-all or declares `egress.allow_dns_hosts`, minvmd's host-side DNS gate
  also drops such a query outside the VM. The queries of a host-address box
  pass no host-side gate. That residual and the native host-address box's
  bypass are the two limits stated in the design reasoning.
  covered by: NET-141
- **Invariant:** THE SYSTEM SHALL publish a dynamically requested port only
  under a recorded allow decision.
  enforced by: the local daemon evaluates the same request shape as the
  enrolled path against the box's `dynamic_ingress` setting and audits every
  decision
  covered by: NET-043, NET-044, NET-046, NET-047
- **Invariant:** THE SYSTEM SHALL keep local names out of every certificate
  and audit record and off every other host.
  enforced by: the host answerer serves on-machine lookups only and answers
  only local addresses; in-guest answers are switch addresses that never
  leave the node
  covered by: NET-006, NET-007, NET-127

## Open questions
- [NEEDS CLARIFICATION (MEDIUM): can one machine-wide box-name service serve
  several users of the same host? The service runs as one operator. Its
  channel's peer check admits that operator's daemons only (NET-122). A
  second user's host setup replaces the first user's service. Until this
  question closes, host setup refuses on a host whose installed service names
  another user. One option is a service per user on distinct hook ports, but
  the resolver hook routes a zone to one port. A second is one service that
  admits a set of users, which needs a name space per user or box-address
  arbitration across users. The third is one host DNS user per machine, the
  current behaviour.]
- [NEEDS CLARIFICATION (MEDIUM): on a native host, which component forwards a
  non-deny-all host-address box's upstream name queries under the box's rules
  (NET-066, NET-079), or are native host-address allow lists CIDR-only until one
  exists? [Design §5.3][design] models a Minimal resolver that forwards a
  host-address box's queries and evaluates them against the cohort rules; the
  native answerer of [design §7.1][design] forwards nothing by design, and no
  native-host component forwards under cohort rules today. The deny-all case is
  settled: in-zone names resolve and nothing else does. The interim while this
  is open: a native host-address box that is not deny-all resolves through the
  host's resolver; the classifier decides its address rules; a name rule
  (NET-066) admits nothing on that host, since admission comes only from
  resolution through the resolver Minimal owns and a direct-to-address flow is
  admitted by address rules alone ([design §5.3][design]); and the per-box
  enforcement the host records under NET-079 covers addresses, never names.]

[design]: https://github.com/gominimal/arch/blob/8640f85e193d11b8feb1ae64a0d4db287e67f064/specs/networking/deployment-and-egress-gateway.md
[arch]: https://github.com/gominimal/arch/blob/8640f85e193d11b8feb1ae64a0d4db287e67f064/architecture.md
[gatehouse]: https://github.com/gominimal/arch/blob/8640f85e193d11b8feb1ae64a0d4db287e67f064/specs/authn-authz/gatehouse-spec.md
