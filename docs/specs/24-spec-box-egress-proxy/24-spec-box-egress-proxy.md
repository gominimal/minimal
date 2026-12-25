---
id: BEP
title: Local Box Egress Proxy — sealed GitHub credentials and host-store secrets without Gatehouse
owner: norrietaylor
epic: gominimal/inbox#625
arch: https://github.com/gominimal/arch/blob/5c1201517ba07347344fb9725efb06ee39d5c03e/specs/authn-authz/gatehouse-spec.md
arch_sha: "5c1201517ba07347344fb9725efb06ee39d5c03e"
updated: 2026-12-16
---

# BEP — Local Box Egress Proxy — sealed GitHub credentials and host-store secrets without Gatehouse

## Context

A developer working in a box today gives an agent a credential by pasting it
in, passing it through from the client environment, or running the Python
reference broker. Each puts a bearer in the box, where a prompt-injected agent
can read it and use it from anywhere for its full lifetime. The architecture
ruled on 2026-09-06 that brokered secrets enter a box only as sealed values
redeemed at a Box Egress Proxy ([architecture D6](https://github.com/gominimal/arch/blob/5c1201517ba07347344fb9725efb06ee39d5c03e/architecture.md),
[Gatehouse §6.10](https://github.com/gominimal/arch/blob/5c1201517ba07347344fb9725efb06ee39d5c03e/specs/authn-authz/gatehouse-spec.md)),
and on 2026-09-17 that on a laptop the proxy runs node-local, on the host OS
outside the VM, and that an un-enrolled client mints GitHub-module members from
its own GitHub sign-in under a Minimal-published GitHub App (Gatehouse F19,
§6.10 un-enrolled bullet; [networking design
§7.1](https://github.com/gominimal/arch/blob/5c1201517ba07347344fb9725efb06ee39d5c03e/specs/networking/deployment-and-egress-gateway.md)).
Gatehouse v1.23 made that member a reference to the sign-in, resolved and
renewed at the proxy on each request, so a box's credentials work for its life
within the credentialed lane's ceiling; v1.24
gave an un-enrolled box a per-creation id, scoped revocation to that id, and
made the proxy's address infrastructure for a box with a credentialed lane
(networking design v0.8.3); v1.25 ruled which HTTP versions the proxy carries
and conditioned `quic443`'s `auto` on the steering mode (networking design v0.9
§5.3, §5.7). The Gatehouse-hosted path lands with the identity plane's fifth phase
([GHI](https://github.com/gominimal/gatehouse/pull/1)); until then an
un-enrolled laptop has no credential path. The local-first ordering decided on
2026-09-15 puts that laptop first.

This document binds the un-enrolled form: a host-side proxy beside gvproxy that
terminates TLS only for a box's declared credentialed upstream hosts under a
host-generated, name-constrained CA the box can see in its spec; substitutes
sealed references to a local GitHub sign-in and to Keychain secrets by
identifier; re-checks the box's declared egress; and audits every decision
to a local log. The surfaces are the `min` CLI (`min auth`, `min secret`, `min
box spec`, `min box audit`), the box spec (`[network.bep]`, `quic443`,
`[secrets]` and the client's `[secret-store-rules]`), the box host's session creation, and the proxy itself.

**Success:** in a box that holds no plaintext credential anywhere in its
environment, files or volumes, `git clone`, `git push` and `gh api` against a
private repository of the signed-in account succeed; the same sealed value
copied to the host shell or into another box is refused; and every admit and
refuse is readable per box.

**First slice:** `proxy_env` steering, the GitHub v1 host set (Gatehouse §6.10
Module host sets: `github.com`, `api.github.com`, `uploads.github.com`,
`codeload.github.com`; pre-signed content hosts such as
`release-assets.githubusercontent.com` stay ordinary egress) as the one
module, a sealed reference to the device-flow `min auth login` sign-in, redemption
with every check, the local audit log with its one-shot `min box audit <box>`
read, and `min box spec` showing the CA and the upstream set. The
demo box declares `github:user-token`, the honest spelling of a `full` member,
so the slice also exercises `min box spec`'s `full` marker (BEP-038). Keychain
references with `min secret`, `dns` steering, the browser sign-in flow, `min box
audit --follow` and `--parent`, audit segment rotation, signing-CA rotation, the
PAC recipe and `host_ip` cohort handling are later slices.

The `host_ip` lane on a host that runs its boxes in a VM, with `dns` as its
default steering, is BEP-082 to BEP-087. The direct TLS path that `dns`
steering needs is BEP-080 and BEP-081.

The epic asks for one host store, the macOS Keychain. The Linux key custody of
BEP-088 to BEP-090 comes from the architecture instead. Gatehouse §6.10 asks
for hardware custody where the host offers it, and names TPM 2.0 for Linux.
The owner chose the Secret Service fallback on 2026-11-12, after the experiment
on [#2436](https://github.com/gominimal/minimal/issues/2436). A session with
no Secret Service keeps the same items in an encrypted file store (BEP-091).

On a Linux host the native store for `min secret` and for store references is
Secret Service, and the encrypted file store in a session that has no Secret
Service (BEP-091). The architecture names Linux Secret Service among
the host stores a store reference can name, and leaves the Linux default open.
This document closes it for the native store alone. The other stores on that
list stay follow-on work (Non-goals).

A box can name a service in `[network] uses`, and a loadout can name one too
(BEP-099 to BEP-104, BEP-109). The service library built into `min` holds the
hosts of each service and at most one secret form, so a user writes the name
and not the hostnames. A box holds a credential only in a project that the user
approved for it (BEP-105 to BEP-108). The user policy file records the
approval as Cedar rules (spec 32). The expansion of a loadout's network is in spec 29 (BOX-239 to
BOX-244).

## Users and stories

**Roles:** developer on an un-enrolled laptop, developer working in a box, developer reviewing what a box may reach

The stories on named services, default loadouts and approval of a project come from gominimal/inbox#1327 and #1328, which also own BEP-099 to BEP-109. The others come from the epic of this document.

- AS A developer using Minimal on a laptop with no Gatehouse, I WANT to sign in to GitHub once with `min`, SO THAT every box I start afterwards can reach my repositories without me handling a token.
- AS A developer who signed in yesterday, I WANT today's boxes, and the boxes I left running overnight, to have working GitHub credentials without signing in again or re-creating anything, SO THAT the 8-hour life of a GitHub token asks nothing of me.
- AS A developer working in a box, I WANT `git clone`, `git push` and `gh` to work against my repositories, SO THAT I do real work without configuring any tool.
- AS A developer with an API key in my macOS Keychain, I WANT to reference it by identifier in a box spec, SO THAT requests from the box to that key's upstream carry it without the key entering the box.
- AS A developer with a third-party API key, such as a Claude OAuth token or an MCP server credential, I WANT to store it once with `min secret`, SO THAT box specs reference it by identifier and its value never appears in `min` output, a spec, or a box.
- AS A developer who uses a third-party service, I WANT to write its name once, SO THAT the box gets its hosts and its sealed credential without me typing hostnames.
- AS A developer with a default loadout, I WANT the loadout to bring a tool's service with the tool, SO THAT no project repeats the same grant.
- AS A developer who clones a project, I WANT no project file to approve its own credential, SO THAT a cloned repository cannot take a token from me.
- AS A developer, I WANT the proxy to refuse any use of a sealed or referenced secret outside its declared authority, SO THAT a compromised workload cannot redirect my credential.
- AS A developer, I WANT a sealed value copied out of a box to be worthless anywhere else, SO THAT exfiltration of the box environment yields nothing usable.
- AS A developer reviewing what a box may reach, I WANT the expanded box spec to show the interception CA and the derived credentialed upstream set, SO THAT interception is declared, not discovered.
- AS A developer, I WANT to read what the proxy admitted and refused, SO THAT I can see what my agents did with my credentials.
- AS A developer, I WANT to revoke a session's credentials, SO THAT a value already delivered stops working and nothing I create afterwards is affected.
- AS A developer who signs out, I WANT every box's GitHub credentials to stop working at once and a later sign-in to revive none of them, SO THAT signing out is the host-wide stop it looks like.
- AS A developer who removes a box and creates another under the same name, I WANT the new box's credentials to work, SO THAT a revocation stays with the box it was made for, not with its name.

## Requirements

Sign-in

- **BEP-001** WHERE no Gatehouse is configured, WHEN `min auth login` is run with `--device`, or with no flow flag while no browser flow is shipped, THE SYSTEM SHALL complete the GitHub device flow under the Minimal-published GitHub App and report the signed-in account.
  tier:     T0
  verify:   cargo nextest run -p minimal auth_login_completes_device_flow_and_reports_account
  <!-- Gatehouse §6.10 un-enrolled bullet: device flow is the reference profile; the App's registration is the member's ceiling; the verb keeps the command tree's shape, `--device` pinning the device flow, the bare verb the browser flow wherever one exists (Design reasoning) -->
  - WHERE the browser flow is shipped, WHEN `min auth login` is run with no flow flag THE SYSTEM SHALL complete the authorization-code flow with PKCE under the same App and report the signed-in account.
    tier:   T0
    verify: cargo nextest run -p minimal auth_login_completes_browser_pkce_flow
    <!-- additive, a later slice; the embedded public client secret is a recorded decision, rationale in Gatehouse §6.10; the bare verb moves to this flow when it lands, and a script that needs the device flow says `--device` -->

- **BEP-002** WHEN a GitHub sign-in completes THE SYSTEM SHALL store the token and refresh material in one host keychain item and in no file under the project or the box.
  tier:     T0
  verify:   cargo nextest run -p minimal auth_login_stores_material_in_keychain_only
  <!-- Gatehouse §6.10 un-enrolled bullet (v1.23): the sign-in is a host-keychain item and the member a box holds is a reference to it (BEP-005) -->
  - WHEN a sign-in completes and no sign-in item is held THE SYSTEM SHALL give the item an instance identifier no earlier item on this host carried.
    tier:   T0
    verify: cargo nextest run -p minimal a_sign_in_with_no_held_item_is_a_new_instance
    <!-- first sign-in, any sign-in after a logout, and a different account are new instances; references bind the identifier, so a reference that logout refused never names a later sign-in (BEP-044) -->
  - WHEN a sign-in to the held item's account completes while the item is held THE SYSTEM SHALL replace the item's token and refresh material in place and keep its instance identifier.
    tier:   T0
    verify: cargo nextest run -p minimal re_login_to_the_same_account_keeps_the_instance
    <!-- event-driven; a host whose refresh material lapsed (6 months) heals its running boxes by signing in again, with no re-creation -->

- **BEP-003** WHILE a GitHub sign-in is held, WHEN a box declaring a GitHub grant is created THE SYSTEM SHALL create it without prompting for sign-in.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_second_box_needs_no_sign_in
  - IF a box declaring a GitHub grant is created while no GitHub sign-in is held THEN THE SYSTEM SHALL fail the creation with the defined error `github_sign_in_required` and not prompt for sign-in.
    tier:   T0
    verify: cargo nextest run -p boxes creation_without_sign_in_fails_with_defined_error
    <!-- Gatehouse §6.2 v1.20 leaves the error name to this document; distinct from `gatehouse_unenrolled_node`, which stays the refusal where no proxy exists -->

- **BEP-004** WHEN `min auth status` is run THE SYSTEM SHALL report whether a GitHub sign-in is held and its expiry, and output no token value.
  tier:     T0
  verify:   cargo nextest run -p minimal auth_status_reports_expiry_without_token
  - WHERE the held token has expired and its refresh material has not, WHEN `min auth status` is run THE SYSTEM SHALL report that the sign-in renews at the proxy on the next request that uses it.
    tier:   T0
    verify: cargo nextest run -p minimal auth_status_reports_renewal_of_expired_sign_in
    <!-- status reads the item's metadata; the client neither presents nor refreshes the token (BEP-069) -->

- **BEP-069** WHEN a request redeeming a sign-in reference passes every redemption check and the held token has expired or expires within 5 minutes THE SYSTEM SHALL renew the sign-in from its refresh material, write the renewed token and refresh material to the same keychain item, and substitute the renewed token.
  tier:     T0
  verify:   cargo nextest run -p bep an_expiring_sign_in_is_renewed_at_the_proxy
  <!-- Gatehouse §6.10 Resolution and renewal (v1.23): GitHub revokes the prior token and refresh token at each renewal, which is harmless only because the proxy is the token's sole consumer; a device-flow sign-in renews with no client secret, a browser-flow one under the embedded published-App secret; the renewal is the proxy's one keychain write and is audited as its own event -->
  - THE SYSTEM SHALL present and renew the GitHub token at the proxy alone; after sign-in the client reads only the item's metadata.
    tier:   T0
    verify: cargo nextest run -p minimal client_never_presents_or_refreshes_the_token
    <!-- ubiquitous; the sole-consumer invariant; creation needs a held sign-in, never a live token (BEP-003) -->
  - WHILE a renewal of a sign-in item is in flight, WHEN another request needs that item THE SYSTEM SHALL wait for that renewal's outcome and not renew again.
    tier:   T0
    verify: cargo nextest run -p bep concurrent_redemptions_share_one_renewal
    <!-- state-driven; single-flight per item, because GitHub's refresh grant is single-use and a second renewal from the same refresh material fails -->
  - IF the renewed token and refresh material cannot be written to the item THEN THE SYSTEM SHALL refuse the request and substitute nothing.
    tier:   T0
    verify: cargo nextest run -p bep renewal_not_persisted_is_refused
    <!-- unwanted; persist before first substitution; a crash between renewal and write strands the sign-in, and signing in again recovers it (BEP-002) -->
  - IF the item has been deleted when a renewal would write it THEN THE SYSTEM SHALL discard the renewed material, refuse the request, and create no item.
    tier:   T0
    verify: cargo nextest run -p bep renewal_finding_item_deleted_refuses_and_creates_nothing
    <!-- unwanted; the write is update-only, so a logout during a renewal stays a logout (BEP-044) -->
  - IF the held token expires more than 5 minutes after the request THEN THE SYSTEM SHALL substitute it without renewing.
    tier:   T0
    verify: cargo nextest run -p bep a_sign_in_with_time_to_live_is_not_renewed
    <!-- unwanted; Gatehouse leaves the window as "a short window of expiry"; 5 minutes is this document's -->
  - IF the held token has expired and GitHub refuses the renewal, or the refresh material has expired too THEN THE SYSTEM SHALL refuse the request and record an audit event marked `github_sign_in_required` until the sign-in is renewed by signing in again.
    tier:   T0
    verify: cargo nextest run -p bep unrenewable_sign_in_refuses_with_sign_in_required
    <!-- the §6.2 sign-in-required error, here an audited redemption marker; BEP-002's same-account sign-in heals the running boxes -->

Minting and sealing

- **BEP-005** WHERE the host is not enrolled, WHEN a box declaring a `source = "broker"` GitHub grant is created THE SYSTEM SHALL mint a `mode = "user"` member that is a sign-in reference and carries no token: a handle signed under the client's local key naming the held sign-in item and its instance identifier, and the owner, repositories and permissions of the grant's `github:repo:<owner>/<name>:…` scopes when it declares them, of `narrow` breadth when the handle names repositories and `full` breadth otherwise, with the module's authorities as its upstream set, no injection form, and an expiry equal to the root CA's remaining validity at the mint.
  tier:     T0
  verify:   cargo nextest run -p minimal local_member_is_a_sign_in_reference_expiring_with_the_root
  <!-- Gatehouse §6.10 un-enrolled bullet (v1.23): the member is `{kind: "signin", breadth: "full", jws}` in the store-handle wire format (BEP-063); its expiry is the box's credentialed-lane ceiling, the injected anchor's remaining validity (the durations are an open question below), so the member works for the life of the box within it; the GitHub module stands as its registration (BEP-064) -->

- **BEP-006** WHEN a GitHub member is minted THE SYSTEM SHALL seal it to this host's proxy key with the box's id, the host, the module identifier, the host-set version, the mode and the expiry bound in the authenticated context, and the member's breadth in the authenticated plaintext.
  tier:     T0
  verify:   cargo nextest run -p bep sealed_context_binds_box_host_module_version_expiry
  <!-- the module's host set and its version are Gatehouse §6.10's (Module host sets): the v1 GitHub set is `github.com`, `api.github.com`, `uploads.github.com` and `codeload.github.com`, enumerated and versioned by the module definition; every "host set" in this document reads there; the box id names one creation (BEP-070), which is all a revocation needs to name (BEP-071), so the context stays member-invariant; per-member bounds, `breadth` included, ride the plaintext so a change of member cardinality touches the plaintext alone (Gatehouse §6.10 Sealed secret) -->

- **BEP-007** WHEN a sealed member is delivered THE SYSTEM SHALL place the sealed value, and no plaintext token, in the grant's environment variable in the box.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_box_env_holds_sealed_value_only

- **BEP-008** IF a box spec declares a GitHub grant and its egress does not admit every host in the module's host set THEN THE SYSTEM SHALL refuse expansion with exit 3 naming each missing host.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_grant_host_set_outside_egress_is_exit_3
  property: for every box spec that declares a GitHub grant and every module host set, except a `host_ip` box with no `egress` section, expansion refuses with exit 3 iff some host of the set is absent from `egress.allow_dns_hosts`, and the refusal names exactly the absent hosts
  - WHERE a `host_ip` box has no `egress` section THE SYSTEM SHALL treat its egress as admitting every host in the module's host set.
    tier:   T0
    verify: cargo nextest run -p boxes host_ip_grant_box_with_no_egress_section_reaches_the_github_hosts
    <!-- such a box is allow-all, so it reaches the hosts this requirement protects; it can declare no list, because NET-079 refuses name rules on a host-address box -->

- **BEP-009** IF a box spec declares `network.mode = "none"` and a GitHub grant THEN THE SYSTEM SHALL refuse expansion with exit 3.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_none_mode_with_grant_is_exit_3
  property: for every box spec, expansion refuses iff `network.mode` is `none` and at least one runtime grant is declared

- **BEP-010** IF a box spec declares `steering = "off"` and a GitHub grant THEN THE SYSTEM SHALL create the box with no interception CA injected and emit a validation warning naming the grant.
  tier:     T0
  verify:   cargo nextest run -p boxes steering_off_with_grant_warns_and_injects_no_ca
  - IF a box spec declares `steering = "off"` and `[network.bep] proxy_env = true` THEN THE SYSTEM SHALL refuse the expansion with exit 3 naming both fields.
    tier:   T0
    verify: cargo nextest run -p boxes steering_off_with_proxy_env_is_refused
    <!-- design §5.4 composes `proxy_env` with any steering mode, but `off` also disables CA injection, so an environment pointing at the proxy would fail every TLS handshake; the combination is unbuildable and is refused rather than warned -->

- **BEP-056** WHERE the host is not enrolled, IF a box spec declares a GitHub grant with `mode = "installation"` THEN THE SYSTEM SHALL refuse expansion with exit 3 naming the grant.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_installation_mode_unenrolled_is_exit_3
  property: for every box spec on an un-enrolled host, expansion refuses with exit 3 iff a GitHub grant declares `mode = "installation"`
  <!-- Gatehouse §6.10 Validation, un-enrolled: no App private key exists locally -->

- **BEP-057** IF a box spec declares a GitHub grant whose `github:` scopes are neither only scopes for the whole sign-in (`github:user-token`, `github:repo:full`) nor only `github:repo:<owner>/<name>:<permission>:<ro|rw>` scopes that name one owner, each naming a repository permission of the GitHub App at an access GitHub offers for it, THEN THE SYSTEM SHALL refuse expansion with exit 3 naming the grant and the reason.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_refused_github_scopes_are_exit_3
  property: for every box spec on every host, expansion gives one GitHub-scope refusal for each GitHub grant whose scopes are refused and for no other grant, naming the grant and the reason, and a spec with such a refusal exits 3
  <!-- Gatehouse §5.8 scope grammar and §6.4 narrowing: one narrowed token is for one owner, and GitHub's scoped-token request carries one permission set for all its repositories, so a grant's token holds the union of its scopes' permissions on every repository they name, and `min box spec` shows that union; the App's repository permissions are Gatehouse §6.4.1's manifest with `workflows` (amended); GitHub gives `metadata` read only and `workflows` write only; the grammar and the permission list are one table in `client-config`, read by `boxes` and the proxy -->
  - WHEN a GitHub grant's scopes name repositories THE SYSTEM SHALL mint its member `narrow`, with the owner, the repositories and the permissions in the member's signed handle, and render it in `min box spec` as `narrow` with the reach of its token.
    tier:   T0
    verify: cargo nextest run -p minimal narrow_grant_renders_its_narrowing
    <!-- event-driven; the narrowing rides the handle the client key signs, not the member, because any holder of the proxy's public key can seal a member (BEP-006 module note) and only a handle that verifies is read; `a_narrowed_grant_seals_a_narrow_member` pins the mint -->
  - IF a project `minimal.toml` sets `acknowledge_full_breadth_unenrolled` THEN THE SYSTEM SHALL ignore it and emit a warning that it has no effect.
    tier:   T0
    verify: cargo nextest run -p boxes project_acknowledgement_is_ignored_with_warning
    <!-- the acknowledgement accepted a whole-sign-in token for a grant that named repositories before the proxy narrowed tokens; the client configuration still reads the key so a `config.toml` that sets it loads -->

Steering and the interception CA

- **BEP-011** WHERE a box declares a credentialed upstream and its steering is not `off`, WHEN the box is created THE SYSTEM SHALL add the host root CA certificate, the self-signed anchor that carries the name constraints, to the box's OS trust store in both standard forms, appended to the CA bundle and linked in the hashed certificate directory under its subject hash, beside the system roots. The Box Host SHALL add the root to the stored spec's `infrastructure_cas` after the projection digest check, and SHALL write it from there in the one pass that writes every certificate of the spec's `trusted_cas` and `infrastructure_cas` the same way, each once, and no certificate that neither list holds. For a box created with no spec, the Box Host SHALL keep the root in the box record's `infrastructure_cas` and SHALL write it from there.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_root_ca_present_in_box_trust_store
  <!-- the trusted CAs (gominimal/inbox#1300): one writer and one source of truth, so the box's stored spec, which `min box spec <box>` renders (BCLI-022), names every CA in the box's trust store; `infrastructure_cas` is outside the projection, so adding the root changes no digest. Gatehouse §6.10 trust-store injection: the bundle alone is invisible to OpenSSL built with a certificate directory and no bundle file, and the directory alone to bundle readers such as Go and GnuTLS; additive, because the proxy terminates only credentialed flows and every other flow validates against the system roots; the box host writes and the image reads; a box's trust store does not change after its creation, because Gatehouse §6.10 makes it a per-box snapshot no re-certification rewrites and gives an un-enrolled root replacement no overlap window (BEP-013, BEP-060) -->
  - WHERE a box declares no credentialed upstream, or its steering is `off`, THE SYSTEM SHALL keep the root out of the box's trust store, whichever other boxes on the host were created from the same packages.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_root_ca_absent_from_box_without_credentialed_upstream
    <!-- trust injected only where declared (Gatehouse T27); the bundle a box reads can be the package store's own copy, and writing the root into that copy would put it in every box built from the package -->
  - WHERE the root or any other CA certificate of the box's `trusted_cas` or `infrastructure_cas` is injected, WHEN the box is created THE SYSTEM SHALL set `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to the box's CA bundle where its packages ship one, and `NODE_EXTRA_CA_CERTS` to one file that holds every injected certificate.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_trust_env_points_at_bundle_and_root
    <!-- Gatehouse §6.10 trust-store injection's environment block, carried there as [proposed]: making it normative was considered and declined (Gatehouse v1.22), so the architecture's guarantee covers OS-trust-store readers alone and this document builds the proposed block; if the architecture ratifies a different variable list, this requirement follows it; the block serves stacks that keep a store of their own; Node reads no OS store, so a Node client such as Claude Code refuses every leaf without it; the list is maintained with the package set, and the JVM keystore is outside it -->
  - IF a box spec's environment sets one of those variables THEN THE SYSTEM SHALL keep the spec's value and emit a validation warning naming the variable.
    tier:   T0
    verify: cargo nextest run -p boxes spec_trust_env_shadows_platform_with_warning

- **BEP-012** WHERE a box declares a credentialed upstream that is in effect for its network mode, and its steering is `proxy_env` or `both` or its `[network.bep] proxy_env` is true, WHEN the box is created THE SYSTEM SHALL set `HTTPS_PROXY` and `HTTP_PROXY` in the box environment to the proxy's address and set `NO_PROXY` to `.min.internal`, `host.min.internal`, `localhost`, `127.0.0.1` and the box's `[network.bep] no_proxy` entries.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_proxy_env_and_no_proxy_are_set
  <!-- the lane gate: a box with no credentialed upstream in effect cannot reach the proxy's address (networking §7.1), so a proxy variable there points at nothing -->
  - WHERE a box declares a credentialed upstream that is in effect for its network mode, and its steering is `proxy_env` or `both` or its `[network.bep] proxy_env` is true, WHEN the box is created THE SYSTEM SHALL set `NODE_USE_ENV_PROXY` to `1` in the box environment.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_proxy_env_sets_node_use_env_proxy
    <!-- Node's built-in `fetch` ignores `HTTPS_PROXY` unless this variable is set, so a Node client that uses it connects directly and its handle reaches the upstream unsubstituted; measured with mcp-remote 0.15.1 on Node 26.0.0: without the variable it resolved the name itself and no request reached the proxy, and with it every request went through the proxy; Node reads the variable from v22.21.0 on the 22.x line and from v24.0.0, and an older Node ignores it: under `dns` or `both` steering the box resolver still sends its credentialed names to the proxy, and under `proxy_env` alone it connects directly and the upstream refuses the unsubstituted handle, so a box that runs an older Node client uses `both` -->

- **BEP-013** WHEN a box connects to an admitted credentialed hostname through the proxy THE SYSTEM SHALL present a leaf certificate for that hostname that chains through the host's one signing CA to the host root CA, whose name constraints equal the union of the configured modules' host sets and the authorities the operator's `[secret-store-rules]` register, less the fixed deny set.
  tier:     T1
  verify:   cargo nextest run -p bep prop_root_constraints_equal_registered_union
  property: for every family of module host sets and registered authorities on a host, the root's permitted-names constraint equals their union less the deny set, a leaf for a name in the union validates against the root alone, a leaf for any name outside the subtrees the union permits fails validation, and the proxy issues leaves for names in the union alone
  <!-- Gatehouse §6.10 per-node interception CA and trust-store injection: the constraints come from the host's registrations, never a spec-chosen name, and sit on the self-signed anchor itself; one keychain-held signing CA per host (BEP-014, BEP-059 to BEP-061), not one per box; X.509 permitted subtrees admit a name's subdomains (RFC 5280 §4.2.1.10), so exact admission is by leaf issuance, never by the constraint alone; a box's own reach within the union is bounded by its egress declaration (BEP-022) and its sealed values' host sets (BEP-021); a rule's authority written with no port is port 443 -->
  <!-- the fixed deny set: the T55 task text gives its categories (`min.internal`, `minimal.dev`, the tenant issuer, the BEP, EGW and relay endpoints, the registry and build cache, and the node-plane baseline set) and keeps `localhost`, `.local`, `home.arpa` and `.internal` allowed; the mapping of each category to a domain is this change's reading, which waits for a confirmation on gominimal/minimal#2441: `min.internal` (the box-internal names and the proxy's in-box address), `minimal.dev` (the hosted tenant issuers, the registry and the build cache), `cache.gominimal.dev` (the build cache by the name the design gives it, that host alone) and `minimal.farm` (the BEP, EGW and relay endpoints and the hosted build cache), each with every name under it; the built-in baseline of an un-enrolled host (`NodePlaneBaseline::built_in`, `crates/minvmd/src/net/baseline.rs`) is addresses, and the root excludes every IP address; this claim holds for that built-in baseline only; the deny set does not cover a configured cache (`MINIMAL_REMOTE_CACHE_URL`), registry or baseline endpoint outside its domains, a gap that waits on gominimal/minimal#2441; `minimal.dev` covers the hosted tenant issuers only, and a self-hosted Gatehouse issuer (Gatehouse §2.1 F14) is under no entry, a gap that is residual on gominimal/minimal#2441; `localhost`, `.local`, `home.arpa` and `.internal` other than `min.internal` stay allowed; `bep::ca::DENY_SET` is the one definition, and the BEP-034 store-rule check reads it -->
  - WHEN the registered authorities change THE SYSTEM SHALL re-issue the root under the same key and subject with the changed constraints, and leave every running box's trust store as it was.
    tier:   T0
    verify: cargo nextest run -p bep root_recertified_under_same_key_and_subject
    <!-- Gatehouse §6.10: re-certification is not rotation; a running box keeps validating the names its root already permitted and reaches an added authority once re-created; the certificates below the root carry a key-identifier-only authority key identifier, so they chain to either issue of it -->

- **BEP-014** WHILE the proxy is a release build and the signing CA key is not in Secret Service THE SYSTEM SHALL hold the signing CA private key in the host's hardware key store as a non-exportable key and write no copy of it that another machine can load.
  tier:     T0
  verify:   cargo nextest run -p bep signing_key_is_non_exportable_and_has_no_file
  <!-- the hardware key store is the Secure Enclave on macOS and TPM 2.0 on Linux (BEP-088); a TPM key's wrapped blob on disk is a file, but only the TPM that made it can load it, so it is not a copy another machine can load; a Linux host with no usable TPM holds software keys in Secret Service, the one exception (BEP-088, BEP-090); a macOS release build has no exception: it holds its keys in the Secure Enclave, and `bep::keys::custody` refuses an exportable key in a release build, so a release build never runs on login-keychain keys -->

  <!-- a debug build keeps an exportable key, and writes a warning for each role at each start: the macOS login keychain lets the process that made a key export it although `kSecAttrIsExtractable` is false (the probe on #2436), and the keychain that enforces it needs an entitlement that only a Developer ID signature carries, so a debug build would never start on a developer's Mac; decided 2026-10-31, this note is the record, and the architecture's key-custody rule stays as it is; `bep::keys::custody` is the one decision, at the keychain's generation, at `bep::keys::load` for a stored sealing key, and at the CA's key check for the root and signing keys -->

- **BEP-059** WHILE the proxy is a release build THE SYSTEM SHALL generate in the host's hardware key store, as a non-exportable key, each of the sealing key and the root CA key that it does not generate in Secret Service, hold that key there across proxy restarts, and write no copy of it that another machine can load.
  tier:     T0
  verify:   cargo nextest run -p bep sealing_and_root_keys_persist_non_exportable
  <!-- Gatehouse §6.10 un-enrolled lifecycle and the hardware-backed custody bullet -->
  <!-- a debug build keeps an exportable key, and writes a warning for each role at each start: the macOS login keychain lets the process that made a key export it although `kSecAttrIsExtractable` is false (the probe on #2436), and the keychain that enforces it needs an entitlement that only a Developer ID signature carries, so a debug build would never start on a developer's Mac; decided 2026-10-31, this note is the record, and the architecture's key-custody rule stays as it is; `bep::keys::custody` is the one decision, at the keychain's generation, at `bep::keys::load` for a stored sealing key, and at the CA's key check for the root and signing keys -->

- **BEP-072** THE SYSTEM SHALL publish the sealing key's public half, the key fingerprints a sealed context binds and the root certificate where the operator's processes read them, and seal every value from that published material without opening the proxy's key store.
  tier:     T0
  verify:   cargo nextest run -p bep a_value_sealed_to_the_published_identity_unseals_under_the_keys
  <!-- ubiquitous; sealing is public-key work; a client that opened the store would be refused keys the keychain admits to the proxy alone, or would generate keys the proxy cannot use; this is how the custody invariant holds on the client's side -->
  - IF the published material does not parse as a key of the role it is published under THEN THE SYSTEM SHALL refuse to seal and name the role.
    tier:   T0
    verify: cargo nextest run -p bep a_published_identity_carrying_no_key_is_refused_by_role

- **BEP-060** THE SYSTEM SHALL replace the sealing key or the root CA only on an explicit operator command, and never on restart.
  tier:     T0
  verify:   cargo nextest run -p bep keys_never_regenerated_on_restart
  <!-- Gatehouse §6.10 un-enrolled lifecycle: replacement is never a silent overlap failure; the published identity (BEP-072) is the record of which roles the proxy made, so a start refuses a role the identity names and the store lost; a host that lost every key and its identity file holds no record that it ever had keys, so its next start is a first start; that fails closed: a box created before then holds values sealed to the old key and a trust store with the old root, which the proxy refuses and does not present, and the box is re-created, as after a replacement -->
  - WHEN the sealing key or the root CA is replaced THE SYSTEM SHALL refuse every member sealed to the previous key and report that running boxes holding one are re-created to re-mint.
    tier:   T0
    verify: cargo nextest run -p bep key_replacement_kills_outstanding_members
    <!-- the recreate-to-re-mint rule of Gatehouse §8.3 -->
  - IF the macOS keychain refuses the proxy a key it holds for the proxy THEN THE SYSTEM SHALL refuse to start and name `bep --replace-key` with the role of each refused key.
    tier:   T0
    verify: cargo nextest run -p bep refused_key_names_the_replacement_command
    <!-- unwanted; the keychain admits a key to the program that generated it, so a rebuilt proxy is a different program and is refused its predecessor's keys; the replacement is this requirement's operator command, and it runs without the files a serving proxy reads, since the case it exists for is a proxy that will not start; a Linux key store's refusals are BEP-089's: a locked or unreachable Secret Service keeps its keys and names no replacement, and a TPM that cannot load a key names it -->

- **BEP-061** WHEN the signing CA rotates under an unchanged root THE SYSTEM SHALL keep every running box's trust anchor valid with no change inside the box.
  tier:     T0
  verify:   cargo nextest run -p bep signing_ca_rotation_invisible_to_boxes

- **BEP-088** WHEN the proxy generates a key on a Linux host THE SYSTEM SHALL generate it in the host's TPM 2.0 where the TPM creates and loads the key, otherwise in Secret Service where the session has one, and otherwise in the encrypted file store of BEP-091.
  tier:     T0
  verify:   cargo nextest run -p bep linux_key_store_is_the_tpm_where_usable_else_secret_service
  <!-- Gatehouse §6.10 hardware-backed custody is a SHOULD "where the host offers it", and names TPM 2.0 for Linux; the fallback is the owner's decision of 2026-11-12, after the experiment on #2436; the store is chosen by trying it at generation, not by finding a device: a TPM that is present but refuses to create a key, because an owner authorization is set or it is in lockout, is not usable; the choice is made at generation only, never at a later start (BEP-089); a session has no Secret Service when no session bus answers, when the bus has no Secret Service, and when Secret Service has no default collection to take a new item; a headless host with no TPM is such a session, and it starts -->
  - WHERE the proxy generates a key in a TPM THE SYSTEM SHALL make the key fixed to that TPM, exempt from dictionary-attack lockout, and usable only by the proxy's user, through an authorization value of at least 128 bits from the OS CSPRNG that the proxy reads from a file only its user can read.
    tier:   T0
    verify: cargo nextest run -p bep --run-ignored ignored-only a_tpm_key_is_fixed_exempt_from_lockout_and_needs_its_authorization
    <!-- `fixedTPM|fixedParent` and `noDA`; a host that loses power can put the TPM into dictionary-attack lockout, and in the experiment a key without `noDA` was unusable for the TPM's 1000-second recovery time; without its own authorization value, any member of the `tss` group can load and use the key; the test lives in a `crates/bep/tests/*_tpm_integration.rs` binary, ignored unless a TPM is named, and runs against `swtpm` in the Linux native lane and in a local VM; ECDH needs the TPM's own interface, because `tpm2-pkcs11` has no ECDH mechanism -->
  - WHERE the TPM does not generate the key and the proxy's session has no Secret Service THE SYSTEM SHALL generate the key as a software key in the encrypted file store.
    tier:   T0
    verify: cargo nextest run -p bep a_host_with_no_tpm_and_no_secret_service_uses_the_encrypted_file_store
    <!-- a headless host with no TPM is this case, because Secret Service needs an unlocked desktop session; `bep_on_a_host_with_no_tpm_and_no_secret_service_keeps_its_keys_in_the_file_store` starts the `bep` binary twice on such a host and checks that both starts publish the same keys; no setting chooses the file store -->
  - IF the TPM cannot generate the key and Secret Service is locked THEN THE SYSTEM SHALL refuse to start, report that Secret Service is locked, and not generate the key in the encrypted file store.
    tier:   T0
    verify: cargo nextest run -p bep no_tpm_and_no_secret_service_refuses_start
    <!-- unwanted; a locked keyring is there and can hold the keys, so the session is not one with no Secret Service; the same holds for a Secret Service that does not answer in time (BEP-089) -->
  - IF the TPM cannot generate the key, the proxy's session has no Secret Service, and the encrypted file store does not take the key THEN THE SYSTEM SHALL refuse to start and report what the file store reported.
    tier:   T0
    verify: cargo nextest run -p bep a_file_store_that_does_not_take_a_key_refuses_start
    <!-- unwanted; the file store refuses a directory or a file that another user owns or that group or others can reach, a TPM that is there and does not unseal its key, and item files with no key (BEP-091); this replaces the refusal of a host with no usable TPM and no unlocked Secret Service keyring -->

- **BEP-089** WHILE the proxy holds a key in a key store THE SYSTEM SHALL load that key from the same store at each start, and never generate it in another store.
  tier:     T0
  verify:   cargo nextest run -p bep a_held_key_is_never_moved_to_another_store
  <!-- a key generated in another store is a replacement (BEP-060), and replacement is an operator command; so a TPM that becomes usable later does not take over a Secret Service key, and a TPM that stops working does not cause a fallback; `bep --replace-key <role>` generates in whichever store BEP-088 chooses at that time; the encrypted file store is a key store here, so a Secret Service that the session gains later does not take over a key in the file store -->
  - IF a proxy key is in Secret Service and the keyring that holds it is locked THEN THE SYSTEM SHALL refuse to start and report that the login keyring must be unlocked.
    tier:   T0
    verify: cargo nextest run -p bep a_locked_secret_service_refuses_start
    <!-- unwanted; the remedy is not `bep --replace-key`, because the keys still exist; no command unlocks the keyring for every desktop, so the message states the situation -->
  - IF a proxy key is in Secret Service and Secret Service cannot be reached THEN THE SYSTEM SHALL refuse to start, report that Secret Service cannot be reached from this session, and report that the proxy starts from the desktop session that holds the login keyring.
    tier:   T0
    verify: cargo nextest run -p bep an_unreachable_secret_service_refuses_start
    <!-- unwanted; distinct from a locked keyring, because unlocking does not help when no session bus or keyring daemon runs, as in a plain SSH session; the keys still exist, so the remedy is where the proxy starts, never `bep --replace-key` -->
  - IF the published identity names a key, the proxy's session has no Secret Service, and neither the TPM nor the encrypted file store holds that key THEN THE SYSTEM SHALL refuse to start, report that Secret Service cannot be reached, not generate the key, and not name `bep --replace-key`.
    tier:   T0
    verify: cargo nextest run -p bep a_published_key_in_no_store_in_reach_is_kept_for_the_keyring_out_of_reach
    <!-- unwanted; a session bus that does not answer does not prove that the host has no keyring: the same user can have a desktop session whose keyring holds the keys, and reach the host over SSH; so the file store takes a proxy key only for a role that the published identity does not name; a host whose keyring holds keys that no identity file names starts as a new host in such a session, as BEP-060 records for a lost identity file; `bep_with_a_published_key_that_no_store_in_reach_holds_keeps_it` proves this with the `bep` binary -->
  - IF Secret Service does not answer a lookup of a proxy key in time THEN THE SYSTEM SHALL refuse to start, report that Secret Service did not answer, and not name `bep --replace-key`.
    tier:   T0
    verify: cargo nextest run -p bep a_secret_service_that_does_not_answer_refuses_start
    <!-- unwanted; no lookup shows an unlock prompt, so a lookup with no answer is a stuck provider and not a locked keyring; the provider is there and can hold the keys, so the host is not the headless one that BEP-088 starts on its TPM, and the start generates no key in another store -->
  - IF a proxy key is in a TPM and the TPM cannot be reached, or answers that it cannot load an object now, THEN THE SYSTEM SHALL refuse to start, report that the TPM cannot load the key of that role now, and not name `bep --replace-key`.
    tier:   T0
    verify: cargo nextest run -p bep an_unreachable_tpm_refuses_start_and_keeps_the_key
    <!-- unwanted; a TPM that is disabled in firmware, not yet ready, or whose device the proxy's user cannot open, and a TPM that answers a load with a response the TCG library defines as temporary, such as `TPM_RC_OBJECT_MEMORY` or `TPM_RC_RETRY`, can load the key later, so replacing it would throw away a key that still works; the proxy never generates the key again by itself and never falls back to Secret Service -->
  - IF a proxy key is in a TPM and its key file or its authorization file exists and the proxy's user cannot read it THEN THE SYSTEM SHALL refuse to start, report which file the proxy's user cannot read for that role, and not name `bep --replace-key`.
    tier:   T0
    verify: cargo nextest run -p bep an_unreadable_tpm_key_file_refuses_start_and_keeps_the_key
    <!-- unwanted; a file the proxy cannot read because of its mode or owner is intact, and restoring access recovers the key, so replacing it would discard a key that still works -->
  - IF a proxy key is in a TPM and its key file or its authorization file is missing, or the TPM refuses the key file as not its own, THEN THE SYSTEM SHALL refuse to start, report which of the three it is for that role, and name `bep --replace-key <role>` with that role.
    tier:   T0
    verify: cargo nextest run -p bep a_tpm_key_the_tpm_cannot_load_refuses_start
    <!-- unwanted; each is a lost key: a key file that the TPM refuses as not its own (an integrity or hierarchy error) belongs to a cleared TPM or another one, and without its key file or its authorization value no TPM can use the key; replacement is the remedy, as BEP-060's refusal names it; a `noDA` key is not refused by dictionary-attack lockout, so lockout is not this case -->
  - IF the proxy holds a key for one role, no reachable key store holds a key for another role, and a key store is locked or cannot be reached, THEN THE SYSTEM SHALL refuse to start, report which key store it cannot read, and not name `bep --replace-key`.
    tier:   T0
    verify: cargo nextest run -p bep a_missing_role_with_an_unreadable_store_refuses_start_and_keeps_the_key
    <!-- unwanted; the missing key can be in the store the proxy cannot read, so naming replacement could discard it, and generating it elsewhere would make a second key for the role (BEP-089); the locked and unreachable Secret Service refusals above say what the operator does -->
  - IF the proxy holds a key for one role and none of the host's key stores holds a key for another role, with every key store reachable and unlocked, THEN THE SYSTEM SHALL refuse to start, report that no key store holds the key of that role, and name `bep --replace-key <role>` with that role.
    tier:   T0
    verify: cargo nextest run -p bep a_missing_role_key_refuses_start_and_names_replacement
    <!-- unwanted; an unlocked, reachable keyring with no entry for a role, or a TPM key directory with no file for it, while another role's key is held, is a lost key and never a first start, so the proxy never generates it at start (BEP-060); each role is looked up in every store, because BEP-088 can put the roles in different stores; only a host whose stores hold no key for any role, and whose published identity (BEP-072) names no role, is a first start; a host that lost every key and its identity file is indistinguishable from a new host and starts as one, which BEP-060 records; a first start stopped between two generations leaves this state too, and its way forward is the named command: `bep --replace-key <role>` generates the missing role's key alone and keeps the key already made, and no box holds a value sealed to either, because the proxy publishes its identity (BEP-072) only after every key exists -->

- **BEP-090** WHILE the proxy holds a key in Secret Service or in the encrypted file store THE SYSTEM SHALL report on `min auth status` that key's role, the store that holds it, and that it is a software key, which a program running as the operator's user can copy.
  tier:     T0
  verify:   cargo nextest run -p minimal auth_status_reports_software_key_custody
  <!-- the reduced custody is reported where it stays, never before a box shell; the store is per key, because BEP-089 lets one role be replaced into another store; the published material of BEP-072 carries which store holds each key, so the client reads it without opening the store; for a key in the encrypted file store the report also says how that store's key is held, sealed by the TPM or in a file, and it never names Secret Service for a key that is not there -->
  - THE SYSTEM SHALL publish, beside the material of BEP-072, which store holds each of the proxy's keys.
    tier:   T0
    verify: cargo nextest run -p bep the_published_identity_names_each_key_store
    <!-- ubiquitous; the client reads the store without opening it, as BEP-072 requires; macOS publishes the keychain for every key; a key in the encrypted file store publishes which of the two ways holds that store's key -->

- **BEP-015** WHILE a box with steering `proxy_env` holds a sealed GitHub member THE SYSTEM SHALL complete `git clone`, `git push` and `gh api` against a private repository of the signed-in account with no tool configuration in the box beyond what the box carries at creation.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_git_and_gh_against_private_repo
  <!-- a clone's pack fetch is served by `github.com` itself over the smart HTTP protocol, inside the host set; archive downloads redirect to `codeload.github.com`, also inside the host set; release assets redirect to `release-assets.githubusercontent.com`, ordinary egress a box lists in `[network.bep] no_proxy` under `proxy_env` (Gatehouse §6.10: `NO_PROXY` is the compatibility lever) -->
  - WHILE a box holds a sealed GitHub member THE SYSTEM SHALL carry from creation a git credential helper that answers `git credential fill` with the sealed value as the password for each host in the GitHub module's host set, and for no other host.
    tier:   T0
    verify: cargo nextest run -p minimald grant_box_git_credential_helper_answers_for_grant_hosts
    verify: ./scripts/session-e2e.sh bep_git_credential_helper_sends_header
    <!-- Gatehouse §6.4 (line 718): the shipped git-credential-helper; git sends an Authorization header only when a helper answers, and the proxy substitutes the sealed value in the Basic password (BEP-025); the helper logs one line per answer naming the host, never the value -->
  - WHILE a box holds a sealed GitHub member THE SYSTEM SHALL make the shipped git credential helper git's sole credential helper for each host in the GitHub module's host set, so that a `store` or `cache` helper that the box configures does not run for those hosts.
    tier:   T0
    verify: cargo nextest run -p minimald grant_box_git_credential_helper_answers_for_grant_hosts
    <!-- Gatehouse §6.4 (line 718): the helper is the sole helper, with `store` and `cache` disabled; the launch sets the helper's entries at command scope (`GIT_CONFIG_COUNT`), which git reads after `~/.gitconfig` and the repository configuration, as an empty `helper` that clears the list and then the shipped helper; the host set is `bep::module::GITHUB`'s (Gatehouse §6.10 line 851); no git configuration file in the box is changed; the test puts a `store` helper in `~/.gitconfig` and in a repository configuration, and `git credential fill` and `git credential approve` for each grant host write nothing to `~/.git-credentials` -->
  - WHILE a box does not hold a sealed GitHub member, WHEN git asks for a credential for a host in the GitHub module's host set and the credential helpers that the box configures do not give one, THE SYSTEM SHALL leave the credential empty and tell the person, in the error output of git, that the box does not hold a GitHub token, and what gives a new box one.
    tier:   T0
    verify: cargo nextest run -p minimald no_grant_box_git_credential_helper_prints_the_hint
    <!-- printed text; the condition is a failed GitHub access, which shows only when git needs a credential: a public clone prints nothing. The launch appends a hint helper after every helper the box configures and clears none, so a helper of the box's own that answers keeps the hint from printing. The message names `min auth login` and `network.uses`, the two acts that give a new box the grant (BEP-102 to BEP-104). A restart does not add a grant, so the message speaks of a new box. The exact text is pinned in the test -->

- **BEP-016** WHERE a box spec declares a credentialed upstream and no `steering` THE SYSTEM SHALL resolve `steering` to `dns`.
  tier:     T0
  verify:   cargo nextest run -p boxes steering_defaults_to_dns

- **BEP-017** WHILE the host has no box-zone resolver, IF a box spec's resolved steering is `dns` or `both` and it declares a credentialed upstream THEN THE SYSTEM SHALL refuse expansion with exit 3 naming the missing resolver.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_dns_steering_without_resolver_is_exit_3
  property: for every box spec declaring a credentialed upstream, on a host with no box-zone resolver, expansion refuses iff the resolved steering is `dns` or `both`

- **BEP-018** WHILE a box's resolved `quic443` stance is blocked, IF the box sends UDP to port 443 THEN THE SYSTEM SHALL reject the datagram with ICMP port unreachable.
  tier:     T0
  verify:   cargo nextest run -p minimald quic443_blocked_rejects_udp_443
  <!-- networking design §5.3 (v0.9): an active reject, never a silent drop, so a client falls back to TCP at once (§5.7's determinism rule); the stance governs the resolver-bypass path -->
  - THE SYSTEM SHALL resolve `quic443 = "auto"` to blocked exactly when the box declares a credentialed upstream and its resolved steering is `dns` or `both`, and to allowed otherwise.
    tier:   T1
    verify: cargo nextest run -p boxes prop_quic443_auto_resolves_on_grants_and_steering
    property: for every `quic443` value, credentialed-upstream set and steering mode, the resolved stance is blocked iff the value is `block`, or the value is `auto`, the set is non-empty and the steering is `dns` or `both`
    <!-- ubiquitous; Gatehouse §6.3.2/§6.11 (v1.25): under `proxy_env` or `off` nothing is steered at a TCP-only listener, so the block bought neither interception coverage nor fallback determinism -->
  - IF a box sends UDP to port 443 toward the steered proxy address THEN THE SYSTEM SHALL reject it with ICMP port unreachable, whatever the box's stance.
    tier:   T0
    verify: cargo nextest run -p minimald udp_443_to_steered_proxy_rejected_in_every_stance
    <!-- unwanted; networking §5.3 (v0.9): the proxy has no QUIC listener, and `allow` re-opens resolver-bypass QUIC only -->
  - WHERE boxes share the `host_ip` cohort address THE SYSTEM SHALL block UDP to port 443 for the cohort when any resident member's resolved stance is blocked.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_cohort_quic_stance_most_restrictive_wins
    <!-- networking §5.3 (v0.9): most-restrictive-wins on the shared address, a grant-holding member costing its cohort HTTP/3; `own_ip` stances hold per box -->

- **BEP-078** WHERE a box's steering is `dns` or `both`, WHEN the box asks for an AAAA, HTTPS (type 65) or SVCB (type 64) record of a steered name THE SYSTEM SHALL answer NODATA.
  tier:     T0
  verify:   cargo nextest run -p minimald steered_name_aaaa_https_svcb_are_nodata
  <!-- networking §5.3 and §5.7 (v0.9): an HTTPS record would advertise `alpn="h3"` and endpoint hints for a name whose only reachable endpoint is the TCP-only proxy; with BEP-076's `Alt-Svc` strip it keeps clients from caching "this name speaks h3" -->

- **BEP-062** WHILE the proxy's listener is not live, WHEN a box with `dns` or `both` steering resolves a credentialed hostname THE SYSTEM SHALL answer SERVFAIL.
  tier:     T0
  verify:   cargo nextest run -p minimald steered_name_servfail_while_proxy_down
  <!-- fail closed: a steered name never falls back to real DNS, so the egress re-check and the audit record are never skipped; under `proxy_env` a dead listener reaches nothing already -->

- **BEP-080** WHERE a box's steering is `dns` or `both`, WHEN the box opens a TLS connection to the proxy's address on TCP port 443 without a CONNECT request THE SYSTEM SHALL route it by its SNI to the termination, substitution and egress re-check that a CONNECT to that authority receives.
  tier:     T0
  verify:   cargo nextest run -p bep direct_tls_on_443_routes_by_sni
  <!-- gominimal/minimal#2805: under `dns` steering the box resolver answers a credentialed name with the proxy's address and sets no `HTTPS_PROXY` (BEP-012), so the client opens TCP 443 to that address and sends a ClientHello, never a CONNECT; networking §5.4: `dns` is the mode in which tools work unmodified -->
  - IF a TLS connection on port 443 carries no SNI, or its SNI names an authority outside the union of the configured modules' host sets and the registered store authorities, THEN THE SYSTEM SHALL refuse it and record an audit event marked `off_module`.
    tier:   T0
    verify: cargo nextest run -p bep direct_tls_without_admitted_sni_is_refused_off_module
    <!-- unwanted; the BEP-029 refusal applied to the path with no CONNECT line: the SNI is the only authority the connection names -->
  - WHILE a box declares a credentialed upstream THE SYSTEM SHALL admit its TCP connections to the proxy's address on port 443 and on the listener's port, and on no other port or protocol.
    tier:   T0
    verify: cargo nextest run -p netcore the_proxy_admits_only_a_laned_row_on_tcp_at_its_two_ports
    <!-- NET-134 widened by one (address, port, protocol) triple; UDP 443 toward the steered address stays rejected (BEP-018) -->

- **BEP-081** WHERE the host runs its boxes in a VM THE SYSTEM SHALL admit `dns` and `both` steering for `own_ip` and `host_ip` boxes.
  tier:     T0
  verify:   cargo nextest run -p minimal vm_host_admits_dns_and_both_for_own_ip_and_host_ip
  <!-- the box-zone resolver fact of BEP-017 for a VM host, both modes; an `own_ip` box is steered at the switch's DNS gate and a `host_ip` box through its own resolver (BEP-086); this retires the interim refusal of `dns` that waited on gominimal/minimal#2805; a host with no VM keeps BEP-017's refusal, and a SharedLinux host has no proxy (Non-goals) -->

The `host_ip` lane on a VM host

- **BEP-082** WHERE the host runs its boxes in a VM, WHEN a `host_ip` box that declares a credentialed upstream is created THE SYSTEM SHALL mint its box id on the host side, unique to that creation, before the creation request is sent.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_ip_box_registration_mints_a_creation_unique_id
  <!-- Gatehouse §6.10 v1.24 Attribution: the host-side creator mints the id, unique per creation; the sealed values ride the creation request, so the id exists before it; the registration allocates no switch address for a `host_ip` box -->
  - IF a `host_ip` box on a VM host declares a credentialed upstream, THEN THE SYSTEM SHALL NOT refuse its creation for the proxy's absence while the proxy serves the host.
    tier:   T0
    verify: cargo nextest run -p minimal host_ip_grant_box_on_vm_host_is_not_refused_as_unserved
    <!-- unwanted; before this requirement a `host_ip` box got no box id and its creation was refused as though no proxy served the host -->

- **BEP-083** WHILE a resident `host_ip` box of a VM host declares a credentialed upstream THE SYSTEM SHALL admit connections from the `host_ip` cohort address to the proxy's listener and to the proxy's address on TCP port 443.
  tier:     T0
  verify:   cargo nextest run -p minvmd host_ip_cohort_reaches_proxy_while_a_member_declares_a_lane
  <!-- NET-134 applied to the cohort: networking §4.3 rule 2 makes the shared address's reach the union of its resident members' rules, and the residual is T28; port 443 is BEP-080's direct TLS path, which `dns` steering (BEP-086) sends a `host_ip` box's lookups to -->
  - WHILE no resident `host_ip` box of a VM host declares a credentialed upstream THE SYSTEM SHALL drop connections from the `host_ip` cohort address to the proxy's address.
    tier:   T0
    verify: cargo nextest run -p minvmd host_ip_cohort_proxy_lane_dropped_without_a_declaring_member
  - WHILE a resident `host_ip` box of a VM host declares no credentialed upstream THE SYSTEM SHALL refuse, inside the VM, a connection from that box to the proxy's listener and to the proxy's address on TCP port 443.
    tier:   T0
    verify: cargo nextest run -p minimald --run-ignored ignored-only only_the_declaring_cohort_member_reaches_the_proxy_address
    <!-- networking §7.1 and §4.3 rule 2: the host gate sees one cohort mark for every member, so only the in-VM classifier, which reads the sender's cgroup, can tell a member with no lane from one with a lane -->

- **BEP-084** WHEN the proxy accepts a connection from the `host_ip` cohort address THE SYSTEM SHALL mark its delivery cohort-attributed, with no box id in it.
  tier:     T0
  verify:   cargo nextest run -p switch cohort_delivery_names_no_box
  <!-- a shared address names no single box; a delivery that stamped one member's id would give the egress re-check and the audit record the wrong subject -->
  - WHERE a request is cohort-attributed, WHEN it carries a sealed value that names a live `host_ip` box of this host THE SYSTEM SHALL re-check the request against that box's egress and record that box as the audit subject.
    tier:   T0
    verify: cargo nextest run -p bep cohort_redemption_uses_named_box_egress_and_subject
    <!-- Gatehouse §6.10 redemption step 2: host-ip attribution is to the cohort and the value's `sub` must be a live `host_ip` box of the node; step 3: the egress declaration checked is that box's, the only box the request identifies -->
  - IF a cohort-attributed request carries a sealed value that names a box that is not a live `host_ip` box of this host THEN THE SYSTEM SHALL refuse the request and record an audit event marked `cohort_misattributed`.
    tier:   T0
    verify: cargo nextest run -p bep cohort_value_naming_no_live_host_ip_box_is_refused
    <!-- unwanted; a cohort delivery names no box, so the value's `sub` is the only box the request carries: a value naming an `own_ip` box, a box that ended, or a box of another host is refused here as BEP-020 refuses it on a box-attributed connection -->

- **BEP-085** THE SYSTEM SHALL treat a credentialed upstream as in effect for an `own_ip` box and for a `host_ip` box on a VM host, and as not in effect for a `none` box and for a `host_ip` box on a host with no VM.
  tier:     T0
  verify:   cargo nextest run -p boxes credentialed_upstream_in_effect_by_mode_and_host
  verify:   cargo nextest run -p minimal detail_pane_shows_a_host_ip_lane_in_effect_on_a_vm_host
  <!-- ubiquitous; the one decision that BEP-012's proxy variables, the `min box show <box> --network` row, the `min dash` detail pane and the `--credentialed-upstream` help text read -->

- **BEP-086** WHERE a `host_ip` box on a VM host declares a credentialed upstream and its steering is `dns` or `both` THE SYSTEM SHALL answer that box's lookups of its steered names with the proxy's address.
  tier:     T0
  verify:   cargo nextest run -p minimald host_ip_grant_box_steered_names_resolve_to_proxy
  <!-- per box, never per namespace: on a VM host a `host_ip` box resolves through the node's DNS layer (NET-003's VM-backed sub-requirement, which forwards under NET-066), and the box's resolver configuration is its own, so a steering answer goes to this box alone; BEP-078 and BEP-062 hold for these answers as for an `own_ip` box's -->
  - IF a process in the shared namespace that is not a `host_ip` box with `dns` or `both` steering and a credentialed upstream looks up a steered name, THEN THE SYSTEM SHALL answer it from real DNS.
    tier:   T0
    verify: cargo nextest run -p minimald host_ip_lookup_outside_a_steered_box_resolves_real
    <!-- unwanted; Gatehouse §6.10 injects the interception CA only into a box whose own spec declares credentialed upstreams, so a lookup steered for any other process would end in a TLS failure, and would show the proxy traffic its spec did not declare (networking §5.4) -->

- **BEP-087** WHILE a `host_ip` box on a VM host holds a sealed GitHub member under its default steering THE SYSTEM SHALL complete `git clone`, `git push` and `gh api` against a private repository of the signed-in account with no proxy variables in the box.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_host_ip_git_and_gh_under_dns_steering
  <!-- architecture D6, Interaction with Network Modes: `host_ip` works, at the tier its chooser accepted; the default steering is `dns` in every mode (networking §5.4, BEP-016) -->
  - WHILE a `host_ip` box on a VM host holds a sealed GitHub member under `proxy_env` steering THE SYSTEM SHALL complete `git clone`, `git push` and `gh api` against a private repository of the signed-in account.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_host_ip_git_and_gh_under_proxy_env
    <!-- state-driven; BEP-015's case for a `host_ip` box: the proxy variables (BEP-012, BEP-085) carry the flows instead of the steering answers -->

HTTP versions and framing

- **BEP-073** WHEN the proxy terminates a box's TLS THE SYSTEM SHALL offer `http/1.1` alone in ALPN and carry the request to the upstream over HTTP/1.1.
  tier:     T0
  verify:   cargo nextest run -p bep proxy_offers_http11_only_on_both_legs
  <!-- networking §5.7 (v0.9): h2 header insertion is full termination, since HPACK's dynamic table is connection-scoped; clients offering `h2, http/1.1` downgrade silently; a client requiring h2 in ALPN, gRPC libraries among them, gets a handshake refusal, the recorded v1 limit (Non-goals) -->

- **BEP-074** IF a request on a terminated flow opens with the HTTP/2 prior-knowledge preface THEN THE SYSTEM SHALL close the connection.
  tier:     T0
  verify:   cargo nextest run -p bep h2_prior_knowledge_preface_is_closed
  - IF a request carries `Upgrade: h2c` THEN THE SYSTEM SHALL remove it, its `Connection` token and `HTTP2-Settings`, and handle the request as HTTP/1.1.
    tier:   T0
    verify: cargo nextest run -p bep h2c_upgrade_is_stripped
    <!-- networking §5.7: the same rule as the `:7654` proxy's (NET-135) -->

- **BEP-075** WHERE a box's steering is `proxy_env` or its `[network.bep] proxy_env` is true, THE SYSTEM SHALL accept CONNECT and absolute-form plain HTTP requests over HTTP/1.1 only, and refuse Extended CONNECT and `connect-udp` in either form.
  tier:     T0
  verify:   cargo nextest run -p bep connect_and_absolute_form_accepted_over_http11_only
  <!-- networking §5.7's `proxy_env` row: h3 through an HTTP proxy exists only as MASQUE, absent in v1; an accepted tunnel's inner TLS is terminated under BEP-073; either form naming a target outside the module host sets is refused `off_module` (BEP-029), and an absolute-form request to a credentialed host is refused `upstream_not_tls` (BEP-055) -->

- **BEP-076** WHEN the proxy relays an upstream response THE SYSTEM SHALL remove every `Alt-Svc` header from it.
  tier:     T0
  verify:   cargo nextest run -p bep alt_svc_is_stripped_from_responses
  <!-- networking §5.7 h3 discovery suppression, the response-side half of BEP-078 -->

- **BEP-077** WHEN the proxy forwards a request THE SYSTEM SHALL forward a canonical re-serialization of the parsed request and never the box's head bytes.
  tier:     T1
  verify:   cargo nextest run -p bep prop_forwarded_head_is_canonical
  property: for every request head the parser accepts, the forwarded head is the canonical serialization of the parsed request, and parsing it again yields the same request
  <!-- networking §5.7 framing discipline (normative): without it a box authoring ambiguous framing desyncs the proxy's parser from the upstream's, and bytes audited as body arrive upstream as a request the audit never saw and the authority pinning never checked -->
  - IF a request carries `Content-Length` together with `Transfer-Encoding`, duplicate or conflicting `Content-Length` values, an obsolete line fold, or a transfer coding other than a final `chunked` THEN THE SYSTEM SHALL close the connection and record an audit event marked `framing_ambiguous`.
    tier:   T1
    verify: cargo nextest run -p bep prop_ambiguous_framing_is_refused
    property: for every request head, the proxy forwards it only when its framing is unambiguous under the rules listed, and refuses and audits it otherwise
  - THE SYSTEM SHALL carry each box's requests on upstream connections no other box's requests use.
    tier:   T0
    verify: cargo nextest run -p bep upstream_connections_never_shared_across_boxes
    <!-- ubiquitous; networking §5.7 -->

Redemption

- **BEP-019** IF a request carries a sealed value that does not decrypt under this host's proxy key THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_off_host_sealed_value_is_refused
  property: for every sealed value and every host key, redemption admits only when the value decrypts under that host's key; a value sealed to any other key is refused
  harness:  kani_redeem_refuses_undecryptable, exhaustive to host sets of at most 4 authorities and 2 members with authorities interned as u8 ids; requires the redemption decision to be a pure function over owned values, separate from the TLS and socket shell

- **BEP-020** IF a request's connection source address resolves to no live box, or to an `own_ip` box other than the one the sealed value names THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_cross_box_sealed_value_is_refused
  property: for every attribution result and every sealed value, redemption admits only when the attribution names a live box equal to the value's box (own_ip) or a live `host_ip` box of this host (host_ip)
  harness:  kani_redeem_refuses_misattributed, same bound and purity constraint as BEP-019

- **BEP-021** IF the connection authority of a request carrying a sealed value is outside the value's bound host set or outside the module's current host set THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_authority_outside_bound_or_current_set_is_refused
  property: for every bound set, every current set and every authority, redemption admits only when the authority is a member of both sets
  harness:  kani_redeem_requires_authority_in_both_sets, same bound and purity constraint as BEP-019

- **BEP-022** IF a request at the proxy, with or without a sealed value, targets an authority the sending box's declared egress does not admit THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_undeclared_egress_authority_is_refused
  property: for every egress declaration and every authority, the proxy admits only when the declaration admits the authority, whether or not the request carries a sealed value
  harness:  kani_redeem_requires_egress_admission, same bound and purity constraint as BEP-019
  - WHEN a `host_ip` box that declares a GitHub grant and has no `egress` section registers with the proxy THE SYSTEM SHALL register the module's host set as its declared egress.
    tier:   T0
    verify: cargo nextest run -p minimal host_ip_grant_box_with_no_egress_section_registers_the_github_hosts
    <!-- the box lists no names, so an empty registration would refuse the hosts BEP-008 lets it reach -->
  - WHEN a `host_ip` box that declares a store reference matched by a `[secret-store-rules]` rule and has no `egress` section registers with the proxy THE SYSTEM SHALL register each of the rule's authorities, with its port, as part of its declared egress.
    tier:   T0
    verify: cargo nextest run -p minimal host_ip_store_box_with_no_egress_section_registers_the_rule_upstream
    <!-- the box lists no names, so an empty registration would refuse the upstream BEP-036 lets it reach -->

- **BEP-023** IF a request's `Host` header, or the authority of an absolute-form request target, differs from the connection authority it arrived on THEN THE SYSTEM SHALL refuse the request before substitution.
  tier:     T2
  verify:   cargo nextest run -p bep prop_host_header_mismatch_is_refused
  property: for every connection authority, every `Host` value and every request-target authority (the connection authority itself for an origin-form request), substitution happens only when all three are equal
  harness:  kani_redeem_pins_request_authority, same bound and purity constraint as BEP-019

- **BEP-024** IF a sealed value's expiry has passed, or a revocation in force covers it (BEP-071) THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_expired_or_revoked_value_is_refused
  property: for every sealed value, every clock reading and every revocation set, redemption admits only when the clock is before the value's expiry and no revocation in the set covers the value
  harness:  kani_redeem_refuses_expired_or_revoked, same bound and purity constraint as BEP-019

- **BEP-058** IF a sealed member carries no `mode` or no `breadth`, or a `breadth` the proxy does not recognise THEN THE SYSTEM SHALL refuse the request.
  tier:     T2
  verify:   cargo nextest run -p bep prop_member_without_bounds_is_refused
  property: for every sealed member, redemption admits only when the member carries a `mode` and a recognised `breadth`
  harness:  kani_redeem_refuses_unbounded_member, same bound and purity constraint as BEP-019
  <!-- Gatehouse §6.4 makes `breadth` required and fail-closed; the local envelope is the same by ruling -->

- **BEP-110** WHEN a request redeeming a `narrow` sign-in reference passes every redemption check THE SYSTEM SHALL substitute a token that GitHub's scoped-token endpoint narrowed from the sign-in's token to the owner, repositories and permissions the reference's verified handle names, and never the sign-in's own token.
  tier:     T0
  verify:   cargo nextest run -p bep a_narrow_member_carries_the_narrowed_token
  <!-- event-driven; Gatehouse §6.4 two-step mint, refresh then scope, run at the proxy because the proxy is the token's sole consumer (BEP-069); the request is `POST /applications/{client_id}/token/scoped` under HTTP Basic with the embedded client secret, and always asks for `metadata` read, which GitHub gives every token; the proxy keeps the narrowed token by reference and narrowing until 5 minutes before the `expires_at` GitHub gives, or 10 minutes when GitHub gives none, and drops a reference's narrowed tokens when its sign-in renews: a request gets only a token narrowed from the sign-in token it holds, and a token narrowed while the sign-in renewed is not kept -->
- **BEP-111** IF GitHub gives no narrowed token for a `narrow` sign-in reference, or grants it for another owner, with permissions other than the ones asked for, or with a repository selection other than `selected`, or the proxy has no client secret THEN THE SYSTEM SHALL refuse the request with `github_narrowing_failed` and substitute nothing.
  tier:     T0
  verify:   cargo nextest run -p bep a_failed_narrowing_refuses_the_request
  <!-- unwanted; Gatehouse §6.4 requires the granted sets to equal the request's and the mint to fail on mismatch, with no silent narrowing or widening; GitHub's answer names the owner's account, the granted permissions and the selection but no repository list, so the repositories are not compared; `a_scoped_reply_is_taken_only_with_exactly_the_permissions_asked` and `narrowing_needs_the_client_secret` pin the endpoint side; after GitHub gives no narrowed token the proxy refuses the reference's requests for that narrowing for 60 seconds without asking GitHub again, unless the sign-in has renewed since, and one request at a time asks GitHub for a narrowing while the others wait for its answer; a renewal that ran before the refusal keeps its own audit record (BEP-069) -->
- **BEP-112** IF a sign-in reference's breadth is `narrow` and its verified handle names no narrowing, or its breadth is `full` and its verified handle names one THEN THE SYSTEM SHALL refuse the request with `github_breadth_mismatch`.
  tier:     T0
  verify:   cargo nextest run -p bep a_breadth_that_disagrees_with_its_handle_is_refused
  <!-- unwanted; the breadth is in the sealed plaintext, which any holder of the public key can write, and the narrowing is in the signed handle, so the two must agree before either is read -->
- **BEP-113** WHEN `min` mints the sign-in references of a creation THE SYSTEM SHALL read each GitHub grant and its narrowing from the spec on the create request.
  tier:     T0
  verify:   cargo nextest run -p minimal a_github_reach_that_changes_before_the_stamp_refuses_the_create
  <!-- event-driven; the daemon stores the spec on the request, so the token reaches what `min box spec` shows for the box. `min box start` and the dashboard create read it through one function -->
  - IF the spec on the create request gives a GitHub grant that the checks did not read, lacks one that they read, or gives one another narrowing THEN THE SYSTEM SHALL refuse the creation with exit 3 before it registers the box or mints anything.
    tier:   T0
    verify: cargo nextest run -p minimal a_github_reach_that_changes_before_the_stamp_refuses_the_create
    <!-- unwanted; the checks and the credential approval (BEP-108) read `minimal.toml` before the spec is built from a later read. A token minted from either read alone would differ from the approved reach or from the stored one. The refusal says that `minimal.toml` changed while the box was being created, names the secret, and says to create the box again. The same gap for store references and for the other reads of the activation is open -->

- **BEP-025** WHEN a request carrying a sealed value passes every redemption check THE SYSTEM SHALL replace the sealed value with the member's credential and forward the request to the connection authority.
  tier:     T2
  verify:   cargo nextest run -p bep prop_admit_iff_every_check_passes
  property: for every redemption input, the decision is Admit exactly when every check of BEP-019 to BEP-024, BEP-031, BEP-058 and BEP-064 passes, and Refuse naming the first failing check otherwise
  harness:  kani_redeem_admits_iff_all_checks_pass, same bound and purity constraint as BEP-019

- **BEP-055** WHEN the proxy opens the upstream connection for a flow it terminated THE SYSTEM SHALL validate the upstream certificate chain and hostname against the host's trust store, never against the interception root, before forwarding any request on it or substituting any credential.
  tier:     T1
  verify:   cargo nextest run -p bep prop_upstream_tls_validated_before_substitution
  property: for every upstream chain and every connection authority, a request is forwarded on a terminated flow, and a credential substituted, only when the chain validates against the host trust store for that authority; a chain rooted in the interception root, an expired chain, or a hostname mismatch is refused before any forwarding
  <!-- a resolver or route compromise at an allowed name otherwise receives the real credential, the theft the sealing exists to end; BEP-030's passthrough rides the same leg, so a box's own credential is validated no less than a direct connection would be -->
  - IF upstream validation fails THEN THE SYSTEM SHALL refuse the request and record an audit event marked `upstream_tls_invalid`.
    tier:   T0
    verify: cargo nextest run -p bep upstream_tls_failure_is_refused_and_audited
  - IF a request to a credentialed host, sealed or not, would ride an upstream leg that is not TLS THEN THE SYSTEM SHALL refuse the request and record an audit event marked `upstream_not_tls`.
    tier:   T0
    verify: cargo nextest run -p bep plaintext_request_to_credentialed_host_is_refused
    <!-- unwanted; an absolute-form `http://` request under `proxy_env` reaches the proxy inside the CONNECT-port connection, where BEP-031's port discipline does not see it; the v1 authorities carry the default port 443 (Gatehouse §6.10 Module host sets), so no plaintext authority exists in the set and there is no chain for the parent requirement to validate -->

- **BEP-026** IF a connection arrives that is not a box attachment on this host THEN THE SYSTEM SHALL refuse it at the listener, sealed value or not.
  tier:     T0
  verify:   cargo nextest run -p bep host_shell_connection_is_refused
  <!-- Gatehouse §6.10: a connection attempt outside any node association is refused at the listener; the proxy is a credential proxy for boxes, never a general egress proxy for the host -->

- **BEP-027** THE SYSTEM SHALL seal values in a form that `api.github.com` rejects as a credential when presented directly.
  tier:     T0
  verify:   cargo nextest run -p bep --run-ignored ignored-only sealed_value_rejected_by_github

- **BEP-028** WHERE the sending box is `host_ip`, WHEN a request carrying a sealed value that names a live `host_ip` box of this host passes the remaining checks THE SYSTEM SHALL admit it and mark its audit record `cohort_attributed`.
  tier:     T0
  verify:   cargo nextest run -p bep host_ip_redemption_is_cohort_attributed

- **BEP-029** IF a CONNECT or an absolute-form request names an authority outside the union of the configured modules' host sets and the registered store authorities THEN THE SYSTEM SHALL refuse it and record an audit event marked `off_module`.
  tier:     T0
  verify:   cargo nextest run -p bep request_outside_modules_is_refused_off_module
  <!-- both request forms: `HTTP_PROXY` (BEP-012) makes a plain `http://` fetch arrive absolute-form, not as CONNECT; a credential proxy, never a general egress proxy -->

- **BEP-030** WHEN a request to a credentialed host carries no sealed value and its authority is admitted by the box's egress THE SYSTEM SHALL forward it unmodified and record an audit event, marked `foreign_credential` when the request carries a credential of its own.
  tier:     T0
  verify:   cargo nextest run -p bep unsealed_request_passes_through_and_is_audited

- **BEP-031** IF a connection arrives for a credentialed hostname on a port outside the module's declared authorities THEN THE SYSTEM SHALL refuse the connection.
  tier:     T2
  verify:   cargo nextest run -p bep prop_off_port_connection_is_refused
  property: for every credentialed hostname, every port and every module authority set, the connection is admitted only when `host:port` is a declared authority
  harness:  kani_redeem_enforces_port_discipline, same bound and purity constraint as BEP-019

Store references

- **BEP-032** WHERE a box declares a `source = "store"` reference matched by a `[secret-store-rules]` rule, WHEN a request from that box to an authority the rule registers passes BEP-019, BEP-020, BEP-022 to BEP-024 and BEP-064 THE SYSTEM SHALL inject the referenced Keychain value in the rule's injection form.
  tier:     T0
  verify:   cargo nextest run -p bep store_reference_injects_in_registered_form
  <!-- the store handle (BEP-063) is the member inside the same sealed envelope, so BEP-019 and BEP-020 apply unchanged; BEP-064's handle checks stand where BEP-021, BEP-031 and BEP-058 read a module host set, mode and breadth, with the handle's `authorities` as the bound set; one decision function over both member kinds (BEP-025) -->

- **BEP-033** WHEN a store reference is redeemed THE SYSTEM SHALL read the value from the Keychain for that request and write it to no file.
  tier:     T0
  verify:   cargo nextest run -p bep store_value_read_per_request_never_written

- **BEP-063** WHEN a store reference is minted for a box THE SYSTEM SHALL issue a handle of JWS `typ` `gatehouse-store-handle+jws`, signed under the client's local key, carrying the box id (`sub`), the host (`node_id`), the store, the identifier, the registered authorities (`authorities`), the injection form, the issue time (`iat`), a unique handle id (`jti`) and an expiry equal to the root CA's remaining validity at the mint, and register that key with the proxy over the proxy's control socket before the handle is delivered.
  tier:     T0
  verify:   cargo nextest run -p minimal store_handle_signed_and_key_registered
  <!-- Gatehouse §6.10 store members, un-enrolled: the client signs handles in the store-handle wire format under its local key, and an un-enrolled handle's expiry is the credentialed-lane ceiling (v1.23), the same as a sign-in reference's (BEP-005): the value is resolved per request, item deletion revokes it at once, and revoking the signing key by its `kid` ends every handle signed under it, so a shorter clock would only end a running box's references with no re-mint path to renew them; the control socket is the local UDS of §6.2's same-machine trust, distinct from the redemption listener BEP-026 closes to non-box connections -->
  - WHEN the proxy restarts THE SYSTEM SHALL verify store handles under every client key registered before the restart.
    tier:   T0
    verify: cargo nextest run -p bep client_key_registrations_survive_restart
    <!-- event-driven; a registration held only by the running process would refuse every running box's store references after a restart, until the next mint registered the key again -->
  - IF the host keychain refuses the running client its handle-signing key THEN THE SYSTEM SHALL replace the key and register the replacement before minting.
    tier:   T0
    verify: cargo nextest run -p minimal a_refused_client_key_is_replaced_and_registered_before_the_mint
    <!-- unwanted; unlike the proxy's keys (BEP-060), this key signs handles only and every mint registers the key it signs under, so its replacement needs no operator step; the verify line names the client-side test, because `a_client_key_this_program_is_refused_is_replaced` in `bep` proves only that a second registered key goes in beside the first -->
  - WHEN the control socket's owner revokes a registered client key by its `kid` THE SYSTEM SHALL remove the key from the registry and from the kept registrations before the reply, so no store handle signed under it verifies again, after a restart included.
    tier:   T0
    verify: cargo nextest run -p bep a_revoked_client_key_no_longer_verifies_a_store_handle
    <!-- event-driven; `revoke_client_key` on the control socket; the other registered keys stay; `a_key_removal_survives_a_restart` holds the removal across a restart -->
  - WHEN the client replaces a client key that the host keychain refused THE SYSTEM SHALL register the replacement with `register_client_key`, then keep the replacement in the keychain, then revoke with `replace_client_key` every other registered key that no running box uses, and keep each key that a running box uses verifying until the last such box ends.
    tier:   T0
    verify: cargo nextest run -p minimal a_replaced_client_key_keeps_verifying_until_its_boxes_end
    <!-- event-driven; the client cannot read the refused key, so it cannot name its `kid`, and `replace_client_key` revokes every key but the one it carries and those that running boxes use; the [gominimal/arch#144 ruling](https://github.com/gominimal/arch/issues/144#issuecomment-6409882482) keeps the old key verifying until the boxes minted under it end (Gatehouse §6.10), so a replacement is not a cause to re-create a box; each mint names its box in `register_client_key`, the proxy keeps each key's running boxes in the registrations file, so the keep holds across a restart, and `forget_box` at the box's destroy ends the box's use; a box can end with no `forget_box` (a creation stopped by Ctrl-C before `minvmd` records the box, a stopped `minvmd`, or a failed write of the file at the forget), and a restart keeps every box in the file as a user of its key, so a box created before the restart keeps redeeming; each time `bep serve` starts to listen, `minvmd` sends `live_boxes` with every box id its registry holds, and the proxy frees the key of each box that the file held at that start and that the list leaves out, revokes a retired key whose boxes all ended, and logs an info line that names each freed `kid`, so the bound counts only the keys that running boxes use (`a_stranded_box_frees_its_key_at_start`, `proxy_gets_the_live_box_ids_when_it_starts_to_listen`); until the list arrives, the proxy frees no key; a replaced key that a running box uses is retired, and the forget of the last such box revokes it, with an info log line that names its `kid`; on the failure paths the order keeps running boxes redeeming: a proxy that refuses step one leaves the refused key in the store for the next creation to try again, and a store that fails step two leaves every old key registered; a lock file beside the control socket serialises the replacement across `min` processes, so two creations that both meet a refusal revoke once (`a_replaced_client_key_is_revoked_at_the_proxy_once_for_two_creations`), and a replacement the store does not keep revokes no key (`a_replacement_the_store_does_not_keep_revokes_no_key`) -->
  - IF the revoke of the other client keys fails after the keychain keeps the replacement THEN THE SYSTEM SHALL keep the replacement registered and revoke again at the next box creation, from the pending-revoke file beside the control socket that names the replacement's `kid`.
    tier:   T0
    verify: cargo nextest run -p minimal a_replaced_client_key_is_revoked_at_the_proxy_after_a_failed_revoke
    <!-- unwanted; the client writes the file after step one and before step two, so the file exists even when step two fails; the proxy never removes the file, and the client removes it when `replace_client_key` succeeds, at the replacement or at the retry; after a failed step two the store still refuses, so the next creation makes a new key and overwrites the file with that key's `kid`; a file that names a key other than the one the store holds is stale, and the next creation removes it; the failure is a warn log line, not a message, because the creation goes on under a registered key -->
  - THE SYSTEM SHALL hold at most a bounded count of client keys in the registry, 16 by default, and drop the key registered least recently that no running box uses when a registration passes the bound, or refuse the registration when running boxes use every key, after a restart included.
    tier:   T0
    verify: cargo nextest run -p bep the_registry_bound_never_drops_a_key_a_running_box_uses
    <!-- ubiquitous; the client keeps one key for each user and a replacement revokes the others that no running box uses, so the registry usually holds one key, and the bound limits what other registrations on the socket can add; the bound never drops a key that a running box uses, so no running box loses its store handles or sign-in references to it; when running boxes use every key, the proxy refuses the new key, and the creation fails with "min did not create the box: the Box Egress Proxy already holds 16 client keys, and running boxes use each one. A key is freed when the last box created under it ends." on stderr (`a_replacement_past_a_bound_of_keys_in_use_fails_the_creation`); `the_registry_never_holds_more_keys_than_its_bound` holds the count and the idle period for keys no box uses; `bep serve --max-client-keys <N>` sets the bound, 16 by default (`KeyBound::DEFAULT_MAX_KEYS`), and refuses a value below 1 when the arguments parse (`serve_passes_its_key_bound_to_the_control_socket`); the idle period stays unset until gominimal/arch#85 decides the root validity, and it never drops a key that a running box uses; an embedder that sets a bound above the count of keys in the file keeps every key the file holds (`a_larger_key_bound_keeps_every_key_the_file_holds`); each dropped key is a warn log line -->
  - THE SYSTEM SHALL accept key registration and audit submissions only over a control socket owned by the operator's user with mode `0600`, separate from the redemption listener.
    tier:   T0
    verify: cargo nextest run -p bep control_socket_is_owner_only_and_separate_from_listener
    <!-- ubiquitous; the operator's own processes are the trust boundary un-enrolled (Gatehouse §6.2), and the redemption listener stays closed to them (BEP-026) -->

- **BEP-064** IF a store handle's signature does not verify under a registered client key, its `sub` or `node_id` differs from the sealed value's box or host, its expiry has passed, its `authorities` are not a subset of the current rule for its store and identifier, or its `inject` differs from that rule's THEN THE SYSTEM SHALL refuse the request and record an audit event marked `store_handle_invalid`.
  tier:     T2
  verify:   cargo nextest run -p bep prop_store_handle_verified_against_current_rule
  property: for every handle, every registered key set, every clock reading and every current rule, redemption admits only when the signature verifies, `sub` and `node_id` equal the sealed value's box and host, the clock is before `exp`, `authorities` is a subset of the rule's authorities and `inject` equals the rule's form
  harness:  kani_redeem_refuses_invalid_store_handle, same bound and purity constraint as BEP-019
  <!-- a rule that has since narrowed, or changed its injection form, refuses: editing a rule bites a running box -->
  - WHEN the operator's `[secret-store-rules]` change THE SYSTEM SHALL judge the next request against the changed rules, with no restart of the proxy or the box.
    tier:   T0
    verify: cargo nextest run -p bep edited_store_rule_applies_to_next_request
    <!-- event-driven; the rule is read as current at each request, as BEP-054 reads the stored value; a rule registering a new authority also changes the root's constraints (BEP-013), which reach boxes created afterwards -->
  - WHERE the handle is a sign-in reference THE SYSTEM SHALL judge it against the GitHub module as its rule: `authorities` within the module's current authorities and no `inject`.
    tier:   T0
    verify: cargo nextest run -p bep sign_in_reference_is_judged_against_the_module
    <!-- Gatehouse §6.10 store-handle wire format (v1.23): the GitHub module stands as the registration, so the same check applies module-supplied and a reference whose fields disagree with the module refuses as a stale registration does -->

- **BEP-034** IF a `[secret-store-rules]` rule names a deep module's host, Minimal's own infrastructure, or an injection header among `Host`, `:authority`, `Cookie`, `Proxy-*`, `Transfer-Encoding`, `Connection` and `Upgrade` THEN THE SYSTEM SHALL refuse the rule when reading configuration and name it.
  tier:     T0
  verify:   cargo nextest run -p boxes store_rule_in_deny_set_is_refused
  - IF a `[secret-store-rules]` rule or a `source = "store"` reference names the GitHub sign-in item THEN THE SYSTEM SHALL refuse it when reading configuration and name the GitHub module as the item's owner.
    tier:   T0
    verify: cargo nextest run -p boxes store_rule_naming_sign_in_item_is_refused
    <!-- Gatehouse §6.10 (v1.23): the item's identifier is reserved to the module, so a generic reference can never inject the operator's GitHub token -->

- **BEP-065** WHEN a store value is injected THE SYSTEM SHALL emit exactly the registered prefix followed by the value as the header's value, or fill one `basic_auth` field with it.
  tier:     T0
  verify:   cargo nextest run -p bep injected_value_is_exactly_prefix_plus_value
  <!-- Gatehouse §6.10 injection rule -->

- **BEP-066** IF a store value or a registered prefix contains a carriage return or a line feed THEN THE SYSTEM SHALL refuse the injection and record an audit event marked `injection_invalid`.
  tier:     T0
  verify:   cargo nextest run -p bep crlf_in_value_or_prefix_refuses_injection

- **BEP-035** WHERE the client has no TTY, IF a store reference matches an item whose consent (BEP-097) is `ask` THEN THE SYSTEM SHALL deny the reference.
  tier:     T0
  verify:   cargo nextest run -p boxes ask_rule_without_tty_denies

- **BEP-094** THE SYSTEM SHALL read a store item's consent, `allow`, `ask` or `deny`, from the user policy file as well as from the `action` of a `[secret-store-rules]` rule. In the user policy file the consent is a rule on `accessBoxCredential` for `BoxCredential::"store:<store>:<item>"` with no principal scope: a `forbid` for `deny`, and a `forbid` with `@effect("ask")` for `ask` (spec 32, UPOL-183, UPOL-188).
  tier:     T0
  verify:   cargo nextest run -p boxes store_consent_is_read_from_user_policy_file
  <!-- ubiquitous; decided 2026-12-01: a user's consent is policy and the rule is registration. Spec 32 states the rule (BEP-106). A user states a consent for a pattern of items with a `like` condition on `resource.item`, and a `permit` with no principal scope allows an item in every project -->
  - IF the user configuration sets `action` in a `[secret-store-rules]` rule THEN THE SYSTEM SHALL refuse every command that reads the client configuration. The message SHALL name the key and the file, say the user configuration does not support the key, and tell the person to set the consent in the user policy file first and then remove the key. The message SHALL also say that the consent of the item then comes from the user policy file and from the organization configuration, and that a consent of `ask` or `deny` in either applies.
    tier:   T0
    verify: cargo nextest run -p client-config user_config_action_key_is_refused
    <!-- unwanted; printed text. Nightly builds carry the key, and spec 32 gives the policy file a rule that holds the consent, so the refusal applies. The organization configuration keeps `action`, so the refusal covers the user configuration only. The message names the key and the file and no command. Every command that reads the client configuration fails, which includes create, `min box spec` and the secret commands -->

- **BEP-097** THE SYSTEM SHALL apply to a store item the strictest consent that the organization's `action`, the user's `action` or the consent in the user policy file gives, with `deny` stricter than `ask`, and `ask` stricter than `allow`, at creation, at each restart and resume, and at each redemption of the item by a running box.
  tier:     T0
  verify:   cargo nextest run -p boxes strictest_store_consent_wins_across_org_user_and_policy_file
  <!-- ubiquitous; decided 2026-12-01. Today `merge_store_rules` and `keep_read_actions` keep the stricter action of the organization and user files. Moving the user's consent must not drop the organization's. The consent of an item is not the approval of a project. A box holds the item only in a project that BEP-105 approves, so an item with no consent still asks for that approval -->
  - IF the organization configuration sets `deny` or `ask` for a store item THEN THE SYSTEM SHALL apply that consent although the user configuration sets a looser one.
    tier:   T0
    verify: cargo nextest run -p client-config read_client_store_rules_keeps_the_organization_deny
    <!-- unwanted; this test exists today and keeps the organization's consent -->
  - IF the organization configuration sets `deny` or `ask` for a store item THEN THE SYSTEM SHALL apply that consent although the user policy file sets a looser one.
    tier:   T0
    verify: cargo nextest run -p boxes policy_file_consent_cannot_loosen_organization_deny
    <!-- unwanted; the same rule for the user policy file, with its own test. A policy-file `allow` over an organization `deny` is the case to check -->
  - WHERE no organization `action`, user `action` or policy-file consent sets a consent for a store item THE SYSTEM SHALL treat a reference to the item as `allow`.
    tier:   T0
    verify: cargo nextest run -p boxes store_item_without_consent_is_allowed
    <!-- state-driven; this keeps today's behaviour, where a rule with no `action` asks for nothing (`store_consent` in `crates/client-config`). `min secret list` shows `no` under ASKS FIRST for such an item, and `min secret list -v` shows that no consent is set (BEP-052) -->

- **BEP-036** IF a box spec declares a store reference whose registered upstream is not admitted by the box's egress THEN THE SYSTEM SHALL refuse expansion with exit 3 naming the missing host.
  tier:     T1
  verify:   cargo nextest run -p boxes prop_store_upstream_outside_egress_is_exit_3
  property: for every box spec and every registered upstream set, except a `host_ip` box with no `egress` section, expansion refuses with exit 3 iff some registered upstream is absent from the egress declaration, naming exactly the absent hosts
  - WHERE a `host_ip` box has no `egress` section THE SYSTEM SHALL treat its egress as admitting every registered upstream host.
    tier:   T0
    verify: cargo nextest run -p boxes store_reference_with_rule_and_no_egress
    <!-- as BEP-008 does for the GitHub hosts: such a box is allow-all, and an `own_ip` box with no `egress` section still admits no name -->

- **BEP-037** IF a project `minimal.toml` contains a `[secret-store-rules]` section THEN THE SYSTEM SHALL ignore it and emit a warning.
  tier:     T0
  verify:   cargo nextest run -p boxes project_store_rules_are_ignored_with_warning

Review, audit and revocation

- **BEP-038** WHEN `min box spec` is run for an entry declaring a credentialed upstream THE SYSTEM SHALL render the root CA fingerprint, the derived upstream set for each grant, the resolved steering mode, and each store reference with its registered authorities.
  tier:     T0
  verify:   cargo nextest run -p minimal box_spec_renders_ca_upstreams_steering_and_references
  - WHEN `min box spec` renders a grant whose member is `full` breadth THE SYSTEM SHALL mark the grant `full` beside its declared scope.
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_marks_full_breadth_member
    <!-- event-driven; the marker the first slice exercises with `github:user-token`; a grant whose scopes name repositories is marked `narrow` instead (BEP-057) -->
  - WHEN `min box spec` renders a box that declares a credentialed upstream and whose resolved `quic443` stance is allowed THE SYSTEM SHALL flag the stance, whether `allow` was declared or `auto` resolved to it.
    tier:   T0
    verify: cargo nextest run -p minimal box_spec_flags_allowed_quic_stance_on_grant_box
    <!-- networking §5.3 (v0.9): the flag keys to the resolved stance, never the input; at v1.25 rollout a running grant-holding `auto` box under `proxy_env` or `off` flips from blocked to allowed with no event of its own -->

- **BEP-039** WHEN the proxy admits or refuses a request THE SYSTEM SHALL append one JSONL record under the `min/v1` audit schema carrying its `kind`, the subject box, `act` and `txn` left empty, the upstream authority, the member or store identifier or `none`, the handle's `jti` or empty, the mapped resource and permission or `module_unmapped`, the decision and any marker.
  tier:     T0
  verify:   cargo nextest run -p bep every_decision_appends_one_audit_record
  <!-- the F12 shape by ruling (Gatehouse §6.10 Audit bullet, v1.20.1); `kind` tells a proxy decision from an identity event once the host enrolls; off-module and unsealed records carry `none`; the `jti` is the handle's correlation id (Gatehouse §6.10), empty when the request carries no handle or the handle does not parse, and on a refusal it is the handle's unverified claim, kept so a forged or tampered handle still correlates -->

- **BEP-067** WHEN the client mints a member or a store handle, or a live box is destroyed (BEP-043) THE SYSTEM SHALL append a record of kind `mint` or `revocation` to the same log through the proxy, the log's sole writer, over the control socket.
  tier:     T0
  verify:   cargo nextest run -p minimal mint_and_destroy_append_audit_records
  <!-- so a box's trail reads the same un-enrolled and enrolled, where the STS pipeline carries the box's identity events; one writer means the head read, the append and the chain advance are one operation in one process, so concurrent client and proxy records cannot share a predecessor; the log is the home of a box's revocation record (Gatehouse §6.10 v1.24); a logout writes none, since it revokes by deleting the sign-in item (BEP-044); no value binds its mint record, because a revocation names a box id that never returns (BEP-071) -->

- **BEP-040** THE SYSTEM SHALL write no credential, injected header value, or request body to the audit log.
  tier:     T1
  verify:   cargo nextest run -p bep prop_audit_records_never_contain_secrets
  property: for every two requests identical in every BEP-039 field, the handle's `jti` included, and differing only in body, the serialized records are identical apart from BEP-048's chain field; and every record field is derived from the BEP-039 field set and the chain field alone, which carry neither the member credential, the store value, an injected header value nor the body

- **BEP-041** THE SYSTEM SHALL open each audit segment for append only and modify no existing record, and remove a record from the retained set only by removing a whole segment that BEP-068 retention no longer retains, or by moving a whole segment that holds an unreadable line into the `quarantine` directory under BEP-068.
  tier:     T0
  verify:   cargo nextest run -p bep audit_log_is_opened_append_only
  <!-- the quarantine move (`bep serve --quarantine-unreadable`, #2613) moves a segment and edits none: it appends the `quarantine` record and re-records the segment's readable revocations before the move, so the moved bytes stay intact under `quarantine/` and the chain still verifies across the gap -->

- **BEP-068** WHEN the active audit segment reaches its size bound THE SYSTEM SHALL open a new segment whose first record carries the previous segment's final hash.
  tier:     T0
  verify:   cargo nextest run -p bep segment_rotation_continues_chain
  <!-- the chain spans segments; the size and retention bounds are plan facts -->
  - WHEN `min box audit` is run THE SYSTEM SHALL read across every retained segment.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_reads_across_segments
  - WHEN the proxy starts THE SYSTEM SHALL restore every revocation recorded in every retained segment.
    tier:   T0
    verify: cargo nextest run -p bep revocations_restored_from_every_segment_on_start
  - THE SYSTEM SHALL retain a segment holding a box's revocation record until every value naming that box has expired.
    tier:   T0
    verify: cargo nextest run -p bep segment_with_live_revocation_is_retained
    <!-- ubiquitous; Gatehouse §6.10 v1.24: a revocation record is compactable once no value naming its box can be unexpired, and the credentialed-lane ceiling bounds that; pruning earlier would lose the revocation at the next start -->
  - WHEN the proxy starts and a retained segment holds a complete line that does not parse THE SYSTEM SHALL refuse the start and name `bep serve --quarantine-unreadable`.
    tier:   T0
    verify: cargo nextest run -p bep serve_refuses_start_on_unreadable_audit_line
    <!-- an unreadable line can be a revocation, and a start without it redeems a value for a destroyed box; the partial last line of a torn write is cut at open and does not count -->
  - WHEN `bep serve --quarantine-unreadable` starts and a retained segment holds a complete line that does not parse THE SYSTEM SHALL append one record of kind `quarantine` for that segment, then append again each revocation it reads in that segment with the marker `quarantine_restated`, then move the segment into the `quarantine` directory beside the log, and log one warn line for the move.
    tier:   T0
    verify: cargo nextest run -p bep quarantine_of_the_active_segment_opens_the_next
    <!-- the `quarantine` record carries `segment` (the moved file's name), `from_hash` (the hash the moved segment's first record chains to), `final_hash` (the hash the record after it chains to), `unreadable` (its complete lines that did not parse) and BEP-048's `previous_hash`; the records go to the log before the move, so a crash between the two leaves the segment in place for the next quarantine and never leaves a moved segment unrecorded; a quarantine of the active segment first opens the next segment; the `quarantine_restated` marker tells the copy from the revocation a destroy wrote, so a reader does not count one destroy twice; the warn line names the segment, where it moved, the unreadable count, the count of records of a kind this bep does not know, and the final hash, and says that a revocation on such a line is no longer in force -->
  - WHEN the chain is verified THE SYSTEM SHALL bridge a gap before the first record of a segment only through a `quarantine` record whose moved segment is present under `quarantine/`, agrees with the record's `from_hash` and `final_hash`, and sits between the two segments the gap separates.
    tier:   T0
    verify: cargo nextest run -p bep forged_quarantine_record_bridges_no_gap
    <!-- a forged `quarantine` record, or one whose moved segment is absent or altered, bridges nothing, so the break still reports (BEP-049) -->

- **BEP-042** WHEN `min box audit <id> [-o jsonl]` is run with a box id THE SYSTEM SHALL output the retained audit records whose subject is that box and no other, a reaped box included.
  tier:     T0
  verify:   cargo nextest run -p minimal box_audit_filters_to_one_box
  <!-- the ruled grammar: `min box audit <box|self> | --parent <box|self> [-o jsonl] [--follow]`; the log is the proxy's, not part of the box record, so `rm` and `prune` never touch it; retention is BEP-068's -->
  - WHERE the host is not enrolled, WHEN `min box audit` reads a box's records THE SYSTEM SHALL read them from the proxy over its local control socket and open no audit log file in the client.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_reads_over_the_proxy_socket
    <!-- the helper's local UDS (architecture line 501, Gatehouse §6.10 line 836, ruled on gominimal/arch#137): `bep serve` reads every retained segment and sends only the records whose subject the read names, and `--follow` tails over the same connection; `min doctor` keeps its read of the files, because the chain check (BEP-049) needs every segment's bytes -->
  - WHEN `min box audit <name>` is run with a friendly name THE SYSTEM SHALL read the live box of that name, else the most recent creation under it, and name the id it read.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_name_reads_live_else_latest_creation
    <!-- Gatehouse §6.10 v1.24 and the architecture's audit paragraph: a name is an alias, never identity; reading across a name's creations is an explicit listing convenience, a non-goal here -->
  - WHEN `--follow` is given THE SYSTEM SHALL replay the box's records and then tail new ones.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_follow_replays_then_tails
    <!-- the `events` model; a later slice -->
  - WHEN `--parent <box|self>` is given THE SYSTEM SHALL merge the records of every child of that box onto one stream, each naming its box.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_parent_merges_children
    <!-- a later slice -->
  - WHERE the host is not enrolled, IF `min box audit self` is run inside a box THEN THE SYSTEM SHALL refuse it with the defined error `audit_self_unsupported_unenrolled` naming `min box audit <box>` on the host.
    tier:   T0
    verify: cargo nextest run -p minimal box_audit_self_unenrolled_refused_with_error
    <!-- no `identity.sock` un-enrolled; the architecture leaves the in-box read path for `self` to the local implementation -->

- **BEP-043** WHEN a live box is destroyed, by `min box rm --force`, a stop-and-remove of the box, or a type-noun alias of either, THE SYSTEM SHALL record a revocation naming the box's id and refuse redemption of every sealed value naming that box within 60 seconds.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_destroyed_box_values_refused_within_60s
  <!-- Gatehouse §6.10 v1.24: destroying a live box is the mode's one revocation event; reaping a stopped box's retained record later is not one, and a stopped box's values are refused by attribution once its attachment is withdrawn (BEP-020, NET-133) -->
  - IF the proxy does not record a destroyed box's revocation THEN THE SYSTEM SHALL complete the destroy and refuse the box's values through the withdrawal of its attachment.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_destroy_with_proxy_down_refuses_by_attachment
    <!-- unwanted; Gatehouse §6.10 v1.24 makes the host-side creator's attachment facts (NET-133) a v1 conformance requirement, so a destroyed box's values arrive from no live box and BEP-020 refuses them whether or not the record was written; a proxy that is down redeems nothing meanwhile; the record adds nothing the withdrawal lacks for a box id that never returns, and a revocation is never a reason to leave a box the operator asked to remove -->
  - WHEN a box whose spec sets `lifetime = "until_complete"` reaches `exited`, or reaches `stopped` because the start of its first process failed, THE SYSTEM SHALL record a revocation naming the box's id, as a destroy records one, and keep the box's record.
    tier:   T0
    verify: cargo nextest run -p minimald an_ended_run_revokes_its_lane_and_an_until_stopped_box_keeps_it
    verify: cargo nextest run -p minimald a_task_run_whose_entrypoint_cannot_launch_says_it_did_not_start
    verify: cargo nextest run -p minvmd an_ended_run_of_a_grant_box_revokes_its_id
    <!-- event-driven; a task box that ends on its own is not destroyed, and keeps its record for `min task rm` and its logs. Without this, its sealed values stay redeemable by a co-resident box until the box is removed or the values expire. The box host reports the end to the VM host daemon, which revokes the box's lane only when it holds one. A box that runs until it is stopped keeps its lane when its entrypoint returns. A stop revokes nothing, so a restart brings the lane back -->

- **BEP-044** WHEN `min auth logout` is run THE SYSTEM SHALL delete the sign-in item from the host keychain and refuse every sign-in reference to it at its next request.
  tier:     T0
  verify:   ./scripts/session-e2e.sh bep_logout_refuses_every_reference_at_next_request
  <!-- Gatehouse §6.10 v1.23: deletion is revocation, with no revocation record and no dependency on the proxy being up; host-wide and workload-preserving, so the boxes' processes keep running and a box that should regain the lane is re-created -->
  - WHEN `min auth logout` deletes the item THE SYSTEM SHALL ask GitHub to revoke the sign-in, and report a refused or unreachable revocation without failing the logout.
    tier:   T0
    verify: cargo nextest run -p minimal logout_revokes_at_github_best_effort
    <!-- best effort under the embedded secret: local deletion is the enforcement, and the GitHub call bounds refresh material a host compromise may already have taken -->
  - WHEN a GitHub sign-in completes after `min auth logout` THE SYSTEM SHALL redeem the references minted from it and keep refusing those minted before the logout.
    tier:   T0
    verify: cargo nextest run -p minimal sign_in_after_logout_revives_no_earlier_reference
    <!-- the new sign-in is a new instance (BEP-002), which no earlier reference names (BEP-045) -->

- **BEP-070** WHERE the host is not enrolled, WHEN a box is created THE SYSTEM SHALL give it a UUIDv7 box id whose random fields come from the OS CSPRNG, minted by the host-side creator outside the VM.
  tier:     T0
  verify:   cargo nextest run -p minimal box_id_is_a_csprng_uuidv7_per_creation
  <!-- Gatehouse §5.2 and §6.10 v1.24: the box id is unique per creation and a friendly name is an alias; the sealed context, the revocation and the audit subject all name the id; random fills, never counters, because revocation scoping rests on an id never returning -->
  - IF a minted box id is named by any retained record THEN THE SYSTEM SHALL refuse the creation.
    tier:   T0
    verify: cargo nextest run -p minimal colliding_box_id_refuses_creation
    verify: cargo nextest run -p minvmd colliding_box_id_refused
    verify: cargo nextest run -p minvmd a_minted_id_a_revocation_holds_is_refused_with_no_proxy
    <!-- The host's collision check reads live rows, kept creations and attachments, then the revocation records. When the proxy answers its control socket, the check reads the records the proxy holds in force. When no proxy answers, the check reads the revocation records in the audit log beside the socket, `~/.minimal/bep/audit`. These are the records that the next `bep serve` start restores. When that log is not read whole, the check refuses the creation, because a line that does not parse can be a revocation. The refusal names `bep serve --quarantine-unreadable`, which moves those segments aside and starts the proxy. -->
  - WHEN a box is created under the name a destroyed box held THE SYSTEM SHALL redeem the new box's sealed values and keep refusing the destroyed box's.
    tier:   T0
    verify: ./scripts/session-e2e.sh bep_box_recreated_under_its_name_redeems

- **BEP-071** THE SYSTEM SHALL treat a revocation as covering a sealed value exactly when it names the value's box id.
  tier:     T1
  verify:   cargo nextest run -p bep prop_revocation_covers_exactly_its_box
  property: for every set of revocation records and every sealed value, the value is covered iff some record names its box id; a box created after the revocation, under any name, is covered by no record
  <!-- Gatehouse §6.10 v1.24: held by construction, since a box id never returns (BEP-070) and a sign-in instance never returns (BEP-002); the filter selects the revocations in force for a value before the pure decision reads them, so BEP-024's harness is unchanged -->
  - WHEN a request carries a value a revocation covers THE SYSTEM SHALL refuse it before resolving any reference or renewing any sign-in.
    tier:   T0
    verify: cargo nextest run -p bep revoked_value_never_triggers_renewal
    <!-- redemption step 2 consults the records first, so a revoked blob never makes the proxy touch the keychain -->

- **BEP-045** IF a referenced Keychain item has been deleted or disabled THEN THE SYSTEM SHALL refuse the next request that would inject it.
  tier:     T0
  verify:   cargo nextest run -p bep deleted_keychain_item_refuses_next_injection
  <!-- deletion is revocation for store items and the sign-in item alike (Gatehouse §6.10) -->
  - IF a sign-in reference names an instance identifier the held sign-in item does not carry THEN THE SYSTEM SHALL refuse the request.
    tier:   T0
    verify: cargo nextest run -p bep reference_to_another_sign_in_instance_is_refused
    <!-- unwanted; what keeps a reference minted before a logout refused after the next sign-in (BEP-002, BEP-044) -->

- **BEP-048** WHEN a record is appended to the audit log THE SYSTEM SHALL include in it, as `previous_hash`, the SHA-256 of the previous record's serialized line, the UTF-8 JSON bytes without the trailing newline, or the all-zero hash for the first record of a log.
  tier:     T0
  verify:   cargo nextest run -p bep audit_record_carries_previous_hash
  <!-- the construction the writer, the verifier, the segment rotator (BEP-068) and the harness (BEP-049) share: the hash covers the whole previous line, its own `previous_hash` included; F12 fixes the fields, this document fixes the bytes -->

- **BEP-049** IF an audit log's records were altered or removed without recomputing every hash that follows THEN THE SYSTEM SHALL report the chain as failing verification in `min doctor`.
  tier:     T2
  verify:   cargo nextest run -p bep prop_audit_chain_detects_unrecomputed_edit
  property: for every sequence of records, the chain built from it verifies, and every sequence obtained by altering or removing one record that has a successor, without recomputing the hashes that follow, fails verification
  harness:  kani_audit_chain_detects_edit, exhaustive to 4 records of at most 64 bytes; requires chaining and verification to be pure functions over bytes, separate from the file writer
  <!-- what a bare chain detects; an edit followed by recomputation, and alteration or removal of the terminal record, are the T31 residual; whole-log verification is a `min doctor` check, never an `audit` flag -->

Setting secrets

- **BEP-050** WHEN `min secret set <id> [--store <s>]` is run THE SYSTEM SHALL read the value from the terminal or standard input, store it under `<id>` in the named store or, with no `--store`, in the host's native store, and output the identifier and no value.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_stores_in_keychain_and_prints_id_only
  <!-- the architecture's `min secret` reference: one grammar, the store deciding which fields are the caller's; the host's native store is the macOS Keychain on macOS and Secret Service on Linux (BEP-091), and a store reference names it `keychain` on both -->
  - IF the value is supplied as a command-line argument or through an environment-variable flag THEN THE SYSTEM SHALL refuse the command and name the terminal and standard input as the accepted sources.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_refuses_value_argument_and_env_flag
  - IF the command runs with no terminal and no standard input THEN THE SYSTEM SHALL fail immediately.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_without_tty_or_stdin_fails_immediately
  - IF `--store gatehouse` is given THEN THE SYSTEM SHALL refuse the command and name the tenant-store deposit as outside this host's scope.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_refuses_gatehouse_store

- **BEP-051** WHERE the host's native store is the macOS Keychain, WHEN `min secret set` stores an item THE SYSTEM SHALL set the item's access control so that the proxy process reads it without a prompt and any other application prompts.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_item_acl_admits_proxy_only
  <!-- Secret Service has no access control per program: every program of the user reads an unlocked item, so on Linux no item names the proxy, and the process identity is the user (Design reasoning, "Process identity on Linux is the user") -->
  - IF the proxy binary is not at the path the item's access control would name THEN THE SYSTEM SHALL refuse the command, naming that path, before reading the value.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_refuses_when_proxy_binary_absent
    <!-- unwanted; the keychain resolves a trusted application from a path that has to exist -->

- **BEP-052** WHEN `min secret list [--store <s>]` is run THE SYSTEM SHALL output a table with one row for each stored identifier, under the columns NAME, SENT TO, AS and ASKS FIRST: its identifier; the authorities the matching `[secret-store-rules]` rule registers for it; the injection form that rule registers; and whether its consent that applies (BEP-097) asks before a box gets the value; then a footer that names `-v`; and output no value.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_list_table_matches_the_proposal
  <!-- gominimal/minimal#4006 (RC3 output pass): the store and the proxy access moved to `-v`; a secret no rule registers reads `nowhere yet` under SENT TO; the footer names no store, because on Linux a secret can stay in the encrypted file store after Secret Service comes up -->
  - WHEN `min secret list -v [--store <s>]` is run THE SYSTEM SHALL output, for each stored identifier: its store; the authorities and the injection form the matching `[secret-store-rules]` rule registers for it; its consent that applies (BEP-097), or that none is set; and whether the item's access control carries the entry `set` created for the proxy's process identity; and output no value.
    tier:   T0
    verify: cargo nextest run -p minimal secret_list_shows_metadata_without_values
    <!-- in Secret Service the proxy's process identity is the user, so every item admits it, and the listing says that every program of the user reads the item -->

- **BEP-053** WHEN `min secret rm <id> [--store <s>]` completes THE SYSTEM SHALL have removed the item from that store.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_rm_removes_item
  <!-- gominimal/arch#209 (638b24f): a rule that outlived its item would hand its registration to the next `set` of that identifier, so the rule `set` wrote goes with the item -->
  - WHERE the user-level client configuration holds the `[secret-store-rules]` rule for `<id>` in the host store, WHEN `min secret rm <id>` completes THE SYSTEM SHALL have removed that rule with the item, and SHALL keep every other rule.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_removes_its_rule_with_the_item
  - IF `min secret rm` finds a rule to remove, `--yes` is absent and the terminal gives no confirmation, THEN THE SYSTEM SHALL refuse the command and change neither the item nor the rule.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_removes_its_rule_with_the_item
    <!-- Owner ruling, Karl, 2026-12-01 (not an arch#209 ruling): arch#209 asks for confirmation only before `set` replaces a rule. Karl ruled that `rm` asks before it removes a rule too, or takes `--yes`, and refuses off a terminal without `--yes`. -->
  - IF another program changes the rule for `<id>` in the user-level client configuration after the confirmation and before `min secret rm` removes it THEN THE SYSTEM SHALL refuse the command and change neither the item nor the rule.
    tier:   T0
    verify: cargo nextest run -p minimal remove_store_rule_keeps_a_rule_changed_after_confirmation
  - IF `min secret rm` removed a rule, the store refuses to remove the item and no program changed the user-level client configuration after the removal THEN THE SYSTEM SHALL put the rule back as it was.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_puts_the_rule_back_when_the_item_stays
  - IF `min secret rm` removed a rule, the store refuses to remove the item and another program changed the user-level client configuration after the removal THEN THE SYSTEM SHALL keep that file as it is, and say that the rule was not put back and that the user can add its table again when the file lacks it.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_keeps_a_later_edit_when_the_item_stays
  - IF `min secret rm` removed a rule and the store holds no item for `<id>` THEN THE SYSTEM SHALL keep the rule removed and say that it removed the rule and that the store held no such item.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_removes_an_orphaned_rule
    <!-- Owner ruling, Karl, 2026-12-01 (not an arch#209 ruling): a rule whose item is already gone goes after the same confirmation. Putting it back would leave a rule that no command removes. -->
  - IF `min secret rm` removed a rule and the store cannot tell whether it removed the item THEN THE SYSTEM SHALL keep the rule removed and say that the item's state is unknown.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_unsettled_keeps_the_rule_removed
  - IF `min` cannot replace the user-level client configuration, and it holds the rule for `<id>`, THEN THE SYSTEM SHALL print the lines to remove, and ask in the same confirmation, which `--yes` answers, and remove the item only after a yes.
    tier:   T0
    verify: cargo nextest run -p minimal secret_rm_unwritable_config_prints_lines_and_asks
    <!-- unwanted; gominimal/arch#209 and spec 33 (CFW-004). The rule that stays would register the next item stored under that `<id>`, so the item waits for the answer. A file does not record who wrote a rule, so a hand-written rule whose `id_glob` is exactly `<id>` goes with the item -->

- **BEP-091** WHERE the host is Linux THE SYSTEM SHALL keep each item of the host's native store in the user's Secret Service where the session has one, and otherwise in the encrypted file store, under its identifier, for `min secret set`, `min secret list` and `min secret rm` and for the proxy's read of a store reference.
  tier:     T0
  verify:   cargo nextest run -p bep linux_native_store_is_secret_service
  <!-- the store that the GitHub sign-in uses on Linux; a store reference names it `keychain`, as on macOS, so one project file names the native store on both hosts; a listing reads identifiers only, never a value; the store keeps the bytes that `min secret set` hands it, in any encoding; Secret Service takes any length, and the encrypted file store refuses a value whose item file would pass 16 MiB before it replaces the item held (`a_value_too_long_to_read_back_does_not_replace_the_item`) -->
  - WHERE the process reaches no session bus, or the session bus has no Secret Service, THE SYSTEM SHALL keep each item that it writes in the encrypted file store, with no setting to choose it.
    tier:   T0
    verify: cargo nextest run -p bep a_host_with_no_secret_service_and_no_tpm_needs_no_setting
    <!-- the items are the GitHub sign-in, the secrets of `min secret set`, the client's handle-signing key and the proxy's software keys (BEP-088); this replaces the refusal of these commands in a session with no Secret Service; the store is Linux only, and macOS is unchanged; `a_secret_service_with_no_default_collection_sends_a_write_to_the_file_store` covers a write that finds a Secret Service with no default collection -->
  - WHEN Secret Service takes an item or shows one that it holds THE SYSTEM SHALL record, in a file of the user's Minimal data directory, that Secret Service has held this user's items on this host.
    tier:   T0
    verify: cargo nextest run -p bep an_item_that_secret_service_shows_writes_the_marker
    <!-- event-driven; the record is one empty file that only the user can reach, written to a temporary name and renamed; a failure to write it does not fail the call, and the next call writes it -->
  - WHILE that record exists, IF the process reaches no session bus or the session bus has no Secret Service THEN THE SYSTEM SHALL refuse each write, removal and listing, and not use the encrypted file store for it. The message SHALL say that a Secret Service keyring has held this user's secrets and that this session cannot reach it. It SHALL tell the person to run the command from the desktop session, and give the command that removes the record for a host that no longer has that keyring.
    tier:   T0
    verify: cargo nextest run -p bep a_user_who_has_used_secret_service_gets_no_file_store_when_it_is_absent
    <!-- unwanted; without the record, an SSH session on a desktop host would write a second sign-in to the file store, which the desktop session never reads; a read still returns an item that the file store itself holds, because a host can lose its keyring after the file store took items; a Secret Service with no default collection is there, so the record does not apply to it; `the_marker_decides_where_a_call_goes_when_secret_service_is_absent` is the decision table -->
  - IF Secret Service is locked or fails a call THEN THE SYSTEM SHALL report that error and not write the item to the encrypted file store.
    tier:   T0
    verify: cargo nextest run -p bep a_secret_service_that_is_locked_or_fails_stays_an_error
    <!-- unwanted; a Secret Service that does not answer in time fails the call too; such a Secret Service is there and can hold the item, so a copy in the file store would be a second item that a later read does not prefer -->
  - WHEN the system reads or removes an item THE SYSTEM SHALL look in Secret Service and in the encrypted file store, use the item in Secret Service when both hold one, and remove it from both.
    tier:   T0
    verify: cargo nextest run -p bep an_item_is_found_in_the_store_that_holds_it_when_secret_service_comes_and_goes
    <!-- event-driven; a session can lose its Secret Service, or gain one, after an item was stored; nothing moves between the stores; a removal reaches only the stores that the session reaches; a write that Secret Service takes removes the file store's copy of that item, and a copy that stays is an error (`an_older_copy_that_stays_in_the_file_store_is_an_error`); a write that would go to the file store while Secret Service holds the item is refused, because a read prefers Secret Service and would hide the new value (`a_write_that_secret_service_would_hide_is_refused`) -->
  - THE SYSTEM SHALL keep each item of the encrypted file store in one file that only the user can reach, encrypted to the store's one key.
    tier:   T0
    verify: cargo nextest run -p bep a_value_round_trips_in_private_files
    <!-- ubiquitous; a write renames a complete new file over the item, so a reader sees the old item or the new one; each file is encrypted with AES-256-GCM under the store's one random key of 256 bits, with a new random nonce at each write, and the label and the attributes are encrypted with the value, so an item file that leaves the host without the key gives up no label, attribute or value; a file name is a hash of the item's attributes with no key, so it confirms a guessed name; `an_item_file_tells_nothing_without_the_key` and `the_file_name_is_a_hash_of_the_sorted_attributes` cover those two -->
  - IF group or others can reach the directory of the encrypted file store, an item file or the key file THEN THE SYSTEM SHALL refuse to use it and report which path it is and why.
    tier:   T0
    verify: cargo nextest run -p bep a_path_open_to_other_users_is_refused
    <!-- unwanted; a path that another user owns and a symbolic link are refused the same way, and `a_file_or_directory_of_another_user_is_refused` and `a_symbolic_link_in_place_of_an_item_or_the_directory_is_refused` cover them; where a `chmod` command ends the refusal, the message gives it -->
  - WHEN the encrypted file store makes its key THE SYSTEM SHALL seal the key with the host's TPM 2.0 and keep only the sealed key on disk where the user can use the TPM, and otherwise keep the key in a file that only the user can read.
    tier:   T0
    verify: cargo nextest run -p bep the_backend_follows_the_held_key_and_then_the_tpm
    <!-- event-driven; the sealed key is a sealed data object of the owner hierarchy, fixed to that TPM and exempt from dictionary-attack lockout, as a TPM key of BEP-088 is; the key is shorter than the largest sealed data object; `just test-tpm-seal` proves the seal against `swtpm` (`the_tpm_seals_the_store_key_and_opens_it_after_a_restart`, `a_copy_of_the_store_does_not_open_on_another_tpm`); a TPM-sealed key makes a copy of the home directory useless on another machine, and does not stop a program running as the user, which can ask the TPM too; a key in a file protects only an item file that leaves the host without the key file; the parent of the sealed object is the TPM's persistent storage key at handle `0x81000001` where the TPM keeps a usable one there, and otherwise the storage key derived under the owner hierarchy; the sealed key records which parent sealed it and the persistent key's name, and is unsealed under that parent alone, so a persistent key that is gone or replaced is an error and never a reason to make a key in a file; a key sealed before the parent was recorded is one under the derived key; `a_persistent_storage_key_seals_the_store_key_with_an_owner_password`, `a_store_whose_persistent_parent_is_gone_or_changed_is_refused` and `a_key_sealed_before_its_parent_was_recorded_still_opens` prove these against `swtpm`; a TPM whose device the user cannot open counts as no TPM, and so does a TPM with no usable persistent storage key whose owner hierarchy has an authorization, which the system has no way to take, as BEP-088 records for the proxy's keys; `a_tpm_with_an_owner_password_is_one_minimal_cannot_use` proves that case against `swtpm`; only a new store takes that path, and a store whose key the TPM sealed never falls back; `min finalize-install --tpm` adds the user to the group of the TPM device, and `min finalize-install` without the flag does not, because that group lets every program of the user send the TPM any command, clearing it among them where its hierarchies have no password -->
  - WHILE the encrypted file store holds a key THE SYSTEM SHALL use that key where it is held, and never make another key.
    tier:   T0
    verify: cargo nextest run -p bep a_tpm_sealed_key_is_kept_when_the_tpm_does_not_open_it
    <!-- state-driven; a TPM that is there and does not unseal the key is an error, and the store never falls back to a key in a file; a host that gains a TPM later keeps its key in the file, and moving it under the TPM is follow-on work -->
  - IF the encrypted file store has items and does not have their key THEN THE SYSTEM SHALL refuse the call without making a key, and report that nothing can read the items and how to remove them.
    tier:   T0
    verify: cargo nextest run -p bep items_with_no_key_are_refused_and_no_key_is_made
    <!-- unwanted; a new key would hide that the items are lost -->
  - IF an item file does not decrypt with the store's key THEN THE SYSTEM SHALL refuse each call that reads that file, and report which file it is.
    tier:   T0
    verify: cargo nextest run -p bep a_file_that_does_not_decrypt_is_named
    <!-- unwanted; a search decrypts each file, so one damaged file stops every search until it is removed; a lookup of one item by all its attributes reads that item's file alone -->
  - WHEN a process uses the key of the encrypted file store from a file THE SYSTEM SHALL write one warning to its log that says what can decrypt the items.
    tier:   T0
    verify: cargo nextest run -p bep bep_on_a_host_with_no_tpm_and_no_secret_service_keeps_its_keys_in_the_file_store
    <!-- event-driven; a log record, never a line before a box shell -->
  - WHEN `min auth login` or `min secret set` puts an item in the encrypted file store THE SYSTEM SHALL report, after the command's own output, why the item is not in Secret Service and where it is: the directory of the file store and how the store's key is held.
    tier:   T0
    verify: cargo nextest run -p minimal auth_login_names_the_file_store_that_took_the_sign_in
    <!-- event-driven; the reason is that the session has no Secret Service keyring to hold the item; one line on standard error, and none when Secret Service took the item; `secret_set_list_and_rm_name_the_file_store_that_holds_the_item` covers `min secret set` -->
  - WHILE an item is in the encrypted file store THE SYSTEM SHALL name that store, its directory and how its key is held on `min auth status`, `min secret list` and `min secret rm`, and never name Secret Service for that item.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_list_and_rm_name_the_file_store_that_holds_the_item
    <!-- state-driven; an item in Secret Service adds no line, so a desktop host prints what it printed before; `auth_status_names_the_file_store_that_holds_the_sign_in` covers the sign-in -->
  - IF the keyring is locked THEN THE SYSTEM SHALL refuse `min secret set` and report that the keyring is locked.
    tier:   T0
    verify: cargo nextest run -p bep linux_native_store_refusals_name_what_to_install
    <!-- unwanted; no command unlocks a keyring on every desktop, so the message states the situation; a listing of a locked keyring still names its items, because it reads no value -->
  - IF the keyring is locked THEN THE SYSTEM SHALL refuse the proxy's read of a value, and not show an unlock prompt.
    tier:   T0
    verify: cargo nextest run -p bep linux_native_store_refusals_name_what_to_install
    <!-- unwanted; no call to Secret Service unlocks a keyring or shows a prompt, as on macOS the read shows none; a locked item is never read as a deleted one -->
  - IF Secret Service does not answer the proxy's read of a value within 10 seconds THEN THE SYSTEM SHALL refuse that request.
    tier:   T0
    verify: cargo nextest run -p bep serve_refuses_a_store_member_that_secret_service_does_not_answer
    <!-- unwanted; no prompt is ever waiting, so a call that gets no answer is a stuck provider, and the request does not wait on it; the one time covers the bus handshake and every method of the read (`a_bus_that_says_nothing_ends_at_the_timeout`) -->


- **BEP-092** IF a box spec declares a store reference to the host's native store and this host cannot use that store THEN THE SYSTEM SHALL refuse the creation with exit 3 before it seals a value, and report the store's reason and next step.
  tier:     T0
  verify:   cargo nextest run -p minimal store_reference_refused_when_the_host_has_no_session_bus
  <!-- unwanted; without it the box starts and every credentialed request fails; the check runs after the deny-set and egress checks (BEP-034, BEP-036) and before the rule check (BEP-035), because a rule cannot make an unusable store readable -->
  - IF a box spec declares a store reference to an item that the host's native store does not hold THEN THE SYSTEM SHALL refuse the creation with exit 3 before it seals a value, and name the `min secret set` command that stores the item.
    tier:   T0
    verify: cargo nextest run -p minimal store_reference_refused_when_the_host_store_holds_no_item
    <!-- unwanted; without it the box starts and its first request to the upstream is refused as a deleted item (BEP-045); the lookup reads no value and shows no prompt, and a store that cannot tell without one refuses nothing at creation; the check runs after the rule check (BEP-035), so a reference with no rule is told to add the rule first -->

- **BEP-054** WHEN `min secret set <id>` replaces an existing item THE SYSTEM SHALL inject the new value in the next request that redeems a reference to `<id>`, with no restart of the proxy or the box.
  tier:     T0
  verify:   cargo nextest run -p bep replaced_secret_is_injected_on_next_request

- **BEP-079** WHEN `min secret set <id>` is run with `--authority <authority>` and an injection form, `--header <name>` with an optional `--prefix <text>` or `--basic-auth <field>`, or with an `<id>` that names a stored-secret entry of the Service Library THE SYSTEM SHALL write the `[secret-store-rules]` rule for `<id>` with those fields to the user-level client configuration, and SHALL give a rule it writes where none was there no consent `action`.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_writes_user_level_store_rule
  <!-- the rule is client-owned (BEP-037), so the verb writes the one file the operator owns; consent stays a hand-set field, in the organization configuration's rule or in the user policy file (BEP-094, BEP-097) -->
  - THE SYSTEM SHALL write store rules from `min secret set` to the user-level client configuration alone, and to no project `minimal.toml` and no organization configuration.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_writes_no_project_or_org_config
  - THE SYSTEM SHALL resolve an `<id>` that names a stored-secret entry of the Service Library to a copy of the authorities and injection form of the Service Library's entry: `anthropic-api-key` to `api.anthropic.com` with header `x-api-key` and no prefix, `claude-code-oauth-token` to `api.anthropic.com` with header `Authorization` and prefix `Bearer `, `cloudflare-api-token` to `api.cloudflare.com` with header `Authorization` and prefix `Bearer `, `linear-api-key` to `api.linear.app` with header `Authorization` and no prefix, and `sentry-auth-token` to `sentry.io`, `us.sentry.io` and `de.sentry.io` with header `Authorization` and prefix `Bearer `.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_services_resolve_to_their_rules
    <!-- Owner ruling, Karl, 2026-12-01 (not an arch#209 ruling): each stored-secret entry is named for its provider and the form of its credential, and gives the API hosts that the clients of its environment variable call. The variables are `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLOUDFLARE_API_TOKEN`, `LINEAR_API_KEY` and `SENTRY_AUTH_TOKEN`, and `GH_TOKEN` for the `github` entry. The entries for the MCP hosts `mcp.cloudflare.com`, `mcp.linear.app` and `mcp.sentry.dev` are not in 0.8, and the `Sentry-Bearer` scheme is gone. arch#209 started the library from the five presets of the 0.8 development line and the GitHub module, whose entry has the module's host set and the sign-in as its secret. -->
    <!-- Owner ruling, Karl, 2026-12-03: the roster drops `anthropic-auth-token`. `ANTHROPIC_AUTH_TOKEN` is mostly used with `ANTHROPIC_BASE_URL` pointing at a gateway, so a library entry sending it to `api.anthropic.com` serves few users; such a user writes a rule for the gateway's host with `--authority`. Agreed with Norrie. -->
    <!-- Owner ruling, Karl, 2026-12-02: the roster adds `anthropic-oauth-token`, the OAuth token of a Claude subscription, under the variable `CLAUDE_CODE_OAUTH_TOKEN`, sent to `api.anthropic.com` as `Authorization: Bearer`. The 0.8 development line's `anthropic` preset gave that form, and the retired `--preset anthropic` names this service. `anthropic-api-key` and `claude-code-oauth-token` share the authority `api.anthropic.com`, so each marks the other as an alternate form of one provider (gominimal/arch#209), and `service_library_matches_the_reviewed_list` pins the roster. Each secret-holding entry carries its variable as `env` in the library (Karl, 2026-12-02: "env now", ahead of `uses`), and `service_library_env_names_are_valid_unique_and_not_runtime` checks arch#209's rules on it: a name a `[secrets]` entry may have, unique in the library, and no runtime variable (`PATH`, `LD_*`, the proxy and trust variables, `GIT_*`). -->
    <!-- Owner ruling, Karl, 2026-12-04: that entry is named `claude-code-oauth-token`, after the `CLAUDE_CODE_OAUTH_TOKEN` variable that `claude setup-token` gives. Its variable, hosts and injection are unchanged. -->
    <!-- Provider documentation: Anthropic sends `Authorization: Bearer` or `x-api-key` to `api.anthropic.com` (platform.claude.com/docs/en/api/overview), and Claude Code sends `ANTHROPIC_AUTH_TOKEN` as a bearer token and `ANTHROPIC_API_KEY` in `x-api-key` (code.claude.com/docs/en/env-vars). Cloudflare takes `Authorization: Bearer <API_TOKEN>` at `api.cloudflare.com` (developers.cloudflare.com/fundamentals/api/how-to/make-api-calls). Linear takes a personal API key as `Authorization: <API_KEY>` at `api.linear.app` (linear.app/developers/graphql). Sentry takes `Authorization: Bearer <TOKEN>` (docs.sentry.io/api/auth), at `sentry.io` and the region domains `us.sentry.io` and `de.sentry.io` (docs.sentry.io/organization/data-storage-location). -->
    <!-- Owner ruling, Karl, 2026-12-03: the roster adds two entries that give hosts only and hold no secret. `claude-code` is `api.anthropic.com` and `platform.claude.com`, which a `/login` inside a box and Remote Control need: the token exchange and refresh go to `platform.claude.com/v1/oauth/token`, and inference, account information and Remote Control go to `api.anthropic.com`. `claude-ai-connectors` is `mcp-proxy.anthropic.com`, kept apart and opt-in because the connectors reach the user's Drive, Slack and Notion data. Out of the library: `claude.ai`, which a box never contacted because the sign-in pages open on the host, and `storage.googleapis.com`. A box that gets its token from `claude setup-token` needs only `anthropic-oauth-token`. Telemetry and the updater need no host: the package's wrapper sets `DISABLE_AUTOUPDATER=1`, and a refused telemetry call does no harm. Evidence: two probes of a box on 0.8.0-dev.778 with a real token, run on the macOS host (gominimal/inbox#1328). A `/login` in a box leaves its credentials unsealed in `~/.claude/.credentials.json`; sealing them is gominimal/arch#214. -->
    <!-- Owner ruling, Karl, 2026-12-03 (#3972): the `github` entry adds `release-assets.githubusercontent.com` as a host with no credential, because a release download on github.com redirects there with a pre-signed URL that needs no token. The GitHub module's host set, to which the proxy sends the token, does not change. `service_library_module_entries_name_a_module` checks that a module's entry lists none of the module's own hosts. -->
    <!-- fixed-token upstreams only; an upstream whose client signs in through OAuth with expiring tokens needs a module (Non-goals) -->
  - IF `<id>` names an entry of the Service Library whose secret is a deep module's sign-in, or an entry without a secret, and no rule is given, THEN THE SYSTEM SHALL refuse the command before reading the value. The refusal of a sign-in names `min auth login`. The refusal of an entry without a secret names `network.uses` and `--allow-service`.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_library_name_refusals
  - IF `<id>` names an entry of the Service Library, whatever its secret, and a rule is given, `--authority` with `--header` or `--basic-auth`, THEN THE SYSTEM SHALL refuse the command before reading the value, with exit 3, and name the flags, say that the library sets the entry's rule, and tell the person to store a rule of their own under another name.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_library_name_refusals
    <!-- unwanted; printed text. A rule flag given without the flags it needs (`--authority` alone, or `--header` without `--authority`) is a usage error, exit 2, for any name, before this check. -->
    <!-- Owner ruling, Karl, 2026-12-05, agreed with Norrie and Mike: `min secret set` has no `--service`. A name of a stored-secret entry gets that entry's rule, and the entry's name is the item the derived grant references (BEP-103). A library name with rule flags is refused, so one name never carries two rules. -->
  - WHEN `min secret list` lists an item whose identifier is the name of a stored-secret service THE SYSTEM SHALL name the service and say whether the item's rule sends the value only to the entry's authorities, in the entry's injection form, with header names compared in any case.
    tier:   T0
    verify: cargo nextest run -p minimal secret_list_marks_service_items
  - IF `<id>` names an entry that holds hosts only THEN THE SYSTEM SHALL refuse the command before reading the value and say that the service has no secret.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_service_without_secret_refused
  - IF `<id>` names an entry of the Service Library and `--store` names a store other than the host's native store THEN THE SYSTEM SHALL refuse the command before reading the value, and say that a service resolves to an item of the native store.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_library_name_refuses_non_native_store
    <!-- unwanted; printed text. The derived grant references the item in the default store of `min secret` (BEP-103), so a rule for an item in another store would be unused -->
  - IF a rule flag is given and `<id>` holds `*`, `?`, `[`, `{` or `\` THEN THE SYSTEM SHALL refuse the command before reading the value, and say that the identifier holds a character that a rule cannot name.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_rule_refuses_id_with_glob_character
    <!-- unwanted; printed text. The rule that `min secret set` writes has the identifier as its `id_glob`, and the glob reads these characters as a pattern. A rule that names exactly one item lets `min secret rm` (BEP-053) tell it from a pattern rule -->
  - IF the configuration reader refuses the rule that `min secret set` writes (BEP-034) THEN THE SYSTEM SHALL refuse the command, naming what the rule names, before reading the value and before writing the item or the rule.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_refuses_deny_set_rule_before_reading_value
  - WHEN `min secret set <id>` replaces a rule for `<id>` whose fields differ, with a terminal attached and without `--yes`, THE SYSTEM SHALL show the current and the new fields and replace the rule only on confirmation.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_shows_rule_change_and_asks
  - IF `min secret set <id>` replaces a rule whose fields differ, with no terminal attached and without `--yes`, THEN THE SYSTEM SHALL refuse the command, write neither the item nor the rule, and name `--yes` as the way to accept the change.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_rule_change_without_tty_needs_yes
  - WHERE the command carries `--yes` THE SYSTEM SHALL replace a rule whose fields differ without asking.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_yes_replaces_rule_without_asking
  - WHEN `min secret set <id>` replaces a rule for `<id>`, on confirmation or with `--yes`, THE SYSTEM SHALL keep that rule's `store`.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_yes_replaces_rule_without_asking_keeps_store
  - IF `min secret set <id>` is run with a rule flag and `<id>` holds `*`, `?`, `[`, `{` or `\` THEN THE SYSTEM SHALL refuse the command before it reads the value, so that the rule's `id_glob` names that item and no other.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_refuses_a_pattern_character_in_a_rule_id
  - IF storing the item fails THEN THE SYSTEM SHALL restore the rule to its state before the command and report that storing the item failed.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_item_failure_restores_rule
  - IF storing the item fails, and the secret store can still hold the new value for `<id>`, THEN THE SYSTEM SHALL try to remove the item for `<id>` after it restores the rule, so that the new value never stays under the restored rule.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_failed_store_that_left_new_value_removes_item
    <!-- unwanted; raised in review on 2026-12-02. The store adds the new item before it deletes its staging copy. When only the staging delete fails, the live item already holds the new value and the command reports an error. The restored old rule would send that value to the old authorities. A report of the removal follows BEP-098 -->
    <!-- the rule is never left for an item that is not stored. A failure to write the rule is not restored the same way: BEP-093 stores the item, and the file follows spec 33 -->
  - WHEN `min secret set <id>` is run with no rule flag THE SYSTEM SHALL store the value and leave any rule for `<id>` unchanged.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_without_rule_flags_leaves_rule_unchanged

- **BEP-093** IF `min secret set <id>` cannot write the rule to the user-level client configuration, and no rule applies to `<id>`, THEN THE SYSTEM SHALL ask the person whether to store the item anyway, and store it only on a yes.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_asks_before_storing_when_rule_file_cannot_be_written
  <!-- unwanted; decided 2026-12-02. CFW-004 prints the lines to add before the question. A yes stores the item, and the command exits as CFW-003 and CFW-008 say. The question keeps the item and its rule from parting without the person's consent. With no rule, no value goes anywhere, so `--yes` can answer it -->
  - IF the person answers no THEN THE SYSTEM SHALL fail the command and leave the item and any existing value for `<id>` as they were. The message SHALL say that `min` stored nothing and tell the person to add the lines and run the command again.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_declined_store_leaves_item_and_value_unchanged
  - IF BEP-093 applies, and the command has no terminal or runs with `--no-input`, and the person did not pass `--yes`, THEN THE SYSTEM SHALL fail without asking, leave the item and any existing value for `<id>` as they were, and name `--yes` as the way to store the item anyway.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_without_terminal_needs_yes_to_store_without_rule
    <!-- unwanted; the AGENTS.md rule for a prompt without a terminal, which also covers `--no-input`. It matches the failure for a changed rule that BEP-079 already has -->
  - WHERE the person passes `--yes` and BEP-093 applies THE SYSTEM SHALL store the item without asking.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_yes_stores_item_without_asking_when_rule_file_cannot_be_written

- **BEP-095** WHEN BEP-093 asks the person THE SYSTEM SHALL say in the question that the rule is not written, and that no box uses the item until the person adds the rule.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_question_says_item_is_unused_without_rule
  <!-- event-driven; printed text. The rule that applies is the merge of the user and organization configurations, so an organization rule for `<id>` counts. The person learns that a stored item has no effect yet. CFW-004 gives the rule to add. When storing the item fails after a yes, the command reports the failure. No rule was written on this path, so none is put back -->
  - WHEN `min secret set <id>` cannot write the rule, and the rule that applies to `<id>` has the same fields, THE SYSTEM SHALL store the item without asking and tell the person on standard error that the existing rule already has those fields.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_says_existing_rule_already_has_the_fields
    <!-- event-driven; printed text. The new value goes to the same authorities as the old one, so nothing is exposed and the person has nothing to add -->

- **BEP-096** IF `min secret set <id>` cannot write the rule to the user-level client configuration, and the rule that applies to `<id>` has different fields, THEN THE SYSTEM SHALL ask the person on a terminal whether to store the item anyway, say in the question that the existing rule sends the new value to its own authorities, name them, and store the item only on a yes.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_question_names_old_authorities_for_differing_rule
  <!-- unwanted; printed text. The proxy sends an item's value to the authorities of its rule. A yes stores the new value under the old rule, so it goes to the old authorities, which the person asked to replace. The question says so, so that the person decides knowing it. `--yes` does not answer this question, because it would send a new secret to an old host without the person seeing the authorities. I chose that, and the author can change it -->
  - IF the person answers no THEN THE SYSTEM SHALL fail the command and leave the item and any existing value for `<id>` as they were. The message SHALL say that `min` stored nothing and tell the person to add the lines and run the command again.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_declined_differing_rule_store_leaves_item_and_value_unchanged
  - IF BEP-096 applies and the command has no terminal or runs with `--no-input` THEN THE SYSTEM SHALL fail without asking and leave the item and any existing value for `<id>` as they were, even when the person passed `--yes`. The message SHALL say that `--yes` does not answer this question and tell the person to add the lines to the file and run the command again.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_differing_rule_without_terminal_fails_even_with_yes

- **BEP-098** IF `min secret set <id>` fails to store the item, and putting back the rule that it replaced also fails, THEN THE SYSTEM SHALL try to remove the item for `<id>` from the secret store.
  tier:     T0
  verify:   cargo nextest run -p minimal secret_set_failed_store_and_failed_restore_removes_item
  <!-- unwanted; raised in review on 2026-12-02, the author chose removal. The new rule is in force and the item still holds its old value, so `min` would send the old value to the new rule's authorities. With no item, nothing is sent. The cost is that the old value is gone -->
  - IF BEP-098 applies and the removal succeeds THEN THE SYSTEM SHALL tell the person on standard error that the command failed, that it removed the item, which file holds the rule that was not put back, and to run `min secret set <id>` again.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_restore_failure_message_names_file_and_next_step
  - IF BEP-098 applies and the removal fails THEN THE SYSTEM SHALL tell the person on standard error that `min` failed to remove the item and that the item can still send its old value to the authorities of the rule in that file. The message SHALL name the file and tell the person to run `min secret rm <id>`.
    tier:   T0
    verify: cargo nextest run -p minimal secret_set_removal_failure_message_names_rm_command
    <!-- unwanted; the remaining risk when both steps fail. The message states only what `min` knows, and the command exits non-zero -->

- **BEP-099** THE SYSTEM SHALL hold in `min` one library of named services. Each entry holds the exact hosts of one service and at most one secret form.
  tier:     T0
  verify:   cargo nextest run -p client-config service_library_entry_holds_hosts_and_one_secret_form
  <!-- ubiquitous; gominimal/inbox#1328, gominimal/arch#209 (Service Library). A secret form is a variable name, with either the authorities and injection form of a stored secret or the deep module whose sign-in it uses. The library is built into `min`, so a user trusts an entry as the binary. It holds public services only. Two secret forms of one provider are two entries -->
  - THE SYSTEM SHALL read the library from the `min` binary alone, and never from a project file, a loadout, a Box Spec or the client configuration.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_is_not_read_from_project_or_loadout
    <!-- ubiquitous; a source that its author controls would let that author choose where a secret goes (AT25) -->

- **BEP-100** WHEN `min` is built, and WHEN `min` loads the library, THE SYSTEM SHALL check each entry and refuse a library that fails a check.
  tier:     T0
  verify:   cargo nextest run -p client-config service_library_checks_refuse_a_bad_entry
  <!-- event-driven; the sub-bullets are the checks. A bad entry is a release defect, so the build fails first and the load check protects a binary that skipped the build check -->
  - THE SYSTEM SHALL require every host and every authority of an entry to be an exact name, and to be outside the fixed deny set of the proxy.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_hosts_are_exact_names_outside_deny_set
  - THE SYSTEM SHALL require the injection form of an entry to be one that the proxy allows.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_injection_form_is_allowed
  - THE SYSTEM SHALL mark an authority that two entries share, in both entries, as an alternate form of one provider.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_marks_shared_authority_as_alternate_form
    <!-- ubiquitous; `claude-code-oauth-token` and `anthropic-api-key` share `api.anthropic.com`, so a user who registers one sees the other as the same provider -->
  - THE SYSTEM SHALL require the host set and the injection form of every entry to match a reviewed list of those values for each name, so that a change to an entry shows in review.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_matches_reviewed_list
    <!-- ubiquitous; AT28. A wrong host in an entry sends the secret of every user who registers it after that release to the wrong host. The reviewed list makes the change visible -->
  - WHEN a release withdraws an authority from an entry as wrong, THE SYSTEM SHALL add that authority to the fixed deny set in the same release.
    tier:   T0
    verify: cargo nextest run -p minimal withdrawn_library_authority_joins_deny_set
    <!-- event-driven; AT28, gominimal/arch#209. Every `min` and proxy of that release or a later one then refuses a rule that names it. A proxy from an earlier release honours the rule until it is replaced, and the release note says to rotate the secret -->
  - THE SYSTEM SHALL require the variable of an entry to be a name that a `[secrets]` entry can have, to be used by no other entry, and to be a variable that the runtime of the box does not use.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_variable_is_valid_and_unique
    <!-- the runtime variables are `PATH`, the `LD_` variables, the proxy and trust variables and the `GIT_` variables -->

- **BEP-101** THE SYSTEM SHALL include in the library an entry for each of `github`, `anthropic-api-key`, `claude-code-oauth-token`, `cloudflare-api-token`, `linear-api-key` and `sentry-auth-token`.
  tier:     T0
  verify:   cargo nextest run -p client-config service_library_ships_the_named_roster
  <!-- ubiquitous; the roster of 0.8.0 is owner ruling, Karl, 2026-12-02 and 2026-12-03, in BEP-079's comments. The authorities, header, prefix and variable of each stored-secret entry are in BEP-079, and the roster changes only by an owner ruling. The two Anthropic entries differ in the header, as Claude Code sends the two credentials in different headers -->
  - THE SYSTEM SHALL give the `github` entry the deep module of the GitHub sign-in and no host of the module.
    tier:   T0
    verify: cargo nextest run -p client-config service_library_github_entry_names_module_and_no_host
    <!-- ubiquitous; the host set of a deep module stays the module's own (Gatehouse §6.10), and the service takes it from there -->

- **BEP-102** WHEN a box names a service in `[network] uses` THE SYSTEM SHALL add each name of the host set of that service to the `egress.allow_dns_hosts` of the expanded spec, whatever the user policy decides about the name, and unless the egress of the box already admits the name. The user policy decides each name as a `setBoxEgress` request (spec 32, UPOL-203), and the verdict marks it (UPOL-216).
  tier:     T0
  verify:   cargo nextest run -p mfile uses_adds_service_hosts_to_allow_dns_hosts
  <!-- event-driven; gominimal/arch#209 (Named services). The host set is the hosts of the entry and the authorities of its secret. The name resolves on the client after the last layer, so the expanded spec, the projection and the proxy hold literal hosts and no service name -->
  - WHERE the user policy gives a host of the service the outcome Ignored, THE SYSTEM SHALL keep the host in the expanded spec and send it to the daemon as an Ignored verdict, and the daemon SHALL leave out that host only. The other hosts and the grant of the service stay unless their own decisions leave them out (spec 32, UPOL-205, UPOL-226).
    tier:   T0
    verify: cargo nextest run -p minimal uses_ignored_host_sent_as_ignored_verdict
    <!-- event-driven; a host that the egress does not yet admit is a `setBoxEgress` request of the project or the loadout that names the service. The grant has its own request (BEP-105 to BEP-108) -->
  - WHERE the egress of the box admits every name, THE SYSTEM SHALL add no host and write no egress rule.
    tier:   T0
    verify: cargo nextest run -p mfile uses_adds_nothing_where_egress_admits_every_name
    <!-- optional-feature; a `host_ip` box with no egress section admits every name today -->
  - IF a service would add a name to a box that can declare no name rule THEN THE SYSTEM SHALL refuse the expansion with exit 3, as the validation of a declared grant refuses a literal name (BEP-008).
    tier:   T0
    verify: cargo nextest run -p mfile uses_refused_for_box_that_cannot_declare_name_rules
  - IF `uses` names a service that the library does not hold THEN THE SYSTEM SHALL refuse the expansion with exit 3 and list the names the library holds.
    tier:   T0
    verify: cargo nextest run -p mfile uses_unknown_service_refused_with_known_names
  - IF a layer sets `network.mode` to `none` and sets `uses` to name a service, in the same layer or in a more specific one, THEN THE SYSTEM SHALL refuse the expansion with exit 3.
    tier:   T0
    verify: cargo nextest run -p mfile uses_refused_in_network_none
    <!-- unwanted; a `none` box has no reach, no certificate authority and no grant, as BEP-009 states for a runtime grant. A `uses` that an earlier layer set is cleared by the `none` layer, as BOX-048 states, and by `--network none`, as BCLI-087 states -->

- **BEP-103** WHEN a box names a service that has a secret form in `[network] uses` THE SYSTEM SHALL derive one grant for it under the variable of the entry.
  tier:     T0
  verify:   cargo nextest run -p mfile uses_derives_one_grant_per_service_secret
  <!-- event-driven; a derived grant is a requirement as a declared one is, so every refusal for a grant applies to it. The grant is a broker grant with the scopes and mode of the entry when the secret is a deep module's, and otherwise a store reference to the item whose identifier is the service name, in the default store of `min secret`. The authorities and injection form come from the rule for the item, as for any store reference -->
  - WHEN the `github` entry derives a grant THE SYSTEM SHALL give the grant `mode = "user"`, whatever the type of the box.
    tier:   T0
    verify: cargo nextest run -p mfile github_service_gives_the_derived_grant_its_mode
    <!-- event-driven; the service supplies the mode, not the Box Type, so a box of the type `box`, which gives a grant no mode, holds a grant it can redeem. A declared grant of the same variable replaces the derived one, so its own `mode` wins -->
  - WHERE `[secrets]` holds a `broker` or `store` entry of the same variable name, THE SYSTEM SHALL derive no grant and still add the hosts of the service.
    tier:   T0
    verify: cargo nextest run -p mfile declared_grant_beats_derived_grant
    <!-- optional-feature; a declared grant beats a derived one. A box then holds a narrowed GitHub token and takes the hosts of the module by name -->
  - IF `[secrets]` holds a `client_env` entry of the variable name of a derived grant THEN THE SYSTEM SHALL refuse the expansion with exit 3, naming both.
    tier:   T0
    verify: cargo nextest run -p mfile derived_grant_conflicts_with_client_env_of_same_name
  - THE SYSTEM SHALL give a service no key of `network` other than the hosts and the grant.
    tier:   T0
    verify: cargo nextest run -p mfile service_sets_no_mode_and_no_steering

- **BEP-104** IF the grant that a service derives needs a sign-in, an item or a rule that the user does not hold THEN THE SYSTEM SHALL refuse the creation with exit 3 and name the command that supplies it.
  tier:     T0
  verify:   cargo nextest run -p minimal derived_grant_without_credential_names_command
  <!-- unwanted; printed text. The command is `min auth login` for `github`, and `min secret set <name>` for a stored secret. BEP-092 already refuses a store reference whose item the store lacks, and this requirement extends it to the sign-in and the rule. A rule that registers other authorities or another injection form than the entry is refused the same way, so an item that is registered for other hosts never counts as the service's secret. The message states the situation and one command, as the AGENTS.md rule asks -->
  - WHERE the rule for the item lacks an authority that the entry has, THE SYSTEM SHALL use the rule as written and tell the person which authority is missing.
    tier:   T0
    verify: cargo nextest run -p minimal derived_grant_uses_rule_as_written_and_names_missing_authority
    <!-- optional-feature; the rule is the user's own, and the hint is the only effect -->
  - IF the grant that a service of the box's own `network.uses` derives is the GitHub sign-in, and the user does not hold a GitHub sign-in or the host cannot register the box with a proxy, THEN THE SYSTEM SHALL leave the grant out, add the hosts of the service, and create the box.
    tier:   T0
    verify: cargo nextest run -p mfile uses_derives_no_github_grant_without_a_sign_in_or_a_proxy
    <!-- unwanted; `min init` writes `uses = ["github"]` for a repository on github.com, so every contributor's box names the service, and one who never signed in still gets a box. The box starts with no token and no message before its shell. When git then needs a GitHub credential, BEP-015's hint names `min auth login`. A declared `[secrets]` grant keeps the refusal, as the user wrote it. A loadout's service follows the next requirement. -->
  - IF the grant that a service of a selected loadout's `network.uses` derives is the GitHub sign-in, and the user does not hold a GitHub sign-in or the host cannot register the box with a proxy, THEN THE SYSTEM SHALL leave the grant out, add the hosts of the service, and create the box.
    tier:   T0
    verify: cargo nextest run -p mfile loadout_github_service_takes_hosts_without_a_sign_in
    <!-- unwanted; `min` writes a `default` loadout that names `github` into an empty loadouts directory, so every new user's box names the service through a loadout, and one who never signed in still gets a box. It decides the grant as the requirement above decides it for the box's own `uses`. A host that no proxy serves still leaves the loadout's service out whole (BOX-241) -->
  - IF the GitHub sign-in grant comes only from the service of a selected loadout, and a rule or default denies the sign-in for the project, the person declines it at the question, or the creation cannot ask and nothing decides it, THEN THE SYSTEM SHALL leave the grant out, add the hosts of the service, and create the box.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_github_grant_is_left_out_unless_approved
    <!-- unwanted; printed text, on stderr of a start that cannot ask, and in the log at a terminal or under `min dash`. The default loadout names `github`, so a person who never asked for the token in this project must not lose the box over it. The question is asked before the expansion, so a no changes the grant and not the start; a yes is not asked again at the approval. For an undecided sign-in the printed lines give the rule that approves it, unless a rule asks at every creation or no rule can name the project path. The box's own `uses` and a declared `[secrets]` grant keep the approval's refusals, as the project wrote them. The exact text is pinned in the test -->

- **BEP-105** THE SYSTEM SHALL create a box that holds a `[secrets]` credential only in a project that the user approved for that credential.
  tier:     T0
  verify:   cargo nextest run -p minimal box_holds_credential_only_in_approved_project
  <!-- ubiquitous; gominimal/inbox#1327, gominimal/arch#209 (Approval of a credential for a project). The grant puts a credential into the hands of the code that runs in the box, so the project matters and the file that asked for the grant does not. It covers a sealed grant and a `client_env` value, from the project, from a loadout and from a service. An `[env_vars]` variable that inherits a client value is not a `[secrets]` entry, and the user policy lists for client variables decide it. Today a project grant needs no approval, so this requirement changes every creation that holds a credential. Where no rule and no default speaks, the creation asks, and off a terminal it is refused (BEP-107, BEP-108). The rollout is an open question below -->

- **BEP-106** THE SYSTEM SHALL record the user's approval as rules on `accessBoxCredential` in the user policy file (spec 32), and the organization's approval in `[credential-rules]` of the organization configuration, and read both, and never read either from a project file.
  tier:     T0
  verify:   cargo nextest run -p client-config credential_rules_are_read_from_user_policy_and_org_only
  <!-- ubiquitous; the user policy file keeps the user's rules, and an organization's table is in its client configuration until an organization has a policy file of its own. Spec 32 states the user's rule (UPOL-188 to UPOL-192). gominimal/inbox#1327 puts the table in the user `config.toml`. The architecture of 2026-12-02 puts it in the policy file, because it is policy and not registration. I followed the architecture -->
  - IF a project file contains `[credential-rules]` THEN THE SYSTEM SHALL ignore it and warn.
    tier:   T0
    verify: cargo nextest run -p client-config project_credential_rules_ignored_with_warning
    <!-- unwanted; AT7. A cloned spec must not approve its own credential -->
  - THE SYSTEM SHALL name a project in a rule of the organization's table by one exact absolute path, with `~` as the home directory, and compare it with the root of the project after it resolves symbolic links.
    tier:   T0
    verify: cargo nextest run -p client-config credential_rule_project_is_exact_resolved_path
  - IF a rule of the organization's table names a project with a pattern or a relative path THEN THE SYSTEM SHALL refuse the configuration with exit 3.
    tier:   T0
    verify: cargo nextest run -p client-config credential_rule_pattern_or_relative_project_refused
    <!-- unwanted; either form would approve whatever is cloned there later. The user's policy file has no such limit (the next sub-bullet) -->
  - IF a rule of the organization's table has `action = "allow"` and does not name a project THEN THE SYSTEM SHALL refuse the configuration with exit 3.
    tier:   T0
    verify: cargo nextest run -p client-config credential_rule_allow_without_project_refused
    <!-- unwanted; a rule with no project speaks for every project and may only ask or deny. No rule then approves a credential for whatever is cloned next -->
  - THE SYSTEM SHALL apply a rule of the user policy file on `accessBoxCredential` as it applies any other rule of that file, with no limit on the principal of the rule.
    tier:   T0
    verify: cargo nextest run -p minimal user_policy_credential_rule_has_no_principal_limit
    <!-- ubiquitous; decided 2026-12-07 with spec 32. The policy does not single out one action. The user owns the risk that a pattern approves whatever is cloned there later, and the user-policy reference page warns of it (UPOL-223). The organization's table keeps its limits above -->

- **BEP-107** THE SYSTEM SHALL decide the action for a credential in a project from the outcome of the user's policy (spec 32) and from the organization's `[credential-rules]` table. A `deny` of either SHALL hold against everything. Otherwise an `ask` of either SHALL hold, and otherwise an `allow` of either. A request that no rule of the user's policy matches SHALL NOT count as a vote. The `action_for_unspecified` of the organization's table SHALL count as the table's vote wherever no rule of the table speaks, so a default of `ask` holds against a rule of the user's policy that allows.
  tier:     T0
  verify:   cargo nextest run -p client-config credential_decision_deny_then_ask_then_allow
  <!-- ubiquitous; the architecture's Deciding a credential, with the user's table replaced by the Cedar policy of spec 32. There a plain `forbid` is a deny, a `forbid` with `@effect("ask")` is an ask and a `permit` is an allow. A plain `forbid` beats an ask rule, an ask rule beats an ignore rule, and an ignore rule beats a `permit` (UPOL-183). In the organization's table the rules that speak are the rule for this project and any rule that names no project -->
  - THE SYSTEM SHALL match a rule to a credential exactly, at the breadth that the box would hold, so that an approval of a narrowed credential does not cover a wider one, and SHALL treat GitHub scopes that give the same token as the same credential, whatever their spelling.
    tier:   T0
    verify: cargo nextest run -p client-config credential_rule_matches_exact_breadth
    verify: cargo nextest run -p client-config credential_deny_holds_for_every_spelling_of_one_github_token
    <!-- ubiquitous; gominimal/arch#209. An un-narrowed GitHub grant is a different credential from a narrowed one, as the scopes and mode differ. A wider scope is a new question. This matters when an entry sets its own `[secrets]` and an inherited `uses = ["github"]` derives the un-narrowed grant (BOX-242). In spec 32 the two have different `BoxCredential` ids (UPOL-188) -->
  - WHERE the user's policy gives a credential the outcome Ignored THE SYSTEM SHALL leave the credential out, unless the organization's table denies it. An `ask` of the organization's table does not change an Ignored outcome, but it holds against an `allow` of the user's policy.
    tier:   T0
    verify: cargo nextest run -p minimal ignored_credential_left_out_unless_org_denies
  - WHERE no rule of the organization's table speaks, THE SYSTEM SHALL add the `action_for_unspecified` of that table. Where nothing speaks, neither the user's policy nor the organization's table, THE SYSTEM SHALL ask. Where only the organization's table speaks with an `allow`, the credential is allowed and the user is not asked.
    tier:   T0
    verify: cargo nextest run -p client-config credential_decision_defaults_then_ask
    <!-- optional-feature; the user's policy has no table default. A default of `ask` is the lack of a rule, and a user who wants a default of `allow` writes a `permit` with no principal scope. A `deny` of the organization's table holds against an `allow` of the user's policy -->
  - THE SYSTEM SHALL treat a linked worktree as a project of its own, with its own root and its own decision.
    tier:   T0
    verify: cargo nextest run -p client-config credential_worktree_is_its_own_project
    <!-- ubiquitous; decided 2026-12-07 with spec 32, which identifies a project by its canonical root (UPOL-017). This replaces the coverage that BEP-107 gave a worktree of a rule's repository. A new worktree asks once, and the trust choice of spec 32 makes the answer cheap. A later change can give the project an attribute that a rule matches to cover worktrees -->

- **BEP-108** WHEN the decision of BEP-107 for a credential of a creation is `ask`, whether a rule or the lack of a rule gives it, a terminal is attached, and neither `--no-input` nor `--no-prompt` is given, THE SYSTEM SHALL ask once for each project root and credential, and offer to remember the answer as a rule of the user policy file (spec 32, UPOL-086).
  tier:     T0
  verify:   cargo nextest run -p minimal undecided_credential_asks_once_and_can_remember
  <!-- event-driven; the action `ask` comes from a rule or from no rule (BEP-107). A remembered answer is a write to the user policy file, so spec 33 applies to it when the file is read-only. It is a rule that names the resolved root. A project that the user trusts under spec 32 (UPOL-099) has a `permit` for every action, and is not asked. Under a rule with `@effect("ask")` the question offers no permanent allow (UPOL-184) -->
  - IF the decision of BEP-107 for a credential of a creation is `ask`, and no terminal is attached or `--no-input` or `--no-prompt` is given, THEN THE SYSTEM SHALL refuse the creation with exit 2 and ask nothing. WHERE a rule with `@effect("ask")` of the user's policy holds the decision, THE SYSTEM SHALL name that rule and print no rule to add (UPOL-186, UPOL-187). WHERE the `ask` of the organization's table holds it, THE SYSTEM SHALL name that rule or default of the table and print no rule to add, because a rule of the user's policy cannot change it. Otherwise THE SYSTEM SHALL print the rule to add to the user policy file (spec 32, UPOL-108).
    tier:   T0
    verify: cargo nextest run -p minimal undecided_credential_off_terminal_refuses_exit2
    <!-- unwanted; AGENTS.md: a prompt off a terminal is an immediate error. An agent that runs unattended needs a rule ahead of the creation. Under a rule with `@effect("ask")` the refusal names the rule and prints none to add (UPOL-186, UPOL-187) -->
  - IF the creation of a box whose spec has `pty_enabled = false` cannot ask, and every variable that holds a credential whose decision of BEP-107 is `ask` comes from a service that a selected loadout names or a service of the box's own `network.uses`, THEN THE SYSTEM SHALL create the box without the grants of that credential, keep the hosts of the service, and print a note on stderr.
    tier:   T0
    verify: cargo nextest run -p minimal a_run_that_cannot_ask_leaves_out_an_undecided_grant_it_did_not_declare
    <!-- unwanted; the condition reads the spec and not the command that creates the box. A box with no terminal has no box shell to paint over the lines of its creation, so the note stays on screen. `min task run` and `min box run` create such a box. The note names the credential, what gave it, and why it is undecided, and gives the rule that approves it unless a rule asks at every creation or no rule can name the project path. A credential that the entry's own table or the project's `[secrets]` declares keeps the exit-2 refusal above, as the project wrote it. The left-out grant is out of the checks, the mint and the stored spec alike (BOX-244). The exact text is pinned in the test -->
  - WHEN the decision of BEP-107 is `ask` because the organization's table says `ask`, and no rule with `@effect("ask")` of the user's policy matches, THE SYSTEM SHALL offer only allow once, ignore once, abort and deny permanently.
    tier:   T0
    verify: cargo nextest run -p minimal organization_ask_offers_no_permanent_allow
    <!-- event-driven; spec 32, UPOL-235. A `permit` that the user remembers would not change the outcome, because the organization's `ask` still holds -->
  - THE SYSTEM SHALL check that the user holds the credential of a grant, by BEP-104, before it asks or refuses under BEP-108.
    tier:   T0
    verify: cargo nextest run -p minimal missing_credential_refuses_before_approval_is_asked
    <!-- ubiquitous; without the order, `min` can ask the person to approve a credential and then refuse because none exists -->
  - IF `min` cannot save a remembered answer to the user policy file THEN THE SYSTEM SHALL hold the answer for the current creation, print the lines to add as CFW-004 and CFW-007 say, and create the box only when the answer approves the credential. WHERE the answer denies it, THE SYSTEM SHALL refuse the creation, as BEP-105 requires.
    tier:   T0
    verify: cargo nextest run -p minimal remembered_answer_unsaved_holds_for_this_creation_and_prints_lines
    <!-- unwanted; the author ruled on 2026-12-02 that a read-only policy file is a supported setup. The answer holds for the run and nothing is stored, so the next creation asks again. A denial that cannot be saved still refuses this creation. A write that fails for another reason exits non-zero (CFW-008) after the creation completes -->
  - THE SYSTEM SHALL tell the person in the question which project root and which credential it concerns, and what an approval lets the code of the box do with the credential, at the breadth of the grant.
    tier:   T0
    verify: cargo nextest run -p minimal approval_question_states_project_credential_and_effect
    <!-- unwanted; printed text, on the terminal only, and the question is a prompt that waits for an answer (AGENTS.md). The wording is left to the implementation. A narrowed credential and a wider one are different questions (BEP-107). A GitHub grant whose scopes name more than one repository gets one token with every named permission on each of them (BEP-057), and the question lists each permission the token carries and each repository it carries them on: `a_grant_of_several_repositories_is_asked_for_with_what_its_token_carries` -->
  - WHERE the person chooses to remember the answer, THE SYSTEM SHALL tell the person in the question that the answer applies to later creations in that project for that credential, and that `min` writes it to the user policy file.
    tier:   T0
    verify: cargo nextest run -p minimal approval_question_states_where_remembered_answer_is_kept
  - THE SYSTEM SHALL NOT let `--yes` answer the question, and SHALL refuse the creation with exit 2 as it does with no terminal.
    tier:   T0
    verify: cargo nextest run -p minimal yes_flag_does_not_approve_a_credential
    <!-- ubiquitous; the flag would approve a credential for the project of any script -->
  - IF the user's policy or the organization's table denies the credential THEN THE SYSTEM SHALL refuse the creation with exit 5 and name the rule or the default that denies it, by its `@id` or its position in the file.
    <!-- unwanted; gominimal/arch#209: a `deny` refuses with exit 5, and an `ask` with no terminal refuses with exit 2. The architecture does not say what the exit code is when the person answers no at the question, and that is an open question below -->
    tier:   T0
    verify: cargo nextest run -p minimal denied_credential_refuses_exit5_and_names_rule

- **BEP-109** WHEN a selected loadout names a service whose box can take it THE SYSTEM SHALL add the hosts of the service and derive its grant, as for the box's own `uses`.
  tier:     T0
  verify:   cargo nextest run -p minimal loadout_service_adds_hosts_and_derives_grant
  <!-- event-driven; gominimal/inbox#1327, gominimal/arch#209 (Grants from a loadout). This replaces the first form of the ticket, where a loadout gave a grant and never a host. That grant worked only where the egress already admitted the hosts. The registration stays the user's own rule, so a loadout cannot send a secret to a host that its user did not register -->
  - THE SYSTEM SHALL require the approval of BEP-105 for the grant of a loadout, by the procedure and with the exit codes that a grant of the project has.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_grant_needs_project_approval_like_any_grant
    <!-- ubiquitous; the architecture of 2026-12-02 refuses the creation off a terminal, as for a project grant. The ticket says that an undecided loadout grant is left out with a notice. I followed the architecture, and `--no-loadouts` is the remedy -->
  - IF the user holds no credential for a service of a loadout, or a type constraint, a policy or the mint refuses the grant, THEN THE SYSTEM SHALL refuse the creation as for any other grant.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_grant_missing_credential_refuses_creation
  - WHERE a loadout names a service that has no secret form, THE SYSTEM SHALL add its hosts without a credential question, and say so in the creation output. Each host is a request under the user policy (spec 32, UPOL-203) and asks only when the policy has not decided it.
    tier:   T0
    verify: cargo nextest run -p minimal loadout_hosts_only_service_adds_hosts_and_asks_nothing

## Non-goals

- Caching public artifacts through the proxy: a separate story, not yet filed.
- Presets for Slack, Google Drive, Notion and other services whose clients sign in through OAuth with tokens that expire. A stored secret stops working when its token expires. Each such service needs a module with a sign-in flow and renewal at the proxy, as the GitHub module has, and follows the Anthropic and MCP module epics.
- Anthropic and MCP upstream modules; 1Password, LastPass, `pass` and Bitwarden store backends: follow-on epics reusing this document's module and resolver seams (Gatehouse §6.10 store members lists the roster). This document uses Secret Service for the proxy's own keys on a Linux host with no TPM (BEP-088), and as the host's native store on Linux (BEP-091).
- The Gatehouse-hosted proxy, the enrolled `gateway` helper, the tenant secret store and the revocation feed: [GHI](https://github.com/gominimal/gatehouse/pull/1), Gatehouse §6.10, §6.11, §8.6. With a Gatehouse configured, `min` delegates sign-in, minting and sealing to it; nothing here forecloses that and the envelope is the same.
- An in-box re-mint path for a locally minted member or store handle: none is needed un-enrolled, because both are references resolved at the proxy on each request (BEP-005, BEP-063), and Gatehouse v1.23 closed §14.4 item 7's re-mint surface by construction. A box is re-created only for what a reference cannot cross: the root's expiry and a sealing-key or root replacement (BEP-060).
- Reading every creation under a friendly name: the architecture names it an explicit listing convenience, never what the name means, and gives it no grammar yet; `min box audit <name>` reads one creation (BEP-042).
- HTTP/2 and HTTP/3 through the proxy, and MASQUE: networking design §12 item 10, whose first increment is h2 termination. Until then a client that requires h2 in ALPN, such as a gRPC library, is refused at the handshake (BEP-073), the recorded v1 limit.
- The JVM keystore: out of v1 scope by Gatehouse §6.10's trust-store injection, a recorded limit; a JVM client in a credentialed box needs its own trust configuration.
- The box-zone resolver, DNS-pinned admission, `network.mode` and the `[network]` table's egress fields: [NET](https://github.com/gominimal/minimal/pull/1380) (NET-060, NET-066, NET-072, NET-122). This document owns `[network.bep]` (`steering`, `proxy_env`, `no_proxy`) and `quic443`; the rest of the `[network]` schema is [gominimal/inbox#570](https://github.com/gominimal/inbox/issues/570).
- `min secret` against the Gatehouse tenant store (deposits): Gatehouse §8.6 and the architecture's `min secret` reference; here the noun binds host stores only and refuses `--store gatehouse` (BEP-050), and the two forms share one grammar.
- `min login` as the alias for `min auth login`: the command tree; the daemon-mTLS meaning the verb carries today is retired by NET (NET-109).
- The `:7654` hostname proxy's own parity obligations: NET-069 to NET-071.
- A node-local proxy on a SharedLinux host, inside the escape boundary: Gatehouse §6.10, SharedLinux paragraph.
- The execution-facade lane: a separate design.
- Multi-user hosts: the degraded-mode profile assumes a single-operator host (networking design §7.1).
- Separate users for gvproxy and the VM (formerly BEP-047): [gominimal/inbox#1184](https://github.com/gominimal/inbox/issues/1184). That epic runs gvproxy and the VM as dedicated unprivileged users and moves the egress gate into its own process. The user, mode and opening users of each socket and directory are in the table at `crates/minvmd/testdata/socket-ownership.md`, which a unit test in `crates/minvmd/src/sock.rs` checks. Today the proxy, gvproxy and the VM all run as the operator's login user. A compromised VMM or gvproxy also runs as that user.

## Non-functional requirements

- **BEP-N01** WHILE forwarding an upstream response THE SYSTEM SHALL relay each received chunk to the box before the response completes.
  tier:   T0
  verify: cargo nextest run -p bep streamed_response_is_not_buffered

## Design reasoning

**One document, one repository.** The work is host-side proxy, CLI and
box-spec surface in one workspace. A sibling in the identity plane for the
delegation seam was considered and set aside: the seam is a non-goal linking
GHI, and GHI's own requirements GHI-021 to GHI-029 are being retargeted in that
pull request, not duplicated here. A sibling for coding-agent guidance was set
aside because guidance has nothing to verify.

**Host-OS-neutral requirements, one module and one store bound.** The
redemption, CA, steering and audit requirements are written over "a module's
host set" and "the host keychain" so a second module or a Linux host fits
without rewording. This document instantiates one module, GitHub, and one
store, the host's native store. The epic scoped the first slice of the secrets
plane to one of each. The native store is the macOS Keychain on macOS and
Secret Service on Linux. A macOS-only reading was rejected because it bakes
platform assumptions into the crates the hosted form will import; a generic
store abstraction from day one was rejected because it adds a resolver surface
the demo does not exercise.

**GitHub narrows a member that names repositories.** Both sign-in flows need a `client_id`, so the
client presents the Minimal-published GitHub App, and the App's registration is
the member's ceiling: a GitHub App user token is the App's permissions
intersected with the user's and with the installations the user holds, expires
in 8 hours and renews on GitHub's refresh token, which is why BEP-002 keeps the
refresh material and BEP-069 renews at the proxy. The App must be installed on the
account or organization whose repositories the token should reach, surfaced at
first sign-in. Two alternatives were considered. Enforcing the repository set in
the proxy by mapping request paths to repositories was rejected because
Gatehouse §6.10 rules that the proxy refuses only on its own invariants and
never on endpoint mapping, and because GraphQL and repository-less endpoints
would be unmapped. Having the user create a fine-grained token in GitHub's UI
and paste it to `min` was rejected because it loses "sign in once". The member
is `full` breadth for a grant that declares `github:user-token`, the T28
residual. For a grant that declares repository scopes, the client mints a
`narrow` member. The proxy exchanges the sign-in's token at the §6.4
scoped-token endpoint against the local App under the embedded client secret
(BEP-110). The non-scoped token stays in the host keychain (Gatehouse §14.4
item 7). GitHub enforces the narrowed token, so it also holds for GraphQL and
for endpoints that don't name a repository, which a path mapping misses. One
alternative minted every member `full` and refused a narrower grant until the
operator accepted the wider token. This document rejects that alternative, because the
acknowledgement accepts a wider token than the grant declares, and the proxy
can now get the declared one.
**`source = "broker"` names the local grant.** The grammar is kept so a spec is
unchanged at enrollment; Gatehouse §6.2, §6.3, §8.3 and §6.10 carry the
un-enrolled form. A new source value was rejected because it forces every spec
to be rewritten at enrollment and gives two code paths one job.

**Default steering is `dns`, refused until a resolver exists.** The
architecture's default is `dns` and this document keeps it, so a box spec
written today means the same thing after the resolver lands. The cost is that
every demo box writes `steering = "proxy_env"` explicitly and an unadorned
grant fails at expansion naming the missing resolver (BEP-017). Defaulting to
`proxy_env` now and flipping later was rejected because it changes the meaning
of existing specs at the flip; requiring an explicit mode was rejected because
it privileges neither mode and adds a validation error the architecture does
not have.

**The member is a reference, renewed where it is used.** GitHub revokes the
token and the refresh token at each renewal, so a token copied into a box, a
creation-time snapshot, cannot outlive 8 hours: renewing it on the host kills
the copy. Gatehouse v1.23 makes the member a reference to the sign-in item
(BEP-005), resolved by the proxy per request, and puts renewal at the proxy,
which is the token's only consumer once the client stops presenting it
(BEP-069). Renewal is single-flight per item because the refresh grant is
single-use, persisted before the renewed token is first used, and update-only so
a logout racing a renewal stays a logout. The reference expires with the
root's validity, the lane's ceiling; a shorter clock would bring back the
cliff while protecting little, since each request resolves it and deleting the
item revokes it. The architecture weighed and declined a local re-mint socket,
non-expiring App tokens, and a client timer that re-seals into running boxes
(Gatehouse §14.5, v1.23).

**A revocation names an identity that never returns.** Both failures that
prompted scoped revocation, a box re-created under a used name refused and a
sign-in after logout refused, came from identities that were reused, not from
revocations scoped too widely. So a box gets a UUIDv7 id per creation (BEP-070)
and a sign-in an instance identifier per login (BEP-002), and a revocation
covers exactly the id it names (BEP-071). Scoping by the mint record's position
in the log, by issue time, or by a sign-in field in the sealed context were
each weighed and dropped (Gatehouse §14.5, v1.24): with ids that never return
they scope nothing a plain match does not, and they add envelope fields and a
recording order. Logout revokes by deleting the sign-in item (BEP-044) and
needs no record; destroying a live box writes the one record this mode has
(BEP-043), kept until no value naming the box can be unexpired (BEP-068). A
destroy the proxy cannot record still completes: the withdrawn attachment
(NET-133) already refuses the box's values, so failing the destroy would keep a
box alive the operator asked to remove, and holding the record in the client
would add a queue that protects nothing the withdrawal does not. An id
embedding the name, such as `<name>@<session id>`, was rejected because renaming
a box would change its identity. The two levers are blunt: destroy stops one box
and its workload, and logout stops every reference on the host while the
processes keep running.

**Sign-in and audit verbs.** `min auth login | logout | status` and the `min box
audit` grammar follow the command tree; `login` is the tree's alias for `min
auth login`, and NET retires the daemon-mTLS meaning the verb carries today.
`min auth login` keeps the command tree's shape un-enrolled: the bare verb is
the browser flow wherever one exists, `--device` pins the device flow, and no
other flag is added. Slice one's bare verb runs the device flow because it is
the only flow shipped, and it moves to the browser flow when that lands; a
script that needs the device flow says `--device`, which is what the flag is
for. One verb, one default on both sides of enrollment. The embedded public
secret and its rationale are Gatehouse §6.10's. `min box audit self` is refused
un-enrolled in v1: there is no `identity.sock`, and a relay through minimald to
the proxy is a new socket surface for one verb, so it waits; the architecture
leaves the in-box read path to the local implementation. `--follow` and `--parent` are bound now
and built in a later slice so the grammar does not change under scripts.
**The proxy is its own crate.** The verify lines name `bep`: a host-side crate
beside the switch, with the shipped `:7654` router's head-parsing core shared
or copied as the plan sees fit. Extending the router in place was rejected
because the router runs inside the box host and the proxy must run outside it.
**The proxy runs as the operator.** Keychain items are per user and `min secret
set` writes to the operator's keychain, so the proxy reads as the operator's
login user. Running gvproxy and the VM as dedicated unprivileged users is a
non-goal of this document (see Non-goals).
A proxy user with a keychain of its own was rejected for v1 because the write
path would need a helper channel and the items would fall outside the
operator's Keychain Access view. On macOS the keychain keys on code signature: a
stored item's access control prompts for any binary it does not name, and a
non-exportable key admits only the program that generated it, so a rebuilt
proxy is refused its own keys outright. A release signed with a stable identity
stays the same program across upgrades; a development build does not, and
recovers through the replacement command after each rebuild (BEP-060). That is
a build-time constraint for the plan, not a requirement.
**`[network.bep]` is bound here.** This document owns `steering`, `proxy_env`
and `no_proxy`, and `quic443`, because it introduces them and three
requirements cannot be implemented without them; `network.mode` stays NET's and
the rest of the `[network]` schema waits on the box-spec work. Sequencing the
first slice after that work was rejected because it blocks the demo on a schema
no requirement here needs.
**A steered name fails closed while the proxy is down.** BEP-062 answers
SERVFAIL rather than falling back to real DNS, because a fallback sends the box
direct with no egress re-check and no audit record; `proxy_env` fails closed
for free and `dns` steering is made to match.

**HTTP/1.1 on both legs, with a strict parser.** Substituting a credential
means inserting a header after TLS termination. On HTTP/1.1 that is a parse,
an append and a stream over a self-delimiting head, the parser the audit needs
anyway. On h2 it is full termination: HPACK's dynamic table is shared by every
stream on a connection, so one inserted header means decoding and re-encoding
every header block, and gRPC pins the upstream leg to h2 as well. Networking
design §5.7 therefore rules HTTP/1.1 on both legs in v1 (BEP-073 to BEP-076)
and defers h2 to §12 item 10. The cost it records is h2's immunity to request
smuggling, which is why BEP-077 re-serializes every request and refuses
ambiguous framing: a desync between the proxy's parser and the upstream's
would carry a request past the audit and the authority pinning.

**Direct presentation to GitHub is a requirement, verified against GitHub.**
The sealed value is not a GitHub token, so GitHub refuses it. Keeping that as
BEP-027 costs a network test run under `--run-ignored`; dropping it to a
consequence in Security considerations, or verifying it by token-format alone,
was set aside in favour of the observable the story states.

**`NO_PROXY` carries the local zone by default.** `.min.internal`,
`host.min.internal`, loopback and the spec's `no_proxy` entries, so local and
in-box traffic never touches the proxy while everything else non-credentialed
is refused `off_module`, which is the privacy-preferring mode's stated
behaviour. Declaring only the spec's list was rejected because a box that omits
`.min.internal` loses peer previews by name while `proxy_env` is set.

**The audit log is hash-chained, and the record is the F12 shape.** Append-only
alone was the cheaper option and its residual, host-root edits, is T31's
accepted residual on a single-operator host. Chaining was chosen so the format
does not change when the enrolled helper needs F12's chained audit; what a bare
chain detects is an edit not followed by recomputation (BEP-049). Anchoring the
chain, an HMAC over each record under a keychain-held key with `min doctor`
checking the last recorded head, was considered and set aside for v1: it adds a
second keychain key and a doctor-recorded head to defend against the operator's
own root, which T31 already concedes; it is the shape to revisit when the
enrolled pipeline lands. Records carry the F12 fields with `kind`, so a box's
trail reads the same in both modes, and the client's mints and a destroyed
box's revocation are recorded in the same chain (BEP-067). Segments rotate at a size bound with the
chain continued across them (BEP-068), because an unbounded log fills a laptop
disk.

**The redemption decision is pure, and proved at T2.** Every check in BEP-019 to
BEP-025, BEP-031, BEP-058 and BEP-064 is a decision over owned values, and the
tier constrains the code: the decision is one function, separate from the TLS
and socket shell, with authorities interned as small ids so Kani can exhaust
host sets of at most four authorities and two members. Expansion validation
(BEP-008, 009, 017, 036, 056, 057), name constraints (BEP-013), upstream
validation (BEP-055), audit secrecy (BEP-040) and the hash chain (BEP-049) are
property-tested at T1 or T2 for the same reason; T1 adds `proptest` to the
workspace as a dev-dependency. T3 was refused: the repository has no Lean
project, so any T3 is also a toolchain and a CI lane. Two invariants stay at T0
by design: no plaintext credential in the box is a placement property the e2e
observes directly in the box's environment and filesystem (BEP-002, BEP-007,
BEP-033), and unattended key and store access confined to the proxy identity is
enforced by keychain access control rather than by a decision function this code
owns (BEP-014, BEP-051, BEP-059), so a property test would restate the
keychain's contract. The same holds for the TPM and Secret Service (BEP-088,
BEP-089): the key's attributes and the authorization value are the store's
contract. The one decision this code owns there is the store choice. Its
inputs are whether the TPM works, the state of the keyring, and whether a key
is already held. Example tests enumerate those few states in full, so a
property adds nothing.

**Three-layer CA, keys in the keychain.** A self-signed root as the injected
anchor, a keychain-held signing CA that rotates freely, and per-hostname leaves
is the reading of the per-host intermediate Gatehouse §6.10 records; the
un-enrolled key lifecycle it states is bound as BEP-059 to BEP-061. The name
constraints sit on the root itself (BEP-013). Two alternatives were set aside.
Constraints on the signing CA alone bind only while the proxy presents that
certificate, so a certificate the root signed directly would validate
unconstrained. Anchoring boxes on the constrained signing CA instead needs
partial-chain validation, which OpenSSL's own `verify` and stock Node lack;
constraints on a self-signed anchor are enforced by OpenSSL, Go and rustls, and
signing-CA rotation stays invisible to boxes. Injection writes the bundle and
the hashed directory both (BEP-011), because each form is read by stacks the
other misses. Requirements state only the observables.

**`min secret` is the store's front door.** The grammar and the `list` row are
the architecture's `min secret` reference; this document binds the host-store
form and refuses the tenant-store one. Without the verb an item created outside
`min` carries no access-control entry for the proxy, so every redemption
prompts on the host and a store reference is unusable from an unattended box.
Replacing an item is rotation: the proxy reads per request (BEP-033), so no
restart is needed.
`min secret set` also writes the rule when it gets one (BEP-079). One command
then stores a key and says where the proxy sends it. The alternative was a
rule the operator edits by hand. We set it aside because a missing or mistyped
rule leaves a stored key that no box can use. The verb writes only the
user-level configuration. The organization configuration is not the
operator's, and the proxy ignores a project rule (BEP-037). `min secret set <name>`
copies the entry of the Service Library that has that name. A stored-secret entry covers only a service that takes a
fixed token. A service that signs in through OAuth needs a renewal that no
stored value can give. An entry's name gives its provider and the form of
its credential, because the form decides the header. Anthropic has two entries
because Claude Code sends an API key and a token in different headers. With one
entry, one of the two travels in a header the proxy never fills. The entries
give the API hosts that a client of the credential's environment variable
calls. The presets gave MCP hosts, which a client of that variable never
calls, so Karl ruled them out of 0.8.

**One name, one approval, and the loadout.** Decided on 2026-12-02 by the architecture of gominimal/arch#209, in the owner rulings that gominimal/inbox#1327 and #1328 cite. Reaching a service took three acts. The user wrote a rule for its secret, a grant, and each of its hostnames. A library entry joins the three under one name (BEP-099 to BEP-104). The library is part of the `min` binary, so a user can rely on an entry as on the binary, and no project file or loadout can choose where a secret goes. A box that names a service gets its hosts, because the box named it. The first form of #1327 gave a loadout a grant and never a host. That worked only where the egress already admitted the hosts, so a loadout now brings the hosts of its service (BEP-109 and spec 29). A holder of a credential is a project, so one approval covers every layer that asks (BEP-105 to BEP-108). An organization's table with no project may only ask or deny. Otherwise a cloned project could inherit an approval. The user's policy file has no such limit (spec 32). The architecture puts the approval in the user policy file, because it is policy, and the ticket puts it in `config.toml`. I followed the architecture, as the Cedar file of spec 32 replaces the policy file. An undecided loadout grant refuses the creation off a terminal, as a project grant does. The ticket says the grant is left out with a notice. I followed the architecture, and the author can change it. A run that cannot ask is the exception: it leaves out an undecided grant that only a loadout or a service of `network.uses` gives, with a note on stderr, because the project did not declare that grant and a run prints lines that stay. A grant the project declares still refuses the run.`--yes` never answers the approval, because a script would approve every project. The library sits in the `client-config` crate, which `mfile` and `bep` both depend on. Expansion resolves a service name in `mfile`, and `min secret set` copies an entry into a store rule, which `client-config` already holds. The deny set belongs to `bep`, so the checks take it as an argument, as the store rules do.

**Prior art.** The `docs/spec-credential-lane` branch's policy gate, resolver
seam, `min session credentials` review surface and the "tasks stop mapping
credentials" fix carry over in intent; its lane endpoint, bearer token store and
path-segment selector do not, because reachability was the authorization and
Gatehouse §12.11 dismissed that shape. The shipped `:7654` Host-header router
is the closest code; the proxy stands beside it as its own crate.

**Linux keys: the TPM first, Secret Service after.** In BEP-014 and BEP-059,
the host's hardware key store is the Secure Enclave on macOS. On Linux it is a
TPM 2.0. The experiment on
[#2436](https://github.com/gominimal/minimal/issues/2436) ran on a cloud VM
with a virtual TPM and on Lima with `swtpm`. A TPM 2.0 key did the sealing
key's ECDH and the ECDSA of the signing CA. The TPM refused to duplicate the key,
and the key survived a reset. Secret Service holds software keys and has no
control per program. It works only in an unlocked desktop session. So the
proxy uses the TPM where it can. On a desktop host with no usable TPM, it uses
Secret Service (BEP-088). In a session with no Secret Service, it uses the
encrypted file store that "Store items on Linux" describes.

We did not choose a refusal to start without a TPM. The architecture asks for
hardware custody only where the host offers it, and many developer machines
and VMs have no TPM. The cost is that BEP-014 and BEP-059 do not hold for a key in
Secret Service, and BEP-090 reports each such key. The proxy chooses the store when it generates a
key, and never at a start (BEP-089). A key in another store is a replacement.

A TPM key is a blob in a file that only that TPM can load. We did not choose
persistent handles in the TPM. A TPM has few of them, and they need the owner
authorization too. So BEP-014 and BEP-059 say "no copy another machine can
load" in place of "no file".

**Process identity on Linux is the user.** The architecture binds key use to
the proxy's process identity. macOS binds a key to a code signature. Linux has
no such binding for a TPM key or a Secret Service item. So the nearest binding
is the OS user. The TPM key needs an authorization value in a file that only
the proxy's user reads (BEP-088). The proxy runs as the operator's user (see
Non-goals). So today any program of that user can use a TPM key, and can copy a
Secret Service key. That is the single-operator premise of T31, recorded in
Security considerations. A dedicated proxy user
([gominimal/inbox#1184](https://github.com/gominimal/inbox/issues/1184))
makes the file readable by the proxy alone.

**Store items on Linux.** On Linux, `min secret`
keeps each value in Secret Service, and the proxy reads it from there at each
request (BEP-091). We considered sealing each value to the TPM, as the proxy's
keys are. The TPM keeps a value on this machine alone. But many developer
machines and VMs have no usable TPM, and BEP-088 already falls back to Secret
Service for keys there. The proxy reads a value at every request that injects
it (BEP-033). A TPM store costs a TPM load and an unseal for each request, and
each replaced value needs a new sealed object. Secret Service stores, replaces
and lists items by attribute. It already holds the GitHub sign-in on Linux, so
a host where `min auth login` works can also store secrets.

A session with no Secret Service, such as an SSH session on a headless host,
had no store at all: `min auth login`, `min secret` and the proxy refused
there. We considered a setting that lets the operator accept a key in a file,
and a refusal without it. We chose no setting. The operator on such a host has
one way forward, and a refusal only sends them to the setting. So those
sessions keep each item in an encrypted file, under one key (BEP-091).
The host's TPM seals that key where the user can use the TPM. Elsewhere the key
is in a file that only the user reads. The commands and the log say which of
the two it is.

This departs from the architecture of record for this one case. The
architecture names Secret Service as the native store on Linux. It keeps the
GitHub sign-in in a host keychain item and in no file. The owner chose on
2026-12-03 to keep the automatic fallback. Secret Service stays first wherever
a session can use it. Items go to the encrypted file store only in a session
with no Secret Service, and the GitHub sign-in is one of them. No question comes
before the store makes a key in a file. A question stops a script or an SSH
command that has nobody to answer it. On such a host, only the answer that
lets the command work is useful. The command's output and the log say where
the key is instead.

A TPM can keep a persistent storage key at handle `0x81000001`, as one that
`systemd` or an administrator set up does. Where that key is usable, the TPM
seals the store's key under it. Because that key works without the owner
authorization, a TPM whose owner hierarchy has a password still seals the
key. Otherwise the store derives its own storage key under the owner
hierarchy, as the proxy does for its keys. The sealed key records its parent,
and each unseal uses it. When the parent is gone, the unseal fails and the
sealed key stays.

The user can use the TPM only as a member of the group of its device. We
made that membership a step of `min finalize-install --tpm`, and left it out
of `min finalize-install`. The group lets every program of the user send the
TPM any command. A TPM can have no owner or lockout password. On such a TPM,
that includes clearing it, which destroys other keys sealed to it. A
disk-unlock binding is one such key. The membership gains a home directory
that does not decrypt on another machine. For a person who ran the command
for box names or KVM, that gain does not outweigh the cost.

Each case protects something different, and the documents say so. A key that
the TPM seals makes a copy of the home directory useless on another machine. It
does not stop a program that runs as the user, because that program can ask
the TPM too. A key in a file protects only an item file that leaves the host
without the key file.

We chose one file format for both cases: AES-256-GCM under one random key of
256 bits. We considered a public-key format with a post-quantum hybrid
key. Public-key encryption earns its cost only when a writer encrypts without
holding the key that decrypts. Here every program that writes an item also
reads items, so it holds the key. A symmetric key then protects the files as
well, with one small dependency less to audit. AES-256 also stays strong
against a quantum attacker, so the store does not need a post-quantum scheme.
The label and the attributes are inside the encryption, so a file name is all
that a file shows without the key. The cost is that a search needs the key.
With a TPM, each command then asks the TPM to unseal the key. The proxy asks
once and keeps the key in memory while it runs
(`a_keeping_tpm_unseals_once_for_many_reads`). It still reads the sealed key
file at each use. The TPM unseals a replaced file again. A removed file ends
the use of the kept key.

`min` and the proxy share the store, and both can make its key. The process
that makes the key holds a lock on a file beside it, and looks for a key
again once it holds the lock. So two processes that start together make one
key (`first_writes_at_once_make_one_key`).

A session bus that does not answer does not prove that the host has no
keyring. The same user can have a desktop session, and reach the host over
SSH. For the proxy's keys the published identity is the record that tells them
apart. A key that the identity names, and that the file store does not hold,
stops the start (BEP-089). The sign-in, the secrets and the client key have no such
record of that kind. So the first item that Secret Service takes or shows
leaves a record in the data directory of the user. While it exists, a session with
no Secret Service refuses to write instead of using the file store, and names
the desktop session. We considered asking `loginctl` whether the user has a
graphical session. That answers for this moment only, and it needs a login
manager. It also says nothing about a keyring that a headless host unlocks
another way.
The record states what happened on this host, and the person removes it with
one command when the keyring is gone for good. In a session with no record
the items go to the file store, and the command says so.

We also considered a new store name, such as `secret-service`, for a store
reference. We kept `keychain`, the name of the host's native store. A project
file that one person uses on macOS and another on Linux then names the same
store. The cost is the one that "Process identity on Linux is the user"
records. Every program of the user reads an unlocked item, so BEP-051's
control per program does not hold on Linux. A host whose native store cannot
be used refuses the creation of a box that references it (BEP-092). Creation
also refuses a reference to an item that the store does
not hold. Without that check, the box starts and its first request fails.

**Generality.** The requirements hold on any LocalVM host OS and for any
upstream module declaring a host set. GitHub and the host's native store are
the only module and store this document binds. A second store needs only a
resolver behind the same seam.

**A user's consent moves to the user policy file. The organization keeps `action`.** Decided on 2026-12-01 and revised after review. A store rule has two kinds of data. Registration says where the value goes and how `min` injects it. Consent says whether a box can use the item. Consent is policy. Policy goes in the user policy file, which the Cedar policy replaces (spec 32). Registration is a lookup that the proxy reads, so it stays in the configuration. The review found that an administrator denies an item through the organization configuration today, and a user file cannot loosen it. One option kept `action` in the organization configuration. Another added an organization policy file. The third kept `action` in both files for now. The author chose to keep `action` in the organization configuration, and BEP-097 keeps the strictest consent. Spec 32 settles the form. It is a rule on `accessBoxCredential` for the item with no principal scope. The consent of a store item has no project, and gominimal/arch#209 proposes a table keyed by project. An item with no consent anywhere stays allowed, as a rule with no `action` is today. I chose that default to keep the current behaviour, and the author can change it. The options for the user configuration's `action` were to refuse it now or once the policy table exists. The author chose once the table exists. Nightly builds carry the key. Refusing it now means no file can hold `ask` or `deny`.

**Spec 32 decides the user's side of the approval.** Decided on 2026-12-07. Spec 32 turns the user's policy into Cedar rules, so the user's `[credential-rules]` table gives way to rules on `accessBoxCredential`. Four things change the first form of BEP-106 to BEP-109. The user's rules have no limit on their principal, because the policy does not single out one action. A linked worktree is a project of its own, so BEP-107 no longer covers a worktree with the approval of its repository. The user's policy has no table default, because a request that no rule matches is already Undecided, and a user who wants a default writes a rule. A host that a service adds is a request under the policy, so a host-only service can ask. The organization's table keeps its limits, its default and its place. BEP-107 states how the two decide together. The options for the organization's side were to move it into a Cedar file too, and to leave BEP-107 as it was. Spec 32 leaves organization policy out of scope, and the second option leaves two tables with no stated order, so BEP-107 states the order.

**`min secret set` asks before it stores an item without its rule.** Decided on 2026-12-02. The first ruling, on 2026-12-01, was to store what `min` can and print what to add by hand. A review found two problems. The item can have no rule. It can also have an old rule with different authorities, and that rule sends the new value to the old host. The open architecture change gominimal/arch#209 also says that `min` writes the item and its rule together or not at all. The author ruled that the command asks the person whether to store the item anyway. The question states the effect (BEP-095, BEP-096). Without a terminal, the command fails and names `--yes`, as it does for a changed rule today. For a differing rule, `--yes` does not answer the question. Otherwise a script that rotates a key to a new host sends the new value to the old host and sees a success. I chose that, as the architecture says `--yes` never answers a question about where a credential goes, and the author can change it. The cost is a question on a read-only configuration, and a script passes `--yes`. When storing the item fails, the command still puts the rule back. If that also fails, BEP-098 removes the item, so nothing remains that can send the old value to the new authorities. For that case, one option removed the item. Another reported and left it as it is. The third stored the value before writing the rule. The author chose to remove the item.

**Generality:** both changes apply to any store and any provider. They concern the file that holds a setting and how `min` writes a file. They do not depend on the keychain or Secret Service.

## Security considerations

Threat gradient, in the architecture's words and intent (Gatehouse §6.10):
off-host a stolen value is dead, because without this host's key it does not
decrypt and without a box attachment it cannot reach the redemption listener;
cross-box on `own_ip` it is dead by attribution; co-resident on `host_ip` it is
usable within the member's own bound, fully audited, until expiry or
revocation, and for a `full` member that is the signed-in account's whole reach
until the box ends, the reference is revoked, or the root expires, which is
longer than the 8-hour token it replaces and is why `full` members belong on
`own_ip` placements (T28). A remote accomplice must relay whole flows into the
compromised box, the irreducible floor, now scoped, audited and revocable. The
baseline this replaces, a raw token in the box environment usable from anywhere
for its full TTL, is retired in every mode.

On a VM host, `host_ip` boxes share the cohort address. The proxy lane is
open to the cohort while one resident member declares a credentialed upstream
(BEP-083). That is the T28 tier. The redemption checks still bind each value
to the live `host_ip` box it names (BEP-084). Per-box steering (BEP-086)
gives a cohort member with no credentialed upstream neither a steered answer
nor the interception CA.

Residuals recorded: T28 for `host_ip` cohort attribution, and, until NET-132
and NET-133 are built, for every VM-hosted box, `own_ip` included, and the host
shell: every redemption then arrives from one shared attachment, so a copied
value is redeemable from any box or the host shell, audited
`cohort_attributed`, BEP-020's cross-box and BEP-026's host-shell refusals do
not hold, and BEP-022 checks the egress of the box the value names rather than
the sender's, so a stolen sibling value also reaches upstreams the thief's box
was denied. Gatehouse accepts that interim only under the single-operator
premise, and states its cost: malware running as the operator redeems through
the proxy past every prompt and consent surface, for as long as the reference
lives. The interim has a destroy-time facet too: with one shared attachment
there is no per-box withdrawal, so a destroy while the proxy is down leaves the
destroyed box's values redeemable from the cohort until the root expires, with
no revocation record ever written (BEP-043's sub-requirement holds only once
NET-133 is built). T31 for host-OS compromise, which on a single-operator laptop is
compromise of the operator's own machine, reaching the signing key by use but
not export, and by export too on a Linux host whose keys are in Secret
Service (BEP-090); the proxy's keychain holds the sign-in's 6-month refresh material,
usable off the host until GitHub revokes it (BEP-044 asks it to); the listener
is parser surface reachable from credentialed-lane boxes; and the audit log's
chain detects an edit that is not followed by recomputation and nothing more.
Revocation is host state: restoring the host from a backup restores what was
valid before the revocation, keychain deletions included. T32 for
store-reference abuse, bounded by the client-owned rules, the deny set and
per-request Keychain access control.

- **Invariant:** THE SYSTEM SHALL place no plaintext credential in a box's environment, files or volumes.
  enforced by: sealing at mint; delivery of the sealed value only
  covered by: BEP-002, BEP-007, BEP-033

- **Invariant:** THE SYSTEM SHALL redeem a sealed value only on this host, and only from the box it names or, where that box is `host_ip`, from another live `host_ip` box of this host with the redemption audited `cohort_attributed`.
  enforced by: host key binding; box attribution from the switch's source address and the host-side creator's attachments; the `host_ip` cohort rule
  covered by: BEP-019, BEP-020, BEP-026, BEP-028, BEP-058, BEP-070, BEP-083, BEP-084

- **Invariant:** THE SYSTEM SHALL substitute a credential only into a request whose connection authority and `Host` are one declared authority of its module or registration, on an upstream connection that authenticated as that authority.
  enforced by: host-set membership, request-authority pinning, port discipline, name-constrained CA, upstream validation against the host trust store, TLS-only upstream legs for credentialed hosts, canonical re-serialization with ambiguous framing refused, no upstream connection shared across boxes
  covered by: BEP-013, BEP-021, BEP-023, BEP-031, BEP-032, BEP-055, BEP-064, BEP-065, BEP-077

- **Invariant:** THE SYSTEM SHALL admit no credentialed reach that the box's declared egress denies.
  enforced by: full-set validation at expansion; egress re-check at redemption
  covered by: BEP-008, BEP-022, BEP-036, BEP-084

- **Invariant:** THE SYSTEM SHALL write no credential to any log, spec rendering or diagnostic bundle.
  enforced by: audit record construction from the decision only; `min box spec` and `min secret` render identifiers and references only
  covered by: BEP-004, BEP-038, BEP-040, BEP-050, BEP-052

- **Invariant:** THE SYSTEM SHALL grant unattended access to the signing key, the sealing key and store items to the proxy's process identity alone, which on a Linux host is the proxy's OS user.
  enforced by: keychain access control bound to the proxy's code signature on macOS, a TPM key's authorization value in a file only the proxy's user reads on Linux, and process separation. On Linux, Secret Service holds keys and store items for the user's session, and the encrypted file store holds them in a session with no Secret Service, in files that only the user can reach.
  covered by: BEP-014, BEP-051, BEP-059, BEP-060, BEP-072, BEP-088, BEP-089, BEP-091
  <!-- On Linux the proxy's identity is its OS user. Today that is the operator's login user, and a key or a store item in Secret Service has no control per program. So on a Linux host this invariant holds only up to the operator's user (Design reasoning, "Process identity on Linux is the user"). -->

  <!-- The proxy, gvproxy and the VM run as the same login user, so process separation keeps them in separate processes but not under separate users. The user split is deferred to gominimal/inbox#1184. Custody on a real macOS keychain is unproven: gominimal/minimal#2436 is open because the login keychain was observed to make keys exportable. -->

- **Invariant:** THE SYSTEM SHALL stop redeeming a revoked or expired value within 60 seconds.
  enforced by: expiry in the sealed context; revocation records consulted per request before any resolution; sign-in and store items resolved per request, so deletion revokes
  covered by: BEP-024, BEP-043, BEP-044, BEP-045, BEP-060, BEP-068, BEP-069, BEP-071

- **Invariant:** THE SYSTEM SHALL let no project file, no loadout and no Box Spec approve a credential for a project.
  enforced by: the approval is read from the user policy file and the organization configuration only, and a project file that holds `[credential-rules]` is ignored with a warning.
  covered by: BEP-105, BEP-106

- **Invariant:** THE SYSTEM SHALL NOT let a rule of the organization's table that has no project allow a credential.
  enforced by: configuration validation refuses `allow` without a project in the organization's table (exit 3), so that no organization rule approves a credential for whatever is cloned next. The user policy file has no such limit (BEP-106).
  covered by: BEP-106, BEP-107

- **Invariant:** THE SYSTEM SHALL read the authorities and injection form of a service from the library in the `min` binary alone.
  enforced by: the library is not read from a project file, a loadout or a Box Spec, and `min` checks each entry at build and at load.
  covered by: BEP-099, BEP-100

Architecture threats this document must hold: T28, T31, T32 (Gatehouse §11);
AT7 and AT25 (architecture threat model).

## Open questions

- [NEEDS CLARIFICATION (MEDIUM): what is the project of a box that starts outside a project, restarts, resumes, or that the daemon creates (BEP-105)? The approval is keyed to a project root, and the architecture does not say.]
- [NEEDS CLARIFICATION (MEDIUM): what exit code does a creation return when the person answers no at the question of BEP-108? The architecture gives exit 5 for a `deny` and exit 2 for an `ask` that no terminal can answer.]
- [NEEDS CLARIFICATION (MEDIUM): does the approval of BEP-105 need a rollout for unattended creations that hold a credential today, such as `scripts/session-e2e.sh`, which renders a demo project with grants, and any script or CI job that creates such a box? BEP-107 and BEP-108 refuse them with exit 2 until a rule or a default allows them. A runner can add a `permit` with no principal scope on `accessBoxCredential` to its policy. The architecture states no transition.]
- [NEEDS CLARIFICATION (MEDIUM): where does the organization's `[credential-rules]` table live (BEP-106)? The architecture puts it in the organization-level client configuration until an organization has a policy file of its own.]
- [NEEDS CLARIFICATION (MEDIUM): which rule applies to an item when several rules of the client configuration match it (gominimal/arch#212)? BEP-095 and BEP-096 say `the rule that applies`.]
- [NEEDS CLARIFICATION (MEDIUM): Does every intended client accept the sealed handle as its bearer unmodified? Claude Code with an OAuth token and MCP clients send `Authorization: Bearer <value>`, which BEP-032 substitutes, but a client that validates token shape before sending, or sends the credential in a header the rule does not name, needs the harness adapter ([gominimal/inbox#345](https://github.com/gominimal/inbox/issues/345)). A measurement against a stand-in proxy found that Claude Code 2.1.302, mcp-remote 0.15.1 and the Python MCP SDK 2.3.0 each sent a 484-character handle unmodified in the header set for it, with no shape check. Claude Code sends `ANTHROPIC_API_KEY` in `x-api-key` with no prefix, and `ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN` as `Authorization: Bearer <value>`.]
- [NEEDS CLARIFICATION (MEDIUM): How long is the root valid ([gominimal/arch#85](https://github.com/gominimal/arch/issues/85))? Its remaining validity at mint is the expiry of every sign-in reference and store handle (BEP-005, BEP-063), so it is the ceiling on a box's credentialed life and on the T28 window of a stolen reference, and the point at which a running box has to be re-created.]
