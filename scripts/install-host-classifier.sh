#!/usr/bin/env bash
# Install (or remove) the cgroup tree minimald and its session boxes are
# placed in: the classifier tree at /sys/fs/cgroup/minimald.slice,
# delegated to the account minimald runs as. Delegation follows the cgroup
# v2 contract — a delegated cgroup is its directory plus its cgroup.procs,
# cgroup.threads and cgroup.subtree_control — because a migration into a
# leaf is refused unless the mover can write the common ancestor's
# cgroup.procs, and the common ancestor of the daemon's leaf and of every
# box leaf is the slice itself. Everything above the slice — the cgroup2
# mount root, and the hierarchy root above that — stays root-owned, so the
# daemon's first hop into the slice is a migration only root can make:
# that hop is --pid. Every host-address box then runs in a leaf of its own
# for its whole life (NET-079); that stays true only while cgroup2 is
# mounted `nsdelegate`, which makes a box's cgroup namespace a delegation
# boundary its own migrations cannot cross. The daemon cannot build the
# tree itself: its uid has no write access above the slice, which is the
# point of the barrier.
#
# Usage:
#   sudo scripts/install-host-classifier.sh [--user NAME|UID] [--root DIR]
#         [--answerer-address ADDR] [--answerer-port PORT]
#         [--ct-mark-mask 0x30000000]
#         [--cohort-address ADDR --node-plane-address ADDR]
#         [--cohort-dscp 1-63]                          # VM guest only
#         [--proxy-lane ADDR:PORT]                      # VM guest only
#   sudo scripts/install-host-classifier.sh --pid PID
#   sudo scripts/install-host-classifier.sh --user NAME --place-listener SOCK
#   sudo scripts/install-host-classifier.sh --user NAME --quic443-helper-only
#   sudo scripts/install-host-classifier.sh --uninstall
#        scripts/install-host-classifier.sh --check           # unprivileged
#        scripts/install-host-classifier.sh --print-ruleset   # unprivileged
#
# --user delegates to that account (default: the one running sudo). --root
# installs the tree somewhere other than the conventional cgroup2 mount,
# for a host that mounts cgroup2 elsewhere or a test rehearsing against a
# stand-in tree. --pid places the running daemon in the slice's daemon
# leaf: the one migration the delegated account cannot make itself,
# because the common ancestor of the cgroup the daemon starts in and the
# slice is the root-owned hierarchy root. --place-listener makes the same
# placement for every process of the delegated account that holds the unix
# socket at SOCK — the daemon's own listener — so a manager-held socket unit
# the daemon connects to at start (`min finalize-install` installs one)
# places each daemon the account starts, with no root step per restart.
# --quic443-helper-only installs the QUIC block helper and its sudoers rule
# and nothing else: no tree, no table and no ct-mark scan, so a ruleset
# that refuses the install does not keep the helper out.
#
# The install also lays out the cohort's two subtrees, boxes/deny and
# boxes/allow — a box's declaration, not its session name, decides which
# one it lives in — and loads the one nftables inet table that decides a
# deny-all box's connections, as a single `nft -f` transaction. Its output
# chain matches a box's own cgroup before any source translation and
# refuses every connection a box in boxes/deny opens except the one to the
# zone answerer (--answerer-address, --answerer-port; the box's resolver,
# refused actively and never silently dropped), while the reply leg of a
# connection someone else opened to the box — the hostname proxy's to its
# loopback listener — is admitted: a box answering a connection it did not
# open is not egress the box originates. Its dstnat chain retargets
# the deny subtree's DNS-port lookups on the answerer's address onto the
# answerer's own port, so the one destination the deny rule admits is also
# the one a deny-all box's lookups reach. Its classify chain runs at
# output, at the mangle priority — the last place the kernel admits a
# socket-cgroup match, which is why the classification lives there and
# not at postrouting — and classes only a connection that is new: the
# boxes subtree is marked with the cohort bit of the connection mark's
# mask, the slice's remaining flows with the node bit, guarded so a
# flow the boxes rule already classed is never re-decided, and writing
# only the mask's two bits, so bits another component already classes
# with survive untouched. Its postrouting chain translates by that
# mark, giving the boxes cohort and the rest of the slice their two
# source identities (--cohort-address and --node-plane-address, given
# together or not at all: an un-enrolled native host has no egress
# gateway reading a source address, so it translates nothing and the two
# identities are the classify chain's two matches alone — the cgroup
# subtree and the slice's remainder — while an association later adds the
# reserved addresses to those same matches; one identity without the
# other is half of the classification and is refused), each with a `lo`
# guard so a packet to the answerer is never rewritten. Rules are keyed
# on the cgroups' paths and the connection mark alone — never a uid or
# pid, which a box could change about itself — and nothing is per-box:
# no rule is added or removed at box launch or stop. The mask's two
# bits default to 0x30000000, above the ranges a host's other
# components commonly class with; --ct-mark-mask overrides them (it
# must name exactly two contiguous bits), the ruleset this host already
# carries is scanned for a ct-mark user of those bits and the install
# refuses over one (a rule that writes the mark with no mask uses every
# bit, so no mask avoids it), a mask in a range Tailscale or kube-proxy
# classes with is refused, and the chosen mask is recorded beside the marker
# minimald probes, so the daemon and this step read one value. That
# marker is removed before the transaction and written only after it
# succeeds, so a re-install that fails leaves the host honestly
# reported as deciding nothing per box, never looking decided over a
# table that is not the one this step rendered.
set -euo pipefail

# Mirrors sandbox::classifier's constants (crates/sandbox/src/lib.rs): the
# tree this script lays out is the one the daemon looks for at startup.
readonly DEFAULT_TREE_ROOT=/sys/fs/cgroup/minimald.slice
readonly DAEMON_LEAF=daemon
readonly BOXES_DIR=boxes
readonly DENY_DIR=deny
readonly ALLOW_DIR=allow
# The host-address cohort's blocked leaf (BEP-018): a delegated leaf
# directly under the cohort, beside its two subtrees. The daemon moves the
# processes of the cohort's allow-subtree boxes in here while any resident
# member's resolved quic443 stance is blocked, and back to their own leaves
# when the last blocking member stops. The one rule keyed on it rejects UDP
# to port 443, so the table is never edited at launch or stop: membership
# is the switch. It is directly under the cohort, so the cohort's
# source-identity match still covers it.
readonly QUIC443_BLOCKED_DIR=quic443-blocked
# The set of box leaves whose sockets are refused UDP to port 443 as well
# (BEP-018). A socket keeps the cgroup it was created in, so a process moved
# into the blocked leaf still sends from the sockets it opened in its own
# leaf. The daemon adds each allow-subtree member's own leaf to this set
# while the cohort blocks, through the helper below, and removes it after.
readonly QUIC443_LEAF_SET=quic443_blocked_leaves
# The root-owned helper that adds or removes one box leaf in that set, and
# the sudoers drop-in that lets the delegated account run it with `sudo -n`
# and nothing else. The daemon spells the helper's path the same way
# (QUIC443_LEAF_HELPER in crates/minimald/src/box_actor/host.rs). The
# MINIMAL_OVERRIDE_* knobs put both under a rehearsal's scratch directory.
readonly QUIC443_HELPER=${MINIMAL_OVERRIDE_QUIC443_HELPER:-/usr/local/lib/minimal/quic443-leaf}
readonly QUIC443_SUDOERS=${MINIMAL_OVERRIDE_QUIC443_SUDOERS:-/etc/sudoers.d/minimal-quic443-leaf}
readonly quic443_helper_overridden=${MINIMAL_OVERRIDE_QUIC443_HELPER:+1}
# The set of box leaves whose sockets may open a TCP connection to the Box
# Egress Proxy's address (BEP-083): the own leaf of each resident
# host-address box that declares a credentialed upstream. Only a VM guest's
# render, with --proxy-lane, declares it. The daemon adds and removes a leaf
# through the same helper, with its `lane-add` and `lane-remove` verbs
# (PROXY_LANE_SET in crates/minimald/src/net/classifier.rs).
readonly PROXY_LANE_SET=bep_lane_leaves
# The name the loaded table and its presence marker share: the daemon probes
# $tree_root/$TABLE_MARKER (read-only, no CAP_NET_ADMIN) because listing the
# table itself needs the very capability that loaded it.
readonly TABLE_MARKER=classifier-table
readonly TABLE_NAME=minimal_class
# The ct-mark bits the classify chain writes and the postrouting chain
# translates by. Two contiguous bits, overridable with --ct-mark-mask; the
# default sits above the ranges a host's other components commonly class
# with (Tailscale's 0x00ff0000, kube-proxy's 0x4000 and 0x8000), and the
# scan below refuses to install over a ruleset whose ct-mark use overlaps
# whichever two bits were chosen. The chosen value is recorded beside the
# marker, in a cgroup named with this prefix plus the value — a name the
# daemon's probe (crates/minimald/src/net/classifier.rs) spells the same
# way, so the two read one fact — and an uninstall and a check read it
# back by prefix, never by the default value.
readonly MASK_RECORD_PREFIX=ct-mark-mask-
# The resolver carve-out the loaded table admits, recorded beside the
# marker as "$CARVE_OUT_RECORD_PREFIX<address>-<port>" so the daemon can
# refuse a deny-all box whose carve-out no longer names its live answerer.
readonly CARVE_OUT_RECORD_PREFIX=carve-out-
# The version of the rules this script renders, recorded beside the marker
# as "$RULES_VERSION_RECORD_PREFIX<version>". The daemon and `min
# finalize-install` read it (RULES_VERSION in
# crates/minimald/src/net/classifier.rs and in
# crates/minimal/src/cmd/finalize_install.rs), and a table with no record,
# or an older one, is out of date.
readonly RULES_VERSION=0.9
readonly RULES_VERSION_RECORD_PREFIX=rules-version-
# Each DNS server the table admits on the DNS port inside a refused range,
# recorded beside the marker as "$DNS_SERVER_RECORD_PREFIX<address>". The
# daemon and `min finalize-install` compare them with the servers
# $RESOLV_CONF names now, and a table whose servers differ is out of date.
readonly DNS_SERVER_RECORD_PREFIX=dns-server-
# The IPv4 ranges a box in the boxes subtree is refused, whatever its allow
# list says: link-local, where cloud metadata services listen, and the
# shared address space.
readonly REFUSED_IPV4_RANGES='169.254.0.0/16, 100.64.0.0/10'
# The box network inside the shared address space, which a box keeps:
# minimald's switch subnet (DEFAULT_SUBNET in crates/switch/src/lib.rs).
# On a VM guest it holds the gateway, the host and the egress proxy.
readonly BOX_NETWORK=100.64.0.0/16
# The IPv6 addresses a box is refused by name, beside the refusal of all
# non-loopback IPv6: link-local, and the metadata services of AWS, GCP and
# Oracle Cloud.
readonly REFUSED_IPV6_ADDRESSES='fe80::/10, fd00:ec2::254, fd20:ce::254, fd00:c1::a9fe:a9fe'
# The file the host's DNS servers are read from. A box keeps DNS to each
# IPv4 server it names inside a refused range.
readonly RESOLV_CONF=${MINIMAL_OVERRIDE_RESOLV_CONF:-/etc/resolv.conf}
readonly DEFAULT_CT_MARK_MASK=0x30000000
# The mark ranges well-known components of a host class connections with,
# one "<component> <range>" per line. --ct-mark-mask refuses a mask that
# touches one of them even when this host's ruleset shows no user of it
# yet: the component can start after the install, and the scan below sees
# only the rules loaded now. Tailscale classes with 0x00ff0000, kube-proxy
# with 0x4000 (masquerade) and 0x8000 (drop).
readonly WELL_KNOWN_MARK_RANGES='Tailscale 0x00ff0000
kube-proxy 0x0000c000'
# The named counter every refusal of this table counts in: the deny-all
# chain's and the IPv6 chain's alike, so one listing reads both
# (`nft list counter inet minimal_class refused`).
readonly REFUSED_COUNTER=refused

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
# note prints progress, and warn prints what the operator must know. Both go
# to stdout. MINIMAL_CLASSIFIER_QUIET=1 drops the progress lines: `min
# finalize-install` sets it, so its run shows warnings and errors only.
note() { [ "${MINIMAL_CLASSIFIER_QUIET:-}" = 1 ] || printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*"; }

# sha256_of <text> — the digest of exactly the bytes handed to it: the hex
# field alone, because sha256sum spells its output "<hex>  -" and shasum
# "<hex> -". shasum is the macOS spelling of the same sum, so a rehearsal
# on a Mac digests like an install on a Linux host; neither being there is
# this step's own failure to name, before anything loads.
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sum="$(printf '%s' "$1" | sha256sum)"
    elif command -v shasum >/dev/null 2>&1; then
        sum="$(printf '%s' "$1" | shasum -a 256)"
    else
        die "cannot digest the ruleset: this step needs sha256sum (or shasum) to name the sha256 of the bytes it loads"
    fi
    printf '%s' "${sum%% *}"
}

# Rehearsal posture (set iff the stand-in mountinfo below is in play): the
# caller created the stand-in tree, so the one fact it cannot represent is
# the root-owned barrier above the delegated leaves — the tree root
# necessarily carries the caller's uid.
readonly rehearsal=${MINIMAL_OVERRIDE_CGROUP_MOUNTINFO:+1}

mode=install
user=
pid=
tree_root=$DEFAULT_TREE_ROOT
# The one destination a deny-all box's connections are admitted to: the
# zone answerer the daemon serves, at its own loopback address. The port
# mirrors the daemon's ANSWERER_PORT; --answerer-address/--answerer-port
# exist because a daemon may serve the answerer elsewhere (NET-079's
# carve-out is by address and port, never loopback-wide).
answerer_address=127.0.0.1
answerer_port=7656
# The cohort's and the node plane's source identities (NET-078). They are
# this host's to know, not the script's to guess: the SNAT rules are
# rendered only when the addresses were given, and the two go together —
# half a classification is one identity wearing two names. Neither given
# is the un-enrolled host: the identities are the classify chain's two
# cgroup matches, translated to nothing.
cohort_address=
node_plane_address=
# The DSCP value a VM guest writes on a box's packets, so the VM host's
# gate can tell a box's frame from the guest daemon's own when both leave
# from the guest's one address. Only the guest's own render passes it. A
# native host renders no DSCP rule and leaves the field alone.
cohort_dscp=
# The Box Egress Proxy's listener, as ADDR and PORT (BEP-083). Only the VM
# guest's render passes it. A box in the boxes subtree whose own leaf is not
# in $PROXY_LANE_SET is then refused a new TCP connection to ADDR at PORT or
# at 443. A native host renders no such rule.
proxy_lane_address=
proxy_lane_port=
# The unix socket --place-listener reads the daemon's pid from: every
# process of the delegated account holding it is placed in the daemon leaf.
listener=
# The two ct-mark bits the classify chain classifies with (see the
# constants above); require_mask checks the value and derives every
# spelling the ruleset renders from it.
ct_mark_mask=$DEFAULT_CT_MARK_MASK
# Set when --ct-mark-mask names the mask. Without it, an install re-applies
# the mask a previous install recorded under the tree, if there is one.
ct_mark_mask_given=
# The parse loop consumes $@; keep the original invocation for the sudo hint
# below, or a copy-pasted retry silently drops --user/--uninstall.
original_args=("$@")

while [ $# -gt 0 ]; do
    case "$1" in
        --user)
            [ $# -ge 2 ] || die "--user needs an account name"
            user=$2
            shift 2
            ;;
        --root)
            [ $# -ge 2 ] || die "--root needs a directory"
            tree_root=$2
            shift 2
            ;;
        --answerer-address)
            [ $# -ge 2 ] || die "--answerer-address needs an address"
            answerer_address=$2
            shift 2
            ;;
        --answerer-port)
            [ $# -ge 2 ] || die "--answerer-port needs a port"
            case "$2" in ''|*[!0-9]*)
                die "--answerer-port needs a numeric port, got: $2" ;;
            esac
            answerer_port=$2
            shift 2
            ;;
        --cohort-address)
            [ $# -ge 2 ] || die "--cohort-address needs an address"
            cohort_address=$2
            shift 2
            ;;
        --node-plane-address)
            [ $# -ge 2 ] || die "--node-plane-address needs an address"
            node_plane_address=$2
            shift 2
            ;;
        --cohort-dscp)
            [ $# -ge 2 ] || die "--cohort-dscp needs a DSCP value"
            case "$2" in ''|*[!0-9]*)
                die "--cohort-dscp needs a numeric DSCP value, got: $2" ;;
            esac
            if [ "$2" -lt 1 ] || [ "$2" -gt 63 ]; then
                die "--cohort-dscp needs a DSCP value from 1 to 63, got: $2"
            fi
            cohort_dscp=$2
            shift 2
            ;;
        --proxy-lane)
            [ $# -ge 2 ] || die "--proxy-lane needs an address and a port, as ADDR:PORT"
            proxy_lane_address=${2%:*}
            proxy_lane_port=${2##*:}
            case "$proxy_lane_address" in
                ''|*[!0-9.]*|*..*|.*|*.)
                    die "--proxy-lane needs an IPv4 address and a port, as ADDR:PORT, got: $2" ;;
            esac
            [ "$(printf '%s' "$proxy_lane_address" | awk -F. '{ ok = NF == 4; for (i = 1; i <= NF; i++) if ($i > 255) ok = 0; print ok }')" = 1 ] ||
                die "--proxy-lane needs an IPv4 address and a port, as ADDR:PORT, got: $2"
            case "$proxy_lane_port" in ''|*[!0-9]*)
                die "--proxy-lane needs a numeric port, as ADDR:PORT, got: $2" ;;
            esac
            if [ "$proxy_lane_port" -lt 1 ] || [ "$proxy_lane_port" -gt 65535 ]; then
                die "--proxy-lane needs a port from 1 to 65535, got: $2"
            fi
            shift 2
            ;;
        --ct-mark-mask)
            [ $# -ge 2 ] || die "--ct-mark-mask needs a mask"
            ct_mark_mask=$2
            ct_mark_mask_given=1
            shift 2
            ;;
        --uninstall) mode=uninstall; shift ;;
        --check)     mode=check; shift ;;
        --print-ruleset) mode=print_ruleset; shift ;;
        --quic443-helper-only) mode=quic443_helper; shift ;;
        --pid)
            [ $# -ge 2 ] || die "--pid needs a process id"
            case "$2" in ''|*[!0-9]*)
                die "--pid needs a numeric process id, got: $2" ;;
            esac
            pid=$2
            mode=place
            shift 2
            ;;
        --place-listener)
            [ $# -ge 2 ] || die "--place-listener needs a socket path"
            listener=$2
            mode=place_listener
            shift 2
            ;;
        # The header above this line is the usage. Two explicit strips, not
        # 's/^# \?//': \? is a GNU sed extension BSD sed does not know, and this
        # script's own tests run on macOS's /bin/sh too.
        -h|--help)   sed -n '2,93p' "$0" | sed -e 's/^# //' -e 's/^#//'; exit 0 ;;
        *)           die "unknown argument: $1 (see --help)" ;;
    esac
done

# The account the tree is delegated to, and the one whose boxes it is:
# --user wins, else the account that ran sudo, else there is no default worth
# guessing — delegating to root would hand every box a way to write the tree.
resolve_owner() {
    if [ -n "$user" ]; then
        case "$user" in ''|*[!0-9]*)
            owner_uid="$(id -u "$user")" || die "no such account: $user"
            owner_gid="$(id -g "$user")" || die "no such account: $user"
            ;;
        *)
            # A numeric uid needs no passwd entry for its uid, but its group
            # is the account's own: take it from the account when there is
            # one, and from the caller only when the caller is that uid (an
            # unprivileged rehearsal under a uid with no passwd entry).
            owner_uid=$user
            if ! owner_gid="$(id -g "$user" 2>/dev/null)"; then
                [ "$user" = "$(id -u)" ] ||
                    die "no account with uid $user to take a group from: pass --user NAME"
                owner_gid="$(id -g)"
            fi
            ;;
        esac
    elif [ -n "${SUDO_UID:-}" ] && [ -n "${SUDO_GID:-}" ]; then
        owner_uid=$SUDO_UID
        owner_gid=$SUDO_GID
    else
        die "which account should the tree be delegated to? pass --user NAME"
    fi
    # Delegating to root would hand every box — which runs as the daemon's
    # uid — the account that owns the tree, and so every sibling leaf in it.
    if [ "$owner_uid" -eq 0 ]; then
        die "delegating to root is the same as not delegating: pass --user NAME for the account minimald runs as"
    fi
}

# The mount table this run reads: the real one, or the stand-in the rehearsal
# posture names. install.sh's own test seam is the precedent (its
# MINIMAL_OVERRIDE_* knobs), and the rehearsal changes nothing about what runs
# — only that the uid-0 assertion below is lifted, because the whole point is
# that an unprivileged caller can rehearse inside a directory it owns.
readonly MOUNTINFO=${MINIMAL_OVERRIDE_CGROUP_MOUNTINFO:-/proc/self/mountinfo}

# covering_mount <tree-root> — the cgroup2 mount that carries the tree root:
# the one whose mountpoint is the deepest prefix of it (a host may mount the
# hierarchy anywhere). Prints "<mountpoint> <nsdelegate 0|1> <namespace
# root>"; exits non-zero when no cgroup2 mount covers the path at all.
covering_mount() {
    awk -v target="$1" '
        {
            sep = 0
            for (i = 1; i <= NF; i++) { if ($i == "-") { sep = i; break } }
            if (!sep || NF < sep + 3) next
            if ($(sep + 1) != "cgroup2") next
            mp = $5
            if (target != mp && substr(target, 1, length(mp) + 1) != mp "/") next
            # Deeper prefixes win: /sys/fs/cgroup beats /sys/fs.
            if (length(mp) <= length(best)) next
            best = mp
            nsroot = $4
            nsdel = 0
            n = split($(sep + 3), opt, ",")
            for (j = 1; j <= n; j++) { if (opt[j] == "nsdelegate") nsdel = 1 }
        }
        END { if (best == "") exit 1; print best, nsdel, nsroot }
    ' "$MOUNTINFO"
}

# verify_mount — the two facts every leaf-bearing box's confinement rests on:
# the tree root sits on a cgroup2 mount, and that mount carries nsdelegate
# (without it, a cgroup namespace is not a delegation boundary, and a box
# could migrate out of its leaf). Refuses a mount rooted elsewhere than "/":
# that is another cgroup namespace's view, and the tree would be created
# inside it instead of on the host.
verify_mount() {
    [ -r "$MOUNTINFO" ] || die "cannot read the mount table at $MOUNTINFO"
    covering="$(covering_mount "$tree_root")" ||
        die "no cgroup2 mount covers $tree_root; the unified hierarchy must be mounted there"
    read -r covering_point nsdel nsroot <<<"$covering"
    [ "$nsroot" = / ] ||
        die "$covering_point is the view of another cgroup namespace (its root is $nsroot); install from the host's initial namespace"
    [ "$nsdel" = 1 ] ||
        die "cgroup2 at $covering_point is not mounted with nsdelegate; without it a box could migrate out of its leaf. Remount it, e.g.: mount -o remount,nosuid,nodev,noexec,nsdelegate $covering_point"
    note "cgroup2 mounted at $covering_point, nsdelegate"
}

# stat_uid_gid <path> — "<uid> <gid>", GNU or BSD syntax (macOS ships the
# latter; this script runs on both).
stat_uid_gid() {
    out="$(stat -c '%u %g' "$1" 2>/dev/null || true)"
    if [ -n "$out" ]; then printf '%s\n' "$out"; return 0; fi
    stat -f '%u %g' "$1"
}

# do_check — an unprivileged rehearsal of the install's assertions, the
# answer to "why is my box unenforced?": every fact it prints is one an
# install would have enforced. Exits 0 when the tree is in place and
# delegated to the expected account, 1 otherwise.
do_check() {
    problems=0
    problem() { printf 'error: %s\n' "$*" >&2; problems=$((problems + 1)); }

    resolve_owner
    # The fix for a missing tree is the install, not a re-check: hint the
    # caller's own invocation with --check dropped, keeping whatever --root
    # and --user they asked about. Nothing is appended for it: an install
    # told no source identity is the un-enrolled host's own, so the hint is
    # a command the install accepts as it stands, never one with a
    # placeholder the caller has no value for. A lone identity is one the
    # install refuses, so the hint drops it too rather than hint a command
    # that dies.
    lone_identity=
    if { [ -n "$cohort_address" ] && [ -z "$node_plane_address" ]; } ||
        { [ -z "$cohort_address" ] && [ -n "$node_plane_address" ]; }; then
        lone_identity=1
    fi
    hint_args=()
    skip_value=
    for a in "${original_args[@]}"; do
        if [ -n "$skip_value" ]; then skip_value=; continue; fi
        case "$a" in
        --check) continue ;;
        --cohort-address | --node-plane-address)
            if [ -n "$lone_identity" ]; then skip_value=1; continue; fi
            ;;
        esac
        hint_args+=("$a")
    done
    hint="sudo $0${hint_args[0]+ }${hint_args[*]-}"
    if covering="$(covering_mount "$tree_root")"; then
        read -r covering_point nsdel nsroot <<<"$covering"
        if [ "$nsroot" != / ]; then
            problem "$covering_point is the view of another cgroup namespace (root $nsroot)"
        fi
        if [ "$nsdel" != 1 ]; then
            problem "cgroup2 at $covering_point is not mounted with nsdelegate; a box could migrate out of its leaf"
        fi
        # The mount root — the parent of the slice, up to the hierarchy root —
        # must NOT be delegated: a box runs as the daemon's uid, so a mount
        # root owned by that account is every cgroup on the host. Not
        # assertable in the rehearsal posture (see `rehearsal`): the stand-in
        # mount root necessarily carries the caller's uid.
        if [ "$rehearsal" != 1 ] && [ "$covering_point" != / ]; then
            actual="$(stat_uid_gid "$covering_point")"
            if [ "$actual" = "$owner_uid $owner_gid" ]; then
                problem "$covering_point is delegated to the daemon's account ($actual); everything above the slice must stay root-owned, or a box running as that uid could reach past the slice"
            fi
        fi
    else
        problem "no cgroup2 mount covers $tree_root"
        covering_point="(unmounted)"
    fi
    note "mount:    $covering_point (cgroup2, nsdelegate ${nsdel:-0})"

    # The slice itself is delegated — a migration between two of its leaves
    # is a write to the slice's own cgroup.procs — so every cgroup this
    # script lays out must carry the whole v2 contract: the directory plus
    # cgroup.procs, cgroup.threads and cgroup.subtree_control. The two
    # subtrees under the cohort are part of what the daemon's placement
    # needs: a box's leaf is one level below the cohort now, in the subtree
    # its declaration picked.
    for cgroup in \
        "" "/$DAEMON_LEAF" "/$BOXES_DIR" \
        "/$BOXES_DIR/$DENY_DIR" "/$BOXES_DIR/$ALLOW_DIR" \
        "/$BOXES_DIR/$QUIC443_BLOCKED_DIR"
    do
        path="$tree_root$cgroup"
        if [ ! -d "$path" ]; then
            problem "$path does not exist (install it: $hint)"
            continue
        fi
        actual="$(stat_uid_gid "$path")"
        [ "$actual" = "$owner_uid $owner_gid" ] ||
            problem "$path is owned by $actual, not $owner_uid $owner_gid (the daemon's account)"
        for file in cgroup.procs cgroup.threads cgroup.subtree_control; do
            if [ ! -e "$path/$file" ]; then
                problem "$path/$file is missing: a delegated cgroup is its directory plus cgroup.procs, cgroup.threads and cgroup.subtree_control"
                continue
            fi
            owner="$(stat_uid_gid "$path/$file")"
            [ "$owner" = "$owner_uid $owner_gid" ] ||
                problem "$path/$file is owned by $owner, not $owner_uid $owner_gid; without that write the daemon cannot migrate a process across this boundary"
        done
    done
    # The packet-filter table's presence marker: the daemon probes it
    # read-only at start, because listing the table needs the capability
    # that loaded it. Its absence is the one fact this rehearsal can see of
    # the step's second half, so it is reported, not assumed. The ct-mark
    # mask recorded beside it is the other half of the same fact: a marker
    # with no mask recorded is a step that did not finish, which is the
    # state the daemon reads as the step not installed.
    recorded="$(recorded_ct_mark_masks "$tree_root")"
    if [ ! -d "$tree_root/$TABLE_MARKER" ]; then
        problem "$tree_root/$TABLE_MARKER is missing: the table's presence marker, written by an install whose nft transaction succeeded (install it: $hint)"
    elif [ -z "$recorded" ]; then
        problem "$tree_root/$MASK_RECORD_PREFIX<mask> is missing: the ct-mark mask the loaded table classifies with, written beside the marker by the install that wrote it (re-install it: $hint)"
    fi
    [ "$problems" -eq 0 ] || die "$problems problem(s): the tree is not installed as minimald needs it"
    note "tree:     $tree_root"
    note "delegated: $owner_uid:$owner_gid — the slice, $DAEMON_LEAF, $BOXES_DIR, its $DENY_DIR and $ALLOW_DIR subtrees and its $QUIC443_BLOCKED_DIR leaf, each with its cgroup.procs, cgroup.threads and cgroup.subtree_control"
    note "table:    $tree_root/$TABLE_MARKER (the loaded table's marker; minimald records a per-box verdict only while it is there)"
    note "ct-mark:  ${recorded:-<none recorded>} (the mask the table classifies cohort and node plane with, recorded beside the marker)"
    note "the cgroup2 mount above the slice stays root-owned"
    note "each session box will run in a leaf of its own; minimald's launch log names it"
}

# place_daemon — the one migration the delegated account cannot make itself.
# The daemon starts wherever its starter left it (user.slice, usually), so
# the common ancestor of that cgroup and the slice is the hierarchy root,
# which is root-owned by design: the barrier that stops a box climbing out
# is the same fact that stops the daemon climbing in. Only root can write
# the daemon's pid into its leaf — hence this mode, and hence a daemon
# started by a Delegate=yes systemd unit needing neither.
place_daemon() {
    verify_mount
    procs="$tree_root/$DAEMON_LEAF/cgroup.procs"
    if [ ! -e "$procs" ]; then
        die "$tree_root/$DAEMON_LEAF is not installed (run: min finalize-install)"
    fi
    kill -0 "$pid" 2>/dev/null ||
        die "no process $pid: pass the pid of the running minimald (its startup line names the tree it is outside)"
    printf '%s\n' "$pid" >"$procs" ||
        die "cannot place $pid in $procs (is $pid a process root may move, and is it the running minimald?)"
    note "placed $pid in $tree_root/$DAEMON_LEAF"
    note "the running minimald is inside the slice now: the placement probe runs per launch, so the next box it launches is placed in a leaf of its own"
    note "a plain restart loses this placement — a new minimald starts in its starter's cgroup unless a Delegate=yes unit starts it in the slice or the placement unit \`min finalize-install\` installs places it, so pass --pid again afterwards where neither is in force"
}

# The process table --place-listener reads: the real one, or a stand-in a
# rehearsal lays out in the shape of /proc — <pid>/status, <pid>/fd/* and
# net/unix — so an unprivileged test can pin which holder is placed and
# which is left alone without a kernel to hold a socket.
readonly PROC=${MINIMAL_OVERRIDE_PROC:-/proc}

# place_listener — the --pid placement for every process of the delegated
# account that holds the unix socket at $listener: the daemon's own
# listener names the daemon without anyone having to read its pid, so the
# manager-held socket unit `min finalize-install` installs can make the
# placement at every start the daemon asks for. The holders are read the
# way the kernel states them — the socket's inode from net/unix, then every
# process whose fd table carries it — never from a pidfile the account
# could write any pid into. Only the delegated account's own processes are
# placed: root moving a process of uid U into a cgroup delegated to U gives
# U nothing it does not already own, and nothing of anyone else's is ever
# moved. And only a process standing OUTSIDE the slice is moved: a box runs
# as the same account and could bind a socket spelled like the listener,
# so a holder already anywhere under the slice — a box in its leaf first of
# all — is left where it is, because moving it into the daemon's leaf would
# lift it out of its verdict (design §4.1: a box's placement is
# inescapable, by root's hand as much as its own). A socket nobody holds is
# nothing to place and exits 0: a request can outlive the daemon that sent
# it, and that is not a failure.
place_listener() {
    verify_mount
    resolve_owner
    compute_cgroup_paths
    procs="$tree_root/$DAEMON_LEAF/cgroup.procs"
    [ -e "$procs" ] ||
        die "$tree_root/$DAEMON_LEAF is not installed (run: min finalize-install)"
    [ -r "$PROC/net/unix" ] || die "cannot read the unix socket table at $PROC/net/unix"
    # net/unix: "Num RefCount Protocol Flags Type St Inode Path"; the
    # listener's path may be bound more than once over a daemon's life (a
    # stale entry outlives nothing here, but the match is by inode, so each
    # live one is placed and a dead one simply has no holder).
    inodes="$(awk -v p="$listener" '$8 == p { print $7 }' "$PROC/net/unix")"
    if [ -z "$inodes" ]; then
        note "no process holds $listener: nothing to place"
        return 0
    fi
    # The holders, one pass over every fd table per inode (find walks it
    # without a fork per descriptor; the unit runs this as root on every
    # start, so the scan must be cheap). A daemon that restarts while the
    # scan runs is a holder that vanishes under it, and the restarted daemon
    # asks again with a request of its own, so a vanished holder
    # is noted, never fatal, and a socket whose holder was not found is
    # looked for once more after a moment before it reads as unheld.
    holders="$(listener_holders)"
    if [ -z "$holders" ]; then
        sleep 1
        holders="$(listener_holders)"
        note "no holder of $listener was found on the first pass; scanned again"
    fi
    placed=0
    for holder_pid in $holders; do
        dir="$PROC/$holder_pid"
        # The real uid, the first of the four status reports.
        holder_uid="$(awk '$1 == "Uid:" { print $2 }' "$dir/status" 2>/dev/null || true)"
        if [ "$holder_uid" != "$owner_uid" ]; then
            warn "left $holder_pid alone: it holds $listener but runs as uid ${holder_uid:-?}, not the delegated account $owner_uid"
            continue
        fi
        if grep -qx "$holder_pid" "$procs" 2>/dev/null; then
            note "$holder_pid is already in $tree_root/$DAEMON_LEAF"
            placed=$((placed + 1))
            continue
        fi
        # Where the holder stands now, as the kernel states it (the unified
        # hierarchy's one "0::" line). Unreadable is unknown, and unknown
        # is not moved.
        holder_cgroup="$(awk -F: '$1 == "0" { print $3 }' "$dir/cgroup" 2>/dev/null || true)"
        if [ -z "$holder_cgroup" ]; then
            warn "left $holder_pid alone: it holds $listener but its cgroup could not be read"
            continue
        fi
        case "$holder_cgroup" in
        "/$rel" | "/$rel/"*)
            warn "left $holder_pid alone: it holds $listener but already stands inside the slice at $holder_cgroup, and nothing under $rel is ever moved"
            continue
            ;;
        esac
        if printf '%s\n' "$holder_pid" >"$procs" 2>/dev/null; then
            note "placed $holder_pid in $tree_root/$DAEMON_LEAF (it holds $listener)"
            placed=$((placed + 1))
        else
            warn "could not place $holder_pid in $procs: it has gone, or is not a process root may move"
        fi
    done
    # The closing line is the one a person reads last, so it states what
    # happened: an unheld socket, or holders that were each left alone for
    # the reason noted above.
    if [ -z "$holders" ]; then
        note "no process holds $listener: nothing to place"
    elif [ "$placed" -eq 0 ]; then
        warn "every holder of $listener was left where it stands, for the reasons above: nothing placed"
    fi
}

# listener_holders — the pids whose fd tables carry one of $inodes, found by
# one find per inode over every process's fd directory (the pid is the path
# component after $PROC), each printed once. The brackets are escaped: a
# find -lname pattern is a glob.
listener_holders() {
    for inode in $inodes; do
        # find's exit status is not evidence here: a process that exits, or a
        # descriptor any process closes, between find listing an fd table and
        # reading an entry of it makes find exit non-zero, on a host where
        # nothing is wrong. Under pipefail that status would end the unit,
        # so it is dropped; what find printed is the scan.
        find "$PROC"/[0-9]*/fd -lname "socket:\\[$inode\\]" 2>/dev/null || true
    done | awk -v proc="$PROC/" '
        index($0, proc) == 1 {
            rest = substr($0, length(proc) + 1)
            split(rest, part, "/")
            if (!(part[1] in seen)) { seen[part[1]] = 1; print part[1] }
        }'
}

# The cgroups' paths as the packet filter spells them: relative to the
# cgroup2 hierarchy's root, which is where nft's socket match resolves
# them from. The tree root minus its covering mountpoint (and the "/" the
# subtraction leaves behind) is that spelling, because verify_mount above
# refused every other namespace's view — and a tree root that *is* the
# mount root has no path of its own to be keyed on.
compute_cgroup_paths() {
    rel=${tree_root#"$covering_point"}
    rel=${rel#/}
    [ -n "$rel" ] ||
        die "$tree_root is the cgroup2 mount root itself; the classifier needs a slice below the mount root to key its rules on"
    deny_path="$rel/$BOXES_DIR/$DENY_DIR"
    boxes_path="$rel/$BOXES_DIR"
    quic443_blocked_path="$rel/$BOXES_DIR/$QUIC443_BLOCKED_DIR"
    allow_path="$rel/$BOXES_DIR/$ALLOW_DIR"
}

# cgroup_level <path> — the nft socket match compares that many leading
# components of the socket's cgroup path, so the level is the path's own
# depth, derived rather than hardcoded: a --root deeper in the hierarchy
# shifts every rule with it.
cgroup_level() {
    awk -v p="$1" 'BEGIN { printf "%d\n", split(p, a, "/") }'
}

# box_leaf_level — the depth of a box's own leaf under the allow subtree,
# the level the blocked-leaves set and its rule compare at.
box_leaf_level() {
    echo $(( $(cgroup_level "$allow_path") + 1 ))
}

# render_quic443_helper — the root-owned helper, on stdout. It takes `add`
# or `remove` and one path, and it changes the $QUIC443_LEAF_SET set only
# when that path is one box leaf directly under this tree's allow subtree.
# `lane-add` and `lane-remove` change the $PROXY_LANE_SET set the same way,
# under the same check. A table rendered without --proxy-lane has no such
# set, and nft refuses the change.
# It refuses every other path, so the account that may run it as root can
# put no other cgroup in the set and run nothing else. The tree's paths and
# the nft binary are written in at install: under sudo nothing in the
# caller's environment reaches them. The nft path is $quic443_nft, which
# resolve_quic443_nft resolved and checked before the install began.
render_quic443_helper() {
    local allow_root="$tree_root/$BOXES_DIR/$ALLOW_DIR"
    local nft_bin="$quic443_nft"
    cat <<'HEAD'
#!/bin/bash
# Written by install-host-classifier.sh. Adds a box's own leaf to the set of
# leaves that are refused UDP to port 443, or removes it. minimald runs this
# with `sudo -n` while the host-address boxes block QUIC. On a VM guest,
# lane-add and lane-remove change the set of leaves that can connect to
# the Box Egress Proxy's address instead.
set -eu
export LC_ALL=C
HEAD
    printf 'readonly ALLOW_ROOT=%q
' "$allow_root"
    printf 'readonly ALLOW_REL=%q
' "$allow_path"
    printf 'readonly NFT=%q
' "$nft_bin"
    printf 'readonly TABLE=%q
' "$TABLE_NAME"
    printf 'readonly SET=%q
' "$QUIC443_LEAF_SET"
    printf 'readonly LANE_SET=%q
' "$PROXY_LANE_SET"
    cat <<'BODY'
refuse() { printf 'error: %s
' "$*" >&2; exit 2; }
[ "$#" -eq 2 ] || refuse "usage: $0 add|remove|lane-add|lane-remove <box leaf directory>"
case "$1" in
    add) verb=add; set=$SET ;;
    remove) verb=delete; set=$SET ;;
    lane-add) verb=add; set=$LANE_SET ;;
    lane-remove) verb=delete; set=$LANE_SET ;;
    *) refuse "refused: the first argument must be add, remove, lane-add or lane-remove, not: $1" ;;
esac
leaf=$2
name=${leaf#"$ALLOW_ROOT/"}
[ "$name" != "$leaf" ] || refuse "refused: $leaf is not a box leaf in $ALLOW_ROOT"
case "$name" in
    ''|.|..|-*|*/*|*[!A-Za-z0-9._-]*)
        refuse "refused: $leaf is not a box leaf in $ALLOW_ROOT" ;;
esac
if [ "$verb" = add ] && { [ -L "$leaf" ] || [ ! -d "$leaf" ]; }; then
    refuse "refused: $leaf is not a directory"
fi
exec "$NFT" "$verb" element inet "$TABLE" "$set" "{ \"$ALLOW_REL/$name\" }"
BODY
}

# stat_mode <path> — the permission bits in octal, GNU or BSD syntax.
stat_mode() {
    out="$(stat -c '%a' "$1" 2>/dev/null || true)"
    if [ -n "$out" ]; then printf '%s\n' "$out"; return 0; fi
    stat -f '%Lp' "$1"
}

# assert_root_only_dir <dir> — succeeds when no account but root can change
# what <dir> holds: the directory and every parent up to / are owned by
# root and are not group or other writable. Otherwise it prints the first
# directory that fails, and why, and returns 1. Root runs the helper for
# the delegated account, so a directory that account can write would let
# it replace the helper. A rehearsal checks only <dir> itself, and accepts
# the running account as its owner, because its scratch tree sits under a
# temporary directory that is not root-owned.
assert_root_only_dir() {
    local dir
    dir="$(cd -P "$1" 2>/dev/null && pwd -P)" || {
        printf '%s is not a directory that can be read' "$1"
        return 1
    }
    while :; do
        assert_root_only_entry "$dir" || return 1
        [ "$rehearsal" = 1 ] && return 0
        [ "$dir" = / ] && return 0
        dir="$(dirname "$dir")"
    done
}

# assert_root_only_entry <path> — succeeds when <path> itself is owned by
# root and is not group or other writable. Otherwise it prints why and
# returns 1. A rehearsal also accepts the running account as the owner.
assert_root_only_entry() {
    local owner_ok mode uid
    owner_ok=0
    [ "$rehearsal" = 1 ] && owner_ok="$(id -u)"
    if ! uid="$(stat_uid_gid "$1")" || ! mode="$(stat_mode "$1")"; then
        printf 'cannot read the owner and mode of %s' "$1"
        return 1
    fi
    uid=${uid%% *}
    if [ "$uid" != 0 ] && [ "$uid" != "$owner_ok" ]; then
        printf '%s is owned by uid %s, not root. Make root its owner, then run this installer again.' "$1" "$uid"
        return 1
    fi
    if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then
        printf '%s can be written by accounts other than its owner (mode %s). Remove group and other write, e.g.: chmod go-w %s' "$1" "$mode" "$1"
        return 1
    fi
}

# resolve_quic443_nft — sets quic443_nft to the nft binary the helper runs
# as root, with every symlink resolved. It refuses the binary unless the
# file and each directory above it are root-only, because an account that
# can replace that file gets root through the helper.
resolve_quic443_nft() {
    local found
    found="$(command -v nft)" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: nft is not on PATH"
    if ! quic443_nft="$(readlink -f "$found" 2>/dev/null)"; then
        die "cannot install the QUIC block helper at $QUIC443_HELPER: cannot resolve $found to a file"
    fi
    if [ ! -f "$quic443_nft" ]; then
        die "cannot install the QUIC block helper at $QUIC443_HELPER: cannot resolve $found to a file"
    fi
    local why
    why="$(assert_root_only_entry "$quic443_nft")" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
    why="$(assert_root_only_dir "$(dirname "$quic443_nft")")" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
}

# install_quic443_helper — writes the helper root-owned, mode 0755, and the
# sudoers drop-in that lets the delegated account run that one file as root
# with no password, checked with visudo before it is put in place. A real
# install refuses when visudo is missing. A rehearsal writes them only where
# its MINIMAL_OVERRIDE_* knobs say, and skips the check when visudo is
# missing, because its drop-in is not in a directory sudo reads.
install_quic443_helper() {
    if [ "$rehearsal" = 1 ] && [ "$quic443_helper_overridden" != 1 ]; then
        return 0
    fi
    local why
    why="$(mkdir -p "$(dirname "$QUIC443_HELPER")" 2>&1)" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
    why="$(assert_root_only_dir "$(dirname "$QUIC443_HELPER")")" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
    # mktemp creates a new file with O_EXCL, so a staging name planted in
    # advance, a symlink included, is never written through.
    local staged
    staged="$(mktemp "$QUIC443_HELPER.XXXXXX" 2>&1)" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $staged"
    why="$( { render_quic443_helper >"$staged" && chmod 0755 "$staged"; } 2>&1)" || {
        rm -f "$staged"
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
    }
    if [ "$rehearsal" != 1 ]; then
        why="$(chown root:root "$staged" 2>&1)" ||
            die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"
    fi
    why="$(mv -f "$staged" "$QUIC443_HELPER" 2>&1)" ||
        die "cannot install the QUIC block helper at $QUIC443_HELPER: $why"

    why="$(mkdir -p "$(dirname "$QUIC443_SUDOERS")" 2>&1)" ||
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $why"
    why="$(assert_root_only_dir "$(dirname "$QUIC443_SUDOERS")")" ||
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $why"
    # sudoers ignores a drop-in whose name carries a dot, so the staged
    # copy is never read before it is checked.
    local staged_rule
    staged_rule="$(mktemp "$QUIC443_SUDOERS.XXXXXX" 2>&1)" ||
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $staged_rule"
    why="$( {
        printf '# Written by install-host-classifier.sh: minimald runs this one helper as root.\n'
        printf '#%s ALL=(root) NOPASSWD: %s\n' "$owner_uid" "$QUIC443_HELPER"
    } 2>&1 >"$staged_rule" && chmod 0440 "$staged_rule" 2>&1)" ||
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $why"
    if command -v visudo >/dev/null 2>&1; then
        why="$(visudo -cf "$staged_rule" 2>&1)" || {
            rm -f "$staged_rule"
            die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: visudo refused it: $why"
        }
    elif [ "$rehearsal" != 1 ]; then
        # An unchecked drop-in that sudo cannot parse breaks sudo for the
        # whole host, so a real install never puts one in place.
        rm -f "$staged_rule"
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: visudo is not installed, so the rule cannot be checked. Install the sudo package, then run this installer again."
    fi
    if [ "$rehearsal" != 1 ]; then
        why="$(chown root:root "$staged_rule" 2>&1)" ||
            die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $why"
    fi
    why="$(mv -f "$staged_rule" "$QUIC443_SUDOERS" 2>&1)" ||
        die "cannot install the sudoers rule for the QUIC block helper at $QUIC443_SUDOERS: $why"
}

# host_dns_servers — the IPv4 nameservers $RESOLV_CONF names that the
# shared_refuse chain would refuse, comma separated, each once, in file
# order: those in 169.254.0.0/16, and those in 100.64.0.0/10 outside
# $BOX_NETWORK (100.64.0.0/16). A server anywhere else is never refused by
# that chain, so it is left out, and the rendered table does not change
# with it. A missing file, an IPv6 server and a malformed line print
# nothing. An octet with a leading zero is malformed, as the daemon and
# `min finalize-install` parse an address.
host_dns_servers() {
    [ -r "$RESOLV_CONF" ] || return 0
    awk '
        $1 == "nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {
            n = split($2, octet, ".")
            ok = 1
            for (i = 1; i <= n; i++) if (octet[i] + 0 > 255 || octet[i] ~ /^0[0-9]/) ok = 0
            a = octet[1] + 0
            b = octet[2] + 0
            refused = (a == 169 && b == 254) || (a == 100 && b > 64 && b < 128)
            if (ok && refused && !seen[$2]++) printf "%s%s", (count++ ? ", " : ""), $2
        }
    ' "$RESOLV_CONF"
}

# render_ruleset — the one table this step owns, on stdout, as one `nft -f`
# reads it. Every rule is keyed on a cgroup path alone — never a uid, pid or
# mark, which a box could change about itself — and nothing is per-box, so
# nothing is edited at box launch or stop: a box's declaration picks its
# subtree, the subtree carries the verdict, and the launch only places the
# box in the leaf it already owns.
#
# The prelude is the replace itself: `nft -f` applies a batch whole or not
# at all, so declaring this table empty, deleting it, and re-declaring it
# in the same file is one transaction that replaces whatever a previous
# run left — never an add-to-it that could leave half a table deciding
# things — and leaves the previous table standing when it dies.
#
# The dstnat chain (priority -100, before the filter output chain)
# retargets the deny subtree's DNS-port lookups onto the answerer's own
# port: a deny-all box resolves through the carve-out (NET-079)
# by asking DNS's port like any resolver would, and the one destination
# its deny rule admits is the one its lookups reach. The match carries no
# destination address: on a guest the box asks the switch gateway, not the
# answerer, and the retarget is what steers the lookup onto the listener
# that answers it.
#
# Its priority is spelled as the number, never the name `dstnat` that
# stands for the same -100: nft before 1.0.9 takes `dstnat` on a
# prerouting hook only and refuses it on output ("invalid priority
# expression value in this context"), and that refusal fails the whole
# transaction, so Debian 12 (1.0.6) and Ubuntu 22.04 (1.0.2) would load no
# table at all. A number is accepted on every hook by every nft. The
# postrouting chain's `srcnat` is on the one hook every nft takes it on.
#
# The filter output chain runs before the postrouting chain (priority
# srcnat), so a connection refused on the box's own cgroup is refused
# before any source translation: the deny is decided inside the box host,
# on the declaration, not on the identity the packet would leave with. In
# deny_out, replies are admitted first — and only replies: a connection
# someone else opened to the box, the hostname proxy's to its loopback
# listener among them, has its answer leg in the reply direction, so
# admitting that one direction is what lets a deny-all box serve what
# reaches it, while a flow the box itself originates is original-direction
# and still meets the refusal — egress the box originates is what the deny
# denies, not the box answering a connection it did not open. The refusal
# is active — reject, never a silent drop — and each one logs,
# rate-limited, so a diagnostics bundle's daemon log tail carries the
# refused connections themselves.
#
# The output chain's second rule is the cohort's QUIC stance (BEP-018): a
# socket in the cohort's blocked leaf that sends UDP to port 443 gets ICMP
# port unreachable, an active reject, so a client falls back to TCP at once.
# The rule is fixed with the table like every other. The daemon decides
# who it reaches by moving the cohort's processes into that leaf and out of
# it, a cgroup.procs write inside the delegated slice. Its third rule is the
# same reject for a socket created in a box leaf that is in the
# $QUIC443_LEAF_SET set: a socket keeps the cgroup it was created in, so a
# socket a member opened before the cohort turned blocked is matched on
# its own leaf. Only the root-owned helper the install adds changes the
# set, one leaf under the allow subtree at a time. A first install declares
# it empty. A re-install declares it with the leaves in
# $quic443_kept_leaves, which kept_quic443_leaves read from the loaded
# table, so the delete and the re-declare in one transaction never take a
# blocked leaf out of the set, even for an instant.
#
# The classify chain is where a flow is classed, at the mangle priority —
# ahead of the dstnat and filter chains, and the last place the kernel
# admits a socket-cgroup match at all, which is why the classification
# lives at output while the translation at postrouting reads its result:
# the kernel refuses a socket match in a postrouting chain, so a rule
# keyed on one there has never been loadable. Only a connection that is
# new is classed (one already classed is never re-decided); the boxes
# subtree takes the cohort bit and the slice's remaining flows the node
# bit, the second guarded by the mask so the boxes rule's mark is final —
# every box leaf is inside the slice too, and the slice's rule must not
# re-class what the boxes rule already decided. Both rules write the
# mask's two bits and no others (`mark and ~mask or bit`), so bits another
# component of this host classes with survive classification untouched.
#
# The postrouting chain translates by the mark, not the socket, with a
# `lo` guard on each SNAT: a packet to the answerer never leaves the host,
# so translating its source would rewrite the reply the conntrack entry
# already knows. Rendered with no source identity it holds no rule: the
# un-enrolled host's two identities are the classify chain's matches and
# nothing is translated, and the chain stands so an association can add
# the reserved addresses to the same two marks without a reinstall.
#
# With --cohort-dscp, a VM guest's render adds the mark_cohort chain. It
# runs at postrouting as a filter chain, so it sees every packet, not only
# a connection's first. A packet of a connection the boxes cohort opened
# leaves with the given DSCP value. Every other packet leaves with the
# field cleared, so no process outside the cohort can wear the value. The
# VM host's gate reads the value to decide a frame from the guest's one
# address by the box's rules, and an unmarked frame by the node plane's.
#
# With --proxy-lane ADDR:PORT, a VM guest's render adds the
# $PROXY_LANE_SET set and the proxy_lane chain (BEP-083). The output chain
# sends a new TCP connection from the boxes subtree to ADDR, at PORT or at
# 443, to proxy_lane. That chain returns for a socket created in a box leaf
# that is in the set, and refuses every other one with the deny chain's
# counter, log prefix and reject. The daemon puts the own leaf of each
# resident host-address box that declares a credentialed upstream in the
# set, through the helper's lane-add verb. A member that declares none is
# never in the set, and nor is the cohort's blocked leaf, so the proxy's
# address is refused to both. The set is declared empty: only a guest
# renders it, and a guest renders its table once, at boot.
#
# The ipv6_out chain refuses every IPv6 connection a box in the boxes
# subtree opens to anything but loopback, whatever the box declares. A
# host-address box's allow list is decided by IPv4 address rules only, and
# this table has no IPv6 path to decide one on, so IPv6 would be a way
# around every box's verdict, the allow subtree's included. Its refusal is
# the deny chain's: replies admitted, then the same named counter, log
# prefix and active reject, so one counter reads every refusal this table
# makes, IPv4 and IPv6 alike.
#
# This refusal is the v1 posture, not the end state. It stays until the
# IPv6 admission path of design section 12 item 5 (gominimal/arch#43)
# lands. That path decides a box's IPv6 egress the way the IPv4 rules
# decide it, and replaces this blanket refusal. Until then, IPv6 is a way
# around the allow list, and this chain closes it. The chain's first rule
# names the link-local and metadata addresses, so their refusal does not
# depend on the blanket one.
#
# The shared_out chain refuses a box in the boxes subtree every connection
# to $REFUSED_IPV4_RANGES, whatever the box declares. It is a base chain of
# its own, so its accepts end only its own evaluation: the deny chain still
# refuses a deny-all box everything but the answerer. Its exceptions are
# replies, the box network $BOX_NETWORK, the answerer, and the DNS port of
# each IPv4 server in those ranges that $RESOLV_CONF names when the table
# is rendered. Loopback is outside both ranges and is never refused here.
# The caller sets $dns_servers from host_dns_servers once, so the records
# written after the load name the same servers the table admits.
render_ruleset() {
    dns_rule=
    if [ -n "$dns_servers" ]; then
        dns_rule="
        ip daddr { $dns_servers } meta l4proto { tcp, udp } th dport 53 accept"
    fi
    leaf_elements=
    if [ -n "${quic443_kept_leaves:-}" ]; then
        leaf_elements="$(printf '%s\n' "$quic443_kept_leaves" |
            awk 'NF { printf "%s\"%s\"", (n++ ? ", " : ""), $0 }')"
        leaf_elements="
        elements = { $leaf_elements }"
    fi
    carve_out_rule=
    dstnat_chain=
    snat_rules=
    if [ -n "$cohort_address" ]; then
        snat_rules="
        ct mark and $mask_hex == $cohort_hex oifname != \"lo\" snat ip to $cohort_address
        ct mark and $mask_hex == $node_hex oifname != \"lo\" snat ip to $node_plane_address"
    fi
    lane_set=
    lane_rule=
    lane_chain=
    if [ -n "$proxy_lane_address" ]; then
        lane_ports="{ $proxy_lane_port, 443 }"
        [ "$proxy_lane_port" != 443 ] || lane_ports=443
        lane_set="
    set $PROXY_LANE_SET {
        typeof socket cgroupv2 level $(box_leaf_level)
    }"
        lane_rule="
        ct state new ip daddr $proxy_lane_address tcp dport $lane_ports socket cgroupv2 level $(cgroup_level "$boxes_path") \"$boxes_path\" jump proxy_lane"
        lane_chain="
    chain proxy_lane {
        socket cgroupv2 level $(box_leaf_level) @$PROXY_LANE_SET return
        counter name \"$REFUSED_COUNTER\"
        limit rate 1/second burst 4 packets log prefix \"minimal-classifier: refused \" level warn
        reject with icmpx admin-prohibited
    }"
    fi
    dscp_chain=
    if [ -n "$cohort_dscp" ]; then
        dscp_chain="
    chain mark_cohort {
        type filter hook postrouting priority mangle; policy accept;
        ct mark and $mask_hex == $cohort_hex ip dscp set $cohort_dscp
        ct mark and $mask_hex != $cohort_hex ip dscp set 0
    }"
    fi
    carve_out_rule="
        ip daddr $answerer_address udp dport $answerer_port accept"
    dstnat_chain="
    chain dstnat {
        type nat hook output priority -100; policy accept;
        socket cgroupv2 level $(cgroup_level "$deny_path") \"$deny_path\" udp dport 53 dnat ip to $answerer_address:$answerer_port
    }"
    cat <<RULES
add table inet $TABLE_NAME
delete table inet $TABLE_NAME

table inet $TABLE_NAME {
    counter $REFUSED_COUNTER {
        packets 0 bytes 0
    }
    set $QUIC443_LEAF_SET {
        typeof socket cgroupv2 level $(box_leaf_level)$leaf_elements
    }$lane_set
    chain output {
        type filter hook output priority filter; policy accept;
        socket cgroupv2 level $(cgroup_level "$deny_path") "$deny_path" jump deny_out
        socket cgroupv2 level $(cgroup_level "$quic443_blocked_path") "$quic443_blocked_path" udp dport 443 reject with icmpx port-unreachable
        socket cgroupv2 level $(box_leaf_level) @$QUIC443_LEAF_SET udp dport 443 reject with icmpx port-unreachable$lane_rule
    }$lane_chain
    chain deny_out {
        ct state established,related ct direction reply accept$carve_out_rule
        counter name "$REFUSED_COUNTER"
        limit rate 1/second burst 4 packets log prefix "minimal-classifier: refused " level warn
        reject with icmpx admin-prohibited
    }
    chain shared_out {
        type filter hook output priority filter; policy accept;
        ip daddr { $REFUSED_IPV4_RANGES } socket cgroupv2 level $(cgroup_level "$boxes_path") "$boxes_path" jump shared_refuse
    }
    chain shared_refuse {
        ct state established,related ct direction reply accept
        ip daddr $BOX_NETWORK accept
        ip daddr $answerer_address udp dport $answerer_port accept$dns_rule
        counter name "$REFUSED_COUNTER"
        limit rate 1/second burst 4 packets log prefix "minimal-classifier: refused " level warn
        reject with icmpx admin-prohibited
    }
    chain ipv6_out {
        type filter hook output priority filter; policy accept;
        ip6 daddr { $REFUSED_IPV6_ADDRESSES } oifname != "lo" socket cgroupv2 level $(cgroup_level "$boxes_path") "$boxes_path" jump ipv6_refuse
        meta nfproto ipv6 oifname != "lo" socket cgroupv2 level $(cgroup_level "$boxes_path") "$boxes_path" jump ipv6_refuse
    }
    chain ipv6_refuse {
        ct state established,related ct direction reply accept
        counter name "$REFUSED_COUNTER"
        limit rate 1/second burst 4 packets log prefix "minimal-classifier: refused " level warn
        reject with icmpx admin-prohibited
    }$dstnat_chain
    chain classify {
        type filter hook output priority mangle; policy accept;
        ct state new socket cgroupv2 level $(cgroup_level "$boxes_path") "$boxes_path" ct mark set ct mark and $clear_hex or $cohort_hex
        ct state new ct mark and $mask_hex == 0 socket cgroupv2 level $(cgroup_level "$rel") "$rel" ct mark set ct mark and $clear_hex or $node_hex
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;$snat_rules
    }$dscp_chain
}
RULES
}

# kept_quic443_leaves — the box leaves in the loaded table's
# $QUIC443_LEAF_SET set, one per line, read with `nft -j list set`. It keeps
# only a leaf the helper can add: one directory directly under the allow
# subtree, with a plain name. A leaf whose directory is gone is dropped,
# because nft refuses a cgroup path that does not exist. No table, or no
# set, prints nothing. When the listing fails while the loaded table
# declares the set, it prints why and returns 1: rendering the set empty
# would let a blocked box send UDP to port 443 again. The loaded table is
# read from $host_ruleset, the listing scan_ct_mark_conflicts took.
kept_quic443_leaves() {
    local listing elems elem name why
    if ! listing="$(nft -j list set inet "$TABLE_NAME" "$QUIC443_LEAF_SET" </dev/null 2>/dev/null)"; then
        printf '%s\n' "$host_ruleset" | quic443_set_declared || return 0
        why="$(nft -j list set inet "$TABLE_NAME" "$QUIC443_LEAF_SET" 2>&1 >/dev/null </dev/null || true)"
        printf 'nft -j list set inet %s %s failed: %s' "$TABLE_NAME" "$QUIC443_LEAF_SET" "${why:-no error text}"
        return 1
    fi
    elems="$(printf '%s' "$listing" | tr -d '\n' | grep -o '"elem": *\[[^]]*\]' || true)"
    elems=${elems#*\[}
    printf '%s' "$elems" | { grep -o '"[^"]*"' || true; } | while IFS= read -r elem; do
        elem=${elem#\"}
        elem=${elem%\"}
        name=${elem#"$allow_path/"}
        [ "$name" != "$elem" ] || continue
        case "$name" in
            ''|.|..|-*|*/*|*[!A-Za-z0-9._-]*) continue ;;
        esac
        if [ ! -d "$tree_root/$BOXES_DIR/$ALLOW_DIR/$name" ]; then
            continue
        fi
        if [ -L "$tree_root/$BOXES_DIR/$ALLOW_DIR/$name" ]; then
            continue
        fi
        printf '%s\n' "$elem"
    done
}

# quic443_set_declared — succeeds when the `nft list ruleset` text on
# stdin declares the set $QUIC443_LEAF_SET in the table inet $TABLE_NAME.
quic443_set_declared() {
    awk -v table="table inet $TABLE_NAME {" -v set="set $QUIC443_LEAF_SET {" '
        $0 == table { in_table = 1; next }
        in_table && $0 == "}" { in_table = 0 }
        in_table { line = $0; sub(/^[ \t]+/, "", line); if (line == set) found = 1 }
        END { exit !found }'
}

# require_identities — the cohort's and the node plane's source identities
# are this host's to know, not the script's to guess, and they go together:
# a table that translates its cohort while the rest of the slice leaves
# with the host's own source identity is half of NET-078 wearing the other
# half's name, so an install refuses to render half of it. Neither given is
# whole too — the un-enrolled host, whose identities are the classify
# chain's two cgroup matches with no translation, because no egress gateway
# reads a source address until an association exists.
require_identities() {
    if { [ -z "$cohort_address" ] && [ -n "$node_plane_address" ]; } ||
        { [ -n "$cohort_address" ] && [ -z "$node_plane_address" ]; }; then
        die "the install needs both source identities or neither: pass --cohort-address ADDR (what the boxes cohort leaves as) and --node-plane-address ADDR (what the rest of the slice leaves as) together, or neither for an un-enrolled host"
    fi
}

# require_mask — the two ct-mark bits this install classifies with, checked
# and derived before anything renders: exactly two contiguous set bits
# inside the 32 the kernel gives a connection mark, and nothing else. One
# bit is no classification, three is a spelling mistake, and a bit above
# the 31st is not a mark the kernel can hold; each is refused with the
# reason, before a cgroup is made or a rule is written. The lowest bit
# classifies the boxes cohort, the other the rest of the slice, and every
# spelling the ruleset renders — the mask, its complement (what the
# classify chain clears), both bits — is derived from the one value, so
# they cannot drift into a rule that clears or compares bits it never set.
require_mask() {
    case "$ct_mark_mask" in
        0x*) ;;
        *)   die "--ct-mark-mask needs a 0x-prefixed hexadecimal value, got: $ct_mark_mask" ;;
    esac
    digits=${ct_mark_mask#0x}
    case "$digits" in
        ''|*[!0-9a-fA-F]*)
            die "--ct-mark-mask needs a hexadecimal value, got: $ct_mark_mask" ;;
    esac
    # Bash arithmetic is 64-bit signed, so a value with bits above the 32nd
    # parses rather than wrapping — which is exactly what must be refused
    # here, not silently classified with.
    mask_value=$((16#$(printf '%s' "$digits" | tr 'A-F' 'a-f')))
    if [ "$mask_value" -le 0 ] || [ "$mask_value" -gt $((0xffffffff)) ]; then
        die "--ct-mark-mask must name bits inside the 32 a connection mark holds, got: $ct_mark_mask"
    fi
    # Exactly two contiguous set bits: the mask is 3 shifted left by some k
    # in 0..30. Anything else — one bit, three or more, or two that are not
    # adjacent — is not a pair of identities and is refused.
    contiguous=
    k=0
    while [ "$k" -le 30 ]; do
        if [ "$mask_value" -eq $((3 << k)) ]; then
            contiguous=1
            break
        fi
        k=$((k + 1))
    done
    [ -n "$contiguous" ] ||
        die "--ct-mark-mask must name exactly two contiguous set bits (e.g. $DEFAULT_CT_MARK_MASK), got: $ct_mark_mask"
    cohort_bit=$((mask_value & -mask_value))
    node_bit=$((mask_value ^ cohort_bit))
    clear_mask=$((0xffffffff ^ mask_value))
    # Eight digits every time, so the value the record's name carries is the
    # value the ruleset renders — `printf %x` would drop leading zeros, and a
    # mask spelled two ways is a mask a reader has to compare by value
    # instead of by name.
    mask_hex=0x$(printf '%08x' "$mask_value")
    cohort_hex=0x$(printf '%08x' "$cohort_bit")
    node_hex=0x$(printf '%08x' "$node_bit")
    clear_hex=0x$(printf '%08x' "$clear_mask")
    refuse_well_known_mark_ranges
}

# mask_rerun_hint — the command a person runs to choose two other bits.
# It is min finalize-install, not this step: that command installs the
# boot unit too, and the unit carries the mask, so the choice outlives a
# reboot. A run of this step alone keeps the mask only until the next boot.
mask_rerun_hint() {
    printf 'min finalize-install --ct-mark-mask <mask>'
}

# adopt_recorded_mask — with no --ct-mark-mask, an install re-applies the
# mask a previous install recorded under the tree, so a re-run classifies
# with the bits the operator chose and not the default. Exactly one
# record is adopted. Two records that disagree are a step that did not
# finish, and the default stands.
adopt_recorded_mask() {
    local recorded
    [ -z "$ct_mark_mask_given" ] || return 0
    recorded="$(recorded_ct_mark_masks "$tree_root")"
    case "$recorded" in
        ''|*"
"*) return 0 ;;
    esac
    ct_mark_mask=$recorded
    note "using the ct-mark mask $recorded that the previous install recorded at $tree_root"
}

# refuse_well_known_mark_ranges — a mask that touches a range in
# WELL_KNOWN_MARK_RANGES is refused, with the range and the component that
# classes with it named. The scan reads only the rules loaded now, and a
# component that starts after the install would share bits with this
# table, each side overwriting the other's marks.
refuse_well_known_mark_ranges() {
    local component range
    while read -r component range; do
        [ -n "$component" ] || continue
        if [ $((mask_value & range)) -ne 0 ]; then
            printf 'error: --ct-mark-mask %s uses bits in %s, the range %s marks connections with. The two would overwrite each other'"'"'s marks.\n' \
                "$mask_hex" "$range" "$component" >&2
            die "refusing to install with that mask. Choose two contiguous bits outside $range and run: $(mask_rerun_hint)"
        fi
    done <<EOF
$WELL_KNOWN_MARK_RANGES
EOF
}

# The note a conflict line carries for an iptables-nft CONNMARK whose
# masks no iptables-save listing showed.
readonly UNLISTED_CONNMARK="an iptables rule whose masks iptables-save did not list"

# ct_mark_conflicts_in — the lines of an nftables or iptables-save listing,
# read on stdin, whose ct-mark use touches either of the mask's two bits —
# this step's own table's rules excepted, because a re-install replaces
# that whole table rather than sharing bits with it. One awk, POSIX on
# purpose (this script runs on BSD awk too): it has no strtonum and no
# bitwise operators, so hexadecimal values are parsed by hand and each bit
# is tested with a division and a remainder. The 0x spellings both listings
# print are found lexically; the decimal spellings iptables' mark options
# use are read from the value that follows each one, split on the "/" of a
# value/mask pair — a mask naming a bit is a use of it, never mind which
# side of the pair it is on.
ct_mark_conflicts_in() {
    awk -v a="$cohort_bit" -v b="$node_bit" -v own="$TABLE_NAME" -v saver="${1:-iptables}" -v unlisted="$UNLISTED_CONNMARK" '
        function bit(v, x) { return int(v / x) % 2 == 1 }
        function hex(s,  i, d, v) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                d = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1
                if (d < 0) return -1
                v = v * 16 + d
            }
            return v
        }
        # A number as either listing spells one: 0x hexadecimal or decimal.
        # -1 for anything else.
        function num(s) {
            if (s ~ /^0[xX][0-9a-fA-F]+$/) return hex(substr(s, 3))
            if (s ~ /^[0-9]+$/) return s + 0
            return -1
        }
        # ct_set_writes — which of the two bits a `ct mark set` statement
        # can change, decoded from its value: the tokens t[1..n] after "ct
        # mark set". It sets wa and wb for the two bits, wall when it
        # writes every bit (no mask avoids it), and stop to the index of
        # the first token past the value. Only what a write can change is
        # counted, so a value that keeps a bit is no use of it:
        #   - a value read from the ct mark itself keeps every bit, then
        #     "and K" (or "&") can change the bits outside K, and "or V",
        #     "xor V" ("|", "^") the bits of V, where V is a constant or a
        #     packet mark under a mask ("meta mark & M"; with no mask, every
        #     bit);
        #   - "mark and 0xM", the bare "mark" spelled with a word, is how
        #     nft prints an iptables-nft CONNMARK --save-mark --nfmask 0xM
        #     --ctmask 0xM through libxtables: libxt_CONNMARK prints that
        #     spelling only when the two masks are equal, and the kernel
        #     keeps every connection-mark bit outside --ctmask, so it changes
        #     the bits of M alone. nft prints a native packet-mark read as
        #     "meta mark" and an AND as "&", so this spelling is never one;
        #   - any other value (a constant, "meta mark", "meta mark & M",
        #     the bare "mark" CONNMARK --save-mark with no masks) replaces
        #     the whole connection mark, every bit of it;
        #   - a shift or a parenthesis is not decoded, and counts as a use
        #     of both bits.
        function ct_set_writes(t, n,   i, j, v) {
            wa = 0; wb = 0; wall = 0; stop = n + 1
            if (t[1] == "mark" && t[2] == "and" && t[3] ~ /^0[xX][0-9a-fA-F]+$/ &&
                t[4] !~ /^(and|or|xor|&|\||\^|<<|>>)$/) {
                v = hex(substr(t[3], 3))
                wa = bit(v, a); wb = bit(v, b); stop = 4
                return
            }
            if (!(t[1] == "ct" && t[2] == "mark")) { wall = 1; return }
            i = 3
            while (i <= n) {
                if (t[i] == "and" || t[i] == "&") {
                    v = num(t[i + 1])
                    if (v < 0) { wa = 1; wb = 1; return }
                    if (!bit(v, a)) wa = 1
                    if (!bit(v, b)) wb = 1
                    i += 2
                } else if (t[i] == "or" || t[i] == "|" || t[i] == "xor" || t[i] == "^") {
                    j = 0
                    if (t[i + 1] == "meta" && t[i + 2] == "mark") j = i + 3
                    else if (t[i + 1] == "mark") j = i + 2
                    if (j) {
                        v = (t[j] == "and" || t[j] == "&") ? num(t[j + 1]) : -1
                        if (v < 0) { wall = 1; return }
                        i = j + 2
                    } else {
                        v = num(t[i + 1])
                        if (v < 0) { wa = 1; wb = 1; return }
                        i += 2
                    }
                    if (bit(v, a)) wa = 1
                    if (bit(v, b)) wb = 1
                } else if (t[i] ~ /^(<<|>>|\(|\))$/) {
                    wa = 1; wb = 1; return
                } else break
            }
            stop = i
        }
        # XT_RULES names the rules whose kernel form is an xt compat target,
        # one "family table chain handle target" per line (xt_target_rules_in),
        # and COVERED the "family table" pairs an nf_tables iptables-save
        # listing was read for (nft_save_tables_in).
        BEGIN {
            n = split(ENVIRON["XT_RULES"], rows, "\n")
            for (r = 1; r <= n; r++) {
                if (split(rows[r], f, " ") == 5) xt[f[1] " " f[2] " " f[3] " " f[4]] = f[5]
            }
            n = split(ENVIRON["COVERED"], rows, "\n")
            for (r = 1; r <= n; r++) if (rows[r] != "") covered[rows[r]] = 1
        }
        # The netlink lines `nft --debug=netlink` adds: a rule header and its
        # bracketed expressions. They are read by xt_target_rules_in, not here.
        /^[ \t]*\[ / { next }
        /^(ip|ip6|inet|arp|bridge|netdev) [^ ]+ [^ ]+ [0-9]+( [0-9]+)*[ \t]*$/ { next }
        # A table header names whose rules follow: everything until the next
        # header belongs to it, and this step replacing its own table is not
        # a host it must refuse to install over.
        $1 == "table" { own_table = ($3 == own); family = $2; tname = $3; where = "table " $2 " " $3; chain = ""; next }
        own_table { next }
        $1 == "chain" { chain = $2; next }
        # iptables-save: "*mangle" opens a table, "-A CHAIN" names a rule.
        /^\*/ { where = saver " table " substr($1, 2); chain = ""; next }
        # A rule whose kernel form is an xt compat target: nft prints it
        # through libxtables, and that text is not what the kernel runs (it
        # drops a CONNMARK --ctmask, or names no bits at all for a target
        # libxtables cannot translate). Its masks are read from the
        # iptables-save listing of its family instead, which spells them
        # out, so the nft line is skipped where that listing covers its
        # table. Where none does, a CONNMARK is refused whatever its nft
        # text says: this step cannot see which bits it keeps, so it fails
        # closed, as if the rule wrote every bit.
        # The netlink form names the target by the handle of the rule. Without
        # it, the nft text still names a CONNMARK libxtables could not
        # translate ("xt target CONNMARK"); one it could translate is
        # decoded from that text below, which is exact for it because
        # libxtables prints a masked save only when its two masks agree.
        family != "" && (/ # handle [0-9]+$/ || /xt target "?CONNMARK/) {
            target = ""
            if ($0 ~ / # handle [0-9]+$/) {
                key = family " " tname " " chain " " $NF
                if (key in xt) target = xt[key]
            }
            if (target == "" && $0 ~ /xt target "?CONNMARK/) target = "CONNMARK"
            if (target != "") {
                if ((family " " tname) in covered) next
                if (target == "CONNMARK") {
                    line = $0
                    sub(/^[ \t]+/, "", line)
                    sub(/ # handle [0-9]+$/, "", line)
                    printf "  %s, chain %s: %s (%s)\n", where, chain, line, unlisted
                    next
                }
            }
        }
        /ct mark|CONNMARK|connmark/ {
            line = $0
            sub(/^[ \t]+/, "", line)
            sub(/ # handle [0-9]+$/, "", line)
            hit = 0
            whole = 0
            if ($1 == "-A") chain = $2
            # A write with no explicit mask sets every bit of the connection
            # mark, whatever value it writes, so it overlaps every mask: an
            # nft `ct mark set` whose value replaces the mark (`ct mark set
            # meta mark`, `ct mark set 0x1`; see ct_set_writes), a CONNMARK
            # --set-mark or --set-xmark with no "/mask", and a CONNMARK
            # --save-mark with no --mask or --ctmask. An nft `ct mark set`
            # is decoded whole by ct_set_writes, so the 0x values its value
            # names are not scanned again below: the mask of an "and" names
            # the bits the write keeps, not the ones it uses. A rule can
            # carry more than one statement, so every `ct mark set` on the
            # line is decoded, each from where the last value ended.
            scan = ""
            rest = line
            while (match(rest, /ct mark set /)) {
                scan = scan " " substr(rest, 1, RSTART - 1)
                nt = split(substr(rest, RSTART + RLENGTH), toks, /[ \t]+/)
                ct_set_writes(toks, nt)
                if (wall) whole = 1
                if (wa || wb) hit = 1
                rest = ""
                for (k = stop; k <= nt; k++) rest = rest " " toks[k]
            }
            scan = scan " " rest
            if (line ~ /CONNMARK/) {
                for (i = 1; i < NF; i++) {
                    if ($i == "--set-mark" || $i == "--set-xmark") {
                        if ($(i + 1) !~ /\// || tolower($(i + 1)) ~ /\/0xffffffff$/) whole = 1
                    }
                }
                # iptables-save spells a save with no mask as an all-ones one.
                if (line ~ /--save-mark/) {
                    if (line !~ /--(mask|ctmask) /) whole = 1
                    if (tolower(line) ~ /--(mask|ctmask) 0xffffffff/) whole = 1
                }
            }
            if (whole) hit = 1
            rest = scan
            while (match(rest, /0[xX][0-9a-fA-F]+/)) {
                v = hex(substr(rest, RSTART + 2, RLENGTH - 2))
                if (v >= 0 && (bit(v, a) || bit(v, b))) hit = 1
                rest = substr(rest, RSTART + RLENGTH)
            }
            for (i = 1; i < NF; i++) {
                if ($i ~ /^--(set-mark|set-xmark|or-mark|and-mark|xor-mark|save-mark|restore-mark|mask|mark)$/) {
                    split($(i + 1), parts, "/")
                    for (p in parts) {
                        if (parts[p] ~ /^0[xX]/ || parts[p] !~ /^[0-9]+$/) continue
                        if (bit(parts[p] + 0, a) || bit(parts[p] + 0, b)) hit = 1
                    }
                }
            }
            if (hit) {
                comp = where == "" ? "the host ruleset" : where
                if (chain != "") comp = comp ", chain " chain
                # The packet-mark match of a whole-mark write, read from the
                # rule before its first `ct mark set`: the packets it writes
                # the connection mark for. ct_mark_rule_owners reads its mask
                # back to name a well-known mark range.
                why = ""
                if (whole) {
                    why = " (writes every bit of the connection mark"
                    head = line
                    if (index(head, "ct mark set ")) head = substr(head, 1, index(head, "ct mark set ") - 1)
                    if (match(head, /meta mark (&|and) 0[xX][0-9a-fA-F]+( (!=|==))? 0[xX][0-9a-fA-F]+/))
                        why = why ", for packets that match " substr(head, RSTART, RLENGTH)
                    why = why ")"
                }
                printf "  %s: %s%s\n", comp, line, why
            }
        }
    '
}

# xt_target_rules_in — the rules of a `nft -a --debug=netlink list ruleset`
# listing, read on stdin, whose kernel form carries an xt compat target
# (the `[ target name CONNMARK rev 2 ]` iptables-nft writes), one "family
# table chain handle target" per line. The netlink header names the rule
# by family, table, chain and handle, the same four the -a text carries
# beside the rule.
xt_target_rules_in() {
    awk '
        /^(ip|ip6|inet|arp|bridge|netdev) [^ ]+ [^ ]+ [0-9]+( [0-9]+)*[ \t]*$/ { key = $1 " " $2 " " $3 " " $4; next }
        /^[ \t]*\[ target name [^ ]+ / { if (key != "") print key, $4; next }
        /^[ \t]*\[ / { next }
        { key = "" }
    '
}

# nft_save_tables_in <family> — the tables an nf_tables iptables-save
# listing, read on stdin, lists rules for, one "family table" per line. A
# table iptables-nft cannot read is printed as a comment instead of a
# "*table" header, so it is not counted.
nft_save_tables_in() {
    awk -v family="$1" '/^\*/ { print family, substr($1, 2) }'
}

# nft_backed_save <ip|ip6> — the iptables-save listing of one family as the
# nf_tables backend prints it: ip(6)tables-nft-save where it exists, or
# ip(6)tables-save when it reports the nf_tables backend. Fails when
# neither can be read. These are the rules nft holds as xt compat targets,
# with every mask spelled out.
nft_backed_save() {
    local stem=iptables
    [ "$1" = ip6 ] && stem=ip6tables
    if command -v "$stem-nft-save" >/dev/null 2>&1; then
        "$stem-nft-save" 2>/dev/null
        return
    fi
    command -v "$stem-save" >/dev/null 2>&1 || return 1
    case "$("$stem-save" --version 2>/dev/null)" in
        *nf_tables*) "$stem-save" 2>/dev/null ;;
        *) return 1 ;;
    esac
}

# legacy_save <ip|ip6> — the iptables-save listing of one family from the
# legacy backend, whose rules bypass nft's own view: ip(6)tables-save when
# it does not report the nf_tables backend. Fails when there is none.
legacy_save() {
    local stem=iptables
    [ "$1" = ip6 ] && stem=ip6tables
    command -v "$stem-save" >/dev/null 2>&1 || return 1
    case "$("$stem-save" --version 2>/dev/null)" in
        *nf_tables*) return 1 ;;
    esac
    "$stem-save" 2>/dev/null
}

# join_lines <lines> <more> — two lists of lines as one. Command
# substitution strips the trailing newline, so they are joined with one,
# or two rules print as one line.
join_lines() {
    printf '%s' "$1${1:+${2:+
}}$2"
}

# ct_mark_conflicts_in_listings — the rules of the listings
# scan_ct_mark_conflicts read that use the bits $cohort_bit and $node_bit,
# one per line. The scan reads each listing once, so free_ct_mark_mask can
# test other bits against the same rules.
ct_mark_conflicts_in_listings() {
    local family saver saved hits found=""
    for family in ip ip6; do
        saver=iptables
        [ "$family" = ip6 ] && saver=ip6tables
        if [ "$family" = ip ]; then saved="$scan_nft_ip"; else saved="$scan_nft_ip6"; fi
        if [ -n "$saved" ]; then
            hits="$(printf '%s\n' "$saved" | ct_mark_conflicts_in "$saver")"
            found="$(join_lines "$found" "$hits")"
        fi
        if [ "$family" = ip ]; then saved="$scan_legacy_ip"; else saved="$scan_legacy_ip6"; fi
        if [ -n "$saved" ]; then
            hits="$(printf '%s\n' "$saved" | ct_mark_conflicts_in "$saver")"
            found="$(join_lines "$found" "$hits")"
        fi
    done
    hits="$(printf '%s\n' "$scan_annotated" | XT_RULES="$scan_xt_rules" COVERED="$scan_covered" ct_mark_conflicts_in)"
    join_lines "$hits" "$found"
}

# free_ct_mark_mask — two contiguous bits that no rule of the scanned
# listings uses and no range in WELL_KNOWN_MARK_RANGES touches, as a 0x
# mask on stdout. The highest such pair wins. It fails when no pair is
# free. The bits the install chose are put back before it returns.
free_ct_mark_mask() {
    local k candidate component range taken
    local chosen_cohort="$cohort_bit" chosen_node="$node_bit"
    k=30
    while [ "$k" -ge 0 ]; do
        candidate=$((3 << k))
        taken=
        while read -r component range; do
            [ -n "$component" ] || continue
            [ $((candidate & range)) -eq 0 ] || taken=1
        done <<EOF_RANGES
$WELL_KNOWN_MARK_RANGES
EOF_RANGES
        if [ -z "$taken" ]; then
            cohort_bit=$((1 << k))
            node_bit=$((2 << k))
            if [ -z "$(ct_mark_conflicts_in_listings)" ]; then
                cohort_bit=$chosen_cohort
                node_bit=$chosen_node
                printf '0x%08x\n' "$candidate"
                return 0
            fi
        fi
        k=$((k - 1))
    done
    cohort_bit=$chosen_cohort
    node_bit=$chosen_node
    return 1
}

# ct_mark_rule_owners — for each conflict line on stdin ("  <where>, chain
# <chain>: <rule>"), one line that names the program whose table or chain
# name the rule carries, or says that the names match no program this step
# knows. The names are a convention each program keeps, so the line says
# the match is by name. A rule no name matches, whose packet-mark match
# (ct_mark_conflicts_in) has a mask inside a range in
# WELL_KNOWN_MARK_RANGES, is said to match that range, and the program that
# uses the range is said to be one that can load it. With
# "unowned" as $1 it prints only the whole-mark rules that neither a name
# nor a range ties to a program.
ct_mark_rule_owners() {
    RANGES="$WELL_KNOWN_MARK_RANGES" awk -v unowned="${1:-}" '
        function bit(v, x) { return int(v / x) % 2 == 1 }
        function hex(s,  i, d, v) {
            v = 0
            for (i = 1; i <= length(s); i++) {
                d = index("0123456789abcdef", tolower(substr(s, i, 1))) - 1
                if (d < 0) return -1
                v = v * 16 + d
            }
            return v
        }
        # The well-known range that holds every bit of the mask m, as
        # "<component> <range>", or "" for none. A mask with a bit outside
        # the range, or no bit at all, matches marks the range does not
        # account for, so it names no range.
        function range_of(m,  r, f, v, x, inside) {
            if (m <= 0) return ""
            for (r = 1; r <= nranges; r++) {
                if (split(ranges[r], f, " ") != 2) continue
                v = hex(substr(f[2], 3))
                inside = 1
                for (x = 1; x < 4294967296; x *= 2)
                    if (bit(m, x) && !bit(v, x)) { inside = 0; break }
                if (inside) return f[1] " " f[2]
            }
            return ""
        }
        BEGIN { nranges = split(ENVIRON["RANGES"], ranges, "\n") }
        function owner(table, chain,  t, c) {
            t = tolower(table); c = tolower(chain)
            if (t ~ /tailscale/ || c ~ /^ts-/) return "Tailscale"
            if (t ~ /^kube-proxy$/ || c ~ /^kube-/) return "kube-proxy"
            if (c ~ /^docker/) return "Docker"
            if (t == "firewalld" || c ~ /^firewalld/) return "firewalld"
            if (t == "netavark" || c ~ /^netavark/) return "Podman (netavark)"
            if (c ~ /^libvirt/) return "libvirt"
            if (t ~ /^wg[-_]quick/) return "wg-quick"
            if (c ~ /^cilium/) return "Cilium"
            if (c ~ /^cali-/) return "Calico"
            if (c ~ /^ufw/) return "ufw"
            if (c ~ /^f2b-/) return "fail2ban"
            if (t == "mullvad") return "Mullvad VPN"
            return ""
        }
        {
            line = $0
            sub(/^ +/, "", line)
            colon = index(line, ": ")
            if (colon == 0) next
            where = substr(line, 1, colon - 1)
            table = where; chain = ""
            at = index(where, ", chain ")
            if (at > 0) { table = substr(where, 1, at - 1); chain = substr(where, at + 8) }
            n = split(table, words, " ")
            name = owner(words[n], chain)
            known = ""
            if (match(line, /for packets that match meta mark (&|and) 0[xX][0-9a-fA-F]+/)) {
                m = substr(line, RSTART, RLENGTH)
                sub(/.* /, "", m)
                known = range_of(hex(substr(m, 3)))
            }
            if (unowned != "") {
                if (line ~ /\(writes every bit of the connection mark/ && name == "" && known == "") print line
                next
            }
            # One line for each table, chain and explanation: two rules in
            # one chain that match different ranges, or one range and none,
            # each get a line, so a rule the unowned pass finds has one too.
            key = where SUBSEP (name != "" ? "" : known)
            if (key in seen) next
            seen[key] = 1
            if (name != "")
                printf "The rule in %s belongs to %s, by the name of its table or chain.\n", where, name
            else if (known != "") {
                split(known, f, " ")
                # Only the mask ties the rule to the range, so the line
                # says the program can load it, not that it does, and names
                # the step for a rule that another program loads.
                printf "The rule in %s matches the packet-mark bits %s. %s marks connections with these bits, so %s can load this rule. If another program loads it, that program must write only the connection-mark bits it uses.\n", where, f[2], f[1], f[1]
            } else
                printf "The rule in %s belongs to a program that this step cannot name from its table and chain.\n", where
        }
    '
}

# scan_ct_mark_conflicts — before loading, the ruleset this host already
# carries is read for any ct-mark use that touches the bits this install
# classifies with. The connection mark is a shared namespace: a component
# already writing one of these bits would be overwritten by the classify
# chain and would overwrite it back, and each side silently corrupts the
# other's classification — so the install refuses, naming the rule and the
# override, rather than loading a table over a conflict its own scan
# shows. `nft list ruleset` must succeed: a ruleset this step cannot read
# is a host it refuses to guess about, and that listing also carries every
# rule the nft backend of iptables holds.
#
# nft's text is trusted only for native expressions. A rule iptables-nft
# wrote is an xt compat target in the kernel, and nft prints it through
# libxtables, which can drop its masks (a CONNMARK --save-mark loses its
# --ctmask), so the scan finds those rules in the netlink form and reads
# them from the nf_tables iptables-save and ip6tables-save listings, which
# spell every mask. The legacy iptables-save and ip6tables-save are read
# where they exist, for rules that bypass nft's view. A listing other than
# nft's own is skipped where it cannot be read: a CONNMARK it would have
# covered is then refused as one that may write every bit
# (ct_mark_conflicts_in), and any other rule it would have listed is not in
# nft's view at all.
scan_ct_mark_conflicts() {
    if ! listing="$(nft list ruleset 2>/dev/null)"; then
        die "cannot read this host's ruleset with \`nft list ruleset\` to check the ct-mark bits $mask_hex: refusing to load a classification over a ruleset this step cannot see"
    fi
    # kept_quic443_leaves reads the same listing, so nft lists it once.
    host_ruleset="$listing"
    # The same listing with each rule's handle and its netlink form. nft
    # may write the netlink lines and the text to different streams, so
    # both are read; a line of neither kind matches no rule of the scan.
    # An nft that cannot print the netlink form leaves the scan the plain
    # listing: an xt CONNMARK is then found by its text alone
    # (ct_mark_conflicts_in), as the scan did before it read netlink. So
    # does an annotated listing that carries no table the plain one does:
    # the scan never reads less than the plain listing shows.
    if ! annotated="$(nft -a --debug=netlink list ruleset 2>&1)"; then
        annotated="$listing"
    fi
    case "$listing" in
        *"table "*)
            case "$annotated" in
                *"table "*) ;;
                *) annotated="$listing" ;;
            esac ;;
    esac
    local family saved
    scan_annotated="$annotated"
    scan_xt_rules="$(printf '%s\n' "$annotated" | xt_target_rules_in)"
    scan_covered=""
    scan_nft_ip=""
    scan_nft_ip6=""
    scan_legacy_ip=""
    scan_legacy_ip6=""
    for family in ip ip6; do
        if saved="$(nft_backed_save "$family")" && [ -n "$saved" ]; then
            scan_covered="$(join_lines "$scan_covered" "$(printf '%s\n' "$saved" | nft_save_tables_in "$family")")"
            if [ "$family" = ip ]; then scan_nft_ip="$saved"; else scan_nft_ip6="$saved"; fi
        fi
        if saved="$(legacy_save "$family")" && [ -n "$saved" ]; then
            if [ "$family" = ip ]; then scan_legacy_ip="$saved"; else scan_legacy_ip6="$saved"; fi
        fi
    done
    conflicting="$(ct_mark_conflicts_in_listings)"
    if [ -n "$conflicting" ]; then
        printf 'error: this host already uses the ct-mark bits %s this install classifies with:\n%s\n' "$mask_hex" "$conflicting" >&2
        printf '%s\n' "$conflicting" | ct_mark_rule_owners >&2
        # A rule that writes every bit overlaps every mask, so no other
        # mask avoids it: the remedy is the rule, not the flag. A CONNMARK
        # whose masks no listing showed may be such a rule, and its remedy
        # is the listing.
        case "$conflicting" in
            *"$UNLISTED_CONNMARK"*)
                die "refusing to install over an iptables CONNMARK rule whose masks this step cannot read, so it may write the bits this install uses. Install iptables with its nf_tables backend, so that iptables-save and ip6tables-save list the rule, then run min finalize-install again." ;;
            *"(writes every bit of the connection mark"*)
                # A rule another program loads is that program's to change,
                # so the refusal tells the user to change it only when some
                # whole-mark rule has no known program or mark range.
                if [ -n "$(printf '%s\n' "$conflicting" | ct_mark_rule_owners unowned)" ]; then
                    die "refusing to install over a rule that writes every bit of the connection mark: no --ct-mark-mask avoids it. Change that rule to write only the bits it uses, then run min finalize-install again."
                fi
                die "refusing to install over a rule that writes every bit of the connection mark: no --ct-mark-mask avoids it. The lines above name the program or the mark range of that rule. When this host's ruleset no longer has the rule, run min finalize-install again." ;;
        esac
        local free
        if free="$(free_ct_mark_mask)"; then
            printf 'No rule this step read uses the bits %s, and no program this step knows marks connections with them. To use them, run: min finalize-install --ct-mark-mask %s\n' "$free" "$free" >&2
        fi
        die "refusing to install over another ct-mark user. Choose two contiguous bits that no rule above uses and run: $(mask_rerun_hint)"
    fi
}

# recorded_ct_mark_masks <tree-root> — the ct-mark masks an install
# recorded beside the marker, one per line: the record is a cgroup named
# "$MASK_RECORD_PREFIX<0x mask>", so the name carries the value, and a
# reader never has to guess the default. Uninstall and --check read it
# here, and the daemon's probe reads the same names its own way.
recorded_ct_mark_masks() {
    for record in "$1"/"$MASK_RECORD_PREFIX"*; do
        [ -d "$record" ] || continue
        printf '%s\n' "${record#"$1/$MASK_RECORD_PREFIX"}"
    done
}

if [ "$mode" = check ]; then
    do_check
    exit 0
fi

# --print-ruleset: the table this step would load, on stdout, and nothing
# else — no root, no tree, no table, no marker. It is how the daemon's own
# tests read the rule set they assert against, so what they pin is what a
# host actually loads, not a second spelling of it kept in step.
if [ "$mode" = print_ruleset ]; then
    verify_mount >/dev/null
    require_identities
    require_mask
    compute_cgroup_paths
    dns_servers="$(host_dns_servers)"
    render_ruleset
    exit 0
fi

# The root check is the one thing the rehearsal posture lifts; everything
# else runs unchanged.
if [ "$rehearsal" != 1 ]; then
    [ "$(id -u)" -eq 0 ] || die "must run as root (try: sudo $0${original_args[0]+ }${original_args[*]-})"
fi

if [ "$mode" = place ]; then
    place_daemon
    exit 0
fi

if [ "$mode" = place_listener ]; then
    place_listener
    exit 0
fi

if [ "$mode" = uninstall ]; then
    # The table first: it is this step's own artifact and it outlives the
    # cgroups it is keyed on — a table left loaded over a removed tree
    # decides nothing while still looking installed. rmdir, never rm, for
    # everything else: on the real filesystem these are cgroups, and the
    # kernel refuses to remove one that still holds a process — which is
    # exactly the guard wanted here (stop minimald first).
    if command -v nft >/dev/null 2>&1 &&
        nft list table inet "$TABLE_NAME" >/dev/null 2>&1
    then
        nft delete table inet "$TABLE_NAME" ||
            die "cannot remove the classifier table inet $TABLE_NAME (is another nft call holding it?)"
        note "removed the classifier table inet $TABLE_NAME"
    fi
    if [ "$rehearsal" != 1 ] || [ "$quic443_helper_overridden" = 1 ]; then
        rm -f "$QUIC443_SUDOERS" "$QUIC443_HELPER"
    fi
    rmdir "$tree_root/$DAEMON_LEAF" 2>/dev/null || true
    rmdir "$tree_root/$TABLE_MARKER" 2>/dev/null || true
    # The mask records go with the marker they were written beside, read
    # back by prefix so whatever mask an install chose comes away with its
    # install, never a record left vouching for a table that is gone.
    for record in "$tree_root"/"$MASK_RECORD_PREFIX"* "$tree_root"/"$CARVE_OUT_RECORD_PREFIX"* "$tree_root"/"$RULES_VERSION_RECORD_PREFIX"* "$tree_root"/"$DNS_SERVER_RECORD_PREFIX"*; do
        [ -d "$record" ] || continue
        rmdir "$record" 2>/dev/null || true
    done
    # The effect probe's throwaway leaves, filter-probe-<pid>: a daemon
    # stopped in the middle of its probe leaves one behind, empty. rmdir
    # removes only an empty one, and a box's own leaf is never swept here:
    # it still stops the uninstall below.
    for probe_leaf in "$tree_root/$BOXES_DIR/$DENY_DIR"/filter-probe-*; do
        [ -d "$probe_leaf" ] || continue
        rmdir "$probe_leaf" 2>/dev/null || true
    done
    rmdir "$tree_root/$BOXES_DIR/$DENY_DIR" 2>/dev/null || true
    rmdir "$tree_root/$BOXES_DIR/$ALLOW_DIR" 2>/dev/null || true
    rmdir "$tree_root/$BOXES_DIR/$QUIC443_BLOCKED_DIR" 2>/dev/null || true
    rmdir "$tree_root/$BOXES_DIR" 2>/dev/null || true
    if rmdir "$tree_root" 2>/dev/null; then
        note "removed the classifier tree at $tree_root"
        exit 0
    fi
    die "could not remove $tree_root: a live leaf or process still holds it (stop minimald and its sessions first)"
fi

# --quic443-helper-only: the helper and its sudoers rule alone. The helper
# reads no ct mark, so the scan that refuses a table over another ct-mark
# user does not run, and no tree or table is laid out or loaded. The helper
# names the tree's allow subtree, so the mount is still verified and the
# paths are derived the way an install derives them.
if [ "$mode" = quic443_helper ]; then
    verify_mount
    resolve_owner
    compute_cgroup_paths
    command -v nft >/dev/null 2>&1 ||
        die "nft is this step's dependency: install it (e.g. apt install nftables) and run this step again"
    quic443_nft=
    if [ "$rehearsal" != 1 ] || [ "$quic443_helper_overridden" = 1 ]; then
        resolve_quic443_nft
    fi
    install_quic443_helper
    if [ "$rehearsal" != 1 ] || [ "$quic443_helper_overridden" = 1 ]; then
        note "installed $QUIC443_HELPER: account $owner_uid can run it with sudo -n to add or remove one box leaf in $ALLOW_DIR/ in the set that is refused UDP to port 443 ($QUIC443_SUDOERS)"
    fi
    exit 0
fi

verify_mount
resolve_owner
require_identities
adopt_recorded_mask
require_mask
command -v nft >/dev/null 2>&1 ||
    die "nft is this step's dependency: install it (e.g. apt install nftables) and run this step again"
# The helper runs nft as root, so the nft it will run is checked here,
# before anything is laid out or loaded: a refused binary changes nothing.
quic443_nft=
if [ "$rehearsal" != 1 ] || [ "$quic443_helper_overridden" = 1 ]; then
    resolve_quic443_nft
fi
# The bits this install classifies with are nobody else's: whatever ruleset
# the host carries is scanned for a ct-mark user of them, ours excepted,
# and a conflict is refused, named, with the override — never installed
# over, because a silent overwrite would corrupt both sides' facts. The
# scan runs before anything is laid out, so a refused install touches
# nothing on the host.
scan_ct_mark_conflicts

# mkdir, not install -d: on a cgroup2 mount mkdir is the operation itself (the
# hierarchy decides its own permissions, there is no mode to set), and it is
# the one form every host this script runs on guarantees — BSD install -d is a
# different tool with its own default mode.
mkdir -p "$tree_root" ||
    die "cannot create $tree_root (is cgroup2 mounted there, and this account allowed to?)"
mkdir -p "$tree_root/$DAEMON_LEAF" "$tree_root/$BOXES_DIR"
mkdir "$tree_root/$BOXES_DIR/$DENY_DIR" 2>/dev/null ||
    [ -d "$tree_root/$BOXES_DIR/$DENY_DIR" ] ||
    die "cannot create $tree_root/$BOXES_DIR/$DENY_DIR"
mkdir "$tree_root/$BOXES_DIR/$ALLOW_DIR" 2>/dev/null ||
    [ -d "$tree_root/$BOXES_DIR/$ALLOW_DIR" ] ||
    die "cannot create $tree_root/$BOXES_DIR/$ALLOW_DIR"
mkdir "$tree_root/$BOXES_DIR/$QUIC443_BLOCKED_DIR" 2>/dev/null ||
    [ -d "$tree_root/$BOXES_DIR/$QUIC443_BLOCKED_DIR" ] ||
    die "cannot create $tree_root/$BOXES_DIR/$QUIC443_BLOCKED_DIR"

# Delegate each cgroup this script lays out — the slice first, because a
# migration between two of its leaves is a write to the slice's own
# cgroup.procs — as the v2 contract spells it: the directory plus
# cgroup.procs, cgroup.threads and cgroup.subtree_control. Ownership of a
# directory alone is not delegation: the daemon's migrations are writes to
# the common ancestor's cgroup.procs, and enabling controllers in the
# leaves below is a write to subtree_control. Nothing above the slice is
# touched — the mount root stays root-owned, which is the barrier.
for cgroup in \
    "" "/$DAEMON_LEAF" "/$BOXES_DIR" \
    "/$BOXES_DIR/$DENY_DIR" "/$BOXES_DIR/$ALLOW_DIR" \
    "/$BOXES_DIR/$QUIC443_BLOCKED_DIR"
do
    dir="$tree_root$cgroup"
    for file in cgroup.procs cgroup.threads cgroup.subtree_control; do
        # On a cgroup2 mount the kernel makes these at mkdir; only a
        # rehearsal's stand-in tree has no kernel to make them, so make
        # the file that stands in for one there.
        [ -e "$dir/$file" ] || : >"$dir/$file"
        chown "$owner_uid:$owner_gid" "$dir/$file"
    done
    chown "$owner_uid:$owner_gid" "$dir"
done

# The cover the sandbox gives a host-address box (a read-only cgroup2 mount
# of its own leaf) is there so the box reads its own memory.max where a
# runtime looks for it. A controller reaches a cgroup only when every cgroup
# above it has enabled it in cgroup.subtree_control. The daemon enables the
# memory controller on the cohort and its subtrees when it enters its leaf,
# but never on the slice: it is still a member of the slice's tree at that
# point, and a cgroup that holds a process cannot enable a controller for
# its children. So the slice is this step's, as root, once its leaves exist
# and before anything is placed. The cohort and its two subtrees are this
# step's too, top down after the slice: a daemon that started before the
# slice offered the controller ran its cascade for nothing, and repeats it
# only at its next start, so without this its new boxes would read no
# memory.max until then. None of the three holds a process (boxes stand in
# leaves below them), and enabling a controller already enabled changes
# nothing. What the mount root offers the slice is
# the root's own cgroup.subtree_control; a root that offers no memory
# controller is a note, not a failure: boxes still get their leaves and
# their rules, and read no memory.max. (A rehearsal's stand-in root has
# that file only if the rehearsal wrote it.) What offers it is the slice's
# parent cgroup, whatever depth the tree root sits at: a nested --tree-root
# reads its parent's cgroup.subtree_control, not the mount root's.
parent=$(dirname "$tree_root")
if grep -qw memory "$parent/cgroup.subtree_control" 2>/dev/null; then
    if err=$(printf '+memory\n' 2>&1 >"$tree_root/cgroup.subtree_control"); then
        # top down: a cgroup gets the controller only once the one above it has enabled it, so
        # a refusal on the cohort leaves both subtrees without one, and the walk stops there; a
        # refusal on one subtree takes nothing from its sibling, which is still tried and
        # reported on its own
        enabled="the slice, $tree_root"
        refused=
        for cgroup in "/$BOXES_DIR" "/$BOXES_DIR/$DENY_DIR" "/$BOXES_DIR/$ALLOW_DIR"; do
            if ! err=$(printf '+memory\n' 2>&1 >"$tree_root$cgroup/cgroup.subtree_control"); then
                warn "enabled the memory controller on $enabled, and could not enable it on $tree_root$cgroup/cgroup.subtree_control. The write failed (${err:-no error text}). Boxes under $tree_root$cgroup read no memory.max."
                refused=1
                [ "$cgroup" != "/$BOXES_DIR" ] || break
                continue
            fi
            [ -z "$refused" ] ||
                note "enabled the memory controller on $tree_root$cgroup too. Boxes under $tree_root$cgroup can read their own memory.max."
            enabled="$enabled, $tree_root$cgroup"
        done
        [ -n "$refused" ] ||
            note "enabled the memory controller on $enabled. Boxes can read their own memory.max."
    else
        # the one cause this step can prove is a process standing in the slice itself (cgroup v2 refuses
        # a controller for the children of a cgroup that holds a process); any other failure is named as
        # the write's own error. The note names each such pid and the command it runs, read from
        # /proc, and claims no more: the step cannot tell whose process it is.
        standing=
        while read -r pid || [ -n "$pid" ]; do
            [ -n "$pid" ] || continue
            comm=$(cat "/proc/$pid/comm" 2>/dev/null) || comm="command unreadable"
            standing="${standing:+$standing, }pid $pid ($comm)"
        done < <(cat "$tree_root/cgroup.procs" 2>/dev/null)
        if [ -n "$standing" ]; then
            warn "could not enable the memory controller on the slice ($tree_root/cgroup.subtree_control). A process stands in the slice itself rather than in a leaf: $standing. The kernel refuses a controller for the children of a cgroup that holds a process, so boxes read no memory.max. Once $tree_root/cgroup.procs is empty (stop each of those processes, or move it into a leaf), run min finalize-install again."
        else
            warn "could not enable the memory controller on the slice ($tree_root/cgroup.subtree_control). The write failed (${err:-no error text}). Boxes read no memory.max."
        fi
    fi
else
    warn "the slice's parent offers it no memory controller ($parent/cgroup.subtree_control). Boxes get their leaves and their rules, and read no memory.max."
fi

# The cgroups' paths the ruleset is keyed on, as the covering mount spells
# them (see compute_cgroup_paths).
compute_cgroup_paths

# The leaves a running daemon put in the blocked-leaves set are read before
# the marker is removed, and the render declares the set with them, so a
# re-install does not let a blocked box send UDP to port 443 again. A read
# that fails stops the install while the marker still vouches for the table.
quic443_kept_leaves="$(kept_quic443_leaves)" ||
    die "cannot read the box leaves that are refused UDP to port 443 from inet $TABLE_NAME: $quic443_kept_leaves. The loaded table is unchanged."

# The one nftables transaction. `nft -f` applies a batch whole or not at
# all, so the ruleset above carries its own prelude — declare this table,
# delete it, then the definition — and the load replaces whatever a previous
# run left in one move. nft resolves the cgroups' paths against the
# hierarchy at load, so a transaction naming a cgroup this step did not make
# dies whole.
# The marker goes before the load, not after a failed one: it is the one
# fact the daemon reads, and a marker that outlives a failed re-install
# would vouch for a table this step did not render — the previous one —
# while the host reports a verdict decided on it. Failing to remove it is
# failing closed: die before touching the table, so no marker ever
# survives a load that did not succeed.
if [ -e "$tree_root/$TABLE_MARKER" ] && ! rmdir "$tree_root/$TABLE_MARKER" 2>/dev/null; then
    die "cannot remove the presence marker at $tree_root/$TABLE_MARKER: a re-install must leave no marker over a table it did not load (is something squatting on its name?)"
fi
# The mask records follow the marker's discipline for its own reason: two
# records would be two masks, and a daemon that cannot tell which one the
# loaded table classifies with reads the step as not installed — so a
# re-install that cannot remove the records it is about to replace dies
# before touching the table, exactly as it does for the marker.
for stale_record in "$tree_root"/"$MASK_RECORD_PREFIX"* "$tree_root"/"$CARVE_OUT_RECORD_PREFIX"* "$tree_root"/"$RULES_VERSION_RECORD_PREFIX"* "$tree_root"/"$DNS_SERVER_RECORD_PREFIX"*; do
    [ -d "$stale_record" ] || continue
    rmdir "$stale_record" 2>/dev/null ||
        die "cannot remove the previous record at $stale_record: a re-install must leave no record beside a table it did not load"
done
# Render into a variable first, so nothing that touches a disk can sit between
# rendering and loading. The captured text is byte for byte what render_ruleset
# wrote: `read -d ''` with an empty delimiter reads without a terminator, so
# every trailing newline survives (a command substitution would strip them and
# the digest below would then cover different bytes than nft received).
dns_servers="$(host_dns_servers)"
IFS= read -r -d '' ruleset < <(render_ruleset) || true
ruleset_sha256="$(sha256_of "$ruleset")"
printf '%s' "$ruleset" | nft -f - || die "nft refused the classifier table: the previous table, if any, is untouched and neither the marker nor its ct-mark mask record was written, so minimald reports no per-box verdict until this step succeeds (nft's own error is above)"
note "loaded the classifier table inet $TABLE_NAME: sha256 $ruleset_sha256, over exactly the bytes piped to nft"
if [ -n "$quic443_kept_leaves" ]; then
    note "kept the box leaves that are refused UDP to port 443: $(printf '%s' "$quic443_kept_leaves" | tr '\n' ' ')"
fi
# The helper and its sudoers rule go in only after the load succeeded, so a
# load that fails writes neither and leaves a pair from an earlier install as
# it was. They still go in before the marker, so a host whose helper cannot
# be installed writes no marker.
install_quic443_helper

# The presence marker the daemon probes at start, and the ct-mark mask
# recorded beside it: on real cgroupfs a plain file cannot exist, so each
# is a cgroup of its own — ones that hold no process and are never
# delegated, because only this step writes them. Both are removed before
# the transaction above and written again only after it succeeded, so a
# daemon that finds the marker knows the table it vouches for is the one
# this step rendered, and the mask the marker's table classifies with is
# the one this step chose — not a default the daemon would have to guess
# at. The record is written first and the marker last, so the marker is
# the commit point: it is never there without the mask beside it, and a
# daemon that reads it also reads the one value the table classifies by.
carve_out_record="$tree_root/$CARVE_OUT_RECORD_PREFIX$answerer_address-$answerer_port"
mkdir "$carve_out_record" 2>/dev/null ||
    [ -d "$carve_out_record" ] ||
    die "cannot record the table's resolver carve-out at $carve_out_record"
mask_record="$tree_root/$MASK_RECORD_PREFIX$mask_hex"
mkdir "$mask_record" 2>/dev/null ||
    [ -d "$mask_record" ] ||
    die "cannot record the table's ct-mark mask at $mask_record"
version_record="$tree_root/$RULES_VERSION_RECORD_PREFIX$RULES_VERSION"
mkdir "$version_record" 2>/dev/null ||
    [ -d "$version_record" ] ||
    die "cannot record the table's rules version at $version_record"
for dns_server in $(printf '%s' "$dns_servers" | tr ',' ' '); do
    dns_record="$tree_root/$DNS_SERVER_RECORD_PREFIX$dns_server"
    mkdir "$dns_record" 2>/dev/null ||
        [ -d "$dns_record" ] ||
        die "cannot record the DNS server the table admits at $dns_record"
done
mkdir "$tree_root/$TABLE_MARKER" 2>/dev/null ||
    [ -d "$tree_root/$TABLE_MARKER" ] ||
    die "cannot create the table's presence marker at $tree_root/$TABLE_MARKER"

note "installed the classifier tree at $tree_root"
note "  $DAEMON_LEAF/            the daemon itself, entered at startup or placed with --pid"
note "  $BOXES_DIR/$DENY_DIR/    the boxes that admit no destination, resolved through the answerer"
note "  $BOXES_DIR/$ALLOW_DIR/   every other box"
note "  $BOXES_DIR/$QUIC443_BLOCKED_DIR/   the host-address boxes while one of them blocks QUIC: UDP to port 443 is refused"
if [ "$rehearsal" != 1 ] || [ "$quic443_helper_overridden" = 1 ]; then
    note "installed $QUIC443_HELPER: account $owner_uid can run it with sudo -n to add or remove one box leaf in $ALLOW_DIR/ in the set that is refused UDP to port 443 ($QUIC443_SUDOERS)"
fi
note "delegated to $owner_uid:$owner_gid per the v2 contract: each directory plus its cgroup.procs, cgroup.threads and cgroup.subtree_control"
note "loaded the classifier table inet $TABLE_NAME: $deny_path is refused everything but the answerer at $answerer_address:$answerer_port (its DNS-port lookups retargeted there), and the refusal is active, never a silent drop"
note "every box is refused $REFUSED_IPV4_RANGES outside $BOX_NETWORK, and IPv6 except loopback. DNS stays open to the DNS servers in $RESOLV_CONF that those ranges hold: ${dns_servers:-none}. Run this step again after those servers change."
note "recorded the rules version $RULES_VERSION at $version_record, and each of those DNS servers as $tree_root/$DNS_SERVER_RECORD_PREFIX<address>"
if [ -n "$cohort_address" ]; then
    note "the boxes cohort leaves as $cohort_address; everything else in the slice as $node_plane_address"
else
    note "no source identity was given, so nothing is translated: the boxes cohort and the rest of the slice are the two classifier matches, and an association adds the reserved addresses to them without a reinstall"
fi
note "classified the cohort and the node plane on the ct-mark bits $mask_hex: the ruleset this host carried used neither, and a re-install rescans before it loads"
note "wrote the table's presence marker at $tree_root/$TABLE_MARKER with the ct-mark mask $mask_hex recorded beside it: minimald records a per-box verdict only while both are there"
note "the cgroup2 mount above the slice stays root-owned"
note "place the running daemon next: sudo $0 --pid <pid of minimald>, or let the placement unit \`min finalize-install\` installs place it at every start (or start it from a Delegate=yes unit)"
note "once minimald is in the slice, each box it launches runs in a leaf of its own; its launch log names the leaf each box entered"
