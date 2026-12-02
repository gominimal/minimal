#!/usr/bin/env bash
# Set up a Secret Service provider for one user on a Linux host that has none.
#
# `min auth login` and `min secret` keep their items in Secret Service. A
# server reached over SSH usually runs no provider, so both commands fail
# there. This step installs pass-secret-service, which keeps each item as a
# GPG-encrypted file, and runs it as a systemd user service that starts at
# boot.
#
# `min finalize-install --secret-store` runs this file as root, and `min
# finalize-install --undo` runs it with --uninstall. It is embedded in `min`
# (crates/minimal/src/resolver.rs, SECRET_STORE_SCRIPT), so the file a run
# executes is this one.
#
# What it installs:
#   - the provider's dependencies, as packages of this distribution (apt-get);
#   - the provider at the commit PROVIDER_COMMIT, fetched from GitHub by that
#     commit id, into a root-owned directory under PROGRAM_DIR;
#   - for the user: a GPG key with no passphrase in a keyring of its own, a
#     store that the key encrypts, and a systemd user unit;
#   - user lingering, so the unit runs without a login.
#
# The key has no passphrase because nobody is there to type one when the
# service starts at boot. A program that runs as the user can read the key and
# decrypt the store. The keyring and the store live under STORE_DIR in the
# user's home, apart from ~/.gnupg and ~/.password-store, which this step
# never reads or writes.
#
# Usage:
#   install-secret-store.sh --user <name>
#   install-secret-store.sh --uninstall
set -euo pipefail

PROVIDER_REPO="https://github.com/mdellweg/pass_secret_service"
# The commit of the provider this step installs. `git fetch` of a commit id
# gives that commit or fails, so the id pins every file of the provider.
PROVIDER_COMMIT="4ba0f4b6c0667192263c385c13b5ec42a87af9ff"
PROGRAM_DIR="/usr/local/lib/minimal/pass-secret-service"
RECORD_DIR="/var/lib/minimal"
# The users this step set up, one per line.
RECORD="$RECORD_DIR/finalize-install-secret-store"
# The users this step turned lingering on for, one per line. A user who had
# lingering on before the step keeps it after --uninstall.
LINGER_RECORD="$RECORD_DIR/finalize-install-secret-store-linger"
UNIT="minimal-secret-store.service"
# Under the user's home.
STORE_DIR=".local/share/minimal/secret-store"
PACKAGES="ca-certificates git gnupg dbus-user-session python3 python3-click python3-cryptography python3-dbus-next python3-decorator python3-pypass"

die() {
    printf 'secret store: %s\n' "$*" >&2
    exit 1
}

# as_user <name> <home> <uid> <command...>: run a command as the user, with
# the environment a login gives it.
as_user() {
    local name="$1" home="$2" uid="$3"
    shift 3
    runuser -u "$name" -- env HOME="$home" XDG_RUNTIME_DIR="/run/user/$uid" "$@"
}

home_of() {
    getent passwd "$1" | cut -d: -f6
}

install_packages() {
    command -v apt-get >/dev/null 2>&1 ||
        die "this step installs packages with apt-get, and this machine has no apt-get. Nothing was installed."
    local log
    log="$(mktemp)"
    # shellcheck disable=SC2086 # the package names are meant to split
    if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $PACKAGES >"$log" 2>&1; then
        # A machine that has never read its package lists knows no package.
        # shellcheck disable=SC2086
        if ! { apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $PACKAGES; } >"$log" 2>&1; then
            cat "$log" >&2
            rm -f "$log"
            die "apt-get could not install these packages: $PACKAGES"
        fi
    fi
    rm -f "$log"
}

install_provider() {
    local dest="$PROGRAM_DIR/$PROVIDER_COMMIT"
    [ -f "$dest/run.py" ] && return 0
    local work
    work="$(mktemp -d)"
    git init -q "$work/src"
    git -C "$work/src" fetch -q --depth 1 "$PROVIDER_REPO" "$PROVIDER_COMMIT" ||
        { rm -rf "$work"; die "could not fetch commit $PROVIDER_COMMIT of $PROVIDER_REPO"; }
    local fetched
    fetched="$(git -C "$work/src" rev-parse FETCH_HEAD)"
    [ "$fetched" = "$PROVIDER_COMMIT" ] ||
        { rm -rf "$work"; die "$PROVIDER_REPO answered with commit $fetched, not $PROVIDER_COMMIT. Nothing was installed."; }
    mkdir "$work/out"
    git -C "$work/src" archive FETCH_HEAD pass_secret_service LICENSE | tar -x -C "$work/out"
    # The program the unit starts. Python puts this file's directory first on
    # its module path, so the provider is the copy beside it.
    printf 'from pass_secret_service import main\n\nmain()\n' >"$work/out/run.py"
    chown -R root:root "$work/out"
    chmod -R u=rwX,go=rX "$work/out"
    mkdir -p "$PROGRAM_DIR"
    rm -rf "$dest"
    mv "$work/out" "$dest"
    rm -rf "$work"
}

# store_key <name> <home> <uid> <base>: the fingerprint of the first secret
# key in the store's own keyring, or nothing.
store_key() {
    as_user "$1" "$2" "$3" env GNUPGHOME="$4/gnupg" \
        gpg --batch --with-colons --list-secret-keys 2>/dev/null |
        awk -F: '$1 == "fpr" { print $10; exit }'
}

# The key and the store, made as the user. A store that is already there is
# kept as it is, with its key.
make_store() {
    local name="$1" home="$2" uid="$3"
    local base="$home/$STORE_DIR"
    as_user "$name" "$home" "$uid" mkdir -p "$base"
    as_user "$name" "$home" "$uid" mkdir -p -m 700 "$base/gnupg" "$base/store"
    as_user "$name" "$home" "$uid" test -s "$base/store/.gpg-id" && return 0
    local out key
    # A run that stopped after it made the key left one in this keyring, and
    # gpg refuses to make a second key with the same name. That key is used.
    key="$(store_key "$name" "$home" "$uid" "$base")" || key=
    if [ -z "$key" ]; then
        # gpg reports its trust database work on stderr. It is shown only
        # when the key was not made.
        out="$(as_user "$name" "$home" "$uid" env GNUPGHOME="$base/gnupg" \
            gpg --batch --quiet --pinentry-mode loopback --passphrase '' \
            --quick-generate-key "Minimal secret store" default default never 2>&1)" ||
            { printf '%s\n' "$out" >&2; die "gpg could not make the key for the store"; }
        key="$(store_key "$name" "$home" "$uid" "$base")"
    fi
    [ -n "$key" ] || die "gpg made no key for the store"
    printf '%s\n' "$key" | as_user "$name" "$home" "$uid" tee "$base/store/.gpg-id" >/dev/null
}

write_unit() {
    local name="$1" home="$2" uid="$3"
    as_user "$name" "$home" "$uid" mkdir -p "$home/.config/systemd/user"
    as_user "$name" "$home" "$uid" tee "$home/.config/systemd/user/$UNIT" >/dev/null <<EOF
[Unit]
Description=Secret Service for min (pass-secret-service)

[Service]
Type=dbus
BusName=org.freedesktop.secrets
Environment=GNUPGHOME=%h/$STORE_DIR/gnupg
ExecStart=/usr/bin/python3 $PROGRAM_DIR/$PROVIDER_COMMIT/run.py --path %h/$STORE_DIR/store
Restart=on-failure

[Install]
WantedBy=default.target
EOF
}

start_unit() {
    local name="$1" home="$2" uid="$3"
    if [ "$(loginctl show-user "$name" --property=Linger --value 2>/dev/null)" != yes ]; then
        loginctl enable-linger "$name"
        grep -qxF "$name" "$LINGER_RECORD" 2>/dev/null || printf '%s\n' "$name" >>"$LINGER_RECORD"
    fi
    # Lingering starts the user's service manager. Wait for it to listen.
    local waited=0
    until [ -S "/run/user/$uid/systemd/private" ]; do
        waited=$((waited + 1))
        [ "$waited" -le 20 ] || die "the service manager of $name did not start"
        sleep 0.5
    done
    as_user "$name" "$home" "$uid" systemctl --user daemon-reload
    # A manager that was running before dbus-user-session was installed has
    # not started the session bus yet.
    as_user "$name" "$home" "$uid" systemctl --user start dbus.socket
    as_user "$name" "$home" "$uid" systemctl --user enable --quiet "$UNIT"
    as_user "$name" "$home" "$uid" systemctl --user restart "$UNIT" ||
        die "the secret store did not start. Read its log as $name with: journalctl --user -u $UNIT"
}

install_for() {
    local name="$1"
    [ "$(id -u)" = 0 ] || die "this step runs as root"
    local uid home
    uid="$(id -u "$name" 2>/dev/null)" || die "this machine has no user named $name"
    [ "$uid" != 0 ] || die "the store is set up for the user who runs min, not for root"
    home="$(home_of "$name")"
    [ -d "$home" ] || die "the home directory of $name ($home) is not there"
    [ -d /run/systemd/system ] ||
        die "this machine does not run systemd, and the store runs as a systemd user service. Nothing was installed."
    install_packages
    install_provider
    make_store "$name" "$home" "$uid"
    write_unit "$name" "$home" "$uid"
    mkdir -p "$RECORD_DIR"
    grep -qxF "$name" "$RECORD" 2>/dev/null || printf '%s\n' "$name" >>"$RECORD"
    start_unit "$name" "$home" "$uid"
}

# Removes the unit, the provider and the lingering this step turned on. Each
# user's key and saved secrets stay, and so do the packages.
uninstall() {
    [ "$(id -u)" = 0 ] || die "this step runs as root"
    local name uid home
    if [ -f "$RECORD" ]; then
        while IFS= read -r name; do
            [ -n "$name" ] || continue
            uid="$(id -u "$name" 2>/dev/null)" || continue
            home="$(home_of "$name")"
            as_user "$name" "$home" "$uid" systemctl --user disable --quiet --now "$UNIT" 2>/dev/null || true
            rm -f "$home/.config/systemd/user/$UNIT"
            as_user "$name" "$home" "$uid" systemctl --user daemon-reload 2>/dev/null || true
            if [ -d "$home/$STORE_DIR" ]; then
                printf 'note: %s stays. It holds the secrets %s saved and the key that reads them.\n' \
                    "$home/$STORE_DIR" "$name" >&2
            fi
        done <"$RECORD"
        rm -f "$RECORD"
    fi
    if [ -f "$LINGER_RECORD" ]; then
        while IFS= read -r name; do
            [ -n "$name" ] || continue
            id -u "$name" >/dev/null 2>&1 || continue
            loginctl disable-linger "$name" 2>/dev/null ||
                printf 'note: lingering is still on for %s. Turn it off with: sudo loginctl disable-linger %s\n' \
                    "$name" "$name" >&2
        done <"$LINGER_RECORD"
        rm -f "$LINGER_RECORD"
    fi
    rm -rf "$PROGRAM_DIR"
}

case "${1:-}" in
--user)
    [ -n "${2:-}" ] || die "--user takes a user name"
    install_for "$2"
    ;;
--uninstall)
    uninstall
    ;;
*)
    die "usage: install-secret-store.sh --user <name> | --uninstall"
    ;;
esac
