#!/bin/sh
# uninstall.sh: remove the macOS system install. macOS keeps a receipt for a
# package but has no command to remove one, so the package ships this.
# Undoes the postinstall (the DNS service, its log and the log's size cap,
# its role account, the resolver, the boot-time range job), then removes
# every file the receipt lists, then the receipt. Never /usr or /usr/local
# themselves. A user's own state under their home (~/.local/state/minimal,
# ~/.cache/minimal) is theirs and stays.
#
# The postinstall puts this script where only root writes, with the list of
# files the payload placed beside it. A first install that failed has no
# receipt; the list then stands in for it, so that install can be removed
# too.
#
#   sudo "/Library/Application Support/minimal/uninstall.sh"
#
# Exit 0: all of it is gone. Exit 3: all of it but the service account and
# its group, which macOS deletes only for a session with Full Disk Access.
# Exit 1: it was not run as root, there was nothing to remove, or a file of
# the payload stays because a link is on its way (the receipt and the list
# stay too, so this runs again once the link is gone).
set -u
# Only the base system's tools, wherever this was started from: sudo keeps
# the caller's PATH, and a directory a user owns may be first on it.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
id=dev.minimal.min
role=_minimal
support="/Library/Application Support/minimal"
if [ "$(id -u)" -ne 0 ]; then
    echo "run it as root: sudo \"$0\"" >&2
    exit 1
fi
receipt=0
if pkgutil --pkg-info "$id" >/dev/null 2>&1; then
    receipt=1
elif [ ! -f "$support/payload-files" ]; then
    echo "no receipt for $id and no file list at $support/payload-files: minimal is not installed as a package on this Mac" >&2
    exit 1
fi
# The payload's paths, relative to the install location: the receipt's when
# there is one, else the list the package brought.
payload() {
    if [ "$receipt" -eq 1 ]; then pkgutil --files "$id"; else cat "$support/payload-files"; fi
}

# The privileged setup the postinstall did.
launchctl bootout system/dev.gominimal.zone 2>/dev/null || true
launchctl bootout system/dev.minimal.local-range 2>/dev/null || true
launchctl bootout system/dev.gominimal.zone.logcap 2>/dev/null || true
rm -f /Library/LaunchDaemons/dev.gominimal.zone.plist /Library/LaunchDaemons/dev.minimal.local-range.plist \
    /Library/LaunchDaemons/dev.gominimal.zone.logcap.plist
# The service's log, and its directory when nothing else is in it.
rm -f /private/var/log/minimal/minzoned.log
rmdir /private/var/log/minimal 2>/dev/null || true
rm -f /etc/resolver/min.internal
rmdir /etc/resolver 2>/dev/null || true
rm -rf /Library/PrivilegedHelperTools/Minimal.app /Library/PrivilegedHelperTools/Minimal.app.old
rmdir /Library/PrivilegedHelperTools 2>/dev/null || true
rm -rf "$support/run"
# The boot-time job's loopback range, alias by alias.
ifconfig lo0 | awk '/inet 127\.0\.64\./ {print $2}' | while IFS= read -r a; do
    ifconfig lo0 -alias "$a" 2>/dev/null || true
done
# The role account. Deleting a user record needs the Full Disk Access
# privacy permission even as root: a Terminal with it, or an MDM agent, can;
# root over ssh can only where sshd holds it, which turning Remote Login on
# in System Settings grants and enabling sshd any other way does not
# (eDSPermissionError otherwise), while the group deletes either way. Both
# of Apple's tools are tried; what is left is reported, with the command for
# a session that has the permission.
account_left=0
if dscl . -read "/Users/$role" >/dev/null 2>&1; then
    # -keepHome: the account's home is /var/empty, which sshd needs; the
    # default removes the home with the account.
    dscl . -delete "/Users/$role" 2>/dev/null \
        || sysadminctl -deleteUser "$role" -keepHome >/dev/null 2>&1 \
        || true
    if dscl . -read "/Users/$role" >/dev/null 2>&1; then account_left=1; fi
fi
# The group goes only once the user is gone: a group deleted beside a user
# macOS kept would leave the next install with an account and no group.
if [ "$account_left" = 0 ] && dscl . -read "/Groups/$role" >/dev/null 2>&1; then
    dscl . -delete "/Groups/$role" 2>/dev/null || account_left=1
fi

# The payload, by the receipt. `pkgutil --files` lists files, directories and
# symlinks alike (`--only-files` skips symlinks: git-remote-min would stay);
# files and links first, then directories deepest first.
#
# A directory on the way to a listed path can be a user's: on a Mac where
# Homebrew made /usr/local/share or /usr/local/lib, that user owns it, and
# can put a link to any directory in the place of one of ours under it.
# Root's rm would follow the link and delete files of the payload's names
# in a directory that user cannot write. So an entry with a link on its way
# is left as it is, and named.
# --- removal: begin ---
# The first directory on the way from BASE to the entry REL that is a
# link, printed; fails when there is none. REL itself is not on its way.
link_on_way() {
    _way="$1"
    _rest="$2"
    while :; do
        case "$_rest" in */*) ;; *) return 1 ;; esac
        _way="$_way/${_rest%%/*}"
        _rest="${_rest#*/}"
        if [ -L "$_way" ]; then
            echo "$_way"
            return 0
        fi
    done
}
# Removes the files and links that the list on standard input names under
# BASE, and prints each one it leaves because a link is on its way.
remove_files() {
    while IFS= read -r f; do
        p="$1/$f"
        if link="$(link_on_way "$1" "$f")"; then
            echo "$p (through the link $link)"
            continue
        fi
        # The package places links to files (git-remote-min, bep), never to
        # a directory: a link to a directory here is someone else's.
        if [ -L "$p" ] && [ -d "$p" ]; then
            echo "$p (a link to a directory, which the package never places)"
            continue
        fi
        if [ -d "$p" ] && [ ! -L "$p" ]; then continue; fi
        rm -f "$p"
    done
}
# Removes the empty directories that the list on standard input (deepest
# first) names under BASE, and prints each one it leaves because a link is
# on its way. The standard directories stay, empty or not: every shell's
# PATH names /usr/local/bin, and other software keeps its own files beside
# ours.
remove_dirs() {
    while IFS= read -r d; do
        case "$d" in usr|usr/local|usr/local/bin|usr/local/lib|usr/local/share|Library) continue ;; esac
        p="$1/$d"
        if link="$(link_on_way "$1" "$d")"; then
            echo "$p (through the link $link)"
            continue
        fi
        if [ -d "$p" ] && [ ! -L "$p" ]; then rmdir "$p" 2>/dev/null || true; fi
    done
}
# --- removal: end ---
loc=""
if [ "$receipt" -eq 1 ]; then loc="$(pkgutil --pkg-info "$id" | sed -n 's/^location: //p')"; fi
base="/${loc#/}"
base="${base%/}"
left="$(payload | remove_files "$base")"
left_dirs="$(payload | sort -r | remove_dirs "$base")"
if [ -n "$left_dirs" ]; then left="${left:+$left
}$left_dirs"; fi
rmdir /Library/PrivilegedHelperTools 2>/dev/null || true
account_note="minimal: the service account $role and its group are still on this Mac: macOS refused to delete the account from this session (it needs Full Disk Access). From a Terminal that has it, run: sudo sysadminctl -deleteUser $role -keepHome && sudo dscl . -delete /Groups/$role"
if [ -n "$left" ]; then
    # The receipt, the list and this script stay, so it can run again.
    printf 'minimal: these stay, because a directory on the way to each is a link, which root does not follow here:\n%s\nRemove the link, or put the directory it stands for back, then run this again: sudo "%s/uninstall.sh"\n' "$left" "$support" >&2
    if [ "$account_left" -eq 1 ]; then echo "$account_note" >&2; fi
    exit 1
fi
# Last, this script and its list.
rm -f "$support/payload-files" "$support/uninstall.sh"
rmdir "$support" 2>/dev/null || true
if [ "$receipt" -eq 1 ]; then
    pkgutil --forget "$id" >/dev/null
    echo "minimal: removed from this Mac (the receipt $id is forgotten); each user's own state under their home stays"
else
    echo "minimal: removed from this Mac (an install that did not finish: there was no receipt); each user's own state under their home stays"
fi
if [ "$account_left" -eq 1 ]; then
    echo "$account_note" >&2
    exit 3
fi
