# Captured output for pkg_test.sh

What `launchctl print` and `lsof -nP -iUDP:<port>` print, for the readers in
`scripts/postinstall` (the lines between its `readers` markers).

- `launchctl-print-running.macos26.txt`: `launchctl print system/com.apple.netbiosd`
  on macOS 26.7.3 (25G342), as it printed it. A running LaunchDaemon with a UDP
  socket that launchd holds and a role account as its user, as the box-name
  service has.
- `launchctl-print-not-running.macos26.txt`: `launchctl print
  system/com.apple.Kerberos.kdc` on the same Mac: a loaded job with no process.
- `launchctl-print-nested-first-*.constructed.txt`: the two above, with a
  nested section that has its own `state = running` and `pid = 999` put
  before the job's own lines. Written by hand: no capture shows that order,
  and the readers must not depend on it.
- `lsof-*.txt`: the header and the column layout are what lsof printed on the
  same Mac for UDP sockets of a test program (on port 17656, written here as
  7656): one bound to 127.0.0.1, one that only sends to it, one bound to every
  IPv4 address and one to every IPv6 address. The `launchd` and `minzoned`
  rows are written by hand in that layout: lsof shows another user's sockets
  only to root. The test program's user is written as `dev`.

Nothing here comes from macOS 27.
