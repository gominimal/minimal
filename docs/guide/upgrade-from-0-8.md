---
description: Upgrade a Minimal 0.8 install to 0.9. This page lists the box connections that 0.9 refuses, the allow list entry that permits each one where an entry can, and when to run min finalize-install again.
---

# Upgrade from 0.8

To upgrade, run the install command for your platform from
[Install](./install.md). This page lists the connections from a
[box](./glossary.md#box) that 0.9 refuses. A tool that worked in a box under
0.8 can fail under 0.9 when it connects to one of these addresses.

## Connections that 0.9 refuses

Each row is one kind of connection that 0.9 refuses. The box column says
which boxes the row applies to. An own-address box runs with
`--network own_ip`, or with `mode = "own_ip"` in `minimal.toml`. A
host-address box runs with `--network host_ip`, or with `mode = "host_ip"`,
which is the default. The last column gives the allow list entry that permits
the connection. Where it says none, no allow list entry permits the
connection, whatever the box's allow list says.

| Connection | Box | Allow list entry that permits it |
|---|---|---|
| To an IPv4 link-local address in `169.254.0.0/16`, such as the cloud metadata service at `169.254.169.254` | own-address and host-address | none |
| To an IPv4 loopback address in `127.0.0.0/8` that leaves the box | own-address | none |
| To an address in `100.64.0.0/10` outside the box network, `100.64.0.0/16` | own-address and host-address | none |
| Any IPv6 connection that leaves the box | own-address | none |
| To an IPv6 link-local address in `fe80::/10` | host-address | none |
| To the IPv6 cloud metadata addresses `fd00:ec2::254`, `fd20:ce::254` and `fd00:c1::a9fe:a9fe` | host-address | none |
| To the node address of the box network, `100.64.255.253`, except TCP to the hostname proxy port that `min ls` prints | own-address | none |
| To a name in `allow_dns_hosts` whose address is in one of the rows above | own-address and host-address | none |
| To a private address in `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16` that no listed subnet covers. A name in `allow_dns_hosts` that resolves to the address does not permit it | own-address and host-address, when `allow_subnets` is set, with or without `allow_dns_hosts` | `allow_subnets` with a range that covers the address, such as `allow_subnets = ["10.20.0.0/16"]` under `network.egress` in `minimal.toml`, or `--allow-subnets 10.20.0.0/16` |

A name in `allow_dns_hosts` does not permit an address that a row with none
refuses. The connection fails the same way as a connection to that address.

These connections stay open whatever the rows above say:

- A connection inside the box to its own `localhost`. It does not leave the
  box.
- The host ports that the box declares.
- The DNS service that Minimal gives the box.
- The credential proxy, for a box that declares a credentialed upstream.
- On a host-address box, a loopback address, and a DNS query on port 53 to
  an IPv4 server in `/etc/resolv.conf`. A box with `--deny-all-egress` still
  reaches only Minimal's own DNS service.

## When to run min finalize-install again

On Linux, `min finalize-install` installs the network rules for host-address
boxes. Rules that 0.8 installed do not refuse link-local addresses and
`100.64.0.0/10`. Run `min finalize-install` again after you upgrade to 0.9.
When the installer finds rules from an older version, it says the box network
rules need an update and offers to run `min finalize-install`.

Run `min finalize-install` again after the DNS servers in `/etc/resolv.conf`
change, because the rules admit DNS only to the servers that were there when
they were installed.

`min finalize-install --show` says whether the rules are out of date.
[Box network rules](../reference/linux-host-setup.md#box-network-rules)
describes the rules.
