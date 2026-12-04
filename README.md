# LegoTypes CommonSense: OPNsense plugins

LegoTypes CommonSense is a set of plugins for [OPNsense](https://opnsense.org/). Each is in its upstream category directory:

- `net/wg-client-tunnels`: WireGuard upstream tunnels
  ([page](https://legotypes.github.io/wg-upstream-tunnels/), [testing](net/wg-client-tunnels/TESTING.md))
- `net/mac-alias-cache`: rebuild MAC firewall aliases from current host discovery
  ([page](https://legotypes.github.io/mac-alias-cache/), [testing](net/mac-alias-cache/TESTING.md))
- `net/wan-failover`: hold a lossy IPv4 WAN down until it is clean, and turn devices to IPv4 while an IPv6 gateway is lossy
  ([page](https://legotypes.github.io/wan-failover/), [testing](net/wan-failover/TESTING.md))
- `dns/unbound-upstream`: forward Unbound's root zone through a gateway group's best member
  ([page](https://legotypes.github.io/unbound-upstream/), [testing](dns/unbound-upstream/TESTING.md))

Each testing page says what has to be proven before a release, which suites prove it, how to run the ones that need no
firewall, and what the others need.

## Install

On OPNsense 26.7 (amd64), in a shell as root, add the signed LegoTypes repository once:

```sh
fetch -o /root/legotypes.sh https://legotypes.github.io/install/install.sh && \
  sha256 -c d95bbf847e54c983d8d40a93e379d92401bb56450978b335c460c7d608964038 /root/legotypes.sh && \
  sh /root/legotypes.sh
```

Then install the plugins in System > Firmware > Plugins; updates arrive with the firmware's. The command runs the
script only if it matches the checksum. The [install guide](https://legotypes.github.io/install/) says what the script
does, how to check the signing key, and how to do the same by hand.

## Source

Each plugin builds inside the [opnsense/plugins](https://github.com/opnsense/plugins) tree (its `Makefile` includes
`../../Mk/plugins.mk`). The packages are built and signed by
[LegoTypes/opnsense-repo](https://github.com/LegoTypes/opnsense-repo).

BSD 2-Clause licensed; see `LICENSE`.
