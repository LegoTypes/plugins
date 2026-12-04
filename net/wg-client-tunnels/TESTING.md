# Testing os-wg-client-tunnels

How to run the tests of os-wg-client-tunnels, and what has to be proven before a release.

There are two parts:

- **The suites that need no firewall.** They are in [`tests/`](tests) and in the plugin's own scripts, behind
  `--selftest`. They run on a workstation in about a minute. Anyone can run them from a checkout.
- **The part that needs an OPNsense.** It takes a disposable OPNsense machine, never a firewall in use. The scripts that
  drive that machine are not in this repository. This page says what they prove and what the machine needs, so that you
  can do the same by hand or with your own scripts.

## Run the suites that need no firewall

You need Docker, git and a checkout of this repository. Run everything in the top directory of the checkout.

First the suites that read the plugin's files. They need only a shell:

```sh
sh net/wg-client-tunnels/tests/wgct_headers.sh net/wg-client-tunnels
sh net/wg-client-tunnels/tests/wgct_package.sh net/wg-client-tunnels
sh net/wg-client-tunnels/tests/wgct_forms.sh net/wg-client-tunnels
```

The others use OPNsense's own classes, so get the source of the OPNsense release that the plugin is released for:

```sh
git clone --depth 1 --branch 26.7.10 https://github.com/opnsense/core ../opnsense-core-26.7.10
```

Then run them in a container that has core's files and the plugin's where an OPNsense has them:

```sh
docker run --rm -i --network none -v "$PWD/../opnsense-core-26.7.10/src:/core:ro" \
  -v "$PWD/net/wg-client-tunnels:/p:ro" php:8.3-cli-alpine sh <<'EOF'
cp -R /core/opnsense /usr/local/opnsense
cp -R /core/etc/. /usr/local/etc/
cp -R /p/src/. /usr/local/
mkdir -p /conf /var/lib/php/tmp /usr/local/opnsense/version
echo '{"product_id": "opnsense"}' > /usr/local/opnsense/version/core
cat > /conf/config.xml <<'XML'
<?xml version="1.0"?>
<opnsense>
  <system><timezone>Etc/UTC</timezone></system>
  <interfaces/>
  <ifgroups><ifgroupentry uuid="00000000-0000-4000-8000-0000000000aa"><ifname>LANGRP</ifname></ifgroupentry></ifgroups>
  <OPNsense><wireguard><general><enabled>1</enabled></general></wireguard></OPNsense>
</opnsense>
XML
echo '<?php function gettext(string $s): string { return $s; }' > /gettext.php
cat > /usr/local/etc/php/conf.d/test.ini <<'INI'
auto_prepend_file=/gettext.php
include_path=.:/usr/local/etc/inc:/usr/local/opnsense/mvc
INI
S=/usr/local/opnsense/scripts/OPNsense/WGClientTunnels
M=/usr/local/opnsense/mvc
rc=0
php $S/tunnel.php --selftest || rc=1
php $S/health_mirror.php --selftest || rc=1
php $S/default_guard.php --selftest || rc=1
php /p/tests/wgct_reads.php $S $M || rc=1
php /p/tests/wgct_core.php $S $M || rc=1
exit $rc
EOF
```

Every case prints a line that starts with `[PASS]` or `[FAIL]`, and every suite ends with a summary line. Each command
exits with 0 only when every case passed. To see whether the plugin fits another release of OPNsense, clone its tag
instead.

On a Mac, Docker can read only the directories that it shares, so keep both checkouts in one of them. The container has
no pf, so `wgct_core.php` leaves out its check of how `pfctl` prints the rules. It does that check on an OPNsense.

## What has to hold

A name with `.php --selftest` is a script in `src/opnsense/scripts/OPNsense/WGClientTunnels`, and the word
after it is the suite, whose code is in `lib/`. All other names are files in `tests/`.

| Contract | Suites | On an OPNsense |
| --- | --- | --- |
| A tunnel's block rules and the MSS clamp stay in pf through an upgrade, a reboot and a failed render. When the rules cannot be rendered, the ones recorded last are loaded. | `tunnel.php --selftest` (render), `wgct_hook.php` | A render that fails, a missing library, a reboot, and an upgrade with pf read all the way through. |
| While the rule blocks, a tunnel's endpoint is reached only through its WAN. A NAT-only tunnel sends only what core's outbound NAT translates. | `tunnel.php --selftest` (tunnels, render), `wgct_core.php` | A new connection to the endpoint from the other WAN's address stays inside the firewall and is in the filter log. |
| A rule in log only blocks nothing and logs under its own rule ID. With Create off there is no rule. | `tunnel.php --selftest` (rules, render), `wgct_core.php` | The same connection leaves and is logged. The other tunnels' rules still block. |
| The MSS clamp follows the MTU of the tunnel's interface. | `tunnel.php --selftest` (mtu, render), `wgct_core.php` | The MSS of a connection that leaves the tunnel, before and after a change of the MTU. |
| A change on one of core's own pages reaches pf without an Apply of the plugin. | `tunnel.php --selftest` (render) | A change on core's page, then one run of the minute job: pf has the new rule, and the next run asks for nothing. |
| The health mirror forces a tunnel's gateway down when its WAN is down, and the IPv6 gateway when the IPv4 tunnel is unhealthy. It releases only what it holds itself. | `health_mirror.php --selftest` | A WAN forced down and released. A gateway forced down by hand, and a restored backup's record, are left alone. |
| A hold or a release restarts no gateway monitor. | `tunnel.php --selftest` (apply) | Every monitor keeps its process. With core's gateway watcher stopped, the mirror falls back to core's full routing configuration and says so in one line. |
| A tunnel gateway never carries the firewall's default route. | `default_guard.php --selftest`, `tunnel.php --selftest` (actions) | Not driven. The suites prove the two sentinel gateways that keep the election away from the tunnels, which route is removed, and the command that removes it. |
| The IPv6 addresses and monitor routes of the tunnels are put back after a boot, a routing change and a new WAN address. Only routes that the plugin added are removed. | `wgct_routes.sh` | A deleted monitor route is back before the hook returns. The same after a real reboot. |
| A tunnel whose IPv6 gateway is down while its WireGuard session is up gets one connection from its own IPv6 address, at a limited rate. | `tunnel.php --selftest` (prime) | Not driven: the answer depends on the VPN provider. |
| Create, Edit, Rebind, Adopt and Remove write what their preview shows, in one save, and apply no more than the change needs. | `tunnel.php --selftest` (wgconf, refs, actions, edit, apply, view, cli) | A second tunnel is created, edited in each way that applies something else, and removed. |
| Stop managing leaves the tunnel as it is in core. | `tunnel.php --selftest` (rules, actions) | Stop and adopt again: core's sections of the configuration are the same, byte for byte, and no monitor restarted. |
| Two writers never lose each other's change to the configuration. | `config_race.php` | The mirror and an action both wait for core's gateway lock, in each order. |
| A filter reload never waits for configd. | `wgct_reads.php` | configd is suspended, and the render still ends within seconds. |
| Only root writes the state. A file that another user planted is not read, and no environment variable chooses a path. | `wgct_state.sh`, `wgct_env.sh` | These suites run there. |
| configd serves the actions to `wheel` and `wwwonly` alone. A read-only user of the GUI changes nothing. | `wgct_package.sh`, `wgct_api.sh` | The account `nobody` and a read-only API user are refused, and nothing ran. |
| Data stored by an older release is taken over once. Until then nothing acts on it. | `wgct_engine_migrate.sh`, `wgct_migrate.sh` | An upgrade whose migration has not run yet: the rules stay, and the mirror and the actions refuse. |
| An upgrade keeps the holds, the rules, the settings and the list of tunnels. A removal releases the holds and takes the rules and the state away. | `wgct_deinstall.sh`, `wgct_package.sh` | The [upgrade rehearsal](#the-upgrade-rehearsal). |

`wgct_forms.sh` proves the page and its help texts, `wgct_log.sh` that the plugin logs to core's WireGuard log, and
`wgct_headers.sh` the licence text of every file.

## What needs an OPNsense

### The machine

Use a virtual machine that can be thrown away, with a snapshot to go back to. The cases force gateways down, rewrite the
configuration, stop configd, reboot and remove the package.

- The OPNsense release that the plugin is released for.
- Two IPv4 WANs, each with a saved gateway that is monitored. The suites in `tests/` expect the second one's gateway to
  be named `WAN_B`. Only that one is ever forced down. The other is the machine's own way out: never force it down, or the
  machine is lost to you.
- A tunnel named `rehearse`, made with the plugin's own Create and bound to `WAN_B`. Its endpoint is an address from a
  documentation range and its keys are made for the purpose. No VPN account is needed, because the cases prove rules,
  routes and gateways, not a provider.
- The gateway monitors at the shortest probe interval, loss interval and time period that OPNsense accepts. The plugin
  follows each gateway's own settings, so a verdict takes seconds instead of a minute.
- `os-wg-client-tunnels` installed from the package of the previous release.

### The suites on that machine

Put the changed files over the installed package, restart configd, and copy the plugin's directory to the machine. Run the
suites as root, one after the other, with PHP as `php -d log_errors=0`. That keeps a warning of the tests out of the log
that the GUI's crash reporter reads.

| Suite | Argument |
| --- | --- |
| `tunnel.php`, `health_mirror.php`, `default_guard.php` | `--selftest` |
| `wgct_hook.php` | the plugin's `wgclienttunnels.inc`, and its `lib` directory |
| `wgct_core.php` | the scripts' directory |
| `wgct_reads.php` | the scripts' directory, and the `mvc` directory |
| `wgct_routes.sh`, `wgct_state.sh`, `wgct_log.sh`, `wgct_env.sh`, `wgct_api.sh` | the plugin's `wgct.sh` |
| `wgct_deinstall.sh` | a directory that holds the three package scripts |
| `config_race.php` | none |
| `wgct_engine_migrate.sh`, `wgct_migrate.sh` | none. They rewrite the configuration for some seconds and put it back, so run them last. |

The comment at the top of each file says what it changes and what it needs. `wgct_migrate.sh` also needs the package of an
old release in pkg's cache and names it. The other files in `tests/` are helpers of these suites.

Between two suites, wait until the gateways are quiet: `WAN_B` is up and not forced down, and no job of the plugin or of
core's routing runs. `wgct_settle.sh` has a function for it.

### The end-to-end cases

Prove the rows of the last column above, one case each. These rules keep the cases fast and their results sound:

- **Drive the timers.** Stop cron and run the jobs' own commands, `wgct.sh tick` and `wgct.sh reconcile`. Keep one case on
  the real cron: its ticks are skipped while another process holds the mirror's lock.
- **Poll for a state, with a timeout.** Do not sleep a fixed time. When the timeout ends, print what was seen: the
  gateway status, the plugin's log lines, and the rules in pf.
- **Read pf, not the plugin.** A rule is in place when `pfctl -sr` lists it. After a reload, check that pf took the new
  ruleset before you call the rules unchanged: a refused ruleset leaves the old one loaded, which looks the same.
- **Undo and compare.** Each case undoes what it changed. Then the configuration, the gateways, the recorded rules and
  the rules in pf are as they were before it, cron runs, and PHP's error log is empty.
- **Show that a new case can fail.** Run the cases that are new in a release once against the previous release. They have
  to fail there.

## The upgrade rehearsal

This proves the built package, not the source tree. Use the package file that will be published.

Install the new package the way a firmware update does: make a package repository on the machine that holds only that
file, and run `pkg upgrade`. `pkg add` of another version is a forced install, which runs the package scripts in another
way.

1. Install the previous release and let its mirror hold `rehearse`. Then upgrade, and list pf's rules again and again
   while it runs. The plugin's rules are in every listing. The hold has the same record, and the settings and the list of
   tunnels are as before. configd serves the new actions at once. Nothing of a removal ran.
2. Force `rehearse` down by hand. The mirror leaves it alone.
3. Let the mirror hold it again and turn on IPv6 for it. Reboot. The rules are in pf after the boot, the IPv6 monitor route
   is there, and the hold is the plugin's own again. It is released when the WAN is back.
4. Restore a backup whose hold record is of another boot. The record is removed with one log line, and the gateway stays
   forced down.
5. Run `pkg add -f` with the same file, and then `pkg upgrade -f`, while the tunnel is held. The rules stay in pf and the
   hold stays.
6. Run `pkg delete`. The hold is released, `/var/run/wgclienttunnels` and `/var/db/wgclienttunnels` are gone, and the next
   filter reload has none of the plugin's rules. The tunnel itself is still in core. Install the package again: its rules
   are back.

## What counts as a pass

- Each command under [Run the suites that need no firewall](#run-the-suites-that-need-no-firewall) exits with 0.
- On the machine, every suite passes. None of them leaves a file in `/tmp` or in `/var/run/wgclienttunnels-selftest`.
- Every end-to-end case and every step of the rehearsal passes on the same source and the same package that are released.
- PHP's error log on the machine is empty at the end.
- A failed case is explained and fixed, and everything is run again. A case that passes when it is simply repeated is not
  a pass until the reason is known.
