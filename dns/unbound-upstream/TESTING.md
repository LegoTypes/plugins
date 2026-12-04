# Testing os-unbound-upstream

How to run the tests of os-unbound-upstream, and what has to be proven before a release.

There are two parts:

- **The suites that need no firewall.** They are in [`tests/`](tests) and run in a container in a few seconds. Anyone
  can run them from a checkout.
- **The part that needs an OPNsense.** It takes a disposable OPNsense machine, never a firewall in use. The scripts that
  drive that machine are not in this repository. This page says what they prove and what the machine needs, so that you
  can do the same by hand or with your own scripts.

## Run the suites that need no firewall

You need Docker, git and a checkout of this repository. Run everything in the top directory of the checkout.

Get the source of OPNsense, whose classes some suites use:

```sh
git clone --depth 1 --branch 26.7.10 https://github.com/opnsense/core ../opnsense-core-26.7.10
```

Build an image with PHP, Python and GNU `timeout`, which the plugin calls:

```sh
docker build -t unbound-upstream-test - <<'EOF'
FROM php:8.3-cli-alpine
RUN apk add --no-cache python3 coreutils && ln -s /usr/bin/python3 /usr/local/bin/python3
EOF
```

Then run the suites in a container that has core's files and the plugin's where an OPNsense has them:

```sh
docker run --rm -i --network none -v "$PWD/../opnsense-core-26.7.10/src:/core:ro" \
  -v "$PWD/dns/unbound-upstream:/p:ro" unbound-upstream-test sh <<'EOF'
cp -R /core/opnsense /usr/local/opnsense
cp -R /core/etc/. /usr/local/etc/
cp -R /p/src/. /usr/local/
mkdir -p /plugin /conf /var/lib/php/tmp
cp -R /p/. /plugin/
echo '<?xml version="1.0"?><opnsense><interfaces/><OPNsense/></opnsense>' > /conf/config.xml
echo '<?php function gettext(string $s): string { return $s; }' > /gettext.php
cat > /usr/local/etc/php/conf.d/test.ini <<'INI'
auto_prepend_file=/gettext.php
include_path=.:/usr/local/etc/inc
INI
cat > /run.php <<'PHP'
<?php
require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
require_once '/plugin/src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
$needOpnsense = ['test_wiring.php', 'test_model.php', 'test_render_vm.php', 'test_snapshot_vm.php'];
foreach (glob('/plugin/tests/test_*.php') as $file) {
    if (!in_array(basename($file), $needOpnsense, true)) {
        require_once $file;
    }
}
exit(uu_run_suites());
PHP
php /run.php
EOF
```

Every case prints a line that starts with `[PASS]` or `[FAIL]`, and every suite ends with a summary line.

One case fails in a container, always, so the command exits with 1:

```text
[FAIL] (z3) zone texts: a *.conf link to /dev/tun is a failed read (null) and clones no tun interface
```

It needs FreeBSD's `/dev/tun`. The run is good when this is the only `[FAIL]` line and the `views` summary, the last one,
is there.

On a Mac, Docker can read only the directories that it shares, so keep both checkouts in one of them.

## What has to hold

| Contract | Suites in `tests/` | On an OPNsense |
| --- | --- | --- |
| The best usable member is chosen from settled readings. A better member is used again only after the failback delay. | `test_verdict.php`, `test_choose.php`, `test_planner.php` | A failover, a fallback and a recovery, with the real monitors. |
| A monitor that has just restarted is no evidence that a member is down. | `test_verdict.php`, `test_planner.php` | The member in use goes down while every monitor restarts: the plugin moves to the other member, not to the fallback. |
| A switch changes the forwarder in the running Unbound. Unbound is not restarted and its cache stays. | `test_apply.php` | Unbound's process and its cached answers before and after a switch. |
| No query for the resolver leaves by a WAN: not at a switch, not when a tunnel restarts, not at a stop and not at a removal. | `test_apply.php`, `test_render.php`, `test_render_vm.php` | A capture on the WAN through every case, and the counter of the block rule. |
| The resolver is asked through the tunnel before it is used, and has to give a validated answer. | `test_choose.php`, `test_apply.php` | Part of every switch. |
| With no usable member, the root zone goes back to what Unbound is configured with, whatever shape that has. | `test_zone.php`, `test_planner.php`, `test_apply.php` | With DNS over TLS forwarders, and with a root zone that cannot be restored at run time. |
| The plugin changes only its own routes and forwarders. | `test_snapshot.php`, `test_planner.php`, `test_apply.php` | Unbound and a tunnel's WireGuard instance are restarted by hand: the plugin puts its part back. |
| Tunnel mode is refused, with the reason, when the setup cannot work. | `test_contract.php`, `test_address.php`, `test_model.php` | Save refuses each setting the guide names. |
| A fail-closed client gets `REFUSED` for internet names from the first query after a start, and local names still resolve. | `test_views.php`, `test_apply.php` | A client in the set and one outside it: through a fault, Unbound's restarts, a reboot and an upgrade, with core's Access Lists, and with the fallback off. |
| A group is IPv4 or IPv6, and each member can have its own resolver. | `test_address.php`, `test_planner.php`, `test_render.php` | An IPv6 group with a resolver per member: a failover, a fallback and a recovery. |
| The firewall rules do what the two boxes say: block, only log, or none. No setting of the boxes stops the tunnel, and a change of them makes no DNS switch. | `test_rulesmode.php`, `test_render.php`, `test_contract.php` | In tunnel mode: from block to log only, to none, and back to block. One evaluation runs between the Save and the filter reload. |
| Rules that only log block nothing, and log what the blocks would stop. | `test_render.php`, `test_render_vm.php` | A DNS query through the tunnel is not logged. A ping to the resolver is answered, and is one line in the log under the rule's ID. |
| The page says what pf holds, never only what is saved. It says that the rules block only when every block is in pf and packet filtering is on. | `test_rulesview.php`, `test_pfobserve.php`, `test_log.php` | The status is compared with pf's own list of rules after every change. |
| A new install starts with rules that only log. An install that is set up keeps its rules at an upgrade. A saved choice stays, however often the migration runs. | `test_migration.php`, `test_model.php`, `test_rulesmode.php` | Settings without the two boxes: the rules are the same text before and after the migration. Then the [upgrade rehearsal](#the-upgrade-rehearsal). |
| The two rules that the guide gives for writing them by hand keep the resolver's traffic off the WAN: a block with the interface inverted, and below it a pass to the resolver's port 53 with State policy "Bind states to interface". | None. | With Create off and the route to the resolver deleted: a new query, a ping, and a query on a TCP connection that is already open are blocked and logged on the WAN. With a DNS block of the user's own below the two rules, DNS still goes through each tunnel of the interface group. A tunnel that is missing from the group opens nothing. |
| The ruleset is listed only when it changed. | `test_pfobserve.php`, `test_snapshot.php` | The listings are counted across evaluations and filter reloads. |
| One evaluation runs at a time, and a trigger that comes meanwhile is not lost. | `test_lock.php` | A removal behind an evaluation in flight. |
| A stop that cannot restore Unbound is tried again every minute until it can. | `test_planner.php`, `test_apply.php` | On the real cron: a root zone that cannot be restored, then repaired. |
| Each switch is sent once to the notify URL, and a receiver that does not answer never delays a switch. | `test_notify.php` | A receiver that answers, one that refuses, and one that stays silent. |
| Dry run changes nothing in Unbound or in the routing table. Turned on in tunnel mode, it goes back to Unbound's own forwarders first. | `test_apply.php`, `test_views.php` | With rules that only log, then with rules that block: the log says what would be done, the rules are in pf, and Unbound's forwarders and the routes stay as they were. Then dry run is turned off, and the tunnel is used. Turning it on in tunnel mode is proven by the suites alone. |
| Only root writes the state. configd serves the actions to `wheel` and `wwwonly` alone, and a read-only user of the GUI changes nothing. | `test_state.php`, `test_wiring.php` | The account `nobody` and a read-only API user are refused. A key with the status privilege reads the status and nothing else. |
| An upgrade leaves tunnel mode, and the new version enters it again. A removal leaves Unbound on its own forwarders, and no route, rule or job. | `test_contract.php`, `test_apply.php` | The [upgrade rehearsal](#the-upgrade-rehearsal). |

`test_log.php` proves the log and the status document, `test_headers.php` the licence text of every file, and
`test_harness.php` the test harness itself.

`test_rulesview.php` ends with a probe. It runs the page's summary, its rows and the verdict over every combination of the
settings and of what pf can hold, and compares them with what was put into the list. It prints the number of combinations
and of faults.

## What needs an OPNsense

### The machine

Use a virtual machine that can be thrown away, with a snapshot to go back to. The cases break tunnels, restart Unbound,
reboot and remove the package.

- The OPNsense release that the plugin is released for, with Unbound as the resolver and forwarders of its own, so that a
  fallback can be told from a tunnel.
- Two WireGuard tunnels, each with a monitored gateway, in one IPv4 gateway group with two tiers. A resolver that
  validates DNSSEC answers inside each tunnel.
- A second pair of tunnels with an IPv6 resolver each, in an IPv6 group. The far ends can be on the machine itself, in a
  jail with its own network stack, so that no outside service is needed.
- The names of both groups as `test_model.php`, `test_render_vm.php`, `test_snapshot_vm.php` and `test_wiring.php` have
  them. These suites look for the groups by name.
- A way to break a tunnel without changing the plugin's setup: block the WireGuard endpoint on the WAN, which stops the
  tunnel, or block the monitor's address in the tunnel, which takes the gateway down and leaves the tunnel working.
- A LAN address and a listed network, to ask from inside and outside the fail-closed set.
- The gateway monitors at the shortest probe interval, loss interval and time period that OPNsense accepts. The plugin
  follows each gateway's own settings, so a verdict takes seconds instead of a minute.
- `os-unbound-upstream` installed from the package of the previous release.

### The suites on that machine

Copy `src`, `tests` and the package scripts of the plugin to the machine, put `src` over the installed package, restart
configd, and leave the plugin disabled. Run, as root, in the directory of the copy:

```sh
php -d log_errors=0 tests/run_tests.php
```

This runs every suite. `test_wiring.php` restarts Unbound. `log_errors=0` keeps a warning of the tests out of the log that
the GUI's crash reporter reads.

### The end-to-end cases

Prove the rows of the last column above, one case each. These rules keep the cases fast and their results sound:

- **Drive the timers.** Stop cron and run the minute job's own command, `configctl unboundupstream evaluate`. Keep one
  case on the real cron, the stop that is tried again, and one on the real failback delay, the one after a reboot.
- **Prove the path with packets.** Capture on the WAN and read WireGuard's transfer counters. What `route get` says is
  not a proof of where a query went.
- **Ask for new names.** An answer from Unbound's cache says nothing about the forwarder.
- **Poll for a state, with a timeout.** Do not sleep a fixed time. When the timeout ends, print what was seen: the
  status, the route, Unbound's forwarders and the plugin's log lines.
- **Undo and compare.** Each case undoes what it changed. Then the configuration, the tunnels, Unbound's forwarders and the
  routes are as they were before it, and PHP's error log is empty.
- **Show that a new case can fail.** Run the cases that are new in a release once against the previous release. They have
  to fail there.

## The upgrade rehearsal

This proves the built package, not the source tree. Use the package file that will be published.

Install the new package the way a firmware update does: make a package repository on the machine that holds only that
file, and run `pkg upgrade`. `pkg add` of another version is a forced install, which runs the package scripts in another
way.

1. Install the previous release and bring it into tunnel mode. Capture on the WAN, then upgrade. The old version goes back
   to Unbound's own forwarders while its files are still there. The new version loads its rules and its minute job, and
   the first evaluation enters tunnel mode again. No query for the resolver was on the WAN. The status has the values it
   had before. configd serves the new actions at once. The plugin's rules in pf are the same text before the upgrade,
   right after it and after one more filter reload, and the boxes Create and Enabled are on.
2. Do the same with a fail-closed network, once from tunnel mode and once from the fallback. From the moment the old
   version falls back, a client in it gets `REFUSED` until tunnel mode is back. It never gets an answer from outside the
   tunnels.
3. Reboot in tunnel mode. Unbound starts on its own forwarders, and tunnel mode comes back after the monitor's window and
   the failback delay.
4. Run `pkg delete` in tunnel mode, also while an evaluation runs. Unbound is on its own forwarders. No route, no rule, no
   counting table and no minute job is left.
5. Run `pkg delete` when Unbound cannot be restored at run time. Unbound is restarted onto its configured forwarders.
6. Run `pkg delete` when Unbound's control channel does not answer at all. The route to the resolver becomes a reject
   route, so nothing leaves by the WAN, and the log names what to do.
7. Remove the package and its settings, then install it as a new one. Create is on, Enabled is off, and the plugin has no
   rule in pf. Set it up without touching the two boxes: the tunnel is used, and the rules only log.

## What counts as a pass

- In the container, the one `[FAIL]` line named above and no other.
- On the machine, every suite passes and none prints `[SKIP]`.
- Every end-to-end case and every step of the rehearsal passes on the same source and the same package that are released.
- PHP's error log on the machine is empty at the end.
- A failed case is explained and fixed, and everything is run again. A case that passes when it is simply repeated is not
  a pass until the reason is known.
