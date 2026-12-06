# Testing os-wan-failover

How to run the tests of os-wan-failover, and what has to be proven before a release.

There are two parts:

- **The suites that need no firewall.** They are in [`tests/`](tests) and run in a container in a few seconds. Anyone
  can run them from a checkout.
- **The part that needs an OPNsense.** It takes a disposable OPNsense machine, never a firewall in use. The scripts that
  drive that machine are not in this repository. This page says what they prove and what the machine needs, so that you
  can do the same by hand or with your own scripts.

## Run the suites that need no firewall

You need Docker and a checkout of this repository. Run this in the top directory of the checkout:

```sh
docker run --rm --network none -v "$PWD/net/wan-failover:/p:ro" php:8.3-cli-alpine php -r '
  require "/p/tests/selftest.php";
  foreach (glob("/p/tests/test_*.php") as $f) {
      if (basename($f) !== "test_wiring.php") { require $f; }
  }
  exit(wf_run_suites());'
```

Every case prints a line that starts with `[PASS]` or `[FAIL]`, and every suite ends with a summary line. The command
exits with 0 only when every case passed.

`test_wiring.php` is left out because it runs the plugin's entry scripts against OPNsense's own files.
`test_model.php` needs OPNsense's model classes. In the container it says so in one line and checks nothing.

On a Mac, Docker can read only the directories that it shares, so keep the checkout in one of them.

## What has to hold

| Contract | Suites in `tests/` | On an OPNsense |
| --- | --- | --- |
| A WAN is judged only from evidence: a settled monitor window, its carrier and its address. | `test_judge.php`, `test_parsers.php` | The real monitor's reading holds a WAN whose monitor address stops answering. A link that stays down is held, and is not read as a change in core. |
| A WAN is held only while another WAN has just proven good. One evaluation never takes two holds. | `test_holds.php`, `test_planner.php` | The other WAN fails while one is held: the hold is released. |
| A held WAN comes back only when it is clean, when every other WAN has failed, or when it is released by hand. | `test_holds.php`, `test_planner.php` | Release on the page sticks over two runs of the real cron job. |
| The plugin releases only its own holds. A gateway forced down by hand, or a record of another boot or box, is left alone. | `test_planner.php`, `test_state.php` | A restored backup's record is pruned and its gateway stays as it was. A settings save through the API changes no hold. |
| A hold and its Force down flag are one save. A crash between that save and the gateway alarm is finished by the next evaluation. | `test_apply.php`, `test_state.php` | The process is ended at that point and the next run completes the work. |
| A hold or a release restarts no gateway monitor. | `test_apply.php` | Every monitor keeps its process. With core's gateway watcher stopped, the plugin falls back to core's full routing configuration and says so in one line. |
| A hold moves the connections that were routed through the WAN. Failback moves only the ones that prefer it, after the failback delay. | `test_pfstate.php`, `test_failback.php`, `test_planner.php` | Connections of a LAN client through two policy rules with opposite gateway orders. |
| pf's rules are listed only when the ruleset, `pfctl` or the boot changed. | `test_contract.php`, `test_state.php` | A trace of the programs an evaluation runs. |
| When core changes what the plugin relies on, the part that relies on it stops and the page names it. | `test_contract.php` | Every class of the contract reads clean on the release of OPNsense that the plugin is released for. |
| A reboot releases the holds of the boot before. | `test_planner.php`, `test_state.php` | A real reboot with a WAN held. |
| Dry run changes nothing. Turning it on, or turning the plugin off, releases a hold. | `test_planner.php` | Both, with a WAN held. |
| Tailscale restarts after the default route has moved, and not more often than its limit. | `test_tailscale.php` | Not driven. The suite proves the decision. Check the restart by hand on a machine that runs Tailscale. |
| IPv6 on a lossy gateway is refused only while an IPv4 WAN works that is better off. With the rules on log only nothing is refused. | `test_ipv6.php`, `test_ipv6rules.php`, `test_ipv6run.php` | From log only to refusing. Log only refuses nothing and logs what it would. Refusing turns a LAN client to IPv4 and resets its open connection. A connection that was quiet meanwhile gets its reset after the recovery. 500 new UDP flows in one second while IPv6 is refused: none is answered. |
| The firewall's own IPv6 is never refused, and neither is a tunnel that runs over the lossy WAN. | `test_ipv6rules.php`, `test_ipv6pf.php` | The firewall's own IPv6 goes on while IPv6 is refused. So do WireGuard tunnels on that WAN, one with an IPv4 endpoint and one with an IPv6 endpoint. |
| A refusal ends on a clean window, when every IPv4 WAN has failed, on Release, on dry run and with the plugin off. After Release the gateway is not refused again until it has been under its threshold. | `test_ipv6.php`, `test_ipv6run.php`, `test_wiring.php` | Each of them while IPv6 is refused. The plugin is also turned off while another run has the lock. After Release, IPv6 stays allowed while the loss goes on, and a new loss after a clean window is refused. |
| pf has the rules and tables that the decision asks for, and only connections that the rule refuses are ended. | `test_ipv6pf.php`, `test_ipv6run.php` | A filter reload while IPv6 is refused. Rules that are missing from pf. States that are bound to their interface. |
| An IPv6 gateway is judged by its monitor, whatever addresses its interface has. | `test_ipv6.php`, `test_contract.php` | A tunnel interface without an IPv4 address, and a WAN that has only a delegated prefix. |
| IPv6 never touches IPv4. | `test_contract.php`, `test_ipv6run.php`, `test_wiring.php` | With the monitor of the IPv6 gateway gone, an IPv4 hold stands. |
| A reboot starts with no IPv6 refused. | `test_ipv6run.php` | A real reboot while IPv6 is refused. |
| The page says what pf does with IPv6, and asks before an Apply that can refuse it at once. | `test_view.php`, `test_ipv6run.php` | In a browser: the fields, the IPv6 table, the links to the rule and to its log, the question and its Cancel. |
| The lists offer no VPN tunnel and no loopback, and a Save that adds one is refused. One that was selected before stays selected and works. | `test_judge.php`, `test_model.php`, `test_view.php`, `test_ipv6run.php` | `test_model.php` runs there with core's model classes. In a browser: both lists, and the note about one that was selected before. |
| Save refuses IPv6 settings that cannot work: a second IPv6 gateway on one interface, and an interface whose name is too long for a pf table. Settings saved before there was an IPv6 part start with Create on and Enabled off. | `test_model.php` | `test_model.php` runs there with core's model classes. |
| Only root writes the state. configd serves the actions to `wheel` and `wwwonly` alone, and a read-only user of the GUI changes nothing. | `test_state.php`, `test_wiring.php` | The account `nobody` and a read-only API user are refused, and nothing ran. |
| An upgrade keeps the hold, the settings and the state. A removal releases every hold, and leaves nothing running and no rule in pf. | `test_wiring.php` | The [upgrade rehearsal](#the-upgrade-rehearsal). |

`test_snapshot.php` proves what is read from the system's commands, `test_view.php` the page, `test_headers.php` the
licence text of every file, and `test_harness.php` the test harness itself. `test_model.php` proves the settings' own
checks and needs OPNsense.

## What needs an OPNsense

### The machine

Use a virtual machine that can be thrown away, with a snapshot to go back to. The cases force gateways down, cut links,
reboot and remove the package.

- The OPNsense release that the plugin is released for.
- Two IPv4 WANs, each with a saved gateway that is monitored. One is the WAN that the cases hold. The other is the
  machine's own way out: never force it down, or the machine is lost to you.
- A router or a jail behind the first WAN, whose answers to the monitor can be stopped without taking the link down.
- A LAN client, and two policy rules with a gateway group each, one that prefers the first WAN and one that prefers the
  second. They show which connections move.
- For IPv6: a saved and monitored IPv6 gateway on the first WAN, with a router or a jail behind it that can drop the
  monitor's probes and nothing else, and IPv6 on the LAN client. The data path loses nothing, so a connection that fails
  was refused by the plugin.
- For a tunnel broker: a gif tunnel over IPv4 whose interface has no IPv4 address, with a monitored IPv6 gateway on it.
- For a WAN with only a delegated prefix: the first WAN's IPv6 without an address of its own, with its gateway at the
  router's link-local address and the LAN's prefix routed to it. Its monitor then sends from the LAN's address.
- For the tunnels: a WireGuard peer in a jail for each, one that is reached over IPv4 and one over IPv6.
- The gateway monitors at the shortest probe interval, loss interval and time period that OPNsense accepts. The plugin
  follows each gateway's own settings, so a verdict takes seconds instead of a minute.
- `os-wan-failover` installed from the package of the previous release.

### The suites on that machine

Copy the plugin's directory to the machine and run, as root:

```sh
php -d log_errors=0 net/wan-failover/tests/run_tests.php
```

This runs every suite, with `test_wiring.php` and `test_model.php` among them. `log_errors=0` keeps a warning of the
tests out of the log that the GUI's crash reporter reads.

### The end-to-end cases

Put the changed files over the installed package, restart configd, and prove the rows of the last column above, one case
each. These rules keep the cases fast and their results sound:

- **Drive the timers.** Stop cron and run the minute job's own command, `configctl wanfailover evaluate`. Keep one case
  on the real cron: the Release that has to stick.
- **Poll for a state, with a timeout.** Do not sleep a fixed time. When the timeout ends, print what was seen: the
  gateway status, the plugin's log lines and the state.
- **Undo and compare.** Each case undoes what it changed. Then the configuration, the gateways, the minute job and the
  plugin's directories are as they were before it, and PHP's error log is empty.
- **Reboots last.** A hold of the boot before, a record of another boot, and a restored backup.
- **Show that a new case can fail.** Run the cases that are new in a release once against the previous release. They have
  to fail there.

## The upgrade rehearsal

This proves the built package, not the source tree. Use the package file that will be published.

Install the new package the way a firmware update does: make a package repository on the machine that holds only that
file, and run `pkg upgrade`. `pkg add` of another version is a forced install, which runs the package scripts in another
way.

1. Install the previous release, set it up, and let it hold the first WAN. Then upgrade. The hold has the same record and
   the WAN is still held. The settings, the state and the minute job are as before. No line about a removal is in the log.
   configd serves the new actions at once, and the first evaluation reads the contract clean. With no IPv6
   gateway selected, pf's rules are the same as before the upgrade, also after a filter reload.
2. Run `pkg add -f` with the same file while the WAN is held. Nothing changes.
3. Reboot while the WAN is held. The hold of the boot before is released early in the boot, and the WAN is held again
   when its monitor still fails.
4. Run `pkg delete` while the WAN is held and clean. The hold is released and the default route is back. There is no
   minute job, and `/var/run/wanfailover`, `/var/db/wanfailover` and the trace are gone. The settings stay in the
   configuration.
5. Install the package again. It is enabled from the kept settings, with one minute job and no hold.
6. Select the IPv6 gateway, turn on Enabled, and let the plugin refuse IPv6. Then run `pkg delete`. pf has no rule of the
   plugin and no filled table of it.

## What counts as a pass

- The container command above exits with 0.
- On the machine, every suite passes and no suite is skipped.
- Every end-to-end case and every step of the rehearsal passes on the same source and the same package that are released.
- PHP's error log on the machine is empty at the end.
- A failed case is explained and fixed, and everything is run again. A case that passes when it is simply repeated is not
  a pass until the reason is known.
