# Testing os-mac-alias-cache

How to run the tests of os-mac-alias-cache, and what has to be proven before a release.

There are two parts:

- **The suites that need no firewall.** They are in [`tests/`](tests) and run with pytest in under two minutes. Anyone
  can run them from a checkout.
- **The part that needs an OPNsense.** It takes a disposable OPNsense machine, never a firewall in use. The scripts that
  drive that machine are not in this repository. This page says what they prove and what the machine needs, so that you
  can do the same by hand or with your own scripts.

## Run the suites that need no firewall

You need Python 3 with `venv`, git, and a checkout of this repository. Run this in the top directory of the checkout:

```sh
python3 -m venv ../mac-alias-cache-venv
../mac-alias-cache-venv/bin/pip install pytest
../mac-alias-cache-venv/bin/python -m pytest -q -p no:cacheprovider net/mac-alias-cache/tests
```

The last command takes a minute or two and exits with 0 only when every test passed. `../mac-alias-cache-venv` can be
deleted afterwards.

## What has to hold

| Contract | Suites in `tests/` | On an OPNsense |
| --- | --- | --- |
| A flush rebuilds core's MAC cache from the current host list alone, and then every MAC alias and every alias that nests one. | `test_macaliascache_lib.py`, `test_macalias_cli.py` | After a flush, each alias's pf table holds exactly what the host list has for its MACs, with host discovery on and off. |
| A flush changes nothing when it cannot be right: the host list is empty or unreadable, core's update is running for too long, another flush runs, or the state directory is not root's own. | `test_macalias_cli.py` | Five flushes started together: one does the work. |
| A flush and core's own minute job never write the cache at the same time. | `test_macalias_cli.py` | On the real cron: a flush that is started while core's job holds its lock. |
| When core changes a file that the plugin imitates, the flush refuses and the page says which. | `test_macaliascache_lib.py`, `test_macalias_cli.py` | A changed `arpcache.py` is refused and logged once. Put back byte for byte, the flush works. |
| Off, the neighbor setting adds nothing. On, an IPv6 address that host discovery does not list for a MAC of an alias is in the alias after core's next update. | `test_macaliascache_lib.py`, `test_macalias_cli.py` | A static neighbor entry, the minute job's command, then core's update. |
| A minute in which nothing changed takes no lock of core's and writes nothing. | `test_macalias_cli.py` | The minute job's command runs while another process holds core's lock. |
| The plugin's entries go when the address moves to another MAC, when host discovery lists it, and when the setting or host discovery is turned off. Core expires an entry that is not refreshed. | `test_macaliascache_lib.py`, `test_macalias_cli.py` | Each of them, with core's own update after it. |
| The neighbor job and core's minute job never write the cache at the same time. | `test_macalias_cli.py` | On the real cron: the job is started while core's job runs. |
| Files that another user can plant are not trusted: a link or a FIFO at the record, at core's cache or at core's lock. | `test_macalias_cli.py` | The same, planted by the account `nobody`. |
| configd serves the actions to `wheel` and `wwwonly` alone. A read-only user of the GUI cannot flush or save. | `test_actions.py`, `test_packaging.py` | The account `nobody` and a read-only API user are refused, and nothing changed. |
| An upgrade keeps the setting and the entries. A removal takes out the entries, the state and every file. | `test_packaging.py`, `test_macalias_cli.py` | The [upgrade rehearsal](#the-upgrade-rehearsal). |

`test_page.py` proves the page's text and `test_headers.py` the licence text of every file.

`test_macalias_cli.py` runs the plugin's real script against stand-ins for the system's programs and files. The copies of
core's files that it uses are in `tests/fixtures/core`.

## What needs an OPNsense

### The machine

Use a virtual machine that can be thrown away, with a snapshot to go back to. The cases change core's files, plant broken
ones, and remove the package.

- The OPNsense release that the plugin is released for.
- Host discovery on, with a few real devices on the machine's network.
- A MAC alias with a MAC address that no device has, and a host alias that nests it.
- An interface to which a documentation network can be added, such as `192.0.2.1/24` and `2001:db8::1/64`. A static ARP
  or NDP entry there plays the device.
- `os-mac-alias-cache` installed from the package of the previous release.

No gateway is touched, so one WAN is enough.

### The end-to-end cases

Put the changed files over the installed package, restart configd, and prove the rows of the last column above, one case
each. These rules keep the cases fast and their results sound:

- **Drive the timers.** Stop cron. Run the plugin's job (`configctl macaliascache neighbors`) and core's update by hand.
  Keep two cases on the real cron, one for each lock that the plugin shares with core: the flush and the neighbor job.
- **Know core's own limit.** Core's quick update skips an alias that was rebuilt in the last 30 seconds. Mark the alias
  as expired first, as the plugin's flush does.
- **Poll for a state, with a timeout.** Do not sleep a fixed time. When the timeout ends, print what was seen: the pf
  table, core's cache and the plugin's log lines.
- **Undo and compare.** Each case undoes what it changed. Then the aliases, core's cache and the interface are as they
  were before it, and PHP's error log is empty.
- **Show that a new case can fail.** Run the cases that are new in a release once against the previous release. They have
  to fail there.

## The upgrade rehearsal

This proves the built package, not the source tree. Use the package file that will be published.

Install the new package the way a firmware update does: make a package repository on the machine that holds only that
file, and run `pkg upgrade`. `pkg add` of another version is a forced install, which runs the package scripts in another
way.

1. Install the previous release, then upgrade. `configctl macaliascache status` answers at once with no problem and no
   note. A flush works. The setting is as it was. The account `nobody` is refused.
2. With a static neighbor entry in place, turn the setting on, start cron, and wait. The address reaches core's cache
   through the package's own cron job.
3. Run `pkg add -f` with the same file. The setting and the entry are still there.
4. Run `pkg delete`. No file of the package is left, none of its entries is in core's cache, and
   `/usr/local/etc/macaliascache.conf` and `/var/run/macaliascache` are gone. `pkg check -s opnsense` is clean.
5. Install the package on a machine that has never had it. The setting is off and nothing is added to an alias.
6. Compare the installed files with the source tree.

## What counts as a pass

- The pytest command above exits with 0.
- Every end-to-end case and every step of the rehearsal passes on the same source and the same package that are released.
- PHP's error log on the machine is empty at the end.
- A failed case is explained and fixed, and everything is run again. A case that passes when it is simply repeated is not
  a pass until the reason is known.
