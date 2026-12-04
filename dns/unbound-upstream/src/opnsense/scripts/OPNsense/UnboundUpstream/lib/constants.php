<?php

declare(strict_types=1);

/*
 * Copyright (C) 2026 cayossarian
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Timings and limits. Constants, not settings: none has a
 * demonstrated need to vary.
 */

const UU_DEAD_MIN_SECONDS = 10;           /* all packets lost this long, on a young window, is down */
const UU_CARRY_GAP_SECONDS = 120;         /* a monitor restarted within this long after a settled, usable evaluation
                                           * (two minute ticks) keeps the member's standing while its new
                                           * window fills (uu_restart_standing()) */
const UU_CARRY_SKEW_SECONDS = 5;          /* a monitor's age and the evaluation's time are read at different moments:
                                           * a start this long before that evaluation still counts as after it */
const UU_FIB_SYNC_MARGIN_MS = 500;        /* added to net.route.algo.fib_max_sync_delay_ms before probing */
const UU_PROBE_TIMEOUT_SECONDS = 3;       /* one resolver probe */
const UU_PROBE_TRIES = 2;                 /* a probe is tried once more before it counts as failed */
const UU_PROBE_FAILURES = 2;              /* consecutive failed probes before leaving tunnel mode */
const UU_CONTROL_WAIT_SECONDS = 15;       /* wait for Unbound's control channel after a start */
const UU_CONTROL_CALL_TIMEOUT_SECONDS = 5; /* every unbound-control call has a timeout */
const UU_VIEW_NAME = 'unboundupstream';   /* the Unbound view the fail-closed set refuses internet names in */
const UU_VIEW_FILE = '/usr/local/etc/unbound.opnsense.d/unboundupstream.conf'; /* the rendered view, root's directory */
const UU_CHECKCONF_SECONDS = 10;          /* unbound-checkconf of a new view file is killed after this long; the VM
                                           * measured it under 10 ms */
const UU_ESCALATE_EVALUATIONS = 3;        /* silent control channel this many evaluations before a restart */
const UU_ESCALATE_MIN_SECONDS = 120;      /* and silent at least this long, so a fresh start is never restarted */
const UU_LOCK_WAIT_SECONDS = 60;          /* wait for the evaluate lock */
const UU_REMOVE_LOCK_WAIT_SECONDS = 2 * UU_LOCK_WAIT_SECONDS; /* remove waits longer: an evaluation in flight is
                                           * bounded, and the removal marker stops every later one */
const UU_CONFIGD_TIMEOUT_SECONDS = 30;    /* a core command configctl has not answered in this long runs directly
                                           * (the package scripts repeat the 30) */
/* core 26.7.7's command: values, verbatim, run directly when configd does not answer, so a removal or a restart
 * never depends on it; the contract notes any that core's actions files no longer name */
const UU_CORE_FILTER_RELOAD = '/usr/local/etc/rc.filter_configure'; /* actions_filter.conf [reload] */
const UU_CORE_CRON_RESTART = '/usr/local/sbin/pluginctl -s cron restart'; /* actions_cron.conf [restart] */
const UU_CORE_UNBOUND_RESTART = '/usr/local/sbin/pluginctl -c unbound_start'; /* actions_unbound.conf [restart] */
/* core 26.7.7's files the scripts read (the snapshot, and the Unbound restart's pid watch, uu_unbound_pid()),
 * verbatim (%s is the gateway's name); the contract notes any that core no longer keeps there
 * (uu_core_paths_changed()) */
const UU_DPINGER_PID = '/var/run/dpinger_%s.pid';   /* dpinger.inc, dpinger -p */
const UU_DPINGER_SOCK = '/var/run/dpinger_%s.sock'; /* dpinger.inc, dpinger -u */
const UU_UNBOUND_PID = '/var/run/unbound.pid';      /* unbound.inc, unbound.conf's pidfile: */
const UU_STOP_DRAIN_SECONDS = 1;          /* stop holds the reject route this long after flush_requestlist, before
                                           * the delete: the VM measured the last send to the resolver within 13 ms
                                           * of the flush (without it, retries ran up to 14.5 s) */
const UU_OLD_ADDRESS_HOLD = 60;          /* an address no member uses any more is drained no sooner than this after
                                           * it was released: it only spaces the drain from the switch */
const UU_RULE_PRIORITY = 99998;           /* firewall rule priority, beside the tunnels plugin's 99999 */
const UU_RULES_BLOCK = 'block';           /* the firewall rules' mode (rulesmode.php): the plugin's blocks are in pf */
const UU_RULES_LOG = 'log';               /* log-only rules in the blocks' place: they block nothing */
const UU_RULES_OFF = 'off';               /* the plugin writes no rule */
const UU_RULES_GRACE_SECONDS = 60;        /* going to block: this long after the Save, blocks not in pf yet are no
                                           * reason to leave the tunnel */
const UU_FAILBACK_DEFAULT = 120;          /* the model's failback_delay default, used for a value that is not digits */
const UU_FAILBACK_DELAY_MAX = 3600;       /* the largest failback_delay Save accepts */
const UU_BLOCK_TABLE = '__unboundupstream_block'; /* the counting block's table, in core's __ namespace, which no
                                                     * alias can take */
const UU_RUN_DIR = '/var/run/unboundupstream'; /* root's, mode 0700, made at use (uu_run_dir()): never /tmp */
const UU_STATE_PATH = UU_RUN_DIR . '/state.json'; /* the runtime state (state.php) */
const UU_RULES_PATH = UU_RUN_DIR . '/rules.json'; /* the rules verification record */
const UU_FILE_MAX_BYTES = 1048576;        /* the most read of a state, record or zone file (uu_read_regular_file(),
                                           * zone_read.py) */
const UU_PYTHON = '/usr/local/bin/python3'; /* core's interpreter, the one configd runs on (rc.d/configd) */
const UU_ZONE_READ_SECONDS = 5;           /* zone_read.py is killed after this long; it takes tens of ms */
const UU_CONF_MAX_FILES = 64;             /* the files unbound.conf and its includes may make (lib/snapshot.php) */
const UU_CONF_MAX_BYTES = 8388608;        /* and their bytes together; past either, the configuration is unreadable */
const UU_RULES_LIST_PAIRS = 2;            /* checksum-listing-checksum tries before a straddled listing is given up */
const UU_STOP_REQUEST = 'request';        /* Snapshot.stop: evaluate.php stop (the service's stop, or a Save) */
const UU_STOP_REMOVE = 'remove';          /* Snapshot.stop: the package is being removed */
const UU_STOP_REMOVING = 'removing';      /* Snapshot.stop: any other evaluation while the removal marker exists */
const UU_NOTIFY_CONNECT_SECONDS = 3;     /* the switch notification's connect timeout */
const UU_NOTIFY_TIMEOUT_SECONDS = 5;     /* and its whole POST, under the evaluate lock */
const UU_PROBE_NAME = '.';               /* the root: the name both probes ask (the resolver directly, and through
                                           * Unbound after flush_type of its SOA) */
const UU_SYSLOG_IDENT = 'dnsupstream';   /* the program name every log line carries; syslog-ng's program() is an
                                           * unanchored regex, so it must contain no other log's pattern (core's
                                           * resolver log is program("unbound")); unboundupstream.inc's syslog and
                                           * firewall hooks and the Syslog template repeat it */
