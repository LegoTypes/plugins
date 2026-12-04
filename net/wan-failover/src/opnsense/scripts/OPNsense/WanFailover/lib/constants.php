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
 */

/*
 * Paths and timings. Constants, not settings: none has a demonstrated need
 * to vary. Every file the plugin keeps is root's alone, in a 0700 directory and 0600 itself, and what the plugin
 * reads back it reads as a regular file only, at most WF_FILE_MAX_BYTES.
 */

const WF_RUN_DIR = '/var/run/wanfailover';           /* the evaluate lock, Monit event, crash-test flag, removal marker and
                                                        the rules record */
const WF_STATE = '/var/db/wanfailover/state.json';
const WF_EVENT = WF_RUN_DIR . '/event';
const WF_RULES_READ = WF_RUN_DIR . '/rules_read.json'; /* the failback gate's last clean rule listing (wf_rules_gate()) */
const WF_NOTIFIED = WF_RUN_DIR . '/notified';        /* the fingerprint of the events Monit last reported */
const WF_EVENTS_KEPT = 10;                           /* at most this many events wait in WF_EVENT for Monit */
const WF_TRACE = '/var/log/wanfailover/trace';
const WF_CRASH_FLAG = WF_RUN_DIR . '/crash_at';      /* a test names a crash point here; the point consumes it */
const WF_REMOVING = WF_RUN_DIR . '/removing';        /* the package removal's marker: +PRE_DEINSTALL.pre writes it */
const WF_FILE_MAX_BYTES = 1048576;

/* core's own commands, for the package removal, which cannot use the plugin's configd actions (they go with the
 * package): core's [routes.configure] command, and the command the plugin's [replay_alarm] action wraps; and core's
 * [restart] command of actions_cron.conf, which +POST_DEINSTALL.post runs when configd does not answer */
const WF_CORE_ROUTES_CONFIGURE = '/usr/local/etc/rc.routing_configure';
const WF_CORE_CRON_RESTART = '/usr/local/sbin/pluginctl -s cron restart';
const WF_REPLAY_ALARM_CMD = '/usr/local/bin/flock -o -w 120 /tmp/filter_reload_gateway.lock /usr/local/etc/rc.routing_configure alarm';
/* the command of the plugin's [watcher_reload] action, and the files it relies on (the watcher contract,
 * wf_contract_watcher(), pins the files and lines of core 26.7.8, and of 27.1 as its development stood on 2026-12-02) */
const WF_WATCHER_RELOAD_CMD = '/bin/pkill -HUP -F /var/run/gateway_watcher.pid -f gateway_watcher.php';
const WF_CORE_WATCHER_SCRIPT = '/usr/local/opnsense/scripts/routes/gateway_watcher.php';
const WF_CORE_DPINGER_INC = '/usr/local/etc/inc/plugins.inc.d/dpinger.inc';
const WF_CORE_STATIC_ROUTE = '/usr/local/opnsense/mvc/app/library/OPNsense/System/StaticRoute.php';
const WF_WATCHER_CONFIRM_SECONDS = 15; /* how long a saved force_down may take to show in the watcher's own record */
/* a restarted watcher reads nothing for 10 s, then needs two rounds a second apart before its record is whole; then the
 * gateway lock is kept a moment more, so core drops the alarm the second round raises for every gateway */
const WF_WATCHER_RESTART_SECONDS = 20;
const WF_WATCHER_ALARM_SECONDS = 2;
const WF_CONFIGD_TIMEOUT_SECONDS = 30; /* the removal's configctl call is bounded; core's own command, its fallback, is not */
const WF_DEINSTALL_WAIT_SECONDS = 210; /* the removal's release, its wait for an evaluation's lock included: that evaluation's
                                         worst case is the gateway lock's 30 s, the watcher's WF_WATCHER_CONFIRM_SECONDS, its
                                         restart's WF_WATCHER_RESTART_SECONDS and WF_WATCHER_ALARM_SECONDS, the replay's 120 s, the reconfigure */
const WF_DEINSTALL_RETRY_SECONDS = 5;  /* between the removal's tries at a release that did not land */

/* core's own mask for a gateway name (Gateways.xml), with the D flag so a trailing newline fails; names and
 * interfaces from a restored configuration are checked against these where they build paths and arguments; the
 * names contract compares the mask with core's at run time (wf_contract_name_mask()) */
const WF_GATEWAY_NAME_MASK = '/^[a-zA-Z0-9_\-]{1,32}$/D';
const WF_IF_MASK = '/^[a-z][a-z0-9_.]*\z/';

/* core 26.7.7's files the snapshot reads, verbatim (%s is the gateway's name); the contract notes any that core no
 * longer keeps there */
const WF_DPINGER_PID = '/var/run/dpinger_%s.pid';   /* dpinger.inc */
const WF_DPINGER_SOCK = '/var/run/dpinger_%s.sock'; /* dpinger.inc */
const WF_CORE_GATEWAYS_XML = '/usr/local/opnsense/mvc/app/models/OPNsense/Routing/Gateways.xml';
/* core 26.7.7's class and method the snapshot reads the gateway groups through (wf_contract_groups_read()) */
const WF_CORE_GROUPS_CLASS = 'OPNsense\\Routing\\GatewayGroups';
const WF_CORE_GROUPS_METHOD = 'getGroupsConfig';

const WF_FRESH_SECONDS = 120;        /* an alternative must have read settled-up this recently to back a hold */
const WF_UNKNOWN_MAX_SECONDS = 180;  /* unreadable this long counts as bad (three dpinger time_periods) */
const WF_DEAD_MIN_SECONDS = 10;      /* 100% loss for this long is hard down, settled or not */
const WF_FAILBACK_MAX_SECONDS = 600; /* a failback that cannot complete is dropped after this */
const WF_TS_STABLE_SECONDS = 90;     /* a core-driven default change must hold this long before a Tailscale restart */
const WF_TS_COOLDOWN_SECONDS = 300;  /* minimum time between Tailscale restarts */
const WF_TRACE_DAYS = 30;            /* trace for this long after install */
const WF_TRACE_KEEP_DAYS = 7;        /* keep trace files this long */

/* IPv6. What the settings' two boxes make of the rules: none, rules that only log, rules that refuse (wf6_mode()) */
const WF6_OFF = 'off';
const WF6_LOG = 'log';
const WF6_BLOCK = 'block';
const WF6_NET = '2000::/3';                  /* a filled table's content: every public IPv6 address */
const WF6_RULE_PRIORITY = 99998;             /* after core's own rules, before the user's */
const WF6_TABLE_PREFIX = '__wanfailover6_';  /* core refuses an alias name that starts with __, so no alias can share it */
const WF6_TABLE_NAME_MAX = 31;               /* pf's limit; one longer name fails the whole ruleset */
const WF6_RESET_KEEP_SECONDS = 86400;        /* the reset table stays filled this long after the recovery: pf's default
                                                for a quiet TCP connection */
const WF6_RELOAD_SECONDS = 600;              /* at most one filter reload in this time for a rule that pf lacks or has left
                                                over; it doubles each time up to WF6_RELOAD_MAX_SECONDS */
const WF6_RELOAD_MAX_SECONDS = 21600;
const WF6_END_SECONDS = 10;                  /* one run ends open connections for at most this long, as it has the evaluate
                                                lock meanwhile; the next run goes on */
const WF6_STATE = WF_RUN_DIR . '/ipv6.json'; /* what IPv6 has to remember, apart from the IPv4 holds' WF_STATE */
/* core's filter reload through configd when it answers OK in time, else core's own command for it; +POST_DEINSTALL.post has
 * the same line */
const WF6_RELOAD_CMD = '[ "$(/usr/bin/timeout ' . WF_CONFIGD_TIMEOUT_SECONDS . ' /usr/local/sbin/configctl filter reload)" = OK ] '
    . '|| /usr/local/etc/rc.filter_configure';
