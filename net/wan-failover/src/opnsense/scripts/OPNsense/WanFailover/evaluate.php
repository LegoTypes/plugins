#!/usr/local/bin/php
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
 * wan-failover entry point:
 *   evaluate.php                       one evaluation (cron, configd, syshooks)
 *   evaluate.php --dry                 snapshot + plan as JSON; writes nothing
 *   evaluate.php --snapshot FILE       write the live snapshot (with pf) to FILE
 *   evaluate.php --plan-from FILE [S]  plan from a saved snapshot (and state)
 *   evaluate.php holds                 JSON status for the page
 *   evaluate.php status                the running line ApiMutableServiceControllerBase expects: running while
 *                                      the minute job is installed
 *   evaluate.php release               release every held gateway (the page's button); waits for a running
 *                                      evaluation and fails if it cannot
 *   evaluate.php failback-now          end the failback delay for every pending failback, then evaluate; waits for
 *                                      a running evaluation like release
 *   evaluate.php start|stop            regenerate cron (the minute job exists only while enabled), then evaluate | release
 *   evaluate.php kill-states TARGET    kill the states routed via TARGET (gateway@interface) by state id; a hold's
 *                                      evaluation calls it through configd while it holds the lock, so it takes none
 *   evaluate.php deinstall             the package removal's release (+PRE_DEINSTALL.pre, not on an upgrade): every
 *                                      hold the plugin took released, routing re-synced through core; always exits 0
 * While the package removal's marker exists, every mode but --plan-from, kill-states, status, holds and deinstall logs
 * that it was skipped and exits 0. An evaluation that was past that gate when the marker appeared comes under the same
 * rule: its write is refused, it logs why, and it exits 0, as the removal releases every hold itself.
 * Every failure is logged to the plugin's log and exits non-zero; nothing is thrown into configd or core. An evaluation
 * whose config change did not land (core's gateway lock busy, the write refused or failed) is such a failure in every
 * mode: it exits 1, so configd answers "Error (1)", and its log line says what tries the change again
 * (wf_problem_line()).
 * An evaluation also refuses IPv6 on a selected gateway while that is lossy and an IPv4 WAN works, and allows it again, by
 * filling and emptying the tables of the plugin's pf rules. This comes last (wf6_evaluate()), after the IPv4 part is done and
 * saved. An error there is logged and ends what is refused; it is never an exit status. A stop, a removal or evaluations that
 * fail one after another end it too.
 */

const WF_RELEASE_WAIT_SECONDS = 60;
/* the modes that evaluate under the lock. The others do nothing for IPv6, but for deinstall, which ends what is refused itself */
const WF_EVALUATING_MODES = ['evaluate', 'start', 'stop', 'release', 'failback-now'];

require_once __DIR__ . '/lib/planner.php';
require_once __DIR__ . '/lib/state.php';
require_once __DIR__ . '/lib/log.php';
require_once __DIR__ . '/lib/contract.php';
require_once 'script/load_phalcon.php';
require_once __DIR__ . '/lib/snapshot.php';
require_once __DIR__ . '/lib/apply.php';
require_once __DIR__ . '/lib/ipv6run.php';

$args = array_slice($argv, 1);
try {
    exit(wf_main($args[0] ?? 'evaluate', $args));
} catch (Throwable $e) {
    wf_log('evaluation failed: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ')', LOG_ERR);
    /* the IPv6 step may not have run: a stop ends what is refused all the same, as does a failure that lasts. wf_main() no longer
     * has the lock, and another run can have it by now: its state file is then left alone */
    if (in_array($args[0] ?? 'evaluate', WF_EVALUATING_MODES, true)) {
        $lockFile = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');
        $locked = $lockFile !== false && flock($lockFile, LOCK_EX | LOCK_NB);
        $stopping = ($args[0] ?? '') === 'stop';
        wf6_end_outside(WF6_STATE, $stopping && wf_ipv6_selected(), $stopping, $locked, wf6_live_io());
    }
    exit(1);
}

/**
 * Whether an IPv6 gateway is selected, for a stop that could not evaluate: another evaluation can be the first one with IPv6, so
 * a missing state file alone does not tell that nothing is refused. True when the settings cannot be read.
 */
function wf_ipv6_selected(): bool
{
    try {
        return wf_model_list((new \OPNsense\WanFailover\WanFailover())->ipv6_gateways) !== [];
    } catch (Throwable) {
        return true;
    }
}

/**
 * @param list<string> $args
 */
function wf_main(string $mode, array $args): int
{
    if ($mode === '--plan-from') {
        $snap = json_decode((string)file_get_contents($args[1] ?? ''), true, 64, JSON_THROW_ON_ERROR);
        $snap += ['release' => null, 'failback_now' => false, 'failback_delay' => 0, 'holds' => [], 'holds_stale' => [],
                  'holds_dupes' => [], 'legacy_held' => []];
        /* a snapshot 1.4_3 or earlier wrote carries no monitor_disable */
        $snap['wans'] = array_map(fn (array $w): array => $w + ['monitor_disable' => false], $snap['wans']);
        /* nor does one without an IPv6 part, which an older file can be */
        $snap += ['ipv6' => ['mode' => WF6_OFF, 'gateways' => [], 'duplicates' => [], 'unresolved' => [], 'error' => null]];
        $snap['contract'] += ['ipv6' => []];
        $state = isset($args[2]) ? wf_state_load($args[2], (string)$snap['boot_id'])['state'] : wf_state_new((string)$snap['boot_id']);
        echo json_encode(wf_plan($snap, $state)['plan'], JSON_PRETTY_PRINT), "\n";
        return 0;
    }

    if ($mode === 'kill-states') {
        $r = wf_kill_states_run($args[1] ?? '', function (string $cmd): array {
            $lines = [];
            $rc = 0;
            exec($cmd . ' 2>/dev/null', $lines, $rc);
            return ['out' => implode("\n", $lines), 'rc' => $rc];
        });
        /* a hold logs the answer as its kill line too; a rejected target, which no hold sends, and a listing that failed
         * are logged here as well, so a kill run by hand leaves its failure in the log */
        if ($r['line'] === 'rejected target') {
            wf_log('kill-states: the target is not gateway@interface; nothing killed', LOG_WARNING);
        } elseif (str_starts_with($r['line'], 'listing failed')) {
            wf_log("kill-states {$args[1]}: {$r['line']}; nothing killed", LOG_WARNING);
        }
        echo $r['line'], "\n";
        return $r['rc'];
    }

    if ($mode === 'status') {
        $cron = (string)shell_exec('/usr/bin/crontab -l 2>/dev/null');
        echo str_contains($cron, 'configctl wanfailover evaluate') ? "wanfailover is running\n" : "wanfailover is not running\n";
        return 0;
    }
    if ($mode === 'holds') {
        $snap = wf_snapshot();
        $loaded = wf_state_load(WF_STATE, $snap['boot_id']);
        $s = $loaded['state'];
        /* held only where a record of this boot proves it; foreign counts the records pruned as not the plugin's */
        $owned = wf_reconcile($snap['holds'], $snap['force_down'], [], [], $snap['boot_id'])['owned'];
        $rows = [];
        foreach ($snap['wans'] as $n => $w) {
            $j = $s['judgements'][$n] ?? null;
            $rows[] = ['name' => $n, 'held' => in_array($n, $owned, true), 'simulated' => in_array($n, $s['dry_held'], true),
                       'force_down' => $w['force_down'], 'unjudgeable' => wf_unjudgeable($w),
                       'not_internet' => wf_not_internet($w['if']),
                       'status' => $w['status'], 'loss' => $w['loss'], 'judgement' => $j['value'] ?? null,
                       'since' => $j['since'] ?? null, 'failback_pending' => isset($s['pending_failbacks'][$n]),
                       'failback' => isset($s['pending_failbacks'][$n])
                           ? wf_failback_wait($s['pending_failbacks'][$n], $snap['now'], $snap['failback_delay']) : null];
        }
        $six = wf6_status_read($snap['ipv6'], $snap['enabled'], $snap['dry'], WF6_STATE, $snap['boot_id'], 'wf_pfctl_run');
        $snap['contract']['ipv6'] = array_merge($snap['contract']['ipv6'], $six['drift']);
        echo json_encode(['enabled' => $snap['enabled'], 'dry' => $snap['dry'], 'wans' => $rows,
                          'unresolved' => $snap['unresolved'],
                          'contract' => wf_contract_kept($snap['contract'], $s['contract_last'], $s['said'], $snap['now'])['contract'],
                          'tailscale' => ['default_gw' => $s['ts']['default_gw'], 'restarted_at' => $s['ts']['restarted_at']],
                          'state_corrupt' => $loaded['corrupt'], 'foreign' => count($s['foreign_pruned']),
                          'ipv6' => $six['ipv6']]), "\n";
        return 0;
    }
    if ($mode === 'deinstall') {
        return wf_deinstall();
    }
    /* the package is being removed: its own release ran or runs (deinstall), and the alarms its routing re-sync raises
     * queue evaluations that must not re-hold a WAN before pkg removes the files; the modes above read only, or are
     * the removal itself, or (kill-states) are called by an evaluation that holds the lock */
    if (wf_removing()) {
        wf_log("the package is being removed; {$mode} skipped");
        return 0;
    }
    $stopping = $mode === 'stop';
    $starting = $mode === 'start';
    if ($mode === 'start' || $mode === 'stop') {
        (new \OPNsense\Core\Backend())->configdRun('cron restart');
        $mode = $stopping ? 'release' : 'evaluate';
    }
    if ($mode === '--snapshot') {
        /* no default path: a fixed name in /tmp is one any local user can plant a link at */
        if (($args[1] ?? '') === '') {
            fwrite(STDERR, "usage: evaluate.php --snapshot FILE\n");
            return 1;
        }
        $snap = wf_snapshot();
        $snap['pf'] = wf_snapshot_pf(array_map(fn (array $w): string => $w['route_target'], $snap['wans']));
        file_put_contents($args[1], json_encode($snap, JSON_PRETTY_PRINT) . "\n");
        return 0;
    }
    if ($mode === '--dry') {
        $snap = wf_snapshot();
        $state = wf_state_load(WF_STATE, $snap['boot_id'])['state'];
        $snap['contract'] = wf_contract_kept($snap['contract'], $state['contract_last'], $state['said'], $snap['now'])['contract'];
        echo json_encode(['snapshot' => $snap, 'plan' => wf_plan($snap, $state)['plan']], JSON_PRETTY_PRINT), "\n";
        return 0;
    }

    wf_private_dir(WF_RUN_DIR);
    $lock = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');
    $locked = $lock !== false && flock($lock, LOCK_EX | LOCK_NB);
    /* a release (the page's button, or stop on disable) and fail back now wait for an evaluation in
     * flight instead of silently doing nothing; a routine evaluation just leaves it to the one running */
    $waits = $mode === 'release' || $mode === 'failback-now';
    for ($i = 0; !$locked && $lock !== false && $waits && $i < WF_RELEASE_WAIT_SECONDS; $i++) {
        sleep(1);
        $locked = flock($lock, LOCK_EX | LOCK_NB);
    }
    if (!$locked) {
        if ($stopping) {
            wf6_end_outside(WF6_STATE, wf_ipv6_selected(), true, false, wf6_live_io());
        }
        if ($waits) {
            wf_log("{$mode}: an evaluation kept the lock for " . WF_RELEASE_WAIT_SECONDS . ' s; nothing done', LOG_WARNING);
            return 1;
        }
        return 0;
    }
    if (wf_booting()) {
        return 0;
    }
    wf_trace_prune(WF_TRACE, time(), WF_TRACE_KEEP_DAYS);

    /* 1.3_1's held list still in the config: an upgrade whose migration has not run yet (or failed) is imported here,
     * before the snapshot, so a hold the plugin's state proves it took before the upgrade reads as this plugin's and
     * not as a foreign force_down; an entry it does not prove (a restored backup's) is dropped, its gateway left as it
     * is. With kern.boot_id unreadable the list waits, and the snapshot names its gateways (legacy_held) */
    $bootId = wf_boot_id();
    if ($bootId !== '' && wf_holds_legacy_csv() !== null) {
        wf_holds_import_legacy($bootId, wf_state_proof(wf_state_load(WF_STATE, '')));
    }
    $snap = wf_snapshot();
    /* the failback gate's record of a clean rule listing: only an evaluation, under its lock, keeps it */
    if ($snap['rules_record'] !== null) {
        try {
            wf_rules_record_save(WF_RULES_READ, $snap['rules_record']);
        } catch (\Throwable) {
            /* a record that cannot be written costs only the next evaluation's listing */
        }
    }
    $loaded = wf_state_load(WF_STATE, $snap['boot_id']);
    if ($loaded['corrupt']) {
        wf_log('state file unreadable (' . wf_state_problem($loaded) . '); starting from a fresh state', LOG_WARNING);
        $loaded['state']['boot_id'] = 'corrupt';
    }
    $state = $loaded['state'];
    /* a rule listing that could not be read keeps the failback drift as the last evaluation read it, said once, until
     * enough evaluations in a row over enough time could not read it (counted in said) */
    $kept = wf_contract_kept($snap['contract'], $state['contract_last'], $state['said'], $snap['now']);
    $snap['contract'] = $kept['contract'];
    $state['said'] = $kept['said'];
    $unread = wf_once($state['said'], 'rules_unread', $kept['line']);
    if ($unread !== null) {
        wf_log($unread);
    }
    $cl = wf_contract_log($snap['contract'], $state['contract_last']);
    if ($cl['line'] !== null) {
        wf_log($cl['line'], $cl['prio']);
    }
    $state['contract_last'] = $cl['last'];
    $wanTargets = array_map(fn (array $w): string => $w['route_target'], $snap['wans']);

    /* the saved setting, which decides whether a minute job exists; a stop plans as if it were off */
    $enabled = $snap['enabled'];
    if ($stopping) {
        $snap['enabled'] = false;
    } elseif ($mode === 'release') {
        $snap['release'] = 'requested';
    } elseif ($mode === 'failback-now') {
        $snap['failback_now'] = true;
    }
    if (!$snap['enabled']) {
        $snap['tailscale_restart'] = false;
    }
    /* dry run never keeps a real hold: one it finds (dry was just turned on) is released for real first */
    $dry = $snap['dry'] && $snap['enabled'] && $snap['release'] === null;
    if ($dry && wf_dry_must_release($snap, $state)) {
        $snap['release'] = 'dry';
        $dry = false;
    }

    $r = $dry ? wf_plan(wf_dry_view($snap, $state['dry_held']), $state) : wf_plan($snap, wf_dry_exit($state, $snap));
    $plan = $r['plan'];
    $state = $r['state'];
    foreach (array_merge($plan['log'], $plan['alerts']) as $line) {
        wf_log(($dry ? '[dry] ' : '') . $line);
    }

    $failed = false;
    if ($dry) {
        foreach ($plan['failback'] as $n => $fb) {
            wf_log(wf_failback_dry($n, wf_snapshot_pf($wanTargets), $wanTargets, $fb['top']));
            unset($state['pending_failbacks'][$n]);
        }
        $d = wf_tailscale_decide(array_merge($state['ts'], ['expected_default' => $plan['expected_default'] ?? $state['ts']['expected_default']]),
            wf_live_default(), $snap['now'], WF_TS_STABLE_SECONDS, WF_TS_COOLDOWN_SECONDS);
        $state['ts'] = $d['ts'];
        if ($d['restart']) {
            wf_log('[dry] would restart tailscaled: default now ' . $d['ts']['default_gw']);
        }
        wf_state_save(WF_STATE, wf_dry_after($state, $plan));
        $held = $plan['held_after'];
    } else {
        $applied = wf_apply($plan, $state, $snap, wf_live_io(WF_STATE, $wanTargets));
        $state = $applied['state'];
        /* the config change did not land: the line says what tries it again, by what was asked for and whether a
         * minute job exists, and the exit status says so to configd, whoever asked. Under the removal's marker, which
         * appeared after this evaluation passed its gate, nothing is to be tried again and nothing failed: the removal
         * releases every hold itself, so the evaluation ends as one the marker skipped */
        if ($applied['problem'] !== null) {
            $removing = wf_removing();
            $failed = !$removing;
            wf_log(wf_problem_line($applied['problem'], $stopping ? 'stop' : $mode, $enabled, $removing), $applied['prio']);
        }
        $held = $plan[$applied['problem'] === null ? 'held_after' : 'held_now'];
    }

    /* an event or a trace that fails is an error of this evaluation, but the IPv6 step runs first */
    $unwritten = null;
    try {
        if ($plan['hold'] !== [] || $plan['release'] !== [] || $plan['alerts'] !== [] || $cl['line'] !== null) {
            wf_event(WF_EVENT, ['time' => date('c'), 'dry' => $snap['dry'], 'hold' => $plan['hold'], 'release' => $plan['release'],
                                'alerts' => array_merge($plan['alerts'], $cl['line'] !== null ? [$cl['line']] : [])]);
        }
        if ($snap['enabled'] && $snap['now'] - (int)($state['installed_at'] ?? $snap['now']) < WF_TRACE_DAYS * 86400) {
            $record = ['snap' => $snap, 'plan' => $plan, 'judgements' => $state['judgements']];
            if ($plan['acting']) {
                $pf = wf_snapshot_pf($wanTargets);
                $record['pf'] = ['raw_states' => $pf['raw_states'], 'raw_rules' => $pf['raw_rules'], 'default' => $pf['default']];
            }
            wf_trace(WF_TRACE, $record);
        }
    } catch (Throwable $e) {
        $unwritten = $e;
    }

    /* IPv6 comes last. The IPv4 part's state, event and trace are written by now, so an error here, or a process that is killed
     * here, takes nothing of it away. The trace also shows pf as the IPv4 part left it. */
    $six = ['refuse' => [], 'allow' => []];
    try {
        $six = wf6_evaluate([
            'now' => $snap['now'], 'boot_id' => $snap['boot_id'],
            'enabled' => $snap['enabled'], 'rules_enabled' => $enabled, 'dry' => $snap['dry'],
            'release' => $snap['release'] === 'requested',
            /* from here on wf_plan() judges no WAN, so its judgements tell nothing about IPv4 any more */
            'ipv4_broken' => $state['contract_judging_since'] !== null
                && $snap['now'] - $state['contract_judging_since'] >= WF_UNKNOWN_MAX_SECONDS,
            'ipv6' => $snap['ipv6'], 'drift' => $snap['contract']['ipv6'],
            'ipv4' => wf6_ipv4_view($snap['wans'], $state['judgements'], $held, $plan['held_now']),
        ], WF6_STATE, wf_removing(), wf6_live_io(), $starting);
    } catch (Throwable $e) {
        wf_log('IPv6: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . '); no IPv6 is refused until the '
            . 'next evaluation', LOG_ERR);
        wf6_end_failed(WF6_STATE, $snap['now'], wf6_live_io());
    }

    if ($six['refuse'] !== [] || $six['allow'] !== []) {
        try {
            wf_event(WF_EVENT, ['time' => date('c'), 'dry' => $snap['dry'], 'ipv6_refuse' => $six['refuse'],
                                'ipv6_allow' => $six['allow']]);
        } catch (Throwable $e) {
            wf_log('IPv6: the event for Monit was not written: ' . $e->getMessage(), LOG_WARNING);
        }
    }
    if ($unwritten !== null) {
        throw $unwritten;
    }
    return $failed ? 1 : 0;
}

/**
 * The package removal's release, run by +PRE_DEINSTALL.pre on a real removal only, after it writes the removal's
 * marker, which stops every other evaluation and its writes. It waits for an evaluation in flight, then goes on
 * regardless: one already writing holds Config::lock(), and this write builds its models after taking it. The release
 * is tried until it lands (wf_deinstall_run()); the wait and the tries share WF_DEINSTALL_WAIT_SECONDS from the start
 * of this mode. It always returns 0, so pkg delete completes; every failure is logged.
 *
 * What is refused for IPv6 ends first, as the release can take minutes, and again once the wait is over, as an evaluation in
 * flight can have filled a table meanwhile. The rules go with the filter reload that +POST_DEINSTALL.post asks for.
 */
function wf_deinstall(): int
{
    $startedAt = time();
    wf6_empty_all(wf6_live_io());
    try {
        wf_private_dir(WF_RUN_DIR);
        $lock = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');
        $locked = $lock !== false && flock($lock, LOCK_EX | LOCK_NB);
        while (!$locked && $lock !== false && time() - $startedAt < WF_DEINSTALL_WAIT_SECONDS) {
            sleep(1);
            $locked = flock($lock, LOCK_EX | LOCK_NB);
        }
        wf6_empty_all(wf6_live_io());
        if ($lock === false) {
            wf_log('deinstall: the evaluate lock could not be opened; releasing anyway', LOG_WARNING);
        } elseif (!$locked) {
            wf_log('deinstall: an evaluation kept the lock for ' . WF_DEINSTALL_WAIT_SECONDS . ' s; releasing anyway', LOG_WARNING);
        }
        $read = function (): array {
            $snap = wf_snapshot();
            return ['snap' => $snap, 'loaded' => wf_state_load(WF_STATE, $snap['boot_id'])];
        };
        $ioFor = fn (array $snap): array => wf_deinstall_io(wf_live_io(WF_STATE,
            array_map(fn (array $w): string => $w['route_target'], $snap['wans'])), 'wf_core_shell', wf_contract_routes_fallback($snap['contract']['removal']));
        wf_deinstall_run($startedAt, $read, $ioFor, 'time', function (int $s): void {
            sleep($s);
        }, 'wf_log');
    } catch (Throwable $e) {
        wf_log('deinstall: failed: ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine()
            . '); any gateway the plugin held stays forced down: untick its Force down under System: Gateways: Configuration',
            LOG_ERR);
    }
    return 0;
}
