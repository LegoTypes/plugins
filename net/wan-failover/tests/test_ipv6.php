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
 * When IPv6 on a gateway goes out and comes back, and what pf's tables should hold for it.
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/constants.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/judge.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/holds.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/ipv6.php';

/**
 * A gateway's row as wf_snapshot() has it, with its interface: monitored, settled and loss-free.
 *
 * @param array<string, string|int|float|bool|null> $over
 * @return array{interface: string, rank: int, disabled: bool, monitor_disable: bool, force_down: bool, status: string,
 *               present: bool, tilde: bool, carrier: bool, has_ipv4: bool, loss: ?float, sock_age: ?int, losslow: float,
 *               losshigh: float, time_period: int, interval: int, loss_interval: int}
 */
function wf_t_6row(string $interface, array $over = []): array
{
    return array_merge([
        'interface' => $interface, 'rank' => 0, 'disabled' => false, 'monitor_disable' => false, 'force_down' => false,
        'status' => 'none', 'present' => true, 'tilde' => false, 'carrier' => true, 'has_ipv4' => true, 'loss' => 0.0,
        'sock_age' => 300, 'losslow' => 10.0, 'losshigh' => 20.0, 'time_period' => 60, 'interval' => 1, 'loss_interval' => 4,
        'interface_on' => true,
    ], $over);
}

/**
 * An IPv4 WAN as wf6_ipv4_view() gives it, last settled at 1000.
 *
 * @param array<string, string|float|bool|null> $over
 * @return array{interface: string, reading: string, judgement: array{value: ?string, since: int, last_settled_at: ?int,
 *               last_settled_loss: ?float, unknown_since: ?int, recovering: bool}, held: bool, manual_down: bool,
 *               disabled: bool, core_down: bool, raw_loss: ?float, losslow: float}
 */
function wf_t_6wan(string $interface, string $reading, ?string $judged, array $over = []): array
{
    $j = wf_judgement_new(0);
    $j['value'] = $judged;
    $j['last_settled_at'] = 1000;
    return array_merge([
        'interface' => $interface, 'reading' => $reading, 'judgement' => $j, 'held' => false, 'manual_down' => false,
        'disabled' => false, 'core_down' => false, 'raw_loss' => 0.0, 'losslow' => 10.0,
    ], $over);
}

wf_register_suite('ipv6', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $now = 1010;
    $dead = WF_DEAD_MIN_SECONDS;
    $fresh = WF_FRESH_SECONDS;
    $in = ['out' => false, 'state' => 'in_service', 'via' => null];
    $out = ['out' => true, 'state' => 'out', 'via' => null];
    $noIpv4 = ['out' => false, 'state' => 'no_ipv4', 'via' => null];
    $sameLink = ['out' => false, 'state' => 'same_link', 'via' => null];
    $excluded = ['out' => false, 'state' => 'excluded', 'via' => null];

    /* the reading */
    $tunnel = wf_t_6row('opt2', ['has_ipv4' => false]);
    wf_check($t, 'a tunnel interface without an IPv4 address reads by its monitor',
        wf6_reading($tunnel, $dead) === WF_CLEAN && wf_reading($tunnel + ['manual_down' => false], $dead) === WF_UNAVAILABLE);
    wf_check($t, 'the other conditions stay: the gateway\'s own thresholds, no data, no link, disabled, marked down by hand',
        wf6_reading(wf_t_6row('wan', ['loss' => 15.0]), $dead) === WF_BAD
        && wf6_reading(wf_t_6row('wan', ['loss' => 15.0, 'losslow' => 30.0]), $dead) === WF_MARGINAL
        && wf6_reading(wf_t_6row('wan', ['loss' => null, 'tilde' => true]), $dead) === WF_UNKNOWN
        && wf6_reading(wf_t_6row('wan', ['carrier' => false]), $dead) === WF_UNAVAILABLE
        && wf6_reading(wf_t_6row('wan', ['disabled' => true]), $dead) === WF_UNAVAILABLE
        && wf6_reading(wf_t_6row('wan', ['force_down' => true]), $dead) === WF_UNAVAILABLE);

    /* the decision, in the order of its cases; $g has its own interface, $same shares WAN_A's */
    $g = wf_t_6row('opt2');
    $same = wf_t_6row('wan');
    $clean = ['WAN_A' => wf_t_6wan('wan', WF_CLEAN, WF_CLEAN), 'WAN_B' => wf_t_6wan('opt1', WF_CLEAN, WF_CLEAN)];
    $failed = ['WAN_A' => wf_t_6wan('wan', WF_BAD, WF_BAD, ['raw_loss' => 40.0]),
               'WAN_B' => wf_t_6wan('opt1', WF_UNAVAILABLE, WF_BAD, ['raw_loss' => 100.0])];
    $restarted = ['WAN_A' => wf_t_6wan('wan', WF_UNKNOWN, WF_CLEAN, ['raw_loss' => null]),
                  'WAN_B' => wf_t_6wan('opt1', WF_UNKNOWN, WF_CLEAN, ['raw_loss' => null])];

    foreach (['disabled', 'monitor_disable', 'force_down'] as $flag) {
        $off = wf_t_6row('opt2', [$flag => true]);
        wf_check($t, "a gateway with {$flag} is excluded, whether it was out or not",
            wf6_decide($off, WF_BAD, false, false, false, $clean, $now, $fresh) === $excluded
            && wf6_decide($off, WF_BAD, true, false, false, $clean, $now, $fresh) === $excluded);
    }
    wf_check($t, 'an excluded gateway is never out, whether it was out or not, also when it reads clean',
        wf6_decide($g, WF_BAD, false, true, false, $clean, $now, $fresh) === $excluded
        && wf6_decide($g, WF_BAD, true, true, false, $clean, $now, $fresh) === $excluded
        && wf6_decide($g, WF_CLEAN, true, true, false, $clean, $now, $fresh) === $excluded);

    wf_check($t, 'was out and reads clean: back, also when every IPv4 WAN has failed',
        wf6_decide($g, WF_CLEAN, true, false, false, $clean, $now, $fresh) === $in
        && wf6_decide($g, WF_CLEAN, true, false, false, $failed, $now, $fresh) === $in);
    wf_check($t, 'was out and every IPv4 WAN has positively failed: back, as there is no IPv4',
        wf6_decide($g, WF_BAD, true, false, false, $failed, $now, $fresh) === $noIpv4);
    wf_check($t, 'was out and no IPv4 WAN is selected: back, as there is no IPv4',
        wf6_decide($g, WF_BAD, true, false, false, [], $now, $fresh) === $noIpv4);
    wf_check($t, 'was out and one IPv4 WAN has not failed: still out',
        wf6_decide($g, WF_BAD, true, false, false, ['WAN_B' => $restarted['WAN_B']] + $failed, $now, $fresh) === $out);
    foreach ([WF_BAD, WF_UNAVAILABLE, WF_MARGINAL, WF_UNKNOWN] as $reading) {
        wf_check($t, "was out and reads {$reading}: still out, as only a clean window brings it back",
            wf6_decide($g, $reading, true, false, false, $clean, $now, $fresh) === $out);
    }
    wf_check($t, 'a lost IPv4 packet on the same link does not bring IPv6 back',
        wf6_decide($same, WF_BAD, true, false, false,
            ['WAN_A' => wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 1.7])] + $clean, $now, $fresh) === $out);
    wf_check($t, 'an IPv4 monitor that has just restarted does not bring IPv6 back',
        wf6_decide($g, WF_BAD, true, false, false, $restarted, $now, $fresh) === $out);

    foreach ([WF_CLEAN, WF_MARGINAL, WF_UNKNOWN] as $reading) {
        wf_check($t, "in service and reads {$reading}: stays, with and without IPv4",
            wf6_decide($g, $reading, false, false, false, $clean, $now, $fresh) === $in
            && wf6_decide($g, $reading, false, false, false, $failed, $now, $fresh) === $in);
    }
    /* an hour without data, judged each minute as the evaluation does */
    $silent = wf_t_6row('opt2', ['loss' => null, 'tilde' => true]);
    $j = wf_judgement_new($now);
    for ($at = $now; $at <= $now + 3600; $at += 60) {
        $j = wf_judge($j, wf6_reading($silent, $dead), wf_settled($silent), $silent['loss'], $at, WF_UNKNOWN_MAX_SECONDS);
    }
    wf_check($t, 'no monitor data never starts a refusal, however long',
        $j['value'] === WF_BAD && wf6_decide($silent, wf6_reading($silent, $dead), false, false, false, $clean, $now, $fresh) === $in);

    wf_check($t, 'lossy without an IPv4 WAN that works, or with none selected: stays, as there is no IPv4',
        wf6_decide($g, WF_BAD, false, false, false, $failed, $now, $fresh) === $noIpv4
        && wf6_decide($g, WF_BAD, false, false, false, [], $now, $fresh) === $noIpv4);
    wf_check($t, 'an IPv4 WAN without a loss figure, one that settled too long ago and a held one start no refusal',
        wf6_decide($g, WF_BAD, false, false, false, $restarted, $now, $fresh) === $noIpv4
        && wf6_decide($g, WF_BAD, false, false, false, $clean, 1000 + $fresh, $fresh)['out']
        && wf6_decide($g, WF_BAD, false, false, false, $clean, 1001 + $fresh, $fresh) === $noIpv4
        && wf6_decide($g, WF_BAD, false, false, false, ['WAN_A' => wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['held' => true])],
            $now, $fresh) === $noIpv4);

    $lossy = ['WAN_A' => wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 15.0, 'losslow' => 30.0])] + $clean;
    wf_check($t, 'the same link at 15 % with a higher IPv4 threshold: IPv6 stays',
        wf6_decide($same, WF_BAD, false, false, false, $lossy, $now, $fresh) === $sameLink);
    wf_check($t, 'the same loss on a link that IPv6 does not use: IPv6 goes out',
        wf6_decide($g, WF_BAD, false, false, false, $lossy, $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_A']);
    $heldA = ['WAN_A' => wf_t_6wan('wan', WF_BAD, WF_BAD, ['raw_loss' => 15.0, 'held' => true])] + $clean;
    wf_check($t, 'the same link with its IPv4 held: IPv6 goes out',
        wf6_decide($same, WF_BAD, false, false, false, $heldA, $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_B']);
    wf_check($t, 'the same link with its IPv4 clean: IPv6 goes out',
        wf6_decide($same, WF_BAD, false, false, false, $clean, $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_A']);

    $deadRow = wf_t_6row('opt2', ['loss' => 100.0, 'status' => 'down']);
    wf_check($t, 'a dead gateway (100 % loss) goes out, not only a lossy one',
        wf6_reading($deadRow, $dead) === WF_UNAVAILABLE
        && wf6_decide($deadRow, WF_UNAVAILABLE, false, false, false, $clean, $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_A']);
    wf_check($t, 'one WAN and a tunnel over it',
        wf6_decide($g, WF_BAD, false, false, false, ['WAN_A' => $clean['WAN_A']], $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_A']);
    wf_check($t, 'the first IPv4 WAN in the given order that works backs the start',
        wf6_decide($g, WF_BAD, false, false, false, ['WAN_B' => $clean['WAN_B'], 'WAN_A' => $clean['WAN_A']], $now, $fresh)['via'] === 'WAN_B'
        && wf6_decide($g, WF_BAD, false, false, false, ['WAN_A' => $failed['WAN_A'], 'WAN_B' => $clean['WAN_B']], $now, $fresh)['via'] === 'WAN_B');

    /* after a return for want of IPv4 */
    $marginalA = ['WAN_A' => wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 8.0])];
    wf_check($t, 'after a return for want of IPv4 a marginal WAN backs no start, and a clean one does, also behind a marginal one',
        wf6_decide($g, WF_BAD, false, false, true, $marginalA, $now, $fresh) === $noIpv4
        && wf6_decide($g, WF_UNAVAILABLE, false, false, true, $marginalA, $now, $fresh) === $noIpv4
        && wf6_decide($g, WF_BAD, false, false, true, $marginalA + $clean, $now, $fresh)
            === ['out' => true, 'state' => 'out', 'via' => 'WAN_B']);
    wf_check($t, 'a WAN that reads clean but is held still backs no start after such a return',
        wf6_decide($g, WF_BAD, false, false, true, ['WAN_A' => array_merge($clean['WAN_A'], ['held' => true])], $now, $fresh) === $noIpv4);
    /* One run a minute, with one WAN and a tunnel over it, each at the loss given for the run. The flag is carried as the
     * caller does: set when a gateway that was out gets no_ipv4, gone when it goes out or reads clean. */
    $runs = function (array $tunnelLoss, array $wanLoss) use ($fresh, $dead): array {
        $states = [];
        $wasOut = false;
        $returned = false;
        $judgements = ['WAN_A' => wf_judgement_new(1000)];
        foreach ($wanLoss as $i => $loss) {
            $at = 1000 + 60 * $i;
            $wan = wf_t_6row('wan', ['loss' => $loss]);
            $judgements['WAN_A'] = wf_judge($judgements['WAN_A'], wf_reading($wan + ['manual_down' => false], $dead),
                wf_settled($wan), $loss, $at, WF_UNKNOWN_MAX_SECONDS);
            $tunnel = wf_t_6row('opt2', ['has_ipv4' => false, 'loss' => $tunnelLoss[$i]]);
            $reading = wf6_reading($tunnel, $dead);
            $d = wf6_decide($tunnel, $reading, $wasOut, false, $returned, wf6_ipv4_view(['WAN_A' => $wan], $judgements, [], []),
                $at, $fresh);
            if ($d['out'] || $reading === WF_CLEAN) {
                $returned = false;
            } elseif ($wasOut && $d['state'] === 'no_ipv4') {
                $returned = true;
            }
            $wasOut = $d['out'];
            $states[] = $d['state'];
        }
        return $states;
    };
    $got = $runs(array_fill(0, 7, 15.0), [0.0, 8.0, 12.0, 9.0, 11.0, 8.0, 0.0]);
    wf_check($t, 'IPv4 near its threshold does not send IPv6 out and back: ' . implode(' ', $got),
        $got === ['out', 'out', 'no_ipv4', 'no_ipv4', 'no_ipv4', 'no_ipv4', 'out']);
    $got = $runs([15.0, 15.0], [8.0, 8.0]);
    wf_check($t, 'a first start with a marginal WAN still goes out: ' . implode(' ', $got), $got === ['out', 'out']);
    $got = $runs([15.0, 15.0, 5.0, 15.0, 0.0, 15.0], [0.0, 12.0, 8.0, 8.0, 8.0, 8.0]);
    wf_check($t, 'a clean window of its own lets a marginal WAN back a start again, and a marginal one does not: ' . implode(' ', $got),
        $got === ['out', 'no_ipv4', 'in_service', 'no_ipv4', 'in_service', 'out']);

    /* whether IPv4 is better off */
    $marginal = wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 5.0]);
    wf_check($t, 'IPv4 is better off when no IPv4 WAN is on the interface',
        wf6_ipv4_better(['WAN_A' => $marginal], 'opt2') && wf6_ipv4_better([], 'wan'));
    foreach (['held', 'disabled', 'manual_down', 'core_down'] as $flag) {
        wf_check($t, "IPv4 is better off when the WAN on the interface is {$flag}",
            wf6_ipv4_better(['WAN_A' => array_merge($marginal, [$flag => true])], 'wan'));
    }
    wf_check($t, 'IPv4 is better off when the WAN on the interface reads clean, and not with any other reading',
        wf6_ipv4_better(['WAN_A' => $clean['WAN_A']], 'wan') && !wf6_ipv4_better(['WAN_A' => $marginal], 'wan')
        && !wf6_ipv4_better(['WAN_A' => $failed['WAN_A']], 'wan') && !wf6_ipv4_better(['WAN_A' => $restarted['WAN_A']], 'wan'));
    wf_check($t, 'with two IPv4 WANs on the interface, each has to be out of use or clean',
        !wf6_ipv4_better(['WAN_A' => $clean['WAN_A'], 'WAN_B' => $marginal], 'wan')
        && wf6_ipv4_better(['WAN_A' => $clean['WAN_A'], 'WAN_B' => array_merge($marginal, ['held' => true])], 'wan'));

    /* the IPv4 WANs after the evaluation's holds */
    $judged = wf_judge(wf_judgement_new(900), WF_MARGINAL, true, 5.0, 1000, WF_UNKNOWN_MAX_SECONDS);
    $view = wf6_ipv4_view(['WAN_B' => wf_t_6row('opt1', ['rank' => 2]),
        'WAN_A' => wf_t_6row('wan', ['rank' => 1, 'loss' => 5.0, 'losslow' => 30.0])], ['WAN_A' => $judged], ['WAN_B'], []);
    wf_check($t, 'wf6_ipv4_view has the WANs in core\'s rank order, each with exactly these fields', $view === [
        'WAN_A' => ['interface' => 'wan', 'reading' => WF_MARGINAL, 'judgement' => $judged, 'held' => false, 'manual_down' => false,
                    'disabled' => false, 'core_down' => false, 'raw_loss' => 5.0, 'losslow' => 30.0],
        'WAN_B' => ['interface' => 'opt1', 'reading' => WF_CLEAN, 'judgement' => wf_judgement_new(0), 'held' => true,
                    'manual_down' => false, 'disabled' => false, 'core_down' => false, 'raw_loss' => 0.0, 'losslow' => 10.0]]);
    wf_check($t, 'wf6_ipv4_view takes the judgement from the state, and a new one for a WAN without one',
        $view['WAN_A']['judgement'] === $judged && $view['WAN_B']['judgement']['value'] === null
        && $view['WAN_B']['judgement']['last_settled_at'] === null);
    $forced = ['WAN_A' => wf_t_6row('wan', ['force_down' => true, 'status' => 'force_down'])];
    $by = [];
    $lists = ['neither' => [[], []], 'after' => [['WAN_A'], []], 'before' => [[], ['WAN_A']], 'both' => [['WAN_A'], ['WAN_A']]];
    foreach ($lists as $list => [$a, $b]) {
        $w = wf6_ipv4_view($forced, [], $a, $b)['WAN_A'];
        $by[$list] = [$w['held'], $w['manual_down'], $w['reading']];
    }
    wf_check($t, 'wf6_ipv4_view takes held from the list, and manual_down as force_down while in neither list', $by === [
        'neither' => [false, true, WF_UNAVAILABLE], 'after' => [true, false, WF_CLEAN],
        'before' => [false, false, WF_CLEAN], 'both' => [true, false, WF_CLEAN]]);
    $down = fn (array $over): bool => wf6_ipv4_view(['WAN_A' => wf_t_6row('wan', $over)], [], [], [])['WAN_A']['core_down'];
    wf_check($t, 'wf6_ipv4_view takes core_down as status down and settled',
        $down(['status' => 'down']) && !$down(['status' => 'down', 'sock_age' => 59]) && !$down(['status' => 'down', 'loss' => null])
        && !$down(['status' => 'loss']));
    $w = wf6_ipv4_view(['WAN_A' => wf_t_6row('wan', ['has_ipv4' => false]), 'WAN_B' => wf_t_6row('opt1', ['disabled' => true])], [], [], []);
    wf_check($t, 'wf6_ipv4_view keeps the IPv4 address condition, and takes disabled from the row',
        $w['WAN_A']['reading'] === WF_UNAVAILABLE && !$w['WAN_A']['disabled'] && $w['WAN_B']['disabled']);
    $w = wf6_ipv4_view(['7' => wf_t_6row('wan', ['force_down' => true])], [], ['7'], []);
    wf_check($t, 'a gateway whose name is a number, which PHP makes an integer key, is found in the lists and named as text',
        $w[7]['held'] && !$w[7]['manual_down']
        && wf6_decide($g, WF_BAD, false, false, false, ['7' => $clean['WAN_A']], $now, $fresh)['via'] === '7');

    $released = wf6_ipv4_view([
        'WAN_A' => wf_t_6row('wan', ['rank' => 1, 'force_down' => true, 'status' => 'force_down']),
        'WAN_B' => wf_t_6row('opt1', ['rank' => 2, 'loss' => 40.0]),
    ], ['WAN_A' => wf_judge(wf_judgement_new(900), WF_CLEAN, true, 0.0, $now, WF_UNKNOWN_MAX_SECONDS),
        'WAN_B' => wf_judge(wf_judgement_new(900), WF_BAD, true, 40.0, $now, WF_UNKNOWN_MAX_SECONDS)], [], ['WAN_A']);
    wf_check($t, 'a WAN released in this run is no WAN marked down by hand',
        wf6_decide($same, WF_BAD, true, false, false, $released, $now, $fresh) === $out);

    /* the tables: for each mode, dry run and out, what is filled with no reset time, a past one and one to come.
     * b: block, r: reset, l: log */
    $fills = [
        [WF6_OFF,   false, false, '',   '',   ''],
        [WF6_OFF,   false, true,  '',   '',   ''],
        [WF6_OFF,   true,  false, '',   '',   ''],
        [WF6_OFF,   true,  true,  '',   '',   ''],
        [WF6_LOG,   false, false, '',   '',   ''],
        [WF6_LOG,   false, true,  'l',  'l',  'l'],
        [WF6_LOG,   true,  false, '',   '',   ''],
        [WF6_LOG,   true,  true,  'l',  'l',  'l'],
        [WF6_BLOCK, false, false, '',   '',   'r'],
        [WF6_BLOCK, false, true,  'br', 'br', 'br'],
        [WF6_BLOCK, true,  false, '',   '',   ''],
        [WF6_BLOCK, true,  true,  '',   '',   ''],
    ];
    foreach ($fills as [$mode, $dry, $isOut, $none, $past, $future]) {
        $times = ['no reset time' => [null, $none], 'a past one' => [$now - 1, $past], 'one to come' => [$now + 1, $future]];
        foreach ($times as $label => [$until, $want]) {
            wf_check($t, sprintf('tables: mode %s, dry run %s, %s, %s: %s', $mode, $dry ? 'on' : 'off', $isOut ? 'out' : 'in service',
                $label, $want === '' ? 'none' : $want), wf6_fill($mode, $dry, $isOut, $until, $now) === [
                    'block' => str_contains($want, 'b'), 'reset' => str_contains($want, 'r'), 'log' => str_contains($want, 'l')]);
        }
    }
    wf_check($t, 'tables: the reset table empties at its reset time, not a second later',
        !wf6_fill(WF6_BLOCK, false, false, $now, $now)['reset']);
    return wf_tally_report('ipv6', $t);
});
