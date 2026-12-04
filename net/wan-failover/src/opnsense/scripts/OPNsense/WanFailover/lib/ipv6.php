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
 * When IPv6 on a gateway is refused and when it comes back. Pure.
 *
 * IPv6 cannot move to another WAN, so a lossy IPv6 gateway goes out and devices use IPv4 instead. It goes out only while
 * an IPv4 WAN works and is better off. It comes back on a full clean window, or when no IPv4 is left.
 *
 * The readings and judgements are those of the IPv4 WANs (judge.php), and so is what counts as a working or a failed
 * IPv4 WAN (holds.php). Nothing here changes an IPv4 hold.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/judge.php';
require_once __DIR__ . '/holds.php';

/**
 * The gateway's reading: wf_reading() without its IPv4 address condition, as a tunnel's interface has no IPv4 address.
 * The plugin never marks an IPv6 gateway as down, so force_down is always somebody else's.
 *
 * @param array{disabled: bool, force_down: bool, present: bool, carrier: bool, loss: ?float, sock_age: ?int, losslow: float,
 *              losshigh: float, time_period: int, interval: int, loss_interval: int} $g a row as wf_snapshot()'s wans,
 *     with interface
 */
function wf6_reading(array $g, int $deadMinSeconds): string
{
    return wf_reading(['has_ipv4' => true, 'manual_down' => $g['force_down']] + $g, $deadMinSeconds);
}

/**
 * The IPv4 WANs as the IPv6 decision needs them, after this evaluation's holds, in core's rank order. A WAN that the
 * plugin held before or holds now is not marked down by hand: the snapshot was read before the apply, so a WAN released
 * in this run still has force_down in it.
 *
 * @param array<string, array{interface: string, rank: int, disabled: bool, force_down: bool, status: string, present: bool,
 *                            carrier: bool, has_ipv4: bool, loss: ?float, sock_age: ?int, losslow: float, losshigh: float,
 *                            time_period: int, interval: int, loss_interval: int}> $wans wf_snapshot()'s wans, each with
 *     interface
 * @param array<string, array{value: ?string, since: int, last_settled_at: ?int, last_settled_loss: ?float,
 *                            unknown_since: ?int, recovering: bool}> $judgements the state's, after wf_plan()
 * @param list<string> $held the gateways held after the evaluation (simulated ones in dry run)
 * @param list<string> $heldBefore the plan's held_now
 * @return array<string, array{interface: string, reading: string,
 *                             judgement: array{value: ?string, since: int, last_settled_at: ?int, last_settled_loss: ?float,
 *                                              unknown_since: ?int, recovering: bool},
 *                             held: bool, manual_down: bool, disabled: bool, core_down: bool, raw_loss: ?float, losslow: float}>
 */
function wf6_ipv4_view(array $wans, array $judgements, array $held, array $heldBefore): array
{
    uasort($wans, fn (array $a, array $b): int => $a['rank'] <=> $b['rank']);
    /* looked up as keys: PHP makes an integer key of a gateway name that is a number */
    $heldNow = array_fill_keys($held, true);
    $ours = $heldNow + array_fill_keys($heldBefore, true);
    $view = [];
    foreach ($wans as $name => $w) {
        $manual = $w['force_down'] && !isset($ours[$name]);
        $view[$name] = [
            'interface' => $w['interface'],
            'reading' => wf_reading(['manual_down' => $manual] + $w, WF_DEAD_MIN_SECONDS),
            /* a new judgement has no value, so its time decides nothing */
            'judgement' => $judgements[$name] ?? wf_judgement_new(0),
            'held' => isset($heldNow[$name]),
            'manual_down' => $manual,
            'disabled' => $w['disabled'],
            'core_down' => $w['status'] === 'down' && wf_settled($w),
            'raw_loss' => $w['loss'],
            'losslow' => $w['losslow'],
        ];
    }
    return $view;
}

/**
 * Whether IPv4 is better off than IPv6 on $interface: no IPv4 WAN is on it, or each one there is held, disabled, marked
 * down by hand, down to core, or reads clean. Otherwise devices would go on over IPv4 on the same lossy link.
 *
 * @param array<string, array{interface: string, reading: string, held: bool, manual_down: bool, disabled: bool,
 *                            core_down: bool}> $ipv4 as wf6_ipv4_view()
 */
function wf6_ipv4_better(array $ipv4, string $interface): bool
{
    foreach ($ipv4 as $w) {
        if ($w['interface'] === $interface && !$w['held'] && !$w['disabled'] && !$w['manual_down'] && !$w['core_down']
            && $w['reading'] !== WF_CLEAN) {
            return false;
        }
    }
    return true;
}

/**
 * Whether IPv6 on a gateway is out after this evaluation, and why. wf6_ipv4_better() counts for going out only: a WAN
 * reads marginal with every lost packet, and IPv6 would come back and go out again each time.
 *
 * @param array{interface: string, disabled: bool, monitor_disable: bool, force_down: bool} $g
 * @param string $reading wf6_reading()'s
 * @param bool $wasOut whether it was out after the last evaluation
 * @param bool $excluded released by the user, and not back under its threshold since
 * @param bool $returned its last refusal ended with no_ipv4, and since then it has neither gone out nor read clean
 * @param array<string, array{interface: string, reading: string, judgement: array{value: ?string, last_settled_at: ?int},
 *                            held: bool, manual_down: bool, disabled: bool, core_down: bool, raw_loss: ?float,
 *                            losslow: float}> $ipv4 as wf6_ipv4_view()
 * @return array{out: bool, state: 'in_service'|'out'|'no_ipv4'|'same_link'|'excluded', via: ?string}
 *     via: the IPv4 WAN that backs a start, else null
 */
function wf6_decide(array $g, string $reading, bool $wasOut, bool $excluded, bool $returned, array $ipv4, int $now,
    int $freshSeconds): array
{
    $in = fn (string $state): array => ['out' => false, 'state' => $state, 'via' => null];
    if (wf_unjudgeable($g) !== null || $g['force_down'] || $excluded) {
        return $in('excluded');
    }
    if ($wasOut) {
        if ($reading === WF_CLEAN) {
            return $in('in_service');
        }
        /* a WAN whose monitor has just restarted has not failed; otherwise each hold would bring IPv6 back until the
         * monitors have data again */
        if (count(array_filter($ipv4, 'wf_positively_failed')) === count($ipv4)) {
            return $in('no_ipv4');
        }
        return ['out' => true, 'state' => 'out', 'via' => null];
    }
    /* a monitor without data never starts anything */
    if ($reading !== WF_BAD && $reading !== WF_UNAVAILABLE) {
        return $in('in_service');
    }
    /* After a return for want of IPv4 only a clean WAN will do. One near its threshold would send IPv6 out and back again
     * and again, and end connections each time. */
    $via = null;
    foreach ($ipv4 as $name => $w) {
        if (wf_fresh_alternative($w, $w['held'], $now, $freshSeconds) && (!$returned || $w['reading'] === WF_CLEAN)) {
            $via = (string)$name;
            break;
        }
    }
    if ($via === null) {
        return $in('no_ipv4');
    }
    if (!wf6_ipv4_better($ipv4, $g['interface'])) {
        return $in('same_link');
    }
    return ['out' => true, 'state' => 'out', 'via' => $via];
}

/**
 * What pf should hold for one gateway. Dry run empties the tables that refuse. The log table is filled in dry run too, as
 * its rule refuses nothing. The reset table stays filled for a while after the recovery, for connections that were quiet
 * while IPv6 was refused.
 *
 * @param 'off'|'log'|'block' $mode wf6_mode()'s
 * @param ?int $resetUntil when the reset table empties after a recovery, or null
 * @return array{block: bool, reset: bool, log: bool} which tables are filled
 */
function wf6_fill(string $mode, bool $dry, bool $out, ?int $resetUntil, int $now): array
{
    $refuses = $mode === WF6_BLOCK && !$dry;
    return [
        'block' => $refuses && $out,
        'reset' => $refuses && ($out || ($resetUntil !== null && $now < $resetUntil)),
        'log' => $mode === WF6_LOG && $out,
    ];
}
