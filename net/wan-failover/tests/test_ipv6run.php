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
 * A run of the evaluation's IPv6 step against a played pf: what it decides, what it changes in pf, which connections it
 * ends, what it logs and what it remembers.
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/test_ipv6.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/ipv6run.php';

/**
 * A firewall in memory. Its pf has the rules of the last load() and the tables, and answers pfctl as the real one does. Its
 * settings and gateways are those of one selected gateway, WAN_A_IPV6 on wan (igc1), which is lossy, with a clean IPv4 WAN_B
 * on another link. run() makes one run and keeps its state as the file would.
 */
final class WfT6Box
{
    /** @var list<string> every -T replace or -T add, in any case, on a table that the last listing did not have */
    public static array $created = [];
    /** @var list<string> every state, in any case, that its own file would not load back */
    public static array $unshaped = [];

    /** @var list<string> the labels of the loaded rules */
    public array $labels = [];
    /** @var array<string, int> the addresses in each of the plugin's tables */
    public array $tables = [];
    public ?string $checksum = '0x1';
    /** what pf's status line says of it */
    public string $status = 'Enabled';
    /** @var array<string, array{out: string, err: string, rc: int}> answers in place of pf's own, by the arguments */
    public array $answers = [];
    /** @var list<string> tables that a listing leaves out, as one that pfctl cuts between two tables does */
    public array $hidden = [];
    /** @var list<string> the states whose end fails */
    public array $stuck = [];
    /** how long the end of one connection takes, in seconds */
    public float $slow = 0.0;
    /** @var float the clock that the time for ending connections is taken from */
    private float $clock = 5000.0;
    public ?string $ifconfig = "igc1: flags=1008843<UP> metric 0 mtu 1500\n\tinet6 2001:db8:9::1 prefixlen 64\n";
    /** @var ?callable(string): void called with the arguments of each pfctl, before it answers */
    public $before = null;

    /** @var list<string> the arguments of each pfctl of the last run */
    public array $calls = [];
    /** @var list<string> the last run's log */
    public array $log = [];
    public int $reloads = 0;
    public int $asked = 0;
    /** @var list<string> the plugin's tables in the last listing */
    private array $listed = [];

    /** @var array<string, mixed> */
    public array $state;
    /** @var array<string, array<string, mixed>> */
    public array $gateways;
    /** @var array<string, array<string, mixed>> */
    public array $ipv4;
    /** @var array<string, mixed> what a run gets, beside now, gateways and ipv4 */
    public array $in;
    public string $mode = WF6_BLOCK;

    public function __construct(string ...$loaded)
    {
        $this->state = wf6_state_new('b1');
        $this->gateways = ['WAN_A_IPV6' => wf_t_6row('wan', ['if' => 'igc1', 'loss' => 30.0])];
        $this->ipv4 = ['WAN_B' => wf_t_6wan('opt1', WF_CLEAN, WF_CLEAN)];
        $this->in = ['boot_id' => 'b1', 'enabled' => true, 'rules_enabled' => true, 'dry' => false, 'release' => false,
                     'ipv4_broken' => false, 'drift' => [], 'error' => null];
        $this->load($loaded[0] ?? WF6_BLOCK, 'wan');
    }

    /** A filter reload, with a mode's rules on the interfaces. A table stays when its rule goes, and keeps its content. */
    public function load(string $mode, string ...$interfaces): void
    {
        static $loads = 1;
        $this->checksum = '0x' . dechex(++$loads);
        $this->labels = [];
        foreach ($interfaces as $interface) {
            foreach (wf6_kinds($mode) as $kind) {
                $this->labels[] = wf6_label($kind, $interface);
                $this->tables[wf6_table($kind, $interface)] ??= 0;
            }
        }
    }

    /** @return array{out: string, err: string, rc: int} */
    public function pfctl(array $args): array
    {
        $line = implode(' ', $args);
        $this->calls[] = $line;
        if ($this->before !== null) {
            ($this->before)($line);
        }
        if (isset($this->answers[$line])) {
            return $this->answers[$line];
        }
        $ok = fn (string $out): array => ['out' => $out, 'err' => "No ALTQ support in kernel\n", 'rc' => 0];
        $bad = fn (string $err): array => ['out' => '', 'err' => "pfctl: {$err}\n", 'rc' => 255];
        if ($line === '-sr') {
            return $ok('pass out on igc1 inet6 all flags S/SA keep state label "0cc175b9c0f1b6a831c399e269772661"' . "\n"
                . implode('', array_map(fn (string $l): string => 'block return out inet6 all label "' . $l . "\"\n", $this->labels)));
        }
        if ($line === '-sTables' || $line === '-vvsTables') {
            $shown = array_diff_key($this->tables, array_flip($this->hidden));
            $this->listed = array_keys($shown);
            if ($line === '-sTables') {
                return $ok(implode("\n", array_merge($this->listed, ['bogons'])) . "\n");
            }
            $text = '';
            foreach ($shown + ['bogons' => 12] as $name => $addresses) {
                $text .= "--a-r--\t{$name}\n\tAddresses:   {$addresses}\n";
                foreach (['In/Block', 'In/Pass', 'In/XPass', 'Out/Block', 'Out/Pass', 'Out/XPass'] as $counter) {
                    $text .= sprintf("\t%-12s [ Packets: 0                  Bytes: 0                  ]\n", "{$counter}:");
                }
            }
            return $ok($text);
        }
        if ($line === '-si -v') {
            return $ok("Status: {$this->status} for 0 days 01:02:03           Debug: Urgent\n\nHostid:   0x2e71e27d\n"
                . ($this->checksum === null ? '' : "Checksum: {$this->checksum}\n"));
        }
        if ($line === '-vvss') {
            return $ok((string)file_get_contents(__DIR__ . '/fixtures/states6.txt'));
        }
        if (preg_match('/^-t (\S+) -T (flush|replace 2000::\/3)$/', $line, $m) === 1) {
            if ($m[2] === 'flush') {
                if (!isset($this->tables[$m[1]])) {
                    return $bad('Table does not exist.');
                }
                $this->tables[$m[1]] = 0;
                return $ok('');
            }
            if (!in_array($m[1], $this->listed, true)) {
                self::$created[] = $line;
            }
            $this->tables[$m[1]] = 1;
            return $ok('');
        }
        if (preg_match('/^-k id -k ([0-9a-f]+)\/2e71e27d$/', $line, $m) === 1) {
            $this->clock += $this->slow;
            return in_array($m[1], $this->stuck, true) ? $bad('DIOCKILLSTATES: Device busy') : $ok('');
        }
        return $bad("not played: {$line}");
    }

    /** @return array<string, callable> */
    public function io(): array
    {
        return [
            'pfctl' => fn (array $args): array => $this->pfctl($args),
            'checksum' => function (): ?string {
                $this->asked++;
                return $this->checksum;
            },
            'ifconfig' => fn (): ?string => $this->ifconfig,
            'clock' => fn (): float => $this->clock,
            'log' => function (string $line, int $prio): void {
                $this->log[] = $line;
            },
            'reload' => function (): bool {
                $this->reloads++;
                return true;
            },
        ];
    }

    /**
     * One run at $now. $with replaces parts of what it gets, for this run only. The IPv4 WANs last settled at $now.
     *
     * @param array<string, mixed> $with
     * @return array{state: array<string, mixed>, refuse: list<string>, allow: list<string>, drift: list<string>}
     */
    public function run(int $now, array $with = []): array
    {
        $in = $with + $this->in;
        $ipv4 = array_map(function (array $w) use ($now): array {
            $w['judgement']['last_settled_at'] = $now;
            return $w;
        }, $this->ipv4);
        /* with an error the rest of it is there all the same, as the run must not use it */
        $ipv6 = ['mode' => $this->mode, 'gateways' => $this->gateways, 'duplicates' => [], 'unresolved' => [],
                 'error' => $in['error']];
        unset($in['error']);
        $this->calls = [];
        $this->log = [];
        $this->reloads = 0;
        $this->asked = 0;
        $this->listed = [];
        $r = wf6_run(['now' => $now, 'ipv6' => $ipv6, 'ipv4' => $ipv4] + $in, $this->state, $this->io());
        $this->state = json_decode(json_encode($r['state'], JSON_THROW_ON_ERROR), true, 64, JSON_THROW_ON_ERROR);
        $problem = wf_shape_problem($this->state, wf6_state_spec(), 'state');
        if ($problem !== null) {
            self::$unshaped[] = $problem;
        }
        return $r;
    }

    /** The gateway's loss, as its monitor now reads it. */
    public function loss(?float $loss, string $name = 'WAN_A_IPV6'): void
    {
        $this->gateways[$name]['loss'] = $loss;
    }

    /** @return array{0: ?int, 1: ?int, 2: ?int} the addresses in the block, the reset and the log table, null without one */
    public function filled(string $interface = 'wan'): array
    {
        return array_map(fn (string $kind): ?int => $this->tables[wf6_table($kind, $interface)] ?? null, ['block', 'reset', 'log']);
    }

    /** @return list<string> the last run's calls that begin so */
    public function did(string $start): array
    {
        return array_values(array_filter($this->calls, fn (string $c): bool => str_starts_with($c, $start)));
    }

    /** @return list<string> the last run's calls that change pf */
    public function changes(): array
    {
        return array_values(array_filter($this->calls, fn (string $c): bool => preg_match('/^-(t|k) /', $c) === 1));
    }

    /** How many lines of the last run's log begin so. */
    public function said(string $start): int
    {
        return count(array_filter($this->log, fn (string $l): bool => str_starts_with($l, $start)));
    }

    /** A box whose gateway was refused at 1000, with its connections ended. */
    public static function refused(): self
    {
        $box = new self();
        $box->run(1000);
        return $box;
    }
}

/**
 * The page's IPv6 part: what it says over every combination of what is saved, decided and in pf, and how it is read.
 *
 * @param array{fail: int, total: int} $t
 */
function wf_t_6status(array &$t): void
{
    $n = 'WAN_A_IPV6';
    $label = fn (string $kind): string => wf6_label($kind, 'wan');
    $asked = array_map($label, ['log', 'block', 'reset']);
    $snap = fn (string $mode, array $over = []): array => ['mode' => $mode, 'duplicates' => [], 'unresolved' => [], 'error' => null,
        'gateways' => [$n => wf_t_6row('wan', $over + ['if' => 'igc1', 'loss' => 30.0, 'status' => 'loss'])]];
    $stateOf = function (string $decided, ?array $found) use ($n, $asked): array {
        $state = wf6_state_new('b1');
        $state['decided'] = [$n => ['state' => $decided, 'via' => null]];
        $state['out'] = $decided === 'out' ? [$n => 900] : [];
        $state['judgements'] = [$n => ['value' => WF_BAD, 'since' => 890] + wf_judgement_new(0)];
        $state['rules'] = $found === null ? null : ['checksum' => '0x1', 'boot_id' => 'b1', 'asked' => $asked, 'found' => $found];
        return $state;
    };
    $listing = fn (int $block, int $reset = 0, int $blocked = 0): array => [
        wf6_table('block', 'wan') => ['addresses' => $block, 'out_block' => $blocked],
        wf6_table('reset', 'wan') => ['addresses' => $reset, 'out_block' => 5],
        wf6_table('log', 'wan') => ['addresses' => 0, 'out_block' => 0]];
    $rules = fn (array $row): array => array_map(fn (array $r): string => "{$r['kind']} {$r['state']}", $row['rules']);

    /* every combination, against what pf does, worked out here from the parts alone */
    $false = [];
    $wrong = [];
    $sure = [];
    $count = 0;
    $verdicts = ['none yet' => [null, '0x1'], 'missing' => [[], '0x1'], 'block' => [[$label('block'), $label('reset')], '0x1'],
                 'log' => [[$label('log')], '0x1'], 'all' => [$asked, '0x1'], 'other checksum' => [[$label('block'), $label('reset')], '0x2'],
                 'unread' => [[$label('block'), $label('reset')], null]];
    $tables = ['empty' => $listing(0), 'filled' => $listing(1, 1, 42), 'reset only' => $listing(0, 1, 42), 'not listed' => [], 'unread' => null];
    foreach ([WF6_OFF, WF6_LOG, WF6_BLOCK] as $mode) {
        foreach ([[true, false], [true, true], [false, false]] as [$enabled, $dry]) {
            foreach (['out', 'in_service', 'no_ipv4', 'same_link', 'excluded'] as $decided) {
                foreach ($verdicts as $v => [$found, $checksum]) {
                    foreach ($tables as $tbl => $list) {
                        foreach ([true, false, null] as $on) {
                            $count++;
                            $case = implode(', ', [$mode, $enabled ? 'on' : 'off', $dry ? 'dry' : 'real', $decided, $v, $tbl, json_encode($on)]);
                            $s = wf6_status($snap($mode), $stateOf($decided, $found), $enabled, $dry, $checksum, $on, $list);
                            $row = $s['rows'][0];
                            $known = $found !== null && $checksum === '0x1';
                            $in = fn (string $kind): bool => $known && in_array($label($kind), $found, true);
                            $refuses = $on === true && $in('block') && $tbl === 'filled';
                            /* what the block table and pf's status leave open, were the rule in pf */
                            $open = $on !== false && ($list === null || $tbl === 'filled' || $tbl === 'not listed');
                            $wanted = $enabled ? wf6_kinds($mode) : [];
                            $has = array_column($row['rules'], 'state', 'kind');
                            if (($row['state'] === 'refused') !== $refuses
                                || (in_array('refusing', $has, true) && (!$refuses || ($has['block'] ?? '') !== 'refusing'))
                                || ($refuses && in_array('block', $wanted, true) && $has['block'] !== 'refusing')) {
                                $false[] = $case;
                            }
                            /* a kind is there when it is wanted or pf has it, and says what is known of it and no more */
                            $ok = $row['refused'] === ($in('block') && $list !== null && $list !== [] ? ($tbl === 'empty' ? 0 : 42) : null);
                            foreach (['log', 'block', 'reset'] as $kind) {
                                $is = $has[$kind] ?? null;
                                $ok = $ok && ($known
                                    ? match (true) {
                                        !in_array($kind, $wanted, true) && !$in($kind) => $is === null,
                                        !in_array($kind, $wanted, true) => $is === ($kind === 'block' && ($list === null || $list === []
                                            || ($tbl === 'filled' && $on === null)) ? 'unknown' : 'leftover'),
                                        !$in($kind) => $is === 'pending',
                                        $kind === 'log' => $is === 'log',
                                        $kind === 'reset' => $is === 'ready',
                                        $list === null || $list === [] => $is === 'unknown',
                                        $tbl !== 'filled' || $on === false => $is === 'ready',
                                        default => $is === ($on === null ? 'unknown' : 'refusing'),
                                    }
                                    : in_array($is, $checksum === null ? ['unknown', null] : ['verifying', null], true)
                                        && (!in_array($kind, $wanted, true) || $is !== null));
                            }
                            $ok = $ok && ($refuses || $row['state'] === match (true) {
                                !$enabled => 'in_service',
                                $decided === 'out' => [WF6_OFF => 'lossy_watch', WF6_LOG => 'lossy_log',
                                                       WF6_BLOCK => $dry ? 'lossy_dry' : 'lossy_pending'][$mode],
                                in_array($decided, ['no_ipv4', 'same_link'], true) => $decided,
                                default => 'in_service',
                            });
                            if (!$ok) {
                                $wrong[] = $case . ': ' . json_encode($row);
                            }
                            if ($row['unsure'] !== (isset($has['block']) && $open && !$refuses && (!$known || $in('block'))
                                ? ($known || $checksum === null ? 'unknown' : 'verifying') : null)) {
                                $sure[] = $case . ': ' . json_encode($row);
                            }
                        }
                    }
                }
            }
        }
    }
    wf_check($t, "status: over {$count} combinations, refused and refusing are said exactly when pf is on, its checksum is the verdict's, "
        . 'it has the block rule, and the block table has an address', $count === 4725 && $false === []);
    wf_check($t, 'status: over the same combinations, each rule and the gateway say what is known and no more', $wrong === []);
    wf_check($t, 'status: over the same combinations, a gateway with a block rule is unsure exactly when pf may refuse and it is not '
        . 'known whether it does', $sure === []);
    foreach (array_slice(array_merge($false, $wrong, $sure), 0, 5) as $line) {
        printf("    %s\n", $line);
    }

    /* the document */
    $s = wf6_status($snap(WF6_BLOCK), $stateOf('out', [$label('block'), $label('reset')]), true, false, '0x1', true, $listing(1, 1, 42));
    wf_check($t, 'status: the document of a gateway that is refused', $s === ['mode' => 'block', 'pf_on' => true, 'error' => null,
        'duplicates' => [], 'unresolved' => [], 'deselected' => false, 'rows' => [['name' => $n, 'state' => 'refused', 'unsure' => null,
            'status' => 'loss', 'loss' => 30.0, 'judgement' => 'bad', 'unjudgeable' => null, 'not_internet' => null,
            'no_rule' => null, 'since' => 890, 'refused' => 42,
            'rules' => [['kind' => 'block', 'label' => $label('block'), 'state' => 'refusing'],
                        ['kind' => 'reset', 'label' => $label('reset'), 'state' => 'ready']]]]]);
    $s = wf6_status(['duplicates' => ['WAN_A_IPV6_2'], 'unresolved' => ['u-9']] + $snap(WF6_LOG, ['monitor_disable' => true]),
        wf6_state_new('b1'), true, false, '0x1', true, $listing(0));
    wf_check($t, 'status: a gateway that no run has seen yet, with the problems of the selection', $s['duplicates'] === ['WAN_A_IPV6_2']
        && $s['unresolved'] === ['u-9'] && $s['rows'][0]['judgement'] === null && $s['rows'][0]['since'] === null
        && $s['rows'][0]['unjudgeable'] === 'monitor_disable' && $s['rows'][0]['state'] === 'in_service'
        && $rules($s['rows'][0]) === ['log verifying']);
    $s = wf6_status($snap(WF6_BLOCK, ['if' => 'wg1']), $stateOf('out', [$label('block'), $label('reset')]), true, false, '0x1', true,
        $listing(1, 1, 42));
    wf_check($t, 'status: a VPN tunnel that was selected before is named as one, and is refused as any other',
        $s['rows'][0]['not_internet'] === 'vpn' && $s['rows'][0]['state'] === 'refused');
    $s = wf6_status(['error' => 'no such field'] + $snap(WF6_BLOCK), $stateOf('out', $asked), true, false, '0x1', true, $listing(1, 1));
    wf_check($t, 'status: with settings that cannot be read there is the error and no row', $s['error'] === 'no such field' && $s['rows'] === []);
    foreach (['disabled' => ['disabled' => true], 'interface' => ['interface_on' => false]] as $why => $over) {
        $s = wf6_status($snap(WF6_BLOCK, $over), $stateOf('out', []), true, false, '0x1', true, $listing(0));
        wf_check($t, "status: a gateway that can have no rule has none, is only watched, and says why: {$why}",
            $s['rows'][0]['rules'] === [] && $s['rows'][0]['state'] === 'lossy_watch' && $s['rows'][0]['no_rule'] === $why);
    }
    /* a gateway that is no longer selected, whose rules the last run saw */
    $state = $stateOf('in_service', [$label('block'), $label('reset')]);
    $other = $snap(WF6_BLOCK);
    $other['gateways'] = ['TUNNEL_IPV6' => wf_t_6row('opt2', ['if' => 'gif0'])];
    $left = fn (array $ipv6, array $state, bool $enabled, ?string $checksum): bool =>
        wf6_status($ipv6, $state, $enabled, false, $checksum, $checksum === null ? null : true, $listing(0))['deselected'];
    wf_check($t, 'status: rules of a gateway that is no longer selected, while another one is: said when pf has them by its checksum, not '
        . 'after a reload and not for rules of the selected one',
        $left($other, $state, true, '0x1') && $left($other, $state, false, '0x1') && !$left($other, $state, true, '0x2')
        && !$left($other, $state, true, null) && !$left($snap(WF6_BLOCK), $state, true, '0x1') && !$left($snap(WF6_OFF), $state, true, '0x1'));
    $nobody = ['gateways' => []] + $snap(WF6_BLOCK);
    $refusing = ['refusing' => ['wan' => true], 'rules' => null] + $state;
    wf_check($t, 'status: a refusal on an interface that no selected gateway has any more is said without pf\'s checksum too, while the '
        . 'plugin is on, and one on a selected interface is not',
        $left($other, $refusing, true, null) && !$left($other, $refusing, false, null) && !$left($snap(WF6_BLOCK), $refusing, true, null));
    wf_check($t, 'status: with no gateway selected any more, the last run\'s word counts: its rules or its refusal, and only while the plugin '
        . 'is on, as no run follows otherwise',
        $left($nobody, $state, true, null) && $left($nobody, $refusing, true, null) && !$left($nobody, $state, false, null)
        && !$left($nobody, $refusing, false, null) && !$left($nobody, $stateOf('in_service', []), true, null)
        && !$left($nobody, wf6_state_new('b1'), true, null) && !$left(['error' => 'no such field'] + $nobody, $state, true, null));
    wf_check($t, 'status: rules of a selected gateway that cannot be resolved are not taken for those of a deselected one',
        !$left(['unresolved' => ['u-9']] + $nobody, $state, true, null) && !$left(['unresolved' => ['u-9']] + $other, $state, true, '0x1'));
    $state = $stateOf('out', [$label('log')]);
    $s = wf6_status($snap(WF6_OFF), $state, true, false, '0x2', true, $listing(0));
    $on = $rules($s['rows'][0]);
    $s = wf6_status($snap(WF6_OFF), $state, false, false, '0x2', true, $listing(0));
    wf_check($t, 'status: a rule that is not wanted any more, with pf loaded since it was last seen: being verified while the plugin is on, '
        . 'and not listed with it off, as no run follows', $on === ['log verifying'] && $rules($s['rows'][0]) === []);
    $state['rules']['asked'] = [$label('log')];
    $s = wf6_status($snap(WF6_BLOCK), $state, true, false, '0x1', true, $listing(0));
    wf_check($t, 'status: a rule that the last look did not ask for is not taken for missing',
        $rules($s['rows'][0]) === ['block verifying', 'reset verifying', 'log leftover']);
    $two = $snap(WF6_LOG);
    $two['gateways'] = ['7' => wf_t_6row('opt2', ['if' => 'gif0', 'has_ipv4' => false])] + $two['gateways'];
    $state = $stateOf('out', [$label('log')]);
    $s = wf6_status($two, $state, true, false, '0x1', true, $listing(0));
    wf_check($t, 'status: several gateways, each with its own rules, and one whose name is a number',
        array_column($s['rows'], 'state', 'name') === ['7' => 'in_service', $n => 'lossy_log'] && $s['rows'][0]['name'] === '7'
        && $s['rows'][0]['rules'] === [['kind' => 'log', 'label' => wf6_label('log', 'opt2'), 'state' => 'verifying']]
        && $rules($s['rows'][1]) === ['log log']);

    /* how it is read */
    $dir = sys_get_temp_dir() . '/wf6_' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    $path = "{$dir}/ipv6.json";
    try {
        $b = WfT6Box::refused();
        $drift = [];
        $read = function (array $ipv6, string $boot = 'b1') use (&$b, &$drift, $path): array {
            $r = wf6_status_read($ipv6, true, false, $path, $boot, fn (array $args): array => $b->pfctl($args));
            $drift = $r['drift'];
            return $r['ipv6'];
        };
        $none = ['gateways' => []] + $snap(WF6_LOG);
        $b->calls = [];
        $s = $read($none);
        wf_check($t, 'status read: with no gateway selected pf is not asked, and there is nothing to show', $b->calls === []
            && $s === ['mode' => 'log', 'pf_on' => null, 'error' => null, 'duplicates' => [], 'unresolved' => [], 'deselected' => false,
                       'rows' => []]
            && !file_exists($path));
        wf_check($t, 'status read: with settings that cannot be read pf is not asked either',
            $read(['error' => 'no such field'] + $snap(WF6_BLOCK))['rows'] === [] && $b->calls === []);
        wf_state_save($path, $b->state);
        $s = $read($none);
        wf_check($t, 'status read: after the only gateway was deselected while it was refused, that is said from the file, without pf',
            $s['deselected'] && $s['rows'] === [] && $b->calls === [] && !$read($none, 'b2')['deselected']);
        $was = [(string)file_get_contents($path), fileinode($path), scandir($dir)];
        $s = $read($snap(WF6_BLOCK));
        clearstatcache();
        wf_check($t, 'status read: after a run that refused, the page says so, from pf\'s tables, checksum and status alone, and nothing is written',
            $s['rows'][0]['state'] === 'refused' && $rules($s['rows'][0]) === ['block refusing', 'reset ready'] && $s['pf_on'] === true
            && $b->calls === ['-vvsTables', '-si -v'] && $was === [(string)file_get_contents($path), fileinode($path), scandir($dir)]);
        wf_check($t, 'status read: what another boot left tells nothing', $rules($read($snap(WF6_BLOCK), 'b2')['rows'][0]) === ['block verifying', 'reset verifying']);
        $s = $read($snap(WF6_BLOCK), 'b2');
        wf_check($t, 'status read: with the state lost while IPv6 is refused, the page does not know and says so',
            $s['rows'][0]['state'] === 'in_service' && $s['rows'][0]['unsure'] === 'verifying' && !$s['deselected']);
        $b->hidden = [wf6_table('block', 'wan')];
        $s = $read($snap(WF6_BLOCK), 'b2');
        $b->hidden = [];
        wf_check($t, 'status read: a listing without the block table is not taken for an empty one',
            $s['rows'][0]['unsure'] === 'verifying');
        wf_check($t, 'status read: with Create just turned off and a table listing that fails, the page does not know whether it is still refused',
            (function () use ($read, $snap, &$b): bool {
                $b->answers = ['-vvsTables' => ['out' => '', 'err' => "pfctl: Device busy\n", 'rc' => 1]];
                $row = $read($snap(WF6_OFF))['rows'][0];
                $b->answers = [];
                return $row['state'] === 'lossy_watch' && $row['unsure'] === 'unknown' && $row['rules'][0]['state'] === 'unknown';
            })());
        $b->status = 'Disabled';
        $s = $read($snap(WF6_BLOCK));
        wf_check($t, 'status read: with packet filtering off nothing is refused', $s['pf_on'] === false && $s['rows'][0]['state'] === 'lossy_pending'
            && $rules($s['rows'][0]) === ['block ready', 'reset ready']);
        $b->status = 'Enabled';
        $failed = ['out' => "Status: Enabled\nChecksum: {$b->checksum}\n", 'err' => "pfctl: Permission denied\n", 'rc' => 1];
        $b->answers = ['-si -v' => $failed];
        $s = $read($snap(WF6_BLOCK));
        wf_check($t, 'status read: a pfctl that fails tells nothing', $s['pf_on'] === null && $rules($s['rows'][0]) === ['block unknown', 'reset unknown']);
        foreach (['fails' => $failed, 'is in another form' => ['out' => "pf tables\n", 'err' => '', 'rc' => 0]] as $what => $answer) {
            $b->answers = ['-vvsTables' => $answer];
            $s = $read($snap(WF6_BLOCK));
            wf_check($t, "status read: a table listing that {$what} tells nothing of the refusal", $s['rows'][0]['state'] === 'lossy_pending'
                && $s['rows'][0]['refused'] === null && $rules($s['rows'][0]) === ['block unknown', 'reset ready']);
            wf_check($t, "status read: a table listing that {$what} is a change of core only when its form is not known",
                $drift === ($answer === $failed ? [] : [WF6_DRIFT_TABLES]));
        }
        $b->answers = [];
        $read($snap(WF6_BLOCK));
        $whole = $drift === [];
        $r = wf6_status_read($snap(WF6_BLOCK), true, false, $path, 'b1', fn (array $args): array => throw new RuntimeException("no \xff pfctl\n"));
        wf_check($t, 'status read: an error costs only the IPv6 part, and its text can go into the document', $whole
            && $r === ['ipv6' => ['mode' => 'off', 'pf_on' => null, 'error' => 'no ? pfctl?', 'duplicates' => [], 'unresolved' => [],
                                  'deselected' => false, 'rows' => []], 'drift' => []] && json_encode($r) !== false);
    } finally {
        @unlink($path);
        rmdir($dir);
    }
}

/* the two states of the fixture that a refusal on igc1 ends */
const WF_T_6KILLS = ['-k id -k 2a160f6b00000000/2e71e27d', '-k id -k 2a160f6b00000003/2e71e27d'];

wf_register_suite('ipv6run', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $n = 'WAN_A_IPV6';
    $flush = fn (string $kind, string $if = 'wan'): string => '-t ' . wf6_table($kind, $if) . ' -T flush';
    $fill = fn (string $kind, string $if = 'wan'): string => '-t ' . wf6_table($kind, $if) . ' -T replace 2000::/3';
    $failed = ['out' => '', 'err' => "pfctl: Permission denied\n", 'rc' => 1];
    $marginalB = ['WAN_B' => wf_t_6wan('opt1', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 2.0])];
    $cleanB = ['WAN_B' => wf_t_6wan('opt1', WF_CLEAN, WF_CLEAN)];
    $deadB = ['WAN_B' => wf_t_6wan('opt1', WF_UNAVAILABLE, WF_BAD, ['raw_loss' => 100.0])];

    /* out and back */
    $b = new WfT6Box(WF6_LOG);
    $b->mode = WF6_LOG;
    $r = $b->run(1000);
    wf_check($t, 'from log only to refusing: log only fills the log table, refuses nothing and ends nothing',
        $b->filled() === [null, null, 1] && $b->changes() === [$fill('log')] && $r['refuse'] === []
        && $b->log === ["IPv6 {$n} is lossy: logged only"] && $b->reloads === 0);
    $b->run(1060);
    wf_check($t, 'a run in which nothing changed changes nothing, lists no rule and logs nothing',
        $b->changes() === [] && $b->did('-sr') === [] && $b->log === [] && $b->reloads === 0);
    $b->mode = WF6_BLOCK;
    $b->load(WF6_BLOCK, 'wan');
    $r = $b->run(1120);
    wf_check($t, 'from log only to refusing: Enabled fills the block and the reset table, empties the log table, and ends each '
        . 'connection that the rule refuses',
        $b->filled() === [1, 1, 0] && $b->did('-k') === WF_T_6KILLS && $b->state['kill_pending'] === []
        && $b->state['refusing'] === ['wan' => true] && $r['refuse'] === [$n] && $r['allow'] === []
        && $b->log === ["refuse IPv6 {$n}: bad, IPv4 goes on over WAN_B", "refuse IPv6 {$n}: 2 connections ended"]);
    wf_check($t, 'the block table is filled before a connection is ended',
        array_search($fill('block'), $b->calls, true) < array_search(WF_T_6KILLS[0], $b->calls, true));
    $r = $b->run(1180);
    wf_check($t, 'while it stays refused nothing is done again', $b->changes() === [] && $b->log === [] && $r['refuse'] === []);
    wf_check($t, 'it is out since the loss was seen, not since the last run', $b->state['out'] === [$n => 1000]);

    $b = new WfT6Box(WF6_LOG);
    $b->run(1000);
    wf_check($t, 'the block rule is not in pf yet: a reload is requested, nothing is filled and nothing ended',
        $b->reloads === 1 && $b->filled() === [null, null, 0] && $b->changes() === [] && $b->state['kill_pending'] === []
        && $b->said('IPv6 rules: pf lacks block on wan, reset on wan and still has log on wan; filter reload requested') === 1);
    $b->load(WF6_BLOCK, 'wan');
    $b->run(1060);
    wf_check($t, 'the block rule is not in pf yet: with the rules loaded the next run fills and ends',
        $b->filled() === [1, 1, 0] && $b->did('-k') === WF_T_6KILLS && $b->reloads === 0);

    $b = new WfT6Box();
    $b->before = function (string $line) use ($b): void {
        if (str_starts_with($line, '-t ')) {
            $b->checksum = '0xff';
        }
    };
    $b->run(1000);
    wf_check($t, 'a reload between the fill and the kill: nothing is ended, and it stays to be done',
        $b->filled() === [1, 1, null] && $b->did('-k') === [] && $b->state['kill_pending'] === ['wan' => true]);
    $b->before = null;
    $b->run(1060);
    wf_check($t, 'a reload between the fill and the kill: the next run ends them, without a second fill',
        $b->changes() === WF_T_6KILLS && $b->state['kill_pending'] === []);
    $b = new WfT6Box();
    $lists = 0;
    $b->before = function (string $line) use ($b, &$lists): void {
        $lists += $line === '-vvsTables' ? 1 : 0;
        if ($line === '-vvsTables' && $lists === 2) {
            $b->tables[wf6_table('block', 'wan')] = 0;
        }
    };
    $b->run(1000);
    wf_check($t, 'a block table that is empty again before the kill: nothing is ended, and it stays to be done',
        $lists === 2 && $b->did('-k') === [] && $b->state['kill_pending'] === ['wan' => true]);

    $b = new WfT6Box();
    $b->labels = [];
    $b->run(1000);
    wf_check($t, 'a table without its rule is never filled, though it is still listed',
        $b->filled() === [0, 0, null] && $b->changes() === [] && $b->reloads === 1);
    $b = WfT6Box::refused();
    $b->labels = [];
    $b->checksum = '0xfe';
    $b->run(1060);
    wf_check($t, 'a filled table whose rule is gone from pf is emptied', $b->filled() === [0, 0, null] && $b->state['refusing'] === []);
    $b = WfT6Box::refused();
    $b->labels = [];
    $b->checksum = '0xfe';
    $b->answers = [$flush('block') => $failed];
    $b->run(1060);
    wf_check($t, 'a table without its rule refuses nothing, also when it could not be emptied', $b->filled()[0] === 1
        && $b->state['refusing'] === [] && $b->state['kill_pending'] === []);
    $b = WfT6Box::refused();
    $b->load(WF6_OFF);
    $b->tables = [];
    $b->run(1060);
    wf_check($t, 'a rule that is gone with its table refuses nothing any more', $b->state['refusing'] === [] && $b->changes() === []);
    $b = WfT6Box::refused();
    $b->load(WF6_OFF);
    $b->answers = ['-vvsTables' => $failed];
    $b->run(1060);
    wf_check($t, 'while the tables cannot be listed, what is known of the refusal stays', $b->state['refusing'] === ['wan' => true]);
    $b = new WfT6Box();
    $b->answers = [$fill('block') => $failed];
    $b->run(1000);
    wf_check($t, 'a block table that cannot be filled refuses nothing, and no connection is ended', $b->state['refusing'] === []
        && $b->state['kill_pending'] === [] && $b->did('-k') === []);
    $b = new WfT6Box();
    $b->tables[wf6_table('block', 'wan')] = 3;
    $b->run(1000);
    wf_check($t, 'a table with other content is set to what it should have', $b->did($fill('block')) !== [] && $b->filled() === [1, 1, null]);

    /* what cannot be read. A table that should be empty is emptied by name then, so the log table's flush may be there */
    $only = fn (WfT6Box $b): bool => array_diff($b->changes(), [$flush('log')]) === [];
    $busy = ['out' => "--a-r--\tbogons\n", 'err' => "pfctl: DIOCGETRULE: Device busy\n", 'rc' => 0];
    foreach (['rc 1' => $failed, 'rc 0 with Device busy on stderr' => $busy] as $how => $answer) {
        $ok = true;
        foreach (['-vvsTables', '-sr'] as $listing) {
            foreach ([false, true] as $refused) {
                $b = $refused ? WfT6Box::refused() : new WfT6Box();
                $was = $b->state;
                $tables = $b->tables;
                $b->checksum = '0xfd';
                $b->answers = [$listing => $answer];
                $b->run(1060);
                $ok = $ok && $b->tables === $tables && $only($b) && $b->reloads === 0
                    && $b->state['refusing'] === $was['refusing'] && $b->state['kill_pending'] === $was['kill_pending']
                    && $b->state['unread_since'] === 1060 && isset($b->state['out'][$n]);
                $b->answers = [];
                $b->run(1120);
                $ok = $ok && $b->state['unread_since'] === null && $b->filled() === [1, 1, null]
                    && $b->did('-k') === ($refused ? [] : WF_T_6KILLS);
            }
        }
        wf_check($t, "an unread listing changes nothing: {$how}", $ok);
    }

    $b = WfT6Box::refused();
    $b->answers = ['-vvsTables' => $failed, '-sr' => $failed];
    $b->checksum = null;
    $r = $b->run(1060, ['enabled' => false, 'rules_enabled' => false]);
    wf_check($t, 'the plugin is turned off while pf cannot be read: its tables are emptied by name and a reload is requested',
        $b->filled() === [0, 0, null] && $b->reloads === 1 && $r['allow'] === [$n]
        && $b->said("allow IPv6 {$n}: plugin off") === 1
        && $b->said('IPv6 rules: pf cannot be read; filter reload requested') === 1);

    $b = WfT6Box::refused();
    $b->labels = [];
    $b->checksum = '0xfc';
    $b->answers = ['-vvsTables' => $failed];
    $b->run(1060, ['enabled' => false]);
    wf_check($t, 'a table whose rule is gone is emptied by name while the tables cannot be listed', $b->filled() === [0, 0, null]);
    $b = WfT6Box::refused();
    $b->checksum = '0xfc';
    $b->answers = ['-sr' => $failed];
    $b->hidden = [wf6_table('block', 'wan')];
    $b->loss(0.0);
    $b->run(1060);
    wf_check($t, 'a table that the listing lacks is emptied by name while the rules cannot be listed', $b->filled() === [0, 1, null]);
    $b = WfT6Box::refused();
    $b->answers = ['-vvsTables' => $failed];
    $b->loss(0.0);
    $b->run(1060);
    $b->run(1120);
    wf_check($t, 'a recovery while pf cannot be read: the day of the reset table counts from the recovery',
        $b->filled() === [0, 1, null] && $b->state['reset_until'] === ['wan' => 1060 + 86400]);
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    $b->answers = ['-vvsTables' => $failed];
    $b->gateways = [];
    $b->run(1060);
    wf_check($t, 'a gateway that is no longer selected, with connections still to be ended and pf unread: only emptied',
        $b->filled() === [0, 0, null] && $b->did('-k') === [] && !wf6_state_idle($b->state));

    $b = WfT6Box::refused();
    $b->answers = ['-vvsTables' => ['out' => "pf tables\n", 'err' => '', 'rc' => 0]];
    $r = $b->run(1060);
    wf_check($t, 'the table listing no longer parses while refused: the block table is emptied by name, and the drift is returned',
        $b->tables[wf6_table('block', 'wan')] === 0 && in_array($flush('block'), $b->calls, true)
        && $r['drift'] === ['pfctl -vvsTables no longer parses'] && $r['allow'] === [$n] && $b->state['bad_since'] === 1060
        && $b->said("allow IPv6 {$n}: core changed") === 1
        && $b->said('IPv6: pfctl -vvsTables no longer parses; IPv6 is not refused while that lasts') === 1);
    wf_check($t, 'the table listing no longer parses while refused: the state names no refusal any more, as the table is empty',
        $b->state['refusing'] === [] && $b->state['kill_pending'] === []);
    $b->run(1120);
    wf_check($t, 'the table listing no longer parses: it is said once, and nothing is refused while it lasts',
        $b->log === [] && $b->did('-k') === [] && !isset($b->state['out'][$n]));

    $b = WfT6Box::refused();
    $b->answers = ['-vvsTables' => $failed];
    $ok = true;
    foreach ([1060, 1120, 1180, 1239] as $at) {
        $r = $b->run($at);
        $ok = $ok && $only($b) && $b->filled() === [1, 1, null] && $b->log === [] && $r['drift'] === [] && $r['allow'] === [];
    }
    $r = $b->run(1240);
    wf_check($t, 'pf cannot be read for three minutes while refused: nothing changes before that, then the block table is emptied '
        . 'by name, and the reset table stays for the quiet connections',
        $ok && $b->filled() === [0, 1, null] && $r['allow'] === [$n] && $r['drift'] === ['pf cannot be read']
        && $b->said("allow IPv6 {$n}: core changed") === 1
        && $b->said('IPv6: pf cannot be read; IPv6 is not refused while that lasts') === 1);
    wf_check($t, 'pf cannot be read for three minutes while refused: the state names no refusal any more, as the table is empty',
        $b->state['refusing'] === [] && $b->state['reset_until'] === ['wan' => 1240 + 86400]);
    foreach (['the rules' => ['-sr' => $failed], 'the tables' => ['-vvsTables' => $failed],
              'a listing in another form' => ['-vvsTables' => ['out' => "pf tables\n", 'err' => '', 'rc' => 0]]] as $what => $unread) {
        $ends = [];
        foreach ([[], [$flush('block') => $failed]] as $fails) {
            $c = new WfT6Box();
            $c->stuck = ['2a160f6b00000000'];
            $c->run(1000);
            $c->checksum = '0xfb';
            $c->answers = $unread + $fails;
            $c->run(1060);
            $c->run(1240);
            $ends[] = [$c->filled()[0], $c->state['refusing'], $c->state['kill_pending'], $c->did('-k')];
        }
        wf_check($t, "unread for three minutes, {$what}: refusing and kill_pending go when the flush by name worked, and stay when not",
            $ends === [[0, [], [], []], [1, ['wan' => true], ['wan' => true], []]]);
    }
    $b->run(1300);
    wf_check($t, 'pf cannot be read for longer: it is said once', $b->log === [] && !isset($b->state['out'][$n]));
    $b->answers = [];
    $b->run(1360);
    $r = $b->run(1420);
    wf_check($t, 'pf cannot be read for three minutes while refused: readable again and still lossy, it is refused again',
        $b->filled() === [1, 1, null] && $r['refuse'] === [$n] && $r['drift'] === [] && $b->did('-k') === WF_T_6KILLS);

    $drift = ['drift' => ['dpinger_status() rows lack status or loss']];
    $b = WfT6Box::refused();
    $r = $b->run(1060, $drift);
    $one = $b->changes() === [] && $b->log === [] && $r['drift'] === $drift['drift'];
    $b->run(1120);
    $b->loss(0.0);
    $b->run(1180, $drift);
    $one = $one && $b->changes() === [] && $b->state['bad_since'] === 1180 && isset($b->state['out'][$n]);
    $b->run(1359, $drift);
    $one = $one && $b->changes() === [];
    $r = $b->run(1360, $drift);
    wf_check($t, 'a drift of one run ends nothing; one of 180 s ends the refusal',
        $one && $b->filled() === [0, 1, null] && $r['allow'] === [$n] && $b->log === ["allow IPv6 {$n}: core changed"]);
    $b = new WfT6Box();
    $b->run(1000, $drift);
    wf_check($t, 'a drift starts nothing and judges nothing', $b->changes() === [] && $b->state['out'] === []
        && $b->state['judgements'] === []);
    $b = WfT6Box::refused();
    $b->ipv4 = $deadB;
    $r = $b->run(1060, $drift);
    wf_check($t, 'a drift does not keep IPv6 refused when every IPv4 WAN has failed', $b->filled()[0] === 0 && $r['allow'] === [$n]);
    $b = new WfT6Box(WF6_LOG);
    $b->mode = WF6_LOG;
    $b->run(1000);
    $b->mode = WF6_BLOCK;
    $b->load(WF6_BLOCK, 'wan');
    $b->run(1060, $drift);
    wf_check($t, 'a drift starts no refusal of a gateway that was only logged', $b->filled() === [0, 0, 0] && $b->did('-k') === []
        && !isset($b->state['out'][$n]) && $b->log === ["allow IPv6 {$n}: core changed (it was only logged)"]);

    $b = WfT6Box::refused();
    $was = $b->state;
    $error = ['error' => 'no such field'];
    $b->run(1060, $error);
    $first = $b->log === ['IPv6: the settings or gateways cannot be read (no such field); nothing is changed for '
        . WF_UNKNOWN_MAX_SECONDS . ' s, then IPv6 is no longer refused'];
    $b->run(1120, $error);
    $kept = $b->state;
    $kept['bad_since'] = $was['bad_since'];
    $kept['said'] = $was['said'];
    wf_check($t, 'the IPv6 settings cannot be read: nothing changes in pf and in the state, and it is said once',
        $first && $b->log === [] && $b->calls === [] && $b->asked === 0 && $kept === $was);
    $r = $b->run(1240, $error);
    wf_check($t, 'the IPv6 settings cannot be read: after 180 s the refusals end, and no reload is requested',
        $b->filled() === [0, 1, null] && $r['allow'] === [$n] && $b->reloads === 0
        && $b->log === ["allow IPv6 {$n}: its settings cannot be read"]);
    $b->run(1300, $error);
    $quiet = $b->log === [] && $b->changes() === [];
    $r = $b->run(1360);
    wf_check($t, 'the IPv6 settings can be read again: a gateway that is still lossy is refused again',
        $quiet && $r['refuse'] === [$n] && $b->filled() === [1, 1, null] && $b->state['bad_since'] === null);
    foreach (['plugin off' => ['enabled' => false, 'rules_enabled' => false], 'release requested' => ['release' => true],
              'dry run is on' => ['dry' => true], 'core changed' => ['ipv4_broken' => true]] as $why => $with) {
        $b = WfT6Box::refused();
        $r = $b->run(1060, $error + $with);
        wf_check($t, "the IPv6 settings cannot be read: the refusal still ends at once: {$why}",
            $b->filled() === [0, in_array($why, ['plugin off', 'dry run is on'], true) ? 0 : 1, null] && $r['allow'] === [$n]
            && $b->said("allow IPv6 {$n}: {$why}") === 1 && $b->reloads === ($why === 'plugin off' ? 1 : 0) && isset($b->state['excluded'][$n]) === ($why === 'release requested'));
    }

    /* dry run, the boxes, off */
    $b = new WfT6Box();
    $r = $b->run(1000, ['dry' => true]);
    wf_check($t, 'dry run, mode block: pf is not changed, and the log says once what would be',
        $b->changes() === [] && $b->filled() === [0, 0, null] && $r['refuse'] === []
        && $b->log === ["[dry] would refuse IPv6 {$n}: bad, IPv4 goes on over WAN_B"]);
    $b->loss(0.0);
    $r = $b->run(1060, ['dry' => true]);
    wf_check($t, 'dry run, mode block: the recovery is said as what would be, and is no change',
        $b->log === ["[dry] would allow IPv6 {$n}: loss-free"] && $r['allow'] === [] && $b->changes() === []);
    $b = WfT6Box::refused();
    $r = $b->run(1060, ['dry' => true]);
    wf_check($t, 'dry run turned on while refused: the block and the reset table are emptied',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->log === ["allow IPv6 {$n}: dry run is on"]
        && isset($b->state['out'][$n]));
    $r = $b->run(1120);
    wf_check($t, 'dry run turned on and off again excludes nothing', $r['refuse'] === [$n] && $b->filled() === [1, 1, null]
        && $b->state['excluded'] === []);
    $b = new WfT6Box(WF6_LOG);
    $b->mode = WF6_LOG;
    $b->run(1000, ['dry' => true]);
    wf_check($t, 'dry run, log only: the log table is filled, as its rule refuses nothing', $b->filled() === [null, null, 1]);

    $b = WfT6Box::refused();
    $b->mode = WF6_LOG;
    $r = $b->run(1060);
    wf_check($t, 'Enabled turned off while refused: the tables are emptied before the rules change',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->said("allow IPv6 {$n}: Enabled is off") === 1 && $b->reloads === 1
        && $b->state['reset_until'] === []);
    $b = WfT6Box::refused();
    $b->mode = WF6_OFF;
    $r = $b->run(1060);
    wf_check($t, 'Create turned off while refused: the tables are emptied', $b->filled() === [0, 0, null] && $r['allow'] === [$n]
        && $b->said("allow IPv6 {$n}: Create is off") === 1 && $b->reloads === 1);
    $b = new WfT6Box(WF6_OFF);
    $b->mode = WF6_OFF;
    $r = $b->run(1000);
    $watch = $b->log === ["IPv6 {$n} is lossy: watching only"] && $b->changes() === [] && $b->reloads === 0 && $r['refuse'] === [];
    $b->loss(0.0);
    $r = $b->run(1060);
    wf_check($t, 'Create off: the loss and its end are only logged',
        $watch && $b->log === ["allow IPv6 {$n}: loss-free (it was only watched)"] && $b->calls === ['-vvsTables'] && $r['allow'] === []);

    $b = WfT6Box::refused();
    $r = $b->run(1060, ['enabled' => false]);
    wf_check($t, 'a stop: every table is emptied, and the rules stay as Enable is still saved',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->reloads === 0 && $b->state['reset_until'] === ['wan' => 1060 + 86400]);
    $b = WfT6Box::refused();
    $r = $b->run(1060, ['enabled' => false, 'rules_enabled' => false]);
    wf_check($t, 'plugin off: every table is emptied, and a reload is requested for the rules that are left',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->reloads === 1 && $b->log === ["allow IPv6 {$n}: plugin off",
            'IPv6 rules: pf still has block on wan, reset on wan; filter reload requested'] && $b->state['reset_until'] === []);

    $b = WfT6Box::refused();
    $b->gateways = [];
    $r = $b->run(1060);
    wf_check($t, 'gateway no longer selected: its tables are emptied in the same run, and nothing of it is kept',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->said("allow IPv6 {$n}: no longer selected") === 1
        && $b->reloads === 1 && array_filter(array_intersect_key($b->state, array_flip(['judgements', 'out', 'action', 'decided',
            'excluded', 'returned', 'refusing', 'kill_pending', 'reset_until', 'said']))) === []);
    $left = !wf6_state_idle($b->state);
    $b->run(1120);
    $left = $left && !wf6_state_idle($b->state) && $b->reloads === 0;
    $b->run(1660);
    wf_check($t, 'the state is not done with while a rule is left in pf, and the reload is asked for again', $left
        && !wf6_state_idle($b->state) && $b->reloads === 1);
    wf_check($t, 'the state is not done with while pf cannot be read', wf6_state_idle(wf6_state_new('b1'))
        && !wf6_state_idle(['unread_since' => 1000] + wf6_state_new('b1')));
    $b->load(WF6_OFF);
    $b->run(1720);
    $idle = wf6_state_idle($b->state);
    $b->run(1780);
    wf_check($t, 'with the rules gone the state is done with, and a further run reads nothing', $idle && $b->calls === [] && $b->asked === 0);

    $b = new WfT6Box(WF6_OFF);
    $b->mode = WF6_OFF;
    $b->run(1000);
    $b->gateways = [];
    $b->run(1060);
    wf_check($t, 'one that never had a rule in pf leaves nothing to look for', $b->calls === ['-vvsTables'] && $b->asked === 0
        && wf6_state_idle($b->state));

    $b = WfT6Box::refused();
    $b->gateways[$n]['interface'] = 'opt3';
    $b->gateways[$n]['if'] = 'igc3';
    $b->load(WF6_BLOCK, 'opt3');
    $b->run(1060);
    wf_check($t, 'gateway moved to another interface: the old interface\'s tables are emptied in the same run, and the new one\'s filled',
        $b->filled('wan') === [0, 0, null] && $b->filled('opt3') === [1, 1, null] && $b->state['refusing'] === ['opt3' => true]
        && $b->state['reset_until'] === []);

    foreach (['a disabled gateway' => ['disabled' => true], 'one without a device' => ['if' => '', 'carrier' => false],
              'one on an interface that is not enabled' => ['interface_on' => false]] as $what => $over) {
        $b = new WfT6Box(WF6_OFF);
        $b->gateways[$n] = $over + $b->gateways[$n];
        $b->run(1000);
        $b->run(1700);
        wf_check($t, "a selected gateway that is disabled, or has no device, asks for no reload: {$what}", $b->reloads === 0
            && $b->changes() === [] && !in_array('refuse', $b->state['action'], true));
    }
    $b = WfT6Box::refused();
    $b->gateways[$n]['interface_on'] = false;
    $b->load(WF6_OFF);
    $r = $b->run(1060);
    wf_check($t, 'the interface is turned off while refused: allowed, and no reload is requested', $b->filled() === [0, 0, null]
        && $r['allow'] === [$n] && $b->reloads === 0 && $b->said("allow IPv6 {$n}: it can have no rule") === 1);
    $b = WfT6Box::refused();
    $b->gateways[$n]['interface_on'] = false;
    $r = $b->run(1060);
    wf_check($t, 'the interface is turned off while refused, with its rules still in pf: the tables are emptied in the same run',
        $b->filled() === [0, 0, null] && $r['allow'] === [$n] && $b->reloads === 1 && $b->state['refusing'] === []
        && $b->state['reset_until'] === []);
    foreach (['disabled' => 'the gateway is disabled', 'monitor_disable' => 'the gateway is no longer monitored',
              'force_down' => 'the gateway is marked as down'] as $flag => $why) {
        $b = WfT6Box::refused();
        $b->gateways[$n][$flag] = true;
        $r = $b->run(1060);
        wf_check($t, "while refused, {$why}: allowed", $b->filled()[0] === 0 && $r['allow'] === [$n]
            && $b->said("allow IPv6 {$n}: {$why}") === 1);
    }

    /* the recovery */
    $b = WfT6Box::refused();
    $b->loss(3.0);
    $b->run(1060);
    $stays = $b->filled() === [1, 1, null] && $b->log === [];
    $b->loss(0.0);
    $r = $b->run(1120);
    wf_check($t, 'recovery: the block table is emptied, and the reset table stays filled for a day',
        $stays && $b->filled() === [0, 1, null] && $b->changes() === [$flush('block')] && $r['allow'] === [$n]
        && $b->state['reset_until'] === ['wan' => 1120 + 86400] && $b->state['refusing'] === []
        && $b->log === ["allow IPv6 {$n}: loss-free"]);
    $b->run(1120 + 86399);
    $day = $b->filled() === [0, 1, null] && $b->state['reset_until'] === ['wan' => 1120 + 86400];
    $b->run(1120 + 86400);
    wf_check($t, 'recovery: after a day the reset table is emptied and its time goes',
        $day && $b->filled() === [0, 0, null] && $b->state['reset_until'] === []);
    $b = WfT6Box::refused();
    $b->loss(0.0);
    $b->run(2000);
    $b->loss(30.0);
    $b->run(3000);
    $b->loss(0.0);
    $b->run(3060);
    wf_check($t, 'recovery: the day counts from the last refusal', $b->state['reset_until'] === ['wan' => 3060 + 86400]);

    /* ended again: what is refused again has new connections */
    $b = WfT6Box::refused();
    $b->load(WF6_OFF);
    $b->run(1060);
    $gone = $b->filled() === [0, 0, null] && $b->did('-k') === [] && $b->reloads === 1;
    $b->load(WF6_BLOCK, 'wan');
    $b->run(1120);
    wf_check($t, 'the rule leaves pf while refused and returns: the connections are ended again',
        $gone && $b->filled() === [1, 1, null] && $b->did('-k') === WF_T_6KILLS);
    $b = WfT6Box::refused();
    $b->tables[wf6_table('block', 'wan')] = 0;
    $b->run(1060);
    wf_check($t, 'a table emptied from outside is filled again, and the connections are ended again',
        $b->changes() === array_merge([$fill('block')], WF_T_6KILLS));
    $b = new WfT6Box();
    $b->tables[wf6_table('block', 'wan')] = 1;
    $b->run(1000);
    wf_check($t, 'a crash between the fill and the save: the connections are ended', $b->did('-k') === WF_T_6KILLS
        && $b->did('-t') === [$fill('reset')]);
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    wf_check($t, 'a kill that fails for one state keeps kill_pending, and the others are ended',
        $b->did('-k') === WF_T_6KILLS && $b->state['kill_pending'] === ['wan' => true]
        && $b->said("IPv6 {$n}: open connections not ended yet (1 of 2 could not be ended)") === 1);
    $b->run(1060);
    $again = $b->did('-k') === WF_T_6KILLS && $b->log === [];
    $b->stuck = [];
    $b->run(1120);
    wf_check($t, 'a kill that fails for one state: the next runs try again, and the failure is said once',
        $again && $b->state['kill_pending'] === [] && $b->log === ["refuse IPv6 {$n}: 2 connections ended"]
        && $b->state['said'] === []);
    $b = new WfT6Box();
    $b->slow = WF6_END_SECONDS + 0.5;
    $b->run(1000);
    $first = $b->did('-k') === [WF_T_6KILLS[0]] && $b->filled() === [1, 1, null] && $b->state['kill_pending'] === ['wan' => true]
        && $b->said("IPv6 {$n}: open connections not ended yet (1 ended, 1 left when the time for this run was used up); "
            . 'the next evaluation tries again') === 1;
    $states = (string)file_get_contents(__DIR__ . '/fixtures/states6.txt');
    $left = substr($states, (int)strpos($states, "\nall ") + 1);
    $b->answers = ['-vvss' => ['out' => $left, 'err' => '', 'rc' => 0]];
    $b->run(1060);
    wf_check($t, 'ending connections takes longer than a run has for it: the rest stays to be done and is said, and the next run goes on',
        $first && $b->changes() === [WF_T_6KILLS[1]] && $b->state['kill_pending'] === [] && $b->state['said'] === []
        && $b->log === ["refuse IPv6 {$n}: 1 connection ended"]);
    $b = new WfT6Box();
    $b->slow = WF6_END_SECONDS / 2 - 0.5;
    $b->run(1000);
    wf_check($t, 'ending connections within the time of a run ends them all', $b->did('-k') === WF_T_6KILLS
        && $b->state['kill_pending'] === []);
    /* the two have one device here, so each has the same two connections to end */
    $b = new WfT6Box();
    $b->load(WF6_BLOCK, 'wan', 'opt2');
    $b->gateways['TUNNEL_IPV6'] = ['interface' => 'opt2'] + $b->gateways[$n];
    $b->slow = WF6_END_SECONDS / 2 + 0.5;
    $b->run(1000);
    wf_check($t, 'the time for ending connections is one for all interfaces: what it does not reach stays to be done and is said',
        $b->did('-k') === WF_T_6KILLS && $b->state['kill_pending'] === ['opt2' => true]
        && $b->said('IPv6 TUNNEL_IPV6: open connections not ended yet (the time for this run is used up); the next evaluation tries again') === 1);
    $garbled = ['out' => "all tcp something else\n", 'err' => '', 'rc' => 0];
    foreach (['the state listing cannot be read' => fn (WfT6Box $b) => $b->answers = ['-vvss' => $failed],
              'the state listing does not parse' => fn (WfT6Box $b) => $b->answers = ['-vvss' => $garbled],
              'ifconfig failed' => fn (WfT6Box $b) => $b->ifconfig = null,
              'ifconfig has no IPv6 address' => fn (WfT6Box $b) => $b->ifconfig = "igc1: flags=1008843<UP> metric 0 mtu 1500\n"]
             as $what => $break) {
        $b = new WfT6Box();
        $break($b);
        $b->run(1000);
        wf_check($t, "nothing is ended and it stays to be done: {$what}", $b->did('-k') === [] && $b->filled() === [1, 1, null]
            && $b->state['kill_pending'] === ['wan' => true] && $b->said("IPv6 {$n}: open connections not ended yet (") === 1);
    }
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    $b->loss(0.0);
    $b->run(1060);
    wf_check($t, 'a recovery drops what was still to be ended', $b->state['kill_pending'] === [] && $b->did('-k') === []);
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    $b->answers = [$flush('block') => $failed];
    $b->loss(0.0);
    $b->run(1060);
    wf_check($t, 'a block table that cannot be emptied is said, ends no connection, and is tried again',
        $b->did('-k') === [] && $b->said('IPv6: pfctl could not change ' . wf6_table('block', 'wan')) === 1);
    $b->answers = [];
    $b->run(1120);
    wf_check($t, 'the next run empties it', $b->filled() === [0, 1, null] && $b->state['refusing'] === [] && $b->state['said'] === []);

    /* a listing without one of the tables, which pfctl can give without an error */
    $b = WfT6Box::refused();
    $b->hidden = [wf6_table('block', 'wan')];
    $b->loss(0.0);
    $b->run(1060);
    wf_check($t, 'a table that the listing lacks while its rule is in pf is emptied by name', $b->filled() === [0, 1, null]
        && $b->did('-t') === [$flush('block')]);
    $b = new WfT6Box();
    $b->hidden = [wf6_table('block', 'wan')];
    $b->run(1000);
    $none = $b->filled() === [0, 1, null] && $b->did('-k') === [];
    $b->hidden = [];
    $b->run(1060);
    wf_check($t, 'a table that the listing lacks is not filled before a listing has it', $none && $b->filled() === [1, 1, null]
        && $b->did('-k') === WF_T_6KILLS);
    $b = WfT6Box::refused();
    $b->hidden = [wf6_table('block', 'wan')];
    $b->run(1060);
    $kept = $b->state['refusing'] === ['wan' => true] && $b->state['kill_pending'] === [] && $b->changes() === [];
    $b->hidden = [];
    $b->run(1120);
    wf_check($t, 'a listing that lacks the filled block table: it still refuses, and no connection is ended a second time',
        $kept && $b->changes() === [] && $b->state['refusing'] === ['wan' => true]);
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    $b->hidden = [wf6_table('block', 'wan')];
    $b->run(1060);
    $kept = $b->state['kill_pending'] === ['wan' => true] && $b->did('-k') === [];
    $b->hidden = [];
    $b->stuck = [];
    $b->run(1120);
    wf_check($t, 'a listing that lacks the filled block table: what was still to be ended is ended later',
        $kept && $b->did('-k') === WF_T_6KILLS && $b->state['kill_pending'] === []);
    $b = new WfT6Box();
    $b->stuck = ['2a160f6b00000000'];
    $b->run(1000);
    $b->hidden = [wf6_table('block', 'wan')];
    $b->answers = [$flush('block') => $failed];
    $b->gateways = [];
    $b->run(1060);
    wf_check($t, 'a listing that lacks the block table, which cannot be emptied, of a gateway that is no longer selected: nothing is ended',
        $b->did('-k') === [] && $b->state['refusing'] === ['wan' => true]);
    $b = new WfT6Box();
    $b->loss(0.0);
    $b->tables['__wanfailover6_block_opt7'] = 1;
    $b->run(1000);
    wf_check($t, 'a filled table of an interface that nothing names is emptied', $b->changes() === [$flush('block', 'opt7')]);

    /* Enabled while lossy */
    $same = ['WAN_A' => wf_t_6wan('wan', WF_MARGINAL, WF_MARGINAL, ['raw_loss' => 2.0])] + $cleanB;
    $b = new WfT6Box(WF6_LOG);
    $b->mode = WF6_LOG;
    $b->run(1000);
    $b->ipv4 = $same;
    $b->run(1060);
    $logged = $b->filled() === [null, null, 1];
    $b->mode = WF6_BLOCK;
    $b->load(WF6_BLOCK, 'wan');
    $r = $b->run(1120);
    wf_check($t, 'Enabled is turned on while lossy, and IPv4 on the same link is marginal: not refused',
        $logged && $b->filled() === [0, 0, 0] && $r['refuse'] === [] && $b->state['decided'][$n] === ['state' => 'same_link', 'via' => null]
        && $b->log === ["IPv6 {$n} is lossy, and so is IPv4 on the same link: not refused"] && $b->state['returned'] === []);
    $b->run(1180);
    $once = $b->log === [];
    $b->ipv4['WAN_A'] = ['held' => true] + $b->ipv4['WAN_A'];
    $r = $b->run(1240);
    wf_check($t, 'Enabled is turned on while lossy: with that IPv4 WAN held it is refused',
        $once && $b->filled() === [1, 1, 0] && $r['refuse'] === [$n]
        && $b->said("refuse IPv6 {$n}: bad, IPv4 goes on over WAN_B") === 1 && $b->state['said'] === []);
    $b = new WfT6Box(WF6_LOG);
    $b->mode = WF6_LOG;
    $b->run(1000);
    $b->ipv4 = $deadB;
    $b->mode = WF6_BLOCK;
    $b->load(WF6_BLOCK, 'wan');
    $b->run(1060);
    wf_check($t, 'Enabled is turned on while lossy and no IPv4 works: not refused, and not taken for a return',
        $b->filled() === [0, 0, 0] && $b->state['returned'] === []
        && $b->log === ["IPv6 {$n} is lossy, and no IPv4 WAN is good enough to use instead: not refused"]);

    /* release holds */
    foreach (['bad' => 30.0, 'marginal' => 3.0] as $reading => $loss) {
        $b = WfT6Box::refused();
        $b->loss($loss);
        $r = $b->run(1060, ['release' => true]);
        $ok = $b->filled() === [0, 1, null] && $r['allow'] === [$n] && $b->state['excluded'] === [$n => true]
            && $b->log === ["allow IPv6 {$n}: release requested"] && $b->state['decided'][$n]['state'] === 'excluded';
        $b->loss(30.0);
        $r = $b->run(1120);
        $ok = $ok && $r['refuse'] === [] && $b->filled()[0] === 0;
        $b->loss(3.0);
        $b->run(1180);
        $ok = $ok && $b->state['excluded'] === [];
        $b->loss(30.0);
        $r = $b->run(1240);
        wf_check($t, "release requested while {$reading}: allowed, not refused again at the next bad reading, and refused again "
            . 'after a marginal one and then a bad one', $ok && $r['refuse'] === [$n] && $b->filled()[0] === 1);
    }
    $b = new WfT6Box();
    $b->loss(0.0);
    $b->run(1000, ['release' => true]);
    $b->loss(30.0);
    $r = $b->run(1060);
    wf_check($t, 'release requested while it is not out excludes nothing', $r['refuse'] === [$n]);

    /* IPv4 */
    $b = WfT6Box::refused();
    $b->ipv4 = $deadB;
    $r = $b->run(1060);
    $ok = $b->filled()[0] === 0 && $r['allow'] === [$n] && $b->log === ["allow IPv6 {$n}: no IPv4 WAN works"]
        && $b->state['returned'] === [$n => true];
    $b->ipv4 = $marginalB;
    $r = $b->run(1120);
    $ok = $ok && $r['refuse'] === [] && $b->filled()[0] === 0 && $b->log === [];
    $b->ipv4 = $cleanB;
    $r = $b->run(1180);
    wf_check($t, 'every IPv4 WAN failed while refused: allowed in the same run, with that WAN marginal it stays allowed, with it clean '
        . 'it is refused again', $ok && $r['refuse'] === [$n] && $b->filled()[0] === 1 && $b->state['returned'] === []);
    $b = WfT6Box::refused();
    $b->ipv4 = $deadB;
    $b->run(1060);
    $b->loss(0.0);
    $b->run(1120);
    $cleared = $b->state['returned'] === [];
    $b->loss(30.0);
    $b->ipv4 = $marginalB;
    $r = $b->run(1180);
    wf_check($t, 'after a clean reading of its own it needs no clean IPv4 WAN any more', $cleared && $r['refuse'] === [$n]);
    $b = WfT6Box::refused();
    $r = $b->run(1060, ['ipv4_broken' => true]);
    $ended = $b->filled()[0] === 0 && $b->log === ["allow IPv6 {$n}: core changed"];
    $r = $b->run(1120, ['ipv4_broken' => true]);
    wf_check($t, 'the IPv4 readings are broken: allowed in the same run, and not refused while that lasts',
        $ended && $r['refuse'] === [] && $b->log === []);

    /* several runs */
    $b = new WfT6Box();
    $starts = 0;
    $returns = 0;
    $restarted = ['WAN_B' => wf_t_6wan('opt1', WF_UNKNOWN, WF_CLEAN, ['raw_loss' => null])];
    foreach ([[0.0, $cleanB], [30.0, $cleanB], [null, $restarted], [null, $restarted], [3.0, $marginalB], [3.0, $cleanB],
              [0.0, $cleanB], [0.0, $cleanB], [3.0, $marginalB]] as $i => [$loss, $ipv4]) {
        $b->loss($loss);
        $b->ipv4 = $ipv4;
        $r = $b->run(1000 + 60 * $i);
        $starts += count($r['refuse']);
        $returns += count($r['allow']);
    }
    wf_check($t, 'out, the monitors restart, marginal, clean: one start and one return', $starts === 1 && $returns === 1
        && $b->filled() === [0, 1, null]);

    /* two gateways */
    $b = new WfT6Box();
    $b->load(WF6_BLOCK, 'wan', 'opt2');
    $b->gateways['TUNNEL_IPV6'] = wf_t_6row('opt2', ['if' => 'gif0', 'has_ipv4' => false]);
    $r = $b->run(1000);
    $first = $r['refuse'] === [$n] && $b->filled('wan') === [1, 1, null] && $b->filled('opt2') === [0, 0, null];
    $b->loss(0.0);
    $b->loss(30.0, 'TUNNEL_IPV6');
    $r = $b->run(1060);
    wf_check($t, 'each gateway has its own tables, and only its own device\'s connections are ended', $first
        && $r['refuse'] === ['TUNNEL_IPV6'] && $r['allow'] === [$n] && $b->filled('wan') === [0, 1, null]
        && $b->filled('opt2') === [1, 1, null] && $b->did('-k') === []
        && $b->said('refuse IPv6 TUNNEL_IPV6: 0 connections ended') === 1);
    $b = new WfT6Box();
    $b->gateways = ['7' => $b->gateways[$n]];
    $r = $b->run(1000);
    wf_check($t, 'a gateway whose name is a number is one like any other', $r['refuse'] === ['7'] && $b->filled() === [1, 1, null]);

    /* reload requests */
    $b = new WfT6Box(WF6_OFF);
    $asked = [];
    for ($at = 0; $at <= 4260; $at += 60) {
        $b->run(10000 + $at);
        if ($b->reloads > 0) {
            $asked[] = $at;
        }
    }
    wf_check($t, 'reload requests: the same missing label asks at 0, 600, 1800 and 4200 s, and not in between', $asked === [0, 600, 1800, 4200]);
    $b->mode = WF6_LOG;
    $b->run(14320);
    wf_check($t, 'reload requests: a changed wanted set asks at once', $b->reloads === 1
        && $b->log[0] === "allow IPv6 {$n}: Enabled is off" && $b->said('IPv6 rules: pf lacks log on wan; filter reload requested') === 1);
    $at = 14320;
    for ($i = 0; $i < 12; $i++) {
        $window = $b->state['reload']['window'];
        $b->run($at += $window);
    }
    wf_check($t, 'reload requests: the window doubles up to six hours', $b->reloads === 1 && $b->state['reload']['window'] === 21600);
    $b->load(WF6_LOG, 'wan');
    $b->run($at + 60);
    $kept = $b->state['reload'] !== null;
    $b->run($at + 21600);
    $forgot = $b->state['reload'] === null;
    $b->load(WF6_OFF);
    $b->run($at + 21660);
    wf_check($t, 'reload requests: once pf has had the rules for the whole window, a rule that is lost again asks at once',
        $kept && $forgot && $b->reloads === 1 && $b->state['reload']['window'] === 600);

    /* the clock */
    $b = WfT6Box::refused();
    $b->run(90000, $drift);
    $b->run(50000, $drift);
    $b->run(50180, $drift);
    wf_check($t, 'a clock set back does not stretch a drift', $b->filled()[0] === 0 && $b->state['out'] === []);
    $b = WfT6Box::refused();
    $b->loss(0.0);
    $b->run(90000);
    $b->run(50000);
    wf_check($t, 'a clock set back does not stretch the reset table\'s day', $b->state['reset_until'] === ['wan' => 50000 + 86400]);

    $b = WfT6Box::refused();
    $b->answers = ['-vvsTables' => $failed];
    $b->run(90000);
    $b->run(50000);
    $b->run(50180);
    wf_check($t, 'a clock set back does not stretch the wait while pf cannot be read', $b->state['out'] === []);
    $b = new WfT6Box(WF6_OFF);
    $b->run(90000);
    $b->run(50000);
    $early = $b->reloads === 0;
    $b->run(50600);
    wf_check($t, 'a clock set back does not stretch the wait for the next reload request', $early && $b->reloads === 1);

    $b = new WfT6Box();
    $b->gateways = [];
    $r = $b->run(1000);
    wf_check($t, 'nothing selected and no file: no call at all, and the state stays new', $b->calls === [] && $b->asked === 0 && $b->log === []
        && $b->reloads === 0 && $r === ['state' => wf6_state_new('b1'), 'refuse' => [], 'allow' => [], 'drift' => []]);
    wf_check($t, 'no replace for a table that the listing lacks, over every case above', WfT6Box::$created === []);
    wf_check($t, 'every state of every case above loads back from its file', WfT6Box::$unshaped === []);

    /* the file */
    $dir = sys_get_temp_dir() . '/wf6_' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    $path = "{$dir}/ipv6.json";
    try {
        $new = wf6_state_new('b1');
        $full = WfT6Box::refused()->state;
        wf_state_save($path, $full);
        wf_check($t, 'state file: one of this boot loads as it was saved', wf6_state_load($path, 'b1') === $full && $full !== $new);
        wf_check($t, 'state file: another boot gives a new state', wf6_state_load($path, 'b2') === wf6_state_new('b2'));
        $ok = true;
        foreach ([['version' => 2], ['out' => [$n => 'now']], ['refusing' => ['wan' => 1]], ['rules' => ['checksum' => '0x1']],
                  ['action' => [$n => 'drop']], ['reload' => ['hash' => 'x', 'at' => 1]], ['judgements' => [$n => []]],
                  ['reset_until' => ['wan' => null]], ['decided' => [$n => ['state' => 'else', 'via' => null]]]] as $wrong) {
            wf_state_save($path, $wrong + $full);
            $ok = $ok && wf6_state_load($path, 'b1') === $new;
        }
        $less = $full;
        unset($less['said']);
        wf_state_save($path, $less);
        $ok = $ok && wf6_state_load($path, 'b1') === $new;
        foreach (['', '{', '[]', '"x"', 'null'] as $text) {
            file_put_contents($path, $text);
            $ok = $ok && wf6_state_load($path, 'b1') === $new;
        }
        wf_check($t, 'state file: another version, a wrong shape, a missing field or no JSON gives a new state', $ok);
        wf_state_save("{$dir}/target", $full);
        unlink($path);
        $missing = wf6_state_load($path, 'b1') === $new;
        symlink("{$dir}/target", $path);
        wf_check($t, 'state file: a missing one and a link give a new state', $missing && wf6_state_load($path, 'b1') === $new);
        unlink($path);

        /* the step as the evaluation calls it */
        $in = fn (WfT6Box $b, array $gateways, ?string $error = null): array => ['now' => 1000, 'boot_id' => 'b1', 'enabled' => true,
            'rules_enabled' => true, 'dry' => false, 'release' => false, 'ipv4_broken' => false, 'drift' => [],
            'ipv6' => ['mode' => WF6_BLOCK, 'gateways' => $gateways, 'duplicates' => [], 'unresolved' => [], 'error' => $error],
            'ipv4' => $b->ipv4];
        $b = new WfT6Box();
        $r = wf6_evaluate($in($b, []), $path, false, $b->io());
        wf_check($t, 'step: nothing selected and no file makes no call and no file',
            $b->calls === [] && !file_exists($path) && $r === ['refuse' => [], 'allow' => []]);
        $r = wf6_evaluate($in($b, $b->gateways), $path, false, $b->io());
        wf_check($t, 'step: a selected gateway is refused, and the state is saved, root\'s alone', $r === ['refuse' => [$n], 'allow' => []]
            && $b->filled() === [1, 1, null] && wf6_state_load($path, 'b1')['refusing'] === ['wan' => true]
            && (fileperms($path) & 07777) === 0600);
        $b->calls = [];
        $r = wf6_evaluate($in($b, $b->gateways), $path, true, $b->io());
        wf_check($t, 'step: while the package is being removed the tables are only emptied',
            $b->filled() === [0, 0, null] && $b->calls === ['-sTables', $flush('block'), $flush('reset')] && $r['refuse'] === []);
        $b->tables[wf6_table('block', 'wan')] = 1;
        $r = wf6_evaluate($in($b, []), $path, false, $b->io());
        $cleaned = $r['allow'] === [$n] && $b->filled() === [0, 0, null] && file_exists($path);
        $b->load(WF6_OFF);
        wf6_evaluate($in($b, []), $path, false, $b->io());
        wf_check($t, 'step: with nothing selected any more, pf is cleaned up and then the file goes', $cleaned && !file_exists($path));
        file_put_contents($path, '{');
        $b->load(WF6_BLOCK, 'wan');
        $b->tables[wf6_table('block', 'wan')] = 1;
        wf6_evaluate($in($b, []), $path, false, $b->io());
        wf_check($t, 'step: nothing selected and a file that does not load: the tables are emptied all the same',
            $b->filled()[0] === 0 && !file_exists($path));
        $b = new WfT6Box();
        $r = wf6_evaluate($in($b, [], 'no such field'), $path, false, $b->io());
        wf_check($t, 'step: settings that cannot be read are said, without a file before', $b->log !== [] && $b->changes() === []);
        unlink($path);
        mkdir($path);
        $b = new WfT6Box();
        $thrown = false;
        try {
            wf6_evaluate($in($b, $b->gateways), $path, false, $b->io());
        } catch (RuntimeException) {
            $thrown = true;
        }
        wf_check($t, 'step: a state that cannot be saved fails before pf is touched', $thrown && $b->calls === []);
        rmdir($path);

        /* a stop without the lock, and an evaluation that fails */
        $b = WfT6Box::refused();
        $b->calls = [];
        wf6_end_outside($path, false, true, false, $b->io());
        $unused = $b->calls === [] && $b->reloads === 0;
        wf6_end_outside($path, true, true, false, $b->io());
        wf_check($t, 'a stop without the lock: the tables are emptied and a reload is requested, when IPv6 is in use',
            $unused && $b->filled() === [0, 0, null] && $b->reloads === 1);
        wf_check($t, 'a stop without the lock: it says in one line what was done for IPv6',
            $b->said('IPv6: the plugin is stopping; its pf tables were emptied, filter reload requested') === 1);
        $b = WfT6Box::refused();
        $b->answers = [$flush('block') => $failed];
        $b->log = [];
        wf6_end_outside($path, true, true, false, ['reload' => fn (): bool => false] + $b->io());
        wf_check($t, 'a stop without the lock: it does not say that something was done when it was not',
            $b->said('IPv6: the plugin is stopping; its pf tables could not all be emptied, filter reload could not be requested') === 1);
        wf_state_save($path, $full);
        $b = WfT6Box::refused();
        wf6_end_outside($path, false, true, true, $b->io());
        wf_check($t, 'a stop that failed: the file is enough to do so, and it goes, so that the next start asks for its rules at once',
            $b->filled() === [0, 0, null] && $b->reloads === 1 && !file_exists($path));
        wf_state_save($path, $full);
        $b = WfT6Box::refused();
        $b->reloads = 0;
        wf6_end_outside($path, false, false, true, $b->io());
        $recent = $b->filled() === [1, 1, null];
        touch($path, time() - WF_UNKNOWN_MAX_SECONDS);
        wf6_end_outside($path, false, false, true, $b->io());
        wf_check($t, 'evaluations that fail: the refusals end once no run has finished for three minutes',
            $recent && $b->filled() === [0, 0, null] && $b->reloads === 0);
        $kept = wf6_state_load($path, 'b1');
        wf_check($t, 'evaluations that fail: once the tables are emptied, the file names no refusal any more',
            $kept['refusing'] === [] && $kept['kill_pending'] === [] && $kept['out'] === $full['out']);
        /* another run has the lock: the file is that run's, whatever this one knows */
        foreach (['evaluations that fail' => false, 'a stop that failed' => true] as $what => $stopping) {
            wf_state_save($path, $full);
            touch($path, time() - WF_UNKNOWN_MAX_SECONDS);
            clearstatcache();
            $was = [(string)file_get_contents($path), fileinode($path), filemtime($path)];
            $b = WfT6Box::refused();
            $b->reloads = 0;
            wf6_end_outside($path, false, $stopping, false, $b->io());
            clearstatcache();
            wf_check($t, "{$what}, while another run has the lock: the tables are emptied, and the file is left to that run",
                $b->filled() === [0, 0, null] && $b->reloads === ($stopping ? 1 : 0)
                && file_exists($path) && $was === [(string)file_get_contents($path), fileinode($path), filemtime($path)]);
        }

        /* what an evaluation asks of the filter, by start or not. Returns the filter reloads it asked for */
        $step = function (WfT6Box $b, int $now, bool $starting) use ($path): int {
            $b->reloads = 0;
            $b->calls = [];
            $ipv4 = $b->ipv4;
            $ipv4['WAN_B']['judgement']['last_settled_at'] = $now;
            wf6_evaluate(['now' => $now, 'ipv4' => $ipv4, 'ipv6' => ['mode' => $b->mode, 'gateways' => $b->gateways, 'duplicates' => [],
                'unresolved' => [], 'error' => null]] + array_diff_key($b->in, ['error' => true]), $path, false, $b->io(), $starting);
            return $b->reloads;
        };
        /* refused at 1060 with the rules asked for at 1000, and then a stop at 1120 that did not get the lock */
        $stopped = function () use ($step, $path): array {
            @unlink($path);
            $b = new WfT6Box(WF6_OFF);
            $asked = $step($b, 1000, true) === 1;
            $b->load(WF6_BLOCK, 'wan');
            $refused = $step($b, 1060, false) === 0 && $b->filled() === [1, 1, null];
            wf6_end_outside($path, true, true, false, $b->io());
            $b->load(WF6_OFF);
            $b->tables = [];
            return [$b, $asked && $refused && (wf6_state_load($path, 'b1')['reload']['at'] ?? null) === 1000];
        };
        [$b, $ready] = $stopped();
        $asked = $step($b, 1180, true);
        $record = wf6_state_load($path, 'b1')['reload'];
        $b->load(WF6_BLOCK, 'wan');
        $again = $step($b, 1240, false);
        wf_check($t, 'a start after a stop without the lock: it asks for its rules in that run, and the next one refuses',
            $ready && $asked === 1 && ($record['at'] ?? null) === 1180 && ($record['window'] ?? null) === WF6_RELOAD_SECONDS
            && $again === 0 && $b->filled() === [1, 1, null] && wf6_state_load($path, 'b1')['refusing'] === ['wan' => true]);
        [$b, $ready] = $stopped();
        wf_check($t, 'an evaluation that is no start waits for the end of the window there', $ready && $step($b, 1180, false) === 0
            && $step($b, 1540, false) === 0 && $step($b, 1600, false) === 1);
        unlink($path);
        $b = new WfT6Box(WF6_OFF);
        $asked = [$step($b, 1000, true)];
        for ($now = 1060; $now <= 2860; $now += 60) {
            $asked[] = $step($b, $now, false);
        }
        wf_check($t, 'a rule that pf never takes: after a start it is asked for again at the end of each window only',
            array_keys(array_filter($asked)) === [0, 10, 30]);
        wf_check($t, 'a rule that pf never takes: another start asks at once, and the evaluations after it wait again',
            [$step($b, 2920, true), $step($b, 2980, false), $step($b, 3460, false), $step($b, 3520, false)] === [1, 0, 0, 1]);
        unlink($path);
        $b = new WfT6Box(WF6_OFF);
        $step($b, 1000, true);
        $b->load(WF6_BLOCK, 'wan');
        $step($b, 1060, false);
        wf_check($t, 'a start with the right rules in pf asks for no reload, and ends no connection again',
            $step($b, 1120, true) === 0 && $b->changes() === [] && $b->filled() === [1, 1, null]
            && wf6_state_load($path, 'b1')['reload'] === null);
        unlink($path);

        /* an error in the step: the tables are emptied and the file follows */
        $busy = ['excluded' => ['TUNNEL_IPV6' => true], 'reset_until' => ['opt2' => 5000], 'refusing' => ['wan' => true],
                 'kill_pending' => ['wan' => true]] + $full;
        wf_state_save($path, $busy);
        $b = WfT6Box::refused();
        $b->log = [];
        wf6_end_failed($path, 2000, $b->io());
        $kept = wf6_state_load($path, 'b1');
        wf_check($t, 'an error in the step: the tables are emptied, the file names no refusal and no connections to end, and the rest stays',
            $b->filled() === [0, 0, null] && $b->log === [] && $kept === array_replace($busy, ['refusing' => [],
                'kill_pending' => [], 'reset_until' => ['opt2' => 5000, 'wan' => 2000 + 86400]]));
        $b->state = $kept;
        $b->loss(0.0);
        $b->run(2060);
        wf_check($t, 'an error in the step, and then a recovery: the reset table is filled for the connections that were quiet',
            $b->filled() === [0, 1, null]);
        $b = WfT6Box::refused();
        $b->state = $kept;
        $b->tables = array_map(fn (): int => 0, $b->tables);
        $b->run(2060);
        wf_check($t, 'an error in the step, and still lossy: refused again, and what got through meanwhile is ended',
            $b->filled() === [1, 1, null] && $b->did('-k') === WF_T_6KILLS && $b->state['reset_until'] === []);
        wf_state_save($path, $busy);
        $was = (string)file_get_contents($path);
        $b = WfT6Box::refused();
        $b->answers = [$flush('block') => $failed];
        wf6_end_failed($path, 2000, $b->io());
        wf_check($t, 'an error in the step: while a table could not be emptied, the file stays as it is',
            file_get_contents($path) === $was);
        file_put_contents($path, '{');
        $b = WfT6Box::refused();
        $b->log = [];
        wf6_end_failed($path, 2000, $b->io());
        $same = file_get_contents($path) === '{' && $b->filled() === [0, 0, null];
        unlink($path);
        wf6_end_failed($path, 2000, $b->io());
        wf_check($t, 'an error in the step: a file that does not load is left alone, and none is made', $same && !file_exists($path)
            && $b->log === []);
        wf_state_save($path, $busy);
        $b->log = [];
        $threw = false;
        try {
            /* root can write everywhere, so the directory becomes a link, which the save refuses */
            rename($dir, "{$dir}.real");
            symlink("{$dir}.real", $dir);
            wf6_end_failed($path, 2000, $b->io());
        } catch (Throwable) {
            $threw = true;
        } finally {
            unlink($dir);
            rename("{$dir}.real", $dir);
        }
        wf_check($t, 'an error in the step: a file that cannot be written is logged and does not throw', !$threw
            && $b->said('IPv6: ') === 1 && wf6_state_load($path, 'b1')['refusing'] === ['wan' => true]);
        unlink($path);
    } finally {
        foreach ([$path, "{$dir}/target"] as $file) {
            if (is_dir($file) && !is_link($file)) {
                rmdir($file);
            } elseif (is_link($file) || file_exists($file)) {
                unlink($file);
            }
        }
        rmdir($dir);
    }

    wf_t_6status($t);

    /* every table */
    $b = WfT6Box::refused();
    $b->tables['__wanfailover6_log_opt9'] = 1;
    $b->calls = [];
    wf6_empty_all($b->io());
    wf_check($t, 'empty all: every table of the plugin\'s, found by name without its statistics, and no other', array_sum($b->tables) === 0
        && $b->calls === ['-sTables', $flush('block'), $flush('reset'), $flush('log', 'opt9')]);
    $b = WfT6Box::refused();
    $b->answers = ['-sTables' => ['out' => wf6_table('block', 'wan') . "\n", 'err' => "pfctl: Device busy\n", 'rc' => 1]];
    wf6_empty_all($b->io());
    wf_check($t, 'empty all: a listing that was cut short still empties what it names, and is said',
        $b->filled() === [0, 1, null] && $b->said('IPv6: the plugin\'s pf tables could not all be emptied') === 1);
    $b = WfT6Box::refused();
    $b->answers = [$flush('block') => $failed];
    wf6_empty_all($b->io());
    wf_check($t, 'empty all: one that fails does not keep the others, and is said',
        $b->filled() === [1, 0, null] && $b->said('IPv6: the plugin\'s pf tables could not all be emptied') === 1);
    $threw = false;
    try {
        wf6_empty_all(['pfctl' => fn (array $args): array => throw new RuntimeException('no pfctl'),
                       'log' => fn (string $line, int $prio) => null] + $b->io());
    } catch (Throwable) {
        $threw = true;
    }
    wf_check($t, 'empty all: never throws', !$threw);
    return wf_tally_report('ipv6run', $t);
});
