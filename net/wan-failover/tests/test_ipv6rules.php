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
 * The firewall rules for IPv6: their confs, which gateways get them, and the hook's body, which never throws. The hook
 * is driven with a stand-in for core's firewall plugin registry, so the suite runs anywhere. The text that core renders
 * from the confs needs an OPNsense.
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/constants.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/ipv6rules.php';

/** What the stand-in extends where core's own class is not there. */
class WfTFirewallPlugin
{
}

/**
 * A stand-in for core's firewall plugin registry that only records what is registered, in one list, so its order shows.
 * Its constructor skips the parent's, which reads the configuration. The parent is core's own class on an OPNsense.
 *
 * @return \OPNsense\Firewall\Plugin&object{calls: list<array{string, mixed, mixed, mixed}>, ruleThrowsOn: ?string,
 *     tableThrowsOn: ?string}
 */
function wf_t_fw(): \OPNsense\Firewall\Plugin
{
    $loader = '/usr/local/opnsense/mvc/script/load_phalcon.php';
    if (is_file($loader)) {
        require_once $loader;
    }
    if (!class_exists('OPNsense\Firewall\Plugin')) {
        class_alias('WfTFirewallPlugin', 'OPNsense\Firewall\Plugin');
    }
    return new class extends \OPNsense\Firewall\Plugin {
        /**
         * ['table', name, persist, file] or ['rule', priority, conf, defaults]
         *
         * @var list<array{string, mixed, mixed, mixed}>
         */
        public array $calls = [];

        /** a rule with this label is refused, as core may refuse one */
        public ?string $ruleThrowsOn = null;

        /** a table with this name is refused */
        public ?string $tableThrowsOn = null;

        public function __construct()
        {
        }

        public function registerTable($name, $persist = false, $file = null)
        {
            if ($name === $this->tableThrowsOn) {
                throw new \RuntimeException("table\nrefused");
            }
            $this->calls[] = ['table', $name, $persist, $file];
        }

        /**
         * @param int $prio
         * @param array<string, string|bool> $conf
         * @param ?array<string, string|bool> $defaults
         * @param string $origin
         */
        public function registerFilterRule($prio, $conf, $defaults = null, $origin = 'default')
        {
            if ($conf['label'] === $this->ruleThrowsOn) {
                throw new \RuntimeException("rule\nrefused");
            }
            $this->calls[] = ['rule', $prio, $conf, $defaults];
        }
    };
}

/**
 * One run of the hook's body on a stand-in.
 *
 * @param callable(): array{enabled: bool, mode: string, gateways: list<array{name: string, interface: string}>} $wanted
 * @return array{calls: list<array{string, mixed, mixed, mixed}>, logged: list<string>, threw: bool}
 */
function wf_t_render(callable $wanted, ?string $ruleThrowsOn = null, ?string $tableThrowsOn = null): array
{
    $fw = wf_t_fw();
    $fw->ruleThrowsOn = $ruleThrowsOn;
    $fw->tableThrowsOn = $tableThrowsOn;
    $logged = [];
    $threw = false;
    try {
        wf6_render_firewall($fw, $wanted, function (string $msg) use (&$logged): void {
            $logged[] = $msg;
        });
    } catch (\Throwable) {
        $threw = true;
    }
    return ['calls' => $fw->calls, 'logged' => $logged, 'threw' => $threw];
}

/**
 * One run of the hook file's wanfailover_firewall(), in a php of its own, so that the plugin's library is not loaded yet.
 * The file is a copy of the tree's with two paths changed: the library it loads is $lib, and what it calls for logger(1)
 * writes its arguments to a file.
 *
 * @param string $lib the library's path, which need not exist
 * @return array{rc: int, out: string, logged: string} out: what the child printed, with the calls the hook registered
 */
function wf_t_hook_file(string $dir, string $lib): array
{
    $hook = (string)file_get_contents(__DIR__ . '/../src/etc/inc/plugins.inc.d/wanfailover.inc');
    $said = $dir . '/logged';
    $logger = $dir . '/logger';
    file_put_contents($logger, "#!/bin/sh\necho \"\$@\" >> " . escapeshellarg($said) . "\n");
    chmod($logger, 0700);
    $paths = ['/usr/local/opnsense/scripts/OPNsense/WanFailover/lib/ipv6rules.php' => $lib, '/usr/bin/logger' => $logger];
    foreach ($paths as $from => $to) {
        if (substr_count($hook, $from) !== 1) {
            return ['rc' => -1, 'out' => "the hook file does not name {$from} once", 'logged' => ''];
        }
        $hook = str_replace($from, $to, $hook);
    }
    file_put_contents($dir . '/hook.inc', $hook);
    file_put_contents($dir . '/run.php', '<?php
        namespace OPNsense\Firewall {
            class Plugin
            {
                public int $calls = 0;
                public function registerTable(string $name): void
                {
                    $this->calls++;
                }
                public function registerFilterRule(int $prio, array $conf): void
                {
                    $this->calls++;
                }
            }
        }
        namespace {
            require ' . var_export($dir . '/hook.inc', true) . ';
            $fw = new \OPNsense\Firewall\Plugin();
            wanfailover_firewall($fw);
            echo "returned, registered ", $fw->calls;
        }');
    @unlink($said);
    $out = [];
    $rc = 0;
    exec(escapeshellarg(PHP_BINARY) . ' -d log_errors=0 ' . escapeshellarg($dir . '/run.php') . ' 2>&1', $out, $rc);
    return ['rc' => $rc, 'out' => implode("\n", $out), 'logged' => is_file($said) ? (string)file_get_contents($said) : ''];
}

wf_register_suite('ipv6rules', function (): int {
    $t = ['fail' => 0, 'total' => 0];

    /* the settings' two boxes */
    wf_check($t, 'wf6_mode: Create and Enabled block, Create alone logs, without Create there is nothing',
        wf6_mode(true, true) === 'block' && wf6_mode(true, false) === 'log' && wf6_mode(false, true) === 'off'
        && wf6_mode(false, false) === 'off');
    wf_check($t, 'wf6_kinds: none, the log rule, or the block and the reset rule in that order',
        wf6_kinds('off') === [] && wf6_kinds('log') === ['log'] && wf6_kinds('block') === ['block', 'reset']);

    /* the confs, written out here apart from the code */
    $a = ['name' => 'WAN_A_IPV6', 'interface' => 'wan'];
    $b = ['name' => 'TUNNEL_IPV6', 'interface' => 'opt1'];
    $common = fn (string $kind, string $if): array => ['interface' => $if, 'direction' => 'out', 'ipprotocol' => 'inet6',
        'from' => '(self)', 'from_not' => true, 'disablereplyto' => true, 'to' => "<__wanfailover6_{$kind}_{$if}>",
        'label' => md5("wf6-{$kind}-{$if}")];
    $logConf = fn (string $name, string $if): array => $common('log', $if) + ['type' => 'match', 'quick' => false,
        'log' => true, 'descr' => "WAN Failover: IPv6 while {$name} is lossy, log only, blocks nothing"];
    $blockConf = fn (string $name, string $if): array => $common('block', $if) + ['type' => 'reject', 'quick' => true,
        'log' => true, 'descr' => "WAN Failover: refuse IPv6 while {$name} is lossy"];
    $resetConf = fn (string $name, string $if): array => $common('reset', $if) + ['type' => 'reject', 'quick' => true,
        'protocol' => 'tcp', 'flags' => 'A/A',
        'descr' => "WAN Failover: reset IPv6 connections that {$name} refused while they were quiet"];
    /* the same keys with the same values and types, in any order */
    $same = function (array $got, array $want): bool {
        $sorted = function (array $confs): array {
            foreach ($confs as &$conf) {
                ksort($conf);
            }
            return $confs;
        };
        return $sorted($got) === $sorted($want);
    };
    wf_check($t, 'wf6_rule_confs: block gives the refusing rule, then the reset rule, key for key',
        $same(wf6_rule_confs('block', [$a]), [$blockConf('WAN_A_IPV6', 'wan'), $resetConf('WAN_A_IPV6', 'wan')]));
    wf_check($t, 'wf6_rule_confs: log gives one rule that is neither quick nor a block, key for key',
        $same(wf6_rule_confs('log', [$a]), [$logConf('WAN_A_IPV6', 'wan')]));
    wf_check($t, 'wf6_rule_confs: off gives none, and neither does an empty list',
        wf6_rule_confs('off', [$a, $b]) === [] && wf6_rule_confs('block', []) === []);
    wf_check($t, 'wf6_rule_confs: two gateways in their order, each with its kinds in order',
        $same(wf6_rule_confs('block', [$b, $a]), [$blockConf('TUNNEL_IPV6', 'opt1'), $resetConf('TUNNEL_IPV6', 'opt1'),
            $blockConf('WAN_A_IPV6', 'wan'), $resetConf('WAN_A_IPV6', 'wan')]));

    /* labels and tables */
    $labels = fn (): array => array_merge(...array_map(fn (string $kind): array => [wf6_label($kind, 'wan'),
        wf6_label($kind, 'opt1')], ['block', 'reset', 'log']));
    $sixLabels = $labels();
    wf_check($t, 'wf6_label: 32 hex digits, different for each kind and interface, the same on a second call',
        count(preg_grep('/\A[0-9a-f]{32}\z/', $sixLabels)) === 6 && count(array_unique($sixLabels)) === 6
        && $labels() === $sixLabels);
    wf_check($t, 'wf6_table: named by the kind and the interface key',
        wf6_table('reset', 'opt10') === '__wanfailover6_reset_opt10');
    wf_check($t, 'wf6_tables_fit: a key of 10 characters gives names of at most 31, one of 11 does not',
        strlen(wf6_table('block', 'abcdefghij')) === 31 && wf6_tables_fit('abcdefghij') && !wf6_tables_fit('abcdefghijk'));

    /* one gateway per interface */
    $row = fn (string $name, string $interface, string $if, bool $disabled = false, bool $on = true): array => ['name' => $name,
        'interface' => $interface, 'if' => $if, 'disabled' => $disabled, 'interface_on' => $on];
    $first = $row('WAN_A_IPV6', 'wan', 'igc0');
    $second = $row('WAN_A_IPV6_2', 'wan', 'igc0');
    $third = $row('TUNNEL_IPV6', 'opt1', 'gif0');
    wf_check($t, 'wf6_per_interface: the first of two gateways on one interface is used, the other is a duplicate',
        wf6_per_interface([$first, $second, $third]) === ['use' => [$first, $third], 'duplicates' => ['WAN_A_IPV6_2']]);
    $off = $row('WAN_A_IPV6', 'wan', 'igc0', true);
    $bare = $row('WAN_A_IPV6', 'wan', '');
    wf_check($t, 'wf6_per_interface: a first one that is disabled or has no device leaves the interface to the second',
        wf6_per_interface([$off, $second, $third]) === ['use' => [$second, $third], 'duplicates' => ['WAN_A_IPV6']]
        && wf6_per_interface([$bare, $second, $third]) === ['use' => [$second, $third], 'duplicates' => ['WAN_A_IPV6']]);
    $off2 = $row('WAN_A_IPV6_2', 'wan', 'igc0', true);
    wf_check($t, 'wf6_per_interface: with both disabled, the first',
        wf6_per_interface([$off, $off2]) === ['use' => [$off], 'duplicates' => ['WAN_A_IPV6_2']]);
    $more = $first + ['judgement' => 'clean'];
    wf_check($t, 'wf6_per_interface: the other keys of a row are kept, and no row gives nothing',
        wf6_per_interface([$more])['use'] === [$more] && wf6_per_interface([]) === ['use' => [], 'duplicates' => []]);
    wf_check($t, 'wf6_per_interface: the gateways used are in the order given, not in that of their interfaces',
        wf6_per_interface([$off, $third, $second])['use'] === [$third, $second]);

    /* the gateways that get rules */
    wf_check($t, 'wf6_rule_gateways: a disabled gateway, an empty device, a name or a key that is no plain token and a '
        . 'key that is too long are left out, the others keep their order',
        wf6_rule_gateways([
            $third, $row('OFF_IPV6', 'opt2', 'igc2', true), $row('BARE_IPV6', 'opt3', ''),
            $row("NAME_IPV6\n", 'opt4', 'igc4'), $row('KEY_IPV6', 'opt5 x', 'igc5'), $row('KEYEND_IPV6', "opt6\n", 'igc6'),
            $row('LONG_IPV6', 'averylongkey', 'igc7'), $first,
        ]) === [$b, $a]);
    wf_check($t, 'wf6_rule_gateways: a gateway on an interface that is not enabled gets none, as core drops a rule there',
        wf6_rule_gateways([$row('WAN_A_IPV6', 'wan', 'igc0', false, false), $third]) === [$b]);
    wf_check($t, 'wf6_no_rule: why a gateway can have no rule, and null for one that gets some',
        array_map('wf6_no_rule', [$first, $off, $row('WAN_A_IPV6', 'wan', ''), $row('WAN_A_IPV6', 'wan', 'igc0', false, false),
            $row('WAN A', 'wan', 'igc0'), $row('WAN_A_IPV6', 'Wan', 'igc0'), $row('WAN_A_IPV6', 'opt12345678', 'igc0')])
            === [null, 'disabled', 'interface', 'interface', 'name', 'name', 'name']);
    wf_check($t, 'wf6_rule_gateways: one gateway per interface, the one wf6_per_interface() uses',
        wf6_rule_gateways([$first, $second, $third]) === [$a, $b]
        && wf6_rule_gateways([$off, $second]) === [['name' => 'WAN_A_IPV6_2', 'interface' => 'wan']]);

    /* the selection, read from the gateway records as core gives them */
    $record = fn (string $uuid, string $interface, string $if, string $disabled = '0', string $proto = 'inet6'): array
        => ['uuid' => $uuid, 'interface' => $interface, 'if' => $if, 'disabled' => $disabled, 'ipprotocol' => $proto];
    $records = ['WAN_A' => $record('u1', 'wan', 'igc0', '0', 'inet'), 'WAN_A_IPV6' => $record('u2', 'wan', 'igc0'),
        'TUNNEL_IPV6' => $record('u3', 'opt1', 'gif0', '1'), 'WAN_B_IPV6' => ['interface' => 'opt2', 'if' => 'igc1',
        'ipprotocol' => 'inet6']];
    wf_check($t, 'wf6_rows: the selected gateways in the selection\'s order, without one that is gone, IPv4 or not saved',
        wf6_rows(['u3', 'u9', 'u1', 'u2', ''], $records, ['wan', 'opt1']) === [$row('TUNNEL_IPV6', 'opt1', 'gif0', true), $first]);
    wf_check($t, 'wf6_rows: each row has whether its interface is enabled',
        wf6_rows(['u3', 'u2'], $records, ['wan']) === [$row('TUNNEL_IPV6', 'opt1', 'gif0', true, false), $first]);
    wf_check($t, 'wf6_interfaces_on: the interfaces that have enable at all, as core\'s filter reads them',
        wf6_interfaces_on(new \SimpleXMLElement('<interfaces><wan><enable>1</enable><if>igc0</if></wan><opt1><if>gif0</if></opt1>'
            . '<opt2><enable/></opt2></interfaces>')) === ['wan', 'opt2']
        && wf6_interfaces_on(new \SimpleXMLElement('<interfaces/>')) === []);

    /* the hook's body */
    $want = fn (string $mode, bool $enabled = true): callable => fn (): array => ['enabled' => $enabled, 'mode' => $mode,
        'gateways' => [$a, $b]];
    $table = fn (string $kind, string $if): array => ['table', "__wanfailover6_{$kind}_{$if}", false, null];
    $rule = fn (array $conf): array => ['rule', 99998, $conf, null];
    /* the rules as wf6_rule_confs() has them, which the cases above hold to the written-out ones */
    $logs = wf6_rule_confs('log', [$a, $b]);
    $blocks = wf6_rule_confs('block', [$a, $b]);
    $r = wf_t_render(fn (): array => ['enabled' => true, 'mode' => 'log', 'gateways' => [$a]]);
    wf_check($t, 'wf6_render_firewall: log registers one table by its name only, then one rule at 99998',
        $r === ['calls' => [$table('log', 'wan'), $rule($logs[0])], 'logged' => [], 'threw' => false]);
    $r = wf_t_render($want('block'));
    wf_check($t, 'wf6_render_firewall: block registers a table and a rule for each kind, gateway by gateway',
        $r === ['calls' => [$table('block', 'wan'), $rule($blocks[0]), $table('reset', 'wan'), $rule($blocks[1]),
            $table('block', 'opt1'), $rule($blocks[2]), $table('reset', 'opt1'), $rule($blocks[3])], 'logged' => [],
            'threw' => false]);
    $nothing = ['calls' => [], 'logged' => [], 'threw' => false];
    wf_check($t, 'wf6_render_firewall: not enabled, or Create off, registers nothing',
        wf_t_render($want('block', false)) === $nothing && wf_t_render($want('log', false)) === $nothing
        && wf_t_render($want('off')) === $nothing);
    $r = wf_t_render(fn (): array => throw new \RuntimeException("settings\nunreadable"));
    wf_check($t, 'wf6_render_firewall: settings that cannot be read register nothing and log one line',
        $r === ['calls' => [], 'logged' => ['IPv6 rules not written: settings; unreadable'], 'threw' => false]);
    $r = wf_t_render($want('log'), md5('wf6-log-wan'));
    wf_check($t, 'wf6_render_firewall: a rule that is refused does not cost the next one, and is one line that names it',
        $r['calls'] === [$table('log', 'wan'), $table('log', 'opt1'), $rule($logs[1])] && !$r['threw']
        && $r['logged'] === ['IPv6 rule "WAN Failover: IPv6 while WAN_A_IPV6 is lossy, log only, blocks nothing" not '
            . 'written: rule; refused']);
    $r = wf_t_render($want('log'), null, '__wanfailover6_log_wan');
    wf_check($t, 'wf6_render_firewall: a table that is refused costs its own rule only',
        $r['calls'] === [$table('log', 'opt1'), $rule($logs[1])] && !$r['threw']
        && $r['logged'] === ['IPv6 rule "WAN Failover: IPv6 while WAN_A_IPV6 is lossy, log only, blocks nothing" not '
            . 'written: table; refused']);

    /* the hook file, when the library it loads is not there, does not parse, or throws */
    $dir = sys_get_temp_dir() . '/wf_hook_' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    try {
        $libs = ['missing' => null, 'broken' => "<?php\nfunction wf6_render_firewall(\n",
                 'throwing' => "<?php\nthrow new \\RuntimeException(\"library\\nthrew\");\n",
                 'failing' => "<?php\nfunction wf6_render_firewall(object \$fw): void\n{\n    throw new \\RuntimeException('the body threw');\n}\n"];
        $runs = [];
        foreach ($libs as $name => $text) {
            if ($text !== null) {
                file_put_contents("{$dir}/{$name}.php", $text);
            }
            $runs[$name] = wf_t_hook_file($dir, "{$dir}/{$name}.php");
        }
        $says = ['missing' => 'plugin library missing', 'broken' => "Unclosed '('", 'throwing' => 'library threw',
                 'failing' => 'the body threw'];
        foreach ($says as $name => $why) {
            $r = $runs[$name];
            $ok = $r['rc'] === 0 && $r['out'] === 'returned, registered 0' && substr_count($r['logged'], "\n") === 1
                && str_starts_with($r['logged'], '-t wanfailover -p local4.err -- IPv6 rules not written: ' . $why);
            wf_check($t, "wanfailover_firewall: with its library {$name} it returns, registers nothing and logs one line", $ok);
            if (!$ok) {
                printf("    exit %d, output: %s\n    logged: %s\n", $r['rc'], $r['out'], $r['logged']);
            }
        }
    } finally {
        foreach (glob($dir . '/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($dir);
    }

    return wf_tally_report('ipv6rules', $t);
});
