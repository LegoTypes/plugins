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
 * The snapshot's pure parsers, and its read of one gateway with played reads (the live collectors need a box and are
 * checked on the VM).
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/parsers.php';

const WF_T_SNAPSHOT = __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/snapshot.php';

/**
 * Calls $use with a directory of empty files that stand in for the core files snapshot.php loads, as the functions tested here
 * call nothing of core's.
 *
 * @param callable(string): void $use
 */
function wf_t_with_core_files(callable $use): void
{
    $dir = sys_get_temp_dir() . '/wf_snapshot_' . bin2hex(random_bytes(6));
    $core = ['config.inc', 'util.inc', 'interfaces.inc', 'plugins.inc.d/dpinger.inc'];
    mkdir($dir . '/plugins.inc.d', 0700, true);
    try {
        foreach ($core as $file) {
            file_put_contents("{$dir}/{$file}", "<?php\n");
        }
        $use($dir);
    } finally {
        foreach ($core as $file) {
            @unlink("{$dir}/{$file}");
        }
        rmdir($dir . '/plugins.inc.d');
        rmdir($dir);
    }
}

/** Loads snapshot.php without OPNsense. */
function wf_t_load_snapshot(): void
{
    if (function_exists('wf_gateway_read')) {
        return;
    }
    wf_t_with_core_files(function (string $dir): void {
        $was = (string)get_include_path();
        try {
            set_include_path($dir . PATH_SEPARATOR . $was);
            require_once WF_T_SNAPSHOT;
        } finally {
            set_include_path($was);
        }
    });
}

/**
 * The runner of pfctl, with PHP programs in its place.
 *
 * @param array{fail: int, total: int} $t
 */
function wf_t_command_run(array &$t): void
{
    $php = fn (string $code): array => [PHP_BINARY, '-n', '-r', $code];
    /* 1 KB of a text's own character and number, so a lost, doubled or moved piece shows */
    $piece = '$p = fn (string $c, int $i): string => str_pad("{$c}{$i} ", 1023, $c) . "\n"; ';
    $text = fn (string $c, int $from, int $to): string
        => implode('', array_map(fn (int $i): string => str_pad("{$c}{$i} ", 1023, $c) . "\n", range($from, $to - 1)));
    $same = function (array $r, string $out, string $err, int $rc = 0): bool {
        if ($r === ['out' => $out, 'err' => $err, 'rc' => $rc]) {
            return true;
        }
        printf("    out %d of %d bytes, err %d of %d bytes, rc %d: %s\n", strlen($r['out']), strlen($out), strlen($r['err']),
            strlen($err), $r['rc'], substr($r['err'], 0, 200));
        return false;
    };
    $resources = fn (): array => [count(get_resources('stream')), count(get_resources('process'))];
    $before = $resources();

    $o = $text('o', 0, 4096);
    $e = $text('e', 0, 1024);
    wf_check($t, 'a command: 4 MB on stdout and 1 MB on stderr, in turns, are each whole and apart', $same(wf_command_run($php($piece
        . 'for ($i = 0; $i < 4096; $i++) { fwrite(STDOUT, $p("o", $i)); if ($i % 4 === 0) { fwrite(STDERR, $p("e", intdiv($i, 4))); } }')), $o, $e));
    wf_check($t, 'a command: 1 MB on stderr before 4 MB on stdout, and the other way round, block nothing',
        $same(wf_command_run($php($piece . 'for ($i = 0; $i < 1024; $i++) { fwrite(STDERR, $p("e", $i)); } '
            . 'for ($i = 0; $i < 4096; $i++) { fwrite(STDOUT, $p("o", $i)); }')), $o, $e)
        && $same(wf_command_run($php($piece . 'for ($i = 0; $i < 4096; $i++) { fwrite(STDOUT, $p("o", $i)); } '
            . 'for ($i = 0; $i < 1024; $i++) { fwrite(STDERR, $p("e", $i)); }')), $o, $e));
    wf_check($t, 'a command: 4 MB on stdout alone and 1 MB on stderr alone are whole',
        $same(wf_command_run($php($piece . 'for ($i = 0; $i < 4096; $i++) { fwrite(STDOUT, $p("o", $i)); }')), $o, '')
        && $same(wf_command_run($php($piece . 'for ($i = 0; $i < 1024; $i++) { fwrite(STDERR, $p("e", $i)); }')), '', $e));
    $two = $text('o', 0, 2) . $text('o', 2, 1026);
    wf_check($t, 'a command: stderr that is closed early does not end stdout, and the other way round',
        $same(wf_command_run($php($piece . 'fwrite(STDERR, "e"); fwrite(STDOUT, $p("o", 0) . $p("o", 1)); fclose(STDERR); usleep(100000); '
            . 'for ($i = 2; $i < 1026; $i++) { fwrite(STDOUT, $p("o", $i)); }')), $two, 'e')
        && $same(wf_command_run($php($piece . 'fwrite(STDOUT, "o"); fwrite(STDERR, $p("o", 0) . $p("o", 1)); fclose(STDOUT); usleep(100000); '
            . 'for ($i = 2; $i < 1026; $i++) { fwrite(STDERR, $p("o", $i)); }')), 'o', $two));
    wf_check($t, 'a command: its exit status is that of one which closed both and went on',
        $same(wf_command_run($php('echo "x"; fclose(STDOUT); fclose(STDERR); usleep(200000); exit(3);')), 'x', '', 3));
    wf_check($t, 'a command: exit statuses 0 and 1, and the number of the signal that ended it',
        $same(wf_command_run(['/bin/sh', '-c', 'echo a; echo b >&2']), "a\n", "b\n")
        && $same(wf_command_run(['/bin/sh', '-c', 'echo a; echo b >&2; exit 1']), "a\n", "b\n", 1)
        && $same(wf_command_run(['/bin/sh', '-c', 'echo a; echo b >&2; kill -9 $$']), "a\n", "b\n", 9)
        && $same(wf_command_run(['/bin/sh', '-c', 'echo a; kill -15 $$']), "a\n", '', 15));
    wf_check($t, 'a command: no shell reads its arguments, and its stdin is empty',
        $same(wf_command_run([...$php('echo json_encode([array_slice($argv, 1), stream_get_contents(STDIN)]);'), '--', 'a b', '$(x)', '']),
            '[["a b","$(x)",""],""]', ''));
    wf_check($t, 'a command that does not exist could not be started, by its name',
        $same(@wf_command_run(['/nonexistent/pfctl', '-sr']), '', 'pfctl: could not be started', -1));

    /* the wait: interrupted it goes on, and when it fails the run has failed */
    $waits = 0;
    $interrupted = function (array $open) use (&$waits): ?array {
        return ++$waits % 2 === 1 ? [] : wf_wait_readable($open);
    };
    wf_check($t, 'a command: a wait that a signal interrupts is no end and no error', $same(wf_command_run($php($piece
        . 'for ($i = 0; $i < 4096; $i++) { fwrite(STDOUT, $p("o", $i)); }'), $interrupted), $o, '') && $waits > 2);
    $pidFile = (string)tempnam(sys_get_temp_dir(), 'wf_t_pid');
    $waits = 0;
    $at = microtime(true);
    $r = wf_command_run($php('file_put_contents(' . var_export($pidFile, true) . ', getmypid()); echo "partial"; sleep(30);'),
        function (array $open) use (&$waits): ?array {
            return ++$waits > 1 ? null : wf_wait_readable($open);
        });
    $pid = (int)file_get_contents($pidFile);
    unlink($pidFile);
    exec("kill -0 {$pid} 2>&1", $said, $gone);
    wf_check($t, 'a command: a wait that fails gives a failed run and no short output, and the command is ended',
        $same($r, '', 'php: its output could not be read', -1) && $waits === 2 && $pid > 0 && $gone !== 0 && microtime(true) - $at < 10);
    wf_check($t, 'a wait is interrupted only by a signal: any other error of stream_select() is a failure',
        wf_select_interrupted('stream_select(): Unable to select [4]: Interrupted system call (max_fd=7)')
        && !wf_select_interrupted('stream_select(): Unable to select [9]: Bad file descriptor (max_fd=4)')
        && !wf_select_interrupted('stream_select(): Unable to select [22]: Invalid argument (max_fd=4)') && !wf_select_interrupted(''));
    if (function_exists('pcntl_alarm')) {
        $alarms = 0;
        pcntl_async_signals(true);
        pcntl_signal(SIGALRM, function () use (&$alarms): void { $alarms++; }, false);
        pcntl_alarm(1);
        $r = wf_command_run($php('echo "a"; sleep(2); echo "b"; fwrite(STDERR, "c");'));
        pcntl_signal(SIGALRM, SIG_DFL);
        wf_check($t, 'a command: a real signal while it is waited for changes nothing', $same($r, 'ab', 'c') && $alarms === 1);
    }
    wf_check($t, 'a command: no stream and no process is left behind', $resources() === $before);

    /* a PHP of its own, as the temporary directory is read once */
    wf_t_with_core_files(function (string $dir) use (&$t): void {
        $code = 'set_include_path(' . var_export($dir, true) . '); require ' . var_export(WF_T_SNAPSHOT, true) . '; '
            . 'echo json_encode([@tempnam(sys_get_temp_dir(), "x"), wf_command_run(["/bin/sh", "-c", "echo a; echo b >&2"])]);';
        exec(escapeshellarg(PHP_BINARY) . ' -d log_errors=0 -d sys_temp_dir=/dev/null -r ' . escapeshellarg($code) . ' 2>&1', $out);
        $ok = $out === ['[false,{"out":"a\n","err":"b\n","rc":0}]'];
        wf_check($t, 'a command runs where no temporary file can be made', $ok);
        if (!$ok) {
            echo '    ', implode("\n    ", $out), "\n";
        }
    });
}

wf_register_suite('snapshot', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $up = "vtnet2: flags=1008843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tinet 198.51.100.148 netmask 0xffffff00 broadcast 198.51.100.255\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active\n";
    $nc = "vtnet1: flags=8843<UP,BROADCAST> metric 0 mtu 1500\n\tmedia: Ethernet autoselect\n\tstatus: no carrier\n";
    wf_check($t, 'ifconfig: active with an address', wf_parse_ifconfig($up) === ['carrier' => true, 'has_ipv4' => true]);
    wf_check($t, 'ifconfig: no carrier, no address', wf_parse_ifconfig($nc) === ['carrier' => false, 'has_ipv4' => false]);
    $wg = "wg9: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420\n\tinet 192.0.2.202 netmask 0xffffffff\n\tgroups: wg wireguard\n";
    wf_check($t, 'ifconfig: an interface that prints no status line (wg, pppoe) is not taken for carrier loss', wf_parse_ifconfig($wg) === ['carrier' => true, 'has_ipv4' => true]);
    wf_check($t, 'route get default', wf_parse_route_get("   route to: default\ndestination: default\n    gateway: 203.0.113.1\n  interface: vtnet1\n")
        === ['destination' => 'default', 'gateway' => '203.0.113.1', 'interface' => 'vtnet1']);
    wf_check($t, 'route get with no route', wf_parse_route_get("route: route has not been found\n") === ['destination' => null, 'gateway' => null, 'interface' => null]);
    wf_check($t, 'route target of a route get', wf_route_get_target(['destination' => 'default', 'gateway' => '203.0.113.1', 'interface' => 'vtnet1']) === '203.0.113.1@vtnet1'
        && wf_route_get_target(['destination' => null, 'gateway' => null, 'interface' => null]) === null);
    wf_check($t, 'kern.boot_id from sysctl -x', wf_parse_boot_id("Format: Length:16 Dump:0x4c8609698ad1a11cdc00cf6eb7d954e1\n") === '4c8609698ad1a11cdc00cf6eb7d954e1');
    wf_check($t, 'kern.boot_id unreadable is empty', wf_parse_boot_id('') === '' && wf_parse_boot_id("sysctl: unknown oid 'kern.boot_id'\n") === '');
    $r = wf_resolve_uuids(['u1', 'u9', ''], ['u1' => 'WAN_A', 'u2' => 'WAN_B']);
    wf_check($t, 'UUIDs resolve to names; unknown ones are reported; empty ignored', $r['names'] === ['WAN_A'] && $r['unresolved'] === ['u9']);
    $rows = ['i1' => ['gateway' => 'gb', 'boot' => 'b500', 'since' => 100], 'i2' => ['gateway' => 'gb', 'boot' => 'b500', 'since' => 200],
             'i3' => ['gateway' => 'ga', 'boot' => 'b400', 'since' => 150]];
    $r = wf_resolve_records($rows, ['ga' => 'WAN_A', 'gb' => 'WAN_B']);
    wf_check($t, '(o9) two records for one gateway keep the newer one; the other is a duplicate',
        $r['holds'] === ['WAN_B' => ['boot' => 'b500', 'since' => 200], 'WAN_A' => ['boot' => 'b400', 'since' => 150]]
        && $r['dupes'] === ['WAN_B'] && $r['stale'] === []);
    $r = wf_resolve_records(['i2' => ['gateway' => 'gb', 'boot' => 'b500', 'since' => 100],
                             'i1' => ['gateway' => 'gb', 'boot' => 'deadbeef', 'since' => 100]], ['gb' => 'WAN_B']);
    wf_check($t, '(o9) records of one gateway with the same since keep the one with the greater item UUID',
        $r['holds'] === ['WAN_B' => ['boot' => 'b500', 'since' => 100]] && $r['dupes'] === ['WAN_B']);
    $r = wf_resolve_records(['i1' => ['gateway' => 'gone', 'boot' => 'b500', 'since' => 100],
                             'i2' => ['gateway' => 'gx', 'boot' => 'b500', 'since' => 100],
                             'i3' => ['gateway' => 'ga', 'boot' => 'b500', 'since' => 100]], ['gx' => "WAN;B\n", 'ga' => 'WAN_A']);
    wf_check($t, 'a record naming no gateway, or a gateway whose name is not a plain token, is stale',
        $r['holds'] === ['WAN_A' => ['boot' => 'b500', 'since' => 100]] && $r['stale'] === ['i1', 'i2'] && $r['dupes'] === []);
    wf_check($t, 'ps pid/etimes output', wf_parse_ps_etimes("  77297    56\n 81140 3600\n") === [77297 => 56, 81140 => 3600]
        && wf_parse_ps_etimes('') === []);
    wf_check($t, 'core rank: position of each managed WAN in core\'s gateway order', wf_core_rank(['Null4', 'WAN_B', 'X', 'WAN_A'], ['WAN_A', 'WAN_B'])
        === ['WAN_A' => 1, 'WAN_B' => 0]);

    /* one gateway's read, against the row the snapshot had for it before both families shared the function, written out */
    wf_t_load_snapshot();
    $gateway = ['uuid' => 'u1', 'gateway' => '203.0.113.1', 'if' => 'vtnet1', 'interface' => 'wan', 'disabled' => '0',
                'monitor_disable' => '0', 'force_down' => '0', 'current_losslow' => '5', 'current_losshigh' => '15',
                'current_time_period' => '30', 'current_interval' => '2', 'current_loss_interval' => '3'];
    $asked = new ArrayObject();
    $reads = fn (bool $socket, int $pid, ?int $age, string $ifconfig): array => [
        'socket' => function (string $path) use ($asked, $socket): bool {
            $asked[] = $path;
            return $socket;
        },
        'pid' => function (string $path) use ($asked, $pid): int {
            $asked[] = $path;
            return $pid;
        },
        'age' => function (int $of) use ($asked, $age): ?int {
            $asked[] = $of;
            return $age;
        },
        'ifconfig' => function (string $if) use ($asked, $ifconfig): string {
            $asked[] = $if;
            return $ifconfig;
        },
    ];
    $row = ['uuid' => 'u1', 'gateway_ip' => '203.0.113.1', 'if' => 'vtnet1', 'route_target' => '203.0.113.1@vtnet1', 'rank' => 0,
            'disabled' => false, 'monitor_disable' => false, 'force_down' => false, 'status' => 'none', 'present' => true,
            'tilde' => false, 'carrier' => true, 'has_ipv4' => true, 'loss' => 0.0, 'sock_age' => 3600, 'losslow' => 5.0,
            'losshigh' => 15.0, 'time_period' => 30, 'interval' => 2, 'loss_interval' => 3];
    $linked = ['carrier' => true, 'has_ipv4' => true];
    /* the old row in its order, then the key that is new */
    $same = fn (array $got, array $want): bool => array_diff_key($got, ['interface' => 1]) === $want && $got['interface'] === 'wan'
        && count($got) === count($want) + 1;
    $r = wf_gateway_read('WAN_A', $gateway, ['status' => 'none', 'loss' => '0.0 %'], $reads(true, 77, 3600, $up));
    wf_check($t, 'gateway read: a clean WAN has the row of before and its interface key, from its own socket, pid file, pid and '
        . 'device in that order',
        $same($r['row'], $row) && $r['socket'] && $r['pid'] && $r['age'] && $r['link'] === $linked
        && $asked->getArrayCopy() === ['/var/run/dpinger_WAN_A.sock', '/var/run/dpinger_WAN_A.pid', 77, 'vtnet1']);
    $r = wf_gateway_read('WAN_A', $gateway, ['status' => 'none', 'loss' => '0.0 %'], $reads(false, 77, 3600, $up));
    wf_check($t, 'gateway read: one without a socket has no window age',
        $same($r['row'], array_replace($row, ['sock_age' => null]))
        && !$r['socket'] && $r['pid'] && $r['age']);
    $r = wf_gateway_read('WAN_A', $gateway, ['status' => 'none', 'loss' => '0.0 %'], $reads(true, 77, null, $up));
    wf_check($t, 'gateway read: one whose pid has no age has no window age either',
        $same($r['row'], array_replace($row, ['sock_age' => null])) && $r['socket'] && $r['pid'] && !$r['age']);
    $r = wf_gateway_read('WAN_A', $gateway, ['status' => 'down', 'loss' => '~'], $reads(true, 77, 12, $up));
    wf_check($t, 'gateway read: loss ~ is no figure',
        $same($r['row'], array_replace($row, ['status' => 'down', 'tilde' => true, 'loss' => null, 'sock_age' => 12])));
    $asked->exchangeArray([]);
    $r = wf_gateway_read('WAN_A', ['disabled' => '1', 'monitor_disable' => '1', 'force_down' => '1', 'interface' => 'wan'], null,
        $reads(true, 0, 5, $nc));
    wf_check($t, 'gateway read: without a status row, a pid or settings it has core\'s defaults, and no pid is asked for its age',
        $same($r['row'], ['uuid' => '', 'gateway_ip' => '', 'if' => '', 'route_target' => '@', 'rank' => 0, 'disabled' => true,
            'monitor_disable' => true, 'force_down' => true, 'status' => 'none', 'present' => false, 'tilde' => false,
            'carrier' => false, 'has_ipv4' => false, 'loss' => null, 'sock_age' => null, 'losslow' => 10.0, 'losshigh' => 20.0,
            'time_period' => 60, 'interval' => 1, 'loss_interval' => 4])
        && !$r['pid'] && !$r['age'] && $r['link'] === ['carrier' => false, 'has_ipv4' => false]
        && count($asked) === 3);

    /* the selected IPv6 gateways */
    $gw6 = fn (string $uuid, string $if, string $interface, array $over = []): array => $over + ['uuid' => $uuid, 'if' => $if,
        'interface' => $interface, 'ipprotocol' => 'inet6', 'gateway' => '2001:db8::1'] + $gateway;
    $all = ['WAN_A' => ['ipprotocol' => 'inet'] + $gateway, 'WAN_A_IPV6' => $gw6('u6', 'vtnet1', 'wan'),
            'WAN_A_IPV6_2' => $gw6('u7', 'vtnet1', 'wan'), 'TUNNEL_IPV6' => $gw6('u8', 'gif0', 'opt2', ['monitor_disable' => '1']),
            'NO_DEVICE' => $gw6('u9', '', 'opt3'), '../x' => $gw6('u10', 'vtnet9', 'opt4')];
    $status = ['WAN_A_IPV6' => ['status' => 'none', 'loss' => '0.0 %'], 'TUNNEL_IPV6' => ['status' => 'none', 'loss' => '~']];
    $instances = ['WAN_A_IPV6' => array_fill_keys(WF_INSTANCE_KEYS, '1')];
    $asked->exchangeArray([]);
    $six = wf_ipv6_read(['u6', 'u9', 'u1', 'u7', 'u10', 'u8', 'gone'], WF6_LOG, $all, ['wan'], $status, $instances, $reads(true, 77, 3600, $up));
    wf_check($t, 'IPv6 read: one gateway per interface in the order of the selection, each as an IPv4 one is read',
        $six['ipv6']['mode'] === WF6_LOG && $six['ipv6']['error'] === null
        && array_keys($six['ipv6']['gateways']) === ['WAN_A_IPV6', 'TUNNEL_IPV6']
        && $six['ipv6']['gateways']['WAN_A_IPV6'] === wf_gateway_read('WAN_A_IPV6', $all['WAN_A_IPV6'], $status['WAN_A_IPV6'],
            $reads(true, 77, 3600, $up))['row'] + ['interface_on' => true]
        && $six['ipv6']['gateways']['TUNNEL_IPV6']['interface_on'] === false
        && $six['ipv6']['gateways']['TUNNEL_IPV6']['interface'] === 'opt2' && $six['ipv6']['duplicates'] === ['WAN_A_IPV6_2']);
    wf_check($t, 'IPv6 read: a UUID without a saved IPv6 gateway, a name that is no plain token and an interface without a device are '
        . 'unresolved, and reach no path and no command',
        $six['ipv6']['unresolved'] === ['u1', 'gone', 'u9', 'u10']
        && preg_grep('/NO_DEVICE|\.\.\/x|vtnet9/', array_map('strval', $asked->getArrayCopy())) === []);
    wf_check($t, 'IPv6 read: monitors that match give no drift', $six['drift'] === []);
    $six = wf_ipv6_read(['u6', 'u8'], WF6_BLOCK, $all, ['wan'], $status, $instances, $reads(false, 77, 3600, $up));
    wf_check($t, 'IPv6 read: a monitored gateway with a pid file and no socket is a drift, and one that is not monitored is none',
        count($six['drift']) === 1 && str_contains($six['drift'][0], 'no dpinger socket'));
    $asked->exchangeArray([]);
    $six = wf_ipv6_read([], WF6_LOG, $all, [], $status, $instances, $reads(true, 77, 3600, $up));
    wf_check($t, 'IPv6 read: with none selected nothing is read', $asked->count() === 0 && $six === ['ipv6' => ['mode' => WF6_LOG,
        'gateways' => [], 'duplicates' => [], 'unresolved' => [], 'error' => null], 'drift' => []]);
    $six = wf_ipv6_try(fn (): array => throw new TypeError("no such \xFF field\n"));
    wf_check($t, 'IPv6 read: one that throws is its error, and nothing else', $six === ['ipv6' => ['mode' => WF6_OFF, 'gateways' => [],
        'duplicates' => [], 'unresolved' => [], 'error' => 'no such ? field?'], 'drift' => []]
        && wf_ipv6_try(fn (): array => ['ipv6' => ['mode' => WF6_LOG], 'drift' => ['x']]) === ['ipv6' => ['mode' => WF6_LOG], 'drift' => ['x']]);
    wf_t_command_run($t);
    return wf_tally_report('snapshot', $t);
});
