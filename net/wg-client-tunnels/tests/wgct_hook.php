<?php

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
 * VM test for the filter hook's fallback to the footprint, and for what else the inc registers with core.
 * Root on the disposable test VM only (vm_selftest.sh), never on a firewall. It loads the working tree's
 * plugins.inc.d/wgclienttunnels.inc beside a stub \OPNsense\Firewall\Plugin that only records what is
 * registered, and calls wgclienttunnels_firewall_at() with a temporary library, footprint and run directory,
 * so no plugin state, pf or config is touched. The hook logs to the WireGuard log, so log counts are of the lines between a marker this test
 * logs before the case and a closing one it logs after it and waits for: the hook logs through logger(1) as
 * well, so every line the case caused is in the log before the closing marker, whatever syslog's latency.
 * The cases for a partly present library copy the working tree's lib files into a temporary directory and run
 * the hook in a child process each, since every copy declares the same functions.
 *
 * Usage: php wgct_hook.php /path/to/wgclienttunnels.inc /path/to/lib
 */

namespace OPNsense\Firewall {
    class Plugin
    {
        public array $rules = [];
        public array $anchors = [];
        public bool $throws = false;

        public function registerFilterRule($prio, $conf, $defaults = null)
        {
            if ($this->throws) {
                throw new \RuntimeException('hooktest register failure');
            }
            $this->rules[] = [$prio, $conf];
        }

        public function registerAnchor($name, $type = 'fw', $priority = 0, $placement = 'tail', $quick = false)
        {
            $this->anchors[] = [$name, $type, $priority, $placement];
        }
    }
}

namespace {
    /* core's WireGuard log: the newest two daily files (syslog starts a new one at midnight, and latest.log can
     * still name the old one for a while after that) */
    function hooktest_log_lines(): array
    {
        $files = glob('/var/log/wireguard/wireguard_*.log') ?: [];
        sort($files);
        $lines = [];
        foreach (array_slice($files, -2) as $f) {
            $lines = array_merge($lines, @file($f, FILE_IGNORE_NEW_LINES) ?: []);
        }
        return $lines;
    }

    require_once $argv[1];

    /* child mode: one hook call, printing what it registered */
    if (($argv[2] ?? '') === '--child') {
        $fw = new \OPNsense\Firewall\Plugin();
        wgclienttunnels_firewall_at($argv[3], $argv[4], $argv[5], $fw);
        echo json_encode(['anchors' => $fw->anchors, 'rules' => $fw->rules]), "\n";
        exit(0);
    }
    $treeLib = $argv[2];

    $tally = ['fail' => 0, 'total' => 0];
    function hooktest_check(array &$tally, string $desc, callable $case): void
    {
        try {
            $ok = $case();
        } catch (\Throwable $e) {
            printf("       threw %s: %s\n", get_class($e), $e->getMessage());
            $ok = false;
        }
        $tally['total']++;
        $tally['fail'] += $ok ? 0 : 1;
        printf("[%s] hook: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
    }

    /* the plugin is per node: core's HA sync is offered no section of it */
    hooktest_check($tally, 'no CARP sync is offered', fn (): bool => !function_exists('wgclienttunnels_xmlrpc_sync'));

    $T = rtrim(sys_get_temp_dir(), '/') . '/wgct-hook.' . getmypid();
    mkdir($T, 0700);
    $nolib = "$T/nolib";
    $run = "$T/run";
    $fp = "$T/footprint.json";
    $tag = 'wgct-hooktest-' . getmypid();

    /* a footprint as the render writes it for one tunnel on opt3, clamped, pinned to opt2 and with its inner block */
    $clampRule = [
        'type' => 'match', 'direction' => 'any', 'quick' => false, 'interface' => 'opt3', 'ipprotocol' => 'inet',
        'protocol' => 'tcp', 'scrub' => 'max-mss 1340', 'label' => md5('wgct-mss-opt3-inet-1340'),
        'descr' => 'WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to 1340; it allows and blocks nothing',
    ];
    $wanRule = [
        'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true, 'interface' => 'opt2',
        'interfacenot' => true, 'ipprotocol' => 'inet', 'protocol' => 'udp', 'to' => '192.0.2.10',
        'label' => md5('wgct-pin-wan-opt2-inet'),
        'descr' => 'WireGuard Upstream Tunnels: blocks handshakes of the tunnels bound to this WAN on every other interface',
    ];
    $innerRule = [
        'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true, 'interface' => 'opt3',
        'ipprotocol' => 'inet46', 'from' => 'opt3ip', 'from_not' => true, 'label' => md5('wgct-pin-inner-opt3-opt3ip'),
        'descr' => "WireGuard Upstream Tunnels: only traffic NATed to this tunnel's own address may enter it",
    ];
    /* a second tunnel on opt4, bound to opt2, whose two rule types only log */
    $logInner = [
        'type' => 'match', 'direction' => 'out', 'quick' => false, 'log' => true, 'ipprotocol' => 'inet46',
        'interface' => 'opt4', 'from' => 'opt4ip', 'from_not' => true, 'label' => md5('wgct-log-inner-i-b-opt4'),
        'descr' => 'WireGuard Upstream Tunnels: tun_b: only NATed traffic into the tunnel, log only, blocks nothing',
    ];
    $logWan = [
        'type' => 'match', 'direction' => 'out', 'quick' => false, 'log' => true, 'ipprotocol' => 'inet',
        'interface' => 'opt2', 'interfacenot' => true, 'protocol' => 'udp', 'to' => '192.0.2.11',
        'label' => md5('wgct-log-wan-i-b-opt2-inet'),
        'descr' => 'WireGuard Upstream Tunnels: tun_b: WAN pins, log only, blocks nothing',
    ];
    $record = ['at' => 1760000000, 'rules' => [$clampRule, $wanRule, $innerRule]];
    $legacy = ['at' => 1760000000, 'priority' => 99999, 'anchor' => 'wgclienttunnels_mss',
        'rules' => [$wanRule, $innerRule], 'mss' => ['match on wg1 inet proto tcp all scrub (max-mss 1340)']];
    $expected = [[0, $clampRule], [99999, $wanRule], [99999, $innerRule]];
    $fpAt = date('Y-m-d H:i:s', $record['at']);

    $put = function (string $path, string $content): void {
        @unlink($path);
        file_put_contents($path, $content);
    };
    /* every case starts from an empty run directory */
    $fresh = function () use ($run): void {
        foreach (glob("$run/*") ?: [] as $f) {
            unlink($f);
        }
        @rmdir($run);
    };
    $call = function (string $lib, string $footprint) use ($run): \OPNsense\Firewall\Plugin {
        $fw = new \OPNsense\Firewall\Plugin();
        try {
            wgclienttunnels_firewall_at($lib, $footprint, $run, $fw);
        } catch (\Throwable $e) {
            printf("       the hook threw %s: %s\n", get_class($e), $e->getMessage());
        }
        return $fw;
    };
    /* a marker line in the WireGuard log, unique to this call */
    $marker = function () use ($tag): string {
        $m = $tag . '-' . bin2hex(random_bytes(4));
        exec('/usr/bin/logger -t wireguard -- ' . escapeshellarg('[wgct-hooktest] marker ' . $m));
        return $m;
    };
    /* the WireGuard log lines between this case's marker and a closing one that contain $needle; -1 when either
     * marker is missing after 15 s */
    $count = function (string $m, string $needle) use ($marker): int {
        $end = $marker();
        for ($try = 0; $try < 150; $try++) {
            $lines = hooktest_log_lines();
            $from = null;
            foreach ($lines as $i => $line) {
                if (str_contains($line, 'marker ' . $m)) {
                    $from = $i;
                } elseif (str_contains($line, 'marker ' . $end)) {
                    return $from === null ? -1 : count(array_filter(array_slice($lines, $from + 1, $i - $from - 1),
                        fn (string $l): bool => str_contains($l, $needle)));
                }
            }
            usleep(100000);
        }
        return -1;
    };
    $fallback = fn (): ?array => is_file("$run/fallback.json") ? json_decode((string)file_get_contents("$run/fallback.json"), true) : null;
    $registeredFootprint = fn (\OPNsense\Firewall\Plugin $fw): bool
        => $fw->anchors === [] && $fw->rules === $expected;

    /* a stub library: its wgct_render_firewall() succeeds or fails as $GLOBALS['hooktest_render'] says */
    mkdir("$T/lib");
    file_put_contents("$T/lib/tunnels.php", "<?php\n");
    file_put_contents("$T/lib/render.php", <<<'PHP'
<?php
function wgct_render_firewall($fw, ?callable $wanted = null, ?array &$rendered = null): bool {
    $ok = $GLOBALS['hooktest_render'] === 'ok';
    if ($ok) {
        $fw->registerFilterRule(99999, ['type' => 'block', 'label' => str_repeat('b', 32)]);
    }
    $rendered = ['at' => time(), 'failed' => !$ok, 'error' => $ok ? '' : 'hooktest derivation failure', 'enabled' => true,
        'pins' => ['wan' => [], 'inner' => [], 'log' => []], 'mss' => []];
    return $ok;
}
PHP);
    /* a library whose render.php throws while it loads */
    mkdir("$T/badlib");
    file_put_contents("$T/badlib/tunnels.php", "<?php\n");
    file_put_contents("$T/badlib/render.php", "<?php\nthrow new \\RuntimeException('hooktest load failure');\n");

    /* (k) the library is missing: the rules come from the footprint */
    $fresh();
    $put($fp, json_encode($record));
    mkdir($run, 0700);
    $put("$run/rendered.json", '{}');
    $m = $marker();
    $fw = $call($nolib, $fp);
    hooktest_check($tally, '(k) library missing => every footprint rule is registered, the clamp at priority 0 and the pins at 99999',
        fn (): bool => $registeredFootprint($fw));
    $fb = $fallback();
    hooktest_check($tally, '(k) fallback.json records when, why and which footprint; rendered.json is gone',
        fn (): bool => is_array($fb) && array_keys($fb) === ['at', 'reason', 'footprint_at'] && is_int($fb['at'])
            && $fb['reason'] === 'plugin library missing' && $fb['footprint_at'] === $record['at']
            && !file_exists("$run/rendered.json"));
    hooktest_check($tally, '(k) one warning names the reason and the footprint\'s time',
        fn (): bool => $count($m, "render failed (plugin library missing); enforcing the footprint recorded at $fpAt") === 1);
    hooktest_check($tally, '(k) the run directory and the state files are root\'s alone (0700, 0600)',
        fn (): bool => (fileperms($run) & 0777) === 0700 && (fileperms("$run/fallback.json") & 0777) === 0600
            && (fileperms("$run/fallback.logged") & 0777) === 0600);

    /* (k) the footprint of 3.14, which an upgrade finds until the first render: its anchor holds the clamp.
     * REMOVE WITH 3.14 UPGRADES: (k) goes, with $legacy. */
    $fresh();
    $put("$T/legacy.json", json_encode($legacy));
    $fw = $call($nolib, "$T/legacy.json");
    hooktest_check($tally, '(k) 3.14\'s footprint => its anchor is called and its two rules are registered at the pin priority',
        fn (): bool => $fw->anchors === [['wgclienttunnels_mss', 'fw', 0, 'head']]
            && $fw->rules === [[99999, $wanRule], [99999, $innerRule]] && is_array($fallback()));

    /* (k) the render itself fails: the footprint's rules are registered */
    $fresh();
    $GLOBALS['hooktest_render'] = 'fail';
    $fw = $call("$T/lib", $fp);
    hooktest_check($tally, '(k) a failed render => the footprint\'s rules, and why',
        fn (): bool => $registeredFootprint($fw) && ($fallback()['reason'] ?? null) === 'hooktest derivation failure');

    /* (k) log-only rules in the footprint: a failed render, or no library, leaves each rule in the form it had */
    $hookRules = function (string $lib, array $rules) use ($T, $put, $fresh, $call): array {
        $fresh();
        $put("$T/log.json", json_encode(['at' => 1760000000, 'rules' => $rules]));
        $fw = $call($lib, "$T/log.json");
        return [$fw->anchors, $fw->rules, is_file("$T/run/fallback.json")];
    };
    hooktest_check($tally, '(k) a failed render with a log-only and a block rule in the footprint => exactly those two, types unchanged',
        fn (): bool => $hookRules("$T/lib", [$logWan, $innerRule]) === [[], [[99999, $logWan], [99999, $innerRule]], true]
            && $hookRules($nolib, [$logInner, $wanRule]) === [[], [[99999, $logInner], [99999, $wanRule]], true]);
    hooktest_check($tally, '(k) a footprint of every kind of rule => the clamp at priority 0, the log-only rules and the pins at 99999, in its order',
        fn (): bool => $hookRules($nolib, [$clampRule, $logInner, $logWan, $wanRule, $innerRule]) === [[], [[0, $clampRule],
            [99999, $logInner], [99999, $logWan], [99999, $wanRule], [99999, $innerRule]], true]);
    foreach (['quick' => ['quick' => true], 'not logging' => ['log' => null], 'inbound' => ['direction' => 'in'],
              'with a scrub' => ['scrub' => 'max-mss 1340'], 'without source and destination' => ['from' => null, 'to' => null]]
             as $what => $change) {
        hooktest_check($tally, "(l) a log-only rule $what => the footprint is refused whole",
            function () use ($hookRules, $nolib, $logInner, $logWan, $wanRule, $change): bool {
                $bad = fn (array $conf): array => array_filter(array_replace($conf, $change), fn (mixed $v): bool => $v !== null);
                return $hookRules($nolib, [$wanRule, $bad($logInner)]) === [[], [], false]
                    && $hookRules($nolib, [$wanRule, $bad($logWan)]) === [[], [], false];
            });
    }

    /* (k) the library throws while it loads: caught, the footprint is enforced */
    $fresh();
    $fw = $call("$T/badlib", $fp);
    hooktest_check($tally, '(k) a library that throws while loading => caught, the footprint is enforced',
        fn (): bool => $registeredFootprint($fw) && ($fallback()['reason'] ?? null) === 'hook failed: hooktest load failure');

    /* (k) the empty footprint a disabled render writes: nothing to hold, which is not "no footprint" */
    $fresh();
    $put("$T/empty.json", json_encode(['at' => 1760000000, 'rules' => []]));
    $m = $marker();
    $fw = $call($nolib, "$T/empty.json");
    hooktest_check($tally, '(k) the empty footprint => no rules, and the footprint is what is enforced',
        fn (): bool => $fw->anchors === [] && $fw->rules === []
            && is_array($fallback()) && $count($m, 'enforcing the footprint recorded at') === 1);

    /* (l) a footprint that is a symlink, not root's, oversized or of the wrong shape: nothing is registered */
    $link = "$T/link.json";
    @unlink($link);
    symlink($fp, $link);
    $nonroot = "$T/nonroot.json";
    $put($nonroot, json_encode($record));
    chown($nonroot, 'nobody');
    $big = $record;
    $big['rules'][0]['descr'] = str_repeat('x', 70000);
    $put("$T/big.json", json_encode($big));
    $shape = $record;
    $shape['rules'][1]['quick'] = 1;
    $put("$T/shape.json", json_encode($shape));
    foreach (['a symlink' => $link, 'not root\'s' => $nonroot, 'over 64 KiB' => "$T/big.json",
              'of the wrong shape' => "$T/shape.json"] as $what => $path) {
        $fresh();
        $m = $marker();
        $fw = $call($nolib, $path);
        hooktest_check($tally, "(l) a footprint that is $what => nothing registered, no fallback.json, one \"no footprint\" warning",
            fn (): bool => $fw->rules === [] && $fw->anchors === [] && !file_exists("$run/fallback.json")
                && $count($m, "render failed (plugin library missing); no footprint ($path is not a root-owned regular file of the expected shape), so no pins are enforced") === 1);
    }
    $fresh();
    $m = $marker();
    $fw = $call($nolib, "$T/absent.json");
    hooktest_check($tally, '(l) no footprint at all => nothing registered, one warning naming "no footprint"',
        fn (): bool => $fw->rules === [] && $fw->anchors === []
            && $count($m, 'render failed (plugin library missing); no footprint, so no pins are enforced') === 1);

    /* (m) two filter reloads 1 s apart with the same reason: one warning, and fallback.json keeps its first at */
    $fresh();
    $m = $marker();
    $call($nolib, $fp);
    $first = $fallback();
    sleep(1);
    $fw = $call($nolib, $fp);
    $second = $fallback();
    hooktest_check($tally, '(m) the second call enforces the footprint again',
        fn (): bool => $registeredFootprint($fw));
    hooktest_check($tally, '(m) two calls 1 s apart => fallback.json\'s at is unchanged',
        fn (): bool => is_array($first) && $first === $second);
    hooktest_check($tally, '(m) two calls 1 s apart => one warning',
        fn (): bool => $count($m, 'render failed (plugin library missing); enforcing the footprint') === 1);
    $m2 = $marker();
    $GLOBALS['hooktest_render'] = 'fail';
    $call("$T/lib", $fp);
    hooktest_check($tally, '(m) another reason => a second warning and a new fallback.json',
        fn (): bool => $count($m2, 'render failed (hooktest derivation failure); enforcing the footprint') === 1
            && ($fallback()['reason'] ?? null) === 'hooktest derivation failure' && $fallback()['at'] >= $first['at']);

    /* (n) a later successful render removes the fallback state and logs the recovery once */
    $GLOBALS['hooktest_render'] = 'ok';
    $m = $marker();
    $fw = $call("$T/lib", $fp);
    $call("$T/lib", $fp);
    hooktest_check($tally, '(n) a successful render registers only its own rules',
        fn (): bool => $fw->anchors === [] && count($fw->rules) === 1
            && $fw->rules[0][1]['label'] === str_repeat('b', 32));
    hooktest_check($tally, '(n) fallback.json and fallback.logged are gone',
        fn (): bool => !file_exists("$run/fallback.json") && !file_exists("$run/fallback.logged"));
    hooktest_check($tally, '(n) two successful renders => one "render recovered" line',
        fn (): bool => $count($m, '[wgct-render] render recovered') === 1);

    /* every Throwable on the fallback path is caught: core's registry throwing must not reach core */
    $fresh();
    $m = $marker();
    $escaped = null;
    $fw = new \OPNsense\Firewall\Plugin();
    $fw->throws = true;
    try {
        wgclienttunnels_firewall_at($nolib, $fp, $run, $fw);
    } catch (\Throwable $e) {
        $escaped = $e;
    }
    hooktest_check($tally, 'a Throwable while enforcing the footprint is caught and logged, never thrown into core',
        fn (): bool => $escaped === null && $count($m, 'the footprint fallback failed: hooktest register failure') === 1);

    /* a partly present library: render.php and tunnels.php there, a file further down their require chain missing */
    foreach (['addr.php' => ['render.php', 'tunnels.php'], 'selftest.php' => ['render.php', 'tunnels.php', 'addr.php'],
              'rules.php' => ['render.php', 'tunnels.php', 'addr.php', 'selftest.php']]
             as $missing => $files) {
        $fresh();
        $part = "$T/part-" . basename($missing, '.php');
        @mkdir($part, 0700);
        foreach ($files as $f) {
            copy("$treeLib/$f", "$part/$f");
        }
        $m = $marker();
        $out = [];
        exec('/usr/local/bin/php -d log_errors=0 ' . escapeshellarg(__FILE__) . ' ' . escapeshellarg($argv[1]) . ' --child '
            . escapeshellarg($part) . ' ' . escapeshellarg($fp) . ' ' . escapeshellarg($run) . ' 2>&1', $out, $rc);
        $got = json_decode((string)end($out), true);
        if ($rc !== 0) {
            printf("       the child exited %d: %s\n", $rc, trim(implode(' ', $out)));
        }
        hooktest_check($tally, "a library without $missing => no fatal; the footprint's rules are registered",
            fn (): bool => $rc === 0 && $got === ['anchors' => [], 'rules' => $expected]);
        hooktest_check($tally, "a library without $missing => one warning naming the missing file",
            fn (): bool => $count($m, "render failed (hook failed: plugin library file $missing missing); enforcing the footprint") === 1);
        foreach ($files as $f) {
            @unlink("$part/$f");
        }
        @rmdir($part);
    }

    /* the package removal's marker: the hook registers, reads, writes and logs nothing, library or not */
    $fresh();
    $put($fp, json_encode($record));
    mkdir($run, 0700);
    touch("$run/removing");
    $GLOBALS['hooktest_render'] = 'ok';
    $m = $marker();
    $withLib = $call("$T/lib", $fp);
    $withoutLib = $call($nolib, $fp);
    hooktest_check($tally, 'removal marker => nothing registered, with the library or without it',
        fn (): bool => [$withLib->anchors, $withLib->rules, $withoutLib->anchors, $withoutLib->rules] === [[], [], [], []]);
    hooktest_check($tally, 'removal marker => no state written: the run directory holds the marker alone, the footprint is kept',
        fn (): bool => array_map('basename', glob("$run/*") ?: []) === ['removing'] && is_file($fp));
    hooktest_check($tally, 'removal marker => nothing logged',
        fn (): bool => $count($m, 'enforcing the footprint') === 0 && $count($m, 'no footprint') === 0);
    @unlink("$run/removing");

    $fresh();
    foreach (['footprint.json', 'link.json', 'nonroot.json', 'big.json', 'shape.json', 'empty.json', 'legacy.json', 'log.json'] as $f) {
        @unlink("$T/$f");
    }
    foreach (['lib', 'badlib'] as $d) {
        @unlink("$T/$d/render.php");
        @unlink("$T/$d/tunnels.php");
        @rmdir("$T/$d");
    }
    @rmdir($T);

    printf("hook: %d/%d passed\n", $tally['total'] - $tally['fail'], $tally['total']);
    exit($tally['fail'] === 0 ? 0 : 1);
}
