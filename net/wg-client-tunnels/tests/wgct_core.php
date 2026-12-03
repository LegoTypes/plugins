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
 * What the library gets from core's own classes, run against the core that is there: the models it reads instead of
 * the raw configuration, and the pf lines core makes of a clamp, of the log-only rules and of outbound NAT rules; and,
 * where there is a pf, that freshness finds every rule in the form pfctl prints it (pfctl -n: nothing is loaded). Reads only; it needs core's
 * tree and its configuration (the disposable test VM, or a container with both staged), so it is no part of `tunnel.php --selftest`.
 *
 * Usage: php wgct_core.php /path/to/scripts
 */

declare(strict_types=1);

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
require_once rtrim((string)($argv[1] ?? ''), '/') . '/lib/writer.php';

$t = ['fail' => 0, 'total' => 0];
$raw = simplexml_load_file('/conf/config.xml');
if ($raw === false) {
    echo "[FAIL] core: /conf/config.xml cannot be read\n";
    exit(1);
}

$configured = [];
foreach ($raw->xpath('/opnsense/ifgroups/ifgroupentry/ifname') ?: [] as $name) {
    $configured[] = (string)$name;
}
$names = wgct_ifgroup_names();
wgct_check($t, 'core: the interface group names are the configured groups and core\'s built-in openvpn, enc0 and wireguard',
    array_diff($configured, $names) === [] && array_diff(['openvpn', 'enc0', 'wireguard'], $names) === []
    && count($names) === count($configured) + 3);
$enabled = $raw->xpath('/opnsense/OPNsense/wireguard/general/enabled') ?: [];
wgct_check($t, 'core: WireGuard\'s enable flag reads as the configuration holds it',
    wgct_wireguard_enabled() === ($enabled !== [] && (string)$enabled[0] === '1'));

/* a clamp rule through core's own rule class, as a filter reload builds it: wg1 is opt11's device, opt12 has none */
$map = ['opt11' => ['if' => 'wg1', 'descr' => 'TUNA']];
$gateways = [];
$clamp = function (string $opt, string $family, int $mss) use (&$map, &$gateways): array {
    $conf = wgct_clamp_rules([['interface' => $opt, 'family' => $family, 'max_mss' => $mss]])[0];
    return [(string)new \OPNsense\Firewall\FilterRule($map, $gateways, $conf), $conf];
};
[$line4, $conf4] = $clamp('opt11', 'inet', 1336);
[$line6, $conf6] = $clamp('opt11', 'inet6', 1316);
wgct_check($t, 'core: renders a clamp as one match rule on the tunnel device, with its scrub, label and description',
    $line4 === "match on wg1 inet proto tcp from {any} to {any} scrub ( max-mss 1336 ) label \"{$conf4['label']}\" # {$conf4['descr']}\n"
    && $line6 === "match on wg1 inet6 proto tcp from {any} to {any} scrub ( max-mss 1316 ) label \"{$conf6['label']}\" # {$conf6['descr']}\n");
[$none] = $clamp('opt12', 'inet', 1336);
wgct_check($t, 'core: comments out a clamp on an interface it does not map, as a disabled one is: no such rule may be wanted',
    $none !== '' && preg_match('/^(?!#)./m', $none) === 0);

/* the log-only rules of a tunnel on opt11, bound to opt1: the same lines as the block rules', but for match and quick */
$map['opt1'] = ['if' => 'igc2', 'descr' => 'WANA'];
$lines = function (array $rules) use (&$map, &$gateways): array {
    $out = [];
    foreach ($rules as $conf) {
        $out[] = (string)new \OPNsense\Firewall\FilterRule($map, $gateways, $conf);
    }
    return $out;
};
$entry = ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'wan_pins', 'interface' => 'opt1', 'family' => 'inet',
    'endpoints' => ['198.51.100.10']];
$log = wgct_log_rules([['type' => 'inner_source', 'interface' => 'opt11', 'family' => 'inet46', 'endpoints' => []] + $entry, $entry,
    ['interface' => ''] + $entry]);
$end = fn (int $i): string => "label \"{$log[$i]['label']}\" # {$log[$i]['descr']}\n";
wgct_check($t, 'core: renders the log-only rules as match out log, without quick, on what the block rules are on',
    $lines($log) === [
        'match out log on wg1 inet from {!(wg1)} to {any} ' . $end(0) . 'match out log on wg1 inet6 from {!(wg1)} to {any} ' . $end(0),
        'match out log on  ! igc2 inet proto udp from {any} to {198.51.100.10} ' . $end(1),
        'match out log inet proto udp from {any} to {198.51.100.10} ' . $end(2),
    ]);
$blocks = wgct_pin_rules(['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']],
    ['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []]);
$conditions = fn (array $text): array => array_map(
    fn (string $l): string => (string)preg_replace(['/^(match out log|block out log quick) /m', '/ label "[^\n]*$/m'], '', $l), $text);
[$logInner, $logWan, $logAnywhere] = $conditions($lines($log));
wgct_check($t, 'core: a log-only rule\'s line matches what its block rule\'s line does',
    $conditions($lines($blocks)) === [$logWan, $logAnywhere, $logInner]);

/* outbound NAT through core's own rule class and model, as a filter reload builds it: a rule has a row exactly when core
 * makes a nat line of it, on the same device and IP version */
$natXml = new \SimpleXMLElement('<opnsense><nat><outbound><mode>hybrid</mode></outbound></nat></opnsense>');
$lineOf = fn (array $conf): string => trim((string)new \OPNsense\Firewall\SNatRule($map, $conf));
$agree = fn (string $line, array $rows, string $family): bool => $rows === []
    ? preg_match('/^(#|no nat )/m', $line) === 1
    : count($rows) === 1 && $rows[0]['loaded']
        && str_starts_with($line, 'nat on wg1 ' . ($family === '' ? '' : "{$family} ") . 'from any ');
$wrong = [];
foreach (['' => [1, ''], '<ipprotocol>inet</ipprotocol>' => [1, 'inet'], '<ipprotocol>inet6</ipprotocol>' => [1, 'inet6'],
    '<disabled>1</disabled>' => [0, ''], '<disabled/>' => [1, ''], '<disabled>0</disabled>' => [1, ''], '<nonat>1</nonat>' => [0, ''],
    '<nonat/>' => [1, ''], '<nonat>0</nonat>' => [1, '']] as $more => [$want, $family]) {
    $root = new \SimpleXMLElement('<opnsense><nat><outbound><mode>hybrid</mode><rule><interface>opt11</interface>'
        . "<source><any>1</any></source><destination><any>1</any></destination>{$more}</rule></outbound></nat></opnsense>");
    $line = $lineOf(\OPNsense\Core\Config::getInstance()->toArray(null, $root->nat->outbound->rule));
    $rows = wgct_nat_rows($root, [], null)['rows'];
    if (count($rows) !== $want || !$agree($line, $rows, $family)) {
        $wrong[] = "{$more}: {$line}";
    }
}
wgct_check($t, 'core: a legacy Outbound rule has a row exactly when core loads it as a nat line', $wrong === []);
$stored = [];
foreach ([[1, 'inet', []], [1, 'inet6', ['ipprotocol' => 'inet6']], [0, '', ['enabled' => '0']],
    [0, '', ['nonat' => '1']]] as [$want, $family, $fields]) {
    $node = (new \OPNsense\Firewall\Filter())->snatrules->rule->Add();
    $node->setNodes($fields + ['interface' => 'opt11', 'source_net' => 'any']);
    $line = $lineOf($node->serialize());
    $stringFields = [];
    foreach (['interface', 'ipprotocol', 'enabled', 'nonat', 'source_net'] as $field) {
        $stringFields[$field] = $node->$field->getValue();
    }
    $rows = wgct_nat_rows($natXml, [$stringFields], null)['rows'];
    if (count($rows) !== $want || !$agree($line, $rows, $family)) {
        $stored[] = json_encode($fields) . ": {$line}";
    }
}
wgct_check($t, 'core: a Source NAT rule has a row exactly when core loads it as a nat line', $stored === []);
foreach (array_merge($wrong, $stored) as $line) {
    echo "      | {$line}\n";
}

/* a rule freshness never finds would be asked for again and again: several endpoints of each IP version, in other
 * notations than pf's, in both forms, with the rules that have none */
if (is_executable('/sbin/pfctl')) {
    $wan = ['inet' => array_map(fn (int $i): string => "198.51.100.{$i}", range(1, 12)),
        'inet6' => ['2001:db8:0:0::10', '2001:DB8:0:0:0:0:0:AB', '2001:0db8:0000::00cd', '2001:db8:0:1:1:1:1:1']];
    $set = ['wan' => [], 'inner' => ['opt11'], 'log' => [['type' => 'inner_source', 'interface' => 'opt11', 'family' => 'inet46',
        'endpoints' => []] + $entry]];
    foreach ($wan as $family => $endpoints) {
        $set['wan'][] = ['wan_if' => 'opt1', 'family' => $family, 'endpoints' => $endpoints];
        $set['wan'][] = ['wan_if' => '', 'family' => $family, 'endpoints' => $endpoints];
        $set['log'][] = ['family' => $family, 'endpoints' => $endpoints] + $entry;
    }
    $rules = wgct_rules($set, [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]]);
    $file = (string)tempnam('/tmp', 'wgct-core.');
    file_put_contents($file, implode('', $lines($rules)));
    $run = wgct_pfctl_run(['-n', '-v', '-f', $file]);
    unlink($file);
    $one = fn (string $line): bool => wgct_missing_labels(array_diff($run['lines'], [$line]), $rules) === 1;
    $pinLines = array_filter($run['lines'], fn (string $line): bool => str_contains($line, ' proto udp '));
    $ok = $run['rc'] === 0 && count($pinLines) === 3 * (12 + 4) && wgct_missing_labels($run['lines'], $rules) === 0
        && array_filter($pinLines, fn (string $line): bool => !$one($line)) === [];
    wgct_check($t, 'core: freshness finds every rule as pf prints it, and misses one when any endpoint\'s line is gone', $ok);
    if (!$ok) {
        echo "      | pfctl exit {$run['rc']}, missing " . wgct_missing_labels($run['lines'], $rules) . ' of ' . count($rules) . "\n      | "
            . implode("\n      | ", array_merge($run['lines'], explode("\n", trim($run['err'])))) . "\n";
    }
}

printf("core: %d/%d passed\n", $t['total'] - $t['fail'], $t['total']);
exit($t['fail'] === 0 ? 0 : 1);
