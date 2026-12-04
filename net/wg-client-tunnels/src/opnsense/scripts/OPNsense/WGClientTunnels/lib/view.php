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
 * The Tunnels view, shared by `tunnel.php list|status` and the API:
 * managed tunnels derived from core with their clamps and findings (the
 * render-failed and render-fallback findings included, and while the plugin is enabled the
 * core contract's core-contract findings), and the WireGuard instances the
 * plugin does not manage, for Adopt. `pinned` on each tunnel says whether pf holds a plugin
 * pin for it, one that blocks, by the render state (wgct_pins_in_pf()): what the render emits, the footprint's
 * pins while the hook enforces them, none while render-failed shows; a blocking finding's hint
 * then says its pins stay in place (wgct_pin_hint()). A rule that is set to log only gives a finding of its own
 * (wgct_log_only_findings()), by what is saved, not by the render state. A tunnel whose Create or Edit saved but whose apply
 * has not completed carries the apply-pending finding. `held` names
 * the IPv4 gateways whose hold record the health mirror owns. Reads config; writes nothing. The pure helpers below it
 * turn the view into the API's tunnel records and the Tunnels grid's flat rows.
 */

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/apply.php';
require_once __DIR__ . '/mirror.php';

/**
 * @return array{tunnels: list<array>, global: list<array>, unmanaged: list<array{uuid: string, name: string, device: string, enabled: bool, endpoint: string}>, held: list<string>, core: array}
 */
function wgct_tunnel_view(): array {
    $mdl = new \OPNsense\WGClientTunnels\WGClientTunnels();
    $engine = new \OPNsense\WGClientTunnels\Engine();
    $core = wgct_core_snapshot(wgct_automatic_nat_read());
    $managed = wgct_managed();
    $derived = wgct_derive($core, $managed);
    $mssClamp = $mdl->mss_clamp->isEqual('1');
    /* the modes the filter hook renders the rules in: none while the plugin is disabled */
    $switches = wgct_rule_switches($mdl);
    $choices = wgct_rule_choices();
    $modes = wgct_rule_modes($switches, $choices, $managed);
    $pending = wgct_read_apply_pending();
    /* the render state comes first: it decides which pins pf holds, so what `pinned` and the hint may claim */
    $renderState = ['finding' => null, 'pins_from' => 'render', 'rules' => []];
    $renderLib = __DIR__ . '/render.php';
    if (is_readable($renderLib)) {
        require_once $renderLib;
        $fallback = wgct_read_fallback();
        $renderState = wgct_render_state($mdl->enabled->isEqual('1'), wgct_read_rendered(), $fallback,
            $fallback !== null ? wgct_read_footprint() : null);
    }
    $tunnels = [];
    foreach ($derived['tunnels'] as $t) {
        $t['pinned'] = wgct_pins_in_pf($t, $renderState, $modes);
        $t = wgct_pin_hint($t, $t['pinned']);
        $t['clamp'] = wgct_clamp_for($t, $mssClamp);
        array_push($t['findings'], ...wgct_log_only_findings($t, $switches, $choices));
        if (isset($pending[$t['uuid']])) {
            $record = $pending[$t['uuid']];
            $t['findings'][] = wgct_finding('apply-pending', 'saved at ' . date('Y-m-d H:i', $record['at'])
                . "; its {$record['mode']} apply has not completed");
        }
        $tunnels[] = $t;
    }
    $global = $derived['global'];
    if ($renderState['finding'] !== null) {
        $global[] = $renderState['finding'];
    }
    if ($mdl->enabled->isEqual('1')) {
        array_push($global, ...wgct_core_contract_findings(wgct_core_contract()));
    }
    $unmanaged = [];
    foreach ($core['instances'] as $uuid => $inst) {
        if (in_array((string)$uuid, $managed, true)) {
            continue;
        }
        $endpoint = '';
        if (count($inst['peers']) === 1 && isset($core['peers'][$inst['peers'][0]])) {
            $peer = $core['peers'][$inst['peers'][0]];
            $ip = wgct_canon_ip($peer['serveraddress']);
            $endpoint = $ip !== null ? wgct_format_endpoint($ip, $peer['serverport'])
                : $peer['serveraddress'] . ($peer['serverport'] !== '' ? ':' . $peer['serverport'] : '');
        }
        $unmanaged[] = [
            'uuid' => (string)$uuid, 'name' => $inst['name'], 'device' => wgct_device_name($inst['instance']),
            'enabled' => $inst['enabled'], 'endpoint' => $endpoint,
        ];
    }
    return ['tunnels' => $tunnels, 'global' => $global, 'unmanaged' => $unmanaged, 'held' => wgct_engine_holds($engine, $core['gateways'])['owned'], 'core' => $core];
}

/**
 * The tunnel list's global findings for a contract result: core-contract for each drift line, not blocking. A note
 * that core may carry a fix is the maintainer's, not the operator's: core_contract.php logs it and the list leaves
 * it out. Pure.
 *
 * @param array{drift: list<string>, fixed: list<string>} $result wgct_core_contract()
 * @return list<array{code: string, blocking: bool, detail: string, fix: string}>
 */
function wgct_core_contract_findings(array $result): array {
    return array_map(fn (string $line): array => wgct_finding('core-contract', $line), $result['drift']);
}

/* rule type => [finding code, what is set]: what pf holds is for the rule rows to say (wgct_rule_rows()) */
const WGCT_LOG_ONLY_FINDINGS = [
    'wan_pins' => ['pins-log-only', "the plugin's WAN pin rule is set to log only, not to block"],
    'inner_source' => ['nat-only-log-only', "the plugin's rule for only NATed traffic is set to log only, not to block"],
];

/**
 * A finding for each rule type of a tunnel that is set to log only and has a rule: not blocking, its detail names the
 * Enabled box that holds it there, or both. A tunnel with no rule of the type (Create off, unbound, disabled) gets
 * none. Pure.
 *
 * @param array $t derived record
 * @param array<string, array{plugin: bool, option: bool, enabled: bool}> $switches wgct_rule_switches()
 * @param array<string, array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}}> $choices
 *        wgct_rule_choices()
 * @return list<array{code: string, blocking: bool, detail: string, fix: string}>
 */
function wgct_log_only_findings(array $t, array $switches, array $choices): array {
    $choice = $choices[$t['uuid']] ?? wgct_rule_default();
    $modes = wgct_rule_modes($switches, $choices, [$t['uuid']])[$t['uuid']];
    $findings = [];
    foreach (WGCT_LOG_ONLY_FINDINGS as $type => [$code, $what]) {
        if ($modes[$type] !== 'log' || wgct_tunnel_rules($t, $type, 'log') === []) {
            continue;
        }
        $where = match (wgct_rule_held_by($switches[$type]['enabled'], $choice[$type])) {
            ['tunnel'] => 'for this tunnel',
            ['settings'] => 'in Settings',
            default => 'for this tunnel and in Settings',
        };
        $findings[] = wgct_finding($code, "{$what}; Enabled is off {$where}");
    }
    return $findings;
}

/**
 * gateway_status.php's reply as two maps by gateway name. Pure.
 *
 * @param mixed $raw the decoded configd reply -- a JSON boundary, hence mixed; anything but an array is no status
 * @return array{status: array<string, string>, text: array<string, string>} status code and its translated text
 */
function wgct_gateway_status_maps(mixed $raw): array {
    $maps = ['status' => [], 'text' => []];
    if (!is_array($raw)) {
        return $maps;
    }
    $str = fn (mixed $v): string => is_scalar($v) ? (string)$v : '';
    foreach ($raw as $key => $row) {
        $row = is_array($row) ? $row : [];
        $name = is_scalar($row['name'] ?? null) ? (string)$row['name'] : (string)$key;
        $maps['status'][$name] = $str($row['status'] ?? '');
        $maps['text'][$name] = $str($row['status_translated'] ?? ($row['status'] ?? ''));
    }
    return $maps;
}

/**
 * The tunnel list's record of each managed tunnel: the derived record plus the
 * live status of its gateways ('unknown' when gateway_status.php does not list
 * one, null without the gateway), whether the health mirror holds its IPv4
 * gateway, and its outbound NAT sources by interface description. Pure.
 *
 * @param array $view wgct_tunnel_view()
 * @param array{status: array<string, string>, text: array<string, string>} $gw wgct_gateway_status_maps()
 * @return list<array> the tunnel records, with gw4_status, gw4_status_text, gw4_uuid, gw6_status,
 *                     gw6_status_text, gw6_uuid, held and nat_display added
 */
function wgct_tunnel_rows(array $view, array $gw): array {
    $core = $view['core'];
    $held = array_flip($view['held']);
    $natName = fn (string $src): string => wgct_interface_name($core['interfaces'], $src);
    $rows = [];
    foreach ($view['tunnels'] as $t) {
        foreach (['gw4', 'gw6'] as $key) {
            $t[$key . '_status'] = $t[$key] !== null ? ($gw['status'][$t[$key]] ?? 'unknown') : null;
            $t[$key . '_status_text'] = $t[$key] !== null ? ($gw['text'][$t[$key]] ?? 'unknown') : null;
            /* for core's Gateways page deep link, #edit=<uuid> */
            $t[$key . '_uuid'] = $t[$key] !== null ? ($core['gateways'][$t[$key]]['uuid'] ?? '') : '';
        }
        $t['held'] = $t['gw4'] !== null && isset($held[$core['gateways'][$t['gw4']]['uuid'] ?? '']);
        $t['nat_display'] = [
            'inet' => array_map($natName, $t['nat']['inet']),
            'inet6' => array_map($natName, $t['nat']['inet6']),
        ];
        $rows[] = $t;
    }
    return $rows;
}

/* the grid row fields the Tunnels grid searches: its text columns, never uuids or flags */
const WGCT_GRID_SEARCH_FIELDS = [
    'name', 'device', 'interface', 'interface_descr', 'endpoint', 'bound_wan', 'mtu', 'clamp_text',
    'gw4', 'gw4_status_text', 'gw6', 'gw6_status_text', 'monitors_text', 'nat_text', 'groups_text', 'findings_text',
];

/* the unmanaged instance fields (wgct_tunnel_view()'s unmanaged rows) the unmanaged instances grid searches: its
   text columns, never the uuid or the enabled flag */
const WGCT_UNMANAGED_SEARCH_FIELDS = ['name', 'device', 'endpoint'];

/**
 * The status icon's classes for a gateway, the same mapping core's gateway
 * page uses (Routing/Api/SettingsController.php searchGatewayAction): a plug
 * that is red when the status holds "down" (force_down included), orange for
 * loss or delay, green for "none", grey when there is no status. Pure.
 *
 * @param string $status the gateway's raw status ('' when it has none)
 * @return string the icon's classes
 */
function wgct_gateway_label_class(string $status): string {
    if ($status === '' || $status === 'unknown') {
        return 'fa fa-plug text-default';
    }
    if (str_contains($status, 'down')) {
        return 'fa fa-plug text-danger';
    }
    if (str_contains($status, 'loss') || str_contains($status, 'delay')) {
        return 'fa fa-plug text-warning';
    }
    if (str_contains($status, 'none')) {
        return 'fa fa-plug text-success';
    }
    return 'fa fa-plug text-default';
}

/**
 * The Monitors column: the IPv4 monitor, and the IPv6 one or "none" when the tunnel has an IPv6
 * gateway without its own monitor. Pure.
 *
 * @param array $t a derived record (gw4, monitor, gw6, monitor6)
 * @return string
 */
function wgct_monitors_text(array $t): string {
    $parts = [];
    if (($t['gw4'] ?? null) !== null) {
        $parts[] = 'v4 ' . (($t['monitor'] ?? '') !== '' ? $t['monitor'] : 'none');
    }
    if (($t['gw6'] ?? null) !== null) {
        $parts[] = 'v6 ' . (($t['monitor6'] ?? '') !== '' ? $t['monitor6'] : 'none');
    }
    return implode('; ', $parts);
}

/**
 * One flat row of the Tunnels grid: every column a scalar the grid can sort
 * and search on ('' where the record has null), the findings for the badges,
 * and the flags that decide the row's Rebind and Apply commands. Pure.
 *
 * @param array $t a wgct_tunnel_rows() record
 * @return array<string, string|int|bool|list<array>> the grid row
 */
function wgct_grid_row(array $t): array {
    $codes = array_column($t['findings'], 'code');
    $clamp = [];
    foreach (['v4', 'v6'] as $family) {
        if ($t['clamp'] !== null && $t['clamp'][$family] !== null) {
            $clamp[] = $family . ' ' . $t['clamp'][$family];
        }
    }
    $nat = [];
    foreach (['inet' => 'v4', 'inet6' => 'v6'] as $family => $label) {
        if ($t['nat_display'][$family] !== []) {
            $nat[] = $label . ': ' . implode(', ', $t['nat_display'][$family]);
        }
    }
    return [
        'uuid' => $t['uuid'],
        'name' => $t['name'] !== '' ? $t['name'] : $t['uuid'],
        /* '0' mutes the row, as core grids do for a disabled item */
        'enabled' => $t['enabled'] ? '1' : '0',
        'device' => $t['device'],
        'interface' => $t['interface'] ?? '',
        'interface_descr' => $t['interface_descr'],
        'endpoint' => $t['endpoint'],
        'endpoint_family' => $t['endpoint_family'] ?? '',
        'bound_wan' => $t['bound_wan'] ?? '',
        'mtu' => (int)$t['mtu'],
        'clamp_text' => $clamp === [] ? '' : 'MSS ' . implode(' / ', $clamp),
        'gw4' => $t['gw4'] ?? '',
        'gw4_status' => $t['gw4_status'] ?? '',
        'gw4_status_text' => $t['gw4_status_text'] ?? '',
        'gw4_label_class' => $t['gw4'] === null ? '' : wgct_gateway_label_class($t['gw4_status'] ?? ''),
        'gw4_uuid' => $t['gw4_uuid'] ?? '',
        'held' => $t['held'],
        'gw6' => $t['gw6'] ?? '',
        'gw6_status' => $t['gw6_status'] ?? '',
        'gw6_status_text' => $t['gw6_status_text'] ?? '',
        'gw6_label_class' => $t['gw6'] === null ? '' : wgct_gateway_label_class($t['gw6_status'] ?? ''),
        'gw6_uuid' => $t['gw6_uuid'] ?? '',
        'monitors_text' => wgct_monitors_text($t),
        'nat_text' => implode('; ', $nat),
        'groups_text' => implode(', ', $t['groups']),
        'findings' => $t['findings'],
        'findings_text' => implode(' ', $codes),
        'unbound' => in_array('unbound', $codes, true),
        'apply_pending' => in_array('apply-pending', $codes, true),
    ];
}

/**
 * Self-tests for the view's pure helpers. No config, no processes.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_view_selftest(): int {
    $t = ['fail' => 0, 'total' => 0];

    $maps = wgct_gateway_status_maps([
        'k1' => ['name' => 'tun_a', 'status' => 'none', 'status_translated' => 'Online'],
        'tun_b' => ['status' => 'down'],
        'k3' => ['name' => ['not', 'a', 'name'], 'status' => ['x'], 'status_translated' => null],
        'k4' => 'not a row',
    ]);
    wgct_check($t, 'view: a gateway status row is keyed by its name, with its status and translated text',
        $maps['status']['tun_a'] === 'none' && $maps['text']['tun_a'] === 'Online');
    wgct_check($t, 'view: a row without a name is keyed by its key; the text falls back to the status',
        $maps['status']['tun_b'] === 'down' && $maps['text']['tun_b'] === 'down');
    wgct_check($t, 'view: non-scalar name/status values and a non-array row read as empty, never as "Array"',
        $maps['status']['k3'] === '' && $maps['text']['k3'] === '' && $maps['status']['k4'] === '');
    wgct_check($t, 'view: a reply that is not an array is no status at all',
        wgct_gateway_status_maps(null) === ['status' => [], 'text' => []]
        && wgct_gateway_status_maps('Execute error') === ['status' => [], 'text' => []]);

    $tunnel = fn (array $o): array => $o + [
        'uuid' => 'i-a', 'name' => 'tun_a', 'enabled' => true, 'device' => 'wg1', 'interface' => 'opt11',
        'interface_descr' => 'TUN_A', 'endpoint' => '198.51.100.10:51820', 'bound_wan' => 'WAN_A', 'mtu' => 1376,
        'gw4' => 'tun_a', 'gw6' => 'tun_a-ipv6', 'nat' => ['inet' => ['lan', 'hosts_alias'], 'inet6' => ['lan']],
        'groups' => ['g1', 'g2'], 'findings' => [], 'clamp' => ['v4' => 1336, 'v6' => 1316],
    ];
    $view = [
        'tunnels' => [
            $tunnel([]),
            $tunnel([
                'uuid' => 'i-b', 'name' => '', 'enabled' => false, 'device' => 'wg2', 'interface' => null,
                'interface_descr' => '', 'endpoint' => '', 'bound_wan' => null, 'mtu' => 1420, 'gw4' => null, 'gw6' => null,
                'nat' => ['inet' => [], 'inet6' => []], 'groups' => [], 'clamp' => null,
                'findings' => [wgct_finding('unbound', 'x'), wgct_finding('apply-pending', 'y')],
            ]),
        ],
        'held' => ['gw-a-uuid'],
        'core' => [
            'interfaces' => ['lan' => ['descr' => 'LAN'], 'opt11' => ['descr' => 'TUN_A']],
            'gateways' => ['tun_a' => ['uuid' => 'gw-a-uuid'], 'tun_a-ipv6' => ['uuid' => 'gw-a6-uuid']],
        ],
    ];
    $rows = wgct_tunnel_rows($view, ['status' => ['tun_a' => 'none'], 'text' => ['tun_a' => 'Online']]);
    wgct_check($t, 'view: a listed gateway carries its status; an unlisted one reads unknown',
        $rows[0]['gw4_status'] === 'none' && $rows[0]['gw4_status_text'] === 'Online'
        && $rows[0]['gw6_status'] === 'unknown' && $rows[0]['gw6_status_text'] === 'unknown');
    wgct_check($t, 'view: a tunnel without gateways has null statuses and is never held',
        $rows[1]['gw4_status'] === null && $rows[1]['gw6_status_text'] === null && $rows[1]['held'] === false);
    wgct_check($t, 'view: the IPv4 gateway uuid on the held list marks the tunnel held', $rows[0]['held'] === true);
    wgct_check($t, 'view: NAT sources show the interface description, an alias or bare key as itself',
        $rows[0]['nat_display'] === ['inet' => ['LAN', 'hosts_alias'], 'inet6' => ['LAN']]);

    $auto = wgct_tunnel_rows(['tunnels' => [$tunnel(['nat' => ['inet' => ['lan', 'automatic'], 'inet6' => []]])]] + $view, $maps)[0];
    wgct_check($t, 'view: core\'s automatic rules show as automatic beside the other sources',
        $auto['nat_display'] === ['inet' => ['LAN', 'automatic'], 'inet6' => []] && wgct_grid_row($auto)['nat_text'] === 'v4: LAN, automatic');

    $a = wgct_grid_row($rows[0]);
    $b = wgct_grid_row($rows[1]);
    wgct_check($t, 'view: a grid row carries each gateway\'s uuid for core\'s #edit= deep link, empty when there is none',
        $a['gw4_uuid'] === 'gw-a-uuid' && $a['gw6_uuid'] === 'gw-a6-uuid' && $b['gw4_uuid'] === '' && $b['gw6_uuid'] === '');
    wgct_check($t, 'view: a grid row flattens clamps, NAT and groups into sortable text',
        $a['clamp_text'] === 'MSS v4 1336 / v6 1316' && $a['nat_text'] === 'v4: LAN, hosts_alias; v6: LAN'
        && $a['groups_text'] === 'g1, g2' && $a['mtu'] === 1376 && $a['enabled'] === '1');
    wgct_check($t, 'view: a grid row has only scalars outside findings, with empty strings for missing values',
        $b['interface'] === '' && $b['bound_wan'] === '' && $b['gw4'] === '' && $b['gw4_status'] === ''
        && $b['gw6_status_text'] === '' && $b['clamp_text'] === '' && $b['nat_text'] === '' && $b['groups_text'] === ''
        && array_filter($b, fn (mixed $v, string $k): bool => $k !== 'findings' && !is_scalar($v), ARRAY_FILTER_USE_BOTH) === []);
    wgct_check($t, 'view: a nameless tunnel is named by its uuid; a disabled one has enabled 0',
        $b['name'] === 'i-b' && $b['enabled'] === '0');
    wgct_check($t, 'view: the unbound and apply-pending findings set the Rebind and Apply flags, and only they',
        $b['unbound'] === true && $b['apply_pending'] === true && $a['unbound'] === false && $a['apply_pending'] === false
        && $b['findings_text'] === 'unbound apply-pending');
    wgct_check($t, 'view: status icons follow core gateway page colours (down/force_down red, loss/delay orange, none green, else grey)',
        wgct_gateway_label_class('none') === 'fa fa-plug text-success'
        && wgct_gateway_label_class('down') === 'fa fa-plug text-danger'
        && wgct_gateway_label_class('force_down') === 'fa fa-plug text-danger'
        && wgct_gateway_label_class('loss') === 'fa fa-plug text-warning'
        && wgct_gateway_label_class('delay+loss') === 'fa fa-plug text-warning'
        && wgct_gateway_label_class('') === 'fa fa-plug text-default'
        && wgct_gateway_label_class('unknown') === 'fa fa-plug text-default');
    wgct_check($t, 'view: a grid row carries each gateway\'s icon class, and none for a missing gateway',
        $a['gw4_label_class'] === 'fa fa-plug text-success' && $a['gw6_label_class'] === 'fa fa-plug text-default'
        && $b['gw4_label_class'] === '' && $b['gw6_label_class'] === '');
    wgct_check($t, 'view: every searched field is a grid row field',
        array_diff(WGCT_GRID_SEARCH_FIELDS, array_keys($a)) === []);
    wgct_check($t, 'view: the Monitors column names both monitors, "none" for an unmonitored IPv6 gateway',
        wgct_monitors_text(['gw4' => 'tun_a', 'monitor' => '203.0.113.9', 'gw6' => 'tun_a-ipv6', 'monitor6' => '2001:db8:ffff::9'])
            === 'v4 203.0.113.9; v6 2001:db8:ffff::9'
        && wgct_monitors_text(['gw4' => 'tun_a', 'monitor' => '203.0.113.9', 'gw6' => 'tun_a-ipv6', 'monitor6' => '']) === 'v4 203.0.113.9; v6 none');
    wgct_check($t, 'view: an IPv4-only tunnel shows only its IPv4 monitor; the column is searchable',
        wgct_monitors_text(['gw4' => 'tun_a', 'monitor' => '203.0.113.9', 'gw6' => null, 'monitor6' => '']) === 'v4 203.0.113.9'
        && in_array('monitors_text', WGCT_GRID_SEARCH_FIELDS, true));
    $hints = array_map(fn (array $f): string => $f[1], WGCT_FINDINGS);
    wgct_check($t, 'view: no finding sends the operator to the system log, where the plugin no longer logs',
        array_filter($hints, fn (string $h): bool => stripos($h, 'system log') !== false || str_contains($h, 'Log Files > General')) === []);
    wgct_check($t, 'view: the render-failed and core-contract hints name the plugin log page',
        str_contains(WGCT_FINDINGS['render-failed'][1], WGCT_LOG_PAGE) && str_contains(WGCT_FINDINGS['core-contract'][1], WGCT_LOG_PAGE));
    wgct_check($t, 'view: the hint for a deleted instance names both ways to drop it from the list',
        str_contains(WGCT_FINDINGS['instance-missing'][1], 'tunnel.php remove') && str_contains(WGCT_FINDINGS['instance-missing'][1], 'tunnel.php stop-managing'));
    $contract = wgct_core_contract_findings(['drift' => ['route_todo: x changed', 'clamp_scrub: z changed'], 'fixed' => ['far_gw6: y fixed']]);
    wgct_check($t, 'view: each drift line is a core-contract finding, never blocking, and a core fix is no finding',
        array_map(fn (array $f): array => [$f['code'], $f['blocking'], $f['detail']], $contract) === [
            ['core-contract', false, 'route_todo: x changed'], ['core-contract', false, 'clamp_scrub: z changed'],
        ]
        && wgct_core_contract_findings(['drift' => [], 'fixed' => ['far_gw6: y fixed']]) === []
        && str_contains($contract[0]['fix'], WGCT_LOG_PAGE) && str_contains($contract[0]['fix'], 'install a plugin update that matches this core'));

    /* a rule that only logs is shown in the list */
    $switch = ['plugin' => true, 'option' => true, 'enabled' => true];
    $allOn = ['wan_pins' => $switch, 'inner_source' => $switch];
    $settingsLog = array_fill_keys(WGCT_RULE_TYPES, ['enabled' => false] + $switch);
    $logPins = ['i-a' => wgct_rule_with(wgct_rule_default(), 'wan_pins', 'log')];
    $logBoth = ['i-a' => wgct_rule_with($logPins['i-a'], 'inner_source', 'log')];
    $core = wgct_selftest_core();
    $found = fn (array $core, array $switches, array $choices): array
        => wgct_log_only_findings(wgct_derive($core, ['i-a'])['tunnels'][0], $switches, $choices);
    $details = fn (array $findings): array => array_column($findings, 'detail', 'code');
    $one = $found($core, $allOn, $logPins);
    wgct_check($t, 'view: WAN pins at log only => pins-log-only, which blocks nothing and says where to change it',
        $one === [['code' => 'pins-log-only', 'blocking' => false,
            'detail' => "the plugin's WAN pin rule is set to log only, not to block; Enabled is off for this tunnel",
            'fix' => "Firewall rules on the tunnel's row, or Enabled: WAN pins in Settings"]]
        && !wgct_blocked(['findings' => $one])
        && array_column($found($core, $allOn, $logBoth), 'fix', 'code')['nat-only-log-only']
            === "Firewall rules on the tunnel's row, or Enabled: only NATed traffic in Settings");
    wgct_check($t, 'view: the detail names the Enabled box that holds the rule, or both',
        $details($found($core, $settingsLog, [])) === [
            'pins-log-only' => "the plugin's WAN pin rule is set to log only, not to block; Enabled is off in Settings",
            'nat-only-log-only' => "the plugin's rule for only NATed traffic is set to log only, not to block; Enabled is off in Settings"]
        && $details($found($core, $settingsLog, $logBoth)) === [
            'pins-log-only' => "the plugin's WAN pin rule is set to log only, not to block; Enabled is off for this tunnel and in Settings",
            'nat-only-log-only' => "the plugin's rule for only NATed traffic is set to log only, not to block; Enabled is off for this tunnel and in Settings"]);
    $off = ['i-a' => wgct_rule_with(wgct_rule_with($logBoth['i-a'], 'wan_pins', 'off'), 'inner_source', 'off')];
    $unbound = $core;
    $unbound['routes']['r-a']['enabled'] = false;
    $disabled = $core;
    $disabled['instances']['i-a']['enabled'] = false;
    $optionOff = array_fill_keys(WGCT_RULE_TYPES, ['option' => false, 'enabled' => false] + $switch);
    wgct_check($t, 'view: a rule that blocks, Create off, the option off, or a tunnel that is unbound or disabled gives no finding',
        $found($core, $allOn, []) === [] && $found($core, $settingsLog, $off) === [] && $found($core, $optionOff, $logBoth) === []
        && $found($unbound, $allOn, $logBoth) === [] && $found($disabled, $allOn, $logBoth) === []);
    $unassigned = $core;
    unset($unassigned['interfaces']['opt11']);
    wgct_check($t, 'view: a tunnel with no interface has only the WAN pin, so only its finding',
        array_column($found($unassigned, $allOn, $logBoth), 'code') === ['pins-log-only']);
    return wgct_tally_report('view', $t);
}
