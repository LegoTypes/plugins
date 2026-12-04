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
 * Tunnel derivation. Core config is the only
 * source of truth: a managed tunnel is assembled from its WireGuard instance
 * and peer, the interface assignment of its device, the /32 or /128 route to
 * its endpoint, the gateways on its interface, outbound NAT and the gateway
 * groups, every time it is needed. The plugin stores only which instances it
 * manages. wgct_core_snapshot() reads config through models (the render
 * snapshot reads the static routes raw: wgct_core_render_snapshot()); every
 * other function here is pure over that snapshot.
 */

use OPNsense\Core\Config;

/* checked first, as every require in the filter hook's chain is (render.php) */
if (!is_readable(__DIR__ . '/addr.php')) {
    throw new \RuntimeException('plugin library file addr.php missing');
}
require_once __DIR__ . '/addr.php';

/* WireGuard's MTU when neither the instance nor the interface sets one. */
const WGCT_DEFAULT_MTU = 1420;

/* where the plugin logs: core's WireGuard log, which takes the program name "wireguard" (wgct_log) */
const WGCT_LOG_PAGE = 'VPN > WireGuard > Log File';

/**
 * The logger(1) command that logs one plugin line to core's WireGuard log. Core's filter matches the
 * program name "wireguard" and cannot be extended by a plugin; logger sets that name without touching the
 * calling process's ident, which openlog() would do to core processes this runs in (the filter hook, the
 * controllers). Newlines fold into "; " so a message stays one line.
 */
function wgct_log_command(int $priority, string $message): string {
    $levels = [
        LOG_EMERG => 'emerg', LOG_ALERT => 'alert', LOG_CRIT => 'crit', LOG_ERR => 'err',
        LOG_WARNING => 'warning', LOG_NOTICE => 'notice', LOG_INFO => 'info', LOG_DEBUG => 'debug',
    ];
    $line = trim((string)preg_replace('/\s*\R\s*/', '; ', $message));
    return '/usr/bin/logger -t wireguard -p user.' . ($levels[$priority] ?? 'notice') . ' -- ' . escapeshellarg($line);
}

function wgct_log(int $priority, string $message): void {
    exec(wgct_log_command($priority, $message) . ' > /dev/null 2>&1');
}

/* finding code => [blocking, where it is fixed] */
const WGCT_FINDINGS = [
    'instance-missing' => [true, 'the managed WireGuard instance was deleted; Stop managing in the tunnel list (tunnel.php stop-managing) drops it'
        . ' from the managed list and names a gateway that stays marked down; Remove (tunnel.php remove) only drops it'],
    'not-assigned' => [true, 'Interfaces > Assignments: assign the wgN device'],
    'interface-disabled' => [true, "Interfaces > the tunnel's interface: enable it"],
    'not-single-peer' => [true, 'VPN > WireGuard > Instances: exactly one peer'],
    'endpoint-unsupported' => [true, 'VPN > WireGuard > Peers: an IPv4 or global IPv6 server address (typed bare, without brackets)'],
    'ambiguous-gateway' => [true, 'System > Gateways: one gateway per family on the tunnel interface'],
    'unbound' => [false, 'Rebind in the tunnel list (tunnel.php rebind), or System > Routes: a /32 (IPv4) or /128 (IPv6) route to the endpoint via a WAN gateway'],
    'stale-route' => [false, 'Rebind in the tunnel list offers to delete it with its kernel route; or re-point or remove it on System > Routes'],
    'wan-unavailable' => [false, 'System > Gateways, Interfaces: enable the bound gateway and its interface, or bind to a saved, enabled gateway of the endpoint\'s family;'
        . ' while this lasts, WAN pins that block can stop the tunnel'],
    'ipv6-incomplete' => [false, 'Instances and System > Gateways: IPv6 tunnel address and IPv6 gateway together'],
    'mtu-override' => [false, 'Interfaces > wgN: clear MTU or match the instance MTU'],
    'mtu-too-small' => [false, "VPN > WireGuard > Instances (or Interfaces > the tunnel's interface): the MTU is too small to clamp TCP MSS; set it to at least 1280"],
    'legacy-mss' => [false, "Interfaces > the tunnel's interface: an MSS value is set by hand"],
    'nat-missing' => [false, 'Firewall > NAT > Source NAT: rules on the tunnel interface (Create adds them from a template tunnel or the NAT sources)'],
    'monitor-shared' => [false, 'System > Gateways: a monitor IP nothing else uses'],
    'ipv6-unmonitored' => [false, 'Edit the tunnel: set an IPv6 monitor'],
    'ipv6-monitor-config' => [false, 'Edit the tunnel and save its IPv6 monitor again (it resets the monitor route setting and copies the IPv4 thresholds)'],
    'sentinel-missing' => [false, 'Settings > Check default-route exclusion (tunnel.php ensure-sentinel) creates the NO_DEFAULT4 and NO_DEFAULT6 gateways that keep the tunnels out of the default route'],
    'render-failed' => [false, WGCT_LOG_PAGE . ': the plugin could not build its firewall rules at the last reload; they are missing until the next reload succeeds'],
    'render-fallback' => [false, WGCT_LOG_PAGE . ': the plugin could not build its firewall rules at the last reload, so pf keeps the pins it last put in place; the next reload that succeeds replaces them'],
    'pins-log-only' => [false, "Firewall rules on the tunnel's row, or Enabled: WAN pins in Settings"],
    'nat-only-log-only' => [false, "Firewall rules on the tunnel's row, or Enabled: only NATed traffic in Settings"],
    'apply-pending' => [false, 'Apply in the tunnel list (tunnel.php apply UUID) runs the apply the saved change still needs: Create or Edit saved this tunnel but its apply did not complete'],
    'core-value-invalid' => [false, 'The named settings hold a value core would not accept (a restored or hand-edited configuration): correct or delete the entry under System > Gateways, Interfaces > Assignments, Firewall > Aliases or VPN > WireGuard > Instances; the plugin ignores the value until then'],
    'core-contract' => [false, WGCT_LOG_PAGE . ': a core update changed an internal the plugin copies, so the part of the plugin that copies it may not match core; install a plugin update that matches this core'],
];

/*
 * The priority of the WAN pin and inner-source rules, the log-only ones before the blocks (wgct_rules()), so they see
 * the packets the blocks see: the top of core's early automatic band
 * (sort_order "0nnnnn", after core's own early rules at 1, 5 and 10000 and before every floating rule
 * at 200000), so pf evaluates them where it did at 100000 while core's Rules page files them under
 * "Automatically generated rules". At 100000 the rows fell in band 1, which the page has no group for,
 * and it showed no rules at all.
 */
const WGCT_PIN_PRIORITY = 99999;

/*
 * The priority of the MSS clamp's match rules: before core's first rule (priority 1). A match rule decides nothing, but
 * it only applies to a packet that reaches it, and a quick rule before it would end the evaluation first.
 */
const WGCT_CLAMP_PRIORITY = 0;

/* the largest max-mss pf takes: one above it would fail the load of core's whole ruleset */
const WGCT_MAX_MSS = 65535;

/**
 * @param string $code   key of WGCT_FINDINGS
 * @param string $detail what was found
 * @param ?string $fix   overrides the table's fix text, when the finding needs a more specific hint
 * @return array ['code', 'blocking', 'detail', 'fix']
 */
function wgct_finding($code, $detail, ?string $fix = null) {
    [$blocking, $tableFix] = WGCT_FINDINGS[$code];
    return ['code' => $code, 'blocking' => $blocking, 'detail' => $detail, 'fix' => $fix ?? $tableFix];
}

/* appended to a blocking finding's hint where pf still holds a pin that blocks for the tunnel (wgct_pins_in_pf());
 * plain text */
const WGCT_PINS_KEPT_HINT = '; its firewall pins stay in place while this stands';

/**
 * A tunnel with a blocking finding is shown but skipped by the health mirror, the route set and the IPv6
 * prime. Its WAN pins, inner-source block and MSS clamp stay.
 *
 * @param array $tunnel derived record
 * @return bool
 */
function wgct_blocked(array $tunnel) {
    foreach ($tunnel['findings'] as $f) {
        if ($f['blocking']) {
            return true;
        }
    }
    return false;
}

/**
 * Whether the render emits at least one rule that blocks for the tunnel, so an unbound tunnel, switched-off pins or
 * pins that only log never claim a pin. Pure.
 *
 * @param array $t     derived record
 * @param array<string, array<string, string>> $modes wgct_rule_modes()
 * @return bool
 */
function wgct_pinned(array $t, array $modes): bool {
    return wgct_pin_rules(wgct_pin_set(['tunnels' => [$t]], $modes)) !== [];
}

/**
 * Whether the footprint pf enforces holds a pin for the tunnel: a WAN rule blocking one of its endpoints (on any
 * interface form), or the inner-source block on its interface. A rule that only logs is no pin. Pure.
 *
 * @param array $t     derived record
 * @param array $rules the footprint's rules
 * @return bool
 */
function wgct_footprint_pinned(array $t, array $rules): bool {
    $endpoints = array_column($t['pins']['wan'], 0);
    foreach ($rules as $rule) {
        if (($rule['type'] ?? null) !== 'block') {
            continue;
        }
        if (isset($rule['from'])) {
            if ($t['interface'] !== null && ($rule['interface'] ?? null) === $t['interface']
                && $rule['from'] === $t['interface'] . 'ip') {
                return true;
            }
        } elseif (isset($rule['to']) && array_intersect(explode(',', $rule['to']), $endpoints) !== []) {
            return true;
        }
    }
    return false;
}

/**
 * Whether pf holds a plugin pin for the tunnel, one that blocks, by the render state (wgct_render_state()): the
 * render's pins under the modes, the footprint's, or none while render-failed shows. Pure; the views' `pinned`.
 *
 * @param array $t     derived record
 * @param array $state wgct_render_state()
 * @param array<string, array<string, string>> $modes wgct_rule_modes()
 * @return bool
 */
function wgct_pins_in_pf(array $t, array $state, array $modes): bool {
    return match ($state['pins_from']) {
        'footprint' => wgct_footprint_pinned($t, $state['rules']),
        'none' => false,
        default => wgct_pinned($t, $modes),
    };
}

/**
 * The tunnel with WGCT_PINS_KEPT_HINT appended to each blocking finding's hint when it is pinned; unchanged
 * otherwise. Pure.
 *
 * @param array $t      derived record
 * @param bool  $pinned wgct_pins_in_pf()
 * @return array the record
 */
function wgct_pin_hint(array $t, bool $pinned): array {
    if (!$pinned) {
        return $t;
    }
    foreach ($t['findings'] as $i => $f) {
        if ($f['blocking']) {
            $t['findings'][$i]['fix'] = $f['fix'] . WGCT_PINS_KEPT_HINT;
        }
    }
    return $t;
}

/**
 * @param string $value comma-separated list
 * @return array trimmed, non-empty items
 */
function wgct_split_csv($value) {
    return array_values(array_filter(array_map('trim', explode(',', (string)$value)), 'strlen'));
}

/**
 * Every element at $path below $root, in document order. Pure. A missing step
 * yields an empty list (SimpleXML iterates a missing child zero times), so
 * optional sections -- legacy <filter>, <nat><outbound> -- need no isset().
 *
 * @param \SimpleXMLElement $root the config root, or any element
 * @param string            ...$path child element names
 * @return list<\SimpleXMLElement>
 */
function wgct_xml_list(\SimpleXMLElement $root, string ...$path): array {
    $nodes = [$root];
    foreach ($path as $step) {
        $next = [];
        foreach ($nodes as $node) {
            foreach ($node->{$step} as $child) {
                $next[] = $child;
            }
        }
        $nodes = $next;
    }
    return $nodes;
}

/*
 * The shapes core's own models enforce (Gateways.xml and GatewayGroups.xml name Mask, AliasNameField, interface
 * assignment keys), applied again to everything a restored config.xml can carry into a pf line, a route or a
 * device name. The model masks do not run on a restored file. "D" keeps a trailing
 * newline from passing "$".
 */
const WGCT_GATEWAY_NAME_MASK = '/^[a-zA-Z0-9_-]{1,32}$/D';
const WGCT_INTERFACE_KEY_MASK = '/^[a-z0-9]+$/D';
/* an interface group's key is its name: core's GroupNameField (Firewall/FieldTypes/GroupNameField.php, lines 57-64)
 * allows letters, digits and underscores, at most 15 characters, and no leading or trailing digit */
const WGCT_INTERFACE_GROUP_MASK = '/^[a-zA-Z_]([a-zA-Z0-9_]{0,13}[a-zA-Z_])?$/D';
const WGCT_INTERFACE_DEVICE_MASK = '/^[a-zA-Z0-9_.-]*$/D';
/* AliasNameField's own shape: a letter, or an underscore before a letter, then up to 29 more word characters */
const WGCT_ALIAS_NAME_MASK = '/^([a-zA-Z]|(([_a-zA-Z][a-zA-Z0-9]|[a-zA-Z][_a-zA-Z0-9])[_a-zA-Z0-9]{0,29}))$/D';
/* the per-interface network aliases core itself adds to the model (__lan_network, __GroupA_network, ...), which the
 * field's user-facing mask would refuse: "__", a valid interface key, "_network" */
const WGCT_ALIAS_INTERNAL_MASK = '/^__(.+)_network$/D';
/* a WireGuard instance's name: core's Server.xml allows these characters, 1 to 64 of them */
const WGCT_INSTANCE_NAME_MASK = '/^[0-9A-Za-z._-]{1,64}$/D';
/* a uuid as core's models write them, in either case: what names a WireGuard instance or a static route in a request,
 * on the command line and in the plugin's own records */
const WGCT_UUID_MASK = '/^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$/D';

/**
 * @param mixed $v a value from a request, the command line or a state file
 * @return bool a uuid
 */
function wgct_valid_uuid(mixed $v): bool {
    return is_string($v) && preg_match(WGCT_UUID_MASK, $v) === 1;
}

/**
 * @param mixed $v a value read from config
 * @return bool a gateway or gateway group name core accepts
 */
function wgct_valid_gateway_name(mixed $v): bool {
    return is_string($v) && preg_match(WGCT_GATEWAY_NAME_MASK, $v) === 1;
}

/**
 * The rule for a gateway name an API request sends on to a command line: a name core accepts that does not start
 * with "-". Core allows the leading "-", and a gateway named so still derives, shows and binds; it only cannot be
 * named in such a request.
 *
 * @param mixed $v a value from a request
 * @return bool
 */
function wgct_request_gateway_name(mixed $v): bool {
    return is_string($v) && wgct_valid_gateway_name($v) && !str_starts_with($v, '-');
}

/**
 * @param mixed $v a value read from config
 * @return bool an interface assignment key (wan, lan, opt1, ...) or an interface group name
 */
function wgct_valid_interface_key(mixed $v): bool {
    return is_string($v) && (preg_match(WGCT_INTERFACE_KEY_MASK, $v) === 1 || preg_match(WGCT_INTERFACE_GROUP_MASK, $v) === 1);
}

/**
 * @param mixed $v a value read from config
 * @return bool an alias name core accepts
 */
function wgct_valid_alias_name(mixed $v): bool {
    if (!is_string($v)) {
        return false;
    }
    return preg_match(WGCT_ALIAS_NAME_MASK, $v) === 1
        || (preg_match(WGCT_ALIAS_INTERNAL_MASK, $v, $m) === 1 && wgct_valid_interface_key($m[1]));
}

/**
 * @param mixed $v a value read from config
 * @return bool a wgN device name
 */
function wgct_valid_wg_device(mixed $v): bool {
    return is_string($v) && preg_match('/^wg[0-9]+$/D', $v) === 1;
}

/**
 * @param string $instance a WireGuard instance number from the snapshot
 * @return string wgN, or '' for an instance without a valid number (the derivation's "no device")
 */
function wgct_device_name(string $instance): string {
    return $instance !== '' ? 'wg' . $instance : '';
}

/**
 * @param mixed $v a value read from config or derived from it
 * @param bool  $allowEmpty whether '' passes
 * @return bool a bare IPv4 or IPv6 address, or an IPv6 address with a link-scope zone
 */
function wgct_valid_ip_field(mixed $v, bool $allowEmpty = false): bool {
    if (!is_string($v)) {
        return false;
    }
    if ($v === '') {
        return $allowEmpty;
    }
    $bare = preg_replace('/%[A-Za-z0-9_.]+$/D', '', $v);
    return $bare !== null && filter_var($bare, FILTER_VALIDATE_IP) !== false;
}

/**
 * The snapshot with every value core would reject removed. Pure, so the self-tests reach it with
 * hand-built input; wgct_core_snapshot() hands it the raw values. What fails is dropped or blanked, and 'invalid'
 * names each affected field once, never the value, because findings reach the GUI.
 *
 *  - instance numbers that are not all digits become '' (the derivation's "no device")
 *  - gateways and gateway groups whose name fails core's mask, and gateways whose interface key does, are dropped;
 *    a failing group member is dropped from its group
 *  - interfaces whose key or device name fails are dropped; 'interface_keys', the key of every interface as read,
 *    is carried through untouched, so a key whose interface was dropped still counts as taken (wgct_pick_opt())
 *  - alias names that fail core's mask are dropped
 *
 * @param array $raw the snapshot as read from config; 'aliases' is optional
 * @return array the same shape, plus 'aliases' (list) and 'invalid' (list of field names)
 */
function wgct_snapshot_validate(array $raw): array {
    $invalid = [];
    $flag = function (string $field) use (&$invalid): void {
        if (!in_array($field, $invalid, true)) {
            $invalid[] = $field;
        }
    };
    $core = $raw;
    foreach ($raw['instances'] as $uuid => $inst) {
        if (!ctype_digit((string)$inst['instance'])) {
            $core['instances'][$uuid]['instance'] = '';
            $flag('instance number');
        }
    }
    $core['interfaces'] = [];
    foreach ($raw['interfaces'] as $key => $if) {
        if (!wgct_valid_interface_key((string)$key)) {
            $flag('interface key');
        } elseif (preg_match(WGCT_INTERFACE_DEVICE_MASK, $if['if']) !== 1) {
            $flag('interface device');
        } else {
            $core['interfaces'][$key] = $if;
        }
    }
    $core['gateways'] = [];
    foreach ($raw['gateways'] as $name => $g) {
        if (!wgct_valid_gateway_name((string)$name)) {
            $flag('gateway name');
        } elseif (!wgct_valid_interface_key($g['interface'])) {
            $flag('interface key');
        } else {
            $core['gateways'][$name] = $g;
        }
    }
    $core['groups'] = [];
    foreach ($raw['groups'] as $name => $members) {
        if (!wgct_valid_gateway_name((string)$name)) {
            $flag('gateway name');
            continue;
        }
        $kept = array_values(array_filter($members, 'wgct_valid_gateway_name'));
        if (count($kept) !== count($members)) {
            $flag('gateway name');
        }
        $core['groups'][$name] = $kept;
    }
    $core['aliases'] = [];
    foreach ($raw['aliases'] ?? [] as $alias) {
        if (wgct_valid_alias_name($alias)) {
            $core['aliases'][] = $alias;
        } else {
            $flag('alias name');
        }
    }
    $core['invalid'] = $invalid;
    return $core;
}

/**
 * Everything the derivation reads from core config, through models, with the values core would reject removed
 * (wgct_snapshot_validate()).
 *
 * @param mixed $automatic core's automatic outbound NAT rules, from wgct_automatic_nat_read(), by a caller that shows
 *                         outbound NAT or its findings. Without it a tunnel only they cover derives as one without
 *                         outbound NAT, which no other caller looks at: the health mirror, the IPv6 prime and the applies
 *                         never ask configd for them.
 * @return array see wgct_derive()
 */
function wgct_core_snapshot(mixed $automatic = null) {
    return wgct_snapshot_validate(wgct_core_read(true, $automatic));
}

/**
 * The tunnels' part of the snapshot alone: instances, peers, interfaces and gateways, with the routes, outbound NAT,
 * gateway groups, aliases, DNS servers and forwarders left empty. The models of those ask configd while they load
 * (on 26.7.7 the routes and aliases 10 s each, outbound NAT 120 s and the gateway groups 100 s when configd does not
 * answer), so the package removal and the route set (gateway_config.php), which need only each tunnel's devices and
 * gateways, read this. Derived from it, a tunnel's devices, gateways and route lines are as from the whole snapshot;
 * its binding and its findings that are not blocking are not.
 *
 * @return array see wgct_derive()
 */
function wgct_core_tunnel_snapshot(): array {
    return wgct_snapshot_validate(wgct_core_read(false));
}

/**
 * What the pins and the MSS clamp read: the tunnels' part (wgct_core_read(false)) with the routes read raw
 * (wgct_core_read_routes()). The filter hook and freshness derive from it, so neither waits on configd: core's Routes
 * model asks it while it loads. Outbound NAT, gateway groups, aliases, DNS servers and forwarders stay empty; derived
 * from it, a tunnel's pins and MSS clamp are as from the whole snapshot.
 *
 * @param (callable(): array)|null $tunnelRead the tunnels' part as read, before wgct_snapshot_validate(); default
 *                                             wgct_core_read(false)
 * @param \SimpleXMLElement|null   $root       config.xml; default core's
 * @return array see wgct_derive()
 */
function wgct_core_render_snapshot(?callable $tunnelRead = null, ?\SimpleXMLElement $root = null): array {
    $core = ($tunnelRead ?? fn (): array => wgct_core_read(false))();
    $core['routes'] = [];
    wgct_core_read_routes($core, $root ?? Config::getInstance()->object());
    return wgct_snapshot_validate($core);
}

/**
 * The static routes, read raw from config.xml, for the render snapshot only: core's Routes model populates its
 * gateway field from configd ("interface gateways list") in every process that loads it, which costs 10 s when
 * configd does not answer (26.7.7). The raw read keeps the model's view of every route, as BaseModel loads it:
 *  - a route node without children is skipped;
 *  - the uuid attribute is the key; a route without one, or with an empty one, gets a uuid generated by the model
 *    and is kept, so here it is kept under a key of its own ('#' and its position), which no uuid can be;
 *  - network is stored as NetworkField stores it, trimmed and in lower case; gateway as stored;
 *  - a route is enabled when its enabled node is 1 or absent (the field's default).
 * Pure.
 *
 * @param array             $core the snapshot being read; its 'routes' are added to:
 *                                key => ['network' => string, 'gateway' => string, 'enabled' => bool]
 * @param \SimpleXMLElement $root config.xml
 */
function wgct_core_read_routes(array &$core, \SimpleXMLElement $root): void {
    foreach (wgct_xml_list($root, 'staticroutes', 'route') as $position => $r) {
        if ($r->count() === 0) {
            continue;
        }
        $uuid = (string)$r['uuid'];
        $core['routes'][empty($uuid) ? '#' . $position : $uuid] = [
            'network' => trim(strtolower((string)$r->network)),
            'gateway' => (string)$r->gateway,
            'enabled' => !isset($r->enabled) || (string)$r->enabled === '1',
        ];
    }
}

/**
 * @param bool  $context   also the models that ask configd while they load (see wgct_core_tunnel_snapshot())
 * @param mixed $automatic with $context, core's automatic outbound NAT rules (see wgct_core_snapshot())
 * @return array the snapshot as read, before wgct_snapshot_validate()
 */
function wgct_core_read(bool $context, mixed $automatic = null): array {
    $root = Config::getInstance()->object();
    $core = [
        'instances' => [], 'peers' => [], 'interfaces' => [], 'interface_keys' => [], 'routes' => [], 'gateways' => [],
        'interface_groups' => wgct_interface_groups($root),
        'nat_mode' => wgct_nat_mode($root), 'snat' => [], 'groups' => [], 'dns_servers' => [], 'forwarders' => [], 'aliases' => [],
    ];
    foreach ((new \OPNsense\Wireguard\Server())->servers->server->iterateItems() as $uuid => $s) {
        $core['instances'][$uuid] = [
            'name' => $s->name->getValue(),
            'enabled' => $s->enabled->isEqual('1'),
            'instance' => $s->instance->getValue(),
            'mtu' => $s->mtu->getValue(),
            'tunneladdress' => wgct_split_csv($s->tunneladdress->getValue()),
            'peers' => wgct_split_csv($s->peers->getValue()),
        ];
    }
    foreach ((new \OPNsense\Wireguard\Client())->clients->client->iterateItems() as $uuid => $c) {
        $core['peers'][$uuid] = [
            'name' => $c->name->getValue(),
            'serveraddress' => $c->serveraddress->getValue(),
            'serverport' => $c->serverport->getValue(),
        ];
    }
    foreach ($root->interfaces->children() as $opt => $if) {
        /* every key as read: wgct_snapshot_validate() drops an interface it refuses, and its key is still taken */
        $core['interface_keys'][] = (string)$opt;
        $core['interfaces'][$opt] = [
            'if' => (string)$if->if,
            'enable' => isset($if->enable) && (string)$if->enable !== '0',
            'mtu' => (string)$if->mtu,
            'mss' => (string)$if->mss,
            'descr' => (string)$if->descr,
            'ipaddrv6' => (string)$if->ipaddrv6,
        ];
    }
    foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $uuid => $g) {
        $core['gateways'][$g->name->getValue()] = [
            'uuid' => $uuid,
            'interface' => $g->interface->getValue(),
            'ipprotocol' => $g->ipprotocol->getValue(),
            'gateway' => $g->gateway->getValue(),
            'monitor' => $g->monitor->getValue(),
            'disabled' => $g->disabled->isEqual('1'),
            'force_down' => $g->force_down->isEqual('1'),
            'losshigh' => $g->losshigh->getValue(),
            'losslow' => $g->losslow->getValue(),
            'time_period' => $g->time_period->getValue(),
            'monitor_disable' => $g->monitor_disable->isEqual('1'),
            'monitor_noroute' => $g->monitor_noroute->isEqual('1'),
            'latencylow' => $g->latencylow->getValue(),
            'latencyhigh' => $g->latencyhigh->getValue(),
        ];
    }
    if ($context) {
        wgct_core_read_context($core, $root, $automatic);
    }
    /* the plugin's route switch (the monitor routes) and core's dpinger defaults, read once here so
     * the derivation stays pure */
    $core['ipv6_routes'] = (new \OPNsense\WGClientTunnels\WGClientTunnels())->ipv6_routes->isEqual('1');
    $core['dpinger_defaults'] = [];
    try {
        if (is_callable([\OPNsense\Routing\FieldTypes\GatewayField::class, 'getDpingerDefaults'])) {
            $core['dpinger_defaults'] = wgct_dpinger_defaults(\OPNsense\Routing\FieldTypes\GatewayField::getDpingerDefaults());
        }
    } catch (\Throwable $e) {
        /* advisory only: a core that no longer offers the defaults must not break the filter and mirror paths */
    }
    return $core;
}

/**
 * The routes, outbound NAT, gateway groups, DNS servers, aliases and forwarders, into $core.
 *
 * @param array             $core      the snapshot being read, updated in place
 * @param \SimpleXMLElement $root      config.xml
 * @param mixed             $automatic core's automatic outbound NAT rules (see wgct_core_snapshot())
 */
function wgct_core_read_context(array &$core, \SimpleXMLElement $root, mixed $automatic): void {
    foreach ((new \OPNsense\Routes\Route())->route->iterateItems() as $uuid => $r) {
        $core['routes'][$uuid] = [
            'network' => $r->network->getValue(),
            'gateway' => $r->gateway->getValue(),
            'enabled' => $r->enabled->isEqual('1'),
        ];
    }
    $sourceNat = [];
    foreach ((new \OPNsense\Firewall\Filter())->snatrules->rule->iterateItems() as $uuid => $rule) {
        foreach (WGCT_NAT_FIELDS as $field) {
            $sourceNat[(string)$uuid][$field] = $rule->$field->getValue();
        }
    }
    $core['snat'] = wgct_nat_rows($root, $sourceNat, $automatic)['rows'];
    foreach ((new \OPNsense\Routing\GatewayGroups())->gateway_group->iterateItems() as $grp) {
        $members = [];
        foreach (['item', 'item2', 'item3', 'item4', 'item5'] as $tier) {
            $members = array_merge($members, wgct_split_csv($grp->$tier->getValue()));
        }
        $core['groups'][$grp->name->getValue()] = $members;
    }
    foreach ($root->system->dnsserver as $dns) {
        if ((string)$dns !== '') {
            $core['dns_servers'][] = (string)$dns;
        }
    }
    foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $alias) {
        $core['aliases'][] = $alias->name->getValue();
    }
    foreach ((new \OPNsense\Unbound\Unbound())->dots->dot->iterateItems() as $dot) {
        if ($dot->enabled->isEqual('1') && $dot->server->getValue() !== '') {
            $core['forwarders'][] = $dot->server->getValue();
        }
    }
}

/* the outbound NAT modes in which core loads the Source NAT and the legacy Outbound rules (pf.inc, filter.inc), and those
 * in which it adds automatic ones (filter_auto_source_nat()) */
const WGCT_NAT_RULE_MODES = ['hybrid', 'advanced'];
const WGCT_NAT_AUTOMATIC_MODES = ['automatic', 'hybrid'];

/**
 * The outbound NAT mode, read raw where core's filter reload reads it. Pure.
 *
 * @param \SimpleXMLElement $root config.xml
 * @return string hybrid, advanced, disabled or automatic; none stored and a value core does not know are automatic, as
 *                on core's Source NAT page (SNatModeField)
 */
function wgct_nat_mode(\SimpleXMLElement $root): string {
    $mode = (string)(wgct_xml_list($root, 'nat', 'outbound', 'mode')[0] ?? '');
    return in_array($mode, ['hybrid', 'advanced', 'disabled'], true) ? $mode : 'automatic';
}

/* the fields of a Source NAT rule that decide what it matches, whether it translates, and when */
const WGCT_NAT_FIELDS = ['interface', 'ipprotocol', 'enabled', 'nonat', 'source_net', 'source_not', 'source_port',
    'destination_net', 'destination_not', 'destination_port', 'protocol', 'tagged', 'sequence'];

/* the network core's automatic rules always have beside the firewall's own; it carries no LAN's traffic */
const WGCT_NAT_LOOPBACK = '127.0.0.0/8';

/**
 * Source NAT rules in the order core loads them: by sequence, and of one sequence by uuid, with the key and the natural
 * sort of core's ArrayField::sortedBy(['sequence']). A rule without a sequence is one yet to be written: it comes last, in
 * the order given, since core's model gives a new rule a sequence above all others. Pure.
 *
 * @param array<int|string, array<string, mixed>> $rules uuid => rule
 * @return array<int|string, array<string, mixed>> the same rules, in order
 */
function wgct_source_nat_order(array $rules): array {
    $keys = [];
    $new = [];
    foreach ($rules as $uuid => $r) {
        if (isset($r['sequence'])) {
            $keys[sprintf(is_numeric($r['sequence']) ? '%30s,' : '%-30s,', $r['sequence']) . $uuid] = $uuid;
        } else {
            $new[$uuid] = $r;
        }
    }
    ksort($keys, SORT_NATURAL | SORT_FLAG_CASE);
    $ordered = [];
    foreach ($keys as $uuid) {
        $ordered[$uuid] = $rules[$uuid];
    }
    return $ordered + $new;
}

/**
 * The networks a rule's source or destination matches, as core writes them into the rule: one line for each of a comma
 * list, `any` for none, and a negation of `any` left out. Pure.
 *
 * @param string $net the field
 * @param bool   $not whether the rule negates it
 * @return list<string> `any` for one that matches every address, also when written as a network; a negated one with a `!`
 */
function wgct_nat_networks(string $net, bool $not): array {
    return array_map(fn (string $one): string => match (true) {
        $one === 'any' => 'any',
        $not => '!' . $one,
        $one === '0.0.0.0/0', $one === '::/0' => 'any',
        default => $one,
    }, wgct_split_csv($net) ?: ['any']);
}

/**
 * One enabled outbound NAT rule as the derivation and the previews judge it. Pure.
 *
 * @param array<string, string> $r      the rule by WGCT_NAT_FIELDS; an absent field has the model's default
 * @param bool                  $loaded whether the mode loads it
 * @param string                $origin source_nat or legacy
 * @return array{interface: string, ipprotocol: string, source: string, loaded: bool, origin: string, nonat: bool, narrow: bool, from: list<string>}
 *         nonat: it says "do not NAT"; narrow: it matches only some of its sources' traffic, by destination, protocol, port or
 *         tag; from: the sources it matches (wgct_nat_networks())
 */
function wgct_nat_row(array $r, bool $loaded, string $origin): array {
    $source = $r['source_net'] ?? '';
    return [
        'interface' => $r['interface'], 'ipprotocol' => $r['ipprotocol'] ?? 'inet', 'source' => $source !== '' ? $source : 'any',
        'loaded' => $loaded, 'origin' => $origin, 'nonat' => ($r['nonat'] ?? '0') === '1',
        'narrow' => !in_array('any', wgct_nat_networks($r['destination_net'] ?? '', ($r['destination_not'] ?? '0') === '1'), true)
            || !in_array(strtolower($r['protocol'] ?? ''), ['', 'any'], true)
            || ($r['source_port'] ?? '') !== '' || ($r['destination_port'] ?? '') !== '' || ($r['tagged'] ?? '') !== '',
        'from' => wgct_nat_networks($source, ($r['source_not'] ?? '0') === '1'),
    ];
}

/**
 * The enabled Source NAT rules in the order core loads them, with whether the mode does, for the rules stored and for
 * those Create or Edit would leave. Pure.
 *
 * @param string                                   $mode  wgct_nat_mode()
 * @param array<int|string, array<string, string>> $rules uuid => Source NAT rule by WGCT_NAT_FIELDS; one without a sequence is
 *                                                        yet to be written (see wgct_source_nat_order())
 * @return list<array{interface: string, ipprotocol: string, source: string, loaded: bool, origin: string, nonat: bool, narrow: bool, from: list<string>}>
 *         wgct_nat_row()
 */
function wgct_source_nat_rows(string $mode, array $rules): array {
    $rows = [];
    foreach (wgct_source_nat_order($rules) as $r) {
        if (($r['enabled'] ?? '1') === '1') {
            $rows[] = wgct_nat_row($r, in_array($mode, WGCT_NAT_RULE_MODES, true), 'source_nat');
        }
    }
    return $rows;
}

/**
 * A legacy Outbound rule by the fields of a Source NAT rule, read as core's filter reload reads it: an empty or 0 `nonat`
 * or `not` is not set, and a network goes before an address. Without an `ipprotocol` core writes the rule without an IP
 * version, and pf takes it from the addresses in it: the version of a literal source, destination or target, and both
 * when there is none, as with an interface, an alias or any. Pure.
 *
 * @param \SimpleXMLElement $r a nat/outbound/rule node
 * @return array<string, string> for wgct_nat_row()
 */
function wgct_legacy_nat_fields(\SimpleXMLElement $r): array {
    /* a child of a source or destination the rule does not have is null */
    $flag = fn (?\SimpleXMLElement $node): string => !empty((string)$node) ? '1' : '0';
    $net = fn (\SimpleXMLElement $node): string => (string)$node->network ?: (string)$node->address;
    $fields = [
        'interface' => (string)$r->interface, 'ipprotocol' => (string)$r->ipprotocol, 'nonat' => $flag($r->nonat),
        'source_net' => $net($r->source), 'source_not' => $flag($r->source->not), 'source_port' => (string)$r->sourceport,
        'destination_net' => $net($r->destination), 'destination_not' => $flag($r->destination->not),
        'destination_port' => (string)$r->dstport, 'protocol' => (string)$r->protocol, 'tagged' => (string)$r->tagged,
    ];
    if ($fields['ipprotocol'] === '') {
        /* core drops the target of a rule that says "do not NAT" */
        $target = $fields['nonat'] === '1' ? '' : (string)((string)$r->target === 'other-subnet' ? $r->targetip : $r->target);
        $literal = array_unique(array_filter(array_map('wgct_cidr_family',
            [...wgct_split_csv($fields['source_net']), ...wgct_split_csv($fields['destination_net']), $target])));
        $fields['ipprotocol'] = count($literal) === 1 ? (string)reset($literal) : 'inet46';
    }
    return $fields;
}

/**
 * Every enabled outbound NAT rule in the order core loads them, with whether it does: the Source NAT rules, then the
 * legacy Outbound rules, then core's automatic ones (priorities 50, 100 and 200 in pf.inc and filter.inc). Pure.
 *
 * The automatic rules are IPv4 only, and are never inferred from a gateway: core makes them for an interface whose own
 * configuration selects one. They come from core's list, one row per interface with the source `automatic`. That list
 * dates from the last filter reload, so in a mode without automatic rules it is not looked at.
 *
 * @param \SimpleXMLElement                        $root      config.xml
 * @param array<int|string, array<string, string>> $mvcRules  the Source NAT rules (see wgct_source_nat_rows())
 * @param mixed                                    $automatic a JSON boundary: the decoded answer of `configctl filter list
 *                                                            automatic_source_nat`, {"pf": {interface: {source: text}}};
 *                                                            anything else is no automatic rule
 * @return array{mode: string, rows: list<array{interface: string, ipprotocol: string, source: string, loaded: bool, origin: string, nonat: bool, narrow: bool, from: list<string>}>}
 *         the rows as wgct_nat_row() has them; origin is source_nat, legacy or automatic
 */
function wgct_nat_rows(\SimpleXMLElement $root, array $mvcRules, mixed $automatic): array {
    $mode = wgct_nat_mode($root);
    $rows = wgct_source_nat_rows($mode, $mvcRules);
    foreach (wgct_xml_list($root, 'nat', 'outbound', 'rule') as $r) {
        if ($r->count() !== 0 && empty((string)$r->disabled)) {
            $rows[] = wgct_nat_row(wgct_legacy_nat_fields($r), in_array($mode, WGCT_NAT_RULE_MODES, true), 'legacy');
        }
    }
    $listed = is_array($automatic) && in_array($mode, WGCT_NAT_AUTOMATIC_MODES, true) ? ($automatic['pf'] ?? null) : null;
    foreach (is_array($listed) ? $listed : [] as $opt => $sources) {
        if (is_array($sources) && $sources !== []) {
            $networks = array_map('strval', array_keys($sources));
            $rows[] = ['interface' => (string)$opt, 'ipprotocol' => 'inet', 'source' => 'automatic', 'loaded' => true, 'origin' => 'automatic',
                'nonat' => false, 'narrow' => false, 'from' => array_values(array_diff($networks, [WGCT_NAT_LOOPBACK])) ?: $networks];
        }
    }
    return ['mode' => $mode, 'rows' => $rows];
}

/* the interface group core puts every WireGuard device in (wg-service-control.php), which its configuration does not hold */
const WGCT_WIREGUARD_GROUP = 'wireguard';

/**
 * The interface groups the user made, read raw where core's filter reload reads them. A rule names a group by its name, as
 * it names an interface by its key. Pure.
 *
 * @param \SimpleXMLElement $root config.xml
 * @return array<string, list<string>> group name => the interface keys in it, split as core splits them (ifgroup_setup())
 */
function wgct_interface_groups(\SimpleXMLElement $root): array {
    $groups = [];
    foreach (wgct_xml_list($root, 'ifgroups', 'ifgroupentry') as $g) {
        $groups[(string)$g->ifname] = preg_split('/[ |,]+/', (string)$g->members, -1, PREG_SPLIT_NO_EMPTY) ?: [];
    }
    return $groups;
}

/**
 * @param array<string, list<string>> $groups wgct_interface_groups()
 * @param string                      $opt    a tunnel's interface key
 * @return list<string> the interface groups that contain the tunnel: core's own, which has every WireGuard device, and the
 *                      user's. Pure.
 */
function wgct_groups_of(array $groups, string $opt): array {
    return [WGCT_WIREGUARD_GROUP, ...array_map('strval', array_keys(array_filter($groups, fn (array $members): bool => in_array($opt, $members, true))))];
}

/**
 * An interface as the user knows it: its description, or its key without one. What is no interface, as a group, an alias or a
 * network in a rule, stays as it is. Pure.
 *
 * @param array<string, array> $interfaces wgct_core_snapshot()['interfaces']
 * @param string               $key
 */
function wgct_interface_name(array $interfaces, string $key): string {
    $descr = (string)($interfaces[$key]['descr'] ?? '');
    return $descr !== '' ? $descr : $key;
}

/**
 * The outbound NAT on a tunnel's interface, by IP version. The first matching rule decides, as in pf: a rule that says "do
 * not NAT" takes the traffic of its sources from every rule after it, all traffic when its source is any. It counts on the
 * interface and on a group that contains it; a rule that translates counts on the interface alone. The rules core loads and
 * those the mode keeps it from loading are judged apart, each by the same order. Pure.
 *
 * Limits: a "do not NAT" rule that is narrower takes only some of the traffic and changes nothing here. One from a negated
 * source is treated as a narrower one, so a rule whose source lies wholly outside the negated network still counts.
 *
 * @param list<array{interface: string, ipprotocol: string, source: string, loaded: bool, origin: string, nonat: bool, narrow: bool, from: list<string>}> $rows
 *              wgct_nat_rows(), in the order core loads them
 * @param string       $opt    the interface key
 * @param list<string> $groups the groups that contain it (wgct_groups_of())
 * @param array<string, array> $interfaces wgct_core_snapshot()['interfaces'], for the rules' names
 * @return array{loaded: array{inet: list<string>, inet6: list<string>}, unloaded: array{inet: bool, inet6: bool}, behind: array{inet: list<array{rule: string, loaded: bool, legacy: bool}>, inet6: list<array{rule: string, loaded: bool, legacy: bool}>}}
 *         loaded: the sources of the rules that translate; unloaded: whether there are rules that would, and the mode does not
 *         load; behind: the "do not NAT" rules that come before a rule that would translate, or that take everything, so that
 *         a rule after them does nothing: each as "on <interface> from <sources>", a legacy one with a note that it is one,
 *         whether core loads it, and whether it is a legacy one, which the Source NAT page does not list
 */
function wgct_nat_on(array $rows, string $opt, array $groups, array $interfaces): array {
    $names = fn (array $keys): string => implode(',', array_map(fn (string $key): string => wgct_interface_name($interfaces, $key), $keys));
    $on = ['loaded' => ['inet' => [], 'inet6' => []], 'unloaded' => ['inet' => false, 'inet6' => false], 'behind' => ['inet' => [], 'inet6' => []]];
    $rows = array_filter($rows, fn (array $r): bool
        => array_intersect(wgct_split_csv($r['interface']), $r['nonat'] ? [$opt, ...$groups] : [$opt]) !== []);
    foreach (['inet', 'inet6'] as $family) {
        /* source => the first "do not NAT" rule that takes it, for the rules core loads (1) and for the others (0) */
        $taken = [[], []];
        foreach ($rows as $r) {
            if ($r['ipprotocol'] !== $family && $r['ipprotocol'] !== 'inet46') {
                continue;
            }
            $by = &$taken[(int)$r['loaded']];
            if ($r['nonat']) {
                $legacy = $r['origin'] === 'legacy';
                $rule = 'on ' . $names(wgct_split_csv($r['interface'])) . ' from ' . $names($r['from']) . ($legacy ? ' (legacy Outbound rule)' : '');
                $by += $r['narrow'] ? [] : array_fill_keys($r['from'], ['rule' => $rule, 'loaded' => $r['loaded'], 'legacy' => $legacy]);
            } elseif (isset($by['any']) || array_diff($r['from'], array_map('strval', array_keys($by))) === []) {
                foreach ($r['from'] as $source) {
                    $on['behind'][$family][] = $by[$source] ?? $by['any'];
                }
            } elseif ($r['loaded']) {
                $on['loaded'][$family][] = $r['source'];
            } else {
                $on['unloaded'][$family] = true;
            }
            unset($by);
        }
        $everything = array_filter([$taken[0]['any'] ?? null, $taken[1]['any'] ?? null]);
        $on['behind'][$family] = array_values(array_unique($on['behind'][$family] ?: $everything, SORT_REGULAR));
    }
    return $on;
}

/**
 * The outbound NAT mode as the reason why core does not load some rules. Pure.
 *
 * @param string $mode  wgct_nat_mode(), automatic or disabled
 * @param string $rules the rules, as the object of the sentence
 */
function wgct_nat_mode_text(string $mode, string $rules): string {
    return 'outbound NAT is set to ' . ($mode === 'disabled' ? 'Disabled' : 'Automatic') . ", so core does not load {$rules}";
}

/**
 * The "do not NAT" rules that leave a tunnel without outbound NAT, as the finding and the previews name them: where core does
 * not load them, the mode first. Pure.
 *
 * @param list<array{rule: string, loaded: bool, legacy: bool}> $behind wgct_nat_on()['behind'], not empty
 * @param string $mode wgct_nat_mode()
 */
function wgct_nat_behind_text(array $behind, string $mode): string {
    $rules = array_column($behind, 'rule');
    $named = 'the "do not NAT" rule' . (count($rules) === 1 ? '' : 's') . ' ' . implode(' and ', $rules);
    if (!in_array(true, array_column($behind, 'loaded'), true)) {
        return wgct_nat_mode_text($mode, 'the Source NAT rules') . ", and {$named} would come first";
    }
    return $named . (count($rules) === 1 ? ' comes first' : ' come first');
}

/**
 * The hint of a finding that "do not NAT" rules cause. Core's Source NAT page lists rules, and lets them be added and changed,
 * only in the modes that load them, and it never lists a legacy rule. Pure.
 *
 * @param list<array{rule: string, loaded: bool, legacy: bool}> $behind wgct_nat_on()['behind'], not empty
 */
function wgct_nat_behind_fix(array $behind): string {
    $loaded = in_array(true, array_column($behind, 'loaded'), true);
    return 'Firewall > NAT > Source NAT: ' . ($loaded ? '' : 'set the mode to Hybrid, then ') . 'put a rule that translates before the "do not NAT" rule'
        . (in_array(true, array_column($behind, 'legacy'), true) ? '' : ', or narrow or disable that one')
        . ($loaded ? '; a rule after it does nothing' : '');
}

/**
 * What the list and the previews say where rules exist and the mode keeps core from loading them. Pure.
 *
 * @param string $mode wgct_nat_mode(), automatic or disabled
 */
function wgct_nat_unloaded_text(string $mode): string {
    return 'Source NAT rules exist for this tunnel, but ' . wgct_nat_mode_text($mode, 'them') . '. Set it to Hybrid on Firewall: NAT: Source NAT.';
}

/**
 * The IP versions a tunnel carries: those its instance has a tunnel address of, and those a gateway on its interface has.
 * A hand-built tunnel may have no saved gateway, and several of one family make none of them the tunnel's. Pure.
 *
 * @param array $core wgct_core_snapshot()
 * @param array $t    a derived record
 * @return list<string> inet, inet6
 */
function wgct_tunnel_families(array $core, array $t): array {
    $carried = array_map('wgct_cidr_family', $core['instances'][$t['uuid']]['tunneladdress'] ?? []);
    foreach ($core['gateways'] as $g) {
        if ($t['interface'] !== null && $g['interface'] === $t['interface']) {
            $carried[] = $g['ipprotocol'];
        }
    }
    return array_values(array_intersect(['inet', 'inet6'], $carried));
}

/**
 * The IP versions a tunnel carries without outbound NAT that core loads: what the NAT-only rule would block. Wider than
 * the nat-missing finding, which a tunnel has only for a family with a gateway. Pure.
 *
 * @param array $core wgct_core_snapshot(), read with core's automatic rules
 * @param array $t    a derived record
 * @return list<string> inet, inet6
 */
function wgct_nat_uncovered(array $core, array $t): array {
    return array_values(array_filter(wgct_tunnel_families($core, $t), fn (string $family): bool => $t['nat'][$family] === []));
}

/* the settings model version whose migration (M3_1_0) moves the managed list and the holds into the engine model */
const WGCT_SETTINGS_MIGRATED_VERSION = '3.1.0';

/* the engine model version whose migration (ENG1_1_0) turns 3.8's comma list into one row per managed tunnel */
const WGCT_ENGINE_MIGRATED_VERSION = '1.1.0';

/* what a state-changing run says while either migration is pending */
const WGCT_MIGRATION_PENDING = 'the plugin\'s stored data is not migrated to this version yet (the package install runs it;'
    . ' after a Config History revert, run /usr/local/opnsense/mvc/script/run_migrations.php); nothing is held, released'
    . ' or written until it is';

/**
 * Whether the model node $node in $root is stored below $version, as core reads it: a stored version below it, or
 * none (core reads that as 0.0.0), is. No such node is not. Pure.
 *
 * @param \SimpleXMLElement $root    config.xml's root
 * @param string            $node    the node below OPNsense
 * @param string            $version the version its migration brings it to
 * @return bool
 */
function wgct_stored_below(\SimpleXMLElement $root, string $node, string $version): bool {
    if (!isset($root->OPNsense->{$node})) {
        return false;
    }
    $stored = (string)($root->OPNsense->{$node}['version'] ?? '');
    return version_compare($stored !== '' ? $stored : '0.0.0', $version, '<');
}

/**
 * Whether the settings node in $root still waits for its 3.1.0 migration: between pkg installing 3.8's files and
 * the package's run_migrations.php, or for good when that migration failed. The node's stored version decides: one
 * below 3.1.0, or none (core reads that as 0.0.0), is pending. A box with no settings node (a new install) has
 * nothing to carry over and is not. Pure.
 *
 * @param \SimpleXMLElement $root config.xml's root
 * @return bool
 */
function wgct_settings_pending(\SimpleXMLElement $root): bool {
    return wgct_stored_below($root, 'WGClientTunnels', WGCT_SETTINGS_MIGRATED_VERSION);
}

/**
 * Whether the engine node in $root still waits for its 1.1.0 migration: between pkg installing 3.9's files and the
 * package's run_migrations.php, for good when that migration failed, and after a Config History revert to a 3.8_1
 * configuration, which brings the 1.0.0 node back and runs no migration. A stored version below 1.1.0, or none, is
 * pending; a box with no engine node is not. Pure.
 *
 * @param \SimpleXMLElement $root config.xml's root
 * @return bool
 */
function wgct_engine_pending(\SimpleXMLElement $root): bool {
    return wgct_stored_below($root, 'WGClientTunnelsEngine', WGCT_ENGINE_MIGRATED_VERSION);
}

/**
 * A managed list as an older version stored it, one comma-separated text value: 3.7_1's in the 3.0.0 settings node
 * (M3_1_0's source) by default, or 3.8's in the 1.0.0 engine node (ENG1_1_0's source). Split as those versions
 * split it, so a render while a migration is pending pins what they pinned. No list stored is none. Pure.
 *
 * @param \SimpleXMLElement $root config.xml's root
 * @param string            $node the node below OPNsense that holds the list
 * @param string            $what that node as the error names it
 * @return list<string> instance uuids, in order, as stored
 * @throws \RuntimeException when the node holds more than one list, or a list that is not one text value
 */
function wgct_legacy_managed(\SimpleXMLElement $root, string $node = 'WGClientTunnels', string $what = "the 3.0.0 settings'"): array {
    $holder = $root->OPNsense->{$node};
    if (!isset($holder->managed)) {
        return [];
    }
    if (count($holder->managed) !== 1 || $holder->managed->children()->count() !== 0) {
        throw new \RuntimeException("{$what} managed list cannot be read as one list");
    }
    return wgct_split_csv((string)$holder->managed);
}

/**
 * The managed list wgct_managed() returns, from $root: while the settings migration is pending, 3.7_1's list in the
 * settings node; else while the engine migration is pending, 3.8's comma list in the 1.0.0 engine node; else
 * $engine's. In either window the engine model is not read: it does not hold the list as rows yet. Pure but for
 * $engine.
 *
 * @param \SimpleXMLElement        $root   config.xml's root
 * @param callable(): list<string> $engine the engine model's list
 * @return list<string> instance uuids
 * @throws \RuntimeException when a migration is pending and its legacy list cannot be read
 */
function wgct_managed_in(\SimpleXMLElement $root, callable $engine): array {
    if (wgct_settings_pending($root)) {
        return wgct_legacy_managed($root);
    }
    if (wgct_engine_pending($root)) {
        return wgct_legacy_managed($root, 'WGClientTunnelsEngine', "the 1.0.0 engine's");
    }
    return $engine();
}

/**
 * @return bool whether config.xml's settings node waits for its 3.1.0 migration or its engine node for its 1.1.0
 *              one (wgct_settings_pending(), wgct_engine_pending()): every state-changing run refuses then
 */
function wgct_migration_pending(): bool {
    $root = Config::getInstance()->object();
    return wgct_settings_pending($root) || wgct_engine_pending($root);
}

/**
 * The WireGuard instances the plugin manages, in order, from the engine model's rows: the API cannot edit them.
 * While a migration is pending, the list the older version stored, which the migration carries over
 * (wgct_managed_in()): a render in that window pins what that version pinned, and one that cannot read it
 * fails into the footprint.
 *
 * @return list<string> instance uuids
 * @throws \RuntimeException when a migration is pending and its legacy list cannot be read
 */
function wgct_managed(): array {
    return wgct_managed_in(Config::getInstance()->object(),
        fn (): array => (new \OPNsense\WGClientTunnels\Engine())->managedList());
}

/**
 * Core's dpinger defaults as the derivation uses them: the threshold entries that are whole numbers. Pure.
 *
 * @param mixed $raw whatever GatewayField::getDpingerDefaults() returned
 * @return array<string, int> threshold name => default; [] when $raw is unusable
 */
function wgct_dpinger_defaults(mixed $raw): array {
    if (!is_array($raw)) {
        return [];
    }
    $defaults = [];
    foreach (['latencylow', 'latencyhigh', 'losslow', 'losshigh'] as $name) {
        $v = $raw[$name] ?? null;
        if (is_int($v) || (is_string($v) && ctype_digit($v))) {
            $defaults[$name] = (int)$v;
        }
    }
    return $defaults;
}

/**
 * Derive every managed tunnel and the findings. Pure.
 *
 * @param array $core    wgct_core_snapshot()
 * @param array $managed WireGuard instance UUIDs the plugin manages, in order
 * @return array ['tunnels' => [record, ...], 'global' => [finding, ...], 'interfaces' => list<string>], interfaces the
 *               key of every interface of the configuration
 */
function wgct_derive(array $core, array $managed) {
    $canon = fn (string $a): string => wgct_canon_ip_zoned($a) ?? $a;
    $ctx = ['opt_by_device' => [], 'gw_by_if' => [], 'binding_routes' => [], 'stale_routes' => [],
            'monitor_users' => [], 'resolvers' => array_map($canon, array_merge($core['dns_servers'], $core['forwarders']))];
    foreach ($core['interfaces'] as $opt => $if) {
        if ($if['if'] !== '') {
            $ctx['opt_by_device'][$if['if']] = $opt;
        }
    }
    foreach ($core['gateways'] as $name => $g) {
        $ctx['gw_by_if'][$g['interface']][$g['ipprotocol']][] = $name;
        if ($g['monitor'] !== '') {
            $ctx['monitor_users'][$canon($g['monitor'])][] = $name;
        }
    }
    foreach (wgct_binding_routes($core) as $b) {
        $ctx['binding_routes'][$b['family']][$b['ip']] = $b['gateway'];
    }
    /* one entry per IP and family, the last route's gateway winning */
    $stale = ['inet' => [], 'inet6' => []];
    foreach (wgct_stale_candidates($core) as $b) {
        $stale[$b['family']][$b['ip']] = wgct_host_network($b['ip']) . " via {$b['gateway']}";
    }
    $ctx['stale_routes'] = ['inet' => array_values($stale['inet']), 'inet6' => array_values($stale['inet6'])];

    $tunnels = [];
    foreach ($managed as $uuid) {
        $tunnels[] = wgct_derive_one($core, $uuid, $ctx);
    }
    $global = [];
    if (!empty($managed) && (!isset($core['gateways']['NO_DEFAULT4']) || !isset($core['gateways']['NO_DEFAULT6']))) {
        $global[] = wgct_finding('sentinel-missing', 'NO_DEFAULT4 and NO_DEFAULT6 keep tunnels out of the default-gateway election');
    }
    if (!empty($core['invalid'])) {
        $global[] = wgct_finding('core-value-invalid', 'ignored: ' . implode(', ', $core['invalid']));
    }
    return ['tunnels' => $tunnels, 'global' => $global, 'interfaces' => array_map('strval', array_keys($core['interfaces']))];
}

/**
 * @param array $core wgct_core_snapshot()
 * @return array<string, true> wgN device names of every WireGuard instance
 */
function wgct_wg_devices(array $core): array {
    $out = [];
    foreach ($core['instances'] as $inst) {
        if ($inst['instance'] !== '') {
            $out[wgct_device_name($inst['instance'])] = true;
        }
    }
    return $out;
}

/**
 * The routes that can bind a tunnel: enabled /32 IPv4 and /128
 * global IPv6 routes whose gateway is not on a WireGuard device. Pure.
 * Derivation and Rebind both use this, so they cannot disagree on what a
 * binding is.
 *
 * @param array $core wgct_core_snapshot()
 * @return array<string, array{ip: string, gateway: string, family: string}> route uuid => binding
 */
function wgct_binding_routes(array $core): array {
    $wgDevices = wgct_wg_devices($core);
    $out = [];
    foreach ($core['routes'] as $uuid => $r) {
        $host = $r['enabled'] ? wgct_host_route($r['network']) : null;
        if ($host === null || ($host['family'] === 'inet6' && !wgct_is_global6($host['ip']))) {
            continue;
        }
        $g = $core['gateways'][$r['gateway']] ?? null;
        $dev = $g !== null ? ($core['interfaces'][$g['interface']]['if'] ?? '') : '';
        if (!isset($wgDevices[$dev])) {
            $out[(string)$uuid] = ['ip' => $host['ip'], 'gateway' => $r['gateway'], 'family' => $host['family']];
        }
    }
    return $out;
}

/**
 * stale-route candidates: binding routes to an address that is no
 * peer's endpoint. Pure.
 *
 * @param array $core wgct_core_snapshot()
 * @return array<string, array{ip: string, gateway: string, family: string}> route uuid => binding
 */
function wgct_stale_candidates(array $core): array {
    $endpoints = [];
    foreach ($core['peers'] as $p) {
        $endpoints[wgct_canon_ip($p['serveraddress']) ?? $p['serveraddress']] = true;
    }
    return array_filter(wgct_binding_routes($core), fn (array $b): bool => !isset($endpoints[$b['ip']]));
}

/**
 * Where a binding route's WAN pins its endpoint. Fail closed: the interface only when the gateway is saved, its
 * interface resolves and is up, and it can carry the endpoint's family (an IPv6 endpoint needs an IPv6 gateway
 * that is not on a 6rd/6to4 WAN; IPv4 keeps core's rule, RFC 5549); otherwise null, the block-everywhere form.
 * A disabled gateway on an enabled interface keeps that interface. Pure.
 *
 * @param array  $core   wgct_core_snapshot()
 * @param string $wan    the binding route's gateway name
 * @param string $family the endpoint's family, inet or inet6
 * @return array{interface: ?string, problem: ?string} the WAN interface key, and the wan-unavailable detail or null
 */
function wgct_binding_target(array $core, string $wan, string $family): array {
    $wanGw = $core['gateways'][$wan] ?? null;
    if ($wanGw === null) {
        return ['interface' => null, 'problem' => "{$wan} is not a saved gateway; save it once on System > Gateways"];
    }
    $wanIf = $core['interfaces'][$wanGw['interface']] ?? null;
    if ($family === 'inet6' && $wanGw['ipprotocol'] !== 'inet6') {
        return ['interface' => null, 'problem' => "{$wan} is IPv4; an IPv6 endpoint needs an IPv6 gateway"];
    }
    if ($family === 'inet6' && in_array($wanIf['ipaddrv6'] ?? '', ['6rd', '6to4'], true)) {
        return ['interface' => null, 'problem' => "{$wan} is on a 6rd/6to4 WAN; IPv6 over 6rd/6to4 is not supported as a binding"];
    }
    $up = $wanIf !== null && $wanIf['enable'];
    return [
        'interface' => $up ? $wanGw['interface'] : null,
        'problem' => $wanGw['disabled'] || !$up ? "{$wan} or its interface is disabled" : null,
    ];
}

/**
 * The WAN pins of an instance's peers: every peer, in order, whose server
 * address is IPv4 or global IPv6 (wgct_endpoint_ip()) and has a binding route. A hostname, a ULA or a link-local
 * endpoint, or one with no binding route, gets no pin and stops no other peer's. Pure.
 *
 * @param array        $core  wgct_core_snapshot()
 * @param list<string> $peers the instance's peer uuids
 * @param array        $ctx   indexes built by wgct_derive()
 * @return list<array{0: string, 1: string}> [canonical endpoint, WAN interface key or '' (block everywhere)]
 */
function wgct_peer_pins(array $core, array $peers, array $ctx): array {
    $pins = [];
    foreach ($peers as $peerUuid) {
        $peer = $core['peers'][$peerUuid] ?? null;
        $ip = $peer !== null ? wgct_endpoint_ip($peer['serveraddress']) : null;
        $family = $ip !== null ? wgct_ip_family($ip) : null;
        $wan = $family !== null ? ($ctx['binding_routes'][$family][$ip] ?? null) : null;
        if ($wan !== null) {
            $pins[] = [$ip, wgct_binding_target($core, $wan, $family)['interface'] ?? ''];
        }
    }
    return $pins;
}

/**
 * An instance's peers, and which of them have a WAN pin: a peer without one has no binding route, or a server address
 * that cannot be pinned, and its handshakes may leave by any WAN. A uuid no peer has any more is left out. Pure.
 *
 * @param array        $core  wgct_core_snapshot()
 * @param list<string> $peers the instance's peer uuids
 * @param list<array{0: string, 1: string}> $pins wgct_peer_pins() of those, or none where nothing is pinned
 * @return list<array{endpoint: ?string, pinned: bool}> endpoint is canonical, null when it cannot be pinned
 *         (wgct_endpoint_ip())
 */
function wgct_peer_endpoints(array $core, array $peers, array $pins): array {
    $pinned = array_column($pins, 0);
    $endpoints = [];
    foreach ($peers as $uuid) {
        if (isset($core['peers'][$uuid])) {
            $ip = wgct_endpoint_ip($core['peers'][$uuid]['serveraddress']);
            $endpoints[] = ['endpoint' => $ip, 'pinned' => $ip !== null && in_array($ip, $pinned, true)];
        }
    }
    return $endpoints;
}

/**
 * One managed tunnel. Pure.
 *
 * @param array  $core wgct_core_snapshot()
 * @param string $uuid WireGuard instance UUID
 * @param array  $ctx  indexes built by wgct_derive()
 * @return array derived record; its pins are 'wan' (wgct_peer_pins()), 'inner' (bool) and 'peers' (wgct_peer_endpoints());
 *               its nat holds the sources of the outbound NAT rules that translate (wgct_nat_on()), and nat_unloaded says that none
 *               does, and that a rule on its interface would if the mode loaded it
 */
function wgct_derive_one(array $core, $uuid, array $ctx) {
    $t = [
        'uuid' => $uuid, 'name' => '', 'enabled' => false, 'device' => '', 'interface' => null,
        'interface_enabled' => false, 'interface_descr' => '', 'endpoint' => '', 'endpoint_ip' => null, 'endpoint_family' => null, 'bound_wan' => null, 'wan_interface' => null,
        'mtu' => WGCT_DEFAULT_MTU, 'mss' => '',
        'gw4' => null, 'monitor' => '', 'monitor6' => '', 'monitor6_mode' => null, 'gw6' => null, 'ipv6_address' => null, 'ipv6_next_hop' => null,
        'nat' => ['inet' => [], 'inet6' => []], 'nat_unloaded' => false, 'groups' => [], 'findings' => [], 'enforceable' => false,
        'pins' => ['wan' => [], 'inner' => false, 'peers' => []],
    ];
    $inst = $core['instances'][$uuid] ?? null;
    if ($inst === null) {
        $t['findings'][] = wgct_finding('instance-missing', "no WireGuard instance {$uuid}");
        return $t;
    }
    $t['name'] = $inst['name'];
    $t['enabled'] = $inst['enabled'];
    $t['device'] = wgct_device_name($inst['instance']);

    /* peer, endpoint and the WAN binding */
    if (count($inst['peers']) !== 1) {
        $t['findings'][] = wgct_finding('not-single-peer', count($inst['peers']) . ' peers');
    } else {
        $peer = $core['peers'][$inst['peers'][0]] ?? null;
        $raw = $peer !== null ? $peer['serveraddress'] : '';
        $port = $peer !== null ? $peer['serverport'] : '';
        $ip = wgct_endpoint_ip($raw);
        $family = $ip !== null ? wgct_ip_family($ip) : null;
        /* the canonical address when supported; else the raw value, an IPv6 one still in brackets (a link-local
         * or other non-global address), a hostname or empty one as it is */
        $t['endpoint'] = wgct_format_endpoint($ip ?? $raw, $port);
        $t['endpoint_ip'] = $ip;
        $t['endpoint_family'] = $family;
        if ($ip === null) {
            $t['findings'][] = wgct_finding('endpoint-unsupported', $raw === '' ? 'no endpoint'
                : (wgct_ip_family($raw) === 'inet6' ? "{$raw} is not a global IPv6 address" : "{$raw} is not an IPv4 or IPv6 address"));
        } elseif (!isset($ctx['binding_routes'][$family][$ip])) {
            $t['findings'][] = wgct_finding('unbound', 'no enabled ' . ($family === 'inet6' ? '/128' : '/32') . " route to {$ip} via a WAN gateway");
            if (!empty($ctx['stale_routes'][$family])) {
                $t['findings'][] = wgct_finding('stale-route', implode(', ', $ctx['stale_routes'][$family]));
            }
        } else {
            $t['bound_wan'] = $ctx['binding_routes'][$family][$ip];
            $target = wgct_binding_target($core, $t['bound_wan'], $family);
            $t['wan_interface'] = $target['interface'];
            if ($target['problem'] !== null) {
                $t['findings'][] = wgct_finding('wan-unavailable', $target['problem']);
            }
        }
    }
    /* the WAN pins of every bound peer, whatever the findings; an instance with no device runs nothing to pin */
    if ($t['enabled'] && wgct_valid_wg_device($t['device'])) {
        $t['pins']['wan'] = wgct_peer_pins($core, $inst['peers'], $ctx);
    }
    $t['pins']['peers'] = wgct_peer_endpoints($core, $inst['peers'], $t['pins']['wan']);

    /* everything else hangs off the interface assignment */
    $opt = $ctx['opt_by_device'][$t['device']] ?? null;
    if ($opt === null) {
        $t['findings'][] = wgct_finding('not-assigned', $t['device'] === ''
            ? 'the instance has no valid number, so no wgN device' : "{$t['device']} has no interface assignment");
        return $t;
    }
    $t['interface'] = $opt;
    $if = $core['interfaces'][$opt];
    $t['interface_enabled'] = $if['enable'];
    $t['interface_descr'] = $if['descr'];
    /* core maps only enabled interfaces for the filter (filter.lib.inc), so a
     * rule on a disabled one is rendered commented out: its pins could never
     * reach pf and freshness would request reloads for them forever */
    if (!$if['enable']) {
        $t['findings'][] = wgct_finding('interface-disabled', wgct_interface_name($core['interfaces'], $opt) . " ({$t['device']}) is disabled");
    }
    /* the inner-source block of a bound tunnel, whatever the findings; an unbound one stays unpinned */
    $t['pins']['inner'] = $t['pins']['wan'] !== [] && $if['enable'];

    /* MTU: the interface value wins when set (core applies it after WireGuard starts) */
    $instMtu = $inst['mtu'] !== '' ? (int)$inst['mtu'] : WGCT_DEFAULT_MTU;
    $t['mtu'] = $instMtu;
    if ($if['mtu'] !== '' && (int)$if['mtu'] !== $instMtu) {
        $t['mtu'] = (int)$if['mtu'];
        $t['findings'][] = wgct_finding('mtu-override', "interface MTU {$if['mtu']} overrides instance MTU {$instMtu}");
    }
    $t['mss'] = $if['mss'];
    if ($if['mss'] !== '') {
        $t['findings'][] = wgct_finding('legacy-mss', "interface MSS {$if['mss']}");
    }

    /* the one gateway per family on the interface */
    foreach (['inet' => 'gw4', 'inet6' => 'gw6'] as $family => $key) {
        $names = $ctx['gw_by_if'][$opt][$family] ?? [];
        if (count($names) > 1) {
            $t['findings'][] = wgct_finding('ambiguous-gateway', "{$family}: " . implode(', ', $names));
        } elseif (count($names) === 1) {
            $t[$key] = $names[0];
        }
    }
    if ($t['gw4'] !== null) {
        $t['monitor'] = $core['gateways'][$t['gw4']]['monitor'];
    }

    /* IPv6: the instance's tunnel address, the gateway's next hop */
    $v6 = array_values(array_filter($inst['tunneladdress'], function ($a) {
        return wgct_cidr_family($a) === 'inet6';
    }));
    if (count($v6) === 1) {
        $t['ipv6_address'] = $v6[0];
    }
    if ($t['gw6'] !== null) {
        $t['ipv6_next_hop'] = $core['gateways'][$t['gw6']]['gateway'];
    }
    /* the IPv6 gateway's own monitor */
    if ($t['gw6'] !== null) {
        $g6 = $core['gateways'][$t['gw6']];
        $t['monitor6_mode'] = !empty($g6['monitor_disable']) ? 'off' : ($g6['monitor'] === '' ? 'empty' : 'monitored');
        $t['monitor6'] = $t['monitor6_mode'] === 'monitored' ? (wgct_canon_ip_zoned($g6['monitor']) ?? $g6['monitor']) : '';
    }
    if (count($v6) > 1) {
        $t['findings'][] = wgct_finding('ipv6-incomplete', count($v6) . ' IPv6 tunnel addresses');
    } elseif (($t['gw6'] !== null) !== ($t['ipv6_address'] !== null)) {
        $t['findings'][] = wgct_finding(
            'ipv6-incomplete',
            $t['gw6'] !== null ? "{$t['gw6']} but no IPv6 tunnel address" : "{$t['ipv6_address']} but no IPv6 gateway"
        );
    }

    /* MSS clamping needs at least the IPv4 minimum, and the IPv6 minimum when there is an IPv6 address */
    if ($t['mtu'] < 576) {
        $t['findings'][] = wgct_finding('mtu-too-small', "mtu {$t['mtu']} is below the IPv4 minimum 576");
    } elseif ($t['mtu'] < 1280 && $t['ipv6_address'] !== null) {
        $t['findings'][] = wgct_finding('mtu-too-small', "mtu {$t['mtu']} is below the IPv6 minimum 1280");
    }

    /* outbound NAT on the interface; what the mode does not load is said once, for both families */
    $nat = wgct_nat_on($core['snat'], $opt, wgct_groups_of($core['interface_groups'], $opt), $core['interfaces']);
    $on = 'outbound NAT on ' . wgct_interface_name($core['interfaces'], $opt);
    $t['nat'] = $nat['loaded'];
    $t['nat_unloaded'] = $nat['loaded'] === ['inet' => [], 'inet6' => []] && in_array(true, $nat['unloaded'], true);
    $unloaded = false;
    $held = [];
    foreach (['inet' => ['IPv4', $t['gw4']], 'inet6' => ['IPv6', $t['gw6']]] as $family => [$label, $gateway]) {
        if ($gateway === null || $t['nat'][$family] !== []) {
            continue;
        }
        $behind = $nat['behind'][$family];
        if ($nat['unloaded'][$family]) {
            $unloaded = true;
        } elseif ($behind === []) {
            $t['findings'][] = wgct_finding('nat-missing', "no {$label} {$on}",
                in_array($core['nat_mode'], WGCT_NAT_RULE_MODES, true) ? null : 'Firewall > NAT > Source NAT: set the mode to Hybrid, then add rules on'
                    . ' the tunnel interface (Create adds them from a template tunnel or the NAT sources)');
        } elseif (in_array(true, array_column($behind, 'loaded'), true)) {
            $t['findings'][] = wgct_finding('nat-missing', "no {$label} {$on}: " . wgct_nat_behind_text($behind, $core['nat_mode']),
                wgct_nat_behind_fix($behind));
        } else {
            array_push($held, ...$behind);
        }
    }
    if ($held !== []) {
        $held = array_values(array_unique($held, SORT_REGULAR));
        $t['findings'][] = wgct_finding('nat-missing', wgct_nat_behind_text($held, $core['nat_mode']), wgct_nat_behind_fix($held));
    }
    if ($unloaded) {
        $t['findings'][] = wgct_finding('nat-missing', wgct_nat_unloaded_text($core['nat_mode']),
            'Hybrid loads these rules beside core\'s automatic ones');
    }

    /* each monitor IP must be used for nothing else (the IPv6 monitor included) */
    foreach ([[$t['monitor'], $t['gw4']], [$t['monitor6'], $t['gw6']]] as [$m, $own]) {
        if ($m === '') {
            continue;
        }
        $key = wgct_canon_ip_zoned($m) ?? $m;
        $others = array_values(array_diff($ctx['monitor_users'][$key] ?? [], [$own]));
        if (!empty($others)) {
            $t['findings'][] = wgct_finding('monitor-shared', "{$m} is also monitored by " . implode(', ', $others));
        } elseif (in_array($key, $ctx['resolvers'], true)) {
            $t['findings'][] = wgct_finding('monitor-shared', "{$m} is a system DNS server or Unbound forwarder");
        }
    }

    /* the IPv6 gateway's monitor state */
    if ($t['monitor6_mode'] === 'off') {
        $t['findings'][] = wgct_finding('ipv6-unmonitored', "{$t['gw6']}: IPv6 health follows the IPv4 tunnel only");
    } elseif ($t['monitor6_mode'] === 'empty') {
        $t['findings'][] = wgct_finding('ipv6-unmonitored',
            "{$t['gw6']}: monitoring on with no monitor IP: core pings the next hop, which never answers, so the gateway reads down");
    } elseif ($t['monitor6_mode'] === 'monitored') {
        $why = wgct_monitor6_repair_reasons($core, $t);
        $routesOff = !($core['ipv6_routes'] ?? true);
        if ($routesOff) {
            $why[] = 'the monitor routes are not maintained; a tunnel restart leaves this gateway unmeasured and reading down';
        }
        if ($why !== []) {
            $t['findings'][] = wgct_finding('ipv6-monitor-config', "{$t['gw6']}: " . implode('; ', $why),
                $routesOff && count($why) === 1 ? 'Settings: turn on IPv6 addresses and routes' : null);
        }
    }

    foreach ($core['groups'] as $group => $members) {
        if (in_array($t['gw4'], $members, true) || in_array($t['gw6'], $members, true)) {
            $t['groups'][] = $group;
        }
    }
    $t['enforceable'] = $t['enabled'] && $t['bound_wan'] !== null && !wgct_blocked($t);
    return $t;
}

/**
 * Why a monitored IPv6 gateway needs Edit's re-save: core may route its monitor, or its
 * thresholds are tighter than its IPv4 gateway's. The routes switch is not a reason: Edit cannot fix it. Pure.
 *
 * @param array $core wgct_core_snapshot()
 * @param array $t    a derived record with a gw6
 * @return list<string>
 */
function wgct_monitor6_repair_reasons(array $core, array $t): array {
    $g6 = $core['gateways'][$t['gw6']] ?? null;
    if ($g6 === null) {
        return [];
    }
    $why = [];
    if (empty($g6['monitor_noroute'])) {
        $why[] = 'core would route its monitor (monitor_noroute off)';
    }
    $g4 = $t['gw4'] !== null ? ($core['gateways'][$t['gw4']] ?? null) : null;
    if ($g4 !== null) {
        $defaults = $core['dpinger_defaults'] ?? [];
        foreach (['latencyhigh', 'losshigh'] as $field) {
            $v4 = wgct_threshold((string)($g4[$field] ?? ''), $defaults[$field] ?? null);
            $v6 = wgct_threshold((string)($g6[$field] ?? ''), $defaults[$field] ?? null);
            if ($v4 !== null && $v6 !== null && $v6 < $v4) {
                $why[] = "{$field} {$v6} is below {$t['gw4']}'s {$v4}";
            }
        }
    }
    return $why;
}

/**
 * A gateway threshold as a number: the value, or core's default when it is empty. Pure.
 *
 * @param string              $value   the stored value ('' when unset)
 * @param int|string|null     $default core's default, null when unknown
 * @return int|null null when unset with no default, or not a whole number
 */
function wgct_threshold(string $value, int|string|null $default): ?int {
    if ($value !== '') {
        return ctype_digit($value) ? (int)$value : null;
    }
    return $default === null ? null : (int)$default;
}

/**
 * The health mirror's inputs: pass 1 needs an enforceable (bound) tunnel,
 * pass 2 only an enabled, unblocked tunnel with both gateways.
 *
 * @param array $derived wgct_derive()
 * @return array ['underlays' => [gw4 => WAN gateway], 'pairs' => [gw4 => gw6]]
 */
function wgct_mirror_inputs(array $derived) {
    $underlays = [];
    $pairs = [];
    foreach ($derived['tunnels'] as $t) {
        if (!$t['enabled'] || wgct_blocked($t) || $t['gw4'] === null) {
            continue;
        }
        if ($t['enforceable']) {
            $underlays[$t['gw4']] = $t['bound_wan'];
        }
        if ($t['gw6'] !== null) {
            $pairs[$t['gw4']] = $t['gw6'];
        }
    }
    return ['underlays' => $underlays, 'pairs' => $pairs];
}

/**
 * gateway_config.php's output, read by wgct.sh's route set and status: `state|on`, `state|off` (the
 * plugin enabled, IPv6 routes off: the service runs with no route set) or `state|disabled` (the plugin off),
 * then one `route` line per tunnel the route set configures and one `keep` line per managed
 * tunnel that is blocked (its recorded routes are kept, never deleted, while the finding stands). A tunnel
 * with no IPv6 or a disabled instance gets no line. Pure.
 *
 * @param array $derived    wgct_derive()
 * @param bool  $enabled    the plugin's Enable switch
 * @param bool  $ipv6Routes the "IPv6 addresses and routes" switch
 * @return list<string>
 */
function wgct_route_lines(array $derived, bool $enabled, bool $ipv6Routes): array {
    if (!$enabled) {
        return ['state|disabled'];
    }
    if (!$ipv6Routes) {
        return ['state|off'];
    }
    $clean = fn (mixed $v): string => str_replace(['|', "\r", "\n"], ' ', trim((string)$v));
    $lines = ['state|on'];
    foreach ($derived['tunnels'] as $t) {
        if (!wgct_valid_wg_device($t['device'])) {
            continue;
        }
        if (wgct_blocked($t)) {
            $lines[] = 'keep|' . $clean($t['device']);
            continue;
        }
        if (!$t['enabled'] || $t['gw4'] === null || $t['gw6'] === null || $t['ipv6_address'] === null
            || (string)$t['ipv6_next_hop'] === '') {
            continue;
        }
        /* the same shapes the snapshot enforced, again at the point the line is written */
        $address = explode('/', (string)$t['ipv6_address'], 2);
        if (!wgct_valid_ip_field($address[0]) || (isset($address[1]) && preg_match('/^[0-9]{1,3}$/D', $address[1]) !== 1)
            || !wgct_valid_ip_field($t['ipv6_next_hop']) || !wgct_valid_ip_field($t['monitor6'], true)
            || !wgct_valid_gateway_name($t['gw4']) || !wgct_valid_gateway_name($t['gw6'])) {
            continue;
        }
        /* canonical, so the shell compares whole fields: fd00::1:1 is not fd00::1:10 */
        $canonAddress = wgct_canon_ip($address[0]);
        $canonNextHop = wgct_canon_ip_zoned((string)$t['ipv6_next_hop']);
        if ($canonAddress === null || $canonNextHop === null) {
            continue;
        }
        $lines[] = implode('|', array_map($clean, ['route', $t['device'],
            $canonAddress . (isset($address[1]) ? '/' . $address[1] : ''), $canonNextHop, $t['gw4'], $t['gw6'], $t['monitor6']]));
    }
    return $lines;
}

/**
 * gateway_config.php's output while a migration is pending: `state|pending` in place of the
 * state line, so wgct.sh's route set changes nothing, and the route lines kept for its status listing. Pure.
 *
 * @param list<string> $lines wgct_route_lines()
 * @return list<string>
 */
function wgct_route_lines_pending(array $lines): array {
    return array_merge(['state|pending'], array_slice($lines, 1));
}

/* the pin set of a render with no pin of either form */
const WGCT_NO_PINS = ['wan' => [], 'inner' => [], 'log' => []];

/**
 * What the WAN pins and inner-source rules cover, from each record's
 * pins: a bound tunnel is pinned whatever
 * its findings, for every bound peer. Pure; canonical order so two sets compare
 * with ===. A pin whose WAN cannot be resolved to an enabled interface keeps
 * its entry with wan_if '' -- fail closed, so the handshake is blocked on every
 * interface rather than left unpinned.
 * Each rule type of a tunnel goes by its mode: block puts it in wan or inner, which the tunnels share; log puts it in
 * log, one entry per tunnel and rule, so a log entry names its tunnel; none leaves it out. A tunnel $modes does not
 * name blocks.
 *
 * @param array $derived wgct_derive()
 * @param array<string, array<string, string>> $modes wgct_rule_modes()
 * @return array{wan: list<array{wan_if: string, family: string, endpoints: list<string>}>, inner: list<string>, log: list<array{tunnel: string, name: string, type: string, interface: string, family: string, endpoints: list<string>}>}
 *         inner holds interface keys; log is sorted by tunnel, type, interface and family, its type one of
 *         WGCT_RULE_TYPES, and an inner_source entry has the family inet46 and no endpoints
 */
function wgct_pin_set(array $derived, array $modes): array {
    $wan = [];
    $inner = [];
    $log = [];
    /* the NUL separator sorts before every character of a field, so the keys sort as the fields do */
    $logEntry = function (array $t, string $type, string $interface, string $family, array $endpoints) use (&$log): void {
        $log[implode("\0", [$t['uuid'], $type, $interface, $family])] = ['tunnel' => $t['uuid'], 'name' => $t['name'],
            'type' => $type, 'interface' => $interface, 'family' => $family, 'endpoints' => $endpoints];
    };
    foreach ($derived['tunnels'] as $t) {
        $wanMode = $modes[$t['uuid']]['wan_pins'] ?? 'block';
        $innerMode = $modes[$t['uuid']]['inner_source'] ?? 'block';
        if ($innerMode !== 'none' && $t['pins']['inner'] && wgct_valid_interface_key($t['interface'])) {
            if ($innerMode === 'log') {
                $logEntry($t, 'inner_source', $t['interface'], 'inet46', []);
            } else {
                $inner[] = $t['interface'];
            }
        }
        if ($wanMode === 'none') {
            continue;
        }
        $own = [];
        foreach ($t['pins']['wan'] as [$ip, $wanIf]) {
            if (!wgct_valid_ip_field($ip)) {
                continue;
            }
            $family = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? 'inet6' : 'inet';
            /* a WAN interface key that fails the mask is treated as unresolved: the handshake is blocked everywhere */
            $own[(wgct_valid_interface_key($wanIf) ? $wanIf : '') . '|' . $family][] = $ip;
        }
        foreach ($own as $key => $eps) {
            if ($wanMode === 'log') {
                [$wanIf, $family] = explode('|', $key);
                $logEntry($t, 'wan_pins', $wanIf, $family, wgct_sorted_endpoints($eps));
            } else {
                $wan[$key] = array_merge($wan[$key] ?? [], $eps);
            }
        }
    }
    ksort($wan);
    $wanOut = [];
    foreach ($wan as $key => $eps) {
        [$wanIf, $family] = explode('|', $key);
        $wanOut[] = ['wan_if' => $wanIf, 'family' => $family, 'endpoints' => wgct_sorted_endpoints($eps)];
    }
    $inner = array_values(array_unique($inner));
    sort($inner);
    ksort($log, SORT_STRING);
    return ['wan' => $wanOut, 'inner' => $inner, 'log' => array_values($log)];
}

/**
 * @param list<string> $endpoints
 * @return list<string> each once, sorted. Pure.
 */
function wgct_sorted_endpoints(array $endpoints): array {
    $endpoints = array_values(array_unique($endpoints));
    sort($endpoints);
    return $endpoints;
}

/**
 * The label of the block rule for the endpoints whose WAN cannot be resolved, which blocks them on every interface. Every
 * such tunnel shares it. Pure.
 *
 * @param string $family inet or inet6
 * @return string
 */
function wgct_anywhere_label(string $family): string {
    return md5('wgct-pin-wan-anywhere-' . $family);
}

/**
 * registerFilterRule() confs for the block rules of a pin set, in a stable order. Labels are
 * md5 hashes: core's live log (scripts/filter/read_log.py) only resolves a
 * rule id back to its description when the label is at least 32 hex
 * characters, and a hash stays stable across endpoint changes.
 *
 * @param array $pinSet wgct_pin_set()
 * @return array list of rule confs
 */
function wgct_pin_rules(array $pinSet) {
    $rules = [];
    foreach ($pinSet['wan'] as $w) {
        $w['endpoints'] = array_values(array_filter($w['endpoints'], 'wgct_valid_ip_field'));
        if ($w['endpoints'] === []) {
            continue;
        }
        if ($w['wan_if'] === '' || !wgct_valid_interface_key($w['wan_if'])) {
            /* the bound WAN could not be resolved: block the handshake everywhere instead of leaving it unpinned */
            $rules[] = [
                'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true,
                'ipprotocol' => $w['family'], 'protocol' => 'udp', 'to' => implode(',', $w['endpoints']),
                'label' => wgct_anywhere_label($w['family']),
                'descr' => "WireGuard Upstream Tunnels: this tunnel's bound WAN is unavailable, so its handshakes are blocked on every interface",
            ];
            continue;
        }
        $rules[] = [
            'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true,
            'interface' => $w['wan_if'], 'interfacenot' => true, 'ipprotocol' => $w['family'],
            'protocol' => 'udp', 'to' => implode(',', $w['endpoints']),
            'label' => md5('wgct-pin-wan-' . $w['wan_if'] . '-' . $w['family']),
            'descr' => 'WireGuard Upstream Tunnels: blocks handshakes of the tunnels bound to this WAN on every other interface',
        ];
    }
    foreach ($pinSet['inner'] as $opt) {
        if (!wgct_valid_interface_key($opt)) {
            continue;
        }
        /* only the tunnel's own addresses, not (self): every tunnel's address is the firewall's, so (self) let one
         * tunnel's NATed source out of another, and a provider that learns the client address from traffic then
         * sends that tunnel's replies to the wrong address.
         * The label names the source too, so pf still holding an older form reads as missing to freshness. */
        $from = $opt . 'ip';
        $rules[] = [
            'type' => 'block', 'direction' => 'out', 'quick' => true, 'log' => true,
            'interface' => $opt, 'ipprotocol' => 'inet46', 'from' => $from, 'from_not' => true,
            'label' => md5('wgct-pin-inner-' . $opt . '-' . $from),
            'descr' => "WireGuard Upstream Tunnels: only traffic NATed to this tunnel's own address may enter it",
        ];
    }
    return $rules;
}

/**
 * The label of a log-only rule: 32 hex digits, as a block rule's is (wgct_pin_rules()) and never equal to one. It names
 * the tunnel, so no two tunnels share one, and not the endpoints, so it stays across an endpoint change. Pure.
 *
 * @param array{tunnel: string, name: string, type: string, interface: string, family: string, endpoints: list<string>} $entry
 *        an entry of wgct_pin_set()'s log
 * @return string
 */
function wgct_log_label(array $entry): string {
    return $entry['type'] === 'inner_source'
        ? md5("wgct-log-inner-{$entry['tunnel']}-{$entry['interface']}")
        : md5("wgct-log-wan-{$entry['tunnel']}-{$entry['interface']}-{$entry['family']}");
}

/**
 * registerFilterRule() confs for the log-only rules of a pin set, in its order: a match rule with the conditions of the
 * block rule it stands for, which logs each new connection and, not being quick, decides nothing. A WAN that could not
 * be resolved gives a rule on no interface, as the block would be. The description names the tunnel, by its uuid when
 * core would not accept the name (a restored configuration can hold any text). Pure.
 *
 * @param list<array{tunnel: string, name: string, type: string, interface: string, family: string, endpoints: list<string>}> $log
 *        wgct_pin_set()'s log
 * @return list<array> rule confs
 */
function wgct_log_rules(array $log): array {
    $rules = [];
    foreach ($log as $e) {
        $name = preg_match(WGCT_INSTANCE_NAME_MASK, $e['name']) === 1
            ? $e['name'] : (string)preg_replace('/[^0-9A-Za-z._-]/', '', $e['tunnel']);
        $conf = ['type' => 'match', 'direction' => 'out', 'quick' => false, 'log' => true, 'ipprotocol' => $e['family']];
        $onInterface = wgct_valid_interface_key($e['interface']);
        if ($e['type'] === 'inner_source') {
            if (!$onInterface) {
                continue;
            }
            $conf += ['interface' => $e['interface'], 'from' => $e['interface'] . 'ip', 'from_not' => true];
            $what = 'only NATed traffic into the tunnel';
        } else {
            $endpoints = array_values(array_filter($e['endpoints'], 'wgct_valid_ip_field'));
            if ($endpoints === []) {
                continue;
            }
            $conf += $onInterface ? ['interface' => $e['interface'], 'interfacenot' => true] : [];
            $conf += ['protocol' => 'udp', 'to' => implode(',', $endpoints)];
            $what = 'WAN pins';
        }
        $rules[] = $conf + ['label' => wgct_log_label($e),
            'descr' => "WireGuard Upstream Tunnels: {$name}: {$what}, log only, blocks nothing"];
    }
    return $rules;
}

/**
 * Whether a tunnel gets the MSS clamp: an enabled instance whose valid wgN device has an enabled interface
 * assignment, which gives its MTU, whatever its findings. Core comments out a rule on a disabled interface, so a clamp
 * there would be wanted but never be in pf. The clamp is not a pin, so a tunnel with no binding route gets it
 * too. Pure.
 *
 * @param array $t derived record
 * @return bool
 */
function wgct_mss_applies(array $t): bool {
    return $t['enabled'] && $t['interface'] !== null && $t['interface_enabled'] && wgct_valid_wg_device($t['device']);
}

/**
 * One tunnel's MSS clamp, as rendered and as shown in the GUI/CLI: the MTU less the IP and TCP headers. IPv4 only when
 * the MTU is at least 576, IPv6 only when the tunnel has an IPv6 address and the MTU is at least 1280 (a smaller one
 * is mtu-too-small), and neither above WGCT_MAX_MSS. Null altogether -- not an array of two nulls -- when the clamp
 * switch is off or wgct_mss_applies() is false. Pure.
 *
 * @param array $t        derived tunnel record
 * @param bool  $mssClamp the mss_clamp switch
 * @return array|null ['v4' => int|null, 'v6' => int|null], or null
 */
function wgct_clamp_for(array $t, bool $mssClamp): ?array {
    if (!$mssClamp || !wgct_mss_applies($t)) {
        return null;
    }
    $mtu = (int)$t['mtu'];
    return [
        'v4' => $mtu >= 576 && $mtu - 40 <= WGCT_MAX_MSS ? $mtu - 40 : null,
        'v6' => $t['ipv6_address'] !== null && $mtu >= 1280 && $mtu - 60 <= WGCT_MAX_MSS ? $mtu - 60 : null,
    ];
}

/**
 * The MSS clamps to render, in a stable order. Pure.
 *
 * @param array $derived  wgct_derive()
 * @param bool  $mssClamp the mss_clamp switch
 * @return list<array{interface: string, family: string, max_mss: int}> sorted by interface, then family
 */
function wgct_mss_set(array $derived, bool $mssClamp): array {
    $set = [];
    foreach ($derived['tunnels'] as $t) {
        $clamp = wgct_clamp_for($t, $mssClamp);
        if ($clamp === null || !wgct_valid_interface_key($t['interface'])) {
            continue;
        }
        foreach (['inet' => $clamp['v4'], 'inet6' => $clamp['v6']] as $family => $mss) {
            if ($mss !== null) {
                $set[] = ['interface' => $t['interface'], 'family' => $family, 'max_mss' => $mss];
            }
        }
    }
    usort($set, fn (array $a, array $b): int => [$a['interface'], $a['family']] <=> [$b['interface'], $b['family']]);
    return $set;
}

/**
 * registerFilterRule() confs for an MSS set: a match rule per family and interface, in both directions, because the
 * segment size a LAN host uses is set by the SYN-ACK arriving inbound on the tunnel. The label names the value too, so
 * pf still holding an older clamp reads as missing to freshness. Pure.
 *
 * @param list<array{interface: string, family: string, max_mss: int}> $mssSet wgct_mss_set()
 * @return list<array> rule confs
 */
function wgct_clamp_rules(array $mssSet): array {
    $rules = [];
    foreach ($mssSet as $m) {
        $rules[] = [
            'type' => 'match', 'direction' => 'any', 'quick' => false, 'interface' => $m['interface'],
            'ipprotocol' => $m['family'], 'protocol' => 'tcp', 'scrub' => 'max-mss ' . $m['max_mss'],
            'label' => md5("wgct-mss-{$m['interface']}-{$m['family']}-{$m['max_mss']}"),
            'descr' => "WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to {$m['max_mss']}; it allows and blocks nothing",
        ];
    }
    return $rules;
}

/**
 * Every rule the plugin registers with core: the MSS clamp's, then the log-only ones, then the pins that block. A
 * log-only rule stands before the blocks, which are quick, so it sees every packet a block would. Pure.
 *
 * @param array $pinSet wgct_pin_set()
 * @param list<array{interface: string, family: string, max_mss: int}> $mssSet wgct_mss_set()
 * @return list<array> rule confs
 */
function wgct_rules(array $pinSet, array $mssSet): array {
    return array_merge(wgct_clamp_rules($mssSet), wgct_log_rules($pinSet['log']), wgct_pin_rules($pinSet));
}

/**
 * Self-tests for the derivation. No config, no processes.
 *
 * @return int exit code, 0 when every case passes
 */
function wgct_tunnels_selftest() {
    $gw = function (array $o = []) {
        return $o + [
            'uuid' => 'u-' . bin2hex(random_bytes(4)), 'interface' => 'opt1', 'ipprotocol' => 'inet',
            'gateway' => '', 'monitor' => '', 'disabled' => false, 'force_down' => false,
            'losshigh' => '', 'losslow' => '', 'time_period' => '', 'monitor_disable' => false,
            'monitor_noroute' => false, 'latencylow' => '', 'latencyhigh' => '',
        ];
    };
    $base = function () use ($gw) {
        return [
            'instances' => [
                'i-a' => ['name' => 'tun_a', 'enabled' => true, 'instance' => '1', 'mtu' => '1376',
                          'tunneladdress' => ['192.0.2.2/32', 'fd00::1:1/128'], 'peers' => ['p-a']],
            ],
            'peers' => ['p-a' => ['name' => 'tun_a', 'serveraddress' => '198.51.100.10', 'serverport' => '51820']],
            'interfaces' => [
                'wan' => ['if' => 'igc1', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''],
                'opt1' => ['if' => 'igc2', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''],
                'opt11' => ['if' => 'wg1', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''],
            ],
            'routes' => ['r-a' => ['network' => '198.51.100.10/32', 'gateway' => 'WAN_A', 'enabled' => true]],
            'gateways' => [
                'WAN_A' => $gw(['interface' => 'opt1', 'gateway' => '192.0.2.1']),
                'WAN_A6' => $gw(['interface' => 'opt1', 'ipprotocol' => 'inet6', 'gateway' => 'fe80::1']),
                'tun_a' => $gw(['interface' => 'opt11', 'gateway' => '10.2.0.4', 'monitor' => '203.0.113.9']),
                'tun_a-ipv6' => $gw(['interface' => 'opt11', 'ipprotocol' => 'inet6', 'gateway' => 'fd00::1:2',
                                     'monitor' => '2001:db8:ffff::9', 'monitor_noroute' => true]),
                'NO_DEFAULT4' => $gw(['interface' => 'opt10']),
                'NO_DEFAULT6' => $gw(['interface' => 'opt10', 'ipprotocol' => 'inet6']),
            ],
            'interface_groups' => [],
            'nat_mode' => 'hybrid',
            'snat' => wgct_source_nat_rows('hybrid', [
                ['interface' => 'opt11', 'ipprotocol' => 'inet', 'source_net' => 'opt3'],
                ['interface' => 'opt11', 'ipprotocol' => 'inet6', 'source_net' => 'opt3'],
            ]),
            'groups' => ['grp_a' => ['tun_a', 'WAN_A'], 'grp_b' => ['WAN_A']],
            'dns_servers' => ['203.0.113.53'],
            'forwarders' => ['203.0.113.54'],
            'ipv6_routes' => true,
            'dpinger_defaults' => ['latencylow' => 200, 'latencyhigh' => 500, 'losslow' => 10, 'losshigh' => 20],
        ];
    };
    $codes = function (array $t) {
        $c = array_map(function ($f) { return $f['code']; }, $t['findings']);
        sort($c);
        return $c;
    };
    /* the tunnel moved to an IPv6 endpoint bound by a /128 via WAN_A6; $net and $gwName override the route */
    $v6 = function (array $c, string $net = '2001:db8:0::10/128', string $gwName = 'WAN_A6') {
        $c['peers']['p-a']['serveraddress'] = '2001:DB8::10';
        $c['routes']['r-a'] = ['network' => $net, 'gateway' => $gwName, 'enabled' => true];
        return $c;
    };
    $cases = [
        // description, mutate(core), managed, expected codes, expected enforceable
        ['healthy tunnel => no findings, enforceable', function ($c) { return $c; }, ['i-a'], [], true],
        ['instance deleted => instance-missing (blocking)', function ($c) { return $c; }, ['i-gone'], ['instance-missing'], false],
        ['disabled instance => no finding, not enforceable',
            function ($c) { $c['instances']['i-a']['enabled'] = false; return $c; }, ['i-a'], [], false],
        ['two peers => not-single-peer',
            function ($c) { $c['instances']['i-a']['peers'][] = 'p-b'; return $c; }, ['i-a'], ['not-single-peer'], false],
        ['hostname endpoint => endpoint-unsupported',
            function ($c) { $c['peers']['p-a']['serveraddress'] = 'vpn.example.net'; return $c; }, ['i-a'], ['endpoint-unsupported'], false],
        ['endpoint edited, old route left => unbound + stale-route',
            function ($c) { $c['peers']['p-a']['serveraddress'] = '198.51.100.20'; return $c; }, ['i-a'], ['stale-route', 'unbound'], false],
        ['route disabled => unbound only (no stale candidate)',
            function ($c) { $c['routes']['r-a']['enabled'] = false; return $c; }, ['i-a'], ['unbound'], false],
        ['bound WAN gateway disabled => wan-unavailable, still enforceable',
            function ($c) { $c['gateways']['WAN_A']['disabled'] = true; return $c; }, ['i-a'], ['wan-unavailable'], true],
        ['device not assigned => not-assigned',
            function ($c) { unset($c['interfaces']['opt11']); return $c; }, ['i-a'], ['not-assigned'], false],
        ['tunnel interface disabled => interface-disabled, not enforceable',
            function ($c) { $c['interfaces']['opt11']['enable'] = false; return $c; }, ['i-a'], ['interface-disabled'], false],
        ['two IPv4 gateways on the interface => ambiguous-gateway',
            function ($c) use ($gw) { $c['gateways']['tun_a_2'] = $gw(['interface' => 'opt11']); return $c; }, ['i-a'], ['ambiguous-gateway'], false],
        ['IPv6 gateway without IPv6 address => ipv6-incomplete',
            function ($c) { $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32']; return $c; }, ['i-a'], ['ipv6-incomplete'], true],
        ['interface MTU differs => mtu-override',
            function ($c) { $c['interfaces']['opt11']['mtu'] = '1300'; return $c; }, ['i-a'], ['mtu-override'], true],
        ['interface MSS set => legacy-mss',
            function ($c) { $c['interfaces']['opt11']['mss'] = '1376'; return $c; }, ['i-a'], ['legacy-mss'], true],
        ['no IPv6 NAT => nat-missing',
            function ($c) { array_pop($c['snat']); return $c; }, ['i-a'], ['nat-missing'], true],
        ['monitor is a system DNS server => monitor-shared',
            function ($c) { $c['gateways']['tun_a']['monitor'] = '203.0.113.53'; return $c; }, ['i-a'], ['monitor-shared'], true],
        ['monitor shared with another gateway => monitor-shared',
            function ($c) { $c['gateways']['WAN_A']['monitor'] = '203.0.113.9'; return $c; }, ['i-a'], ['monitor-shared'], true],
        ['route via the tunnel device itself is excluded => unbound, no stale-route',
            function ($c) {
                $c['routes']['r-a']['enabled'] = false;
                $c['routes']['r-b'] = ['network' => '198.51.100.10/32', 'gateway' => 'tun_a', 'enabled' => true];
                return $c;
            }, ['i-a'], ['unbound'], false],
        ['no IPv4 outbound NAT => nat-missing, enforceable',
            function ($c) { $c['snat'] = [$c['snat'][1]]; return $c; }, ['i-a'], ['nat-missing'], true],
        ['IPv6 gateway removed, IPv6 address kept => ipv6-incomplete, enforceable',
            function ($c) { unset($c['gateways']['tun_a-ipv6']); return $c; }, ['i-a'], ['ipv6-incomplete'], true],
        ['two IPv6 tunnel addresses => ipv6-incomplete, enforceable',
            function ($c) { $c['instances']['i-a']['tunneladdress'][] = 'fd00::1:3/128'; return $c; }, ['i-a'], ['ipv6-incomplete'], true],
        ['bound WAN interface disabled => wan-unavailable, enforceable',
            function ($c) { $c['interfaces']['opt1']['enable'] = false; return $c; }, ['i-a'], ['wan-unavailable'], true],
        ['zero peers => not-single-peer',
            function ($c) { $c['instances']['i-a']['peers'] = []; return $c; }, ['i-a'], ['not-single-peer'], false],
        ['(a) IPv6 endpoint, non-canonical, /128 via an IPv6 WAN gateway => no findings, enforceable',
            function ($c) use ($v6) { return $v6($c); }, ['i-a'], [], true],
        ['(b) link-local IPv6 endpoint => endpoint-unsupported',
            function ($c) { $c['peers']['p-a']['serveraddress'] = 'fe80::10'; return $c; }, ['i-a'], ['endpoint-unsupported'], false],
        ['(c) IPv6 endpoint with no /128 route => unbound, and no IPv4 stale candidate offered',
            function ($c) { $c['peers']['p-a']['serveraddress'] = '2001:db8::10'; return $c; }, ['i-a'], ['unbound'], false],
        ['(d) IPv6 endpoint, /128 via an IPv4 gateway => wan-unavailable, enforceable (fails closed)',
            function ($c) use ($v6) { return $v6($c, '2001:db8::10/128', 'WAN_A'); }, ['i-a'], ['wan-unavailable'], true],
        ['(e) IPv6 endpoint via a gateway on a 6rd WAN => wan-unavailable',
            function ($c) use ($v6) { $c['interfaces']['opt1']['ipaddrv6'] = '6rd'; return $v6($c); }, ['i-a'], ['wan-unavailable'], true],
        ['(f) IPv4 gateway on a 6rd WAN binds as today',
            function ($c) { $c['interfaces']['opt1']['ipaddrv6'] = '6rd'; return $c; }, ['i-a'], [], true],
        ['(g) IPv6 endpoint, /128 via an unsaved gateway => wan-unavailable',
            function ($c) use ($v6) { return $v6($c, '2001:db8::10/128', 'WAN_DHCP6'); }, ['i-a'], ['wan-unavailable'], true],
        ['(h) IPv6 gateway with monitoring off => ipv6-unmonitored, enforceable',
            function ($c) { $c['gateways']['tun_a-ipv6']['monitor_disable'] = true; $c['gateways']['tun_a-ipv6']['monitor'] = ''; return $c; },
            ['i-a'], ['ipv6-unmonitored'], true],
        ['(i) IPv6 gateway monitoring on with no monitor => ipv6-unmonitored',
            function ($c) { $c['gateways']['tun_a-ipv6']['monitor'] = ''; return $c; }, ['i-a'], ['ipv6-unmonitored'], true],
        ['(j) monitored IPv6 gateway with monitor_noroute off => ipv6-monitor-config',
            function ($c) { $c['gateways']['tun_a-ipv6']['monitor_noroute'] = false; return $c; }, ['i-a'], ['ipv6-monitor-config'], true],
        ['(k) IPv6 latencyhigh (empty = default 500) below the IPv4 gateway\'s 1600 => ipv6-monitor-config',
            function ($c) { $c['gateways']['tun_a']['latencyhigh'] = '1600'; return $c; }, ['i-a'], ['ipv6-monitor-config'], true],
        ['(l) IPv6 losshigh below the IPv4 gateway\'s => ipv6-monitor-config',
            function ($c) { $c['gateways']['tun_a']['losshigh'] = '20'; $c['gateways']['tun_a-ipv6']['losshigh'] = '10'; return $c; },
            ['i-a'], ['ipv6-monitor-config'], true],
        ['(m) IPv6 addresses and routes switched off => ipv6-monitor-config',
            function ($c) { $c['ipv6_routes'] = false; return $c; }, ['i-a'], ['ipv6-monitor-config'], true],
        ['(n) IPv6 monitor shared with another gateway, spelled differently => monitor-shared',
            function ($c) { $c['gateways']['WAN_A6']['monitor'] = '2001:DB8:FFFF:0::9'; return $c; }, ['i-a'], ['monitor-shared'], true],
        ['(n) a zoned IPv6 monitor shared with another gateway, spelled differently => monitor-shared',
            function ($c) {
                $c['gateways']['tun_a-ipv6']['monitor'] = 'FE80::0001%wg1';
                $c['gateways']['WAN_A6']['monitor'] = 'fe80::1%wg1';
                return $c;
            }, ['i-a'], ['monitor-shared'], true],
    ];
    $fail = 0;
    $total = 0;
    foreach ($cases as [$desc, $mutate, $managed, $expCodes, $expEnf]) {
        $d = wgct_derive($mutate($base()), $managed);
        $t = $d['tunnels'][0];
        sort($expCodes);
        $ok = $codes($t) === $expCodes && $t['enforceable'] === $expEnf;
        $fail += $ok ? 0 : 1;
        $total++;
        printf("[%s] derive: %s\n", $ok ? 'PASS' : 'FAIL', $desc);
        if (!$ok) {
            printf("       codes %s enforceable %s\n", json_encode($codes($t)), var_export($t['enforceable'], true));
        }
    }

    /* wan-unavailable via an unknown gateway name on the route: bound_wan is still set to it */
    $c = $base();
    $c['routes']['r-a']['gateway'] = 'NOPE';
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $codes($t) === ['wan-unavailable'] && $t['enforceable'] === true && $t['bound_wan'] === 'NOPE'
        && $t['wan_interface'] === null;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: unknown gateway name on the route => wan-unavailable, bound_wan is the route's gateway, wan_interface fails closed\n", $ok ? 'PASS' : 'FAIL');

    /* a tunnel address that is no address counts in neither family */
    $c = $base();
    $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32', 'x:y/64', '2001:DB8::0050/128'];
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $t['ipv6_address'] === '2001:DB8::0050/128' && !in_array('ipv6-incomplete', $codes($t), true);
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: a tunnel address that is no address is no IPv6 address\n", $ok ? 'PASS' : 'FAIL');

    /* (b) an unsupported IPv6 endpoint is still shown in brackets; a hostname as it is */
    $c = $base();
    $c['peers']['p-a']['serveraddress'] = 'fe80::10';
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $c['peers']['p-a']['serveraddress'] = 'vpn.example.net';
    $h = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $t['endpoint'] === '[fe80::10]:51820' && $t['endpoint_ip'] === null && $h['endpoint'] === 'vpn.example.net:51820';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: (b) a link-local IPv6 endpoint is shown as [fe80::10]:51820, a hostname unbracketed\n", $ok ? 'PASS' : 'FAIL');

    /* interface MTU equal to the instance MTU => no override finding, mtu is the instance's */
    $c = $base();
    $c['interfaces']['opt11']['mtu'] = '1376';
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $codes($t) === [] && $t['enforceable'] === true && $t['mtu'] === 1376;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: interface MTU equal to instance MTU => no finding, mtu 1376\n", $ok ? 'PASS' : 'FAIL');

    /* neither instance nor interface sets an MTU => the WireGuard default */
    $c = $base();
    $c['instances']['i-a']['mtu'] = '';
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $codes($t) === [] && $t['enforceable'] === true && $t['mtu'] === 1420;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: no instance or interface MTU => default 1420\n", $ok ? 'PASS' : 'FAIL');

    /* an IPv6-looking "/32" network string must never become a binding or stale-route candidate */
    $c = $base();
    $c['peers']['p-a']['serveraddress'] = '198.51.100.20';
    $c['routes']['r-c'] = ['network' => '2001:db8::/32', 'gateway' => 'WAN_A', 'enabled' => true];
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $staleDetail = '';
    foreach ($t['findings'] as $f) {
        if ($f['code'] === 'stale-route') {
            $staleDetail = $f['detail'];
        }
    }
    $ok = $codes($t) === ['stale-route', 'unbound'] && $t['enforceable'] === false && strpos($staleDetail, '2001:db8') === false;
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: non-IPv4 \"/32\" network string is not a binding-route candidate\n", $ok ? 'PASS' : 'FAIL');

    /* record fields on the healthy tunnel */
    $t = wgct_derive($base(), ['i-a'])['tunnels'][0];
    $ok = $t['device'] === 'wg1' && $t['interface'] === 'opt11' && $t['bound_wan'] === 'WAN_A'
        && $t['wan_interface'] === 'opt1' && $t['endpoint'] === '198.51.100.10:51820'
        && $t['endpoint_ip'] === '198.51.100.10' && $t['mtu'] === 1376 && $t['gw4'] === 'tun_a'
        && $t['gw6'] === 'tun_a-ipv6' && $t['ipv6_address'] === 'fd00::1:1/128'
        && $t['ipv6_next_hop'] === 'fd00::1:2' && $t['nat'] === ['inet' => ['opt3'], 'inet6' => ['opt3']]
        && $t['groups'] === ['grp_a'] && $t['monitor'] === '203.0.113.9' && $t['endpoint_family'] === 'inet';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: healthy record fields\n", $ok ? 'PASS' : 'FAIL');

    $detail = function (array $t, string $code): string {
        foreach ($t['findings'] as $f) {
            if ($f['code'] === $code) {
                return $f['detail'] . ' | ' . $f['fix'];
            }
        }
        return '';
    };
    /* (h) record fields of an IPv6-endpoint tunnel */
    $t6 = wgct_derive($v6($base()), ['i-a'])['tunnels'][0];
    $ok = $t6['endpoint'] === '[2001:db8::10]:51820' && $t6['endpoint_ip'] === '2001:db8::10'
        && $t6['endpoint_family'] === 'inet6' && $t6['bound_wan'] === 'WAN_A6' && $t6['wan_interface'] === 'opt1';
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: IPv6 endpoint record fields\n", $ok ? 'PASS' : 'FAIL');

    /* (i) wrong-family gateway: bound, unresolvable, the anywhere pin in inet6 */
    $dm = wgct_derive($v6($base(), '2001:db8::10/128', 'WAN_A'), ['i-a']);
    $tm = $dm['tunnels'][0];
    $ok = $tm['bound_wan'] === 'WAN_A' && $tm['wan_interface'] === null
        && str_contains($detail($tm, 'wan-unavailable'), 'an IPv6 endpoint needs an IPv6 gateway')
        && wgct_pin_set($dm, wgct_selftest_modes(true, false))['wan'] === [['wan_if' => '', 'family' => 'inet6', 'endpoints' => ['2001:db8::10']]];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: wrong-family gateway fails closed with the inet6 anywhere pin\n", $ok ? 'PASS' : 'FAIL');

    /* (j) unsaved gateway: the save hint */
    $tu = wgct_derive($v6($base(), '2001:db8::10/128', 'WAN_DHCP6'), ['i-a'])['tunnels'][0];
    $ok = $tu['wan_interface'] === null
        && str_contains($detail($tu, 'wan-unavailable'), 'WAN_DHCP6 is not a saved gateway; save it once on System > Gateways');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: a route via an unsaved gateway names the fix\n", $ok ? 'PASS' : 'FAIL');

    /* (k) an IPv4 tunnel's stale candidates never include a /128 */
    $c = $base();
    $c['peers']['p-a']['serveraddress'] = '198.51.100.20';
    $c['routes']['r-x'] = ['network' => '2001:db8::99/128', 'gateway' => 'WAN_A6', 'enabled' => true];
    $tk = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = str_contains($detail($tk, 'stale-route'), '198.51.100.10/32 via WAN_A') && !str_contains($detail($tk, 'stale-route'), '2001:db8::99');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: stale candidates are filtered by the tunnel's family\n", $ok ? 'PASS' : 'FAIL');

    /* (l) unbound IPv6 endpoint's fix is now Rebind */
    $tl = wgct_derive((function ($c) { $c['peers']['p-a']['serveraddress'] = '2001:db8::10'; return $c; })($base()), ['i-a'])['tunnels'][0];
    $ok = str_contains($detail($tl, 'unbound'), 'no enabled /128 route to 2001:db8::10')
        && str_contains($detail($tl, 'unbound'), 'Rebind in the tunnel list');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: unbound IPv6 endpoint names the /128 route and Rebind\n", $ok ? 'PASS' : 'FAIL');

    /* (m) the pin set and rule for an IPv6 endpoint */
    $d6 = wgct_derive($v6($base()), ['i-a']);
    $ps6 = wgct_pin_set($d6, wgct_selftest_modes(true, false));
    $r6 = wgct_pin_rules($ps6)[0];
    $ok = $ps6['wan'] === [['wan_if' => 'opt1', 'family' => 'inet6', 'endpoints' => ['2001:db8::10']]]
        && $r6['ipprotocol'] === 'inet6' && $r6['to'] === '2001:db8::10' && $r6['label'] === md5('wgct-pin-wan-opt1-inet6');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: an IPv6 endpoint is pinned in inet6 on its WAN\n", $ok ? 'PASS' : 'FAIL');

    /* (n) the mirror follows the IPv6 bound gateway */
    $ok = wgct_mirror_inputs($d6)['underlays'] === ['tun_a' => 'WAN_A6'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] mirror inputs: an IPv6-endpoint tunnel's underlay is its IPv6 gateway\n", $ok ? 'PASS' : 'FAIL');

    /* global finding */
    $c = $base();
    unset($c['gateways']['NO_DEFAULT6']);
    $g = wgct_derive($c, ['i-a'])['global'];
    $ok = count($g) === 1 && $g[0]['code'] === 'sentinel-missing';
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: missing sentinel => sentinel-missing\n", $ok ? 'PASS' : 'FAIL');
    $ok = wgct_derive($c, [])['global'] === [];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] derive: no managed tunnels => no sentinel finding\n", $ok ? 'PASS' : 'FAIL');

    /* mirror inputs */
    $in = wgct_mirror_inputs(wgct_derive($base(), ['i-a']));
    $ok = $in === ['underlays' => ['tun_a' => 'WAN_A'], 'pairs' => ['tun_a' => 'tun_a-ipv6']];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] mirror inputs: healthy tunnel => underlay + pair\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['routes']['r-a']['enabled'] = false;
    $in = wgct_mirror_inputs(wgct_derive($c, ['i-a']));
    $ok = $in === ['underlays' => [], 'pairs' => ['tun_a' => 'tun_a-ipv6']];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] mirror inputs: unbound => no underlay, pair kept (pass 2 only)\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['instances']['i-a']['enabled'] = false;
    $in = wgct_mirror_inputs(wgct_derive($c, ['i-a']));
    $ok = $in === ['underlays' => [], 'pairs' => []];
    $fail += $ok ? 0 : 1;
    $total++;
    printf("[%s] mirror inputs: disabled instance => ignored\n", $ok ? 'PASS' : 'FAIL');

    /* renderers */
    $d = wgct_derive($base(), ['i-a']);
    $ok = $d['tunnels'][0]['wan_interface'] === 'opt1';
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: record carries the bound WAN's interface\n", $ok ? 'PASS' : 'FAIL');

    $ps = wgct_pin_set($d, wgct_selftest_modes(true, true));
    $ok = $ps === ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: pin set for one bound tunnel\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_pin_set($d, wgct_selftest_modes(false, false)) === ['wan' => [], 'inner' => [], 'log' => []]
        && WGCT_NO_PINS === ['wan' => [], 'inner' => [], 'log' => []];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: switches off => empty pin set\n", $ok ? 'PASS' : 'FAIL');

    $c = $base();
    $c['routes']['r-a']['enabled'] = false;
    $ok = wgct_pin_set(wgct_derive($c, ['i-a']), wgct_selftest_modes(true, true)) === WGCT_NO_PINS;
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: unbound tunnel is not pinned\n", $ok ? 'PASS' : 'FAIL');

    $rules = wgct_pin_rules($ps);
    $wanRule = $rules[0];
    $innerRule = $rules[1];
    $labelRe = '/^[0-9a-f]{32}$/D';
    $ok = count($rules) === 2
        && $wanRule['type'] === 'block' && $wanRule['direction'] === 'out' && $wanRule['quick'] === true && $wanRule['log'] === true
        && $wanRule['interface'] === 'opt1' && $wanRule['interfacenot'] === true && $wanRule['ipprotocol'] === 'inet'
        && $wanRule['protocol'] === 'udp' && $wanRule['to'] === '198.51.100.10'
        && preg_match($labelRe, $wanRule['label']) === 1 && $wanRule['label'] === md5('wgct-pin-wan-opt1-inet')
        && $innerRule['type'] === 'block' && $innerRule['direction'] === 'out' && $innerRule['quick'] === true && $innerRule['log'] === true
        && $innerRule['interface'] === 'opt11' && $innerRule['ipprotocol'] === 'inet46'
        && $innerRule['from'] === 'opt11ip' && $innerRule['from_not'] === true
        && preg_match($labelRe, $innerRule['label']) === 1 && $innerRule['label'] === md5('wgct-pin-inner-opt11-opt11ip');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: filter rule confs for the WAN pin and the inner-source block\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_mss_set($d, true) === [
        ['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336],
        ['interface' => 'opt11', 'family' => 'inet6', 'max_mss' => 1316],
    ];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: the MSS clamp for both families\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_clamp_rules([['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]]) === [[
        'type' => 'match', 'direction' => 'any', 'quick' => false, 'interface' => 'opt11', 'ipprotocol' => 'inet',
        'protocol' => 'tcp', 'scrub' => 'max-mss 1336', 'label' => md5('wgct-mss-opt11-inet-1336'),
        'descr' => 'WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to 1336; it allows and blocks nothing',
    ]] && wgct_clamp_rules([]) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: the filter rule conf of a clamp, its label naming the interface, the family and the value\n", $ok ? 'PASS' : 'FAIL');

    $set = wgct_mss_set($d, true);
    $pinSet = wgct_pin_set($d, wgct_selftest_modes(true, true));
    $ok = wgct_rules($pinSet, $set) === array_merge(wgct_clamp_rules($set), wgct_pin_rules($pinSet))
        && count(wgct_rules($pinSet, $set)) === 4;
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: every rule the plugin registers is the clamp's, then the pins'\n", $ok ? 'PASS' : 'FAIL');

    /* a restored configuration can hold any MTU, and a max-mss above 65535 would fail core's whole ruleset load */
    $c = $base();
    $c['interfaces']['opt11']['mtu'] = '70000';
    $high = wgct_derive($c, ['i-a']);
    $c['interfaces']['opt11']['mtu'] = '65575';
    $edge = wgct_mss_set(wgct_derive($c, ['i-a']), true);
    $ok = wgct_mss_set($high, true) === [] && wgct_clamp_for($high['tunnels'][0], true) === ['v4' => null, 'v6' => null]
        && array_column($edge, 'max_mss') === [65535, 65515];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: an MTU of 70000 gives no clamp; at 65575 the IPv4 value is 65535\n", $ok ? 'PASS' : 'FAIL');

    $c = $base();
    $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32'];
    unset($c['gateways']['tun_a-ipv6']);
    $ok = wgct_mss_set(wgct_derive($c, ['i-a']), true) === [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336]]
        && wgct_mss_set($d, false) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: IPv4-only tunnel => one clamp; clamp off => none\n", $ok ? 'PASS' : 'FAIL');

    /* a disabled WAN gateway (but its interface still up) is not "unresolvable": wan_interface stays set */
    $c = $base();
    $c['gateways']['WAN_A']['disabled'] = true;
    $ok = wgct_derive($c, ['i-a'])['tunnels'][0]['wan_interface'] === 'opt1';
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: WAN gateway disabled but its interface is up => wan_interface still resolvable\n", $ok ? 'PASS' : 'FAIL');

    /* fail closed: unknown gateway on the bound route => interface-less WAN pin */
    $c = $base();
    $c['routes']['r-a']['gateway'] = 'NOPE';
    $dUnknown = wgct_derive($c, ['i-a']);
    $ok = $dUnknown['tunnels'][0]['wan_interface'] === null;
    $psUnknown = wgct_pin_set($dUnknown, wgct_selftest_modes(true, true));
    $ok = $ok && $psUnknown === ['wan' => [['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $rulesUnknown = wgct_pin_rules($psUnknown);
    $wanRuleUnknown = $rulesUnknown[0];
    $ok = $ok && count($rulesUnknown) === 2
        && !array_key_exists('interface', $wanRuleUnknown) && !array_key_exists('interfacenot', $wanRuleUnknown)
        && $wanRuleUnknown['type'] === 'block' && $wanRuleUnknown['direction'] === 'out' && $wanRuleUnknown['quick'] === true
        && $wanRuleUnknown['log'] === true && $wanRuleUnknown['ipprotocol'] === 'inet' && $wanRuleUnknown['protocol'] === 'udp'
        && $wanRuleUnknown['to'] === '198.51.100.10' && $wanRuleUnknown['label'] === md5('wgct-pin-wan-anywhere-inet')
        && $wanRuleUnknown['descr'] === "WireGuard Upstream Tunnels: this tunnel's bound WAN is unavailable, so its handshakes are blocked on every interface";
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: unknown gateway on the bound route => interface-less WAN pin, fail closed\n", $ok ? 'PASS' : 'FAIL');

    /* fail closed: bound WAN interface disabled => interface-less WAN pin */
    $c = $base();
    $c['interfaces']['opt1']['enable'] = false;
    $dDisabled = wgct_derive($c, ['i-a']);
    $ok = $dDisabled['tunnels'][0]['wan_interface'] === null && $dDisabled['tunnels'][0]['enforceable'] === true;
    $psDisabled = wgct_pin_set($dDisabled, wgct_selftest_modes(true, true));
    $ok = $ok && $psDisabled === ['wan' => [['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]], 'inner' => ['opt11'], 'log' => []];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: bound WAN interface disabled => interface-less WAN pin, fail closed\n", $ok ? 'PASS' : 'FAIL');

    /* two enforceable tunnels bound to the same WAN, distinct endpoints => merged and sorted */
    $c = $base();
    $c['instances']['i-b'] = ['name' => 'tun_b', 'enabled' => true, 'instance' => '2', 'mtu' => '1420',
                              'tunneladdress' => ['192.0.2.3/32'], 'peers' => ['p-b']];
    $c['peers']['p-b'] = ['name' => 'tun_b', 'serveraddress' => '198.51.100.30', 'serverport' => '51821'];
    $c['interfaces']['opt12'] = ['if' => 'wg2', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $c['routes']['r-b'] = ['network' => '198.51.100.30/32', 'gateway' => 'WAN_A', 'enabled' => true];
    $ps2 = wgct_pin_set(wgct_derive($c, ['i-a', 'i-b']), wgct_selftest_modes(true, true));
    $ok = $ps2 === ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10', '198.51.100.30']]],
                    'inner' => ['opt11', 'opt12'], 'log' => []];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: two tunnels on the same WAN => endpoints merged and sorted, inner opts sorted\n", $ok ? 'PASS' : 'FAIL');

    /* two enforceable tunnels sharing the same endpoint => the endpoint is de-duplicated */
    $c = $base();
    $c['instances']['i-b'] = ['name' => 'tun_b', 'enabled' => true, 'instance' => '2', 'mtu' => '1420',
                              'tunneladdress' => ['192.0.2.3/32'], 'peers' => ['p-b']];
    $c['peers']['p-b'] = ['name' => 'tun_b', 'serveraddress' => '198.51.100.10', 'serverport' => '51821'];
    $c['interfaces']['opt12'] = ['if' => 'wg2', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $ps3 = wgct_pin_set(wgct_derive($c, ['i-a', 'i-b']), wgct_selftest_modes(true, true));
    $ok = $ps3 === ['wan' => [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]],
                    'inner' => ['opt11', 'opt12'], 'log' => []];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: two tunnels sharing an endpoint => the endpoint is de-duplicated\n", $ok ? 'PASS' : 'FAIL');

    /* an interface MTU override feeds the MSS clamp too */
    $c = $base();
    $c['interfaces']['opt11']['mtu'] = '1300';
    $ok = wgct_mss_set(wgct_derive($c, ['i-a']), true) === [
        ['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1260],
        ['interface' => 'opt11', 'family' => 'inet6', 'max_mss' => 1240],
    ];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: mtu-override MTU feeds the MSS clamp\n", $ok ? 'PASS' : 'FAIL');

    /* MTU below the IPv4 minimum => no MSS clamp at all, mtu-too-small raised */
    $c = $base();
    $c['instances']['i-a']['mtu'] = '500';
    $d5 = wgct_derive($c, ['i-a']);
    $t5 = $d5['tunnels'][0];
    $codes5 = array_map(function ($f) { return $f['code']; }, $t5['findings']);
    $ok = in_array('mtu-too-small', $codes5, true) && $t5['enforceable'] === true
        && wgct_mss_set($d5, true) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: MTU below the IPv4 minimum => no MSS clamp, mtu-too-small raised\n", $ok ? 'PASS' : 'FAIL');

    /* MTU below the IPv6 minimum but above the IPv4 one, with an IPv6 address => only the IPv4 line, mtu-too-small raised */
    $c = $base();
    $c['instances']['i-a']['mtu'] = '1000';
    $d6 = wgct_derive($c, ['i-a']);
    $t6 = $d6['tunnels'][0];
    $codes6 = array_map(function ($f) { return $f['code']; }, $t6['findings']);
    $ok = in_array('mtu-too-small', $codes6, true)
        && wgct_mss_set($d6, true) === [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 960]];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] render: MTU below the IPv6 minimum, IPv6 address present => only the IPv4 clamp, mtu-too-small raised\n", $ok ? 'PASS' : 'FAIL');

    /* wgct_clamp_for: the per-tunnel clamp shown in the GUI/CLI, which wgct_mss_set() renders */
    $ok = wgct_clamp_for($d['tunnels'][0], true) === ['v4' => 1336, 'v6' => 1316];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: healthy tunnel, clamp on => v4 and v6 clamps\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_clamp_for($d['tunnels'][0], false) === null;
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: healthy tunnel, clamp off => null\n", $ok ? 'PASS' : 'FAIL');

    $cDisabled = $base();
    $cDisabled['instances']['i-a']['enabled'] = false;
    $tDisabled = wgct_derive($cDisabled, ['i-a'])['tunnels'][0];
    $ok = wgct_clamp_for($tDisabled, true) === null;
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: disabled instance, clamp on => null\n", $ok ? 'PASS' : 'FAIL');

    $cV4Only = $base();
    $cV4Only['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32'];
    unset($cV4Only['gateways']['tun_a-ipv6']);
    $tV4Only = wgct_derive($cV4Only, ['i-a'])['tunnels'][0];
    $ok = wgct_clamp_for($tV4Only, true) === ['v4' => 1336, 'v6' => null];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: IPv4-only tunnel, clamp on => v4 clamp, v6 omitted\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_clamp_for($t5, true) === ['v4' => null, 'v6' => null];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: MTU below the IPv4 minimum => clamp present but both families null\n", $ok ? 'PASS' : 'FAIL');

    $ok = wgct_clamp_for($t6, true) === ['v4' => 960, 'v6' => null];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] clamp_for: MTU below the IPv6 minimum, IPv6 address present => v4 clamp only\n", $ok ? 'PASS' : 'FAIL');

    /* (o) the derived IPv6 monitor and its mode */
    $c = $base();
    $mon = wgct_derive($c, ['i-a'])['tunnels'][0];
    $c['gateways']['tun_a-ipv6']['monitor_disable'] = true;
    $off = wgct_derive($c, ['i-a'])['tunnels'][0];
    $c = $base();
    $c['gateways']['tun_a-ipv6']['monitor'] = '';
    $empty = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $mon['monitor6'] === '2001:db8:ffff::9' && $mon['monitor6_mode'] === 'monitored'
        && $off['monitor6'] === '' && $off['monitor6_mode'] === 'off' && $empty['monitor6'] === '' && $empty['monitor6_mode'] === 'empty';
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (o) monitor6 is the canonical monitor only when monitored; mode monitored/off/empty\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['gateways']['tun_a-ipv6']['monitor'] = 'FE80::0001%wg1';
    $zoned = wgct_derive($c, ['i-a']);
    $ok = $zoned['tunnels'][0]['monitor6'] === 'fe80::1%wg1'
        && wgct_route_lines($zoned, true, true) === ['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|fe80::1%wg1'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (o) a zoned monitor is canonical with its zone, in the record and the route line\n", $ok ? 'PASS' : 'FAIL');

    /* (p) the unmonitored detail says what each mode does */
    $detail6 = fn (array $t, string $code): string => implode(' ', array_column(array_filter($t['findings'], fn ($f) => $f['code'] === $code), 'detail'));
    $ok = str_contains($detail6($off, 'ipv6-unmonitored'), 'follows the IPv4 tunnel only')
        && str_contains($detail6($empty, 'ipv6-unmonitored'), 'never answers');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (p) ipv6-unmonitored detail: off follows IPv4, empty reads down\n", $ok ? 'PASS' : 'FAIL');

    /* (q) routes switched off is fixed in the settings, not by Edit, and is not a repair reason */
    $c = $base();
    $c['ipv6_routes'] = false;
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $f = array_values(array_filter($t['findings'], fn ($x) => $x['code'] === 'ipv6-monitor-config'))[0] ?? ['fix' => ''];
    $ok = str_contains($f['fix'], 'IPv6 addresses and routes') && wgct_monitor6_repair_reasons($c, $t) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (q) ipv6_routes off => fix names the setting; not an Edit repair reason\n", $ok ? 'PASS' : 'FAIL');

    /* (r) an IPv4-only tunnel has no IPv6 monitor state and no IPv6 findings */
    $c = $base();
    $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32'];
    unset($c['gateways']['tun_a-ipv6']);
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $t['monitor6_mode'] === null && $t['monitor6'] === '' && $codes($t) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (r) IPv4-only tunnel => monitor6_mode null, no IPv6 findings\n", $ok ? 'PASS' : 'FAIL');

    /* (s) without core's defaults, empty thresholds are not compared */
    $c = $base();
    unset($c['dpinger_defaults']);
    $c['gateways']['tun_a']['latencyhigh'] = '1600';
    $t = wgct_derive($c, ['i-a'])['tunnels'][0];
    $ok = $codes($t) === [] && wgct_threshold('', null) === null && wgct_threshold('', 500) === 500 && wgct_threshold('900', 500) === 900
        && wgct_threshold('x', 500) === null;
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (s) empty thresholds with no defaults are not compared; wgct_threshold\n", $ok ? 'PASS' : 'FAIL');

    /* (t) core's dpinger defaults are read fail-soft: only the int thresholds survive */
    $ok = wgct_dpinger_defaults(null) === [] && wgct_dpinger_defaults('x') === []
        && wgct_dpinger_defaults(['latencyhigh' => 'x', 'losshigh' => '', 'losslow' => null, 'latencylow' => 2.5]) === []
        && wgct_dpinger_defaults(['latencyhigh' => 500, 'losshigh' => '20', 'interval' => 1, 'other' => 7])
            === ['latencyhigh' => 500, 'losshigh' => 20];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] derive: (t) wgct_dpinger_defaults keeps int thresholds, drops the rest\n", $ok ? 'PASS' : 'FAIL');

    /* gateway_config.php's protocol */
    $c = $base();
    $d = wgct_derive($c, ['i-a']);
    $ok = wgct_route_lines($d, false, true) === ['state|disabled']
        && wgct_route_lines($d, false, false) === ['state|disabled']
        && wgct_route_lines($d, true, false) === ['state|off'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] routes: (a) the plugin off => state|disabled, IPv6 routes off => state|off, nothing else\n",
        $ok ? 'PASS' : 'FAIL');
    $ok = wgct_route_lines($d, true, true) === ['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|2001:db8:ffff::9'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] routes: (b) a monitored tunnel => its route line with the monitor\n", $ok ? 'PASS' : 'FAIL');
    $c['gateways']['tun_a-ipv6']['monitor_disable'] = true;
    $ok = wgct_route_lines(wgct_derive($c, ['i-a']), true, true) === ['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] routes: (c) an unmonitored tunnel => an empty monitor field\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['interfaces']['opt11']['enable'] = false;
    $c2 = $base();
    unset($c2['interfaces']['opt11']);
    $ok = wgct_route_lines(wgct_derive($c, ['i-a']), true, true) === ['state|on', 'keep|wg1']
        && wgct_route_lines(wgct_derive($c2, ['i-a']), true, true) === ['state|on', 'keep|wg1'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] routes: (d) a blocked tunnel (disabled or unassigned interface) => keep|wg1\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32'];
    unset($c['gateways']['tun_a-ipv6']);
    $c2 = $base();
    $c2['instances']['i-a']['enabled'] = false;
    $ok = wgct_route_lines(wgct_derive($c, ['i-a']), true, true) === ['state|on']
        && wgct_route_lines(wgct_derive($c2, ['i-a']), true, true) === ['state|on'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] routes: (e) an IPv4-only or disabled tunnel => no line\n", $ok ? 'PASS' : 'FAIL');
    $c = $base();
    $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32', 'FD00:0:0:0:0:0:1:1/128'];
    $c['gateways']['tun_a-ipv6']['gateway'] = 'FD00::0001:2';
    $c['gateways']['tun_a-ipv6']['monitor'] = '2001:DB8::0050';
    $c2 = $c;
    $c2['gateways']['tun_a-ipv6']['monitor'] = '2001:db8::50';
    $ok = wgct_route_lines(wgct_derive($c, ['i-a']), true, true) === ['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|2001:db8::50']
        && wgct_route_lines(wgct_derive($c2, ['i-a']), true, true) === ['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|2001:db8::50'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] route lines: addresses are canonical, both notations\n", $ok ? 'PASS' : 'FAIL');

    /* values from a restored config: validated again where the snapshot is built and where they are used */
    $invalidOf = fn (array $core): array => wgct_snapshot_validate($core);
    $findingFor = fn (array $core, string $field): bool => in_array($field, $core['invalid'] ?? [], true)
        && count(array_filter(wgct_derive($core, ['i-a'])['global'], fn (array $f): bool => $f['code'] === 'core-value-invalid'
            && !$f['blocking'] && str_contains($f['detail'], $field))) === 1;
    $raw = $base();
    $raw['aliases'] = ['hosts_alias'];
    $c = $invalidOf($raw);
    $ok = $c['invalid'] === [] && $c['gateways'] === $raw['gateways'] && $c['interfaces'] === $raw['interfaces']
        && $c['aliases'] === ['hosts_alias'] && $c['groups'] === $raw['groups']
        && wgct_derive($c, ['i-a'])['global'] === [] && $codes(wgct_derive($c, ['i-a'])['tunnels'][0]) === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a valid snapshot passes unchanged, no core-value-invalid\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['instances']['i-a']['instance'] = "1\nblock all";
    $c = $invalidOf($raw);
    $d = wgct_derive($c, ['i-a']);
    $ok = $c['instances']['i-a']['instance'] === '' && $d['tunnels'][0]['device'] === '' && $findingFor($c, 'instance number')
        && !wgct_derive($c, ['i-a'])['tunnels'][0]['enforceable']
        && wgct_mss_set($d, true) === [] && wgct_pin_set($d, wgct_selftest_modes(true, true)) === WGCT_NO_PINS
        && wgct_route_lines($d, true, true) === ['state|on'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: instance \"1\\nblock all\" => device '', finding, no MSS clamp, no pin, no route line\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['instances']['i-a']['instance'] = '';
    $c = $invalidOf($raw);
    $ok = $c['instances']['i-a']['instance'] === '' && wgct_derive($c, ['i-a'])['tunnels'][0]['device'] === ''
        && !isset(wgct_wg_devices($c)['wg']);
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: an empty instance number is no device either\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['gateways']['x;y'] = $gw(['interface' => 'opt1', 'gateway' => '192.0.2.77']);
    $raw['groups']['grp_a'][] = 'x;y';
    $c = $invalidOf($raw);
    $ok = !isset($c['gateways']['x;y']) && isset($c['gateways']['tun_a']) && !in_array('x;y', $c['groups']['grp_a'], true)
        && $findingFor($c, 'gateway name');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: gateway name x;y => dropped, finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['gateways']['too_long'] = $gw(['interface' => 'opt1']);
    $raw['gateways'][str_repeat('g', 33)] = $gw(['interface' => 'opt1']);
    $raw['gateways']['ok-32_' . str_repeat('g', 26)] = $gw(['interface' => 'opt1']);
    $c = $invalidOf($raw);
    $ok = isset($c['gateways']['too_long']) && !isset($c['gateways'][str_repeat('g', 33)])
        && isset($c['gateways']['ok-32_' . str_repeat('g', 26)]) && $findingFor($c, 'gateway name');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: gateway names follow core's mask (hyphen, 32 characters at most)\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['interfaces']['opt1;'] = ['if' => 'igc9', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $raw['gateways']['stray'] = $gw(['interface' => 'opt1;']);
    $c = $invalidOf($raw);
    $ok = !isset($c['interfaces']['opt1;']) && !isset($c['gateways']['stray']) && isset($c['interfaces']['opt1'])
        && $findingFor($c, 'interface key');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: interface key opt1; => dropped (and a gateway on it), finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['interfaces']['opt11']['if'] = "wg1\nblock all";
    $c = $invalidOf($raw);
    $ok = !isset($c['interfaces']['opt11']) && $findingFor($c, 'interface device');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: an interface whose device name carries a newline => dropped, finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['aliases'] = ['hosts_alias', 'bad alias', 'LocalNetworks', "x\ny", '1abc', '__lan_network', '__opt1_network', '__x y_network'];
    $c = $invalidOf($raw);
    $ok = $c['aliases'] === ['hosts_alias', 'LocalNetworks', '__lan_network', '__opt1_network'] && $findingFor($c, 'alias name');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: an alias name with a space => dropped, finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['gateways']['bad;'] = $gw(['interface' => 'opt1']);
    $raw['aliases'] = ['bad alias'];
    $raw['interfaces']['opt1;'] = ['if' => 'igc9', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $c = $invalidOf($raw);
    $g = wgct_derive($c, ['i-a'])['global'];
    $ok = count($g) === 1 && $g[0]['code'] === 'core-value-invalid' && !$g[0]['blocking']
        && str_contains($g[0]['detail'], 'gateway name') && str_contains($g[0]['detail'], 'alias name')
        && str_contains($g[0]['detail'], 'interface key') && !str_contains($g[0]['detail'], 'bad;')
        && !str_contains($g[0]['detail'], 'bad alias') && !str_contains($g[0]['detail'], 'opt1;');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: one global finding names the fields, never the values\n", $ok ? 'PASS' : 'FAIL');
    /* interface groups (core: Firewall/Group.xml ifname is a GroupNameField): mixed case, underscores, 15 characters at
     * most, no leading or trailing digit; the key and the device name are the group name */
    $group = fn (string $n): array => ['if' => $n, 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
    $raw = $base();
    $raw['interfaces']['GroupA'] = $group('GroupA');
    $raw['interfaces']['Group_B'] = $group('Group_B');
    $raw['aliases'] = ['__GroupA_network', '__Group_B_network', '__lan_network'];
    $c = $invalidOf($raw);
    $ok = $c['invalid'] === [] && $c['interfaces'] === $raw['interfaces'] && $c['aliases'] === $raw['aliases']
        && wgct_derive($c, ['i-a'])['global'] === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: interface groups GroupA and Group_B and their __<group>_network aliases pass, no finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    foreach (['Group A', 'Group;B', 'Grp9', '9Grp', 'GroupNameTooLong', 'Group-B', "GroupA\n"] as $bad) {
        $raw['interfaces'][$bad] = $group($bad);
    }
    $raw['interfaces']['Fifteen_Chars_ab'] = $group('Fifteen_Chars_ab');
    $raw['interfaces']['Fifteen_Chars_a'] = $group('Fifteen_Chars_a');
    $raw['aliases'] = ['__Group A_network', '__Group;B_network', '__Grp9_network', '__GroupNameTooLong_network', '__GroupA_net'];
    $c = $invalidOf($raw);
    $ok = array_keys($c['interfaces']) === array_merge(array_keys($base()['interfaces']), ['Fifteen_Chars_a'])
        && $c['aliases'] === [] && $findingFor($c, 'interface key') && $findingFor($c, 'alias name');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a group key or alias with a space, semicolon, edge digit or more than 15 characters => dropped, finding\n", $ok ? 'PASS' : 'FAIL');
    $raw = $base();
    $raw['groups']['bad grp'] = ['tun_a'];
    $raw['groups']['grp_ok'] = ['tun_a', 'x;y'];
    $c = $invalidOf($raw);
    $ok = !isset($c['groups']['bad grp']) && $c['groups']['grp_ok'] === ['tun_a'] && $findingFor($c, 'gateway name');
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a gateway group name with a space => dropped, finding\n", $ok ? 'PASS' : 'FAIL');
    /* use-time checks on hand-built records: nothing a hostile field carries reaches a line */
    $d = wgct_derive($invalidOf($base()), ['i-a']);
    $d['tunnels'][0]['device'] = "wg1\nblock all";
    $d['tunnels'][0]['interface'] = 'opt11;';
    $ok = wgct_mss_set($d, true) === [] && wgct_route_lines($d, true, true) === ['state|on']
        && wgct_pin_set($d, wgct_selftest_modes(true, true))['inner'] === [];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a hostile device or interface key on a derived record => no MSS clamp, route line or inner pin\n", $ok ? 'PASS' : 'FAIL');
    $d = wgct_derive($invalidOf($base()), ['i-a']);
    $d['tunnels'][0]['gw4'] = 'tun a';
    $e = wgct_derive($invalidOf($base()), ['i-a']);
    $e['tunnels'][0]['ipv6_next_hop'] = "fd00::1:2\nblock";
    $f = wgct_derive($invalidOf($base()), ['i-a']);
    $f['tunnels'][0]['monitor6'] = '2001:db8::9; reboot';
    $h = wgct_derive($invalidOf($base()), ['i-a']);
    $h['tunnels'][0]['ipv6_address'] = 'fd00::1:1/12x';
    $ok = wgct_route_lines($d, true, true) === ['state|on'] && wgct_route_lines($e, true, true) === ['state|on']
        && wgct_route_lines($f, true, true) === ['state|on'] && wgct_route_lines($h, true, true) === ['state|on'];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a route line with a failing field is not emitted\n", $ok ? 'PASS' : 'FAIL');
    $d = wgct_derive($invalidOf($base()), ['i-a']);
    $d['tunnels'][0]['mtu'] = '1376 -x';
    $d['tunnels'][0]['pins']['wan'][0][1] = 'opt1;';
    $ok = wgct_mss_set($d, true) === [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336],
                                        ['interface' => 'opt11', 'family' => 'inet6', 'max_mss' => 1316]]
        && wgct_pin_set($d, wgct_selftest_modes(true, false))['wan'] === [['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]];
    $fail += $ok ? 0 : 1; $total++;
    printf("[%s] values: a non-numeric MTU is cast, and a hostile WAN interface key pins fail-closed\n", $ok ? 'PASS' : 'FAIL');

    /* pin by binding, not by enforceability: a bound tunnel keeps its pins while a
     * blocking finding stands, for every peer */
    $p = ['fail' => 0, 'total' => 0];
    $safely = function (callable $case): bool {
        try {
            return $case();
        } catch (\Throwable $e) {
            printf("       threw %s: %s\n", get_class($e), $e->getMessage());
            return false;
        }
    };
    $both = [['interface' => 'opt11', 'family' => 'inet', 'max_mss' => 1336], ['interface' => 'opt11', 'family' => 'inet6', 'max_mss' => 1316]];
    $pinA = ['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']];
    /* a second peer, 198.51.100.11, bound by its own /32 to WAN_B on the wan interface */
    $twoPeers = function (array $c) use ($gw): array {
        $c['instances']['i-a']['peers'][] = 'p-b';
        $c['peers']['p-b'] = ['name' => 'tun_a_b', 'serveraddress' => '198.51.100.11', 'serverport' => '51821'];
        $c['gateways']['WAN_B'] = $gw(['interface' => 'wan', 'gateway' => '192.0.2.129']);
        $c['routes']['r-b'] = ['network' => '198.51.100.11/32', 'gateway' => 'WAN_B', 'enabled' => true];
        return $c;
    };
    /* two tunnels on two WANs: tun_a with a peer on each, tun_b on tun_a's first */
    $twoWans = function () use ($base, $twoPeers): array {
        $c = $twoPeers($base());
        $c['instances']['i-b'] = ['name' => 'tun_b', 'enabled' => true, 'instance' => '2', 'mtu' => '1420',
                                  'tunneladdress' => ['192.0.2.3/32'], 'peers' => ['p-c']];
        $c['peers']['p-c'] = ['name' => 'tun_b', 'serveraddress' => '198.51.100.30', 'serverport' => '51821'];
        $c['interfaces']['opt12'] = ['if' => 'wg2', 'enable' => true, 'mtu' => '', 'mss' => '', 'descr' => ''];
        $c['routes']['r-c'] = ['network' => '198.51.100.30/32', 'gateway' => 'WAN_A', 'enabled' => true];
        return $c;
    };
    $blocks = ['wan_pins' => 'block', 'inner_source' => 'block'];
    $logs = ['wan_pins' => 'log', 'inner_source' => 'log'];
    /* what 3.15 registered for that fixture, one rule per line, as json_encode() writes it */
    $rules315 = <<<'JSON'
{"type":"match","direction":"any","quick":false,"interface":"opt11","ipprotocol":"inet","protocol":"tcp","scrub":"max-mss 1336","label":"69faddd1014db767218fadde4395ba06","descr":"WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to 1336; it allows and blocks nothing"}
{"type":"match","direction":"any","quick":false,"interface":"opt11","ipprotocol":"inet6","protocol":"tcp","scrub":"max-mss 1316","label":"038b60c170a01ae04e37975ffd73340d","descr":"WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to 1316; it allows and blocks nothing"}
{"type":"match","direction":"any","quick":false,"interface":"opt12","ipprotocol":"inet","protocol":"tcp","scrub":"max-mss 1380","label":"a647fa5c94779f0c7ab12c27ed29db62","descr":"WireGuard Upstream Tunnels: lowers the TCP MSS on this tunnel to 1380; it allows and blocks nothing"}
{"type":"block","direction":"out","quick":true,"log":true,"interface":"opt1","interfacenot":true,"ipprotocol":"inet","protocol":"udp","to":"198.51.100.10,198.51.100.30","label":"1835c9fe0541aefbbd9f6d1bc6cb5ef0","descr":"WireGuard Upstream Tunnels: tunnels bound to this WAN never leave by another interface"}
{"type":"block","direction":"out","quick":true,"log":true,"interface":"wan","interfacenot":true,"ipprotocol":"inet","protocol":"udp","to":"198.51.100.11","label":"d02352c9343c2eadfff0d63cedf7cde0","descr":"WireGuard Upstream Tunnels: tunnels bound to this WAN never leave by another interface"}
{"type":"block","direction":"out","quick":true,"log":true,"interface":"opt11","ipprotocol":"inet46","from":"opt11ip","from_not":true,"label":"f2f2af838962df92839f18253c81e648","descr":"WireGuard Upstream Tunnels: only traffic NATed to this tunnel's own address may enter it"}
{"type":"block","direction":"out","quick":true,"log":true,"interface":"opt12","ipprotocol":"inet46","from":"opt12ip","from_not":true,"label":"932ac7f96c46d5b3f96acf39326282a6","descr":"WireGuard Upstream Tunnels: only traffic NATed to this tunnel's own address may enter it"}
JSON;
    /* only the description of the WAN pin is another one now, which is no part of the rule in pf */
    $descr315 = '"descr":"WireGuard Upstream Tunnels: tunnels bound to this WAN never leave by another interface"';
    $rulesNow = str_replace($descr315, '"descr":"WireGuard Upstream Tunnels: blocks handshakes of the tunnels bound to this WAN on every other interface"',
        $rules315, $described);
    wgct_check($p, 'log only: with every rule set to block, the rules, their labels and their order are 3.15\'s but for the WAN pins\' description, and log is []',
        $described === 2 && $safely(function () use ($twoWans, $blocks, $rulesNow): bool {
            $d = wgct_derive($twoWans(), ['i-a', 'i-b']);
            $set = wgct_pin_set($d, ['i-a' => $blocks, 'i-b' => $blocks]);
            return $set['log'] === [] && array_keys($set) === ['wan', 'inner', 'log']
                && implode("\n", array_map('json_encode', wgct_rules($set, wgct_mss_set($d, true)))) === $rulesNow;
        }));
    wgct_check($p, 'log only: a tunnel the modes do not name blocks, as one set to block does',
        $safely(function () use ($twoWans, $blocks): bool {
            $d = wgct_derive($twoWans(), ['i-a', 'i-b']);
            return wgct_pin_set($d, []) === wgct_pin_set($d, ['i-a' => $blocks, 'i-b' => $blocks]);
        }));
    $logInner = [
        'type' => 'match', 'direction' => 'out', 'quick' => false, 'log' => true,
        'ipprotocol' => 'inet46', 'interface' => 'opt11', 'from' => 'opt11ip', 'from_not' => true,
        'label' => md5('wgct-log-inner-i-a-opt11'),
        'descr' => 'WireGuard Upstream Tunnels: tun_a: only NATed traffic into the tunnel, log only, blocks nothing',
    ];
    $logWan = [
        'type' => 'match', 'direction' => 'out', 'quick' => false, 'log' => true,
        'ipprotocol' => 'inet', 'interface' => 'opt1', 'interfacenot' => true, 'protocol' => 'udp', 'to' => '198.51.100.10',
        'label' => md5('wgct-log-wan-i-a-opt1-inet'),
        'descr' => 'WireGuard Upstream Tunnels: tun_a: WAN pins, log only, blocks nothing',
    ];
    wgct_check($p, 'log only: a tunnel set to log gives its two match rules and no block rule',
        $safely(function () use ($base, $logs, $logInner, $logWan): bool {
            $d = wgct_derive($base(), ['i-a']);
            $set = wgct_pin_set($d, ['i-a' => $logs]);
            return $set === ['wan' => [], 'inner' => [], 'log' => [
                    ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'inner_source', 'interface' => 'opt11',
                     'family' => 'inet46', 'endpoints' => []],
                    ['tunnel' => 'i-a', 'name' => 'tun_a', 'type' => 'wan_pins', 'interface' => 'opt1',
                     'family' => 'inet', 'endpoints' => ['198.51.100.10']],
                ]]
                && wgct_log_rules($set['log']) === [$logInner, $logWan] && wgct_rules($set, []) === [$logInner, $logWan];
        }));
    wgct_check($p, 'log only: a log-only rule matches what its block rule drops: same interface, direction, protocol, source and destination',
        $safely(function () use ($base, $blocks, $logs): bool {
            $c = $base();
            $unresolved = $base();
            $unresolved['interfaces']['opt1']['enable'] = false;
            $same = function (array $core) use ($blocks, $logs): bool {
                $d = wgct_derive($core, ['i-a']);
                $conditions = function (array $rules): array {
                    $out = array_map(function (array $r): array {
                        unset($r['type'], $r['quick'], $r['label'], $r['descr']);
                        ksort($r);
                        return $r;
                    }, $rules);
                    sort($out);
                    return $out;
                };
                $block = wgct_pin_rules(wgct_pin_set($d, ['i-a' => $blocks]));
                return count($block) === 2
                    && $conditions(wgct_log_rules(wgct_pin_set($d, ['i-a' => $logs])['log'])) === $conditions($block);
            };
            return $same($c) && $same($unresolved);
        }));
    wgct_check($p, 'log only: each rule type of a tunnel has its own mode, and none gives neither rule',
        $safely(function () use ($base, $logInner, $logWan): bool {
            $d = wgct_derive($base(), ['i-a']);
            $types = fn (string $wan, string $inner): array
                => wgct_rules(wgct_pin_set($d, ['i-a' => ['wan_pins' => $wan, 'inner_source' => $inner]]), []);
            [$wanRule, $innerRule] = $types('block', 'block');
            return $types('block', 'log') === [$logInner, $wanRule] && $types('log', 'block') === [$logWan, $innerRule]
                && $types('none', 'log') === [$logInner] && $types('log', 'none') === [$logWan] && $types('none', 'none') === [];
        }));
    wgct_check($p, 'log only: the WAN unresolved => the rule names no interface, so it logs the handshake on every one',
        $safely(function () use ($base, $logs, $logWan): bool {
            $c = $base();
            $c['interfaces']['opt1']['enable'] = false;
            $set = wgct_pin_set(wgct_derive($c, ['i-a']), ['i-a' => $logs]);
            $want = array_diff_key($logWan, ['interface' => true, 'interfacenot' => true]);
            return $set['wan'] === [] && $set['log'][1]['interface'] === ''
                && wgct_log_rules($set['log'])[1] === array_replace($want, ['label' => md5('wgct-log-wan-i-a--inet')]);
        }));
    wgct_check($p, 'log only: two tunnels on one WAN, one set to log => its endpoint is in no block rule, the other\'s keeps its label',
        $safely(function () use ($twoWans, $blocks, $logs): bool {
            $c = $twoWans();
            $c['instances']['i-a']['peers'] = ['p-a'];
            $set = wgct_pin_set(wgct_derive($c, ['i-a', 'i-b']), ['i-a' => $logs, 'i-b' => $blocks]);
            $rules = wgct_pin_rules($set);
            return count($rules) === 2 && $rules[0]['to'] === '198.51.100.30' && $rules[0]['label'] === md5('wgct-pin-wan-opt1-inet')
                && $rules[1]['interface'] === 'opt12' && !str_contains((string)json_encode($rules), '198.51.100.10')
                && array_column(wgct_log_rules($set['log']), 'to') === ['198.51.100.10'];
        }));
    wgct_check($p, 'log only: a shared endpoint is still blocked by the tunnel that blocks',
        $safely(function () use ($twoWans, $blocks, $logs): bool {
            $c = $twoWans();
            $c['instances']['i-a']['peers'] = ['p-a'];
            $c['peers']['p-c']['serveraddress'] = '198.51.100.10';
            $set = wgct_pin_set(wgct_derive($c, ['i-a', 'i-b']), ['i-a' => $logs, 'i-b' => $blocks]);
            return array_column(wgct_pin_rules($set), 'to') === ['198.51.100.10']
                && array_column(wgct_log_rules($set['log']), 'to') === ['198.51.100.10'];
        }));
    wgct_check($p, 'log only: one rule per WAN and IP version of the tunnel, in the order of tunnel, type, interface and family',
        $safely(function () use ($twoWans, $logs): bool {
            $c = $twoWans();
            $c['peers']['p-6'] = ['name' => 'tun_a_6', 'serveraddress' => '2001:db8::10', 'serverport' => '51820'];
            $c['instances']['i-a']['peers'] = ['p-b', 'p-6', 'p-a'];
            $c['routes']['r-6'] = ['network' => '2001:db8::10/128', 'gateway' => 'WAN_A6', 'enabled' => true];
            $log = wgct_pin_set(wgct_derive($c, ['i-b', 'i-a']), ['i-a' => $logs, 'i-b' => $logs])['log'];
            return array_map(fn (array $e): string => implode(' ', [$e['tunnel'], $e['type'], $e['interface'], $e['family'],
                    implode(',', $e['endpoints'])]), $log) === [
                'i-a inner_source opt11 inet46 ', 'i-a wan_pins opt1 inet 198.51.100.10', 'i-a wan_pins opt1 inet6 2001:db8::10',
                'i-a wan_pins wan inet 198.51.100.11', 'i-b inner_source opt12 inet46 ', 'i-b wan_pins opt1 inet 198.51.100.30'];
        }));
    wgct_check($p, 'log only: another endpoint leaves the label; the labels of two tunnels and two types are distinct, 32 hex digits and no block rule\'s',
        $safely(function () use ($twoWans, $blocks, $logs): bool {
            $c = $twoWans();
            $c['instances']['i-a']['peers'] = ['p-a'];
            $labels = fn (array $core, array $mode): array
                => array_column(wgct_rules(wgct_pin_set(wgct_derive($core, ['i-a', 'i-b']), ['i-a' => $mode, 'i-b' => $mode]), []), 'label');
            $before = $labels($c, $logs);
            $c['peers']['p-a']['serveraddress'] = '198.51.100.40';
            $c['routes']['r-a']['network'] = '198.51.100.40/32';
            return count($before) === 4 && count(array_unique($before)) === 4 && $labels($c, $logs) === $before
                && preg_grep('/^[0-9a-f]{32}$/D', $before) === $before && array_intersect($before, $labels($c, $blocks)) === [];
        }));
    wgct_check($p, 'log only: a name core would not accept never reaches a description: the uuid stands in its place',
        $safely(function () use ($base, $logs): bool {
            $descr = function (string $name) use ($base, $logs): array {
                $c = $base();
                $c['instances']['i-a']['name'] = $name;
                return array_column(wgct_log_rules(wgct_pin_set(wgct_derive($c, ['i-a']), ['i-a' => $logs])['log']), 'descr');
            };
            $named = fn (string $name): array => [
                "WireGuard Upstream Tunnels: {$name}: only NATed traffic into the tunnel, log only, blocks nothing",
                "WireGuard Upstream Tunnels: {$name}: WAN pins, log only, blocks nothing"];
            return $descr('a"b') === $named('i-a') && $descr("tun_a\nblock all") === $named('i-a') && $descr("tun_a\n") === $named('i-a')
                && $descr('') === $named('i-a') && $descr(str_repeat('a', 65)) === $named('i-a')
                && $descr('Tun-1.a_B') === $named('Tun-1.a_B') && $descr(str_repeat('a', 64)) === $named(str_repeat('a', 64));
        }));
    wgct_check($p, 'log only: nothing hostile on a hand-built entry reaches a rule',
        $safely(function () use ($base, $logs): bool {
            [$inner, $wan] = wgct_pin_set(wgct_derive($base(), ['i-a']), ['i-a' => $logs])['log'];
            $rules = wgct_log_rules([['interface' => 'opt11;'] + $inner, ['endpoints' => ['198.51.100.10; x']] + $wan,
                ['interface' => 'opt1;', 'endpoints' => ['x', '198.51.100.10']] + $wan,
                ['tunnel' => "i-a\" #\n", 'name' => '"'] + $wan]);
            return count($rules) === 2 && !isset($rules[0]['interface']) && !isset($rules[0]['interfacenot'])
                && $rules[0]['to'] === '198.51.100.10' && str_contains($rules[1]['descr'], 'Tunnels: i-a: WAN pins');
        }));
    wgct_check($p, 'log only: a tunnel both of whose rules only log is not pinned; one that blocks in either type is',
        $safely(function () use ($base, $logs): bool {
            $t = wgct_derive($base(), ['i-a'])['tunnels'][0];
            $render = ['finding' => null, 'pins_from' => 'render', 'rules' => []];
            return !wgct_pinned($t, ['i-a' => $logs]) && !wgct_pins_in_pf($t, $render, ['i-a' => $logs])
                && wgct_pinned($t, ['i-a' => ['wan_pins' => 'block'] + $logs])
                && wgct_pinned($t, ['i-a' => ['inner_source' => 'block'] + $logs])
                && wgct_pins_in_pf($t, $render, ['i-a' => ['inner_source' => 'block'] + $logs]);
        }));
    wgct_check($p, 'log only: a footprint\'s match rules are no pins of the tunnel; its block rules are',
        $safely(function () use ($base, $blocks, $logs): bool {
            $d = wgct_derive($base(), ['i-a']);
            $rules = fn (array $mode): array => wgct_rules(wgct_pin_set($d, ['i-a' => $mode]), wgct_mss_set($d, true));
            return !wgct_footprint_pinned($d['tunnels'][0], $rules($logs)) && wgct_footprint_pinned($d['tunnels'][0], $rules($blocks));
        }));
    wgct_check($p, 'pins: (a) not-single-peer with two peers, both bound => a WAN pin for each, the inner block and the MSS clamp',
        $safely(function () use ($base, $twoPeers, $codes, $pinA, $both): bool {
            $d = wgct_derive($twoPeers($base()), ['i-a']);
            $t = $d['tunnels'][0];
            return $codes($t) === ['not-single-peer'] && $t['enforceable'] === false
                && $t['pins'] === ['wan' => [['198.51.100.10', 'opt1'], ['198.51.100.11', 'wan']], 'inner' => true, 'peers' => [
                    ['endpoint' => '198.51.100.10', 'pinned' => true], ['endpoint' => '198.51.100.11', 'pinned' => true]]]
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === ['wan' => [$pinA, ['wan_if' => 'wan', 'family' => 'inet', 'endpoints' => ['198.51.100.11']]],
                                                     'inner' => ['opt11'], 'log' => []]
                && count(wgct_pin_rules(wgct_pin_set($d, wgct_selftest_modes(true, true)))) === 3 && wgct_mss_set($d, true) === $both;
        }));
    wgct_check($p, 'pins: (b) interface-disabled => the WAN pin stays; no inner block and no MSS clamp (core comments both out)',
        $safely(function () use ($base, $codes, $pinA): bool {
            $c = $base();
            $c['interfaces']['opt11']['enable'] = false;
            $d = wgct_derive($c, ['i-a']);
            return $codes($d['tunnels'][0]) === ['interface-disabled']
                && $d['tunnels'][0]['pins'] === ['wan' => [['198.51.100.10', 'opt1']], 'inner' => false,
                                                 'peers' => [['endpoint' => '198.51.100.10', 'pinned' => true]]]
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === ['wan' => [$pinA], 'inner' => [], 'log' => []] && wgct_mss_set($d, true) === []
                && wgct_clamp_for($d['tunnels'][0], true) === null;
        }));
    wgct_check($p, 'pins: (c) ambiguous-gateway => the WAN pin, the inner block and the MSS clamp stay',
        $safely(function () use ($base, $gw, $codes, $pinA, $both): bool {
            $c = $base();
            $c['gateways']['tun_a_2'] = $gw(['interface' => 'opt11']);
            $d = wgct_derive($c, ['i-a']);
            return $codes($d['tunnels'][0]) === ['ambiguous-gateway'] && $d['tunnels'][0]['enforceable'] === false
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === ['wan' => [$pinA], 'inner' => ['opt11'], 'log' => []] && wgct_mss_set($d, true) === $both;
        }));
    wgct_check($p, 'pins: (d) unbound => no pin, with or without a blocking finding; the MSS clamp is not a pin and stays',
        $safely(function () use ($base, $twoPeers, $codes, $both): bool {
            $c = $base();
            $c['routes']['r-a']['enabled'] = false;
            $d = wgct_derive($c, ['i-a']);
            $c2 = $twoPeers($c);
            $c2['routes']['r-b']['enabled'] = false;
            $d2 = wgct_derive($c2, ['i-a']);
            return $codes($d['tunnels'][0]) === ['unbound']
                && $d['tunnels'][0]['pins'] === ['wan' => [], 'inner' => false, 'peers' => [['endpoint' => '198.51.100.10', 'pinned' => false]]]
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === WGCT_NO_PINS && wgct_mss_set($d, true) === $both
                && $codes($d2['tunnels'][0]) === ['not-single-peer'] && wgct_pin_set($d2, wgct_selftest_modes(true, true)) === WGCT_NO_PINS;
        }));
    wgct_check($p, 'pins: (e) disabled instance => no pin, no MSS clamp, even with a blocking finding',
        $safely(function () use ($base, $twoPeers): bool {
            $c = $twoPeers($base());
            $c['instances']['i-a']['enabled'] = false;
            $d = wgct_derive($c, ['i-a']);
            return $d['tunnels'][0]['pins'] === ['wan' => [], 'inner' => false, 'peers' => [
                    ['endpoint' => '198.51.100.10', 'pinned' => false], ['endpoint' => '198.51.100.11', 'pinned' => false]]]
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === WGCT_NO_PINS && wgct_mss_set($d, true) === [];
        }));
    wgct_check($p, 'pins: (f) a binding via a disabled WAN interface or an unsaved gateway => the interface-less block, per peer',
        $safely(function () use ($base, $twoPeers): bool {
            $c = $base();
            $c['interfaces']['opt1']['enable'] = false;
            $d = wgct_derive($c, ['i-a']);
            $c2 = $twoPeers($base());
            $c2['routes']['r-b']['gateway'] = 'NOPE';
            $d2 = wgct_derive($c2, ['i-a']);
            return $d['tunnels'][0]['pins']['wan'] === [['198.51.100.10', '']]
                && wgct_pin_set($d, wgct_selftest_modes(true, false))['wan'] === [['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.10']]]
                && $d2['tunnels'][0]['pins']['wan'] === [['198.51.100.10', 'opt1'], ['198.51.100.11', '']]
                && wgct_pin_set($d2, wgct_selftest_modes(true, false))['wan'] === [['wan_if' => 'opt1', 'family' => 'inet', 'endpoints' => ['198.51.100.10']],
                                                              ['wan_if' => '', 'family' => 'inet', 'endpoints' => ['198.51.100.11']]];
        }));
    wgct_check($p, 'pins: (k) a hostname, fd00::1, fe80::1 and 198.51.100.10, all bound => only 198.51.100.10 is pinned, nothing throws',
        $safely(function () use ($base, $codes, $pinA): bool {
            $c = $base();
            $c['instances']['i-a']['peers'] = ['p-h', 'p-u', 'p-l', 'p-a'];
            $c['peers']['p-h'] = ['name' => 'host', 'serveraddress' => 'vpn.example.net', 'serverport' => '51820'];
            $c['peers']['p-u'] = ['name' => 'ula', 'serveraddress' => 'fd00::1', 'serverport' => '51820'];
            $c['peers']['p-l'] = ['name' => 'link', 'serveraddress' => 'fe80::1', 'serverport' => '51820'];
            $c['routes']['r-u'] = ['network' => 'fd00::1/128', 'gateway' => 'WAN_A6', 'enabled' => true];
            $c['routes']['r-l'] = ['network' => 'fe80::1/128', 'gateway' => 'WAN_A6', 'enabled' => true];
            $d = wgct_derive($c, ['i-a']);
            return $codes($d['tunnels'][0]) === ['not-single-peer']
                && $d['tunnels'][0]['pins'] === ['wan' => [['198.51.100.10', 'opt1']], 'inner' => true, 'peers' => [
                    ['endpoint' => null, 'pinned' => false], ['endpoint' => null, 'pinned' => false],
                    ['endpoint' => null, 'pinned' => false], ['endpoint' => '198.51.100.10', 'pinned' => true]]]
                && wgct_pin_set($d, wgct_selftest_modes(true, true)) === ['wan' => [$pinA], 'inner' => ['opt11'], 'log' => []];
        }));
    wgct_check($p, 'pins: peers are those the configuration has, also without an interface; a deleted instance has none',
        $safely(function () use ($base): bool {
            $c = $base();
            $c['instances']['i-a']['peers'] = ['p-gone', 'p-a'];
            unset($c['interfaces']['opt11']);
            $d = wgct_derive($c, ['i-a', 'i-gone']);
            return array_column($d['tunnels'], 'pins') === [
                ['wan' => [['198.51.100.10', 'opt1']], 'inner' => false, 'peers' => [['endpoint' => '198.51.100.10', 'pinned' => true]]],
                ['wan' => [], 'inner' => false, 'peers' => []],
            ];
        }));
    wgct_check($p, 'derive: beside the tunnels and the global findings, every interface key of the configuration, enabled or not',
        $safely(function () use ($base): bool {
            $c = $base();
            $c['interfaces']['opt1']['enable'] = false;
            $d = wgct_derive($c, []);
            return array_keys($d) === ['tunnels', 'global', 'interfaces'] && $d['interfaces'] === ['wan', 'opt1', 'opt11'];
        }));
    /* the hint names the kept pins only where the tunnel renders one, and only on blocking findings */
    $fixOf = fn (array $t, string $code): string => (string)(array_values(array_filter($t['findings'], fn (array $f): bool => $f['code'] === $code))[0]['fix'] ?? '');
    wgct_check($p, 'pins: a blocking finding on a pinned tunnel ends its hint with the plain-text suffix; a non-blocking one is unchanged',
        $safely(function () use ($base, $twoPeers, $fixOf): bool {
            $c = $twoPeers($base());
            $c['interfaces']['opt11']['mss'] = '1376';
            $t = wgct_derive($c, ['i-a'])['tunnels'][0];
            $t = wgct_pin_hint($t, wgct_pinned($t, wgct_selftest_modes(true, true)));
            return $fixOf($t, 'not-single-peer') === WGCT_FINDINGS['not-single-peer'][1] . WGCT_PINS_KEPT_HINT
                && $fixOf($t, 'legacy-mss') === WGCT_FINDINGS['legacy-mss'][1]
                && strip_tags(WGCT_PINS_KEPT_HINT) === WGCT_PINS_KEPT_HINT && !str_contains(WGCT_PINS_KEPT_HINT, '&');
        }));
    wgct_check($p, 'pins: no suffix on an unbound tunnel, with the pin switches off, or where only a commented-out inner block would apply',
        $safely(function () use ($base, $twoPeers, $fixOf): bool {
            $c = $twoPeers($base());
            $c['routes']['r-a']['enabled'] = false;
            $c['routes']['r-b']['enabled'] = false;
            $hinted = fn (array $t, bool $wanPins, bool $innerSource): array => wgct_pin_hint($t, wgct_pinned($t, wgct_selftest_modes($wanPins, $innerSource)));
            $unbound = $hinted(wgct_derive($c, ['i-a'])['tunnels'][0], true, true);
            $off = $hinted(wgct_derive($twoPeers($base()), ['i-a'])['tunnels'][0], false, false);
            $c3 = $base();
            $c3['interfaces']['opt11']['enable'] = false;
            $t3 = wgct_derive($c3, ['i-a'])['tunnels'][0];
            $innerOnly = $hinted($t3, false, true);
            return $fixOf($unbound, 'not-single-peer') === WGCT_FINDINGS['not-single-peer'][1]
                && $fixOf($off, 'not-single-peer') === WGCT_FINDINGS['not-single-peer'][1]
                && $fixOf($innerOnly, 'interface-disabled') === WGCT_FINDINGS['interface-disabled'][1]
                && !wgct_pinned($t3, wgct_selftest_modes(false, true)) && wgct_pinned($t3, wgct_selftest_modes(true, false));
        }));
    wgct_check($p, 'pins: the view clamp follows the rendered one: kept for a blocked bound tunnel, none for a disabled instance',
        $safely(function () use ($base, $twoPeers): bool {
            $c = $twoPeers($base());
            $c2 = $base();
            $c2['instances']['i-a']['enabled'] = false;
            return wgct_clamp_for(wgct_derive($c, ['i-a'])['tunnels'][0], true) === ['v4' => 1336, 'v6' => 1316]
                && wgct_clamp_for(wgct_derive($c2, ['i-a'])['tunnels'][0], true) === null;
        }));

    /* the window between pkg installing 3.8's files and the 3.1.0 migration */
    $cfg = fn (string $settings, string $engine = ''): \SimpleXMLElement
        => simplexml_load_string("<opnsense><OPNsense>{$settings}{$engine}</OPNsense></opnsense>");
    $uA = '0000000a-0000-4000-8000-00000000000a';
    $uUpper = 'ABCDEF00-0000-4000-8000-0000000000AB';
    $old = $cfg("<WGClientTunnels version=\"3.0.0\"><enabled>1</enabled><managed>{$uA},{$uUpper}</managed><held/></WGClientTunnels>");
    $new = $cfg('<WGClientTunnels version="3.1.0"><enabled>1</enabled></WGClientTunnels>',
        "<WGClientTunnelsEngine version=\"1.1.0\"><tunnels uuid=\"00000e01-0000-4000-8000-000000000e01\"><instance>{$uA}</instance></tunnels></WGClientTunnelsEngine>");
    wgct_check($p, 'migration: a settings node stored below 3.1.0 is pending; 3.1.0 or later is not',
        wgct_settings_pending($old) && !wgct_settings_pending($new)
        && !wgct_settings_pending($cfg('<WGClientTunnels version="3.2.0"/>')));
    wgct_check($p, 'migration: a settings node without a version reads as 0.0.0, as core reads it: pending',
        wgct_settings_pending($cfg('<WGClientTunnels><enabled>1</enabled></WGClientTunnels>')));
    wgct_check($p, 'migration: no settings node at all (a new install) has nothing to carry over: not pending',
        !wgct_settings_pending($cfg('')));
    wgct_check($p, 'migration: the legacy list is 3.7_1\'s as stored, in order, upper case kept; none stored => none',
        wgct_legacy_managed($old) === [$uA, $uUpper]
        && wgct_legacy_managed($cfg('<WGClientTunnels version="3.0.0"><enabled>1</enabled></WGClientTunnels>')) === []);
    $unreadable = function (\SimpleXMLElement $root): bool {
        try {
            wgct_legacy_managed($root);
        } catch (\RuntimeException $e) {
            return $e->getMessage() === 'the 3.0.0 settings\' managed list cannot be read as one list';
        }
        return false;
    };
    wgct_check($p, 'migration: a legacy list that is not one text value (two managed nodes, or elements inside) => it throws',
        $unreadable($cfg("<WGClientTunnels version=\"3.0.0\"><managed>{$uA}</managed><managed>{$uUpper}</managed></WGClientTunnels>"))
        && $unreadable($cfg("<WGClientTunnels version=\"3.0.0\"><managed><item>{$uA}</item></managed></WGClientTunnels>")));
    $engineReads = 0;
    $engine = function () use (&$engineReads, $uA): array {
        $engineReads++;
        return [$uA];
    };
    wgct_check($p, 'migration: pending => the managed list is the legacy one, and the engine model is not read',
        wgct_managed_in($old, $engine) === [$uA, $uUpper] && $engineReads === 0);
    wgct_check($p, 'migration: migrated => the managed list is the engine model\'s',
        wgct_managed_in($new, $engine) === [$uA] && $engineReads === 1);
    wgct_check($p, 'migration: pending with an unreadable legacy list => the managed list throws (a render falls back to the footprint)',
        (function () use ($cfg, $engine): bool {
            try {
                wgct_managed_in($cfg('<WGClientTunnels version="3.0.0"><managed>a</managed><managed>b</managed></WGClientTunnels>'), $engine);
            } catch (\RuntimeException $e) {
                return true;
            }
            return false;
        })());

    /* the window between pkg installing 3.9's files and the engine's 1.1.0 migration, and a Config History revert
     * to a 3.8_1 configuration, which brings the 1.0.0 engine node back: the model does not read that node's list */
    $settings31 = '<WGClientTunnels version="3.1.0"><enabled>1</enabled></WGClientTunnels>';
    $noEngine = function (): array {
        throw new \LogicException('the engine model was read');
    };
    $readOf = function (\SimpleXMLElement $root) use ($noEngine) {
        try {
            return wgct_managed_in($root, $noEngine);
        } catch (\Throwable $e) {
            return $e->getMessage();
        }
    };
    $engine10 = $cfg($settings31, '<WGClientTunnelsEngine version="1.0.0"><managed> u1 ,U2</managed></WGClientTunnelsEngine>');
    $engine11 = $cfg($settings31, '<WGClientTunnelsEngine version="1.1.0"><tunnels uuid="00000e01-0000-4000-8000-000000000e01">'
        . '<instance>e1</instance></tunnels></WGClientTunnelsEngine>');
    $reverted = $cfg($settings31, '<WGClientTunnelsEngine version="1.0.0"><managed>u3</managed></WGClientTunnelsEngine>');
    wgct_check($p, 'managed: a 1.0.0 engine node is read from its comma list while its migration is pending',
        $readOf($engine10) === ['u1', 'U2']);
    wgct_check($p, 'managed: a 1.1.0 engine node is read from the model',
        wgct_managed_in($engine11, fn (): array => ['e1']) === ['e1']);
    wgct_check($p, 'managed: an engine list that is not one text value throws',
        $readOf($cfg($settings31, '<WGClientTunnelsEngine version="1.0.0"><managed><item>x</item></managed></WGClientTunnelsEngine>'))
            === 'the 1.0.0 engine\'s managed list cannot be read as one list');
    wgct_check($p, 'managed: a reverted 1.0.0 engine node is pending again',
        $safely(fn (): bool => !wgct_engine_pending($engine11) && wgct_engine_pending($reverted) && $readOf($reverted) === ['u3']));
    wgct_check($p, 'pending: the engine at 1.0.0 or without a version is pending; absent or 1.1.0 is not',
        $safely(fn (): bool => wgct_engine_pending($engine10)
            && wgct_engine_pending($cfg($settings31, '<WGClientTunnelsEngine><managed>u1</managed></WGClientTunnelsEngine>'))
            && !wgct_engine_pending($cfg($settings31)) && !wgct_engine_pending($engine11)));
    wgct_check($p, 'migration: a pending route set says so on its state line and keeps its route lines for the status listing',
        wgct_route_lines_pending(['state|on', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|']) === ['state|pending', 'route|wg1|fd00::1:1/128|fd00::1:2|tun_a|tun_a-ipv6|']
        && wgct_route_lines_pending(['state|off']) === ['state|pending']);

    /* the snapshots the hooks read, against the full one, over every fixture of the derive table and the two-peer
     * one */
    $fixtures = [];
    foreach ($cases as [$desc, $mutate, $managed]) {
        $fixtures[$desc] = [$mutate($base()), $managed];
    }
    $fixtures['two peers, each bound by its own route'] = [$twoPeers($base()), ['i-a']];
    $tunnelPart = function (array $c): array {
        foreach (['routes', 'snat', 'groups', 'aliases', 'dns_servers', 'forwarders'] as $part) {
            $c[$part] = [];
        }
        return $c;
    };
    wgct_check($p, 'route lines: the tunnel snapshot gives the same lines as the full one',
        $safely(function () use ($fixtures, $tunnelPart): bool {
            foreach ($fixtures as $desc => [$c, $managed]) {
                if (wgct_route_lines(wgct_derive($tunnelPart($c), $managed), true, true)
                    !== wgct_route_lines(wgct_derive($c, $managed), true, true)) {
                    printf("       differs: %s\n", $desc);
                    return false;
                }
            }
            return true;
        }));
    /* enabled 0, 1 or absent, and an IPv6 network in upper case, which NetworkField stores in lower case */
    $routesXml = simplexml_load_string('<opnsense><staticroutes>'
        . '<route uuid="r-0"><network>198.51.100.10/32</network><gateway>WAN_A</gateway><enabled>0</enabled></route>'
        . '<route uuid="r-1"><network>198.51.100.11/32</network><gateway>WAN_B</gateway><enabled>1</enabled></route>'
        . '<route uuid="r-n"><network>198.51.100.12/32</network><gateway>WAN_A</gateway></route>'
        . '<route uuid="r-6"><network>2001:DB8::10/128</network><gateway>WAN_A6</gateway><enabled>1</enabled></route>'
        . '</staticroutes></opnsense>');
    wgct_check($p, 'routes: the raw reader keeps the model\'s view',
        $safely(function () use ($routesXml, $v6, $base): bool {
            $core = ['routes' => []];
            wgct_core_read_routes($core, $routesXml);
            $c = $v6($base());
            $c['routes'] = [];
            $t = wgct_derive(wgct_core_render_snapshot(fn (): array => $c, $routesXml), ['i-a'])['tunnels'][0];
            return $core['routes'] === [
                    'r-0' => ['network' => '198.51.100.10/32', 'gateway' => 'WAN_A', 'enabled' => false],
                    'r-1' => ['network' => '198.51.100.11/32', 'gateway' => 'WAN_B', 'enabled' => true],
                    'r-n' => ['network' => '198.51.100.12/32', 'gateway' => 'WAN_A', 'enabled' => true],
                    'r-6' => ['network' => '2001:db8::10/128', 'gateway' => 'WAN_A6', 'enabled' => true],
                ]
                /* the derivation canonicalises the network, so it binds the endpoint 2001:DB8::10 */
                && $t['bound_wan'] === 'WAN_A6';
        }));
    /* a hand-edited or restored config: what core's model makes of it is what the render snapshot must see */
    $baseRoute = fn (string $attr, string $network): string
        => "<route{$attr}><network>{$network}</network><gateway>WAN_A</gateway><enabled>1</enabled></route>";
    $boundAsFull = function (\SimpleXMLElement $xml) use ($base, $tunnelPart): bool {
        $c = $base();
        $render = wgct_derive(wgct_core_render_snapshot(fn (): array => $tunnelPart($c), $xml), ['i-a']);
        return wgct_pin_set($render, wgct_selftest_modes(true, true)) === wgct_pin_set(wgct_derive($c, ['i-a']), wgct_selftest_modes(true, true));
    };
    wgct_check($p, 'routes: a padded network reads trimmed and in lower case, as NetworkField stores it, and binds',
        $safely(function () use ($baseRoute, $boundAsFull): bool {
            $xml = simplexml_load_string('<opnsense><staticroutes>' . $baseRoute(' uuid="r-a"', ' 198.51.100.10/32 ')
                . '</staticroutes></opnsense>');
            $core = ['routes' => []];
            wgct_core_read_routes($core, $xml);
            return ($core['routes']['r-a']['network'] ?? null) === '198.51.100.10/32' && $boundAsFull($xml);
        }));
    wgct_check($p, 'routes: a route with no or an empty uuid is kept under a key of its own, a childless one skipped',
        $safely(function () use ($baseRoute, $boundAsFull): bool {
            $xml = simplexml_load_string('<opnsense><staticroutes><route uuid="r-e"/>'
                . $baseRoute('', '198.51.100.10/32') . '<route/>' . $baseRoute(' uuid=""', '198.51.100.11/32')
                . '</staticroutes></opnsense>');
            $core = ['routes' => []];
            wgct_core_read_routes($core, $xml);
            $networks = array_column($core['routes'], 'network');
            sort($networks);
            return count($core['routes']) === 2 && !isset($core['routes']['r-e']) && !isset($core['routes'][''])
                && $networks === ['198.51.100.10/32', '198.51.100.11/32'] && $boundAsFull($xml);
        }));
    $routesOf = function (array $routes): \SimpleXMLElement {
        $xml = new \SimpleXMLElement('<opnsense><staticroutes/></opnsense>');
        foreach ($routes as $uuid => $r) {
            $node = $xml->staticroutes->addChild('route');
            $node->addAttribute('uuid', (string)$uuid);
            $node->addChild('network', $r['network']);
            $node->addChild('gateway', $r['gateway']);
            $node->addChild('enabled', $r['enabled'] ? '1' : '0');
        }
        return $xml;
    };
    wgct_check($p, 'render: the render snapshot derives the same pins and MSS clamp as the full snapshot',
        $safely(function () use ($fixtures, $tunnelPart, $routesOf): bool {
            $pinned = 0;
            foreach ($fixtures as $desc => [$c, $managed]) {
                $full = wgct_derive($c, $managed);
                if (wgct_pin_set($full, wgct_selftest_modes(true, true)) === WGCT_NO_PINS) {
                    continue;
                }
                $pinned++;
                $snapshot = wgct_core_render_snapshot(fn (): array => $tunnelPart($c), $routesOf($c['routes']));
                $render = wgct_derive($snapshot, $managed);
                if (wgct_pin_set($render, wgct_selftest_modes(true, true)) !== wgct_pin_set($full, wgct_selftest_modes(true, true))
                    || wgct_mss_set($render, true) !== wgct_mss_set($full, true)) {
                    printf("       differs: %s\n", $desc);
                    return false;
                }
            }
            if ($pinned < 3) {
                printf("       only %d fixtures pin\n", $pinned);
            }
            return $pinned >= 3;
        }));
    $fail += $p['fail'];
    $total += $p['total'];

    /* outbound NAT: what counts is what core loads */
    $n = ['fail' => 0, 'total' => 0];
    $natXml = fn (string $mode, string $rules = ''): \SimpleXMLElement => new \SimpleXMLElement('<opnsense><nat><outbound>'
        . ($mode === '' ? '' : "<mode>{$mode}</mode>") . $rules . '</outbound></nat></opnsense>');
    $sourceNat = fn (array $o = []): array => $o + ['interface' => 'opt11', 'ipprotocol' => 'inet', 'enabled' => '1', 'nonat' => '0',
        'source_net' => 'opt3'];
    $legacy = fn (string $more = '', string $source = '<source><network>opt3</network></source>'): string
        => "<rule><interface>opt11</interface>{$source}<destination><any>1</any></destination>{$more}</rule>";
    /* the IPv4 tunnel on opt11 with that NAT; with $both, the dual-stack one */
    $natted = function (\SimpleXMLElement $root, array $rules = [], mixed $automatic = null, bool $both = false, array $groups = []) use ($base): array {
        $c = $base();
        $c['interface_groups'] = $groups;
        $read = wgct_nat_rows($root, $rules, $automatic);
        $c['nat_mode'] = $read['mode'];
        $c['snat'] = $read['rows'];
        if (!$both) {
            unset($c['gateways']['tun_a-ipv6']);
            $c['instances']['i-a']['tunneladdress'] = ['192.0.2.2/32'];
        }
        return wgct_derive($c, ['i-a'])['tunnels'][0];
    };
    /* the tunnel's IPv4 sources, IPv6 sources, nat_unloaded and the details of its nat-missing findings */
    $natOf = fn (array $t): array => [$t['nat']['inet'], $t['nat']['inet6'], $t['nat_unloaded'],
        array_column(array_filter($t['findings'], fn (array $f): bool => $f['code'] === 'nat-missing'), 'detail')];
    $notLoaded = fn (string $mode): string => "Source NAT rules exist for this tunnel, but outbound NAT is set to {$mode}, so core does not load"
        . ' them. Set it to Hybrid on Firewall: NAT: Source NAT.';
    $none4 = 'no IPv4 outbound NAT on opt11';
    $none6 = 'no IPv6 outbound NAT on opt11';
    $lan = ['pf' => ['opt11' => ['lan' => 'LAN networks', '127.0.0.0/8' => '127.0.0.0/8']]];
    /* description, tunnel, [IPv4 sources, IPv6 sources, nat_unloaded, nat-missing details] */
    $natCases = [
        ['a Source NAT rule, mode hybrid => covered', fn () => $natted($natXml('hybrid'), [$sourceNat()]), [['opt3'], [], false, []]],
        ['a Source NAT rule, mode advanced => covered', fn () => $natted($natXml('advanced'), [$sourceNat()]), [['opt3'], [], false, []]],
        ['a Source NAT rule, no mode stored => not loaded', fn () => $natted($natXml(''), [$sourceNat()]), [[], [], true, [$notLoaded('Automatic')]]],
        ['a Source NAT rule, no nat section at all => not loaded',
            fn () => $natted(new \SimpleXMLElement('<opnsense/>'), [$sourceNat()]), [[], [], true, [$notLoaded('Automatic')]]],
        ['a Source NAT rule, mode automatic => not loaded',
            fn () => $natted($natXml('automatic'), [$sourceNat()]), [[], [], true, [$notLoaded('Automatic')]]],
        ['a Source NAT rule, mode disabled => not loaded',
            fn () => $natted($natXml('disabled'), [$sourceNat()]), [[], [], true, [$notLoaded('Disabled')]]],
        ['a Source NAT rule, a mode core does not know, which its page shows as Automatic => not loaded',
            fn () => $natted($natXml('other'), [$sourceNat()]), [[], [], true, [$notLoaded('Automatic')]]],
        ['a rule that says do not NAT, mode hybrid => nothing covers, and nothing waits for the mode',
            fn () => $natted($natXml('hybrid'), [$sourceNat(['nonat' => '1'])]), [[], [], false, [$none4]]],
        ['a rule that says do not NAT, mode automatic => setting Hybrid would not help, so the text does not ask for it',
            fn () => $natted($natXml('automatic'), [$sourceNat(['nonat' => '1'])]), [[], [], false, [$none4]]],
        ['a disabled rule, mode automatic => as no rule', fn () => $natted($natXml('automatic'), [$sourceNat(['enabled' => '0'])]),
            [[], [], false, [$none4]]],
        ['a rule that says do not NAT beside one that does => covered, by that one',
            fn () => $natted($natXml('hybrid'), [$sourceNat(['nonat' => '1', 'source_net' => 'lan']), $sourceNat()]), [['opt3'], [], false, []]],
        ['a rule on several interfaces, this one among them => covered; one on opt1 alone does not cover opt11',
            fn () => $natted($natXml('hybrid'), [$sourceNat(['interface' => 'opt1', 'source_net' => 'lan']),
                $sourceNat(['interface' => 'opt12,opt11'])]), [['opt3'], [], false, []]],
        ['a legacy rule without ipprotocol, mode hybrid => both versions, with its source: core writes it without one',
            fn () => $natted($natXml('hybrid', $legacy()), [], null, true), [['opt3'], ['opt3'], false, []]],
        ['a legacy rule with an empty ipprotocol => both versions too',
            fn () => $natted($natXml('hybrid', $legacy('<ipprotocol/>')), [], null, true), [['opt3'], ['opt3'], false, []]],
        ['a legacy rule without ipprotocol from an IPv4 network => IPv4',
            fn () => $natted($natXml('hybrid', $legacy('', '<source><network>192.0.2.0/24</network></source>')), [], null, true),
            [['192.0.2.0/24'], [], false, [$none6]]],
        ['a legacy rule without ipprotocol from an IPv6 network => IPv6',
            fn () => $natted($natXml('hybrid', $legacy('', '<source><network>2001:db8:5::/64</network></source>')), [], null, true),
            [[], ['2001:db8:5::/64'], false, [$none4]]],
        ['a legacy rule without ipprotocol to an IPv6 address => IPv6',
            fn () => $natted($natXml('hybrid', '<rule><interface>opt11</interface><source><network>opt3</network></source>'
                . '<destination><address>2001:db8::7</address></destination></rule>'), [], null, true), [[], ['opt3'], false, [$none4]]],
        ['a legacy rule without ipprotocol, its version from the target address, or the target subnet',
            fn () => $natted($natXml('hybrid', $legacy('<target>192.0.2.2</target>')
                . $legacy('<target>other-subnet</target><targetip>2001:db8::8</targetip><targetip_subnet>125</targetip_subnet>',
                    '<source><network>lan</network></source>')), [], null, true), [['opt3'], ['lan'], false, []]],
        ['a legacy IPv6 rule and one of both families => each where it applies',
            fn () => $natted($natXml('advanced', $legacy('<ipprotocol>inet6</ipprotocol>')
                . $legacy('<ipprotocol>inet46</ipprotocol>', '<source><address>LocalNets</address></source>')), [], null, true),
            [['LocalNets'], ['opt3', 'LocalNets'], false, []]],
        ['a legacy rule from any, or without a source => any',
            fn () => $natted($natXml('hybrid', $legacy('', '<source><any>1</any></source>') . $legacy('', ''))), [['any', 'any'], ['any', 'any'], false, []]],
        ['a legacy rule, mode automatic => not loaded', fn () => $natted($natXml('automatic', $legacy())), [[], [], true, [$notLoaded('Automatic')]]],
        ['a disabled legacy rule => as no rule', fn () => $natted($natXml('hybrid', $legacy('<disabled>1</disabled>'))), [[], [], false, [$none4]]],
        ['a legacy rule that says do not NAT => as no rule', fn () => $natted($natXml('hybrid', $legacy('<nonat>1</nonat>'))), [[], [], false, [$none4]]],
        ['a legacy rule with empty or 0 disabled and nonat => covered: core loads it',
            fn () => $natted($natXml('hybrid', $legacy('<disabled/><nonat/>') . $legacy('<disabled>0</disabled><nonat>0</nonat>'))),
            [['opt3', 'opt3'], ['opt3', 'opt3'], false, []]],
        ['a childless legacy rule => skipped, as core skips it', fn () => $natted($natXml('hybrid', '<rule/>')), [[], [], false, [$none4]]],
        ['core\'s automatic rules on the interface, mode automatic => IPv4 covered, shown as automatic; IPv6 not',
            fn () => $natted($natXml('automatic'), [], $lan, true), [['automatic'], [], false, [$none6]]],
        ['the automatic rules, mode hybrid, beside a Source NAT rule => both', fn () => $natted($natXml('hybrid'), [$sourceNat()], $lan),
            [['opt3', 'automatic'], [], false, []]],
        ['a list of automatic rules left from before the mode became advanced => not counted',
            fn () => $natted($natXml('advanced'), [], $lan), [[], [], false, [$none4]]],
        ['automatic rules on the WAN alone, though the tunnel has a saved IPv4 gateway with an address => nothing covers',
            fn () => $natted($natXml('automatic'), [], ['pf' => ['wan' => ['lan' => 'LAN networks']]]), [[], [], false, [$none4]]],
        ['automatic rules cover IPv4 and a Source NAT rule for IPv6 is not loaded => IPv6 says so',
            fn () => $natted($natXml('automatic'), [$sourceNat(['ipprotocol' => 'inet6'])], $lan, true),
            [['automatic'], [], false, [$notLoaded('Automatic')]]],
        ['rules of both families that are not loaded => said once',
            fn () => $natted($natXml('automatic'), [$sourceNat(), $sourceNat(['ipprotocol' => 'inet6'])], null, true),
            [[], [], true, [$notLoaded('Automatic')]]],
    ];
    /* the first matching rule decides: $no is a Source NAT rule that says "do not NAT" and matches everything */
    $no = fn (array $o = []): array => $sourceNat($o + ['nonat' => '1', 'source_net' => 'any']);
    $legacyNo = fn (string $more = ''): string => $legacy("<nonat>1</nonat>{$more}", '<source><any>1</any></source>');
    $covered = [['opt3'], [], false, []];
    $stopped = fn (string $none, string ...$rules): string => "{$none}: " . (count($rules) === 1
        ? "the \"do not NAT\" rule {$rules[0]} comes first" : 'the "do not NAT" rules ' . implode(' and ', $rules) . ' come first');
    $uncovered = [[], [], false, [$stopped($none4, 'on opt11 from any')]];
    /* the same where the mode keeps core from loading the rules */
    $held = fn (string $mode, string ...$rules): array => [[], [], false, ["outbound NAT is set to {$mode}, so core does not load the Source NAT"
        . ' rules, and the "do not NAT" rule' . (count($rules) === 1 ? '' : 's') . ' ' . implode(' and ', $rules) . ' would come first']];
    array_push($natCases,
        ['a do-not-NAT rule that matches everything, then a Source NAT rule => never translated',
            fn () => $natted($natXml('hybrid'), [$no(), $sourceNat()]), $uncovered],
        ['a do-not-NAT rule that matches everything, then a legacy rule => never translated',
            fn () => $natted($natXml('hybrid', $legacy('<ipprotocol>inet</ipprotocol>')), [$no()]), $uncovered],
        ['a do-not-NAT rule that matches everything, then the automatic rules => never translated',
            fn () => $natted($natXml('hybrid'), [$no()], $lan), $uncovered],
        ['a legacy do-not-NAT rule that matches everything ends the legacy and automatic rules after it, not the Source NAT rule before it',
            fn () => $natted($natXml('hybrid', $legacyNo() . $legacy()), [$sourceNat(['source_net' => 'lan'])], $lan), [['lan'], [], false, []]],
        ['a do-not-NAT rule after the rule that translates => covered', fn () => $natted($natXml('hybrid'), [$sourceNat(), $no()], $lan), $covered],
        ['a do-not-NAT rule of the same source first => that rule translates nothing, another source still does',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'opt3']), $sourceNat(), $sourceNat(['source_net' => 'lan'])]),
            [['lan'], [], false, []]],
        ['a do-not-NAT rule of the same source first, nothing else => nothing covers',
            fn () => $natted($natXml('hybrid', $legacy('<ipprotocol>inet</ipprotocol>')), [$no(['source_net' => 'opt3']), $sourceNat()]),
            [[], [], false, [$stopped($none4, 'on opt11 from opt3')]]],
        ['a do-not-NAT rule of the same source after => covered',
            fn () => $natted($natXml('hybrid'), [$sourceNat(), $no(['source_net' => 'opt3'])]), $covered],
        ['a do-not-NAT rule of one source, then a rule from any => covered: the others are translated',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'opt3']), $sourceNat(['source_net' => 'any'])]), [['any'], [], false, []]],
        ['a do-not-NAT rule of one source, then a rule of everything but that source => covered',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'opt3']), $sourceNat(['source_not' => '1'])]), $covered],
        ['a do-not-NAT rule of the only network the automatic rules have beside the loopback => nothing covers',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'lan'])], $lan), [[], [], false, [$stopped($none4, 'on opt11 from lan')]]],
        ['a do-not-NAT rule of one of several networks of the automatic rules => covered by the others',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'lan'])],
                ['pf' => ['opt11' => ['lan' => 'LAN networks', 'opt3' => 'LANA networks', '127.0.0.0/8' => '127.0.0.0/8']]]),
            [['automatic'], [], false, []]],
        ['a do-not-NAT rule from 0.0.0.0/0 matches everything, as one with a negation of any, which core leaves out',
            fn () => [$natted($natXml('hybrid'), [$no(['source_net' => '0.0.0.0/0']), $sourceNat()]),
                $natted($natXml('hybrid'), [$no(['source_not' => '1', 'destination_not' => '1']), $sourceNat()])], [$uncovered, $uncovered]],
        ['a disabled do-not-NAT rule first => no effect', fn () => $natted($natXml('hybrid'), [$no(['enabled' => '0']), $sourceNat()]), $covered],
        ['a do-not-NAT rule the mode does not load => no effect on the automatic rules; before a rule that would translate => the mode is'
            . ' named first, then the rule that would still come first',
            fn () => [$natted($natXml('automatic', $legacyNo()), [$no()], $lan), $natted($natXml('automatic'), [$no(), $sourceNat()]),
                $natted($natXml('disabled'), [$no(), $sourceNat()])],
            [[['automatic'], [], false, []], $held('Automatic', 'on opt11 from any'), $held('Disabled', 'on opt11 from any')]],
        ['the same for both versions => said once, with every rule that would come first',
            fn () => [$natted($natXml('automatic'), [$no(['ipprotocol' => 'inet46'])], null, true),
                $natted($natXml('automatic'), [$no(), $no(['interface' => 'wireguard', 'ipprotocol' => 'inet6'])], null, true)],
            [$held('Automatic', 'on opt11 from any'), $held('Automatic', 'on opt11 from any', 'on wireguard from any')]],
        ['one version behind a do-not-NAT rule the mode does not load, the other with a rule that would translate => both said',
            fn () => $natted($natXml('automatic'), [$no(), $sourceNat(['ipprotocol' => 'inet6'])], null, true),
            [[], [], true, [...$held('Automatic', 'on opt11 from any')[3], $notLoaded('Automatic')]]],
        ['rules the mode does not load, one behind a do-not-NAT rule of its source and one not => Hybrid loads the other, so the text asks for it',
            fn () => $natted($natXml('automatic'), [$no(['source_net' => 'opt3']), $sourceNat(), $sourceNat(['source_net' => 'lan'])]),
            [[], [], true, [$notLoaded('Automatic')]]],
        ['a do-not-NAT rule the mode does not load, after the rule that would translate => the text asks for Hybrid',
            fn () => $natted($natXml('automatic'), [$sourceNat(), $no()]), [[], [], true, [$notLoaded('Automatic')]]],
        ['a do-not-NAT rule that matches everything and no other rule => named too: a rule added now would come after it',
            fn () => $natted($natXml('hybrid'), [$no()]), $uncovered],
        ['a do-not-NAT rule for every network of the automatic rules => all of them are named',
            fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'lan']), $no(['source_net' => 'opt3'])],
                ['pf' => ['opt11' => ['lan' => 'LAN networks', 'opt3' => 'LANA networks', '127.0.0.0/8' => '127.0.0.0/8']]]),
            [[], [], false, [$stopped($none4, 'on opt11 from lan', 'on opt11 from opt3')]]],
        ['a do-not-NAT rule on another interface => no effect; on several, this one among them => it counts',
            fn () => [$natted($natXml('hybrid'), [$no(['interface' => 'opt12']), $sourceNat()]),
                $natted($natXml('hybrid'), [$no(['interface' => 'opt12,opt11']), $sourceNat()])],
            [$covered, [[], [], false, [$stopped($none4, 'on opt12,opt11 from any')]]]],
        ['an IPv4 do-not-NAT rule first => IPv4 uncovered, IPv6 covered; an IPv6 one => the other way round',
            fn () => [$natted($natXml('hybrid'), [$no(), $sourceNat(), $sourceNat(['ipprotocol' => 'inet6'])], null, true),
                $natted($natXml('hybrid'), [$no(['ipprotocol' => 'inet6']), $sourceNat(), $sourceNat(['ipprotocol' => 'inet6'])], null, true)],
            [[[], ['opt3'], false, [$stopped($none4, 'on opt11 from any')]], [['opt3'], [], false, [$stopped($none6, 'on opt11 from any')]]]],
        ['a legacy do-not-NAT rule without ipprotocol => both versions; its target, which core drops, gives it none',
            fn () => $natted($natXml('hybrid', $legacyNo('<target>192.0.2.2</target>') . $legacy()), [], null, true),
            [[], [], false, [$stopped($none4, 'on opt11 from any (legacy Outbound rule)'),
                $stopped($none6, 'on opt11 from any (legacy Outbound rule)')]]],
        ['a legacy do-not-NAT rule the mode does not load => named as a legacy one too',
            fn () => $natted($natXml('automatic', $legacyNo() . $legacy())), $held('Automatic', 'on opt11 from any (legacy Outbound rule)')],
        ['the sequence decides, not the place in the configuration',
            fn () => [$natted($natXml('hybrid'), ['u-1' => $no(['sequence' => '200']), 'u-2' => $sourceNat(['sequence' => '100'])]),
                $natted($natXml('hybrid'), ['u-1' => $sourceNat(['sequence' => '1000']), 'u-2' => $no(['sequence' => '200'])])],
            [$covered, $uncovered]],
        ['of one sequence the uuid decides, in core\'s natural order: 9 before 10',
            fn () => [$natted($natXml('hybrid'), ['10-a' => $no(['sequence' => '100']), '9-b' => $sourceNat(['sequence' => '100'])]),
                $natted($natXml('hybrid'), ['10-a' => $sourceNat(['sequence' => '100']), '9-b' => $no(['sequence' => '100'])])],
            [$covered, $uncovered]]
    );
    foreach (['destination' => ['destination_net' => 'lan'], 'negated destination' => ['destination_net' => 'lan', 'destination_not' => '1'],
        'protocol' => ['protocol' => 'TCP'], 'source port' => ['source_port' => '500'], 'destination port' => ['destination_port' => '500'],
        'tag' => ['tagged' => 'voip']] as $by => $fields) {
        $natCases[] = ["a do-not-NAT rule narrowed by {$by} first, from any or from the same source => covered",
            fn () => [$natted($natXml('hybrid'), [$no($fields), $sourceNat()]),
                $natted($natXml('hybrid'), [$no(['source_net' => 'opt3'] + $fields), $sourceNat()])], [$covered, $covered]];
    }
    $natCases[] = ['a do-not-NAT rule of a negated source first => covered',
        fn () => $natted($natXml('hybrid'), [$no(['source_net' => 'opt3', 'source_not' => '1']), $sourceNat()]), $covered];
    foreach (['<protocol>tcp</protocol>', '<dstport>500</dstport>', '<sourceport>500</sourceport>', '<tagged>voip</tagged>'] as $more) {
        $natCases[] = ["a legacy do-not-NAT rule narrowed by {$more} first => covered",
            fn () => $natted($natXml('hybrid', $legacyNo($more) . $legacy('<ipprotocol>inet</ipprotocol>'))), $covered];
    }
    $natCases[] = ['a legacy do-not-NAT rule of one destination, or of a negated source, first => covered',
        fn () => [$natted($natXml('hybrid', '<rule><interface>opt11</interface><nonat>1</nonat><source><any>1</any></source>'
                . '<destination><network>lan</network></destination></rule>' . $legacy('<ipprotocol>inet</ipprotocol>'))),
            $natted($natXml('hybrid', $legacy('<nonat>1</nonat>', '<source><network>opt3</network><not>1</not></source>')
                . $legacy('<ipprotocol>inet</ipprotocol>')))], [$covered, $covered]];
    /* a do-not-NAT rule on a group that contains the tunnel counts for it, a rule that translates on one does not */
    $inGroup = fn (array $rules, array $groups = [], string $legacyRules = '', mixed $list = null): array
        => $natted($natXml('hybrid', $legacyRules), $rules, $list, false, $groups);
    $byGroup = fn (string $group): array => [[], [], false, [$stopped($none4, "on {$group} from any")]];
    $tunnelGroup = ['TUNGRP' => ['opt12', 'opt11'], 'LANGRP' => ['lan', 'opt3']];
    array_push($natCases,
        ['a do-not-NAT rule on core\'s wireguard group first => never translated: the group has every WireGuard device',
            fn () => [$inGroup([$no(['interface' => 'wireguard']), $sourceNat()]), $inGroup([$no(['interface' => 'wireguard'])], [], '', $lan)],
            [$byGroup('wireguard'), $byGroup('wireguard')]],
        ['a do-not-NAT rule on one of the user\'s groups that contains the tunnel first => never translated',
            fn () => [$inGroup([$no(['interface' => 'TUNGRP']), $sourceNat()], $tunnelGroup),
                $inGroup([$no(['interface' => 'lan,TUNGRP']), $sourceNat()], $tunnelGroup)], [$byGroup('TUNGRP'), $byGroup('lan,TUNGRP')]],
        ['a legacy do-not-NAT rule on a group that contains the tunnel => ends the automatic rules',
            fn () => $inGroup([], $tunnelGroup, '<rule><interface>TUNGRP</interface><nonat>1</nonat></rule>', $lan),
            [[], [], false, [$stopped($none4, 'on TUNGRP from any (legacy Outbound rule)')]]],
        ['a do-not-NAT rule on a group that does not contain the tunnel, or on one that does not exist => no effect',
            fn () => [$inGroup([$no(['interface' => 'LANGRP']), $sourceNat()], $tunnelGroup), $inGroup([$no(['interface' => 'TUNGRP']), $sourceNat()]),
                $inGroup([$no(['interface' => 'openvpn']), $sourceNat()])], [$covered, $covered, $covered]],
        ['a narrower do-not-NAT rule on a group => no effect',
            fn () => [$inGroup([$no(['interface' => 'wireguard', 'protocol' => 'TCP']), $sourceNat()]),
                $inGroup([$no(['interface' => 'TUNGRP', 'destination_net' => 'lan']), $sourceNat()], $tunnelGroup)], [$covered, $covered]],
        ['a do-not-NAT rule of one source on a group => that source alone',
            fn () => $inGroup([$no(['interface' => 'wireguard', 'source_net' => 'lan']), $sourceNat(['source_net' => 'lan']), $sourceNat()]), $covered],
        ['a do-not-NAT rule on a group after the rule that translates => covered',
            fn () => [$inGroup([$sourceNat(), $no(['interface' => 'wireguard'])]), $inGroup([$sourceNat(), $no(['interface' => 'TUNGRP'])], $tunnelGroup)],
            [$covered, $covered]],
        ['a rule that translates on a group => not counted, as before',
            fn () => [$inGroup([$sourceNat(['interface' => 'wireguard'])]), $inGroup([$sourceNat(['interface' => 'TUNGRP'])], $tunnelGroup)],
            [[[], [], false, [$none4]], [[], [], false, [$none4]]]],
    );
    foreach ($natCases as [$desc, $tunnel, $want]) {
        $got = null;
        $ok = $safely(function () use ($tunnel, $natOf, $want, &$got): bool {
            $derived = $tunnel();
            $got = array_is_list($derived) ? array_map($natOf, $derived) : $natOf($derived);
            return $got === $want;
        });
        wgct_check($n, "nat: {$desc}", $ok);
        if (!$ok) {
            echo '       ', json_encode($got, JSON_UNESCAPED_SLASHES), "\n";
        }
    }
    wgct_check($n, 'nat: an automatic list that is null, a string, or holds no usable pf entry => no automatic rows and no error',
        $safely(function () use ($natXml): bool {
            foreach ([null, '', 'Execute error', 7, [], ['other' => ['opt11' => ['lan' => 'x']]], ['pf' => null], ['pf' => 'x'], ['pf' => []],
                ['pf' => ['opt11' => 'x', 'opt12' => []]]] as $automatic) {
                if (wgct_nat_rows($natXml('automatic'), [], $automatic) !== ['mode' => 'automatic', 'rows' => []]) {
                    return false;
                }
            }
            return true;
        }));
    wgct_check($n, 'nat: the rows carry where they come from, and the loaded ones of each mode',
        $safely(fn (): bool => wgct_nat_rows($natXml('hybrid', $legacy()), [$sourceNat(['interface' => 'opt11,opt12'])], $lan) === [
            'mode' => 'hybrid', 'rows' => [
                ['interface' => 'opt11,opt12', 'ipprotocol' => 'inet', 'source' => 'opt3', 'loaded' => true, 'origin' => 'source_nat',
                    'nonat' => false, 'narrow' => false, 'from' => ['opt3']],
                ['interface' => 'opt11', 'ipprotocol' => 'inet46', 'source' => 'opt3', 'loaded' => true, 'origin' => 'legacy',
                    'nonat' => false, 'narrow' => false, 'from' => ['opt3']],
                ['interface' => 'opt11', 'ipprotocol' => 'inet', 'source' => 'automatic', 'loaded' => true, 'origin' => 'automatic',
                    'nonat' => false, 'narrow' => false, 'from' => ['lan']],
            ]]));
    wgct_check($n, 'nat: the interface groups of the configuration, members split as core splits them; none without the section',
        $safely(fn (): bool => wgct_interface_groups(new \SimpleXMLElement('<opnsense><ifgroups>'
            . '<ifgroupentry><ifname>TUNGRP</ifname><members>opt11,opt12</members></ifgroupentry>'
            . '<ifgroupentry><ifname>OLDGRP</ifname><members>opt3 opt11</members></ifgroupentry>'
            . '<ifgroupentry><ifname>EMPTY</ifname></ifgroupentry></ifgroups></opnsense>'))
                === ['TUNGRP' => ['opt11', 'opt12'], 'OLDGRP' => ['opt3', 'opt11'], 'EMPTY' => []]
            && wgct_interface_groups(new \SimpleXMLElement('<opnsense/>')) === []));
    /* interfaces as the user knows them; a group, an alias and a network have no other name */
    $namesOf = function (array $rules, bool $enable = true) use ($base): array {
        $c = $base();
        foreach (['opt11' => 'TUN A', 'opt3' => 'LANA', 'wireguard' => 'WireGuard'] as $key => $descr) {
            $c['interfaces'][$key] = ['descr' => $descr] + ($c['interfaces'][$key] ?? ['if' => '', 'enable' => true, 'mtu' => '', 'mss' => '']);
        }
        $c['interfaces']['opt11']['enable'] = $enable;
        $c['snat'] = wgct_source_nat_rows('hybrid', $rules);
        unset($c['gateways']['tun_a-ipv6']);
        return array_column(wgct_derive($c, ['i-a'])['tunnels'][0]['findings'], 'detail', 'code');
    };
    wgct_check($n, 'nat text: an interface is named by its description, a rule\'s interfaces and sources as well; what has none stays as it is',
        ($namesOf([])['nat-missing'] ?? '') === 'no IPv4 outbound NAT on TUN A'
        && ($namesOf([$no(['interface' => 'wireguard,opt11', 'source_net' => 'opt3']), $sourceNat()])['nat-missing'] ?? '')
            === 'no IPv4 outbound NAT on TUN A: the "do not NAT" rule on WireGuard,TUN A from LANA comes first'
        && ($namesOf([$no(['source_net' => '192.0.2.0/24']), $sourceNat(['source_net' => '192.0.2.0/24'])])['nat-missing'] ?? '')
            === 'no IPv4 outbound NAT on TUN A: the "do not NAT" rule on TUN A from 192.0.2.0/24 comes first');
    wgct_check($n, 'a disabled interface is named by its description', ($namesOf([], false)['interface-disabled'] ?? '') === 'TUN A (wg1) is disabled');
    /* every mode with every kind of rules: the detail and the hint, whose steps the Source NAT page offers in that mode. It lists
     * the rules, and lets them be added and changed, in Hybrid and Manual alone */
    $page = 'Firewall > NAT > Source NAT: ';
    $before = 'put a rule that translates before the "do not NAT" rule';
    $add = 'rules on the tunnel interface (Create adds them from a template tunnel or the NAT sources)';
    $first = [[$stopped($none4, 'on opt11 from any'), "{$page}{$before}, or narrow or disable that one; a rule after it does nothing"]];
    $listed = ['no rules' => [[$none4, $page . $add]], 'a rule that translates' => [], 'a do-not-NAT rule alone' => $first,
        'a do-not-NAT rule before one that translates' => $first];
    $unlisted = function (string $mode) use ($held, $notLoaded, $none4, $page, $before, $add): array {
        $first = [[$held($mode, 'on opt11 from any')[3][0], "{$page}set the mode to Hybrid, then {$before}, or narrow or disable that one"]];
        return ['no rules' => [[$none4, "{$page}set the mode to Hybrid, then add {$add}"]],
            'a rule that translates' => [[$notLoaded($mode), 'Hybrid loads these rules beside core\'s automatic ones']],
            'a do-not-NAT rule alone' => $first, 'a do-not-NAT rule before one that translates' => $first];
    };
    $natTexts = fn (array $t): array => array_values(array_map(fn (array $f): array => [$f['detail'], $f['fix']],
        array_filter($t['findings'], fn (array $f): bool => $f['code'] === 'nat-missing')));
    $kinds = ['no rules' => [], 'a rule that translates' => [$sourceNat()], 'a do-not-NAT rule alone' => [$no()],
        'a do-not-NAT rule before one that translates' => [$no(), $sourceNat()]];
    foreach (['automatic' => $unlisted('Automatic'), 'disabled' => $unlisted('Disabled'), 'hybrid' => $listed, 'advanced' => $listed] as $mode => $texts) {
        foreach ($kinds as $kind => $rules) {
            $got = null;
            $ok = $safely(function () use ($natted, $natXml, $natTexts, $mode, $rules, $texts, $kind, &$got): bool {
                $got = $natTexts($natted($natXml($mode), $rules));
                return $got === $texts[$kind];
            });
            wgct_check($n, "nat text: mode {$mode}, {$kind} => the detail and a hint its page can follow", $ok);
            if (!$ok) {
                echo '       ', json_encode($got, JSON_UNESCAPED_SLASHES), "\n";
            }
        }
    }
    wgct_check($n, 'nat text: a legacy do-not-NAT rule, which the Source NAT page never lists => the hint asks only for a rule before it',
        $safely(fn (): bool => array_column($natTexts($natted($natXml('hybrid', $legacyNo('<ipprotocol>inet</ipprotocol>')))), 1)
                === ["{$page}{$before}; a rule after it does nothing"]
            && array_column($natTexts($natted($natXml('automatic', $legacyNo('<ipprotocol>inet</ipprotocol>')))), 1)
                === ["{$page}set the mode to Hybrid, then {$before}"]));
    /* the families a tunnel carries: by a tunnel address or a gateway on its interface */
    $carried = function (array $addresses, array $gateways, array $snat) use ($base, $gw): array {
        $c = $base();
        unset($c['gateways']['tun_a'], $c['gateways']['tun_a-ipv6']);
        $c['gateways'] += array_map(fn (string $family): array => $gw(['interface' => 'opt11', 'ipprotocol' => $family]), $gateways);
        $c['instances']['i-a']['tunneladdress'] = $addresses;
        $c['snat'] = $snat;
        $t = wgct_derive($c, ['i-a'])['tunnels'][0];
        return [wgct_tunnel_families($c, $t), wgct_nat_uncovered($c, $t),
            in_array('nat-missing', array_column($t['findings'], 'code'), true)];
    };
    $row4 = wgct_source_nat_rows('hybrid', [$sourceNat()])[0];
    wgct_check($n, 'nat: a tunnel address alone, no gateway and no NAT => IPv4 carried and uncovered, without the finding',
        $safely(fn (): bool => $carried(['192.0.2.2/32'], [], []) === [['inet'], ['inet'], false]));
    wgct_check($n, 'nat: a family is carried by its gateway alone too, and by several of one family',
        $safely(fn (): bool => $carried([], ['g4' => 'inet'], []) === [['inet'], ['inet'], true]
            && $carried([], ['g4' => 'inet', 'g4b' => 'inet'], []) === [['inet'], ['inet'], false]
            && $carried(['192.0.2.2/32'], ['g6' => 'inet6'], [$row4]) === [['inet', 'inet6'], ['inet6'], true]));
    wgct_check($n, 'nat: covered families are not listed; a rule that is not loaded covers none; a tunnel with neither address nor gateway carries none',
        $safely(fn (): bool => $carried(['192.0.2.2/32'], [], [$row4]) === [['inet'], [], false]
            && $carried(['192.0.2.2/32'], [], [['loaded' => false] + $row4]) === [['inet'], ['inet'], false]
            && $carried(['x:y/64'], [], []) === [[], [], false]));
    $fail += $n['fail'];
    $total += $n['total'];

    /* what a request may name: a uuid, and a gateway name no command line reads as an option */
    $r = ['fail' => 0, 'total' => 0];
    $u = '00000000-0000-4000-8000-00000000000a';
    wgct_check($r, 'request: a uuid in either case is one; one beside a line break, a shorter one, other text and a value that is no string are not',
        wgct_valid_uuid($u) && wgct_valid_uuid(strtoupper($u)) && !wgct_valid_uuid($u . "\n") && !wgct_valid_uuid("\n" . $u)
        && !wgct_valid_uuid(substr($u, 1)) && !wgct_valid_uuid('--selftest') && !wgct_valid_uuid('') && !wgct_valid_uuid(null)
        && !wgct_valid_uuid(7));
    wgct_check($r, 'request: a gateway name of 1 to 32 of core\'s characters is taken; 33 of them, none, one followed by a line break and one with a space are not',
        wgct_request_gateway_name('WAN_A') && wgct_request_gateway_name('a') && wgct_request_gateway_name(str_repeat('a', 32))
        && wgct_request_gateway_name('tun_a-ipv6') && !wgct_request_gateway_name(str_repeat('a', 33))
        && !wgct_request_gateway_name('') && !wgct_request_gateway_name("WAN_A\n") && !wgct_request_gateway_name('WAN A')
        && !wgct_request_gateway_name(null));
    wgct_check($r, 'request: a gateway name that starts with "-" is refused in a request, though core accepts it as a name',
        !wgct_request_gateway_name('--selftest') && !wgct_request_gateway_name('-wan') && !wgct_request_gateway_name('-')
        && wgct_valid_gateway_name('--selftest') && wgct_valid_gateway_name('-wan'));
    $fail += $r['fail'];
    $total += $r['total'];

    printf("%d/%d passed\n", $total - $fail, $total);
    return $fail === 0 ? 0 : 1;
}
