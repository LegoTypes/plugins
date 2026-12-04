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
 * The action writers. Each runs its
 * planner on a snapshot taken under Config::lock(), writes the models in the
 * order core needs, validates every one and saves once. With --dry, or on any
 * error, it saves nothing and re-reads config, so no half-written tree stays
 * in this process (the API's Create request goes on to the apply after the
 * write, and the CLI to the reconcile). The
 * apply is not done here: each result names its configd steps for
 * wgct_routing_action() (apply.php) or, for the API's Create, for the
 * keyless configd action `wgclienttunnels apply`. Edit (wgct_edit_commit())
 * re-plans under the lock and writes only the differences.
 */

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

require_once __DIR__ . '/tunnels.php';
require_once __DIR__ . '/rules.php';
require_once __DIR__ . '/wgconf.php';
require_once __DIR__ . '/refs.php';
require_once __DIR__ . '/actions.php';
require_once __DIR__ . '/edit.php';
require_once __DIR__ . '/mtu.php';
require_once __DIR__ . '/apply.php';
require_once __DIR__ . '/mirror.php';
require_once __DIR__ . '/render.php';

/**
 * Forget the per-process field caches, so the next model built sees what was
 * just written into the config tree. ModelRelationField keeps the
 * related models' option lists in private statics (reset by reflection, as
 * the retired scripts did). InterfaceField keeps the interface list --
 * filtered by `enable` for gateways -- in BaseListField's statics
 * (resetStaticOptions()). DeviceField is never involved: the assignment is
 * written into the tree, not through the NetworkInterface model. Throws a
 * RuntimeException naming the drift when ModelRelationField lacks those
 * statics; wgct_action_commit() refuses before any write in that case.
 */
function wgct_reset_field_caches(): void {
    $refusal = wgct_relation_cache_refusal();
    if ($refusal !== null) {
        throw new \RuntimeException($refusal);
    }
    $relation = new \ReflectionClass(\OPNsense\Base\FieldTypes\ModelRelationField::class);
    foreach (WGCT_RELATION_STATICS as $property) {
        $relation->getProperty($property)->setValue(null, []);
    }
    (new \OPNsense\Base\FieldTypes\InterfaceField())->resetStaticOptions();
}

/**
 * @param \OPNsense\Base\BaseModel $mdl   a model with pending changes
 * @param string                   $label what to call it in a message
 * @return list<string> its validation messages; a privkey/psk field's text is never shown
 */
function wgct_model_errors(\OPNsense\Base\BaseModel $mdl, string $label): array {
    $out = [];
    foreach ($mdl->performValidation() as $msg) {
        $field = (string)$msg->getField();
        $text = preg_match('/(^|\.)(privkey|psk)$/D', $field) === 1 ? 'rejected (the value is not shown)' : (string)$msg->getMessage();
        $out[] = "{$label}: {$field}: {$text}";
    }
    return $out;
}

/**
 * @return list<string> the name of every interface group, core's built-in ones (openvpn, enc0, wireguard) included
 */
function wgct_ifgroup_names(): array {
    $names = [];
    foreach ((new \OPNsense\Firewall\Group())->ifgroupentry->iterateItems() as $group) {
        $names[] = $group->ifname->getValue();
    }
    return $names;
}

/**
 * @return bool whether WireGuard is enabled on core's VPN: WireGuard page
 */
function wgct_wireguard_enabled(): bool {
    return (new \OPNsense\Wireguard\General())->enabled->isEqual('1');
}

/**
 * Everything the planners read. Call under Config::lock() in a writer.
 *
 * @param mixed $automatic core's automatic outbound NAT rules (see wgct_core_snapshot()), read before the lock
 *                         (wgct_automatic_nat_read()) for a plan that judges the outbound NAT of a tunnel that exists
 * @return array the action snapshot
 */
function wgct_action_snapshot(mixed $automatic = null): array {
    $engine = new \OPNsense\WGClientTunnels\Engine();
    $core = wgct_core_snapshot($automatic);
    $ports = [];
    $instancePubkeys = [];
    foreach ((new \OPNsense\Wireguard\Server())->servers->server->iterateItems() as $uuid => $server) {
        $ports[(string)$uuid] = $server->port->getValue();
        $instancePubkeys[(string)$uuid] = $server->pubkey->getValue();
    }
    $peerFields = [];
    foreach ((new \OPNsense\Wireguard\Client())->clients->client->iterateItems() as $uuid => $client) {
        $peerFields[(string)$uuid] = ['tunneladdress' => $client->tunneladdress->getValue(), 'pubkey' => $client->pubkey->getValue()];
    }
    $gatewayFields = [];
    foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $gw) {
        $row = [];
        foreach (WGCT_GATEWAY_COPY_FIELDS as $field) {
            $row[$field] = $gw->{$field}->getValue();
        }
        $gatewayFields[$gw->name->getValue()] = $row;
    }
    $snat = [];
    foreach ((new \OPNsense\Firewall\Filter())->snatrules->rule->iterateItems() as $uuid => $rule) {
        $fields = [];
        foreach ($rule->iterateItems() as $field => $node) {
            if (!in_array((string)$field, WGCT_SNAT_SKIP_FIELDS, true) && !$node->getInternalIsVolatile()) {
                $fields[(string)$field] = $node->getValue();
            }
        }
        $snat[(string)$uuid] = [
            'interface' => $rule->interface->getValue(), 'ipprotocol' => $rule->ipprotocol->getValue(),
            'enabled' => $rule->enabled->getValue(), 'sequence' => $rule->sequence->getValue(), 'fields' => $fields,
        ];
    }
    return [
        'core' => $core,
        'managed' => wgct_managed(),
        /* the gateway of every hold record, owned or not: Remove drops them all */
        'held' => array_values(array_unique(array_column($engine->holdRows(), 'gateway'))),
        'ports' => $ports,
        'gateway_fields' => $gatewayFields,
        'snat_rules' => $snat,
        'aliases' => $core['aliases'],
        'ifgroup_names' => wgct_ifgroup_names(),
        'wireguard_enabled' => wgct_wireguard_enabled(),
        'peer_fields' => $peerFields,
        'instance_pubkeys' => $instancePubkeys,
        /* an IPv6 gateway Create or Edit adds forced down is recorded as the mirror's hold, taken in this boot */
        'boot_id' => \OPNsense\WGClientTunnels\Engine::liveBootId(),
        'rule_switches' => wgct_rule_switches(new \OPNsense\WGClientTunnels\WGClientTunnels()),
        'rule_choices' => $engine->ruleChoices(),
    ];
}

/* the most a delegated-prefix file may hold (dhcp6c writes one prefix) */
const WGCT_PREFIX_FILE_MAX_BYTES = 4096;

/**
 * The delegated-prefix files core writes for the devices it has: exactly /tmp/<dev>_prefixv6 and
 * /tmp/<dev>:slaac_prefixv6 per device, never a glob, so a file someone drops under another name is never read.
 * A name that cannot be a device (a path separator, a leading dot) is skipped. Pure; $read is
 * wgct_read_state_file() in production, which accepts only a root-owned regular file of at most the given size.
 *
 * @param list<mixed>                          $devices the non-empty interface devices of core's snapshot
 * @param callable(string, int): (string|null) $read    path and byte limit => content, or null
 * @return array<string, string> path => content, for the files that read
 */
function wgct_local6_files(array $devices, callable $read): array {
    $out = [];
    foreach (array_unique(array_map('strval', $devices)) as $dev) {
        if (preg_match('/^[A-Za-z0-9_][A-Za-z0-9._:-]{0,31}$/D', $dev) !== 1) {
            continue;
        }
        foreach (["/tmp/{$dev}_prefixv6", "/tmp/{$dev}:slaac_prefixv6"] as $path) {
            $content = $read($path, WGCT_PREFIX_FILE_MAX_BYTES);
            if ($content !== null) {
                $out[$path] = $content;
            }
        }
    }
    return $out;
}

/**
 * The firewall's own addresses: configd's ifconfig dump (`interface list ifconfig`, which runs `pluginctl -D`) and
 * the delegated prefixes dhcp6c records for the devices core knows (wgct_local6_files()). The one read behind the
 * IPv6 monitor check's networks (wgct_local6_parse()) and the address-scheme check's (wgct_scheme_clash_networks()),
 * both taken from it with wgct_snapshot_own_networks(). Called only from Create's and Edit's prepare steps, which
 * hold no lock: never inside Config::lock(), never from the mirror, reconcile or the filter hook.
 *
 * @return array{ifconfig: array<mixed>, prefix_files: list<string>}|null null when configd's dump cannot be read
 *         or is empty (a live firewall always has lo0); the checks then fail closed
 */
function wgct_own_addresses_read(): ?array {
    $dump = json_decode((string)(new Backend())->configdRun('interface list ifconfig'), true);
    if (!is_array($dump) || $dump === []) {
        return null;
    }
    $devices = array_column(wgct_core_snapshot()['interfaces'], 'if');
    $files = array_values(wgct_local6_files(array_filter($devices, fn ($dev): bool => $dev !== ''), 'wgct_read_state_file'));
    return ['ifconfig' => $dump, 'prefix_files' => $files];
}

/**
 * wgct_locked_commit() for an action. $mutate returns ['save' => bool,
 * 'result' => wgct_result()]. Unless it saved, config is re-read. Every
 * action writer (Create, Edit, Remove, Rebind, Adopt, the rule choices, Stop managing, the sentinel, a dry run
 * of each included) comes through here, so here, under the lock, an action
 * refuses while a migration is pending: the engine model
 * it writes does not hold the managed list and the holds as this version reads them yet.
 * It also refuses while core's ModelRelationField lacks the caches the writes
 * clear (the contract's relation_cache drift), before anything is changed.
 *
 * @param callable(): array $mutate
 * @param string            $description   the config-history text of the save
 * @param string            $relationClass the class whose caches the writes clear (wgct_relation_cache_refusal())
 * @return array wgct_result()
 */
function wgct_action_commit(callable $mutate, string $description,
    string $relationClass = \OPNsense\Base\FieldTypes\ModelRelationField::class): array {
    $guarded = function () use ($mutate, $relationClass): array {
        if (wgct_pending_refuses('action', WGCT_ACTION_LOG_TAG)) {
            return ['save' => false, 'result' => wgct_result(['errors' => ['general' => WGCT_MIGRATION_PENDING]])];
        }
        $refusal = wgct_relation_cache_refusal($relationClass);
        if ($refusal !== null) {
            return ['save' => false, 'result' => wgct_result(['errors' => ['general' => $refusal]])];
        }
        return $mutate();
    };
    try {
        $commit = wgct_locked_commit($guarded, 'wg upstream tunnels: ' . $description);
    } catch (\Throwable $e) {
        Config::getInstance()->forceReload();
        throw $e;
    }
    if (empty($commit['save'])) {
        Config::getInstance()->forceReload();
    }
    return $commit['result'];
}

/**
 * Everything Create does before it touches config: check the
 * request, parse the config, derive our public key, and measure the MTU when
 * none was given. Holds no lock: the MTU probe alone can take ~30 s.
 *
 * @param array $raw         the API form or the CLI JSON (see wgct_create_request())
 * @param bool  $mtuRequired the API requires an MTU; the CLI measures one
 * @return array{errors: array<string, string>, req: array, public: array, secret: array{privkey: string, psk: string, pubkey: string}, notes: list<string>, own_addresses: array{ifconfig: array<mixed>, prefix_files: list<string>}|null}
 */
function wgct_create_prepare(#[\SensitiveParameter] array $raw, bool $mtuRequired): array {
    $in = wgct_create_request($raw, $mtuRequired);
    $prep = ['errors' => $in['errors'], 'req' => $in['req'], 'public' => [], 'secret' => ['privkey' => '', 'psk' => '', 'pubkey' => ''], 'notes' => [], 'own_addresses' => null];
    if ($in['text'] !== '') {
        $conf = wgct_parse_wgquick($in['text']);
        if ($conf['errors'] !== []) {
            $prep['errors']['config'] = implode('; ', $conf['errors']);
        }
        $prep['public'] = $conf['public'];
        $prep['secret']['privkey'] = $conf['secret']['privkey'];
        $prep['secret']['psk'] = $conf['secret']['psk'];
    }
    if ($prep['errors'] !== []) {
        return $prep;
    }
    $pubkey = wgct_derive_pubkey($prep['secret']['privkey']);
    if ($pubkey === null) {
        $prep['errors']['config'] = 'wg pubkey rejected the private key';
        return $prep;
    }
    $prep['secret']['pubkey'] = $pubkey;
    if ($prep['req']['mtu'] === null) {
        $m = wgct_measure_mtu($prep['req']['wan'], $prep['public']['endpoint_ip']);
        if (!$m['ok']) {
            $prep['errors']['mtu'] = implode('; ', $m['errors']);
            return $prep;
        }
        $prep['req']['mtu'] = $m['mtu'];
        $prep['notes'][] = "mtu {$m['mtu']}: {$m['why']}";
    }
    /* the firewall's own addresses, read here outside any lock: every Create checks its address scheme against them */
    $prep['own_addresses'] = wgct_own_addresses_read();
    return $prep;
}

/**
 * Write a Create plan into the models. Call only inside Config::lock(). The
 * assignment goes into the config tree first -- core's MVC NetworkInterface
 * cannot take a wgN that is not saved yet, and a gateway may only name an
 * enabled interface -- then each model is validated,
 * serialized, and the caches reset, so the next one validates against it.
 *
 * @param array $plan   wgct_plan_create() without errors
 * @param array $secret ['privkey', 'psk', 'pubkey']
 * @return array{errors: list<string>, uuid: string}
 */
function wgct_write_create(array $plan, #[\SensitiveParameter] array $secret): array {
    $root = Config::getInstance()->object();
    $if = $root->interfaces->addChild($plan['opt']);
    $if->addChild('if', $plan['device']);
    $if->addChild('descr', $plan['descr']);
    $if->addChild('enable', '1');
    $if->addChild('lock', '1');
    $if->addChild('spoofmac');
    wgct_reset_field_caches();

    /* the peer, then the instance naming it: core's ClientController order */
    $client = new \OPNsense\Wireguard\Client();
    $peer = $client->clients->client->Add();
    $peer->setNodes($secret['psk'] !== '' ? $plan['peer'] + ['psk' => $secret['psk']] : $plan['peer']);
    $peerUuid = (string)$peer->getAttribute('uuid');
    $errors = wgct_model_errors($client, 'wireguard peer');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $client->serializeToConfig();
    wgct_reset_field_caches();

    $server = new \OPNsense\Wireguard\Server();
    $instance = $server->servers->server->Add();
    $instance->setNodes($plan['instance'] + ['privkey' => $secret['privkey'], 'pubkey' => $secret['pubkey'], 'peers' => $peerUuid]);
    $uuid = (string)$instance->getAttribute('uuid');
    $errors = wgct_model_errors($server, 'wireguard instance');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $server->serializeToConfig();
    wgct_reset_field_caches();

    $gateways = new \OPNsense\Routing\Gateways();
    $added = [];
    foreach ($plan['gateways'] as $g) {
        $node = $gateways->gateway_item->Add();
        $node->setNodes($g['fields']);
        $added[$g['name']] = (string)$node->getAttribute('uuid');
    }
    $errors = wgct_model_errors($gateways, 'gateways');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $gateways->serializeToConfig();
    wgct_reset_field_caches();

    $routes = new \OPNsense\Routes\Route();
    if ($plan['route']['action'] === 'add') {
        $routes->route->Add()->setNodes($plan['route']['fields']);
    } elseif ($plan['route']['action'] === 'update') {
        $node = $routes->getNodeByReference('route.' . $plan['route']['uuid']);
        if ($node === null) {
            return ['errors' => ["static routes: route {$plan['route']['uuid']} vanished"], 'uuid' => ''];
        }
        $node->setNodes($plan['route']['fields']);
    }
    $errors = wgct_model_errors($routes, 'static routes');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $routes->serializeToConfig();

    $filter = new \OPNsense\Firewall\Filter();
    foreach ($plan['nat'] as $fields) {
        $filter->snatrules->rule->Add()->setNodes(array_merge($fields, ['interface' => $plan['opt']]));
    }
    $errors = wgct_model_errors($filter, 'outbound NAT');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $filter->serializeToConfig();
    wgct_reset_field_caches();

    $engine = new \OPNsense\WGClientTunnels\Engine();
    wgct_engine_add($engine, $uuid, $plan['choice']);
    wgct_add_start_holds($engine, $plan['holds'], $added);
    $errors = wgct_model_errors($engine, 'plugin');
    if ($errors !== []) {
        return ['errors' => $errors, 'uuid' => ''];
    }
    $engine->serializeToConfig();
    return ['errors' => [], 'uuid' => $uuid];
}

/**
 * Add an instance at the end of the managed list, with its rule choice. The rows that are there keep theirs.
 *
 * @param string $uuid   an instance the plugin does not manage
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 */
function wgct_engine_add(\OPNsense\WGClientTunnels\Engine $engine, string $uuid, array $choice): void {
    $engine->setManaged([...$engine->managedList(), $uuid]);
    $engine->setRuleChoice($uuid, $choice);
}

/**
 * The hold records of the IPv6 gateways a Create or Edit plan adds forced down (wgct_gw6_start_holds()), taken now.
 *
 * @param list<array{name: string, boot: string, underlay: string}> $holds the plan's
 * @param array<string, string>                                     $added gateway name => uuid, as just added
 */
function wgct_add_start_holds(\OPNsense\WGClientTunnels\Engine $engine, array $holds, array $added): void {
    foreach ($holds as $h) {
        $engine->addHold(['gateway' => $added[$h['name']], 'boot' => $h['boot'], 'underlay' => $h['underlay'], 'taken_at' => time()]);
    }
}

/**
 * Create's config write.
 *
 * @param array $prep wgct_create_prepare() without errors
 * @return array wgct_result(): steps WGCT_CREATE_APPLY_STEPS, gateways the new tunnel's.
 *               A saved Create is marked apply-pending until an apply completes.
 */
function wgct_create_commit(#[\SensitiveParameter] array $prep, bool $dry): array {
    $result = wgct_action_commit(function () use ($prep, $dry): array {
        $snap = wgct_snapshot_own_networks(wgct_action_snapshot(), $prep['own_addresses']);
        $plan = wgct_plan_create($snap, $prep['req'], $prep['public']);
        $changes = array_merge($prep['notes'], $plan['changes']);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'changes' => $changes, 'dry' => $dry])];
        }
        $written = wgct_write_create($plan, $prep['secret']);
        if ($written['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => ['general' => implode('; ', $written['errors'])], 'changes' => $changes, 'dry' => $dry])];
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $changes, 'notices' => $plan['notices'], 'uuid' => $written['uuid'],
            'gateways' => array_column($plan['gateways'], 'name'), 'steps' => WGCT_CREATE_APPLY_STEPS,
        ])];
    }, 'create ' . $prep['req']['name']);
    if ($result['saved']) {
        $result = wgct_mark_after_save($result, fn () => wgct_mark_apply_pending($result['uuid'], 'first'));
    }
    return $result;
}

/**
 * Rebind's config write. The stale route's kernel route goes by
 * core's todo hand-off; the apply is wgct_rebind_apply_steps():
 * `interface routes configure` (which ends with its own filter reload), then
 * `wireguard restart` so the tunnel handshakes again on the new route.
 *
 * @param mixed $automatic wgct_automatic_nat_read(), read before any lock: the notices speak of the tunnel's outbound NAT
 * @return array wgct_result()
 */
function wgct_rebind_commit(string $uuid, string $wan, string $staleUuid, bool $dry, mixed $automatic): array {
    return wgct_action_commit(function () use ($uuid, $wan, $staleUuid, $dry, $automatic): array {
        $plan = wgct_plan_rebind(wgct_action_snapshot($automatic), $uuid, $wan, $staleUuid);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        $routes = new \OPNsense\Routes\Route();
        if ($plan['route']['action'] === 'add') {
            $routes->route->Add()->setNodes($plan['route']['fields']);
        } else {
            $node = $routes->getNodeByReference('route.' . $plan['route']['uuid']);
            if ($node === null) {
                return ['save' => false, 'result' => wgct_result(['errors' => ['the route to update vanished'], 'dry' => $dry, 'uuid' => $uuid])];
            }
            $node->setNodes($plan['route']['fields']);
        }
        if ($plan['delete'] !== null) {
            $routes->route->del($plan['delete']['uuid']);
        }
        $errors = wgct_model_errors($routes, 'static routes');
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry) {
            $routes->serializeToConfig();
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'notices' => $plan['notices'], 'uuid' => $uuid,
            'gateways' => $plan['gateways'], 'steps' => wgct_rebind_apply_steps($uuid),
            'route_todos' => $plan['delete'] !== null ? [$plan['delete']['uuid'] => $plan['delete']['network']] : [],
        ])];
    }, 'rebind ' . $uuid . ' to ' . $wan);
}

/**
 * Rebind, in the order of every action that changes routing (wgct_routing_action()).
 *
 * @return array wgct_result()
 */
function wgct_rebind_action(string $uuid, string $wan, string $staleUuid, bool $dry): array {
    /* read before the gateway lock */
    $automatic = wgct_automatic_nat_read();
    return wgct_routing_action(fn (): array => wgct_rebind_commit($uuid, $wan, $staleUuid, $dry, $automatic), $dry);
}

/**
 * Adopt's config write: the uuid joins the engine model's managed list with its rule choice, in one save. No routing change.
 *
 * @param array{wan_pins: array{create: bool, enabled: bool}, inner_source: array{create: bool, enabled: bool}} $choice
 * @return array wgct_result()
 */
function wgct_adopt_commit(string $uuid, array $choice, bool $dry): array {
    /* read before the lock: the preview names the findings the tunnel will have, outbound NAT among them */
    $automatic = wgct_automatic_nat_read();
    return wgct_action_commit(function () use ($uuid, $choice, $dry, $automatic): array {
        $snap = wgct_action_snapshot($automatic);
        $plan = wgct_plan_adopt($snap, $uuid, $choice, $snap['rule_switches'], $dry);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        $engine = new \OPNsense\WGClientTunnels\Engine();
        wgct_engine_add($engine, $uuid, $plan['choice']);
        $errors = wgct_model_errors($engine, 'plugin');
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry) {
            $engine->serializeToConfig();
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'notices' => $plan['notices'], 'uuid' => $uuid,
        ])];
    }, 'adopt ' . $uuid);
}

/**
 * Adopt, then the tunnel's rule rows: in a dry run as they are to be after the adoption, before any reload; once saved as pf
 * holds them after the reconcile, which asks for the filter reload that loads them.
 *
 * @param array<string, string> $words rule type => one of WGCT_RULE_WORDS; a type without a word has both boxes on
 * @return array wgct_result()
 */
function wgct_adopt_action(string $uuid, array $words, bool $dry): array {
    $choice = wgct_rule_with_words(wgct_rule_default(), $words);
    $result = wgct_config_action(fn (): array => wgct_adopt_commit($uuid, $choice, $dry), $dry);
    return wgct_with_rule_rows($result, fn (): array => wgct_rule_rows_now(wgct_core_render_snapshot(), $uuid, $dry ? $words : [],
        wgct_pf_rule_lines()));
}

/**
 * The rule choices' config write: the tunnel's row alone, and nothing when the words say what is stored. No pending record is
 * marked: should the reload fail, freshness sees that pf and the configuration differ.
 *
 * @param array<string, string> $words rule type => one of WGCT_RULE_WORDS or WGCT_RULE_KEEP
 * @return array wgct_result()
 */
function wgct_rules_commit(string $uuid, array $words, bool $dry): array {
    /* read before the lock: the NAT-only notice depends on the tunnel's outbound NAT */
    $automatic = wgct_automatic_nat_read();
    return wgct_action_commit(function () use ($uuid, $words, $dry, $automatic): array {
        $snap = wgct_action_snapshot($automatic);
        $plan = wgct_plan_rules($snap, $uuid, $words, $snap['rule_switches']);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        if ($plan['types'] === []) {
            return ['save' => false, 'result' => wgct_result(['ok' => true, 'dry' => $dry, 'uuid' => $uuid])];
        }
        $engine = new \OPNsense\WGClientTunnels\Engine();
        $engine->setRuleChoice($uuid, $plan['choice']);
        $errors = wgct_model_errors($engine, 'plugin');
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry) {
            $engine->serializeToConfig();
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'notices' => $plan['notices'],
            'rule_types' => $plan['types'], 'uuid' => $uuid, 'steps' => [['filter reload', []]],
        ])];
    }, 'firewall rules of ' . $uuid);
}

/**
 * Change a managed tunnel's rule choices: the save, one filter reload, then what pf holds. No gateway lock, and no tunnel
 * restarts.
 *
 * @param array<string, string> $words rule type => one of WGCT_RULE_WORDS or WGCT_RULE_KEEP
 * @return array wgct_result(): rules are the rows after the reload, in a dry run those to be, before any reload
 */
function wgct_rules_action(string $uuid, array $words, bool $dry): array {
    $result = wgct_filter_action(fn (): array => wgct_rules_commit($uuid, $words, $dry));
    $pfLines = null;
    $repaired = false;
    $result = wgct_with_rule_rows($result, function () use ($uuid, $words, $dry, &$pfLines, &$repaired): array {
        $pfLines = wgct_pf_rule_lines();
        $repaired = wgct_enforces(wgct_wanted_render());
        return wgct_rule_rows_now(wgct_core_render_snapshot(), $uuid, $dry ? $words : [], $pfLines);
    });
    $unloaded = $result['saved'] ? wgct_rules_unloaded($result['rules'], $result['rule_types'], $pfLines, $repaired) : null;
    if ($unloaded !== null) {
        /* a failed reload is the reason, and is said already */
        $result['errors'] += ['apply' => $unloaded];
    }
    return $result;
}

/**
 * A managed tunnel's rule rows. Reads only, and asks configd for nothing.
 *
 * @return array wgct_result()
 */
function wgct_rules_show(string $uuid): array {
    if (wgct_migration_pending()) {
        return wgct_result(['errors' => [WGCT_MIGRATION_PENDING], 'uuid' => $uuid]);
    }
    $core = wgct_core_render_snapshot();
    $refusal = wgct_rules_refusal(wgct_managed(), $core, $uuid);
    if ($refusal !== null) {
        return wgct_result(['errors' => [$refusal], 'uuid' => $uuid]);
    }
    return wgct_with_rule_rows(wgct_result(['ok' => true, 'uuid' => $uuid]),
        fn (): array => wgct_rule_rows_now($core, $uuid, [], wgct_pf_rule_lines()));
}

/**
 * A tunnel's rule rows by the configuration as it is now, with the words of a request on top. An instance that is not managed
 * yet reads as it will once adopted. No lock is held: pf is read for it.
 *
 * @param array                 $core    wgct_core_render_snapshot(): the rows follow what the filter hook renders
 * @param array<string, string> $words   rule type => one of WGCT_RULE_WORDS or WGCT_RULE_KEEP, none for the choice as stored
 * @param list<string>|null     $pfLines wgct_pf_rule_lines()
 * @return list<array> wgct_rule_rows()
 */
function wgct_rule_rows_now(array $core, string $uuid, array $words, ?array $pfLines): array {
    $managed = array_values(array_unique([...wgct_managed(), $uuid]));
    $choices = wgct_rule_choices();
    $choices[$uuid] = wgct_rule_with_words($choices[$uuid] ?? wgct_rule_default(), $words);
    $switches = wgct_rule_switches(new \OPNsense\WGClientTunnels\WGClientTunnels());
    return wgct_rule_rows(wgct_derive($core, $managed), $uuid, $switches, $choices, $pfLines);
}

/**
 * The hold records of the given gateways, duplicates included: what Remove deletes with them. Pure.
 *
 * @param array<string, array{gateway: string}> $rows     Engine::holdRows(): item uuid => row
 * @param list<string>                          $gateways gateway uuids
 * @return list<string> item uuids
 */
function wgct_hold_items_of(array $rows, array $gateways): array {
    $items = [];
    foreach ($rows as $item => $row) {
        if (in_array($row['gateway'], $gateways, true)) {
            $items[] = (string)$item;
        }
    }
    return $items;
}

/**
 * Remove's config write, after the refusal check. The assignment
 * is taken out of the tree directly: core's MVC path
 * refuses lock=1 and queues deletes in the todo file shared with pending GUI
 * edits. interface_reset() runs later, as the first apply hand-off.
 *
 * @return array wgct_result()
 */
function wgct_remove_commit(string $uuid, bool $dry): array {
    return wgct_action_commit(function () use ($uuid, $dry): array {
        $snap = wgct_action_snapshot();
        $plan = wgct_plan_remove($snap, wgct_refs_snapshot($snap['core']['groups']), $uuid);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        $client = new \OPNsense\Wireguard\Client();
        foreach ($plan['peers'] as $peerUuid) {
            $client->clients->client->del($peerUuid);
        }
        $server = new \OPNsense\Wireguard\Server();
        if ($plan['instance'] !== null) {
            $server->servers->server->del($plan['instance']);
        }
        $gateways = new \OPNsense\Routing\Gateways();
        foreach ($plan['gateways'] as $gwUuid) {
            $gateways->gateway_item->del($gwUuid);
        }
        $routes = new \OPNsense\Routes\Route();
        foreach (array_keys($plan['routes']) as $routeUuid) {
            $routes->route->del((string)$routeUuid);
        }
        $filter = new \OPNsense\Firewall\Filter();
        foreach ($plan['snat'] as $ruleUuid) {
            $filter->snatrules->rule->del($ruleUuid);
        }
        $engine = new \OPNsense\WGClientTunnels\Engine();
        $engine->setManaged($plan['managed']);
        foreach (wgct_hold_items_of($engine->holdRows(), $plan['gateways']) as $item) {
            $engine->holds->del($item);
        }
        $models = [
            'wireguard peers' => $client, 'wireguard instances' => $server, 'gateways' => $gateways,
            'static routes' => $routes, 'outbound NAT' => $filter, 'plugin' => $engine,
        ];
        $errors = [];
        foreach ($models as $label => $model) {
            $errors = array_merge($errors, wgct_model_errors($model, $label));
        }
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry) {
            foreach ($models as $model) {
                $model->serializeToConfig();
            }
            if ($plan['opt'] !== null) {
                unset(Config::getInstance()->object()->interfaces->{$plan['opt']});
            }
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'uuid' => $uuid,
            'steps' => WGCT_REMOVE_APPLY_STEPS, 'route_todos' => $plan['routes'], 'reset_interface' => $plan['opt'],
        ])];
    }, 'remove ' . $uuid);
}

/**
 * Stop managing's config write: the instance leaves the managed list with its rule choices, the hold records of its
 * gateways and of orphans go (wgct_plan_stop()), and those the plugin holds down are released, in one save. Everything the
 * plan decides from is read under the lock, but the dpinger readings.
 *
 * @param ?array $readings wgct_collect_dpinger(), read before Config::lock(), null when unavailable
 * @return array wgct_result(): gateways are the released ones, whose alarm is replayed
 */
function wgct_stop_commit(string $uuid, bool $dry, ?array $readings): array {
    return wgct_action_commit(function () use ($uuid, $dry, $readings): array {
        $snap = wgct_action_snapshot();
        $settings = new \OPNsense\WGClientTunnels\WGClientTunnels();
        $enabled = $settings->enabled->isEqual('1');
        $engine = new \OPNsense\WGClientTunnels\Engine();
        $holds = wgct_engine_holds($engine, $snap['core']['gateways']);
        $derived = wgct_derive($snap['core'], [$uuid]);
        $plan = wgct_plan_stop($snap, $uuid, [
            'rows' => $holds['rows'], 'live_boot' => $holds['live_boot'], 'previous_boot' => $holds['previous_boot'],
            'readings' => $readings, 'pending' => wgct_apply_pending_record($uuid)['mode'] ?? null,
            'clamp' => wgct_clamp_for($derived['tunnels'][0], $enabled && $settings->mss_clamp->isEqual('1')),
            /* the route set has a line for this tunnel after its state line */
            'ipv6_routes' => count(wgct_route_lines($derived, $enabled, $settings->ipv6_routes->isEqual('1'))) > 1,
        ]);
        if ($plan['errors'] !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $plan['errors'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        $engine->setManaged($plan['managed']);
        foreach (wgct_hold_items_of($engine->holdRows(), $plan['records']) as $item) {
            $engine->holds->del($item);
        }
        $models = ['plugin' => $engine];
        $released = [];
        if ($plan['release'] !== []) {
            foreach ($snap['core']['gateways'] as $name => $g) {
                if (in_array($g['uuid'], $plan['release'], true)) {
                    $released[] = (string)$name;
                }
            }
            $models['gateways'] = new \OPNsense\Routing\Gateways();
            wgct_apply_changes($models['gateways'], array_fill_keys($released, false));
        }
        $errors = [];
        foreach ($models as $label => $model) {
            $errors = array_merge($errors, wgct_model_errors($model, $label));
        }
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry) {
            foreach ($models as $model) {
                $model->serializeToConfig();
            }
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'notices' => $plan['notices'], 'uuid' => $uuid,
            'gateways' => $released,
            'steps' => $released === [] ? [['filter reload', []]] : [['interface routes configure', []], ['filter reload', []]],
        ])];
    }, 'stop managing ' . $uuid);
}

/**
 * Stop managing, in the order of every action that changes routing (wgct_routing_action()). The dpinger readings are taken
 * under the gateway lock and before Config::lock(), as a package removal takes them: a wait for the gateway lock would age
 * them. Once saved, the tunnel's pending record is dropped before the apply runs, since no page shows the record of a tunnel
 * the plugin does not manage, and one log line says what became of its gateways: an apply that throws loses the result that
 * names them.
 *
 * @return array wgct_result()
 */
function wgct_stop_action(string $uuid, bool $dry): array {
    return wgct_routing_action(function () use ($uuid, $dry): array {
        $result = wgct_stop_commit($uuid, $dry, wgct_collect_dpinger());
        if (!$result['saved']) {
            return $result;
        }
        $leftDown = array_filter($result['notices'], fn (array $n): bool => $n['page'] === 'gateways');
        /* the gateways left down first: syslog may cut a long line */
        wgct_log(LOG_NOTICE, '[' . WGCT_ACTION_LOG_TAG . '] stop managing: '
            . implode('; ', [...array_column($leftDown, 'text'), ...$result['changes']]));
        return wgct_forget_after_save($result, fn () => wgct_settle_apply_pending($uuid, 'forget', null));
    }, $dry, WGCT_STOP_APPLY_ADVICE);
}

/**
 * The sentinel's config write, ported from
 * setup_default_sentinel.php: loopback, its assignment (written into the tree
 * before the gateways, as in Create), both gateways; idempotent. Its apply
 * steps come from the plan and match what changed: a
 * description-only repair is saved and applies nothing.
 *
 * @return array wgct_result()
 */
function wgct_sentinel_commit(bool $dry): array {
    return wgct_action_commit(function () use ($dry): array {
        $root = Config::getInstance()->object();
        $changes = [];
        $loopbacks = new \OPNsense\Interfaces\Loopback();
        $loopback = null;
        foreach ($loopbacks->loopback->iterateItems() as $node) {
            if ($node->description->isEqual(WGCT_SENTINEL_LOOPBACK_DESCR)) {
                $loopback = $node;
            }
        }
        $loopbackAdded = $loopback === null;
        if ($loopback === null) {
            $loopback = $loopbacks->loopback->Add();
            $loopback->description = WGCT_SENTINEL_LOOPBACK_DESCR;
            $changes[] = 'loopback device (' . WGCT_SENTINEL_LOOPBACK_DESCR . ')';
        }
        $errors = wgct_model_errors($loopbacks, 'loopback');
        $device = 'lo' . $loopback->deviceId->getValue();
        $interfaces = [];
        foreach ($root->interfaces->children() as $key => $if) {
            $interfaces[(string)$key] = [
                'if' => (string)$if->if, 'descr' => (string)$if->descr, 'gateway_interface' => (string)$if->gateway_interface,
                'ipaddr' => (string)$if->ipaddr, 'ipaddrv6' => (string)$if->ipaddrv6,
            ];
        }
        $gateways = [];
        foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $gw) {
            $row = [];
            foreach (['disabled', 'name', 'descr', 'interface', 'ipprotocol', 'gateway', 'defaultgw', 'monitor_disable',
                      'monitor_killstates', 'force_down', 'priority'] as $field) {
                $row[$field] = $gw->{$field}->getValue();
            }
            $gateways[$gw->name->getValue()] = $row;
        }
        $plan = wgct_plan_sentinel($interfaces, $gateways, $device, $loopbackAdded);
        $changes = array_merge($changes, $plan['changes']);
        $errors = array_merge($errors, $plan['errors']);
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'changes' => $changes, 'dry' => $dry])];
        }
        if ($changes === []) {
            return ['save' => false, 'result' => wgct_result(['ok' => true, 'dry' => $dry])];
        }
        $opt = $plan['opt'];
        if ($plan['assignment'] === 'add') {
            $node = $root->interfaces->addChild($opt);
            $node->addChild('if', $device);
            $node->addChild('descr', WGCT_SENTINEL_IF_DESCR);
            $node->addChild('enable', '1');
            $node->addChild('lock', '1');
            $node->addChild('gateway_interface', '1');
            $node->addChild('spoofmac');
        } elseif ($plan['assignment'] === 'policy') {
            $root->interfaces->{$opt}->gateway_interface = '1';
        }
        $loopbacks->serializeToConfig();
        wgct_reset_field_caches();
        $model = new \OPNsense\Routing\Gateways();
        $byName = [];
        foreach ($model->gateway_item->iterateItems() as $gw) {
            $byName[$gw->name->getValue()] = $gw;
        }
        foreach ($plan['gateways'] as $name => $g) {
            if ($g['action'] === 'add') {
                $model->gateway_item->Add()->setNodes($g['set']);
            } elseif ($g['action'] === 'update') {
                $byName[$name]->setNodes($g['set']);
            }
        }
        $errors = wgct_model_errors($model, 'gateways');
        if ($errors !== []) {
            return ['save' => false, 'result' => wgct_result(['errors' => $errors, 'changes' => $changes, 'dry' => $dry])];
        }
        $model->serializeToConfig();
        /* the replay concerns the sentinels only when their routing changed */
        $routing = in_array(['interface routes configure', []], $plan['steps'], true);
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $changes,
            'gateways' => $routing ? array_values(WGCT_SENTINELS) : [], 'steps' => $plan['steps'],
        ])];
    }, 'default-route exclusion (sentinel)');
}

/**
 * Everything Edit does before it touches config: check the request, parse a
 * replacement config and derive our public key. Holds no lock.
 *
 * @param array  $raw  the API form's edit.* or the CLI's JSON
 * @param string $uuid the managed instance
 * @return array{errors: array<string, string>, req: array, swap: ?array{public: array, own_pubkey: string}, secret: array{privkey: string, psk: string}, notes: list<string>, own_addresses: array{ifconfig: array<mixed>, prefix_files: list<string>}|null, automatic_nat: mixed}
 */
function wgct_edit_prepare(#[\SensitiveParameter] array $raw, string $uuid): array {
    $in = wgct_edit_request($raw, $uuid);
    $prep = ['errors' => $in['errors'], 'req' => $in['req'], 'swap' => null, 'secret' => ['privkey' => '', 'psk' => ''], 'notes' => [], 'own_addresses' => null,
        'automatic_nat' => null];
    /* the firewall's own addresses, only when there may be something to check: a new IPv6 monitor, or IPv6 requested
     * on (whether that turns IPv6 on needs the snapshot, which prepare does not take; the planner checks only then) */
    if ($prep['errors'] === [] && ($prep['req']['monitor6'] !== null || $prep['req']['ipv6'] === true)) {
        $prep['own_addresses'] = wgct_own_addresses_read();
    }
    /* core's automatic outbound NAT rules, which are IPv4: only a change of the IPv4 sources asks what is left without them */
    if ($prep['errors'] === [] && $prep['req']['nat']['inet'] !== null) {
        $prep['automatic_nat'] = wgct_automatic_nat_read();
    }
    if (trim($in['text']) === '') {
        return $prep;
    }
    $conf = wgct_parse_wgquick($in['text']);
    if ($conf['errors'] !== []) {
        $prep['errors']['config'] = implode('; ', $conf['errors']);
    }
    $prep['secret'] = $conf['secret'];
    if ($prep['errors'] !== []) {
        return $prep;
    }
    $pubkey = wgct_derive_pubkey($prep['secret']['privkey']);
    if ($pubkey === null) {
        $prep['errors']['config'] = 'wg pubkey rejected the private key';
        return $prep;
    }
    $prep['swap'] = ['public' => $conf['public'], 'own_pubkey' => $pubkey];
    return $prep;
}

/**
 * The planner's view of a swap: the public parts, our public key,
 * and whether the config's preshared key equals the stored one -- compared
 * here, in-process, so the planner never holds a key.
 *
 * @param array $snap the action snapshot
 * @param array $prep wgct_edit_prepare() without errors
 * @return array|null null without a replacement config
 */
function wgct_edit_swap_state(array $snap, #[\SensitiveParameter] array $prep): ?array {
    if ($prep['swap'] === null) {
        return null;
    }
    $peers = $snap['core']['instances'][$prep['req']['uuid']]['peers'] ?? [];
    $same = false;
    if (count($peers) === 1) {
        $node = (new \OPNsense\Wireguard\Client())->getNodeByReference('clients.client.' . $peers[0]);
        $same = $node !== null && hash_equals($node->psk->getValue(), $prep['secret']['psk']);
    }
    return ['public' => $prep['swap']['public'], 'own_pubkey' => $prep['swap']['own_pubkey'], 'psk_same' => $same];
}

/**
 * Write an Edit plan into the models. Call only inside Config::lock(). Core's
 * order, as Create writes: peer, instance, gateways, routes, outbound NAT;
 * each model validated and serialized, the relation caches reset after it.
 * Only models the plan changes are built.
 *
 * @param array $plan   wgct_plan_edit() without errors, mode not none
 * @param array $secret ['privkey', 'psk'], written only when the plan swaps keys
 * @return list<string> validation errors; [] when everything is written
 */
function wgct_write_edit(array $plan, #[\SensitiveParameter] array $secret): array {
    if ($plan['peer'] !== [] || $plan['swap_keys']) {
        $client = new \OPNsense\Wireguard\Client();
        $node = $client->getNodeByReference('clients.client.' . $plan['peer_uuid']);
        if ($node === null) {
            return ["wireguard peer {$plan['peer_uuid']} vanished"];
        }
        $node->setNodes($plan['swap_keys'] ? $plan['peer'] + ['psk' => $secret['psk']] : $plan['peer']);
        $errors = wgct_model_errors($client, 'wireguard peer');
        if ($errors !== []) {
            return $errors;
        }
        $client->serializeToConfig();
        wgct_reset_field_caches();
    }
    if ($plan['instance'] !== [] || $plan['swap_keys']) {
        $server = new \OPNsense\Wireguard\Server();
        $node = $server->getNodeByReference('servers.server.' . $plan['uuid']);
        if ($node === null) {
            return ["wireguard instance {$plan['uuid']} vanished"];
        }
        $node->setNodes($plan['swap_keys'] ? $plan['instance'] + ['privkey' => $secret['privkey']] : $plan['instance']);
        $errors = wgct_model_errors($server, 'wireguard instance');
        if ($errors !== []) {
            return $errors;
        }
        $server->serializeToConfig();
        wgct_reset_field_caches();
    }
    $g = $plan['gateways'];
    $added = [];
    if ($g['update'] !== [] || $g['add'] !== [] || $g['delete'] !== []) {
        $gateways = new \OPNsense\Routing\Gateways();
        $updated = [];
        foreach ($gateways->gateway_item->iterateItems() as $node) {
            $name = $node->name->getValue();
            if (isset($g['update'][$name])) {
                $node->setNodes($g['update'][$name]);
                $updated[] = $name;
            }
        }
        $missing = array_diff(array_map('strval', array_keys($g['update'])), $updated);
        if ($missing !== []) {
            return ['gateways: ' . implode(', ', $missing) . ' vanished'];
        }
        foreach ($g['add'] as $fields) {
            $node = $gateways->gateway_item->Add();
            $node->setNodes($fields);
            $added[$fields['name']] = (string)$node->getAttribute('uuid');
        }
        foreach ($g['delete'] as $gwUuid) {
            $gateways->gateway_item->del($gwUuid);
        }
        $errors = wgct_model_errors($gateways, 'gateways');
        if ($errors !== []) {
            return $errors;
        }
        $gateways->serializeToConfig();
        wgct_reset_field_caches();
    }
    /* the hold record of an IPv6 gateway added forced down; a deleted gateway's records go with it, as in Remove */
    if ($plan['holds'] !== [] || $g['delete'] !== []) {
        $engine = new \OPNsense\WGClientTunnels\Engine();
        foreach (wgct_hold_items_of($engine->holdRows(), $g['delete']) as $item) {
            $engine->holds->del($item);
        }
        wgct_add_start_holds($engine, $plan['holds'], $added);
        $errors = wgct_model_errors($engine, 'plugin');
        if ($errors !== []) {
            return $errors;
        }
        $engine->serializeToConfig();
    }
    $r = $plan['routes'];
    if ($r['add'] !== [] || $r['update'] !== [] || $r['delete'] !== []) {
        $routes = new \OPNsense\Routes\Route();
        foreach ($r['update'] as $routeUuid => $fields) {
            $node = $routes->getNodeByReference('route.' . $routeUuid);
            if ($node === null) {
                return ["static routes: route {$routeUuid} vanished"];
            }
            $node->setNodes($fields);
        }
        foreach ($r['add'] as $fields) {
            $routes->route->Add()->setNodes($fields);
        }
        foreach (array_keys($r['delete']) as $routeUuid) {
            $routes->route->del((string)$routeUuid);
        }
        $errors = wgct_model_errors($routes, 'static routes');
        if ($errors !== []) {
            return $errors;
        }
        $routes->serializeToConfig();
    }
    if ($plan['nat']['add'] !== [] || $plan['nat']['delete'] !== []) {
        $filter = new \OPNsense\Firewall\Filter();
        foreach ($plan['nat']['add'] as $fields) {
            $filter->snatrules->rule->Add()->setNodes(array_merge($fields, ['interface' => $plan['opt']]));
        }
        foreach ($plan['nat']['delete'] as $ruleUuid) {
            $filter->snatrules->rule->del($ruleUuid);
        }
        $errors = wgct_model_errors($filter, 'outbound NAT');
        if ($errors !== []) {
            return $errors;
        }
        $filter->serializeToConfig();
        wgct_reset_field_caches();
    }
    return [];
}

/**
 * The gateways an Edit hands on for the alarm replay after its apply: the plan's, when its mode replays the
 * tunnel's own (wgct_apply_mode_replays()), else none. Pure.
 *
 * @param array $plan wgct_plan_edit() without errors
 * @return list<string>
 */
function wgct_edit_replayed(array $plan): array {
    return wgct_apply_mode_replays($plan['mode']) ? $plan['replay'] : [];
}

/**
 * Edit's plan on the current config and the instance's apply-pending record: the
 * lock decision (wgct_edit_mode_unlocked()) and the locked commit both plan here,
 * so the mode that took the gateway lock is the mode that is saved and applied,
 * never weaker than an apply still pending (wgct_edit_apply_mode()).
 *
 * @param array $prep wgct_edit_prepare() without errors
 * @return array wgct_plan_edit()
 */
function wgct_edit_plan_current(#[\SensitiveParameter] array $prep): array {
    $snap = wgct_snapshot_own_networks(wgct_action_snapshot($prep['automatic_nat']), $prep['own_addresses']);
    $pending = wgct_apply_pending_record($prep['req']['uuid'])['mode'] ?? null;
    return wgct_plan_edit($snap, wgct_refs_snapshot($snap['core']['groups']), $prep['req'], wgct_edit_swap_state($snap, $prep), $pending);
}

/**
 * Edit's config write: re-plan on a snapshot taken
 * under Config::lock(), write only the differences, save once. A plan that
 * needs a routing apply is refused, nothing written, when the caller does not
 * hold the gateway lock (it classified the edit before the lock and config,
 * or the pending record, changed meanwhile). Every saved Edit is marked
 * apply-pending with its mode until an apply of at least that mode completes.
 *
 * @param array $prep        wgct_edit_prepare() without errors
 * @param bool  $dry         validate and preview only
 * @param bool  $gatewayHeld whether the caller holds the gateway lock
 * @return array wgct_result(): steps and apply_mode from the plan's mode; route_todos its deleted
 *               routes and the old monitor's host route
 */
function wgct_edit_commit(#[\SensitiveParameter] array $prep, bool $dry, bool $gatewayHeld): array {
    $uuid = $prep['req']['uuid'];
    $result = wgct_action_commit(function () use ($prep, $dry, $gatewayHeld, $uuid): array {
        $plan = wgct_edit_plan_current($prep);
        $fail = fn (array $errors): array => ['save' => false, 'result' => wgct_result([
            'errors' => $errors, 'changes' => $plan['changes'], 'dry' => $dry, 'uuid' => $uuid,
        ])];
        if ($plan['errors'] !== []) {
            return $fail($plan['errors']);
        }
        if ($plan['mode'] === 'none') {
            return ['save' => false, 'result' => wgct_result(['ok' => true, 'dry' => $dry, 'uuid' => $uuid])];
        }
        if (!$dry && !$gatewayHeld && wgct_apply_mode_locks($plan['mode'])) {
            return $fail(['general' => 'the configuration or its pending apply changed while the edit was prepared, and it now needs a routing apply; nothing was written, try again']);
        }
        $errors = wgct_write_edit($plan, $prep['secret']);
        if ($errors !== []) {
            return $fail(['general' => implode('; ', $errors)]);
        }
        return ['save' => !$dry, 'result' => wgct_result([
            'ok' => true, 'saved' => !$dry, 'dry' => $dry, 'changes' => $plan['changes'], 'uuid' => $uuid,
            'gateways' => wgct_edit_replayed($plan), 'steps' => wgct_apply_mode_steps($plan['mode'], $uuid),
            'route_todos' => $plan['routes']['delete'] + $plan['kernel_routes'], 'apply_mode' => $plan['mode'],
        ])];
    }, 'edit ' . $uuid);
    if ($result['saved']) {
        $result = wgct_mark_after_save($result, fn () => wgct_mark_apply_pending($uuid, $result['apply_mode']));
    }
    return $result;
}

/**
 * The edit's apply mode on the current config and pending record, read without
 * any lock, to decide whether to take the gateway lock before wgct_edit_commit()
 * (the lock order). A refused plan reads as none; the locked re-plan then refuses
 * it again, or refuses a routing change it does not hold the lock for.
 *
 * @param array $prep wgct_edit_prepare() without errors
 * @return string none, filter, peer, routes or tunnel
 */
function wgct_edit_mode_unlocked(#[\SensitiveParameter] array $prep): string {
    $plan = wgct_edit_plan_current($prep);
    return $plan['errors'] === [] ? $plan['mode'] : 'none';
}

/**
 * Edit from the command line: preview, or the whole pipeline with the lock
 * its apply needs -- peer/routes/tunnel through wgct_routing_action() (gateway
 * lock, route todos, apply, replay, reconcile), filter/none through
 * wgct_filter_action() (config lock only).
 *
 * @param array $prep wgct_edit_prepare() without errors
 * @return array wgct_result()
 */
function wgct_edit_action(#[\SensitiveParameter] array $prep, bool $dry): array {
    if ($dry) {
        return wgct_edit_commit($prep, true, false);
    }
    if (wgct_apply_mode_locks(wgct_edit_mode_unlocked($prep))) {
        return wgct_routing_action(fn (): array => wgct_edit_commit($prep, false, true), false);
    }
    return wgct_filter_action(fn (): array => wgct_edit_commit($prep, false, false));
}

/**
 * Self-tests for the engine model's writers: the 3.0.0 -> 3.1.0 migration's planner (M3_1_0::plan(), loaded from
 * beside the Engine model, as core's migration runner finds it) and Remove's choice of hold rows, both pure, and the
 * managed rows' setter and reader on an unsaved model.
 *
 * @return int exit code, 0 when every case passed
 */
function wgct_engine_selftest(): int {
    require_once dirname((new \ReflectionClass(\OPNsense\WGClientTunnels\Engine::class))->getFileName()) . '/Migrations/M3_1_0.php';
    $t = ['fail' => 0, 'total' => 0];
    $plan = [\OPNsense\WGClientTunnels\Migrations\M3_1_0::class, 'plan'];
    $boot = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    $iA = '0000000a-0000-4000-8000-00000000000a';
    $iUpper = 'ABCDEF00-0000-4000-8000-0000000000AB';
    $iX = '0000000c-0000-4000-8000-00000000000c';
    $iD = '0000000d-0000-4000-8000-00000000000d';
    $gA = '1111111a-1111-4111-8111-11111111111a';
    $gX = '1111111c-1111-4111-8111-11111111111c';
    $gD = '1111111d-1111-4111-8111-11111111111d';
    $gWan = '1111111e-1111-4111-8111-11111111111e';
    $gGone = '1111111f-1111-4111-8111-11111111111f';
    $managed = [$iA, $iUpper, $iD];
    $gateways = [$gA => true, $gX => true, $gD => false, $gWan => true];
    $ipv4 = [
        $iA => ['gateway' => $gA, 'underlay' => 'WAN_B'],
        $iX => ['gateway' => $gX, 'underlay' => 'WAN_A'],
        $iD => ['gateway' => $gD, 'underlay' => 'WAN_A'],
    ];

    $p = $plan($managed, [$gA], $gateways, $ipv4, [], true, true, $boot);
    wgct_check($t, 'migrate: a held managed tunnel\'s IPv4 gateway with force_down=1 => one row, the live boot, its bound WAN',
        $p === ['rows' => [['gateway' => $gA, 'boot' => $boot, 'underlay' => 'WAN_B']], 'dropped' => [], 'manual' => []]);
    $p = $plan($managed, [$gD], $gateways, $ipv4, [], true, true, $boot);
    wgct_check($t, 'migrate: a managed tunnel\'s gateway that is not forced down => dropped, no row',
        $p === ['rows' => [], 'dropped' => [$gD], 'manual' => []]);
    $p = $plan($managed, [$gX, $gWan, $gGone], $gateways, $ipv4, [], true, true, $boot);
    wgct_check($t, 'migrate: a forced-down gateway of an unmanaged instance, a WAN gateway and a gateway that is gone => each dropped',
        $p === ['rows' => [], 'dropped' => [$gX, $gWan, $gGone], 'manual' => []]);
    $p = $plan($managed, [strtoupper($gA)], $gateways, $ipv4, [], true, true, $boot);
    wgct_check($t, 'migrate: a held uuid is matched as written (upper case is another uuid) => dropped',
        $p === ['rows' => [], 'dropped' => [strtoupper($gA)], 'manual' => []]);
    $p = $plan($managed, [$gA, $gA], $gateways, $ipv4, [], true, true, $boot);
    wgct_check($t, 'migrate: a uuid held twice => one row',
        $p['rows'] === [['gateway' => $gA, 'boot' => $boot, 'underlay' => 'WAN_B']] && $p['dropped'] === []);
    $badWan = [$iA => ['gateway' => $gA, 'underlay' => 'WAN B;']] + $ipv4;
    wgct_check($t, 'migrate: a bound WAN the engine mask refuses => the row carries no underlay',
        $plan($managed, [$gA], $gateways, $badWan, [], true, true, $boot)['rows'] === [['gateway' => $gA, 'boot' => $boot, 'underlay' => '']]);
    $p = $plan($managed, [$gA], $gateways, $ipv4, [], true, true, '');
    wgct_check($t, 'migrate: (m3) kern.boot_id unreadable => no row, the hold dropped, and nothing but rows and drops planned (force_down left as it is)',
        $p === ['rows' => [], 'dropped' => [$gA], 'manual' => []]);
    wgct_check($t, 'migrate: nothing held => no row, nothing dropped',
        $plan($managed, [], $gateways, $ipv4, [], true, true, $boot) === ['rows' => [], 'dropped' => [], 'manual' => []]);
    wgct_check($t, 'migrate: a gateway of a tunnel that left the managed list => dropped',
        $plan([$iUpper], [$gA], $gateways, $ipv4, [], true, true, $boot) === ['rows' => [], 'dropped' => [$gA], 'manual' => []]);

    /* (p6) the IPv6 gateways pass 2 governs: it rewrote their force_down every tick */
    $gA6 = '2222222a-2222-4222-8222-22222222222a';
    $gD6 = '2222222d-2222-4222-8222-22222222222d';
    $gateways6 = $gateways + [$gA6 => true, $gD6 => false];
    $ipv6 = [['gateway' => $gA6, 'underlay' => 'tun_a'], ['gateway' => $gD6, 'underlay' => 'tun_d']];
    $p = $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, true, true, $boot);
    wgct_check($t, 'migrate: (p6) a managed pair\'s forced IPv6 gateway => a row with the live boot, its IPv4 tunnel as underlay, after the held rows',
        $p === ['rows' => [['gateway' => $gA, 'boot' => $boot, 'underlay' => 'WAN_B'], ['gateway' => $gA6, 'boot' => $boot, 'underlay' => 'tun_a']],
            'dropped' => [], 'manual' => []]);
    wgct_check($t, 'migrate: (p6) a pair\'s IPv6 gateway that is not forced down => no row, not dropped',
        $plan($managed, [], $gateways6, $ipv4, [['gateway' => $gD6, 'underlay' => 'tun_d']], true, true, $boot) === ['rows' => [], 'dropped' => [], 'manual' => []]);
    wgct_check($t, 'migrate: (p6) a forced IPv6 pair gateway also named in held => one row, not dropped',
        $plan($managed, [$gA6], $gateways6, $ipv4, $ipv6, true, true, $boot)
            === ['rows' => [['gateway' => $gA6, 'boot' => $boot, 'underlay' => 'tun_a']], 'dropped' => [], 'manual' => []]);
    wgct_check($t, 'migrate: (p6) an IPv4 tunnel name the engine mask refuses => the IPv6 row carries no underlay',
        $plan($managed, [], $gateways6, $ipv4, [['gateway' => $gA6, 'underlay' => 'tun a;']], true, true, $boot)['rows']
            === [['gateway' => $gA6, 'boot' => $boot, 'underlay' => '']]);
    wgct_check($t, 'migrate: (p6) (m3) kern.boot_id unreadable => no IPv6 row either, the forced IPv6 gateway dropped (named) with the held one',
        $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, true, true, '') === ['rows' => [], 'dropped' => [$gA, $gA6], 'manual' => []]);

    /* a forced IPv6 pair gateway was the mirror's only while the 3.7_1 mirror ran: enabled and health_mirror on */
    $rowA = ['gateway' => $gA, 'boot' => $boot, 'underlay' => 'WAN_B'];
    wgct_check($t, 'migrate: enabled and health_mirror both on => the forced IPv6 pair gateway gets its row',
        $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, true, true, $boot)
            === ['rows' => [$rowA, ['gateway' => $gA6, 'boot' => $boot, 'underlay' => 'tun_a']], 'dropped' => [], 'manual' => []]);
    wgct_check($t, 'migrate: the health mirror off => no IPv6 row: the forced IPv6 gateway is left forced down as manual; the held IPv4 row stays',
        $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, true, false, $boot) === ['rows' => [$rowA], 'dropped' => [], 'manual' => [$gA6]]);
    wgct_check($t, 'migrate: the plugin disabled => no IPv6 row: the forced IPv6 gateway is left forced down as manual',
        $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, false, true, $boot) === ['rows' => [$rowA], 'dropped' => [], 'manual' => [$gA6]]);
    wgct_check($t, 'migrate: both off => manual too',
        $plan($managed, [], $gateways6, $ipv4, $ipv6, false, false, $boot) === ['rows' => [], 'dropped' => [], 'manual' => [$gA6]]);
    wgct_check($t, 'migrate: the mirror off and also named in held => manual once, not dropped, no row',
        $plan($managed, [$gA6], $gateways6, $ipv4, $ipv6, true, false, $boot) === ['rows' => [], 'dropped' => [], 'manual' => [$gA6]]);
    wgct_check($t, 'migrate: the mirror off, kern.boot_id unreadable => the IPv6 gateway manual, the held one dropped',
        $plan($managed, [$gA], $gateways6, $ipv4, $ipv6, true, false, '') === ['rows' => [], 'dropped' => [$gA], 'manual' => [$gA6]]);

    /* what the migration logs (M3_1_0::report()) */
    $report = [\OPNsense\WGClientTunnels\Migrations\M3_1_0::class, 'report'];
    $none = ['rows' => [], 'dropped' => [], 'manual' => []];
    $names = [$gA => 'tun_a', $gA6 => 'tun_a-ipv6', $gWan => 'WAN_A'];
    wgct_check($t, 'migrate: (ledger) the tunnels\' gateways unreadable => one warning naming the held gateways left as they are, no "not held" line',
        $report($none, [$gA, $gWan, $gA], $boot, 'snapshot failed', []) === [[LOG_WARNING, "[wgct-migrate] the tunnels' gateways cannot be read"
            . " (snapshot failed), so no hold is carried over; {$gA}, {$gWan} keep their force_down until it is cleared by hand"]]);
    wgct_check($t, 'migrate: (ledger) the tunnels\' gateways unreadable with nothing held => one warning, naming none',
        $report($none, [], $boot, 'snapshot failed', [])
            === [[LOG_WARNING, "[wgct-migrate] the tunnels' gateways cannot be read (snapshot failed), so no hold is carried over"]]);
    wgct_check($t, 'migrate: the mirror off => one line names the forced IPv6 gateways left forced down as manual',
        $report(['rows' => [$rowA], 'dropped' => [], 'manual' => [$gA6]], [$gA], $boot, null, $names) === [
            [LOG_NOTICE, "[wgct-migrate] tun_a-ipv6 ({$gA6}) left forced down as manual: the 3.7_1 health mirror was off"],
            [LOG_NOTICE, "[wgct-migrate] the hold of tun_a ({$gA}) is carried over, taken in boot {$boot}"],
        ]);
    wgct_check($t, 'migrate: a held gateway that is not the plugin\'s => one "not held by this plugin" line for it',
        $report(['rows' => [], 'dropped' => [$gWan], 'manual' => []], [$gWan], $boot, null, $names)
            === [[LOG_NOTICE, "[wgct-migrate] held gateway WAN_A ({$gWan}) is not held by this plugin; dropped, its force_down left as it is"]]);
    wgct_check($t, 'migrate: (m3) kern.boot_id unreadable => one warning naming what keeps its force_down',
        $report(['rows' => [], 'dropped' => [$gA], 'manual' => []], [$gA], '', null, $names) === [[LOG_WARNING,
            "[wgct-migrate] kern.boot_id cannot be read, so no hold is carried over; tun_a ({$gA}) keep their force_down until it is cleared by hand"]]);

    /* after its save the migration records the boot it stamped in boot.json, so a reboot before the first
     * mirror tick still knows the carried rows as its own */
    $recordBoot = [\OPNsense\WGClientTunnels\Migrations\M3_1_0::class, 'recordBoot'];
    $recorded = [];
    $recorder = function (string $bootId) use (&$recorded): bool {
        $recorded[] = $bootId;
        return true;
    };
    wgct_check($t, 'migrate: a readable boot id => recorded in boot.json once, nothing logged',
        $recordBoot($boot, $recorder) === null && $recorded === [$boot]);
    $recorded = [];
    wgct_check($t, 'migrate: kern.boot_id unreadable => nothing recorded, nothing logged',
        $recordBoot('', $recorder) === null && $recorded === []);
    wgct_check($t, 'migrate: boot.json that cannot be written => one warning naming the boot and what it costs',
        $recordBoot($boot, fn (string $bootId): bool => false) === "[wgct-migrate] boot {$boot} could not be recorded in boot.json;"
            . ' a reboot before the first health mirror tick makes the carried holds foreign');

    $rows = [
        'r1' => ['gateway' => $gA, 'boot' => $boot, 'underlay' => 'WAN_B', 'taken_at' => 1760000000],
        'r2' => ['gateway' => $gX, 'boot' => $boot, 'underlay' => 'WAN_A', 'taken_at' => 1760000000],
        'r3' => ['gateway' => $gA, 'boot' => 'ffff', 'underlay' => 'WAN_B', 'taken_at' => 1760000000],
    ];
    wgct_check($t, 'remove: every hold row of the removed gateways goes, duplicates included, and no other row',
        wgct_hold_items_of($rows, [$gA, $gD]) === ['r1', 'r3'] && wgct_hold_items_of($rows, []) === []);

    /* an unsaved model, set twice: the second set replaces the first rows rather than adding to them */
    wgct_check($t, 'engine: setManaged keeps the order and managedList reads it back',
        (function () use ($iA, $iUpper, $iD): bool {
            try {
                $engine = new \OPNsense\WGClientTunnels\Engine();
                $engine->setManaged([$iD, $iA]);
                $engine->setManaged([$iA, $iUpper, $iD]);
                return $engine->managedList() === [$iA, $iUpper, $iD];
            } catch (\Throwable $e) {
                printf("       threw %s: %s\n", get_class($e), $e->getMessage());
                return false;
            }
        })());

    /* a row whose instance or gateway stays keeps its item uuid, so Config History shows only the rows that changed */
    $onModel = function (callable $case): bool {
        try {
            return $case(new \OPNsense\WGClientTunnels\Engine());
        } catch (\Throwable $e) {
            printf("       threw %s: %s\n", get_class($e), $e->getMessage());
            return false;
        }
    };
    $tunnelItems = function (\OPNsense\WGClientTunnels\Engine $engine): array {
        $items = [];
        foreach ($engine->tunnels->iterateItems() as $item => $node) {
            $items[] = [(string)$item, $node->instance->getValue()];
        }
        return $items;
    };
    wgct_check($t, 'engine: setManaged with one tunnel added keeps the other rows\' uuids and order',
        $onModel(function ($engine) use ($tunnelItems, $iA, $iUpper, $iD): bool {
            $engine->setManaged([$iA, $iUpper]);
            [$a, $u] = $tunnelItems($engine);
            $engine->setManaged([$iA, $iUpper, $iD]);
            $after = $tunnelItems($engine);
            return count($after) === 3 && $after[0] === $a && $after[1] === $u && $after[2][1] === $iD
                && !in_array($after[2][0], [$a[0], $u[0]], true);
        }));
    wgct_check($t, 'engine: setManaged with one tunnel removed keeps the rest\'s uuids and order',
        $onModel(function ($engine) use ($tunnelItems, $iA, $iUpper, $iD): bool {
            $engine->setManaged([$iA, $iUpper, $iD]);
            [$a, , $d] = $tunnelItems($engine);
            $engine->setManaged([$iA, $iD]);
            return $tunnelItems($engine) === [$a, $d];
        }));
    wgct_check($t, 'engine: setManaged in another order keeps each row\'s uuid, in the new order',
        $onModel(function ($engine) use ($tunnelItems, $iA, $iUpper, $iD): bool {
            $engine->setManaged([$iA, $iUpper, $iD]);
            [$a, $u, $d] = $tunnelItems($engine);
            $engine->setManaged([$iD, $iA, $iUpper]);
            return $tunnelItems($engine) === [$d, $a, $u];
        }));
    /* the rule choices ride on the rows: setManaged leaves a kept row's as set and gives a new row the default */
    $default = wgct_rule_default();
    $logPins = wgct_rule_with($default, 'wan_pins', 'log');
    $offInner = wgct_rule_with($default, 'inner_source', 'off');
    wgct_check($t, 'engine: setManaged adding, removing and reordering leaves a kept row\'s choice as set, a new row\'s the default',
        $onModel(function ($engine) use ($iA, $iUpper, $iD, $default, $logPins, $offInner): bool {
            $engine->setManaged([$iA, $iUpper]);
            $engine->setRuleChoice($iA, $logPins);
            $engine->setRuleChoice($iUpper, $offInner);
            $engine->setManaged([$iA, $iUpper, $iD]);
            $added = $engine->ruleChoices() === [$iA => $logPins, $iUpper => $offInner, $iD => $default];
            $engine->setManaged([$iA, $iUpper]);
            $removed = $engine->ruleChoices() === [$iA => $logPins, $iUpper => $offInner];
            $engine->setManaged([$iUpper, $iA]);
            return $added && $removed && $engine->ruleChoices() === [$iUpper => $offInner, $iA => $logPins];
        }));
    wgct_check($t, 'engine: wgct_engine_add() adds the instance with its choice on the new row and leaves the others\' alone',
        $onModel(function ($engine) use ($iA, $iUpper, $iD, $iX, $default, $logPins, $offInner): bool {
            $engine->setManaged([$iA, $iUpper]);
            $engine->setRuleChoice($iA, $logPins);
            $before = [$iA => $logPins, $iUpper => $default];
            wgct_engine_add($engine, $iD, $offInner);
            $added = $engine->ruleChoices() === $before + [$iD => $offInner] && $engine->managedList() === [$iA, $iUpper, $iD];
            wgct_engine_add($engine, $iX, $default);
            return $added && $engine->ruleChoices() === $before + [$iD => $offInner, $iX => $default];
        }));
    wgct_check($t, 'engine: setRuleChoice for an unmanaged instance throws and changes nothing',
        $onModel(function ($engine) use ($iA, $iX, $default, $logPins): bool {
            $engine->setManaged([$iA]);
            try {
                $engine->setRuleChoice($iX, $logPins);
                return false;
            } catch (\InvalidArgumentException $e) {
                return $engine->ruleChoices() === [$iA => $default];
            }
        }));

    /* nodes stored by an older version: rows with only their instance, a settings node without the new fields */
    wgct_check($t, 'engine: a 1.1.0 engine node whose rows hold only their instance reads the default choice for each row',
        wgct_selftest_config('<WGClientTunnelsEngine version="1.1.0">'
            . "<tunnels uuid=\"00000e01-0000-4000-8000-000000000e01\"><instance>{$iA}</instance></tunnels>"
            . "<tunnels uuid=\"00000e02-0000-4000-8000-000000000e02\"><instance>{$iD}</instance></tunnels>"
            . '</WGClientTunnelsEngine>', function (\SimpleXMLElement $root) use ($iA, $iD, $default): bool {
                $engine = new \OPNsense\WGClientTunnels\Engine();
                return $engine->managedList() === [$iA, $iD] && $engine->ruleChoices() === [$iA => $default, $iD => $default]
                    && !wgct_engine_pending($root);
            }));
    wgct_check($t, 'engine: a 3.1.0 settings node without the new fields reads wan_pins_enabled and inner_source_enabled as 1',
        wgct_selftest_config('<WGClientTunnels version="3.1.0"><enabled>1</enabled><wan_pins>1</wan_pins></WGClientTunnels>',
            function (\SimpleXMLElement $root): bool {
                $mdl = new \OPNsense\WGClientTunnels\WGClientTunnels();
                return $mdl->wan_pins_enabled->isEqual('1') && $mdl->inner_source_enabled->isEqual('1')
                    && !wgct_settings_pending($root);
            }));
    $hold = fn (string $gateway, string $hex): array => ['gateway' => $gateway, 'boot' => $hex, 'underlay' => 'WAN_B', 'taken_at' => 1760000000];
    wgct_check($t, 'engine: setHolds with one hold added keeps the other rows\' uuids and order, a re-stamped hold its own',
        $onModel(function ($engine) use ($hold, $gA, $gD, $gX, $boot): bool {
            $engine->setHolds([$hold($gA, $boot), $hold($gD, 'ffff')]);
            $before = array_keys($engine->holdRows());
            $engine->setHolds([$hold($gA, $boot), $hold($gD, $boot), $hold($gX, $boot)]);
            $after = $engine->holdRows();
            $items = array_keys($after);
            return count($items) === 3 && $items[0] === $before[0] && $items[1] === $before[1]
                && !in_array($items[2], $before, true)
                && array_values($after) === [$hold($gA, $boot), $hold($gD, $boot), $hold($gX, $boot)];
        }));
    wgct_check($t, 'engine: setHolds with one hold removed keeps the rest\'s uuids and order',
        $onModel(function ($engine) use ($hold, $gA, $gD, $gX, $boot): bool {
            $engine->setHolds([$hold($gA, $boot), $hold($gD, $boot), $hold($gX, $boot)]);
            $before = $engine->holdRows();
            $engine->setHolds([$hold($gA, $boot), $hold($gX, $boot)]);
            $items = array_keys($before);
            return $engine->holdRows() === [$items[0] => $before[$items[0]], $items[2] => $before[$items[2]]];
        }));
    wgct_check($t, 'engine: setHolds in another order keeps each row\'s uuid, in the new order',
        $onModel(function ($engine) use ($hold, $gA, $gD, $gX, $boot): bool {
            $engine->setHolds([$hold($gA, $boot), $hold($gD, $boot), $hold($gX, $boot)]);
            $before = $engine->holdRows();
            $items = array_keys($before);
            $engine->setHolds([$hold($gX, $boot), $hold($gA, $boot), $hold($gD, $boot)]);
            return $engine->holdRows() === [$items[2] => $before[$items[2]], $items[0] => $before[$items[0]],
                $items[1] => $before[$items[1]]];
        }));
    /* a config write needs ModelRelationField's caches cleared: without them it refuses before it changes anything */
    $bareRelation = get_class(new class {
    });
    $mutated = false;
    $refused = wgct_action_commit(function () use (&$mutated): array {
        $mutated = true;
        return ['save' => false, 'result' => wgct_result(['ok' => true])];
    }, 'selftest', $bareRelation);
    wgct_check($t, 'writer: an action refuses, naming the drift, when core\'s relation class lacks the caches it clears',
        !$mutated && $refused['ok'] === false && str_contains(implode(' ', $refused['errors']), "relation_cache: {$bareRelation} no longer has the statics"));
    return wgct_tally_report('engine', $t);
}
