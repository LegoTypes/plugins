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
 * The firewall rules for IPv6. Pure but for wf6_wanted(), wf6_log_error() and wf6_render_firewall().
 *
 * Each selected IPv6 gateway's interface has rules of its own, registered at every filter reload and never stored in
 * the configuration. Their destination is a table, which is empty except while IPv6 is out, so a rule is always loaded
 * and does nothing until the evaluation fills its table. There is one table per interface and kind:
 *
 *   log    logs what would be refused, and refuses nothing
 *   block  refuses outgoing IPv6
 *   reset  resets TCP connections that pf no longer knows, so one that was quiet while IPv6 was refused does not hang
 *
 * The firewall's own traffic is left alone: each rule has (self) as its negated source. The tables are registered by
 * name only, without persist and without a file, so a table goes with its rule and the ruleset never depends on a file
 * of the plugin's.
 *
 * Core calls the hook for a real reload and also to list the rules for display, so the hook only registers. Core's own
 * process loads this file, so it needs nothing of core's until wf6_wanted() runs.
 */

require_once __DIR__ . '/constants.php';
require_once __DIR__ . '/parsers.php';
require_once __DIR__ . '/log.php';

/**
 * What the two boxes make of the rules: none without Create, else rules that refuse or rules that only log.
 *
 * @return 'off'|'log'|'block'
 */
function wf6_mode(bool $create, bool $enabled): string
{
    if (!$create) {
        return WF6_OFF;
    }
    return $enabled ? WF6_BLOCK : WF6_LOG;
}

/**
 * The kinds of rule a mode has, in the order pf gets them.
 *
 * @return list<string>
 */
function wf6_kinds(string $mode): array
{
    return match ($mode) {
        WF6_LOG => ['log'],
        WF6_BLOCK => ['block', 'reset'],
        default => [],
    };
}

/** The name of the table that a kind of rule on an interface (its key, such as wan or opt1) has as its destination. */
function wf6_table(string $kind, string $interface): string
{
    return WF6_TABLE_PREFIX . $kind . '_' . $interface;
}

/** Whether pf takes the table names of every kind for this interface key. */
function wf6_tables_fit(string $interface): bool
{
    foreach (array_merge(wf6_kinds(WF6_LOG), wf6_kinds(WF6_BLOCK)) as $kind) {
        if (strlen(wf6_table($kind, $interface)) > WF6_TABLE_NAME_MAX) {
            return false;
        }
    }
    return true;
}

/** The pf label of a kind of rule on an interface: 32 hex digits, the same in every ruleset. The rule is found by it. */
function wf6_label(string $kind, string $interface): string
{
    return md5('wf6-' . $kind . '-' . $interface);
}

/**
 * One gateway per interface, as one set of rules covers an interface: the first in the given order that is not disabled
 * and has a device, else the first. Both lists are in the given order, and the rows keep their other keys.
 *
 * @template T of array{name: string, interface: string, if: string, disabled: bool}
 * @param list<T> $rows
 * @return array{use: list<T>, duplicates: list<string>} duplicates: the names of the others
 */
function wf6_per_interface(array $rows): array
{
    $picked = []; /* interface key => index in $rows */
    $works = [];  /* interface key => whether the picked one is enabled and has a device */
    foreach ($rows as $i => $row) {
        $interface = $row['interface'];
        $ok = !$row['disabled'] && $row['if'] !== '';
        if (!isset($picked[$interface]) || ($ok && !$works[$interface])) {
            $picked[$interface] = $i;
            $works[$interface] = $ok;
        }
    }
    $use = [];
    $duplicates = [];
    foreach ($rows as $i => $row) {
        if ($picked[$row['interface']] === $i) {
            $use[] = $row;
        } else {
            $duplicates[] = $row['name'];
        }
    }
    return ['use' => $use, 'duplicates' => $duplicates];
}

/**
 * Why a gateway can have no rule, or null when it can:
 * - disabled: the gateway is disabled;
 * - interface: its interface has no device, or is not enabled, as core's filter then drops the rule;
 * - name: its name or interface key is no plain token, as both go into the ruleset, or its table names would be too long,
 *   as pf then refuses the whole ruleset.
 *
 * @param array{name: string, interface: string, if: string, disabled: bool, interface_on: bool} $row
 * @return 'disabled'|'interface'|'name'|null
 */
function wf6_no_rule(array $row): ?string
{
    return match (true) {
        $row['disabled'] => 'disabled',
        $row['if'] === '' || !$row['interface_on'] => 'interface',
        !wf_name_ok($row['name']) || preg_match('/^[a-z][a-z0-9_]*\z/', $row['interface']) !== 1
            || !wf6_tables_fit($row['interface']) => 'name',
        default => null,
    };
}

/**
 * The selected gateways that get rules: those that wf6_per_interface() uses, without the ones that cannot have any
 * (wf6_no_rule()). The hook and the evaluation both ask this function, so they always want the same rules.
 *
 * @param list<array{name: string, interface: string, if: string, disabled: bool, interface_on: bool}> $rows in the
 *     selection's order
 * @return list<array{name: string, interface: string}>
 */
function wf6_rule_gateways(array $rows): array
{
    $gateways = [];
    foreach (wf6_per_interface($rows)['use'] as $row) {
        if (wf6_no_rule($row) === null) {
            $gateways[] = ['name' => $row['name'], 'interface' => $row['interface']];
        }
    }
    return $gateways;
}

/**
 * The keys of the interfaces that are enabled, as core's filter reads them: the setting counts when it is there at all.
 *
 * @param \SimpleXMLElement $interfaces the configuration's interfaces
 * @return list<string>
 */
function wf6_interfaces_on(\SimpleXMLElement $interfaces): array
{
    $on = [];
    foreach ($interfaces->children() as $key => $interface) {
        if (isset($interface->enable)) {
            $on[] = (string)$key;
        }
    }
    return $on;
}

/**
 * The selected gateways as rows for wf6_rule_gateways(), in the selection's order. A UUID that no record has is left
 * out, and so is the record of an IPv4 gateway. A gateway that is not saved has no UUID, so it is never selected.
 *
 * @param list<string> $uuids the selection
 * @param array<array-key, array<string, mixed>> $records core's gatewaysIndexedByName(true)
 * @param list<string> $on wf6_interfaces_on()
 * @return list<array{name: string, interface: string, if: string, disabled: bool, interface_on: bool}>
 */
function wf6_rows(array $uuids, array $records, array $on): array
{
    $byUuid = [];
    foreach ($records as $name => $g) {
        $uuid = (string)($g['uuid'] ?? '');
        if ($uuid !== '' && ($g['ipprotocol'] ?? '') === 'inet6') {
            $byUuid[$uuid] = ['name' => (string)$name, 'interface' => (string)($g['interface'] ?? ''),
                              'if' => (string)($g['if'] ?? ''), 'disabled' => !empty($g['disabled']),
                              'interface_on' => in_array((string)($g['interface'] ?? ''), $on, true)];
        }
    }
    $rows = [];
    foreach ($uuids as $uuid) {
        if (isset($byUuid[$uuid])) {
            $rows[] = $byUuid[$uuid];
        }
    }
    return $rows;
}

/**
 * The rules of a mode as core's registerFilterRule() takes them, in the gateways' order, each with its kinds in
 * wf6_kinds()' order. quick is always set, as core makes a rule without the key quick.
 *
 * @param list<array{name: string, interface: string}> $gateways
 * @return list<array<string, string|bool>>
 */
function wf6_rule_confs(string $mode, array $gateways): array
{
    $confs = [];
    foreach ($gateways as $gateway) {
        foreach (wf6_kinds($mode) as $kind) {
            $confs[] = [
                'interface' => $gateway['interface'], 'direction' => 'out', 'ipprotocol' => 'inet6', 'from' => '(self)',
                'from_not' => true, 'disablereplyto' => true, 'to' => '<' . wf6_table($kind, $gateway['interface']) . '>',
                'label' => wf6_label($kind, $gateway['interface']),
            ] + wf6_kind_conf($kind, $gateway['name']);
        }
    }
    return $confs;
}

/**
 * What a kind's rule has beside the keys that all of them have. The reset rule matches a TCP packet with ACK set that
 * belongs to no connection pf knows. The first packet of a new connection has no ACK, so the rule never meets one.
 *
 * @param 'log'|'block'|'reset' $kind
 * @return array<string, string|bool>
 */
function wf6_kind_conf(string $kind, string $name): array
{
    return match ($kind) {
        'log' => ['type' => 'match', 'quick' => false, 'log' => true,
                  'descr' => sprintf('WAN Failover: IPv6 while %s is lossy, log only, blocks nothing', $name)],
        'block' => ['type' => 'reject', 'quick' => true, 'log' => true,
                    'descr' => sprintf('WAN Failover: refuse IPv6 while %s is lossy', $name)],
        'reset' => ['type' => 'reject', 'quick' => true, 'protocol' => 'tcp', 'flags' => 'A/A',
                    'descr' => sprintf('WAN Failover: reset IPv6 connections that %s refused while they were quiet', $name)],
    };
}

/**
 * The rules that the saved settings want. The gateway records are read only when the settings want a rule at all.
 *
 * @return array{enabled: bool, mode: string, gateways: list<array{name: string, interface: string}>}
 */
function wf6_wanted(): array
{
    $mdl = new \OPNsense\WanFailover\WanFailover();
    $enabled = $mdl->enabled->isEqual('1');
    $mode = wf6_mode($mdl->ipv6_create->isEqual('1'), $mdl->ipv6_enabled->isEqual('1'));
    $selected = $mdl->ipv6_gateways->getValue();
    if (!$enabled || $mode === WF6_OFF || $selected === '') {
        return ['enabled' => $enabled, 'mode' => $mode, 'gateways' => []];
    }
    $records = (new \OPNsense\Routing\Gateways())->gatewaysIndexedByName(true);
    $on = wf6_interfaces_on(\OPNsense\Core\Config::getInstance()->object()->interfaces);
    return ['enabled' => true, 'mode' => $mode,
            'gateways' => wf6_rule_gateways(wf6_rows(explode(',', $selected), $records, $on))];
}

/**
 * One error line in the plugin's log from inside core's process, through logger(1): an openlog() there would replace
 * core's own syslog name.
 */
function wf6_log_error(string $msg): void
{
    exec('/usr/bin/logger -t wanfailover -p local4.err -- ' . escapeshellarg($msg) . ' > /dev/null 2>&1');
}

/**
 * The body of the plugin's firewall hook. Never throws: settings or gateways that cannot be read register no rule, and a
 * table or rule that cannot be registered costs only that rule. Each problem is one error line. Without a rule nothing
 * is refused, which is the safe side: the rules improve a bad link and protect nothing.
 *
 * @param ?callable(): array{enabled: bool, mode: string, gateways: list<array{name: string, interface: string}>} $wanted
 *     default wf6_wanted()
 * @param ?callable(string): void $log default wf6_log_error()
 */
function wf6_render_firewall(\OPNsense\Firewall\Plugin $fw, ?callable $wanted = null, ?callable $log = null): void
{
    $wanted ??= 'wf6_wanted';
    $log ??= 'wf6_log_error';
    try {
        $w = $wanted();
        foreach ($w['enabled'] ? wf6_rule_confs($w['mode'], $w['gateways']) : [] as $conf) {
            try {
                $fw->registerTable(trim((string)$conf['to'], '<>'));
                $fw->registerFilterRule(WF6_RULE_PRIORITY, $conf);
            } catch (\Throwable $e) {
                $log(wf_log_text('IPv6 rule "' . $conf['descr'] . '" not written: ' . $e->getMessage()));
            }
        }
    } catch (\Throwable $e) {
        $log(wf_log_text('IPv6 rules not written: ' . $e->getMessage()));
    }
}
