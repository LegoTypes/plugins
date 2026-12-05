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
 */

namespace OPNsense\WanFailover;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Routing\Gateways;

/* in a scope of its own, so loading the model leaves no variable in the scope that loads it */
(static function (): void {
    foreach (['wf_unjudgeable' => 'judge.php', 'wf6_tables_fit' => 'ipv6rules.php'] as $function => $file) {
        $lib = dirname(__DIR__, 5) . '/scripts/OPNsense/WanFailover/lib/' . $file;
        if (!function_exists($function)) {
            if (!is_readable($lib)) {
                throw new \RuntimeException('plugin library missing: ' . $lib);
            }
            require_once $lib;
        }
    }
})();

class WanFailover extends BaseModel
{
    /**
     * A Save that adds a gateway that is no internet connection (wf_not_internet()), or that the engine can never judge
     * (wf_unjudgeable()), to the selection is refused, naming it.
     * Only the gateways it adds are judged, so a selection saved before stays as it is on any Save, in any order. The
     * IPv6 gateways are judged the same way. A Save that adds one is also refused when the new selection has one that
     * cannot have rules of its own (ipv6Problems()).
     *
     * @param bool $validateFullModel
     * @return \OPNsense\Base\Messages\MessageCollection|\Phalcon\Messages\Messages
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $added = self::addedWans($this->wans->getInitialValue(), $this->wans->getValue());
        $added6 = self::addedWans($this->ipv6_gateways->getInitialValue(), $this->ipv6_gateways->getValue());
        if ($added === [] && $added6 === []) {
            return $messages;
        }
        $gateways = self::savedGateways();
        foreach (self::wanProblems($added, $gateways) as $text) {
            $messages->appendMessage(new Message($text, $this->wans->__reference));
        }
        if ($added6 !== []) {
            $selected = self::addedWans('', $this->ipv6_gateways->getValue());
            foreach (array_merge(self::wanProblems($added6, $gateways), self::ipv6Problems($selected, $gateways)) as $text) {
                $messages->appendMessage(new Message($text, $this->ipv6_gateways->__reference));
            }
        }
        return $messages;
    }

    /**
     * The saved gateways of both families, by UUID. A gateway whose interface has no device has an empty one.
     *
     * @return array<string, array{name: string, interface: string, device: string, monitor_disable: bool, disabled: bool}>
     */
    public static function savedGateways(): array
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        $gateways = [];
        foreach ((new Gateways())->gateway_item->iterateItems() as $uuid => $gw) {
            $interface = $gw->interface->getValue();
            $gateways[(string)$uuid] = [
                'name' => $gw->name->getValue(),
                'interface' => $interface,
                'device' => $interface === '' ? '' : (string)($interfaces->{$interface}->if ?? ''),
                'monitor_disable' => $gw->monitor_disable->isEqual('1'),
                'disabled' => $gw->disabled->isEqual('1'),
            ];
        }
        return $gateways;
    }

    /**
     * The gateways of the comma list $current that $initial does not hold, in $current's order, empty items and repeats
     * dropped: a set difference, so a reordered selection adds nothing.
     *
     * @return list<string>
     */
    public static function addedWans(string $initial, string $current): array
    {
        $saved = explode(',', $initial);
        $added = [];
        foreach (explode(',', $current) as $uuid) {
            if ($uuid !== '' && !in_array($uuid, $saved, true) && !in_array($uuid, $added, true)) {
                $added[] = $uuid;
            }
        }
        return $added;
    }

    /**
     * One message per gateway of $selected that is no internet connection or that the engine can never judge, in
     * $selected's order. A UUID that is not in $gateways gets none: the relation field's own validation refuses it.
     *
     * @param list<string> $selected gateway UUIDs
     * @param array<string, array{name: string, device: string, monitor_disable: bool, disabled: bool}> $gateways by UUID
     * @return list<string>
     */
    public static function wanProblems(array $selected, array $gateways): array
    {
        $messages = [];
        foreach ($selected as $uuid) {
            $gw = $gateways[$uuid] ?? null;
            if ($gw === null) {
                continue;
            }
            $text = match (wf_not_internet($gw['device']) ?? wf_unjudgeable($gw)) {
                'vpn' => gettext('%s is a VPN tunnel. Select only the gateways of your internet connections.'),
                'loopback' => gettext('%s is on a loopback interface. Select only the gateways of your internet connections.'),
                'disabled' => gettext('%s is disabled, so the plugin can never judge it. Enable it under System: Gateways: Configuration, or deselect it.'),
                'monitor_disable' => gettext('%s has gateway monitoring disabled, so the plugin can never judge it. Enable monitoring under System: Gateways: Configuration, or deselect it.'),
                null => null,
            };
            if ($text !== null) {
                $messages[] = sprintf($text, $gw['name']);
            }
        }
        return $messages;
    }

    /**
     * What keeps the gateways of an IPv6 selection from having rules of their own, in $selected's order: a second one on
     * an interface, as one set of rules covers the interface, and an interface key that gives a table name pf refuses.
     * A UUID that is not in $gateways gets no message: the relation field's own validation refuses it.
     *
     * @param list<string> $selected gateway UUIDs, the whole selection, each once
     * @param array<string, array{name: string, interface: string}> $gateways by UUID
     * @return list<string>
     */
    public static function ipv6Problems(array $selected, array $gateways): array
    {
        $messages = [];
        $first = [];
        foreach ($selected as $uuid) {
            $gw = $gateways[$uuid] ?? null;
            if ($gw === null) {
                continue;
            }
            if (isset($first[$gw['interface']])) {
                $messages[] = sprintf(gettext('%s and %s are on the same interface. Select one of them.'),
                    $first[$gw['interface']], $gw['name']);
            } else {
                $first[$gw['interface']] = $gw['name'];
            }
            if (!wf6_tables_fit($gw['interface'])) {
                $messages[] = sprintf(gettext('The interface of %s has a name that is too long for a pf table.'), $gw['name']);
            }
        }
        return $messages;
    }
}
