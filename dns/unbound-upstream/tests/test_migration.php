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
 *
 * The migration to settings 1.1.0 (Migrations/M1_1_0.php) on core's own model, as often as core runs it: core runs it
 * again at every boot and update for as long as it cannot save the result, and a Save on the page in between stores the
 * two fields under the old version. Its run() alone needs no validation, so this suite needs core's classes and no box;
 * core's whole run, with the save, is in test_model.php.
 */

require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
require_once __DIR__ . '/scratch.php';

/**
 * The plugin's section as stored under model version 1.0.0.
 *
 * @param string $fields the XML of the two fields, '' for a section of 1.8
 */
function uu_test_migration_section(string $enabled, string $dryRun, string $group, string $fields = ''): string
{
    return '<UnboundUpstream version="1.0.0" persisted_at="1792400000.00"><enabled>' . $enabled . '</enabled><dry_run>'
        . $dryRun . '</dry_run><gateway_group>' . $group . '</gateway_group><resolver>10.2.0.1</resolver><resolvers/>'
        . $fields . '<failback_delay>180</failback_delay><fallback>1</fallback><fail_closed/><fail_closed_networks/>'
        . '<notify>0</notify><notify_url/></UnboundUpstream>';
}

/**
 * The model after the migration's run() on $section, and the section a save of it would store: the version stays the
 * one that was read.
 *
 * @param ?string $section null for none
 * @param array<string, string> $saved settings changed on the model before it is stored
 * @return array{create: string, enabled: string, section: string}
 */
function uu_test_migration_run(?string $section, array $saved = []): array
{
    $got = null;
    $kept = uu_test_with_section($section, function () use (&$got, $saved): bool {
        $m = new \OPNsense\UnboundUpstream\UnboundUpstream();
        /* core's way to the class: its autoloader takes the _ of the name for a directory */
        require_once dirname((string)(new \ReflectionClass($m))->getFileName()) . '/Migrations/M1_1_0.php';
        (new \OPNsense\UnboundUpstream\Migrations\M1_1_0())->run($m);
        $got = ['create' => $m->rules_create->getValue(), 'enabled' => $m->rules_enabled->getValue()];
        $m->setNodes($saved);
        $got['section'] = (string)$m->toXML()->xpath('//OPNsense/UnboundUpstream')[0]->asXML();
        return true;
    });
    if (!$kept || $got === null) {
        throw new RuntimeException('the configuration was written');
    }
    return $got;
}

uu_register_suite('migration', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    /* the model of this checkout, as the model suite loads it after this one in the same process */
    require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
    require_once __DIR__ . '/../src/opnsense/mvc/app/models/OPNsense/UnboundUpstream/UnboundUpstream.php';
    $group = '11111111-2222-4333-8444-555555555555';
    $fields = fn (string $create, string $enabled): string
        => "<rules_create>$create</rules_create><rules_enabled>$enabled</rules_enabled>";

    /* each case: the section, then Create and Enabled after the first run and after each further one */
    $cases = [
        'no section at all (a new install): log only' => [null, '1', '0'],
        'never set up, no group and neither field: log only' => [uu_test_migration_section('0', '1', ''), '1', '0'],
        'set up and enabled: block' => [uu_test_migration_section('1', '0', $group), '1', '1'],
        'set up and disabled: block' => [uu_test_migration_section('0', '0', $group), '1', '1'],
        'set up and in dry run: block' => [uu_test_migration_section('1', '1', $group), '1', '1'],
        'no group, only Create stored: the missing Enabled is on, as the scripts read it'
            => [uu_test_migration_section('0', '1', '', '<rules_create>1</rules_create>'), '1', '1'],
        'no group, only Enabled stored: it stays, and the missing Create is on'
            => [uu_test_migration_section('0', '1', '', '<rules_enabled>1</rules_enabled>'), '1', '1'],
        'no group, both fields stored empty: on, as the scripts read them'
            => [uu_test_migration_section('0', '1', '', '<rules_create/><rules_enabled/>'), '1', '1'],
    ];
    foreach (['a group' => $group, 'no group' => ''] as $what => $uuid) {
        foreach ([['1', '1'], ['1', '0'], ['0', '1'], ['0', '0']] as [$create, $enabled]) {
            $cases["$what, Create stored as $create and Enabled as $enabled: both stay"]
                = [uu_test_migration_section('0', '1', $uuid, $fields($create, $enabled)), $create, $enabled];
        }
    }
    foreach ($cases as $what => [$section, $create, $enabled]) {
        uu_check($t, "migration 1.1.0, run three times: $what",
            uu_try_case(function () use ($section, $create, $enabled): bool {
                $got = [];
                for ($n = 0; $n < 3; $n++) {
                    $run = uu_test_migration_run($section);
                    $got[] = [$run['create'], $run['enabled']];
                    $section = $run['section'];
                }
                $ok = $got === array_fill(0, 3, [$create, $enabled]);
                if (!$ok) {
                    printf("  %s\n", json_encode($got));
                }
                return $ok;
            }));
    }

    uu_check($t, 'migration 1.1.0: set up, never saved by core, then the plugin turned off and the group cleared on '
        . 'the page: block stays',
        uu_try_case(function () use ($group): bool {
            $first = uu_test_migration_run(uu_test_migration_section('1', '0', $group),
                ['enabled' => '0', 'gateway_group' => '']);
            $again = uu_test_migration_run($first['section']);
            return str_contains($first['section'], 'version="1.0.0"')
                && str_contains($first['section'], '<gateway_group/>')
                && [$again['create'], $again['enabled']] === ['1', '1'];
        }));
    uu_check($t, 'migration 1.1.0: never set up, then set up on the page with the rules set to block and the group '
        . 'cleared again: block stays',
        uu_try_case(function () use ($group): bool {
            $first = uu_test_migration_run(null, ['gateway_group' => $group, 'rules_enabled' => '1']);
            $second = uu_test_migration_run($first['section'], ['gateway_group' => '']);
            $third = uu_test_migration_run($second['section']);
            return [$first['enabled'], $second['enabled'], $third['enabled']] === ['0', '1', '1'];
        }));

    return uu_tally_report('migration', $t);
});
