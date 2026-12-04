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
 * The mode of the plugin's firewall rules (lib/rulesmode.php): what the two settings give, the mode used when they
 * cannot be read, the grace of a change to block, what the state records, the line a change logs, and both as an
 * evaluation and a stop take them.
 */

require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/rulesmode.php';
require_once __DIR__ . '/scratch.php';

uu_register_suite('rulesmode', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    uu_check($t, 'constants: the modes are block, log and off, the grace is 60 s',
        uu_try_case(fn (): bool => UU_RULES_BLOCK === 'block' && UU_RULES_LOG === 'log' && UU_RULES_OFF === 'off'
            && UU_RULES_GRACE_SECONDS === 60));

    foreach ([[true, true, 'block'], [true, false, 'log'], [false, true, 'off'], [false, false, 'off']]
             as [$create, $enabled, $mode]) {
        uu_check($t, sprintf('mode: Create %s, Enabled %s is %s', $create ? 'on' : 'off', $enabled ? 'on' : 'off',
            $mode),
            uu_try_case(fn (): bool => uu_rules_mode($create, $enabled) === $mode));
    }

    foreach ([['1', '1', 'block'], ['1', '0', 'log'], ['0', '1', 'off'], ['0', '0', 'off'], ['', '', 'block'],
              ['x', 'x', 'block'], ['', '0', 'log'], ['0', 'x', 'off'], ['00', '0 ', 'block']]
             as [$create, $enabled, $mode]) {
        uu_check($t, sprintf('mode: Create stored as "%s", Enabled as "%s" is %s: only 0 is off', $create, $enabled,
            $mode),
            uu_try_case(fn (): bool => uu_rules_mode_stored($create, $enabled) === $mode));
    }

    foreach ([[null, 'block'], ['log', 'log'], ['off', 'off'], ['block', 'block']] as [$recorded, $mode]) {
        uu_check($t, sprintf('fallback: settings unreadable, recorded %s: %s', $recorded ?? 'none', $mode),
            uu_try_case(fn (): bool => uu_rules_mode_fallback($recorded) === $mode));
    }

    $graces = [
        'log to block, saved this second' => ['log', 'block', 1000, 1000, true],
        'off to block, saved 59 s ago' => ['off', 'block', 1000, 1059, true],
        'log to block, saved 60 s ago' => ['log', 'block', 1000, 1060, false],
        'log to block, saved in the future' => ['log', 'block', 1001, 1000, false],
        'log to block, the time of the save not known' => ['log', 'block', null, 1000, false],
        'no mode recorded, block' => [null, 'block', 1000, 1000, false],
        'block already recorded' => ['block', 'block', 1000, 1000, false],
        'block to log' => ['block', 'log', 1000, 1000, false],
        'block to off' => ['block', 'off', 1000, 1000, false],
        'off to log' => ['off', 'log', 1000, 1000, false],
        'log to off' => ['log', 'off', 1000, 1000, false],
    ];
    foreach ($graces as $what => [$recorded, $mode, $savedAt, $wall, $want]) {
        uu_check($t, sprintf('grace: %s: %s', $what, $want ? 'yes' : 'no'),
            uu_try_case(fn (): bool => uu_rules_grace($recorded, $mode, $savedAt, $wall) === $want));
    }

    $records = [
        'in the grace, not loaded: the mode before' => ['log', 'block', true, false, 'log'],
        'in the grace, loaded: the new mode' => ['log', 'block', true, true, 'block'],
        'past the grace, not loaded: the new mode' => ['log', 'block', false, false, 'block'],
        'to log, not loaded: the new mode' => ['block', 'log', false, false, 'log'],
        'none recorded: the mode' => [null, 'block', false, false, 'block'],
    ];
    foreach ($records as $what => [$recorded, $mode, $grace, $loaded, $want]) {
        uu_check($t, "recorded: $what",
            uu_try_case(fn (): bool => uu_rules_mode_recorded($recorded, $mode, $grace, $loaded) === $want));
    }

    uu_check($t, 'line: none when no mode was recorded, loaded or not',
        uu_try_case(function (): bool {
            $lines = [];
            foreach (['block', 'log', 'off'] as $next) {
                array_push($lines, uu_rules_mode_line(null, $next, true), uu_rules_mode_line(null, $next, false));
            }
            return $lines === array_fill(0, 6, null);
        }));
    uu_check($t, 'line: none when the mode is the recorded one, loaded or not',
        uu_try_case(function (): bool {
            $lines = [];
            foreach (['block', 'log', 'off'] as $next) {
                array_push($lines, uu_rules_mode_line($next, $next, true), uu_rules_mode_line($next, $next, false));
            }
            return $lines === array_fill(0, 6, null);
        }));
    $lines = [
        ['block', 'log', true, 'firewall rules: log only now, they block nothing'],
        ['off', 'log', true, 'firewall rules: log only now, they block nothing'],
        ['block', 'off', true, 'firewall rules: none written any more, they are left to you'],
        ['log', 'off', true, 'firewall rules: none written any more, they are left to you'],
        ['log', 'block', true, 'firewall rules: blocking now'],
        ['off', 'block', true, 'firewall rules: blocking now'],
        ['block', 'log', false, 'firewall rules: set to log only, the old rules are in pf until the filter reloads'],
        ['off', 'log', false, 'firewall rules: set to log only, not in pf yet'],
        ['block', 'off', false, 'firewall rules: set to none, the old rules are in pf until the filter reloads'],
        ['log', 'off', false, 'firewall rules: set to none, the old rules are in pf until the filter reloads'],
        ['log', 'block', false, 'firewall rules: set to block, not in pf yet'],
        ['off', 'block', false, 'firewall rules: set to block, not in pf yet'],
    ];
    foreach ($lines as [$recorded, $next, $loaded, $want]) {
        uu_check($t, sprintf('line: %s to %s, %s', $recorded, $next, $loaded ? 'in pf' : 'not in pf yet'),
            uu_try_case(fn (): bool => uu_rules_mode_line($recorded, $next, $loaded) === $want));
    }

    $changes = [
        'block to log, in pf' => ['block', 'log', false, true, false,
            ['mode' => 'log', 'line' => 'firewall rules: log only now, they block nothing']],
        'block to off, not in pf yet' => ['block', 'off', false, false, false, ['mode' => 'off',
            'line' => 'firewall rules: set to none, the old rules are in pf until the filter reloads']],
        'off to log, not in pf yet: off had no rules, so the line names no old ones' => ['off', 'log', false, false,
            false, ['mode' => 'log', 'line' => 'firewall rules: set to log only, not in pf yet']],
        'log to block in the grace, not in pf yet: the mode before, and no line' => ['log', 'block', true, false, false,
            ['mode' => 'log', 'line' => null]],
        'log to block in the grace, in pf' => ['log', 'block', true, true, false,
            ['mode' => 'block', 'line' => 'firewall rules: blocking now']],
        'log to block past the grace, not in pf yet' => ['log', 'block', false, false, false,
            ['mode' => 'block', 'line' => 'firewall rules: set to block, not in pf yet']],
        'no change' => ['block', 'block', false, false, false, ['mode' => 'block', 'line' => null]],
        'none recorded' => [null, 'log', false, true, false, ['mode' => 'log', 'line' => null]],
        'a stop in the grace: the settings\' mode, and no line' => ['log', 'block', true, false, true,
            ['mode' => 'block', 'line' => null]],
        'a stop after a change to log: the settings\' mode, and no line' => ['block', 'log', false, false, true,
            ['mode' => 'log', 'line' => null]],
    ];
    foreach ($changes as $what => [$recorded, $mode, $grace, $loaded, $stops, $want]) {
        uu_check($t, "change: $what",
            uu_try_case(fn (): bool => uu_rules_mode_change($recorded, $mode, $grace, $loaded, $stops) === $want));
    }
    uu_check($t, 'change: log to block over several evaluations: no line in the grace, one when the blocks are in pf '
        . 'or the grace is over, none after it',
        uu_try_case(function (): bool {
            foreach ([[true, 'firewall rules: blocking now'],
                      [false, 'firewall rules: set to block, not in pf yet']] as [$loads, $line]) {
                $recorded = 'log';
                $lines = [];
                foreach ([[5, false], [35, false], [65, $loads], [95, $loads]] as [$wall, $loaded]) {
                    $change = uu_rules_mode_change($recorded, 'block', uu_rules_grace($recorded, 'block', 0, $wall),
                        $loaded, false);
                    $recorded = $change['mode'];
                    $lines[] = $change['line'];
                }
                if ($lines !== [null, null, $line, null] || $recorded !== 'block') {
                    return false;
                }
            }
            return true;
        }));
    return uu_tally_report('rulesmode', $t);
});
