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
 * The mode of the plugin's firewall rules, from the two settings Create and Enabled. Pure.
 *
 * UU_RULES_BLOCK: the passes and the blocks. UU_RULES_LOG: the passes, and log-only rules in the blocks' place.
 * UU_RULES_OFF: none of the plugin's rules. The state records the mode last applied (rules_mode, state.php).
 */

require_once __DIR__ . '/constants.php';

/**
 * The mode the settings give. With Create off, Enabled has no say.
 *
 * @return string a UU_RULES_* mode
 */
function uu_rules_mode(bool $create, bool $enabled): string
{
    if (!$create) {
        return UU_RULES_OFF;
    }
    return $enabled ? UU_RULES_BLOCK : UU_RULES_LOG;
}

/**
 * The mode the two fields give as they are stored. Each is on unless it is stored as 0, so an empty or damaged value
 * blocks, as a missing one does.
 *
 * @param string $create the field rules_create
 * @param string $enabled the field rules_enabled
 * @return string a UU_RULES_* mode
 */
function uu_rules_mode_stored(string $create, string $enabled): string
{
    return uu_rules_mode($create !== '0', $enabled !== '0');
}

/**
 * The mode when the settings cannot be read: the recorded one, and block when there is none.
 *
 * @param ?string $recorded the state's rules_mode
 * @return string a UU_RULES_* mode
 */
function uu_rules_mode_fallback(?string $recorded): string
{
    return $recorded ?? UU_RULES_BLOCK;
}

/**
 * Whether a change to block is in its grace: the recorded mode is log or off, and the settings were saved less than
 * UU_RULES_GRACE_SECONDS ago. The filter reload that loads the blocks may still be running then. No recorded mode, no
 * time of the save and a save in the future give no grace.
 *
 * @param ?string $recorded the state's rules_mode
 * @param string $mode the settings' mode
 * @param ?int $savedAt when the settings were last saved, wall clock
 */
function uu_rules_grace(?string $recorded, string $mode, ?int $savedAt, int $wall): bool
{
    return $mode === UU_RULES_BLOCK && in_array($recorded, [UU_RULES_LOG, UU_RULES_OFF], true)
        && $savedAt !== null && $savedAt <= $wall && $wall - $savedAt < UU_RULES_GRACE_SECONDS;
}

/**
 * The mode the state records: the one before while the grace holds and the new rules are not loaded, so the next
 * evaluation still sees the change; the settings' mode otherwise.
 *
 * @param ?string $recorded the state's rules_mode
 * @param string $mode the settings' mode
 * @param bool $grace uu_rules_grace()
 * @param bool $loaded whether pf holds what $mode asks for
 * @return string a UU_RULES_* mode
 */
function uu_rules_mode_recorded(?string $recorded, string $mode, bool $grace, bool $loaded): string
{
    return $grace && !$loaded && $recorded !== null ? $recorded : $mode;
}

/**
 * The log line of a mode change; null when the mode did not change, or when none was recorded (after a boot or an
 * upgrade nothing is known to have changed). After off there are no old rules to name.
 *
 * @param ?string $recorded the state's rules_mode before
 * @param string $next the mode now
 * @param bool $loaded whether pf holds what $next asks for
 */
function uu_rules_mode_line(?string $recorded, string $next, bool $loaded): ?string
{
    if ($recorded === null || $recorded === $next) {
        return null;
    }
    return 'firewall rules: ' . match ($next) {
        UU_RULES_LOG => $loaded ? 'log only now, they block nothing' : ($recorded === UU_RULES_OFF
            ? 'set to log only, not in pf yet'
            : 'set to log only, the old rules are in pf until the filter reloads'),
        UU_RULES_OFF => $loaded ? 'none written any more, they are left to you'
            : 'set to none, the old rules are in pf until the filter reloads',
        UU_RULES_BLOCK => $loaded ? 'blocking now' : 'set to block, not in pf yet',
    };
}

/**
 * What an evaluation records as the rules' mode, and the line it logs. A stop records the settings' mode, without the
 * grace and without a line. It leaves the tunnel, so it needs no grace. A requested stop never lists the ruleset, so it
 * cannot say what pf holds.
 *
 * @param ?string $recorded the state's rules_mode
 * @param string $mode the settings' mode
 * @param bool $grace uu_rules_grace()
 * @param bool $loaded whether pf holds what $mode asks for
 * @param bool $stops whether the run stops whatever else it reads (uu_plan_stop_reason())
 * @return array{mode: string, line: ?string} mode: a UU_RULES_* mode
 */
function uu_rules_mode_change(?string $recorded, string $mode, bool $grace, bool $loaded, bool $stops): array
{
    if ($stops) {
        return ['mode' => $mode, 'line' => null];
    }
    $next = uu_rules_mode_recorded($recorded, $mode, $grace, $loaded);
    return ['mode' => $next, 'line' => uu_rules_mode_line($recorded, $next, $loaded)];
}
