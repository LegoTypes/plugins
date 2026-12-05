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
 * The plugin's entry scripts as the box runs them, and the package scripts as the package ships them. Needs the test
 * VM: the suite runs there, where core's files exist (evaluate.php loads core's script/load_phalcon.php),
 * and runs the tree's own scripts with the VM's php. Changes nothing lasting.
 */

require_once __DIR__ . '/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/constants.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/WanFailover/lib/contract.php';

/**
 * One run of a command, stdout and stderr together.
 *
 * @param list<string> $argv
 * @return array{rc: int, out: string}
 */
function wf_t_run(array $argv): array
{
    $proc = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
    if ($proc === false) {
        return ['rc' => -1, 'out' => "cannot start {$argv[0]}"];
    }
    $out = (string)stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    return ['rc' => proc_close($proc), 'out' => $out];
}

/**
 * One run of a tree script under the VM's php.
 *
 * @param list<string> $args
 * @return array{rc: int, out: string}
 */
function wf_t_run_script(string $script, array $args): array
{
    return wf_t_run(array_merge(['/usr/local/bin/php', '-d', 'log_errors=0', $script], $args));
}

/**
 * What a path holds, to tell whether a run wrote it: null when absent.
 *
 * @return ?array{ino: int, size: int, mtime: int, sha256: string}
 */
function wf_t_file_id(string $path): ?array
{
    clearstatcache(true, $path);
    $st = @lstat($path);
    if ($st === false) {
        return null;
    }
    return ['ino' => $st['ino'], 'size' => $st['size'], 'mtime' => $st['mtime'],
            'sha256' => is_file($path) ? (string)hash_file('sha256', $path) : ''];
}

wf_register_suite('wiring', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $evaluate = dirname(__DIR__) . '/src/opnsense/scripts/OPNsense/WanFailover/evaluate.php';

    /* 1.3_1 wrote the snapshot to this fixed /tmp name when no path was given */
    $old = '/tmp/wanfailover.snapshot.json';
    $before = wf_t_file_id($old);
    $r = wf_t_run_script($evaluate, ['--snapshot']);
    $after = wf_t_file_id($old);
    $ok = $r['rc'] === 1 && str_contains($r['out'], 'usage: evaluate.php --snapshot FILE') && $after === $before;
    wf_check($t, "(w1) evaluate.php --snapshot without a path exits 1, prints its usage and writes no {$old}", $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n    %s before: %s, after: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']),
            $old, json_encode($before), json_encode($after));
    }
    /* the plugin's name mask is core's own, so a name core accepts is never refused here (the D flag aside) */
    $xml = @simplexml_load_file('/usr/local/opnsense/mvc/app/models/OPNsense/Routing/Gateways.xml');
    $core = $xml === false ? '' : (string)($xml->items->gateway_item->name->Mask ?? '');
    $ours = substr(WF_GATEWAY_NAME_MASK, 0, -1);
    $ok = $core !== '' && $core === $ours;
    wf_check($t, "(w2) WF_GATEWAY_NAME_MASK equals the Mask of the name field in core's Gateways.xml", $ok);
    if (!$ok) {
        printf("    core: %s\n    ours: %s\n", $core === '' ? '(not read)' : $core, WF_GATEWAY_NAME_MASK);
    }
    /* the installed action, as a hold calls it through configd: no state routes via a documentation address on lo0 */
    $r = wf_t_run(['/usr/local/sbin/configctl', 'wanfailover', 'kill_states', '192.0.2.250@lo0']);
    $ok = trim($r['out']) === 'killed 0 states (0 failed)';
    wf_check($t, '(w3) configctl wanfailover kill_states 192.0.2.250@lo0 answers "killed 0 states (0 failed)"', $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    $r = wf_t_run_script($evaluate, ['kill-states', 'x;y']);
    $ok = $r['rc'] === 1 && trim($r['out']) === 'rejected target';
    wf_check($t, "(w3) the tree's evaluate.php kill-states 'x;y' exits 1 with \"rejected target\"", $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    /* configd answers "Execute error" for a script that exits non-zero unless its action sets errors:no; a hold
     * logs what the action answered, so a failed kill's own line must come through */
    $r = wf_t_run(['/usr/local/sbin/configctl', 'wanfailover', 'kill_states', 'x;y']);
    $ok = trim($r['out']) === 'rejected target';
    wf_check($t, '(w4) through configd, a kill that exits 1 still answers its own line ("rejected target")', $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    /* the tree's own Holds model, not the installed one: core reads a model's XML beside its class file. A settings
     * save rewrites the whole settings node from the settings model's fields, so the hold records live beside that
     * node, and the settings model declares no held list the API could post */
    $models = dirname(__DIR__) . '/src/opnsense/mvc/app/models/OPNsense/WanFailover';
    $r = wf_t_run(['/usr/local/bin/php', '-d', 'log_errors=0', '-r', 'require_once "script/load_phalcon.php"; require_once '
        . var_export("{$models}/Holds.php", true)
        . '; echo is_array((new \OPNsense\WanFailover\Holds())->records()) ? "loaded" : "no records";']);
    $holds = @simplexml_load_file("{$models}/Holds.xml");
    $mount = $holds === false ? '' : (string)$holds->mount;
    $settings = @simplexml_load_file("{$models}/WanFailover.xml");
    $ok = trim($r['out']) === 'loaded' && $mount !== '' && !str_starts_with("{$mount}/", '//OPNsense/WanFailover/')
        && $settings !== false && !isset($settings->items->held);
    wf_check($t, "(w5) the tree's Holds model loads, its mount is not under //OPNsense/WanFailover, and the settings model has no held", $ok);
    if (!$ok) {
        printf("    load: exit %d, output: %s\n    mount: %s\n    settings model: %s\n", $r['rc'],
            trim($r['out']) === '' ? '(none)' : trim($r['out']), $mount === '' ? '(not read)' : $mount,
            $settings === false ? '(not read)' : (isset($settings->items->held) ? 'declares held' : 'no held'));
    }
    /* the package scripts as the package ships them (on the test machine they are beside src/): pkg's payload check
     * refuses anything but printable ASCII with a final newline */
    $scripts = [];
    foreach (['+PRE_DEINSTALL.pre', '+POST_DEINSTALL.post', '+POST_INSTALL.pre', '+POST_INSTALL.post'] as $name) {
        $text = @file_get_contents(dirname(__DIR__) . "/{$name}");
        $scripts[$name] = $text === false ? '' : $text;
        $ok = $text !== false && preg_match('/\A[\x20-\x7e\n]*\n\z/', $text) === 1;
        wf_check($t, "(d6) {$name} is printable ASCII and ends with a newline", $ok);
    }
    $guard = 'if [ -z "${PKG_UPGRADE:-}" ]';
    $pre = $scripts['+PRE_DEINSTALL.pre'];
    $mk = strpos($pre, "\n    mkdir -p -m 700 " . WF_RUN_DIR . "\n");
    $touch = strpos($pre, "\n    touch " . WF_REMOVING . " || true\n");
    $php = strpos($pre, "\n    /usr/local/bin/php -d log_errors=0 /usr/local/opnsense/scripts/OPNsense/WanFailover/evaluate.php deinstall"
        . " > /dev/null 2>&1 || true\n");
    wf_check($t, '(d6) +PRE_DEINSTALL.pre runs on a real removal only: the guard, then the run directory, the marker and the deinstall, in that order',
        str_starts_with($pre, "#!/bin/sh\n")
        && str_contains($pre, $guard . ' && [ -f /usr/local/opnsense/scripts/OPNsense/WanFailover/evaluate.php ]; then')
        && $mk !== false && $touch !== false && $php !== false && $mk < $touch && $touch < $php
        && strpos($pre, $guard) < $mk);
    wf_check($t, '(d6) +POST_DEINSTALL.post removes the plugin\'s directories on a real removal only',
        str_contains($scripts['+POST_DEINSTALL.post'], $guard . "; then\n    rm -rf " . WF_RUN_DIR . ' /var/db/wanfailover ' . WF_TRACE . "\nfi\n")
        && dirname(WF_STATE) === '/var/db/wanfailover');
    $cron = "\n/usr/bin/timeout " . WF_CONFIGD_TIMEOUT_SECONDS . ' /usr/local/sbin/configctl cron restart | grep -qx OK || '
        . WF_CORE_CRON_RESTART . " || true\n";
    $post = $scripts['+POST_DEINSTALL.post'];
    $fi = strpos($post, "\nfi\n");
    $restart = strpos($post, $cron);
    wf_check($t, '(d11) +POST_DEINSTALL.post then restarts cron, outside the guard, through configd read for OK, else core\'s own '
        . 'command: core\'s removal step leaves the minute job in crontab otherwise',
        $fi !== false && $restart !== false && $restart > $fi && str_ends_with($post, $cron)
        && WF_CORE_CRON_RESTART === '/usr/local/sbin/pluginctl -s cron restart');
    if ($restart === false) {
        printf("    wanted the line: %s", ltrim($cron, "\n"));
    }
    $reload = "\n" . WF6_RELOAD_CMD . " || true\n";
    $at = strpos($post, $reload);
    wf_check($t, '+POST_DEINSTALL.post reloads the filter once the files are gone and before it restarts cron, as the hook would '
        . 'write the IPv6 rules again before that',
        $fi !== false && $at !== false && $restart !== false && $fi < $at && $at < $restart);
    if ($at === false) {
        printf("    wanted the line: %s", ltrim($reload, "\n"));
    }
    wf_check($t, '(d13) +POST_INSTALL.post ends with the same cron restart: core\'s install step leaves a reinstall that comes '
        . 'back enabled without its minute job otherwise',
        str_ends_with($scripts['+POST_INSTALL.post'], $cron));
    /* the box's own core, as the removal finds it */
    $actions = @file_get_contents('/usr/local/opnsense/service/conf/actions.d/actions_cron.conf');
    $section = $actions === false ? null : wf_ini_section($actions, 'restart');
    $core = $section === null ? null : wf_ini_command($section);
    wf_check($t, "(d11) WF_CORE_CRON_RESTART is the command of core's [restart] in actions_cron.conf", $core === WF_CORE_CRON_RESTART);
    if ($core !== WF_CORE_CRON_RESTART) {
        printf("    core: %s\n    ours: %s\n", $core ?? '(not read)', WF_CORE_CRON_RESTART);
    }
    wf_check($t, '(d6) +POST_INSTALL.pre removes the removal marker',
        preg_match('/^rm -f ' . preg_quote(WF_REMOVING, '/') . '$/m', $scripts['+POST_INSTALL.pre']) === 1);
    /* the marker's gate in evaluate.php: kill-states must stay above it, since a hold's evaluation calls it while it
     * holds the lock; every mode that acts or writes, and the held list's import, below it */
    $src = (string)@file_get_contents($evaluate);
    $gate = strpos($src, "\n    if (wf_removing()) {\n");
    $above = ["if (\$mode === '--plan-from')", "if (\$mode === 'kill-states')", "if (\$mode === 'status')",
              "if (\$mode === 'holds')", "if (\$mode === 'deinstall')"];
    $below = ["if (\$mode === 'start' || \$mode === 'stop')", "if (\$mode === '--snapshot')", "if (\$mode === '--dry')",
              "\$lock = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');", 'wf_holds_import_legacy('];
    $misplaced = [];
    foreach ($above as $needle) {
        $at = strpos($src, $needle);
        if ($gate === false || $at === false || $at > $gate) {
            $misplaced[] = $needle;
        }
    }
    foreach ($below as $needle) {
        $at = strpos($src, $needle);
        if ($gate === false || $at === false || $at < $gate) {
            $misplaced[] = $needle;
        }
    }
    wf_check($t, '(d7) evaluate.php\'s removal gate comes after --plan-from, kill-states, status, holds and deinstall, and '
        . 'before start, stop, --snapshot, --dry, the lock and the held list\'s import', $misplaced === []);
    if ($misplaced !== []) {
        printf("    gate at %s; misplaced: %s\n", $gate === false ? '(not found)' : (string)$gate, implode(' | ', $misplaced));
    }
    /* the failback gate's record has one writer: the evaluation, under its lock, past the boot check; the page's holds
     * read, --dry and --snapshot reuse it and never write */
    $saves = 0;
    $tree = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname($evaluate), FilesystemIterator::SKIP_DOTS));
    foreach ($tree as $file) {
        if (preg_match('/\.(php|inc)\z/', (string)$file) === 1) {
            $saves += (int)preg_match_all('/(?<!function )wf_rules_record_save\(/', (string)file_get_contents((string)$file));
        }
    }
    $saveAt = strpos($src, 'wf_rules_record_save(WF_RULES_READ');
    $lockAt = strpos($src, "\$lock = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');");
    $bootAt = strpos($src, "    if (wf_booting()) {\n");
    wf_check($t, "the failback gate's record is saved in one place, evaluate.php's evaluation after its lock and the boot "
        . 'check',
        $saves === 1 && $saveAt !== false && $lockAt !== false && $bootAt !== false && $saveAt > $lockAt
        && $saveAt > $bootAt);
    wf_check($t, "evaluate.php's dry run says what the failback gate would do, through wf_failback_dry()",
        str_contains($src, 'wf_log(wf_failback_dry($n, wf_snapshot_pf($wanTargets), $wanTargets, $fb[\'top\']));')
        && !str_contains($src, 'would kill'));
    /* every pf listing the snapshot and apply's failback gate read goes through the one runner, read again when cut short */
    $snapshotSrc = (string)@file_get_contents(dirname($evaluate) . '/lib/snapshot.php');
    wf_check($t, "the snapshot's and the failback gate's pf listings are read through wf_pf_listing() and wf_pfctl_run(), never a shell",
        substr_count($snapshotSrc, "wf_pf_listing('wf_pfctl_run', ['-vvsr'])") === 2
        && substr_count($snapshotSrc, "wf_pf_listing('wf_pfctl_run', ['-vvss'])") === 1
        && preg_match('/shell_exec\([^)]*pfctl/', $snapshotSrc) === 0);
    /* an evaluation and the page keep the last failback reading for a rule listing that could not be read */
    $kept = strpos($src, "\$kept = wf_contract_kept(\$snap['contract'], \$state['contract_last'], \$state['said'], \$snap['now']);");
    $logged = strpos($src, "\$cl = wf_contract_log(\$snap['contract'], \$state['contract_last']);");
    wf_check($t, 'evaluate.php keeps the last failback reading for an unread rule listing before it logs the contract, says so '
        . 'once, and the page shows the same contract',
        $kept !== false && $logged !== false && $kept < $logged
        && str_contains($src, "\$snap['contract'] = \$kept['contract'];")
        && str_contains($src, "wf_once(\$state['said'], 'rules_unread', \$kept['line'])")
        && str_contains($src, "'contract' => wf_contract_kept(\$snap['contract'], \$s['contract_last'], \$s['said'], \$snap['now'])['contract']"));
    wf_check($t, 'evaluate.php keeps the count of evaluations in a row that could not read the rule listing in its state, and '
        . '--dry shows the contract an evaluation would act on',
        str_contains($src, "\$state['said'] = \$kept['said'];")
        && str_contains($src, "\$snap['contract'] = wf_contract_kept(\$snap['contract'], \$state['contract_last'], "
            . "\$state['said'], \$snap['now'])['contract'];"));
    /* the runner itself, on the box's own pf, read-only: a listing whole, and a failing run's stderr kept apart */
    $r = wf_t_run(['/usr/local/bin/php', '-d', 'log_errors=0', '-r', 'require_once "script/load_phalcon.php"; require_once '
        . var_export(dirname($evaluate) . '/lib/snapshot.php', true) . ';
        $l = wf_pfctl_run(["-vvsr"]);
        $f = wf_pfctl_run(["-s", "wfnosuchmodifier"]);
        echo json_encode(["rc" => $l["rc"], "whole" => wf_pf_whole($l), "parses" => wf_rules_selfcheck($l["out"]),
            "failed_rc" => $f["rc"], "failed_out" => $f["out"], "failed_err" => str_contains($f["err"], "pfctl:")]);']);
    $got = json_decode(trim($r['out']), true);
    $ok = $r['rc'] === 0 && $got === ['rc' => 0, 'whole' => true, 'parses' => true, 'failed_rc' => 1, 'failed_out' => '',
        'failed_err' => true];
    wf_check($t, "wf_pfctl_run() reads the box's rule listing whole, and a pfctl that fails gives its exit status with its "
        . 'stderr kept out of stdout', $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    /* a cron-only drift is a removal drift too, and must not stop the removal running core's routing command itself */
    $coreWatcher = @file_get_contents(WF_CORE_WATCHER_SCRIPT);
    $coreDpinger = @file_get_contents(WF_CORE_DPINGER_INC);
    $coreStaticRoute = @file_get_contents(WF_CORE_STATIC_ROUTE); /* 27.1 has it, 26.7 does not */
    wf_check($t, '(w4) this box\'s core holds every line the watcher contract pins, and its installed [watcher_reload] runs '
        . 'WF_WATCHER_RELOAD_CMD',
        wf_contract_watcher($coreWatcher === false ? null : $coreWatcher, $coreDpinger === false ? null : $coreDpinger,
            $coreStaticRoute === false ? null : $coreStaticRoute) === []
        && wf_ini_command((string)wf_ini_section((string)@file_get_contents(
            '/usr/local/opnsense/service/conf/actions.d/actions_wanfailover.conf'), 'watcher_reload')) === WF_WATCHER_RELOAD_CMD);
    wf_check($t, '(d12) the removal decides its routing fallback with wf_contract_routes_fallback(), not from an empty removal list',
        str_contains($src, "wf_contract_routes_fallback(\$snap['contract']['removal'])")
        && !str_contains($src, "\$snap['contract']['removal'] === []"));
    $boot = (string)@file_get_contents(dirname($evaluate) . '/boot.php');
    wf_check($t, '(d7) boot.php checks the removal marker before it reads or writes anything',
        str_contains($boot, "\ntry {\n    if (wf_removing()) {\n        exit(0);\n    }\n    \$bootId = wf_boot_id();\n"));
    $service = (string)@file_get_contents(dirname(__DIR__)
        . '/src/opnsense/mvc/app/controllers/OPNsense/WanFailover/Api/ServiceController.php');
    wf_check($t, 'the service controller names its actions failbackNowAction and wanStatusAction',
        str_contains($service, 'function failbackNowAction(') && str_contains($service, 'function wanStatusAction(')
        && !str_contains($service, 'function failbacknowAction(') && !str_contains($service, 'function holdsAction('));
    /* core's four stock service actions check only the request method, so the controller overrides each one */
    $unguarded = [];
    foreach (['start', 'stop', 'restart', 'reconfigure'] as $action) {
        if (preg_match('/^    public function ' . $action . 'Action\(\): array\n    \{\n        \$this->throwReadOnly\(\);\n'
            . '        return parent::' . $action . 'Action\(\);\n    \}$/m', $service) !== 1) {
            $unguarded[] = "{$action}Action";
        }
    }
    wf_check($t, 'the service controller overrides startAction, stopAction, restartAction and reconfigureAction, and each calls '
        . 'throwReadOnly() first, then the stock action', $unguarded === []);
    if ($unguarded !== []) {
        printf("    not overridden that way: %s\n", implode(', ', $unguarded));
    }
    wf_check($t, 'Release holds and Fail back now still call throwReadOnly() before they reach configd',
        preg_match_all('/\$this->throwReadOnly\(\);\n        \$result = trim\(\(new Backend\(\)\)->configdRun\(\'wanfailover '
            . '(release|failback_now)\'\)\);/', $service) === 2);
    /* every configd action of the plugin is refused to a local account in neither group, the read-only ones included */
    $own = (string)@file_get_contents(dirname(__DIR__) . '/src/opnsense/service/conf/actions.d/actions_wanfailover.conf');
    preg_match_all('/^\[([^\]\n]+)\]$/m', $own, $found);
    $open = [];
    foreach ($found[1] as $name) {
        $body = (string)wf_ini_section($own, $name);
        if (preg_match_all('/^allowed_groups:(.*)$/m', $body, $groups) !== 1 || $groups[1][0] !== 'wheel,wwwonly'
            || !str_ends_with(rtrim($body, "\n"), "\nallowed_groups:wheel,wwwonly")) {
            $open[] = $name;
        }
    }
    $sections = ['start', 'reload', 'restart', 'stop', 'status', 'holds', 'evaluate', 'release', 'failback_now', 'kill_states',
                 'watcher_reload', 'replay_alarm'];
    wf_check($t, "the tree's action file has its 12 sections, and each ends with the one line allowed_groups:wheel,wwwonly",
        $found[1] === $sections && $open === []);
    if ($found[1] !== $sections || $open !== []) {
        printf("    sections: %s\n    without the line as their last: %s\n", implode(' ', $found[1]),
            $open === [] ? '(none)' : implode(' ', $open));
    }
    /* core lists an action that has a description on its cron page and runs a job made there as nobody, whom every
     * section refuses; the plugin's own minute job is root's, registered by its command (wanfailover_cron()), 25 s past
     * the minute, clear of core's jobs at second 0 and of wg-client-tunnels' and unbound-upstream's slots */
    $inc = (string)@file_get_contents(dirname(__DIR__) . '/src/etc/inc/plugins.inc.d/wanfailover.inc');
    wf_check($t, "the tree's action file gives no action a description, so core offers none as a scheduled job, and the "
        . "plugin's own minute job is registered by its command, 25 s past the minute",
        $own !== '' && preg_match('/^description:/m', $own) === 0
        && str_contains($inc, "\$jobs[]['autocron'] = ['/bin/sleep 25 && /usr/local/sbin/configctl wanfailover evaluate', '*'];"));
    /* an evaluation whose config change did not land says what tries it again and exits 1, in every mode; one the
     * removal's marker overtook ends as the marker's rule has it, with exit status 0 */
    $said = strpos($src, "\n        if (\$applied['problem'] !== null) {\n            \$removing = wf_removing();\n"
        . "            \$failed = !\$removing;\n"
        . "            wf_log(wf_problem_line(\$applied['problem'], \$stopping ? 'stop' : \$mode, \$enabled, \$removing), "
        . "\$applied['prio']);\n        }\n");
    $read = strpos($src, "\n    \$enabled = \$snap['enabled'];\n    if (\$stopping) {\n        \$snap['enabled'] = false;\n");
    wf_check($t, 'evaluate.php logs an apply\'s problem through wf_problem_line(), with the request, the saved Enabled setting '
        . 'read before a stop overrides it and the removal marker, and wf_main() then returns 1, or 0 under the marker',
        $said !== false && $read !== false && $read < $said
        && substr_count($src, '$failed = ') === 2 && str_contains($src, "\n    \$failed = false;\n")
        && str_ends_with(substr($src, 0, (int)strpos($src, "\n/**\n * The package removal's release, run by")),
            "\n    return \$failed ? 1 : 0;\n}\n")
        && !str_contains($src, 'next tick'));
    if ($said === false || $read === false) {
        printf("    the problem branch: %s; the Enabled read: %s\n", $said === false ? 'not found' : "at {$said}",
            $read === false ? 'not found' : "at {$read}");
    }
    /* the IPv6 step: after the IPv4 part is done, with its state saved in both branches and its event and trace written, in a
     * try of its own; what it catches is logged, empties the tables and changes nothing else. Its own event comes after it */
    $try = strpos($src, "\n    try {\n        \$six = wf6_evaluate(");
    $catch = $try === false ? false : strpos($src, "\n    } catch (Throwable \$e) {\n", $try);
    $after = $catch === false ? '' : substr($src, $catch, (int)strpos($src, "\n    }\n", $catch + 1) - $catch);
    $drySave = strpos($src, 'wf_state_save(WF_STATE, wf_dry_after($state, $plan));');
    $apply = strpos($src, '$applied = wf_apply($plan, $state, $snap, wf_live_io(WF_STATE, $wanTargets));');
    $event = strpos($src, "wf_event(WF_EVENT, ['time' => date('c'), 'dry' => \$snap['dry'], 'hold' => ");
    $trace = strpos($src, 'wf_trace(WF_TRACE, $record);');
    $event6 = strpos($src, "wf_event(WF_EVENT, ['time' => date('c'), 'dry' => \$snap['dry'], 'ipv6_refuse' => ");
    wf_check($t, 'the IPv6 step is in a try of its own, after the IPv4 state is saved in both branches and the IPv4 event and trace are '
        . 'written, and an error in it is logged, empties the tables and is neither thrown on nor an exit status',
        $try !== false && $drySave !== false && $apply !== false && $event !== false && $drySave < $try && $apply < $try
        && $said !== false && $said < $event && $trace !== false && $event < $trace && $trace < $try && $catch !== false
        && str_contains($after, "wf_log('IPv6: ' . ") && str_contains($after, 'LOG_ERR')
        && str_contains($after, "wf6_end_failed(WF6_STATE, \$snap['now'], wf6_live_io());")
        && !str_contains($after, 'throw') && !str_contains($after, 'return') && !str_contains($after, '$failed')
        && substr_count($src, 'wf6_evaluate([') === 1);
    wf_check($t, 'only a start tells the IPv6 step that it is one: the mode is read before it becomes an evaluation',
        str_contains($src, "    \$stopping = \$mode === 'stop';\n    \$starting = \$mode === 'start';\n"
            . "    if (\$mode === 'start' || \$mode === 'stop') {\n")
        && str_contains($src, "        ], WF6_STATE, wf_removing(), wf6_live_io(), \$starting);\n") && substr_count($src, '$starting') === 2
        && preg_match_all('/^command:.*evaluate\.php start$/m',
            (string)file_get_contents(__DIR__ . '/../src/opnsense/service/conf/actions.d/actions_wanfailover.conf')) === 2);
    $write = $event6 === false ? '' : substr($src, (int)strrpos(substr($src, 0, $event6), "\n    if ("), 1200);
    wf_check($t, 'IPv6 has an event of its own after its step, only when a refusal began or ended, and one that cannot be written is '
        . 'logged and is no exit status',
        $event6 !== false && $catch !== false && $catch < $event6 && substr_count($src, 'wf_event(WF_EVENT, [') === 2
        && str_starts_with($write, "\n    if (\$six['refuse'] !== [] || \$six['allow'] !== []) {\n        try {\n")
        && str_contains($write, "\n        } catch (Throwable \$e) {\n            wf_log('IPv6: "));
    /* an IPv4 event or trace that cannot be written is thrown on as before, but only after the IPv6 step and its event */
    $hold = strpos($src, "\n    \$unwritten = null;\n    try {\n        if (\$plan['hold'] !== []");
    $later = strpos($src, "\n    } catch (Throwable \$e) {\n        \$unwritten = \$e;\n    }\n");
    $throw = strpos($src, "\n    if (\$unwritten !== null) {\n        throw \$unwritten;\n    }\n    return \$failed ? 1 : 0;\n}\n");
    wf_check($t, 'an IPv4 event that cannot be written does not skip the IPv6 step: it is thrown on after the step, so it has the same '
        . 'log line and exit status as before',
        $hold !== false && $later !== false && $throw !== false && $event !== false && $trace !== false && $try !== false
        && $event6 !== false && $hold < $event && $trace < $later && $later < $try && $event6 < $throw
        && substr_count($src, '$unwritten') === 4);
    wf_check($t, 'only a mode that evaluates ends a refusal from the top-level catch, and it changes the state file only when it gets '
        . 'the evaluate lock, for which it does not wait',
        str_contains($src, "    if (in_array(\$args[0] ?? 'evaluate', WF_EVALUATING_MODES, true)) {\n"
            . "        \$lockFile = wf_lock_open(WF_RUN_DIR . '/evaluate.lock');\n"
            . "        \$locked = \$lockFile !== false && flock(\$lockFile, LOCK_EX | LOCK_NB);\n"
            . "        \$stopping = (\$args[0] ?? '') === 'stop';\n"
            . "        wf6_end_outside(WF6_STATE, \$stopping && wf_ipv6_selected(), \$stopping, \$locked, wf6_live_io());\n")
        && str_contains($src, 'wf6_end_outside(WF6_STATE, wf_ipv6_selected(), true, false, wf6_live_io());')
        && str_contains($src, "const WF_EVALUATING_MODES = ['evaluate', 'start', 'stop', 'release', 'failback-now'];"));
    wf_check($t, 'the IPv6 step gets the saved Enable apart from the stop\'s, the saved dry run setting, and only the button\'s release',
        str_contains($src, "'enabled' => \$snap['enabled'], 'rules_enabled' => \$enabled, 'dry' => \$snap['dry'],")
        && str_contains($src, "'release' => \$snap['release'] === 'requested',")
        && str_contains($src, "\$held = \$plan[\$applied['problem'] === null ? 'held_after' : 'held_now'];"));
    /* the status document, as the page gets it: the IPv6 part comes last and is read without a write */
    $holdsMode = substr($src, (int)strpos($src, "    if (\$mode === 'holds') {\n"));
    $holdsMode = substr($holdsMode, 0, (int)strpos($holdsMode, "\n    }\n"));
    wf_check($t, 'the status document\'s IPv6 part comes from wf6_status_read(), and the mode writes, locks and reloads nothing',
        str_contains($holdsMode, "\$six = wf6_status_read(\$snap['ipv6'], \$snap['enabled'], \$snap['dry'], WF6_STATE, "
            . "\$snap['boot_id'], 'wf_pfctl_run');\n") && str_contains($holdsMode, "'ipv6' => \$six['ipv6']]), \"\\n\";")
        && str_contains($holdsMode, "\$snap['contract']['ipv6'] = array_merge(\$snap['contract']['ipv6'], \$six['drift']);\n")
        && preg_match('/_save\(|_lock|wf6_live_io|wf6_evaluate|configdRun/', $holdsMode) === 0);
    wf_check($t, 'the status document says of each WAN whether its device can be an internet connection',
        str_contains($holdsMode, "'not_internet' => wf_not_internet(\$w['if']),\n"));
    $r = wf_t_run_script($evaluate, ['holds']);
    $doc = json_decode(trim($r['out']), true);
    $ok = $r['rc'] === 0 && is_array($doc) && array_keys($doc) === ['enabled', 'dry', 'wans', 'unresolved', 'contract', 'tailscale',
            'state_corrupt', 'foreign', 'ipv6']
        && array_keys($doc['ipv6']) === ['mode', 'pf_on', 'error', 'duplicates', 'unresolved', 'deselected', 'rows']
        && $doc['ipv6']['error'] === null
        && isset($doc['contract']['ipv6']) && ($doc['ipv6']['rows'] !== [] || $doc['ipv6']['pf_on'] === null);
    wf_check($t, 'the status document has ipv6 as its last field, after those of the WANs', $ok);
    if (!$ok) {
        printf("    exit %d, output: %s\n", $r['rc'], trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    $deinstall = substr($src, (int)strpos($src, 'function wf_deinstall(): int'));
    $first = strpos($deinstall, 'wf6_empty_all(');
    $second = $first === false ? false : strpos($deinstall, 'wf6_empty_all(', $first + 1);
    $release = strpos($deinstall, 'wf_deinstall_run(');
    $waited = strpos($deinstall, "sleep(1);\n            \$locked = flock(");
    wf_check($t, 'the package removal empties the IPv6 tables first, and again once its wait for the lock is over, before it releases '
        . 'the holds',
        $first !== false && $second !== false && $release !== false && $waited !== false
        && $first < (int)strpos($deinstall, 'wf_lock_open(') && $waited < $second && $second < $release);
    /* the tree's snapshot, as an evaluation takes it, of WAN_DHCP and WAN_B selected with WAN_B's monitoring off: both
     * changed in the child's configuration object only (serialized, never saved), with config.xml's md5 as the guard */
    $config = '/conf/config.xml';
    $before = md5_file($config);
    $r = wf_t_run(['/usr/local/bin/php', '-d', 'log_errors=0', '-r', 'require_once "script/load_phalcon.php"; require_once '
        . var_export(dirname($evaluate) . '/lib/snapshot.php', true) . ';
        $ids = [];
        $gateways = new \OPNsense\Routing\Gateways();
        foreach ($gateways->gateway_item->iterateItems() as $uuid => $gw) {
            $ids[$gw->name->getValue()] = (string)$uuid;
            if ($gw->name->getValue() === "WAN_B") {
                $gw->monitor_disable->setValue("1");
            }
        }
        $gateways->serializeToConfig(false, true);
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->wans->setValue(($ids["WAN_DHCP"] ?? "") . "," . ($ids["WAN_B"] ?? ""));
        $m->serializeToConfig(false, true);
        $s = wf_snapshot();
        $wans = [];
        foreach ($s["wans"] as $n => $w) {
            $wans[$n] = [$w["disabled"], $w["monitor_disable"], wf_unjudgeable($w)];
        }
        echo json_encode(["wans" => $wans, "judging" => $s["contract"]["judging"]]);']);
    $written = md5_file($config) !== $before;
    $got = json_decode(trim($r['out']), true);
    $ok = $r['rc'] === 0 && !$written && $got === ['wans' => ['WAN_DHCP' => [false, false, null],
        'WAN_B' => [false, true, 'monitor_disable']], 'judging' => []];
    wf_check($t, "the tree's snapshot of WAN_DHCP and WAN_B with WAN_B's monitoring off carries each WAN's disabled and "
        . 'monitor_disable, and reads no judging drift', $ok);
    if (!$ok) {
        printf("    exit %d, config.xml %s, output: %s\n", $r['rc'], $written ? 'WRITTEN: restore the test '
            . "machine's snapshot" : 'unchanged', trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    /* the tree's firewall hook with the tree's model and library, in a child whose configuration object has no settings
     * of the plugin's (never saved, with config.xml's md5 as the guard), then settings that want a rule: enabled, with a
     * saved IPv6 gateway on wan selected. Its registry is core's, recording instead of registering. Then Saves: one that
     * adds a second gateway on wan, one that turns the plugin off with both saved, and one that adds a gateway whose
     * monitoring is off */
    $before = md5_file($config);
    $r = wf_t_run(['/usr/local/bin/php', '-d', 'log_errors=0', '-r', 'require_once "script/load_phalcon.php"; require_once '
        . var_export("{$models}/WanFailover.php", true) . '; require_once '
        . var_export(dirname(__DIR__) . '/src/etc/inc/plugins.inc.d/wanfailover.inc', true) . ';
        $run = function (): array {
            $fw = new class extends \OPNsense\Firewall\Plugin {
                public array $calls = [];
                public function __construct()
                {
                }
                public function registerTable($name, $persist = false, $file = null)
                {
                    $this->calls[] = $name;
                }
                public function registerFilterRule($prio, $conf, $defaults = null, $origin = "default")
                {
                    $this->calls[] = [$prio, $conf["type"], $conf["interface"], $conf["to"]];
                }
            };
            wanfailover_firewall($fw);
            return $fw->calls;
        };
        $root = \OPNsense\Core\Config::getInstance()->object();
        unset($root->OPNsense->WanFailover);
        $out = ["fresh" => wf6_wanted(), "fresh_calls" => $run()];
        foreach (["WF_T_IPV6" => "2001:db8::1", "WF_T_IPV6_2" => "2001:db8::2"] as $name => $address) {
            (new \OPNsense\Routing\Gateways())->createOrUpdateGateway(["name" => $name, "interface" => "wan",
                "ipprotocol" => "inet6", "gateway" => $address, "monitor_disable" => "0"]);
        }
        $ids = [];
        foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $uuid => $gw) {
            $ids[$gw->name->getValue()] = (string)$uuid;
        }
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->ipv6_gateways->setValue($ids["WF_T_IPV6"]);
        $m->enabled->setValue("1");
        $m->serializeToConfig(false, true);
        $out["log_calls"] = $run();
        $wan = \OPNsense\Core\Config::getInstance()->object()->interfaces->wan;
        unset($wan->enable);
        $out["off_calls"] = $run();
        $wan->enable = "1";
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->ipv6_gateways->setValue($ids["WF_T_IPV6"] . "," . $ids["WF_T_IPV6_2"]);
        $said = function (\OPNsense\WanFailover\WanFailover $m): array {
            $texts = [];
            foreach ($m->performValidation() as $msg) {
                if ($msg->getField() === $m->ipv6_gateways->__reference) {
                    $texts[] = (string)$msg->getMessage();
                }
            }
            return $texts;
        };
        $out["refused"] = $said($m);
        $m->serializeToConfig(false, true);
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->enabled->setValue("0");
        $out["turned_off"] = [$m->ipv6_gateways->getValue() === $ids["WF_T_IPV6"] . "," . $ids["WF_T_IPV6_2"], $said($m)];
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->ipv6_gateways->setValue("");
        $m->serializeToConfig(false, true);
        $gateways = new \OPNsense\Routing\Gateways();
        foreach ($gateways->gateway_item->iterateItems() as $uuid => $gw) {
            if ((string)$uuid === $ids["WF_T_IPV6"]) {
                $gw->monitor_disable->setValue("1");
            }
        }
        $gateways->serializeToConfig(false, true);
        $m = new \OPNsense\WanFailover\WanFailover();
        $m->ipv6_gateways->setValue($ids["WF_T_IPV6"]);
        $out["unmonitored"] = $said($m);
        echo json_encode($out);']);
    $written = md5_file($config) !== $before;
    $got = json_decode(trim($r['out']), true);
    $ok = $r['rc'] === 0 && !$written && is_array($got)
        && ($got['fresh'] ?? null) === ['enabled' => false, 'mode' => 'log', 'gateways' => []]
        && ($got['fresh_calls'] ?? null) === [];
    wf_check($t, "the tree's firewall hook exists, reads a fresh configuration without an error and registers nothing on it", $ok);
    $ok2 = !$written && is_array($got) && ($got['log_calls'] ?? null) === ['__wanfailover6_log_wan',
        [WF6_RULE_PRIORITY, 'match', 'wan', '<__wanfailover6_log_wan>']];
    wf_check($t, "the tree's firewall hook, enabled with a saved IPv6 gateway selected, registers its table and the rule that "
        . 'only logs', $ok2);
    $ok6 = !$written && is_array($got) && ($got['off_calls'] ?? null) === [];
    wf_check($t, "the tree's firewall hook registers nothing for a gateway on an interface that is not enabled", $ok6);
    /* core's own check of the field may add a message, as its list of gateways can be older than the child's two */
    $ok3 = !$written && is_array($got) && in_array('WF_T_IPV6 and WF_T_IPV6_2 are on the same interface. Select one of them.',
        $got['refused'] ?? [], true);
    wf_check($t, 'a Save that adds a second IPv6 gateway on an interface is refused on ipv6_gateways, naming both', $ok3);
    $ok4 = !$written && is_array($got) && in_array('WF_T_IPV6 has gateway monitoring disabled, so the plugin can never judge it. '
        . 'Enable monitoring under System: Gateways: Configuration, or deselect it.', $got['unmonitored'] ?? [], true);
    wf_check($t, 'a Save that adds an IPv6 gateway with monitoring off is refused on ipv6_gateways, naming it', $ok4);
    /* core's own check may say something here too, so only the plugin's own message must not be there */
    $off = $got['turned_off'] ?? null;
    $ok5 = !$written && is_array($off) && $off[0] === true
        && preg_grep('/are on the same interface/', $off[1]) === [];
    wf_check($t, 'with two IPv6 gateways on one interface saved before, a Save that turns the plugin off is accepted', $ok5);
    if (!$ok || !$ok2 || !$ok3 || !$ok4 || !$ok5 || !$ok6) {
        printf("    exit %d, config.xml %s, output: %s\n", $r['rc'], $written ? 'WRITTEN: restore the test '
            . "machine's snapshot" : 'unchanged', trim($r['out']) === '' ? '(none)' : trim($r['out']));
    }
    /* the package ships only what runs on the box: the test helper is under tests/, not src/ */
    $shipped = [];
    $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(dirname(__DIR__) . '/src',
        FilesystemIterator::SKIP_DOTS));
    foreach ($files as $file) {
        $body = $file->isFile() ? (string)file_get_contents($file->getPathname()) : '';
        if ($file->getFilename() === 'selftest.php' || str_contains($body, 'function wf_check(')
            || str_contains($body, 'function wf_register_suite(')) {
            $shipped[] = substr($file->getPathname(), strlen(dirname(__DIR__)) + 1);
        }
    }
    wf_check($t, 'the package ships no test helper', $shipped === []);
    if ($shipped !== []) {
        printf("    under src/: %s\n", implode(', ', $shipped));
    }
    /* the run-time names check against the box's own core, at the path the snapshot reads */
    $names = wf_contract_name_mask(is_readable(WF_CORE_GATEWAYS_XML) ? (string)file_get_contents(WF_CORE_GATEWAYS_XML) : null);
    wf_check($t, "the box's own Gateways.xml mask reports no drift", $names === []);
    if ($names !== []) {
        printf("    %s: %s\n", WF_CORE_GATEWAYS_XML, implode('; ', $names));
    }
    return wf_tally_report('wiring', $t);
});
