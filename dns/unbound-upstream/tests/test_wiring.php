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
 * The plugin's wiring on a disposable test VM: the hook table, the hook order, the privileges, configd's answers and
 * the evaluate that Unbound's own start leads to (seen in configd's log). Needs an OPNsense with the plugin's src/ put
 * over the installed package, configd restarted after that, the plugin disabled, and the gateway group wg_test_grp;
 * elsewhere it registers a suite that skips. Changes nothing lasting: it adds a minute job by hand
 * for stop's cron restart to remove, runs one pluginctl unbound_start and one configctl unbound restart (reading
 * unbound.conf all the while), which restart Unbound, swaps a do-ip6 line of unbound.conf under the evaluate lock and
 * puts it back, writes two
 * uu-wiring marker lines to the plugin's log, and puts a state recording a footprint in place of the saved one for
 * one read as nobody and, under the evaluate lock, for two cron restarts and for status reads (a version 5 file, and
 * one holding a gateway's monitor address), then puts the saved one, the crontab and
 * cron's running state back. It also records two snapshots and replays each, and installs (through unbound-checkconf)
 * and deletes view files, in scratch directories it removes, never in Unbound's own, and
 * runs the settings controller's resolver actions over a row it adds to the controller's model in memory only (no
 * action it runs saves), two of them with Unbound's Outgoing Network Interfaces set in the configuration object only
 * and put back.
 */

require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/selftest.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/log.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/state.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/render.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/snapshot.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/corecmd.php';
require_once __DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/views.php';
require_once __DIR__ . '/scratch.php';

/** Every daily file of one log directory under /var/log, in order. */
function uu_test_log_dir(string $name): string
{
    $text = '';
    foreach (glob("/var/log/{$name}/{$name}_*.log") ?: [] as $file) {
        $text .= is_readable($file) ? (string)file_get_contents($file) : '';
    }
    return $text;
}

/**
 * The program() patterns of each filter in syslog-ng's rendered local configuration.
 *
 * @return array<string, list<string>> filter name => its program() patterns
 */
function uu_test_program_filters(string $conf): array
{
    $filters = [];
    preg_match_all('/^filter\s+(\w+)\s*\{(.*?)\};/ms', $conf, $blocks, PREG_SET_ORDER);
    foreach ($blocks as $block) {
        preg_match_all('/program\("([^"]*)"\)/', $block[2], $programs);
        if ($programs[1] !== []) {
            $filters[$block[1]] = $programs[1];
        }
    }
    return $filters;
}

/**
 * The Services > Unbound DNS entries of one Menu.xml, as entry name => order.
 *
 * @return array<string, int>
 */
function uu_test_unbound_menu(string $file): array
{
    $xml = is_readable($file) ? simplexml_load_file($file) : false;
    $entries = [];
    foreach ($xml === false ? [] : ($xml->xpath('/menu/Services/Unbound/*') ?: []) as $node) {
        $entries[$node->getName()] = (int)$node['order'];
    }
    return $entries;
}

/**
 * configd's log, every daily file: latest.log can still point at an earlier day's file (syslog-ng moves it on the
 * next rotation, and a VM restored from a snapshot crosses midnight UTC without one).
 */
function uu_test_configd_log(): string
{
    $text = '';
    foreach (glob('/var/log/configd/configd_*.log') ?: [] as $file) {
        $text .= is_readable($file) ? (string)file_get_contents($file) : '';
    }
    return $text;
}

/**
 * How many times configd has finished the plugin's evaluate action. A disabled plugin evaluates quietly (its own
 * log stays empty), so configd's log is the witness that a hook queued one.
 */
function uu_test_evaluations(): int
{
    return substr_count(uu_test_configd_log(), '[unboundupstream evaluate] returned');
}

/** Wait up to 5 s for configd's log to show $needle more often than $before times. */
function uu_test_wait_configd(string $needle, int $before): bool
{
    $deadline = hrtime(true) + 5000000000;
    while (hrtime(true) < $deadline) {
        if (substr_count(uu_test_configd_log(), $needle) > $before) {
            return true;
        }
        usleep(200000);
    }
    return false;
}

/**
 * Run $body with the saved state at $path moved to $aside, and put it back whatever happens; $body writes its state
 * only through the callable it is given. The file at $path is removed only once that has written it, and the saved
 * one is renamed back only when it was moved aside, so a failure never deletes the real state: a move aside that
 * fails runs nothing and touches nothing. A throw is printed, as in uu_try_case().
 *
 * @param callable(callable(array<string, mixed>): void): void $body
 * @param callable(string, string): bool $rename rename(), or a stub
 */
function uu_test_state_aside(string $path, string $aside, callable $body, callable $rename): void
{
    $moved = false;
    if (file_exists($path)) {
        if (!$rename($path, $aside)) {
            printf("  cannot set the saved state aside: nothing run\n");
            return;
        }
        $moved = true;
    }
    $written = false;
    try {
        $body(function (array $state) use ($path, &$written): void {
            uu_state_save($path, $state);
            $written = true;
        });
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        if ($written) {
            @unlink($path);
        }
        if ($moved && !$rename($aside, $path)) {
            printf("  the saved state could not be put back from %s\n", $aside);
        }
    }
}

/** Whether cron runs (rc.d's status; the batch stops it for the scenarios and starts it at the end). */
function uu_test_cron_running(): bool
{
    $out = [];
    $rc = 1;
    exec('/usr/sbin/service cron onestatus > /dev/null 2>&1', $out, $rc);
    return $rc === 0;
}

/**
 * The evaluate lock, as evaluate.php takes it (exclusive, waiting up to UU_LOCK_WAIT_SECONDS), so no evaluation runs
 * while it is held; false when it could not be taken. Closing the handle releases it.
 *
 * @return resource|false
 */
function uu_test_evaluate_lock()
{
    $lock = fopen(UU_RUN_DIR . '/evaluate.lock', 'ce');
    if ($lock === false) {
        return false;
    }
    $deadline = hrtime(true) + UU_LOCK_WAIT_SECONDS * 1000000000;
    while (!flock($lock, LOCK_EX | LOCK_NB)) {
        if (hrtime(true) >= $deadline) {
            fclose($lock);
            return false;
        }
        usleep(200000);
    }
    return $lock;
}

/** The second of each minute at which the minute job's evaluation starts (unboundupstream_cron()'s sleep). */
const UU_TEST_JOB_SECOND = 40;

/**
 * Wait up to 60 s until both cron's next minute, when it starts the minute job, and that job's evaluation are at least
 * $margin seconds away: a job cron starts during the window evaluates after it, a job already asleep within it.
 */
function uu_test_clear_of_tick(int $margin): bool
{
    $deadline = hrtime(true) + 60000000000;
    while (hrtime(true) < $deadline) {
        $second = (int)date('s');
        $evaluates = (UU_TEST_JOB_SECOND - $second + 60) % 60;
        if ($second >= 1 && 60 - $second >= $margin && $evaluates >= $margin) {
            return true;
        }
        usleep(200000);
    }
    return false;
}

/**
 * The evidence line of the resolver action cases' config.xml guard. The suite cannot undo a write (a real save also
 * leaves a backup and fires the config syshook), so the line names the backup the write left and the restore that must
 * come before anything else runs.
 *
 * @param string $plugin the plugin's section of the written config.xml, or 'unreadable'
 * @param string $backup the newest config backup's path (Config::getBackups()[0]), or 'none listed'
 */
function uu_test_config_written_line(string $plugin, string $backup): string
{
    return 'config.xml was written during the resolver actions and is left written (its plugin settings now read '
        . (string)preg_replace('/\s+/', ' ', $plugin) . "; the write's backup is $backup): restore the "
        . "test VM's snapshot before anything else runs";
}

uu_register_suite('wiring', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    if (!is_executable('/usr/local/sbin/configctl') || !is_readable('/usr/local/etc/inc/plugins.inc')) {
        printf("[SKIP] wiring: core is not on this machine\n");
        return uu_tally_report('wiring', $t);
    }
    $view = file_get_contents('/usr/local/opnsense/mvc/app/views/OPNsense/UnboundUpstream/index.volt');
    $view = $view === false ? '' : $view;
    uu_check($t, '(f4) the installed status view decodes only what core\'s escaping encodes, and builds no markup with .html(',
        str_contains($view, "return String(s === undefined || s === null ? '' : s).replace(/&lt;/g, '<')"
            . ".replace(/&gt;/g, '>').replace(/&amp;/g, '&');")
        && !str_contains($view, '.html('));
    uu_check($t, 'the installed status view sets each refusal and note as text on its own line, not joined into one',
        str_contains($view, "box.append($('<div/>').text(n));") && !str_contains($view, 'notes.join('));

    /* (l5) the per-member resolvers: the dialog's two fields, the grid on the page over the five actions, the member
     * table's Resolver column, and the route rows for several addresses */
    $dialog = @simplexml_load_file('/usr/local/opnsense/mvc/app/controllers/OPNsense/UnboundUpstream/forms/'
        . 'dialogResolver.xml');
    $fields = [];
    foreach ($dialog === false ? [] : ($dialog->xpath('/form/field') ?: []) as $field) {
        $fields[(string)$field->id] = [(string)$field->type, (string)$field->help];
    }
    uu_check($t, '(l5) the installed dialogResolver.xml names the member\'s gateway (a dropdown) and its address '
        . '(text), with their help',
        $fields === ['resolver.gateway' => ['dropdown', 'The member this resolver is for.'],
                     'resolver.address' => ['text',
                         "The resolver's address inside this member's tunnel. IPv4 or IPv6."]]);
    $general = @simplexml_load_file('/usr/local/opnsense/mvc/app/controllers/OPNsense/UnboundUpstream/forms/'
        . 'general.xml');
    $helps = [];
    foreach ($general === false ? [] : ($general->xpath('/form/field') ?: []) as $field) {
        $helps[(string)$field->id] = (string)$field->help;
    }
    $fallbackHelp = "While no member is usable, Unbound uses its own forwarders (Query Forwarding or DNS over TLS) "
        . "for every client except those set to fail closed below. Off: every client gets REFUSED instead. The "
        . "firewall's own lookups always fall back. Use with care.";
    uu_check($t, 'form: the failback help has no range, and turning off the fallback is marked Use with care',
        uu_try_case(fn (): bool => ($helps['unboundupstream.failback_delay'] ?? '')
                === 'How long a better member must stay usable before Unbound returns to it. Use at least the '
                . 'longest monitor period of the members.'
            && ($helps['unboundupstream.fallback'] ?? '') === $fallbackHelp
            && !array_key_exists('unboundupstream.probe_name', $helps)));
    $shape = [];
    foreach ($general === false ? [] : ($general->xpath('/form/field') ?: []) as $field) {
        $shape[] = [(string)$field->type, (string)$field->id, (string)$field->label];
    }
    uu_check($t, 'form: its last three fields are the header Firewall rules and the two boxes, so the section holds '
        . 'nothing else',
        array_slice($shape, -3) === [['header', '', 'Firewall rules'],
            ['checkbox', 'unboundupstream.rules_create', 'Create firewall rules'],
            ['checkbox', 'unboundupstream.rules_enabled', 'Enabled: firewall rules']]);
    $index = (string)@file_get_contents('/usr/local/opnsense/mvc/app/controllers/OPNsense/UnboundUpstream/'
        . 'IndexController.php');
    $members = preg_match('~<table[^>]*id="unboundupstream-members".*?</thead>~s', $view, $m) === 1 ? $m[0] : '';
    /* the content-box that holds the resolvers' heading, up to its first closing div */
    $resolversBox = preg_match('~<div class="content-box">((?:(?!<div class="content-box">).)*?'
        . "\\{\\{ lang\\._\\('Per-member resolvers'\\) \\}\\}.*?)</div>~s", $view, $m) === 1 ? $m[1] : '';
    uu_check($t, 'the resolver grid is core\'s base_bootgrid_table from getFormGrid(\'dialogResolver\'), with no '
        . 'column labels or width of its own',
        str_contains($index, "\$this->view->resolverForm = \$this->getForm('dialogResolver');")
        && str_contains($index, "\$this->view->formGridResolver = \$this->getFormGrid('dialogResolver');")
        && str_contains($resolversBox, "            {{ partial('layout_partials/base_bootgrid_table', "
            . "formGridResolver) }}\n")
        && !str_contains($resolversBox, '<thead') && !str_contains($view, 'data-width')
        && !str_contains($view, 'grid-resolvers')
        && str_contains($view, "$('#{{ formGridResolver['table_id'] }}').UIBootgrid({\n"
            . "            search: '/api/unboundupstream/settings/search_resolver',\n"
            . "            get: '/api/unboundupstream/settings/get_resolver/',\n"
            . "            set: '/api/unboundupstream/settings/set_resolver/',\n"
            . "            add: '/api/unboundupstream/settings/add_resolver/',\n"
            . "            del: '/api/unboundupstream/settings/del_resolver/',\n")
        && str_contains($view, "{{ partial('layout_partials/base_dialog', ['fields': resolverForm, 'id': "
            . "formGridResolver['edit_dialog_id'],\n    'label': lang._('Edit per-member resolver')]) }}"));
    uu_check($t, 'page: the note about Unbound\'s own page shows only in tunnel mode, and not in a dry run',
        str_contains($view, "<p id=\"unboundupstream-tunnel-note\" style=\"display: none;\">{{ lang._(\"Unbound's "
            . "own settings page keeps showing its configured forwarders while the tunnel is in use\") }}</p>")
        && str_contains($view, "                    showNoStatus();\n                    return;\n                }\n"
            . "                var body = \$('#unboundupstream-state tbody').empty();\n"
            . "                var members = \$('#unboundupstream-members tbody').empty();\n"
            . "                \$('#unboundupstream-tunnel-note').toggle(data.mode === 'tunnel' && !data.dry_run);\n")
        && substr_count($view, 'unboundupstream-tunnel-note') === 3);
    uu_check($t, '(l5) the member table has the Resolver column after Tier, each member\'s resolver set as text, and '
        . 'the view still builds no markup with .html(',
        str_contains($members, "<th>{{ lang._('Tier') }}</th>\n                <th>{{ lang._('Resolver') }}</th>")
        && str_contains($view, ".append($('<td/>').text(m.tier))\n                        "
            . ".append($('<td/>').text(plain(m.resolver)))")
        && !str_contains($view, '.html('));
    uu_check($t, '(l5) with at most one address the route row is 1.3_2\'s, from route; with more, a row per address',
        substr_count($view, 'if ((data.addresses || []).length <= 1) {') === 1
        && str_contains($view, "body.append(row(tr(\"{{ lang._('Resolver route') }}\"), routeText(route)));")
        && str_contains($view, "body.append(row(tr(\"{{ lang._('Resolver route') }}\") + ' (' + plain(addr) + ')', "
            . 'routeText(r)));'));
    /* the script's texts: lang._() escapes for HTML and .text() does not read it, so none is used without tr() */
    $script = preg_match('~<script>(.*)</script>~s', $view, $m) === 1 ? $m[1] : '';
    uu_check($t, 'page: every text of the script goes through tr()',
        substr_count($script, '{{ lang._(') > 50
        && substr_count($script, '{{ lang._(') === substr_count($script, 'tr("{{ lang._('));
    uu_check($t, 'page: the Firewall rules table is above the status table, with its five columns, and the Rules '
        . 'loaded row is gone',
        str_contains($view, "<th>{{ lang._('Rule') }}</th>\n"
            . "                    <th>{{ lang._('Interface') }}</th>\n"
            . "                    <th>{{ lang._('To') }}</th>\n"
            . "                    <th>{{ lang._('State') }}</th>\n"
            . "                    <th>{{ lang._('ID') }}</th>")
        && preg_match('~id="unboundupstream-rules".*id="unboundupstream-state"~s', $view) === 1
        && !str_contains($view, 'Rules loaded') && !str_contains($view, 'rulesText'));
    /* the text the script has for a word of the status, '' for none */
    $textOf = fn (string $map, string $word): string =>
        preg_match("~var $map = \\{(.*?)\n        \\};~s", $script, $m) === 1
        && preg_match("~^ +'" . $word . "': tr\\(\"\\{\\{ lang\\._\\('(.*)'\\) \\}\\}\"\\),?$~m", $m[1], $m) === 1
            ? $m[1] : '';
    uu_check($t, 'page: each kind and state of a rule, and each summary in the modes it can have, has its text; only '
        . 'blocking is plain, and only what is as set is not a warning',
        uu_try_case(function () use ($textOf, $script): bool {
            $words = [
                'ruleNames' => ['pass', 'count', 'backstop', 'log', 'footprint_pass', 'footprint_block',
                    'footprint_log'],
                'ruleStates' => ['pass', 'blocking', 'log', 'wrong', 'pending', 'leftover', 'verifying', 'unknown'],
                'ruleSummaries' => ['blocking', 'log', 'none', 'leftover log', 'leftover off', 'leftover block',
                    'stale', 'pending block', 'pending', 'verifying', 'unknown', 'disabled', 'no_group', 'footprint',
                    'pf_off'],
            ];
            foreach ($words as $map => $of) {
                foreach ($of as $word) {
                    if ($textOf($map, $word) === '') {
                        return false;
                    }
                }
            }
            return $textOf('ruleSummaries', 'blocking') === 'Blocking'
                && $textOf('ruleSummaries', 'pending block') === 'Not loaded yet: the rules do not block'
                && str_contains($script, "var ruleSummaryInfo = ['log', 'none', 'disabled', 'no_group', 'footprint', "
                    . "'verifying'];")
                && str_contains($script, "rules.summary === 'blocking' ? '' : 'alert ' + (info ? 'alert-info' : "
                    . "'alert-warning')");
        }));
    uu_check($t, 'page: an ID is a link only for a rule that pf holds, names are set as text, and pf\'s name of the '
        . 'counting table is never shown',
        str_contains($script, "return \$.inArray(rule.state, ['pass', 'blocking', 'log', 'wrong', 'leftover']) !== -1;")
        && str_contains($script, 'if (!ruleInPf(rule)) {')
        && str_contains($script, "\$('<td/>').text(rule.interface === '' ? tr(\"{{ lang._('any') }}\") : "
            . 'plain(rule.interface_name))')
        && str_contains($script, "if (rule.kind !== 'count') {\n                return plain(rule.to);\n")
        && str_contains($script, "return rule.family === 'inet6' ? tr(\"{{ lang._('the resolvers\\' IPv6 addresses') "
            . "}}\") : tr(\"{{ lang._('the resolvers\\' IPv4 addresses') }}\");")
        && substr_count($script, 'plain(rule.to)') === 1);
    uu_check($t, 'page: while packet filtering is off no rule that pf holds reads as pass or blocking, also when the '
        . 'rows are the same as before',
        str_contains($script, "return pfOff && ruleInPf(rule) ? tr(\"{{ lang._('packet filtering is off') }}\") : ")
        && str_contains($script, "showRuleRows(rules.rows, rules.summary === 'pf_off');")
        && str_contains($script, 'var now = JSON.stringify([rows, pfOff]);')
        && substr_count($script, 'ruleStates[') === 1);
    uu_check($t, 'page: every rule but a pass has a link to its log',
        str_contains($script, "if (rule.kind !== 'pass' && rule.kind !== 'footprint_pass') {\n"
            . "                cell.append(' ', \$('<small/>').append(link("));
    uu_check($t, 'page: where the rules are, their link to the full list and the two sentences, shows only once pf '
        . 'holds one; the guide\'s test is linked',
        str_contains($view, '    <p class="unboundupstream-rules-place" style="display: none; padding: 0 20px;">'
            . '<a href="/ui/firewall/filter#interface=__any" target="_blank" rel="noopener noreferrer">'
            . "{{ lang._('See them in the full list of rules') }}</a></p>\n")
        && str_contains($view, "    <div class=\"unboundupstream-rules-place\" style=\"display: none; padding: 10px "
            . "20px;\">\n        <p>{{ lang._(\"They are in the group Automatically generated rules: after OPNsense's "
            . "own rules and before all of yours.\") }}</p>\n        <p>{{ lang._('Open that group, as it is closed at "
            . "first. An ID opens the rule alone, without its neighbours.') }}</p>\n    </div>\n")
        && str_contains($script, "\$('.unboundupstream-rules-place').toggle(rows.some(ruleInPf));")
        && str_contains($view, '<a href="https://legotypes.github.io/unbound-upstream/#working" target="_blank" '
            . 'rel="noopener noreferrer"><i class="fa fa-external-link fa-fw"></i>'
            . "{{ lang._('How to check that it works') }}</a>"));
    uu_check($t, 'page: a gateway whose pings the rules would block is named with the reason',
        str_contains($script, "tr(\"{{ lang._('The gateway %s uses %s as its monitor address. Once the rules block, "
            . "its pings are blocked too, at the latest when its monitor restarts.') }}\"),\n"
            . '                    [plain(m.gateway), plain(m.address)])'));
    $noStatus = <<<'VOLT'
        function showNoStatus() {
            $('#unboundupstream-rules-box, #unboundupstream-notes, #unboundupstream-tunnel-note').hide();
            $('#unboundupstream-members tbody').empty();
            $('#unboundupstream-state tbody').empty()
                .append($('<tr/>').append($('<td colspan="2"/>').text(tr("{{ lang._('Status unavailable.') }}"))));
        }
VOLT;
    uu_check($t, 'page: an old status is never left standing: after a failed reply, and after 30 s without one, the '
        . 'rules and the notes are gone',
        str_contains($script, $noStatus . "\n")
        && str_contains($script, "if (status !== 'success' || !\$.isPlainObject(data) || data.status === 'failed') {\n"
            . "                    showNoStatus();\n")
        && str_contains($script, 'var stateLimit = 30000;')
        && str_contains($script, "if (Date.now() - stateShownAt > stateLimit) {\n                showNoStatus();\n"
            . "            }\n            refreshState();\n        }, 10000);")
        && substr_count($script, 'stateShownAt = Date.now();') === 2);
    $question = fn (string $start, string $end): string => "tr(\"{{ lang._('" . $start . ' When a tunnel restarts, '
        . 'Unbound\\\'s queries to %s can leave by the WAN unencrypted, unless rules of your own stop them. To let the '
        . 'plugin\\\'s rules stop them, turn ' . $end . " on.') }}\")";
    uu_check($t, 'page: the question\'s two texts, for log only and for no rules',
        str_contains($script, "var text = mode === 'log'\n                    ? "
            . $question('The plugin\\\'s rules only log.', 'Enabled') . "\n                    : "
            . $question('The plugin writes no rules.', 'Create and Enabled') . ";\n"));
    uu_check($t, 'page: going live without rules that block asks first; nothing is saved before the answer, and Apply '
        . 'is off until the settings are saved or not',
        str_contains($script, "if (bareMode() === null || bareSaved) {\n                    save();\n"
            . "                } else {\n                    askBare(save, function () { dfObj.reject(); });")
        && str_contains($script, "var button = \$('#reconfigureAct').prop('disabled', true);\n"
            . "                dfObj.always(function () { button.prop('disabled', false); });\n")
        && substr_count($script, "'/api/unboundupstream/settings/set'") === 1
        && str_contains($script, 'closable: false,'));
    /* the grid's apply handler as a whole: reconfigure; on its success the Apply bar no longer pending, else a warning
     * with the reply's text set as text; the status refreshed either way */
    $applyHandler = <<<'VOLT'
        $(document).on('settings-changed', function () {
            ajaxCall('/api/unboundupstream/service/reconfigure', {}, function (data, status) {
                if (status === 'success' && data && String(data.status).toLowerCase().trim() === 'ok') {
                    /* applied: the Apply bar no longer shows changes as pending, as after core's own Apply */
                    $('#change_message_base_form').hide()
                        .parent('.alert').addClass('content-box').removeClass('alert-info');
                } else {
                    BootstrapDialog.show({
                        type: BootstrapDialog.TYPE_WARNING,
                        title: asText(tr("{{ lang._('Error reconfiguring service.') }}")),
                        message: $('<div/>').text(plain(data
                            && (data.status_msg || data.status || data.errorMessage))),
                        draggable: true
                    });
                }
                refreshState();
            });
        });
VOLT;
    /* the grid's row delete and delete-selected: all their rows in one call, settings-changed only when the reply
     * says deleted */
    $deleteCommand = <<<'VOLT'
        var deleteResolvers = function (ids, question) {
            if (ids.length === 0) {
                return;
            }
            stdDialogRemoveItem(asText(question), function () {
                ajaxCall('/api/unboundupstream/settings/del_resolver/' + ids.join(','), {}, function (data, status) {
                    $('#{{ formGridResolver['table_id'] }}').bootgrid('reload');
                    if (status === 'success' && data && data.result === 'deleted') {
                        $(document).trigger('settings-changed');
                    }
                });
            });
        };
VOLT;
    $deleteCommands = <<<'VOLT'
            commands: {
                delete: {
                    method: function (event, cell, uuid) {
                        event.stopPropagation();
                        deleteResolvers([uuid || $(event.currentTarget).data('row-id')],
                            tr("{{ lang._('Remove this per-member resolver?') }}"));
                    }
                },
                'delete-selected': {
                    method: function (event) {
                        event.stopPropagation();
                        deleteResolvers($('#{{ formGridResolver['table_id'] }}').bootgrid('getSelectedRows') || [],
                            tr("{{ lang._('Remove the selected per-member resolvers?') }}"));
                    }
                }
            }
VOLT;
    uu_check($t, '(l5) a row the grid saves or deletes is applied at once through the reconfigure Apply runs: the '
        . 'whole handler, its success and failure paths and the status refresh; and the page says so',
        str_contains($view, $applyHandler . "\n")
        && str_contains($view, "            {{ lang._('Each row is applied as soon as it is saved or deleted; the "
            . "settings above still need Apply.') }}\n"));
    uu_check($t, 'a refused delete is not applied, and a saved one always is: the row delete and delete-selected '
        . 'send all their rows in one call and fire settings-changed only when the reply says deleted',
        str_contains($view, $deleteCommand . "\n") && str_contains($view, $deleteCommands . "\n"));
    $inc = '/usr/local/etc/inc/plugins.inc.d/unboundupstream.inc';
    uu_check($t, 'the hook file is installed (overlay the tree first)', is_readable($inc));
    if (!is_readable($inc)) {
        return uu_tally_report('wiring', $t);
    }
    require_once 'config.inc';
    require_once 'util.inc';
    require_once 'plugins.inc';
    require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
    require_once $inc;

    /* the resolver grid's ids and columns, as core's getFormGrid() builds them from the installed dialog form for the
     * page controller: the hidden ID, then the dialog's Member and Resolver, the fields the search's rows carry */
    uu_check($t, 'the resolver grid\'s ids and columns are getFormGrid\'s over dialogResolver.xml: the hidden ID, then '
        . 'Member and Resolver',
        uu_try_case(function (): bool {
            $grid = (new \OPNsense\UnboundUpstream\IndexController())->getFormGrid('dialogResolver');
            return $grid['table_id'] === 'dialogResolver' && $grid['edit_dialog_id'] === 'dialog_dialogResolver'
                && array_map(fn (array $f): array => [$f['column-id'], $f['label'], $f['visible']], $grid['fields'])
                    === [['uuid', 'ID', 'false'], ['gateway', 'Member', 'true'], ['address', 'Resolver', 'true']];
        }));

    /* the settings model tests addresses with the scripts' library, and a copy of it with no library beside it throws
     * an exception (which the hooks catch) rather than dying on a require */
    uu_check($t, 'model: the class has no address code of its own',
        uu_scratch_case(function (string $dir): bool {
            $model = '/usr/local/opnsense/mvc/app/models/OPNsense/UnboundUpstream/UnboundUpstream.php';
            $snapshot = '/usr/local/opnsense/scripts/OPNsense/UnboundUpstream/lib/snapshot.php';
            $modelText = is_readable($model) ? (string)file_get_contents($model) : '';
            $snapshotText = is_readable($snapshot) ? (string)file_get_contents($snapshot) : '';
            $class = \OPNsense\UnboundUpstream\UnboundUpstream::class;
            $copy = $dir . '/mvc/app/models/OPNsense/UnboundUpstream';
            if (!mkdir($copy, 0700, true) || !copy($model, $copy . '/UnboundUpstream.php')
                || !copy(dirname($model) . '/UnboundUpstream.xml', $copy . '/UnboundUpstream.xml')) {
                throw new RuntimeException("cannot copy the model to $copy");
            }
            $code = 'require_once "/usr/local/opnsense/mvc/script/load_phalcon.php"; '
                . 'try { require ' . var_export($copy . '/UnboundUpstream.php', true) . '; echo "loaded", PHP_EOL; } '
                . 'catch (\Throwable $e) { echo "caught ", get_class($e), ": ", $e->getMessage(), PHP_EOL; }';
            $out = [];
            $rc = 1;
            exec('/usr/local/bin/php -d log_errors=0 -r ' . escapeshellarg($code) . ' 2>&1', $out, $rc);
            $checks = [
                'the installed model is read' => $modelText !== '' && $snapshotText !== '',
                'no inet_pton( in the model' => !str_contains($modelText, 'inet_pton('),
                'no colon test in the model' => !str_contains($modelText, "str_contains(\$network, ':')"),
                'no isIPInCIDR in the model' => !str_contains($modelText, 'isIPInCIDR'),
                'the class loads' => class_exists($class),
                'no failClosedProblems' => !method_exists($class, 'failClosedProblems'),
                'no hostBitsProblems' => !method_exists($class, 'hostBitsProblems'),
                'no hostBitsSet' => !method_exists($class, 'hostBitsSet'),
                'no colon test in snapshot.php' => !str_contains($snapshotText, "str_contains(\$network, ':')")
                    && !str_contains($snapshotText, "str_contains(\$addr, ':')"),
                'a copy without the library throws' => $rc === 0 && $out === ['caught RuntimeException: plugin library '
                    . 'missing: ' . $dir . '/scripts/OPNsense/UnboundUpstream/lib/views.php'],
            ];
            foreach (array_keys(array_filter($checks, fn (bool $ok): bool => !$ok)) as $failed) {
                printf("  failed: %s\n", $failed);
            }
            if (!$checks['a copy without the library throws']) {
                printf("  the copy's php exited %d: %s\n", $rc, implode(' | ', $out));
            }
            return !in_array(false, $checks, true);
        }));

    $hooks = unboundupstream_configure();
    ksort($hooks);
    uu_check($t, 'configure registers the hooks Unbound uses and the monitor hook with two arguments',
        $hooks === ['bootup' => ['unboundupstream_queue'], 'dns' => ['unboundupstream_queue'],
            'local' => ['unboundupstream_queue'], 'monitor' => ['unboundupstream_queue_monitor:2'],
            'newwanip' => ['unboundupstream_queue'], 'unbound_start' => ['unboundupstream_queue']]);
    uu_check($t, 'syslog registers the plugin log under its own program name',
        unboundupstream_syslog() === ['unboundupstream' => ['facility' => [UU_SYSLOG_IDENT]]]);

    /* the menu: the settings page right after Query Forwarding, the log right after Unbound's own Log File */
    $menu = uu_test_unbound_menu('/usr/local/opnsense/mvc/app/models/OPNsense/Unbound/Menu/Menu.xml')
        + uu_test_unbound_menu('/usr/local/opnsense/mvc/app/models/OPNsense/UnboundUpstream/Menu/Menu.xml');
    asort($menu);
    $names = array_keys($menu);
    $after = fn (string $name): ?string => ($i = array_search($name, $names, true)) === false ? null
        : ($names[$i + 1] ?? null);
    uu_check($t, 'menu: Upstream via Gateway follows Query Forwarding and its log follows Log File, no order shared',
        $after('Forward') === 'UnboundUpstream' && $after('LogFile') === 'UnboundUpstreamLog'
        && count(array_unique($menu)) === count($menu));

    /* The status privilege reads the state and nothing else; the page privilege keeps everything */
    $aclXml = simplexml_load_file('/usr/local/opnsense/mvc/app/models/OPNsense/UnboundUpstream/ACL/ACL.xml');
    $patterns = function (string $priv) use ($aclXml): array {
        return $aclXml === false ? [] : array_map('strval', $aclXml->xpath("/acl/{$priv}/patterns/pattern") ?: []);
    };
    $acl = new \OPNsense\Core\ACL();
    $allows = function (string $priv, string $url) use ($acl, $patterns): bool {
        foreach ($patterns($priv) as $mask) {
            if ($acl->urlMatch($url, $mask)) {
                return true;
            }
        }
        return false;
    };
    $writes = ['/api/unboundupstream/service/stop', '/api/unboundupstream/service/start',
        '/api/unboundupstream/service/reconfigure', '/api/unboundupstream/service/status',
        '/api/unboundupstream/settings/set', '/api/unboundupstream/settings/get', '/ui/unboundupstream',
        '/api/diagnostics/log/core/unboundupstream', '/api/unboundupstream/settings/search_resolver',
        '/api/unboundupstream/settings/get_resolver', '/api/unboundupstream/settings/add_resolver',
        '/api/unboundupstream/settings/set_resolver', '/api/unboundupstream/settings/del_resolver'];
    uu_check($t, 'ACL: the status privilege allows service/state and none of the other plugin endpoints',
        $allows('page-status-unboundupstream', '/api/unboundupstream/service/state')
        && array_filter($writes, fn (string $u): bool => $allows('page-status-unboundupstream', $u)) === []);
    uu_check($t, 'ACL: the page privilege still allows the state and every other plugin endpoint',
        $allows('page-services-unboundupstream', '/api/unboundupstream/service/state')
        && array_filter($writes, fn (string $u): bool => !$allows('page-services-unboundupstream', $u)) === []);

    /* configd serves each action of the plugin to the groups wheel and wwwonly alone: root (cron, the hooks, a shell)
     * and the web GUI's user, whichever of the two it runs as. The installed file is read as configd reads it: a
     * [section] line, then its key:value lines. No action has a description, since core offers an action that has
     * one as a scheduled job (System: Settings: Cron) and runs such a job as nobody, whom the groups refuse */
    $actionsFile = '/usr/local/opnsense/service/conf/actions.d/actions_unboundupstream.conf';
    $actionsText = is_readable($actionsFile) ? (string)file_get_contents($actionsFile) : '';
    $actionGroups = [];
    $described = [];
    $section = null;
    foreach (preg_split('/\R/', $actionsText) ?: [] as $line) {
        if (preg_match('/^\[([^\]]+)\]$/', $line, $m) === 1) {
            $section = $m[1];
            $actionGroups[$section] = [];
        } elseif ($section !== null && str_starts_with($line, 'allowed_groups:')) {
            $actionGroups[$section][] = substr($line, strlen('allowed_groups:'));
        } elseif ($section !== null && str_starts_with($line, 'description:')) {
            $described[] = $section;
        }
    }
    uu_check($t, 'configd: each of the plugin\'s seven actions (start, restart, reload, stop, status, state, evaluate) '
        . 'names allowed_groups wheel,wwwonly, once',
        $actionGroups === array_fill_keys(['start', 'restart', 'reload', 'stop', 'status', 'state', 'evaluate'],
            ['wheel,wwwonly']));
    uu_check($t, 'configd: no action of the plugin has a description, so core offers none as a scheduled job, which it '
        . 'would run as nobody',
        $actionsText !== '' && $described === []);

    /* a read-only user (user-config-readonly) changes nothing through the service API: each of the four stock actions
     * that run a configd action refuses first and only then hands over to core's own. The status call stays open to
     * such a user, and with it to a poller whose key holds the status privilege alone */
    $serviceFile = '/usr/local/opnsense/mvc/app/controllers/OPNsense/UnboundUpstream/Api/ServiceController.php';
    $serviceText = is_readable($serviceFile) ? (string)file_get_contents($serviceFile) : '';
    $unguarded = array_values(array_filter(['startAction', 'stopAction', 'restartAction', 'reconfigureAction'],
        fn (string $action): bool => !str_contains($serviceText, "\n    public function {$action}(): array\n    {\n"
            . "        \$this->throwReadOnly();\n        return parent::{$action}();\n    }\n")));
    uu_check($t, 'service API: start, stop, restart and reconfigure each refuse a read-only user before they call '
        . 'core\'s own action',
        $serviceText !== '' && $unguarded === []);
    $stateBody = preg_match('/\n    public function stateAction\(\): array\n    \{\n(.*?)\n    \}\n/s', $serviceText,
        $m) === 1 ? $m[1] : null;
    uu_check($t, 'service API: the status call takes no read-only guard: state runs configd\'s state action and '
        . 'nothing else, and status is core\'s own',
        $stateBody !== null && !str_contains($stateBody, 'throwReadOnly')
        && substr_count($stateBody, 'configdRun(') === 1
        && str_contains($stateBody, "configdRun('unboundupstream state')")
        && !str_contains($serviceText, 'function statusAction('));

    /* (l5) the five resolver actions, run as the API runs them over rows added to the controller's model in memory
     * only, with the controller's save counted instead of run (the controller's own validation and actions, only save()
     * replaced), so no case and no broken action writes config.xml: search lists a row with its member's name, get
     * reads it, add and set refuse what fails validation, del finds no row by an unknown id. Then, with the plugin
     * enabled on wg_test_grp in memory, every row change is checked against the whole model as a Save is: a
     * non-member's row, a second row for one gateway (the message lands on the other row) and a delete that leaves a
     * member with no resolver are refused unsaved; a member's row and a delete that leaves the model valid are saved.
     * The stub has no write path; config.xml's md5 across the block is the guard that fails should anything write it,
     * naming the backup the write left and the restore of the VM's snapshot that must come first */
    $ctl = null;
    $config = '/conf/config.xml';
    $configBefore = md5_file($config);
    $configChanged = null;
    $saved = ['server' => $_SERVER, 'post' => $_POST, 'request' => $_REQUEST];
    $controller = fn (): object => new class extends \OPNsense\UnboundUpstream\Api\SettingsController {
        public int $saves = 0;

        protected function save($validateFullModel = false, $disable_validation = false)
        {
            $this->saves++;
            return ['result' => 'saved'];
        }
    };
    $model = fn (object $c): object => (new ReflectionMethod($c, 'getModel'))->invoke($c);
    $addRow = function (object $c, string $gateway) use ($model): string {
        $node = $model($c)->resolvers->resolver->Add();
        $node->setNodes(['gateway' => $gateway, 'address' => '10.2.0.1']);
        return (string)$node->getAttribute('uuid');
    };
    /* a POST of $post to $call, the config lock released after it as the end of a request releases it; a
     * UserException's message is the reply's refused */
    $post = function (array $post, callable $call): array {
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $_POST = $post;
        $_REQUEST = $post;
        try {
            return $call();
        } catch (\OPNsense\Base\UserException $e) {
            return ['refused' => $e->getMessage()];
        } finally {
            \OPNsense\Core\Config::getInstance()->unlock();
            $_POST = [];
            $_REQUEST = [];
        }
    };
    try {
        $c = $controller();
        $c->request = new \OPNsense\Mvc\Request();
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_POST = [];
        $_REQUEST = [];
        $gwUuid = '';
        $gwName = '';
        foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $key => $gw) {
            $gwUuid = (string)$key;
            $gwName = $gw->name->getValue();
            break;
        }
        $node = $model($c)->resolvers->resolver->Add();
        $node->setNodes(['gateway' => $gwUuid, 'address' => '192.0.2.10']);
        $row = (string)$node->getAttribute('uuid');
        $cn = $controller();
        $cn->request = $c->request;
        $ctl = ['row' => $row, 'gateway' => $gwUuid, 'name' => $gwName, 'search' => $c->searchResolverAction(),
                'get' => $c->getResolverAction($row), 'new' => $cn->getResolverAction()];
        /* the grid's search box finds a row by its member's name and by its address */
        foreach (['byName' => $gwName, 'byAddress' => '192.0.2.10', 'byNothing' => '198.51.100.99'] as $k => $phrase) {
            $_REQUEST = ['searchPhrase' => $phrase];
            $ctl[$k] = array_column($c->searchResolverAction()['rows'], 'uuid');
        }
        $_REQUEST = [];
        /* each request on its own controller, as the web server runs them: a new row's fields (get with no id) and a
         * refused add leave their row in the model of the request that made it */
        $ca = $controller();
        $ca->request = $c->request;
        $ctl['add'] = $post(['resolver' => ['gateway' => '', 'address' => 'not an address']],
            fn (): array => $ca->addResolverAction());
        $ctl['set'] = $post(['resolver' => ['address' => 'not an address']],
            fn (): array => $c->setResolverAction($row));
        $cd = $controller();
        $cd->request = $c->request;
        $ctl['del'] = $post([], fn (): array => $cd->delResolverAction('00000000-0000-4000-8000-000000000000'));
        $ctl['saves'] = $c->saves + $ca->saves + $cd->saves;

        /* the group's members and a gateway that is none */
        $groupUuid = '';
        $memberNames = [];
        foreach ((new \OPNsense\Routing\GatewayGroups())->gateway_group->iterateItems() as $key => $g) {
            if ($g->name->getValue() === 'wg_test_grp') {
                $groupUuid = (string)$key;
                foreach (['item', 'item2', 'item3', 'item4', 'item5'] as $tier) {
                    foreach (explode(',', $g->$tier->getValue()) as $entry) {
                        $memberNames[] = explode('|', $entry)[0];
                    }
                }
            }
        }
        $byName = [];
        foreach ((new \OPNsense\Routing\Gateways())->gateway_item->iterateItems() as $key => $gw) {
            $byName[$gw->name->getValue()] = (string)$key;
        }
        $outsider = (string)(array_values(array_diff(array_keys($byName), $memberNames))[0] ?? '');
        $enabled = function (string $default) use ($controller, $model, $groupUuid): object {
            $e = $controller();
            $e->request = new \OPNsense\Mvc\Request();
            $m = $model($e);
            $m->enabled->setValue('1');
            $m->gateway_group->setValue($groupUuid);
            $m->resolver->setValue($default);
            return $e;
        };
        $a = $byName['wg-test-429'] ?? '';
        $b = $byName['wg-test-529'] ?? '';
        $ctl['outsider'] = $outsider;
        $e1 = $enabled('10.2.0.1');
        $ctl['nonMember'] = [$post(['resolver' => ['gateway' => $byName[$outsider] ?? '', 'address' => '10.2.0.1']],
            fn (): array => $e1->addResolverAction()), $e1->saves];
        $e2 = $enabled('10.2.0.1');
        $ctl['member'] = [$post(['resolver' => ['gateway' => $a, 'address' => '10.2.0.1']],
            fn (): array => $e2->addResolverAction()), $e2->saves];
        $e3 = $enabled('10.2.0.1');
        $r1 = $addRow($e3, $a);
        $addRow($e3, $b);
        $ctl['second'] = [$post(['resolver' => ['gateway' => $b]], fn (): array => $e3->setResolverAction($r1)),
            $e3->saves];
        $e4 = $enabled('');
        $r4 = $addRow($e4, $a);
        $addRow($e4, $b);
        $ctl['noResolver'] = [$post([], fn (): array => $e4->delResolverAction($r4)), $e4->saves];
        $e5 = $enabled('10.2.0.1');
        $r5 = $addRow($e5, $a);
        $ctl['delete'] = [$post([], fn (): array => $e5->delResolverAction($r5)), $e5->saves];
        $e6 = $enabled('10.2.0.1');
        $ids = $addRow($e6, $a) . ',' . $addRow($e6, $b);
        $ctl['deleteTwo'] = [$post([], fn (): array => $e6->delResolverAction($ids)), $e6->saves,
            iterator_count($model($e6)->resolvers->resolver->iterateItems())];
        $e7 = $enabled('');
        $r7 = $addRow($e7, $a);
        $addRow($e7, $b);
        $addRow($e7, $byName[$outsider] ?? '');
        $ctl['twoRefusals'] = [$post([], fn (): array => $e7->delResolverAction($r7)), $e7->saves];
        $e8 = $enabled('10.2.0.1');
        $addRow($e8, $byName[$outsider] ?? '');
        $addRow($e8, $byName[$outsider] ?? '');
        $ctl['onceEach'] = [$post(['resolver' => ['gateway' => $a, 'address' => '10.2.0.1']],
            fn (): array => $e8->addResolverAction()), $e8->saves];
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
        \OPNsense\Core\Config::getInstance()->unlock();
    } finally {
        $_SERVER = $saved['server'];
        $_POST = $saved['post'];
        $_REQUEST = $saved['request'];
        $configChanged = md5_file($config) !== $configBefore;
        if ($configChanged) {
            $plugin = @simplexml_load_file($config);
            $backups = \OPNsense\Core\Config::getInstance()->getBackups();
            printf("  %s\n", uu_test_config_written_line(
                (string)($plugin === false ? 'unreadable' : $plugin->OPNsense->UnboundUpstream->asXML()),
                (string)($backups[0] ?? 'none listed')));
        }
    }
    uu_check($t, '(l5) config.xml was not written by the resolver actions', $configChanged === false);
    $written = uu_test_config_written_line("<UnboundUpstream>\n  <enabled>1</enabled>\n</UnboundUpstream>",
        '/conf/backup/config-1793000000.0001.xml');
    uu_check($t, '(l5) the guard\'s line, should it fire, names the backup the write left and the restore of the '
        . 'VM\'s snapshot that must come before anything else',
        str_contains($written, "the write's backup is /conf/backup/config-1793000000.0001.xml")
        && str_contains($written, "restore the test VM's snapshot before anything else runs")
        && str_contains($written, '<UnboundUpstream> <enabled>1</enabled> </UnboundUpstream>'));
    $gwOption = $ctl['get']['resolver']['gateway'][$ctl['gateway'] ?? ''] ?? null;
    uu_check($t, '(l5) search_resolver lists the row with its member\'s name and address and searches both; '
        . 'get_resolver reads it, and with no id a new row\'s fields',
        $ctl !== null && $ctl['gateway'] !== ''
        && ($ctl['search']['rows'] ?? null) === [['uuid' => $ctl['row'], 'gateway' => $ctl['gateway'],
            '%gateway' => $ctl['name'], 'address' => '192.0.2.10']]
        && $ctl['byName'] === [$ctl['row']] && $ctl['byAddress'] === [$ctl['row']] && $ctl['byNothing'] === []
        && $gwOption === ['value' => $ctl['name'], 'selected' => 1]
        && ($ctl['get']['resolver']['address'] ?? null) === '192.0.2.10'
        && array_keys($ctl['new']['resolver'] ?? []) === ['gateway', 'address']
        && ($ctl['new']['resolver']['address'] ?? null) === '');
    $refused = $ctl !== null
        && ($ctl['add']['result'] ?? null) === 'failed'
        && array_keys($ctl['add']['validations'] ?? []) === ['resolver.gateway', 'resolver.address']
        && ($ctl['set'] ?? null) === ['result' => 'failed',
            'validations' => ['resolver.address' => 'Enter a single IPv4 or IPv6 address.']]
        && ($ctl['del'] ?? null) === ['result' => 'not found'] && ($ctl['saves'] ?? null) === 0;
    if ($ctl !== null && !$refused) {
        printf("  add %s, set %s, del %s, saves %s\n", json_encode($ctl['add'] ?? null),
            json_encode($ctl['set'] ?? null), json_encode($ctl['del'] ?? null), json_encode($ctl['saves'] ?? null));
    }
    uu_check($t, '(l5) add_resolver and set_resolver refuse a row that fails validation, naming its fields; '
        . 'del_resolver finds no row by an unknown id; nothing is saved', $refused);
    $outsider = $ctl['outsider'] ?? '';
    $nonMember = $outsider !== ''
        && ($ctl['nonMember'] ?? null) === [['result' => 'failed', 'validations' => ['resolver.gateway' =>
            'Gateway ' . $outsider . ' is not a member of the selected group.']], 0]
        && ($ctl['member'][0]['result'] ?? null) === 'saved' && ($ctl['member'][1] ?? null) === 1;
    $wholeModel = ($ctl['second'] ?? null) === [['result' => 'failed', 'validations' => ['resolver.gateway' =>
            'Gateway wg-test-529 has more than one resolver row.']], 0]
        && ($ctl['noResolver'] ?? null) === [['refused' =>
            'Enter the default resolver address, or one for every member of the group.'], 0]
        && ($ctl['delete'] ?? null) === [['result' => 'deleted'], 1]
        && $configChanged === false;
    $notMember = 'Gateway ' . $outsider . ' is not a member of the selected group.';
    $several = ($ctl['deleteTwo'] ?? null) === [['result' => 'deleted'], 1, 0]
        && ($ctl['twoRefusals'] ?? null) === [['refused' => $notMember . "\n"
            . 'Enter the default resolver address, or one for every member of the group.'], 0]
        && ($ctl['onceEach'] ?? null) === [['result' => 'failed', 'validations' => ['resolver.gateway' =>
            [$notMember, 'Gateway ' . $outsider . ' has more than one resolver row.']]], 0];
    if ($ctl !== null && (!$nonMember || !$wholeModel || !$several)) {
        foreach (['nonMember', 'member', 'second', 'noResolver', 'delete', 'deleteTwo', 'twoRefusals', 'onceEach']
            as $k) {
            printf("  %s: %s\n", $k, json_encode($ctl[$k] ?? null));
        }
    }
    uu_check($t, '(l5) enabled: a delete of two rows in one call deletes both with one save; a refused delete names '
        . 'every distinct refusal, one per line; another row\'s message repeated is shown once', $several);
    uu_check($t, '(l5) enabled: a grid add of a non-member\'s row is refused on its gateway, as a Save refuses it, and '
        . 'nothing is saved; a member\'s row is saved', $nonMember);
    uu_check($t, '(l5) enabled: a row changed to another row\'s gateway is refused (the message is the other row\'s, '
        . 'shown on this one\'s gateway), and a delete that leaves a member with no resolver is refused; neither is '
        . 'saved, while a delete that leaves the model valid is; config.xml is unchanged', $wholeModel);

    /* a setting another model holds refuses a row change as it refuses a Save: Unbound's Outgoing Network Interfaces,
     * set in the configuration object only and put back, blocks a member's row add (named on its gateway, by the
     * settings form's label of the field it lands on) and a delete; neither saves, and config.xml's md5 is the guard.
     * The config lock is taken before the change, since an action's own lock() would reload config.xml over it */
    $outgoing = "Unbound's Outgoing Network Interfaces is set: the resolver's queries would not leave from the tunnel's "
        . 'own address.';
    $outgoingSet = function (callable $call): array {
        \OPNsense\Core\Config::getInstance()->lock();
        $unbound = new \OPNsense\Unbound\Unbound();
        $stored = $unbound->general->outgoing_interface->getValue();
        try {
            $unbound->general->outgoing_interface->setValue('lan');
            $unbound->serializeToConfig(false, true);
            return $call();
        } finally {
            $unbound = new \OPNsense\Unbound\Unbound();
            $unbound->general->outgoing_interface->setValue($stored);
            $unbound->serializeToConfig(false, true);
            \OPNsense\Core\Config::getInstance()->unlock();
        }
    };
    $other = null;
    $otherBefore = md5_file($config);
    try {
        $o1 = $enabled('10.2.0.1');
        $add = $outgoingSet(fn (): array => $post(['resolver' => ['gateway' => $a, 'address' => '10.2.0.1']],
            fn (): array => $o1->addResolverAction()));
        $o2 = $enabled('10.2.0.1');
        $r = $addRow($o2, $a);
        $del = $outgoingSet(fn (): array => $post([], fn (): array => $o2->delResolverAction($r)));
        $other = ['add' => $add, 'del' => $del, 'saves' => $o1->saves + $o2->saves];
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        $otherChanged = md5_file($config) !== $otherBefore;
        if ($otherChanged) {
            $plugin = @simplexml_load_file($config);
            $backups = \OPNsense\Core\Config::getInstance()->getBackups();
            printf("  %s\n", uu_test_config_written_line(
                (string)($plugin === false ? 'unreadable' : $plugin->OPNsense->UnboundUpstream->asXML()),
                (string)($backups[0] ?? 'none listed')));
        }
    }
    $blocked = $other !== null && !$otherChanged
        && $other['add'] === ['result' => 'failed', 'validations' => ['resolver.gateway' => 'Enable: ' . $outgoing]]
        && str_contains((string)($other['del']['refused'] ?? ''), $outgoing) && $other['saves'] === 0;
    if ($other !== null && !$blocked) {
        printf("  %s\n", json_encode($other));
    }
    uu_check($t, 'controller: a refusal of another setting blocks a row\'s add and delete, labelled', $blocked);

    /* a setting's message that refuses a row names the setting, by the settings form's own label */
    $labels = (string)shell_exec('/usr/local/bin/php -d log_errors=0 -r ' . escapeshellarg(
        'require_once "/usr/local/opnsense/mvc/script/load_phalcon.php";'
        . '$c = "\\OPNsense\\UnboundUpstream\\Api\\SettingsController";'
        . 'echo json_encode([$c::settingLabel("failback_delay"), $c::settingLabel("gateway_group"),'
        . '$c::settingLabel("resolver"), $c::settingLabel("resolvers.resolver.x.address")]);'));
    uu_check($t, '(l5) a setting\'s message in the dialog is prefixed with that setting\'s label on the settings form; a '
        . 'row\'s is not', $labels === '["Failback delay (seconds)","Gateway group","Default resolver",null]');

    /* program() is an unanchored regex, and core's resolver log filter is program("unbound") */
    $conf = '/usr/local/etc/syslog-ng.conf.d/syslog-ng-local.conf';
    $filters = uu_test_program_filters(is_readable($conf) ? (string)file_get_contents($conf) : '');
    $selects = fn (string $pattern): bool => preg_match('~' . str_replace('~', '\~', $pattern) . '~', UU_SYSLOG_IDENT) === 1;
    $others = [];
    foreach ($filters as $name => $patterns) {
        foreach ($patterns as $pattern) {
            if ($name !== 'f_local_unboundupstream' && $selects($pattern)) {
                $others[] = "{$name} program(\"{$pattern}\")";
            }
        }
    }
    uu_check($t, 'only the plugin\'s own log filter selects its program name' . ($others === [] ? '' : ' (also: ' . implode(', ', $others) . ')'),
        in_array(true, array_map($selects, $filters['f_local_unboundupstream'] ?? []), true) && $others === []);

    $mark = 'uu-wiring-' . bin2hex(random_bytes(4));
    uu_log("{$mark} from evaluate");
    uu_logger("{$mark} from a hook");
    $deadline = hrtime(true) + 5000000000;
    while (substr_count(uu_test_log_dir('unboundupstream'), $mark) < 2 && hrtime(true) < $deadline) {
        usleep(200000);
    }
    uu_check($t, 'both log paths (openlog in evaluate, logger in hooks) reach the plugin log and not the resolver log',
        substr_count(uu_test_log_dir('unboundupstream'), $mark) === 2 && !str_contains(uu_test_log_dir('resolver'), $mark));
    uu_check($t, 'the hook file cleans what it logs with the same function as the scripts',
        uu_try_case(fn (): bool => unboundupstream_clean("a\x1bb\nc") === 'a?b; c'
            && unboundupstream_clean('plain') === 'plain'));
    /* A php whose open_basedir admits only core's inc directory loads the hook file but cannot read
     * lib/logline.php, as when the library is missing: the hook's own prefix stays, only the message is withheld */
    $code = 'require "' . $inc . '"; echo unboundupstream_error_line("cron: cannot read the settings: ", '
        . '"secret\nsecond line"), PHP_EOL, unboundupstream_error_line("render hook failed: ", "a\x1bb"), PHP_EOL;';
    $out = (string)shell_exec('/usr/local/bin/php -d log_errors=0 -d display_errors=0 -d open_basedir='
        . escapeshellarg(dirname($inc)) . ' -r ' . escapeshellarg($code));
    $withheld = 'message withheld, the plugin library is missing';
    if ($out !== "cron: cannot read the settings: $withheld\nrender hook failed: $withheld\n") {
        printf("  without the library: %s\n", preg_replace('/[^\x20-\x7e]/', '?', substr($out, 0, 400)));
    }
    uu_check($t, 'without the plugin library a hook\'s error line keeps its prefix and withholds only the message',
        $out === "cron: cannot read the settings: $withheld\nrender hook failed: $withheld\n");
    uu_check($t, 'with the library the error line is the prefix and the cleaned message',
        uu_try_case(fn (): bool => unboundupstream_error_line('cron: cannot read the settings: ', "a\x1bb\nc")
            === 'cron: cannot read the settings: a?b; c'));
    uu_check($t, 'cron is empty while the plugin is disabled', unboundupstream_cron() === []);
    uu_check($t, 'services is empty while the plugin is disabled', unboundupstream_services() === []);

    /* (r9) core lists the automatic rules from the web server's process, which cannot search the root-only run
     * directory: there the state reads as missing, with no problem, so the render's footprint read has nothing to log
     * and the listing shows the setting's rules only */
    $aside = UU_STATE_PATH . '.r9';
    $had = file_exists(UU_STATE_PATH);
    $saved = $had ? (string)file_get_contents(UU_STATE_PATH) : null;
    $r9 = null;
    try {
        uu_run_dir();
        uu_test_state_aside(UU_STATE_PATH, $aside, function (callable $place) use (&$r9): void {
            $recorded = uu_state_new();
            $recorded['addresses'] = ['192.0.2.1' => ['route' => null, 'forwarded' => false, 'released_at' => null]];
            $place($recorded);
            /* one line per read, so a php that dies on the second still shows the first */
            $code = 'require "/usr/local/opnsense/scripts/OPNsense/UnboundUpstream/lib/render.php"; '
                . 'echo json_encode(uu_state_read(UU_STATE_PATH)), PHP_EOL; '
                . 'echo json_encode(uu_wanted_from(fn () => ["mode" => "block", "default" => "", "rows" => [], '
                . '"gateways" => null], fn () => [], UU_STATE_PATH)), PHP_EOL;';
            $out = (string)shell_exec('/usr/bin/su -m nobody -c '
                . escapeshellarg('/usr/local/bin/php -d log_errors=0 -r ' . escapeshellarg($code)) . ' 2>&1');
            $lines = explode("\n", $out);
            $r9 = ['root' => uu_state_read(UU_STATE_PATH), 'out' => $out,
                   'nobody' => [json_decode($lines[0], true), json_decode($lines[1] ?? '', true)]];
            $r9['root_wanted'] = uu_wanted_from(fn (): array => ['mode' => UU_RULES_BLOCK, 'default' => '',
                'rows' => [], 'gateways' => null], fn (): array => [], UU_STATE_PATH);
        }, 'rename');
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    }
    $fresh = json_decode((string)json_encode(uu_state_new()), true);
    $nobody = $r9['nobody'] ?? [null, null];
    if ($r9 !== null && (!is_array($nobody[0]) || !is_array($nobody[1]))) {
        printf("  as nobody: %s\n", preg_replace('/[^\x20-\x7e]/', '?', substr($r9['out'], 0, 400)));
    }
    uu_check($t, '(r9) as nobody, a state recording a footprint reads as missing: a fresh state and no problem '
        . '(root reads its footprint)',
        array_keys($r9['root']['state']['addresses'] ?? []) === ['192.0.2.1']
        && array_key_exists('problem', $r9['root']) && $r9['root']['problem'] === null
        && is_array($nobody[0]) && array_key_exists('problem', $nobody[0]) && $nobody[0]['problem'] === null
        && ($nobody[0]['state'] ?? null) === $fresh);
    uu_check($t, '(r9) as nobody, the render\'s footprint read gives no footprint and nothing to log; as root, the '
        . 'footprint',
        is_array($nobody[1]) && array_key_exists('footprints', $nobody[1]) && $nobody[1]['footprints'] === []
        && array_key_exists('footprint_problem', $nobody[1]) && $nobody[1]['footprint_problem'] === null
        && ($r9['root_wanted']['footprints'] ?? null) === [['resolver' => '192.0.2.1', 'interface' => '']]);
    uu_check($t, '(r9) the saved state is back as it was', file_exists(UU_STATE_PATH) === $had && !file_exists($aside)
        && ($had ? (string)file_get_contents(UU_STATE_PATH) : null) === $saved);

    /* The state set aside is put back exactly, and a move aside that fails runs nothing and touches nothing */
    $savedState = uu_state_new();
    $savedState['addresses'] = ['192.0.2.7' => ['route' => null, 'forwarded' => false, 'released_at' => null]];
    $mine = uu_state_new();
    $mine['addresses'] = ['192.0.2.1' => ['route' => null, 'forwarded' => false, 'released_at' => null]];
    uu_check($t, 'a move aside that fails: nothing runs, the saved state stays as it was, no aside file',
        uu_scratch_case(function (string $dir) use ($savedState, $mine): bool {
            $path = $dir . '/state.json';
            uu_state_save($path, $savedState);
            $ran = false;
            uu_test_state_aside($path, $path . '.aside', function (callable $place) use (&$ran, $mine): void {
                $ran = true;
                $place($mine);
            }, fn (string $from, string $to): bool => false);
            return !$ran && uu_state_read($path)['state'] === $savedState && !file_exists($path . '.aside');
        }));
    uu_check($t, 'a body that writes its state and throws: the saved state is back, no aside file',
        uu_scratch_case(function (string $dir) use ($savedState, $mine): bool {
            $path = $dir . '/state.json';
            uu_state_save($path, $savedState);
            uu_test_state_aside($path, $path . '.aside', function (callable $place) use ($mine): void {
                $place($mine);
                throw new RuntimeException('test: the body throws');
            }, 'rename');
            return uu_state_read($path)['state'] === $savedState && !file_exists($path . '.aside');
        }));
    uu_check($t, 'no saved state: the body\'s state is removed, nothing is left',
        uu_scratch_case(function (string $dir) use ($mine): bool {
            $path = $dir . '/state.json';
            uu_test_state_aside($path, $path . '.aside', function (callable $place) use ($mine): void {
                $place($mine);
            }, 'rename');
            return !file_exists($path) && !file_exists($path . '.aside');
        }));

    $files = array_map('strval', array_keys(plugins_scan()));
    $unbound = array_search('unbound', $files, true);
    $ours = array_search('unboundupstream', $files, true);
    uu_check($t, 'plugins_scan lists unbound.inc before unboundupstream.inc',
        $unbound !== false && $ours !== false && $unbound < $ours);

    $status = trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream status'));
    uu_check($t, 'configctl status answers with the line the service base class reads (plugin disabled)',
        $status === 'unboundupstream is not running');
    /* Start and stop regenerate cron, so a minute job left behind goes even while disabled */
    $job = '/usr/local/sbin/configctl unboundupstream evaluate';
    $tab = (string)shell_exec('/usr/bin/crontab -l 2>/dev/null');
    $stale = tempnam('/tmp', 'uu_cron');
    if ($stale === false || file_put_contents($stale, $tab . "* * * * * $job\n") === false) {
        uu_check($t, 'a temporary crontab for the stale-job check', false);
        return uu_tally_report('wiring', $t);
    }
    shell_exec('/usr/bin/crontab ' . escapeshellarg($stale));
    unlink($stale);
    $running = trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream status'));
    shell_exec('/usr/local/sbin/configctl unboundupstream stop > /dev/null');
    uu_check($t, 'status reads the minute job, and stop removes a stale one (plugin disabled)',
        $running === 'unboundupstream is running'
        && !str_contains((string)shell_exec('/usr/bin/crontab -l 2>/dev/null'), $job)
        && trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream status')) === 'unboundupstream is not running');

    /* (e2) with the plugin disabled, a state recording a footprint keeps the minute job, so a stop that
     * could not restore is retried; without one the job goes. The evaluate lock is held throughout and both the minute
     * and the minute job's evaluation are at least 20 s away, so no evaluation reads or replaces the hand-written state and no tick of the job
     * runs; the saved state, the crontab and cron's running state are put back as found */
    $e2 = null;
    $e2Aside = UU_STATE_PATH . '.e2';
    $e2Had = file_exists(UU_STATE_PATH);
    $e2Saved = $e2Had ? (string)file_get_contents(UU_STATE_PATH) : null;
    $e2Tab = (string)shell_exec('/usr/bin/crontab -l 2>/dev/null');
    $e2Cron = uu_test_cron_running();
    $e2Lock = false;
    try {
        uu_run_dir();
        $e2Lock = uu_test_evaluate_lock();
        if ($e2Lock === false) {
            throw new RuntimeException('an evaluation held the evaluate lock for 60 s');
        }
        if (!uu_test_clear_of_tick(20)) {
            throw new RuntimeException('the minute job\'s evaluation did not move 20 s away within 60 s');
        }
        uu_test_state_aside(UU_STATE_PATH, $e2Aside, function (callable $place) use (&$e2): void {
            $recorded = uu_state_new();
            $recorded['addresses'] = ['192.0.2.1' => ['route' => null, 'forwarded' => false, 'released_at' => null]];
            $place($recorded);
            $e2 = ['cron_with' => unboundupstream_cron()];
            shell_exec('/usr/local/sbin/configctl cron restart > /dev/null');
            $e2['status_with'] = trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream status'));
            $e2['tab_with'] = (string)shell_exec('/usr/bin/crontab -l 2>/dev/null');
            unlink(UU_STATE_PATH);
            $e2['cron_without'] = unboundupstream_cron();
            shell_exec('/usr/local/sbin/configctl cron restart > /dev/null');
            $e2['status_without'] = trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream status'));
        }, 'rename');
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        if ((string)shell_exec('/usr/bin/crontab -l 2>/dev/null') !== $e2Tab) {
            $found = tempnam('/tmp', 'uu_cron');
            if ($found !== false && file_put_contents($found, $e2Tab) !== false) {
                shell_exec('/usr/bin/crontab ' . escapeshellarg($found));
            }
            if ($found !== false) {
                unlink($found);
            }
        }
        if (uu_test_cron_running() !== $e2Cron) {
            shell_exec('/usr/sbin/service cron ' . ($e2Cron ? 'onestart' : 'onestop') . ' > /dev/null 2>&1');
        }
        if ($e2Lock !== false) {
            fclose($e2Lock);
        }
    }
    /* the minute job starts its evaluation 40 s past the minute, clear of core's jobs at second 0 */
    $minuteJob = [['autocron' => ['/bin/sleep ' . UU_TEST_JOB_SECOND . ' && ' . $job, '*']]];
    if ($e2 !== null && ($e2['cron_with'] !== $minuteJob || $e2['status_with'] !== 'unboundupstream is running')) {
        printf("  with the footprint: cron %s, status '%s', crontab lines with the job: %d\n",
            json_encode($e2['cron_with']), $e2['status_with'], substr_count($e2['tab_with'], $job));
    }
    uu_check($t, '(e2) disabled, a state recording 192.0.2.1 → unboundupstream_cron() returns the minute job, and after a cron restart status reads running',
        $e2 !== null && $e2['cron_with'] === $minuteJob && $e2['status_with'] === 'unboundupstream is running');
    uu_check($t, '(e2) disabled, the state removed → no job, and after a cron restart status reads not running',
        $e2 !== null && ($e2['cron_without'] ?? null) === []
        && ($e2['status_without'] ?? null) === 'unboundupstream is not running');
    uu_check($t, '(e2) the saved state, the crontab and cron\'s running state are back as found',
        file_exists(UU_STATE_PATH) === $e2Had && !file_exists($e2Aside)
        && ($e2Had ? (string)file_get_contents(UU_STATE_PATH) : null) === $e2Saved
        && (string)shell_exec('/usr/bin/crontab -l 2>/dev/null') === $e2Tab && uu_test_cron_running() === $e2Cron);

    /* (s9) a status poll between the upgrade's post-install and the first tick reads 1.3's version 5 file: it prints
     * what 1.3 printed for it, logs nothing, and leaves the file as it was (bytes and modification time). The evaluate
     * lock is held, so no evaluation replaces the hand-written file; the saved state is put back */
    $s9 = null;
    $s9Aside = UU_STATE_PATH . '.s9';
    $s9Had = file_exists(UU_STATE_PATH);
    $s9Saved = $s9Had ? (string)file_get_contents(UU_STATE_PATH) : null;
    $s9Lock = false;
    $s9Script = '/usr/local/opnsense/scripts/OPNsense/UnboundUpstream/evaluate.php';
    try {
        uu_run_dir();
        $s9Lock = uu_test_evaluate_lock();
        if ($s9Lock === false) {
            throw new RuntimeException('an evaluation held the evaluate lock for 60 s');
        }
        uu_test_state_aside(UU_STATE_PATH, $s9Aside, function (callable $place) use (&$s9, $s9Script): void {
            $v5 = [
                'version' => 5, 'mode' => 'tunnel', 'member' => 'wg-a',
                'timers' => ['wg-a' => ['usable_since' => 1200, 'counted' => 45, 'last_at' => 1245,
                    'resolver_failed_until' => null, 'probe_failures' => 0, 'last_down' => null]],
                'control_failures' => 0, 'control_silent_since' => null,
                'last_switch' => ['at' => 1760000000, 'from' => 'fallback', 'to' => 'wg-a', 'reason' => 'member usable'],
                'checks' => ['direct' => null, 'unbound' => null], 'tls_applied' => false, 'blocked' => null,
                'route_installed' => ['kind' => 'member', 'next_hop' => '10.2.0.4', 'if' => 'wg1'],
                'resolver' => '10.2.0.1',
            ];
            $place($v5);
            /* an old modification time, so a rewrite shows even within the clock's second */
            touch(UU_STATE_PATH, time() - 120);
            clearstatcache(true, UU_STATE_PATH);
            $bytes = (string)file_get_contents(UU_STATE_PATH);
            $mtime = filemtime(UU_STATE_PATH);
            $first = 'uu-wiring-s9a-' . bin2hex(random_bytes(4));
            $last = 'uu-wiring-s9b-' . bin2hex(random_bytes(4));
            $wait = function (string $mark): void {
                $deadline = hrtime(true) + 5000000000;
                while (substr_count(uu_test_log_dir('unboundupstream'), $mark) < 1 && hrtime(true) < $deadline) {
                    usleep(200000);
                }
            };
            uu_log($first);
            $wait($first);
            $docs = [];
            for ($i = 0; $i < 2; $i++) {
                $docs[] = json_decode((string)shell_exec('/usr/local/bin/php -d log_errors=0 ' . $s9Script
                    . ' status'), true);
            }
            uu_log($last);
            $wait($last);
            $lines = explode("\n", uu_test_log_dir('unboundupstream'));
            $at = fn (string $mark): int => (int)key(array_filter($lines, fn (string $l): bool => str_contains($l, $mark)));
            clearstatcache(true, UU_STATE_PATH);
            $s9 = ['docs' => $docs, 'between' => array_slice($lines, $at($first) + 1, $at($last) - $at($first) - 1),
                   'same' => (string)file_get_contents(UU_STATE_PATH) === $bytes && filemtime(UU_STATE_PATH) === $mtime];
        }, 'rename');
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        if ($s9Lock !== false) {
            fclose($s9Lock);
        }
    }
    $s9Docs = $s9['docs'] ?? [null, null];
    /* the saved settings' rules decide whether the recorded address has a footprint block: in block only */
    $blocks = uu_settings()['rules_mode'] === UU_RULES_BLOCK;
    if ($s9 !== null && $s9['between'] !== []) {
        printf("  plugin log lines between the marks: %s\n", implode(' | ', array_slice($s9['between'], 0, 3)));
    }
    uu_check($t, '(s9) status twice over a version 5 tunnel-mode file prints its mode, member, last switch and footprint, '
        . 'the same both times',
        is_array($s9Docs[0]) && $s9Docs[0] === $s9Docs[1] && $s9Docs[0]['mode'] === 'tunnel'
        && $s9Docs[0]['member'] === 'wg-a' && $s9Docs[0]['footprint'] === ($blocks ? '10.2.0.1' : null)
        && $s9Docs[0]['last_switch']['to'] === 'wg-a' && $s9Docs[0]['resolver'] === uu_settings()['default']);
    uu_check($t, '(s9) …without a plugin log line between the marks, and the file\'s bytes and modification time unchanged',
        $s9 !== null && $s9['between'] === [] && $s9['same']);
    uu_check($t, '(s9) the saved state is back as it was', file_exists(UU_STATE_PATH) === $s9Had && !file_exists($s9Aside)
        && ($s9Had ? (string)file_get_contents(UU_STATE_PATH) : null) === $s9Saved);

    $s9Doc = is_array($s9Docs[0]) ? $s9Docs[0] : [];
    $entry = $s9Doc['routes']['10.2.0.1'] ?? null;
    $l6 = ($s9Doc['addresses'] ?? null) === ['10.2.0.1'] && array_keys($s9Doc['routes'] ?? []) === ['10.2.0.1']
        && is_array($entry) && array_keys($entry) === ['present', 'gateway', 'interface', 'reject', 'ours', 'flags',
            'footprint']
        && is_array($entry['flags']) && $entry['footprint'] === $blocks;
    if (!$l6) {
        printf("  resolver %s, addresses %s, route %s, routes %s\n", json_encode($s9Doc['resolver'] ?? null),
            json_encode($s9Doc['addresses'] ?? null), json_encode($s9Doc['route'] ?? null),
            json_encode($s9Doc['routes'] ?? null));
    }
    uu_check($t, '(l6) status over the version 5 file: its one address with its route as the status reads one, a '
        . 'footprint while the plugin is disabled, in block', $l6);

    $state = json_decode(trim((string)shell_exec('/usr/local/sbin/configctl unboundupstream state')), true);
    uu_check($t, 'configctl state returns the status JSON', is_array($state) && isset($state['mode'], $state['members'])
        && $state['enabled'] === false);
    uu_check($t, 'configctl state carries the rules with the saved settings\' mode, beside the mode pollers read',
        is_array($state) && in_array($state['mode'] ?? null, ['tunnel', 'fallback'], true)
        && array_keys($state['rules'] ?? []) === ['state', 'problems', 'verified_at', 'mode', 'summary', 'leftovers',
            'rows', 'monitors']
        && $state['rules']['mode'] === uu_settings()['rules_mode']
        && $state['rules_loaded'] === ($state['rules']['state'] === 'loaded'));
    $expected = is_array($state['addresses'] ?? null) ? $state['addresses'] : [];
    if (is_string($state['resolver'] ?? null) && $state['resolver'] !== '' && !in_array($state['resolver'], $expected,
        true)) {
        $expected[] = $state['resolver'];
        sort($expected, SORT_STRING);
    }
    uu_check($t, '(l6) configctl state with the plugin disabled carries routes and addresses, an entry and a route per '
        . 'address the state holds and for the active resolver',
        is_array($state) && array_key_exists('routes', $state) && array_key_exists('addresses', $state)
        && is_array($state['routes']) && is_array($state['addresses'])
        && array_keys($state['routes']) === $expected);

    /* (l6) the status's route is the snapshot's own read: a state holding a monitored gateway's monitor address, which
     * dpinger keeps a host route to, shows that route present with the flags route(8) prints for it, HOST among
     * them. The evaluate lock is held, so no evaluation replaces the hand-written file; the saved state is put back */
    $monitor = '';
    foreach ((new \OPNsense\Routing\Gateways())->gatewaysIndexedByName() as $gw) {
        $address = (string)($gw['monitor'] ?? '');
        if (empty($gw['monitor_disable']) && uu_ip_family($address) === 'inet'
            && uu_parse_route_get((string)shell_exec('/sbin/route -n get -inet ' . escapeshellarg($address)
                . ' 2>/dev/null'))['present']) {
            $monitor = $address;
            break;
        }
    }
    $hostRoute = null;
    $l6Aside = UU_STATE_PATH . '.l6';
    $l6Had = file_exists(UU_STATE_PATH);
    $l6Saved = $l6Had ? (string)file_get_contents(UU_STATE_PATH) : null;
    $l6Lock = false;
    try {
        $l6Lock = $monitor === '' ? false : uu_test_evaluate_lock();
        if ($l6Lock !== false) {
            uu_test_state_aside(UU_STATE_PATH, $l6Aside, function (callable $place) use (&$hostRoute, $monitor,
                $s9Script): void {
                $held = uu_state_new();
                $held['addresses'] = [$monitor => ['route' => null, 'forwarded' => false, 'released_at' => null]];
                $place($held);
                $doc = json_decode((string)shell_exec('/usr/local/bin/php -d log_errors=0 ' . $s9Script . ' status'),
                    true);
                $out = (string)shell_exec('/sbin/route -n get -inet ' . escapeshellarg($monitor) . ' 2>/dev/null');
                $hostRoute = ['entry' => $doc['routes'][$monitor] ?? null, 'flags' => uu_status_route_flags($out)];
            }, 'rename');
        }
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        if ($l6Lock !== false) {
            fclose($l6Lock);
        }
    }
    $entry = $hostRoute['entry'] ?? null;
    $l6Host = $monitor !== '' && is_array($entry) && $entry['present'] === true
        && $entry['flags'] === $hostRoute['flags'] && in_array('HOST', $entry['flags'], true);
    if (!$l6Host) {
        printf("  monitor %s, entry %s, route -n get flags %s\n", $monitor === '' ? 'none with a host route' : $monitor,
            json_encode($entry), json_encode($hostRoute['flags'] ?? null));
    }
    uu_check($t, '(l6) status over a state holding an address with a host route: present, with route(8)\'s flags',
        $l6Host);
    uu_check($t, '(l6) the saved state is back as it was', file_exists(UU_STATE_PATH) === $l6Had
        && !file_exists($l6Aside) && ($l6Had ? (string)file_get_contents(UU_STATE_PATH) : null) === $l6Saved);

    /* core calls the monitor hook with no arguments at boot (rc.bootup), and plugins_configure clamps the declared
     * two to what it has: the hook must take one argument, or none, without throwing */
    $plain = 'unbound-upstream evaluation ()';
    $before = substr_count(uu_test_configd_log(), $plain);
    $threw = false;
    try {
        unboundupstream_queue_monitor(false);
    } catch (\Throwable $e) {
        $threw = true;
    }
    uu_check($t, 'the monitor hook with one argument does not throw and queues a plain evaluate',
        !$threw && uu_test_wait_configd($plain, $before));
    /* rc.routing_configure's full reload passes null (system_routing_configure: no interface map) */
    $before = substr_count(uu_test_configd_log(), $plain);
    $threw = false;
    try {
        unboundupstream_queue_monitor(false, null);
    } catch (\Throwable $e) {
        $threw = true;
    }
    uu_check($t, 'the monitor hook with null (a full routing reload) does not throw and queues a plain evaluate',
        !$threw && uu_test_wait_configd($plain, $before));
    $named = 'unbound-upstream evaluation (wg-test-429,wg-test-529)';
    $before = substr_count(uu_test_configd_log(), $named);
    unboundupstream_queue_monitor(false, ['wg-test-429', 'wg-test-529']);
    uu_check($t, 'the monitor hook with names passes them to the action as one comma-joined parameter',
        uu_test_wait_configd($named, $before));
    /* pluginctl -c monitor NAMES passes the names as one string */
    $before = substr_count(uu_test_configd_log(), $named);
    unboundupstream_queue_monitor(false, 'wg-test-429,wg-test-529');
    uu_check($t, 'the monitor hook with a comma-separated string (pluginctl -c monitor) passes the same names',
        uu_test_wait_configd($named, $before));
    /* the two hooks queue through core's own configd_run() and configdp_run(); the four monitor-hook cases above
     * are the end-to-end proof that configd runs a plain evaluate and gets the names as one parameter. The cron job's
     * command keeps configctl, so only the two function bodies are searched */
    $hookText = (string)file_get_contents('/usr/local/etc/inc/plugins.inc.d/unboundupstream.inc');
    $hookBody = static function (string $name) use ($hookText): string {
        return preg_match('/^function ' . $name . '\(.*?^\}$/ms', $hookText, $m) === 1 ? $m[0] : '';
    };
    $queueBody = $hookBody('unboundupstream_queue');
    $monitorBody = $hookBody('unboundupstream_queue_monitor');
    uu_check($t, 'hooks: the configure and monitor hooks queue through configd_run() and configdp_run(), and their '
        . 'bodies run no exec() and no configctl',
        str_contains($queueBody, "configd_run('unboundupstream evaluate', true)")
        && str_contains($monitorBody, "configd_run('unboundupstream evaluate', true)")
        && str_contains($monitorBody, "configdp_run('unboundupstream evaluate', [\$names], true)")
        && !str_contains($queueBody, 'exec(') && !str_contains($queueBody, 'configctl')
        && !str_contains($monitorBody, 'exec(') && !str_contains($monitorBody, 'configctl'));
    $controllerText = (string)file_get_contents('/usr/local/opnsense/mvc/app/controllers/OPNsense/UnboundUpstream/Api/'
        . 'SettingsController.php');
    uu_check($t, 'controller: search_resolver lists the row\'s fields through searchBase with no field list',
        str_contains($controllerText, "return \$this->searchBase('resolvers.resolver');"));

    /* The installed evaluate.php replays a recording made before 1.3 (no contract_input.core_commands)
     * without a PHP warning; the recording is this box's own, written to a scratch directory and removed, and is
     * replayed as enabled, since a disabled plugin's plan stops before it reads the contract */
    $m3 = null;
    $script = '/usr/local/opnsense/scripts/OPNsense/UnboundUpstream/evaluate.php';
    $m3Dir = uu_scratch_dir();
    try {
        $rec = "$m3Dir/recording.json";
        $out = [];
        $rc = 0;
        exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec) . ' > /dev/null 2>&1',
            $out, $rc);
        $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
        if (is_array($doc) && is_array($doc['snapshot']['contract_input'] ?? null)) {
            unset($doc['snapshot']['contract_input']['core_commands']);
            $doc['snapshot']['settings']['enabled'] = true;
            file_put_contents($rec, json_encode($doc, JSON_THROW_ON_ERROR));
            exec('/usr/local/bin/php -d log_errors=0 -d display_errors=1 -d error_reporting=-1 ' . $script
                . ' replay ' . escapeshellarg($rec) . ' 2>&1', $out, $rc);
            $m3 = ['rc' => $rc, 'out' => implode("\n", $out)];
        } else {
            printf("  record exited %d and wrote no snapshot\n", $rc);
        }
    } finally {
        uu_scratch_remove($m3Dir);
    }
    $m3Warned = $m3 !== null && preg_match('/\b(Warning|Notice|Deprecated|Fatal error)\b/', $m3['out']) === 1;
    if ($m3 !== null && ($m3['rc'] !== 0 || $m3Warned)) {
        printf("  replay exited %d:\n%s\n", $m3['rc'], $m3['out']);
    }
    uu_check($t, 'evaluate.php replay of a recording without contract_input.core_commands (the shape before 1.3) plans, exits 0 and prints no PHP warning',
        $m3 !== null && $m3['rc'] === 0 && !$m3Warned && str_contains($m3['out'], '"plan"'));

    /* (p17) A recording made before 1.4 (a route and no routes) is refused by name, never planned from: this box's own
     * recording with routes taken out, in a scratch directory that is removed */
    $p17 = null;
    $p17Dir = uu_scratch_dir();
    try {
        $rec = "$p17Dir/recording.json";
        $out = [];
        $rc = 0;
        exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec) . ' > /dev/null 2>&1',
            $out, $rc);
        $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
        if (is_array($doc) && is_array($doc['snapshot'] ?? null)) {
            unset($doc['snapshot']['routes'], $doc['snapshot']['family']);
            file_put_contents($rec, json_encode($doc, JSON_THROW_ON_ERROR));
            $out = [];
            exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' replay ' . escapeshellarg($rec) . ' 2>&1',
                $out, $rc);
            $p17 = ['rc' => $rc, 'out' => implode("\n", $out), 'rec' => $rec];
        } else {
            printf("  record exited %d and wrote no snapshot\n", $rc);
        }
    } finally {
        uu_scratch_remove($p17Dir);
    }
    $p17Refused = $p17 !== null && $p17['rc'] !== 0
        && str_contains($p17['out'], $p17['rec'] . ' was recorded before 1.4: record it again')
        && !str_contains($p17['out'], '"plan"');
    if ($p17 !== null && !$p17Refused) {
        printf("  replay exited %d:\n%s\n", $p17['rc'], $p17['out']);
    }
    uu_check($t, '(p17) evaluate.php replay of a recording made before 1.4 (no routes) is refused, naming the file, '
        . 'and plans nothing', $p17Refused);

    /* an earlier 1.4 recording, made before the snapshot kept its route reads' flags, replays: this box's own
     * recording with route_flags taken out, in a scratch directory that is removed */
    $flagless = null;
    $flaglessDir = uu_scratch_dir();
    try {
        $rec = "$flaglessDir/recording.json";
        $out = [];
        $rc = 0;
        exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec) . ' > /dev/null 2>&1',
            $out, $rc);
        $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
        if (is_array($doc) && is_array($doc['snapshot'] ?? null) && array_key_exists('route_flags', $doc['snapshot'])) {
            unset($doc['snapshot']['route_flags']);
            file_put_contents($rec, json_encode($doc, JSON_THROW_ON_ERROR));
            $out = [];
            exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' replay ' . escapeshellarg($rec) . ' 2>&1',
                $out, $rc);
            $flagless = ['rc' => $rc, 'out' => implode("\n", $out)];
        } else {
            printf("  record exited %d and wrote no snapshot with route_flags\n", $rc);
        }
    } finally {
        uu_scratch_remove($flaglessDir);
    }
    $flaglessPlans = $flagless !== null && $flagless['rc'] === 0 && str_contains($flagless['out'], '"plan"');
    if ($flagless !== null && !$flaglessPlans) {
        printf("  replay exited %d:\n%s\n", $flagless['rc'], $flagless['out']);
    }
    uu_check($t, 'evaluate.php replay of an earlier 1.4 recording without route_flags plans and exits 0',
        $flaglessPlans);

    /* a 1.4 recording, made before the snapshot kept the fail-closed view and the upgrade flag, converts and
     * replays: this box's own recording with both taken out, in a scratch directory that is removed */
    $oldView = null;
    $oldViewDir = uu_scratch_dir();
    try {
        $rec = "$oldViewDir/recording.json";
        $out = [];
        $rc = 0;
        exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec) . ' > /dev/null 2>&1',
            $out, $rc);
        $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
        if (is_array($doc) && is_array($doc['snapshot'] ?? null) && array_key_exists('view', $doc['snapshot'])
            && array_key_exists('upgrade', $doc['snapshot'])) {
            unset($doc['snapshot']['view'], $doc['snapshot']['upgrade']);
            file_put_contents($rec, json_encode($doc, JSON_THROW_ON_ERROR));
            $out = [];
            exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' replay ' . escapeshellarg($rec) . ' 2>&1',
                $out, $rc);
            $oldView = ['rc' => $rc, 'out' => implode("\n", $out)];
        } else {
            printf("  record exited %d and wrote no snapshot with view and upgrade\n", $rc);
        }
    } finally {
        uu_scratch_remove($oldViewDir);
    }
    $oldViewPlans = $oldView !== null && $oldView['rc'] === 0 && str_contains($oldView['out'], '"plan"');
    if ($oldView !== null && !$oldViewPlans) {
        printf("  replay exited %d:\n%s\n", $oldView['rc'], $oldView['out']);
    }
    uu_check($t, 'replay: a 1.4 recording converts and replays', $oldViewPlans);

    /* (p18) record reads the route of every address the saved state holds, beside the effective resolvers: a state
     * holding an address no member uses is placed under the evaluate lock (record takes none, and no evaluation
     * acts on the placed state) and put back */
    $p18 = null;
    $p18Dir = uu_scratch_dir();
    $p18Lock = false;
    try {
        uu_run_dir();
        $p18Lock = uu_test_evaluate_lock();
        if ($p18Lock === false) {
            throw new RuntimeException('an evaluation held the evaluate lock for 60 s');
        }
        uu_test_state_aside(UU_STATE_PATH, UU_STATE_PATH . '.p18',
            function (callable $place) use (&$p18, $p18Dir, $script): void {
                $placed = uu_state_new();
                $placed['addresses'] = ['198.51.100.77' => ['route' => null, 'forwarded' => false,
                                                            'released_at' => null]];
                $place($placed);
                $rec = "$p18Dir/recording.json";
                $out = [];
                $rc = 0;
                exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec)
                    . ' > /dev/null 2>&1', $out, $rc);
                $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
                $p18 = is_array($doc) ? $doc : null;
            }, 'rename');
    } catch (\Throwable $e) {
        printf("  threw %s: %s\n", get_class($e), $e->getMessage());
    } finally {
        if ($p18Lock !== false) {
            fclose($p18Lock);
        }
        uu_scratch_remove($p18Dir);
    }
    $p18Routes = $p18['snapshot']['routes'] ?? null;
    if (!is_array($p18Routes) || !array_key_exists('198.51.100.77', $p18Routes)) {
        printf("  recorded routes: %s\n", json_encode($p18Routes));
    }
    uu_check($t, '(p18) evaluate.php record reads the route of an address the saved state holds and no member uses, '
        . 'and records that state',
        is_array($p18Routes) && ($p18Routes['198.51.100.77'] ?? null) === ['present' => false, 'gateway' => '',
            'interface' => '', 'reject' => false, 'ours' => false]
        && array_keys($p18['state']['addresses'] ?? []) === ['198.51.100.77']);

    /* A disabled plugin whose resolver has a member route that no member explains: only the state's record makes
     * that route the plugin's own, so the replay plans its delete. The recording is this box's own, rewritten in a
     * scratch directory and removed. */
    $e5 = null;
    $e5Dir = uu_scratch_dir();
    try {
        $rec = "$e5Dir/recording.json";
        $out = [];
        $rc = 0;
        exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' record ' . escapeshellarg($rec) . ' > /dev/null 2>&1',
            $out, $rc);
        $doc = $rc === 0 ? json_decode((string)file_get_contents($rec), true) : null;
        if (is_array($doc) && is_array($doc['snapshot'] ?? null)) {
            $hop = ['kind' => 'member', 'next_hop' => '198.51.100.9', 'if' => 'wg9'];
            $doc['snapshot']['settings']['enabled'] = false;
            $doc['snapshot']['settings']['default'] = '192.0.2.1';
            $doc['snapshot']['settings']['rows'] = [];
            $doc['snapshot']['stop'] = null;
            $doc['snapshot']['members'] = [];
            $doc['snapshot']['tiers'] = [];
            $doc['snapshot']['unbound'] = ['enabled' => true, 'pid_alive' => true, 'control_ok' => true,
                'live_root' => ['192.0.2.53']];
            $doc['snapshot']['routes'] = ['192.0.2.1' => ['present' => true, 'gateway' => '198.51.100.9',
                'interface' => 'wg9', 'reject' => false, 'ours' => false]];
            $doc['state'] = ['version' => 6, 'mode' => 'fallback', 'member' => null, 'timers' => [],
                'control_failures' => 0, 'control_silent_since' => null, 'last_switch' => null,
                'checks' => ['direct' => null, 'unbound' => null], 'tls_applied' => null, 'blocked' => null,
                'addresses' => ['192.0.2.1' => ['route' => $hop, 'forwarded' => false, 'released_at' => null]]];
            file_put_contents($rec, json_encode($doc, JSON_THROW_ON_ERROR));
            $out = [];
            exec('/usr/local/bin/php -d log_errors=0 ' . $script . ' replay ' . escapeshellarg($rec) . ' 2>&1',
                $out, $rc);
            $e5 = ['rc' => $rc, 'out' => implode("\n", $out)];
        } else {
            printf("  record exited %d and wrote no snapshot\n", $rc);
        }
    } finally {
        uu_scratch_remove($e5Dir);
    }
    if ($e5 !== null && !str_contains($e5['out'], '[dry] would run: route -n delete -inet -host 192.0.2.1')) {
        printf("  replay exited %d:\n%s\n", $e5['rc'], $e5['out']);
    }
    uu_check($t, 'replay: a member route that only the state\'s record explains is the plugin\'s: a disabled '
        . 'plugin\'s replay plans its reject, drain and delete',
        $e5 !== null && $e5['rc'] === 0
        && str_contains($e5['out'], '[dry] would run: route -n delete -inet -host 192.0.2.1'));

    /* (c7) core rewrites unbound.conf in place while the unbound_start hook's evaluation reads it, and empties and
     * refills the custom option directory (/var/unbound/etc) at every start. A read in the gap sees an empty or short
     * file or a file that is gone, never an unreadable configuration (the units pin those). Here the expanded read,
     * the snapshot's, runs continuously across 8 real restarts: the inode never changes, reads fall before and after
     * the first rewrite's mtime, none is unreadable or refuses, the host Unbound (by its pid file, not the far end's
     * jail) runs again after each, and the restarts' evaluations are done before the case ends */
    $conf = '/var/unbound/unbound.conf';
    $pidFile = '/var/run/unbound.pid';
    clearstatcache(true, $conf);
    $mtime = (int)filemtime($conf);
    $inode = (int)fileinode($conf);
    $evaluations = uu_test_evaluations();
    $unreadable = 0;
    $reads = 0;
    $wrong = [];
    $sides = ['before' => 0, 'after' => 0];
    $restarted = 0;
    $evaluated = false;
    $runningAtEnd = false;
    try {
        uu_try_case(function () use ($conf, $mtime, $pidFile, $evaluations, &$unreadable, &$reads, &$wrong, &$sides,
                                     &$restarted, &$evaluated, &$runningAtEnd): bool {
            for ($round = 0; $round < 8; $round++) {
                $pidBefore = (string)@file_get_contents($pidFile);
                shell_exec('/usr/local/sbin/configctl unbound restart > /dev/null 2>&1 &');
                $up = false;
                for ($i = 0; $i < 600 && (!$up || $i < 10); $i++) {
                    clearstatcache(true, $conf);
                    if ($round === 0) {
                        $sides[(int)filemtime($conf) === $mtime ? 'before' : 'after']++;
                    }
                    $text = uu_conf_expanded_text();
                    $reads++;
                    if ($text === null) {
                        $unreadable++;
                    } else {
                        $facts = uu_unbound_conf_facts($text);
                        if (!$facts['do_ip4'] || $facts['outgoing_interface']) {
                            $wrong[] = $facts;
                        }
                    }
                    usleep(50000);
                    $now = (string)@file_get_contents($pidFile);
                    $up = $now !== '' && $now !== $pidBefore && isvalidpid($pidFile);
                }
                if (!$up) {
                    return false;
                }
                $restarted++;
            }
            $last = -1;
            for ($deadline = hrtime(true) + 90000000000; hrtime(true) < $deadline; usleep(3000000)) {
                $count = uu_test_evaluations();
                if ($count > $evaluations && $count === $last) {
                    $evaluated = true;
                    break;
                }
                $last = $count;
            }
            $runningAtEnd = isvalidpid($pidFile);
            return true;
        });
    } finally {
        if (!isvalidpid($pidFile)) {
            shell_exec('/usr/local/sbin/configctl unbound start > /dev/null 2>&1');
        }
    }
    clearstatcache(true, $conf);
    printf("  c7: %d restarts, %d reads, %d unreadable, %d wrong, reads before/after the first rewrite %d/%d, "
        . "inode %s\n", $restarted, $reads, $unreadable, count($wrong), $sides['before'], $sides['after'],
        (int)fileinode($conf) === $inode ? 'kept' : 'CHANGED');
    uu_check($t, '(c7) the expanded read of the configuration across 8 Unbound restarts: never unreadable, never '
        . 'do-ip4 off or an outgoing interface, on both sides of the first rewrite, the inode kept, and the host '
        . 'Unbound runs again after each with the restarts\' evaluations done',
        $restarted === 8 && $unreadable === 0 && $wrong === [] && $sides['before'] > 0 && $sides['after'] > 0
        && (int)fileinode($conf) === $inode && (int)filemtime($conf) !== $mtime && $runningAtEnd
        && $evaluated);

    /* (c6) the snapshot reads the expanded configuration: with a custom option file saying do-ip6: no, an IPv6 group
     * is refused by the text, which unbound.conf alone does not say. Core empties the directory at every start, and
     * the file is removed again here; unbound.conf is not touched */
    $lock = uu_test_evaluate_lock();
    $custom = '/var/unbound/etc/zz-uu-selftest.conf';
    $swapped = null;
    $removed = false;
    if ($lock !== false && is_dir('/var/unbound/etc') && !file_exists($custom)
        && isset((new \OPNsense\Routing\GatewayGroups())->getGroupsConfig()['uu_far6_grp'])) {
        try {
            file_put_contents($custom, "server:\ndo-ip6: no\n");
            $swapped = uu_try_case(function (): bool {
                $s = uu_snapshot(['enabled' => true, 'dry_run' => true, 'group' => 'uu_far6_grp',
                    'default' => '2001:db8:a::53', 'rows' => [], 'failback_delay' => 120,
                    'fallback' => true, 'fail_closed' => [], 'fail_closed_networks' => [],
                    'rules_mode' => 'block', 'saved_at' => null],
                    [], null, false, uu_state_new());
                return ($s['contract_input']['unbound_conf'] ?? null) === ['do_ip4' => true, 'do_ip6' => false,
                        'outgoing_interface' => false]
                    && in_array("Unbound's generated configuration says do-ip6: no (IPv6 is not allowed in System: "
                        . 'Settings: General)', uu_contract($s['contract_input'])['failures'], true);
            });
        } finally {
            @unlink($custom);
            clearstatcache(true, $custom);
            $removed = !file_exists($custom);
        }
    }
    if ($lock !== false) {
        fclose($lock);
    }
    uu_check($t, '(c6) a custom option file with do-ip6: no gives the snapshot do_ip6 false and the contract refuses '
        . 'an IPv6 group by the text; the file is removed again',
        $swapped === true && $removed);

    $before = uu_test_evaluations();
    shell_exec('/usr/local/sbin/pluginctl -c unbound_start > /dev/null 2>&1');
    $seen = false;
    $deadline = hrtime(true) + 5000000000;
    while (hrtime(true) < $deadline) {
        if (uu_test_evaluations() > $before) {
            $seen = true;
            break;
        }
        usleep(200000);
    }
    uu_check($t, 'pluginctl -c unbound_start leads to an evaluate that configd runs within 5 s',
        $seen);

    /* the view file's install and delete, in scratch directories (never Unbound's own): the check is the real
     * unbound-checkconf except where a recording runner stands in for it */
    $recordLog = function (array &$lines): callable {
        return function (string $msg, int $prio) use (&$lines): void {
            $lines[] = [$prio, $msg];
        };
    };
    uu_check($t, 'install: a candidate unbound-checkconf refuses is never installed',
        uu_scratch_case(function (string $dir) use ($recordLog): bool {
            $file = "$dir/unboundupstream.conf";
            file_put_contents($file, "old\n");
            $ran = [];
            $lines = [];
            $ok = uu_view_install("new\n", function (string $cmd) use (&$ran): array {
                $ran[] = $cmd;
                return ['rc' => 1, 'out' => "[1] unbound-checkconf[1:0] error: bad zone name  noview\n"
                    . '[1] unbound-checkconf[1:0] fatal error: Could not set up views'];
            }, $recordLog($lines), $file, $dir);
            return !$ok && file_get_contents($file) === "old\n" && !file_exists("$file.new")
                && !file_exists("$dir/view-check.conf") && count($ran) === 1
                && str_contains($ran[0], '/usr/local/sbin/unbound-checkconf ' . escapeshellarg("$dir/view-check.conf"))
                && $lines === [[LOG_ERR, 'fail closed: unbound-checkconf refused the new view file, so the old one '
                    . 'stays: [1] unbound-checkconf[1:0] error: bad zone name noview; [1] unbound-checkconf[1:0] fatal '
                    . 'error: Could not set up views']];
        }));
    uu_check($t, 'install: unbound-checkconf passes the rendered file (a TXT record in single quotes included), which '
        . 'replaces the old one 0644 root:wheel, and refuses an empty zone name, which leaves the old one',
        uu_scratch_case(function (string $dir) use ($recordLog): bool {
            $file = "$dir/unboundupstream.conf";
            file_put_contents($file, "old\n");
            $acl = [['net' => '0.0.0.0/0', 'action' => 'allow_snoop'], ['net' => '::/0', 'action' => 'allow'],
                ['net' => '192.0.2.7/32', 'action' => 'allow']];
            $zones = ['example.internal.' => 'transparent', 'localhost.' => 'redirect', 'pt.' => 'typetransparent'];
            $text = uu_view_render(uu_view_nodes(['192.0.2.0/24', '2001:db8:1:2::/64'], $acl), $zones,
                uu_view_mirror($zones, ['nas.example.internal. 3600 IN A 192.0.2.10',
                    'txt.example.internal. 3600 IN TXT "v=spf1  -all" "two\\"q"']));
            $lines = [];
            $refused = !uu_view_install(str_replace('"pt."', '""', $text), 'uu_core_shell', $recordLog($lines), $file,
                $dir) && file_get_contents($file) === "old\n" && count($lines) === 1 && $lines[0][0] === LOG_ERR;
            $ok = uu_view_install($text, 'uu_core_shell', $recordLog($lines), $file, $dir);
            clearstatcache();
            $stat = stat($file);
            return $refused && $ok && file_get_contents($file) === $text && $stat !== false
                && ($stat['mode'] & 0777) === 0644 && $stat['uid'] === 0 && $stat['gid'] === 0
                && !file_exists("$file.new") && !file_exists("$dir/view-check.conf")
                && str_contains($text, 'access-control: 192.0.2.0/24 allow_snoop')
                && str_contains($text, "    local-data: 'txt.example.internal. 3600 IN TXT \"v=spf1  -all\" \"two\\\"q\"'\n");
        }));
    uu_check($t, 'delete: only the plugin\'s file goes (and a candidate beside it), and a missing one is no failure',
        uu_scratch_case(function (string $dir) use ($recordLog): bool {
            $file = "$dir/unboundupstream.conf";
            file_put_contents($file, "x\n");
            file_put_contents("$file.new", "x\n");
            $lines = [];
            $deleted = uu_view_delete($recordLog($lines), $file);
            $again = uu_view_delete($recordLog($lines), $file);
            clearstatcache();
            return $deleted && $again && !file_exists($file) && !file_exists("$file.new")
                && $lines === [[LOG_NOTICE, 'fail closed: the view file was deleted']];
        }));
    $corecmdSource = (string)file_get_contents(__DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/lib/'
        . 'corecmd.php');
    uu_check($t, 'delete: the plugin never names a path in /var/unbound/etc to write or delete',
        !str_contains($corecmdSource, '/var/unbound/etc/') && !defined('UU_VIEW_COPY'));
    $evaluateSource = (string)file_get_contents(__DIR__ . '/../src/opnsense/scripts/OPNsense/UnboundUpstream/'
        . 'evaluate.php');
    $body = function (string $name) use ($evaluateSource): string {
        return preg_match('/\nfunction ' . $name . '\([^)]*\)[^{]*\{(.*?)\n\}/s', $evaluateSource, $m) === 1 ? $m[1]
            : '';
    };
    uu_check($t, 'remove: PKG_UPGRADE reaches the snapshot',
        str_contains($body('uu_remove'), "getenv('PKG_UPGRADE') !== false")
        && str_contains($body('uu_remove'), 'uu_evaluate(UU_STOP_REMOVE, [], $upgrade)')
        && str_contains($body('uu_evaluate'), 'uu_evaluate_once($settings, $named, $cause, $upgrade)')
        && preg_match('/uu_snapshot\([^;]*\$upgrade\);/', $body('uu_evaluate_once')) === 1
        && substr_count($evaluateSource, "getenv('PKG_UPGRADE')") === 1);
    uu_check($t, 'evaluate: the rules\' mode is in the state right after the snapshot, before the plan and apply',
        preg_match('/uu_snapshot\(.*uu_rules_mode_change\(.*\$st\[\'rules_mode\'\] = .*uu_plan\(.*uu_apply\(/s',
            $body('uu_evaluate_once')) === 1
        && substr_count($body('uu_evaluate_once'), "\$st['rules_mode'] = ") === 1);
    uu_check($t, 'evaluate: the blocked packets\' count and line are the mode\'s (uu_blocked_next())',
        str_contains($body('uu_evaluate_once'), 'uu_blocked_next(')
        && !str_contains($body('uu_evaluate_once'), 'uu_blocked_line('));
    uu_check($t, 'status: it plans with the saved state, and neither saves nor logs anything',
        str_contains($body('uu_status_main'), 'uu_snapshot($settings, [], null, false, $st)')
        && preg_match('/_save\(|uu_log\(|uu_rules_mode_change\(|uu_apply\(/', $body('uu_status_main')) === 0);
    return uu_tally_report('wiring', $t);
});
