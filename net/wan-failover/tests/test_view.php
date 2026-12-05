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
 * Reads the status page's template as text and holds three properties of its script: plain() is the exact inverse
 * of core's escaping with no HTML parser, the notice banner sets one text line per note, and the page reads the
 * count of hold records that were not this plugin's and the core drift only the package removal depends on. For IPv6 it
 * also holds the texts, the links, and that a value is never markup. What the script does needs a browser.
 */

require_once __DIR__ . '/selftest.php';

wf_register_suite('view', function (): int {
    $t = ['fail' => 0, 'total' => 0];
    $path = __DIR__ . '/../src/opnsense/mvc/app/views/OPNsense/WanFailover/index.volt';
    $view = file_get_contents($path);
    if ($view === false) {
        wf_check($t, 'the status page template is readable', false);
        return wf_tally_report('view', $t);
    }

    $inverse = "return String(s === undefined || s === null ? '' : s)"
        . ".replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');";
    wf_check($t, '(v1) plain() is the exact inverse of core\'s escaping', str_contains($view, $inverse));
    wf_check($t, '(v1) no template code parses its input as HTML', !str_contains($view, '.html('));

    wf_check(
        $t,
        '(v2) the banner appends one text line per note',
        str_contains($view, "box.append(\$('<div/>').text(n));")
    );
    wf_check($t, '(v2) the notes are not run together', !str_contains($view, 'notes.join('));

    wf_check($t, '(v3) the page reads the count of foreign hold records', str_contains($view, 'data.foreign'));
    wf_check($t, '(v4) the page notes a drift that only the package removal\'s re-sync depends on',
        str_contains($view, '(data.contract || {}).removal'));
    wf_check($t, 'the page notes an unjudgeable WAN in one whole sentence',
        str_contains($view, "w.unjudgeable === 'monitor_disable'") && str_contains($view, "w.unjudgeable === 'disabled'")
        && str_contains($view, ".replace('%s', plain(w.name))")
        && str_contains($view, "lang._('%s is disabled: the plugin can never judge it, so it never backs a hold. Enable it "
            . "under System: Gateways: Configuration, or deselect it.')")
        && str_contains($view, "lang._('%s has gateway monitoring disabled: the plugin can never judge it, so it never backs "
            . "a hold. Enable monitoring under System: Gateways: Configuration, or deselect it.')"));

    wf_check($t, 'the page reads its status from service/wan_status',
        str_contains($view, "ajaxGet('/api/wanfailover/service/wan_status'"));
    wf_check($t, 'the page\'s Fail back now posts to service/failback_now',
        str_contains($view, 'data-endpoint="/api/wanfailover/service/failback_now"'));
    wf_check($t, 'the page calls no run-together endpoint',
        !str_contains($view, 'service/holds') && !str_contains($view, 'service/failbacknow'));
    $removalNote = strpos($view, '(data.contract || {}).removal');
    $namesNote = strpos($view, "\$.each((data.contract || {}).names || [], function (i, p) { notes.push(\"{{ lang._('Core "
        . "changed (a gateway name core accepts may read here as unresolved):') }} \" + plain(p)); });");
    wf_check($t, 'the page notes a names drift', $removalNote !== false && $namesNote !== false && $namesNote > $removalNote);
    $commandNote = strpos($view, '(data.contract || {}).command');
    $failbackNote = strpos($view, "\$.each((data.contract || {}).failback || [], function (i, p) { notes.push(\"{{ lang._('Core "
        . "changed (failback suspended):') }} \" + plain(p)); });");
    $tailscaleNote = strpos($view, '(data.contract || {}).tailscale');
    wf_check($t, 'the page notes a failback drift', $commandNote !== false && $failbackNote !== false && $tailscaleNote !== false
        && $commandNote < $failbackNote && $failbackNote < $tailscaleNote);


    /* IPv6. Every value of the status is set as text: a .text(), an .attr() of core's link, or asText() for a dialog */
    $script = substr($view, 0, (int)strpos($view, '</script>'));
    wf_check($t, 'the script ends once, so it is the whole of it that is read here', substr_count($view, '</script>') === 1
        && strlen($script) > 5000);
    preg_match_all('/\.(append|prepend|before|after|replaceWith|prop|attr)\(([^\n]*)/', $script, $calls);
    wf_check($t, 'no string with a value in it is ever appended as markup',
        preg_grep('/^\s*(["\'][^"\']*["\']\s*\+|plain\(|tr\(|data\.|row\.|rule\.|w\.)/', array_map(fn (string $c, string $f): string =>
            in_array($f, ['prop', 'attr'], true) ? '' : $c, $calls[2], $calls[1])) === []
        && !str_contains($script, 'innerHTML') && !str_contains($script, 'outerHTML') && !str_contains($script, 'parseHTML'));
    wf_check($t, 'the title, the message and the buttons of the question are text nodes, never strings',
        preg_match_all('/\b(?:title|label): (?!asText\()/', $script) === 0 && preg_match_all('/\b(?:title|label): asText\(/', $script) === 3
        && str_contains($script, "return \$('<span/>').text(text);") && str_contains($script, 'message: message,')
        && str_contains($script, "message.append(\$('<p/>').append(asText(fill("));
    /* the texts about IPv6 go through tr(), as core escapes quotes in a translated text; the others are used as core gives them */
    preg_match_all('/lang\._\(\'((?:[^\'\\\\]|\\\\.)*)\'\)/', $script, $all);
    preg_match_all('/tr\("\{\{ lang\._\(\'((?:[^\'\\\\]|\\\\.)*)\'\) \}\}"\)/', $script, $through);
    $said = array_merge($through[1], array_diff($all[1], $through[1]));
    $missing = fn (array $texts): array => array_values(array_diff($texts, $through[1]));
    wf_check($t, 'the states of an IPv6 gateway have their texts', $missing(['in service', 'refused', 'lossy (dry run)', 'lossy (log only)',
        'lossy (watching only)', 'lossy, the rule is not loaded yet', 'lossy, no IPv4 good enough to use instead',
        'lossy, and IPv4 on the same link is too']) === []);
    wf_check($t, 'the states of a rule have their texts', $missing(['ready', 'refusing', 'log only', 'not loaded yet',
        'still in pf until the next reload', 'being verified', 'not known', 'resets:', 'none: watching only', 'packet filtering is off']) === []);
    $keys = fn (string $name): array => preg_match('/var ' . $name . ' = \{(.*?)\n        \};/s', $script, $m) === 1
        && preg_match_all('/^\s+\'(\w+)\': /m', $m[1], $k) > 0 ? $k[1] : [];
    wf_check($t, 'each state that the status can have has a text', $keys('ipv6States') === ['in_service', 'refused', 'lossy_dry', 'lossy_log',
        'lossy_watch', 'lossy_pending', 'no_ipv4', 'same_link']
        && $keys('ruleStates') === ['ready', 'refusing', 'log', 'pending', 'leftover', 'verifying', 'unknown']);
    wf_check($t, 'a gateway of which it is not known whether it is refused says so, whatever was decided, and a lossy one that it is lossy',
        $missing(['lossy, not refused yet', 'lossy, checking whether it is refused', 'lossy, not known whether it is refused',
                  'lossy, not refused: packet filtering is off', 'checking whether it is refused', 'not known whether it is refused']) === []
        && $keys('ipv6Pending') === ['ready', 'verifying', 'unknown'] && $keys('ipv6Unsure') === ['verifying', 'unknown']
        && str_contains($script, "if (row.unsure) { return (row.state === 'in_service' ? ipv6Unsure : ipv6Pending)[row.unsure]; }"));
    wf_check($t, 'a gateway that can have no rule says why', $missing(['none: the plugin is off', 'none: the gateway is disabled',
        'none: its interface is off or has no device', 'none: pf cannot take its name']) === []
        && $keys('ipv6NoRule') === ['disabled', 'interface', 'name']
        && str_contains($script, "ipv6NoRule[row.no_rule] || ''"));
    wf_check($t, 'rules of a deselected gateway have a note, and the box is there for it alone', $missing(['IPv6 rules of a gateway that is no '
        . 'longer selected are still in pf. They go with the next evaluation or filter reload.', 'The IPv6 status could not be read: %s']) === []
        && str_contains($script, 'return usesIpv6(data) || (!!data.ipv6 && data.ipv6.deselected);')
        && str_contains($script, 'if (data.ipv6.deselected) { notes.push('));
    wf_check($t, 'a rule opens on the Rules page by its ID, and its log on the live log',
        str_contains($script, "return '/ui/firewall/filter#search=' + hashValue(id);")
        && str_contains($script, "return '/ui/diagnostics/firewall/log#field=rid&operator==&value=' + hashValue(id);")
        && str_contains($script, 'return encodeURIComponent(plain(value));')
        && str_contains($script, "\$('<a/>').attr({href: href, target: '_blank', rel: 'noopener noreferrer'}).text(text)"));
    wf_check($t, 'below the table the page says where the rules are, and links to the full list',
        str_contains($view, "{{ lang._(\"The rules are in the group Automatically generated rules: after OPNsense's own rules and before all "
            . "of yours. Open that group, as it is closed at first.\") }}")
        && str_contains($view, '<a href="/ui/firewall/filter#interface=__any" target="_blank" rel="noopener noreferrer">'
            . "{{ lang._('See them in the full list of rules') }}</a>"));
    preg_match('/id="wanfailover-ipv6">.*?<\/thead>/s', $view, $head);
    preg_match_all('/<th>\{\{ lang\._\(\'([^\']+)\'\) \}\}<\/th>/', $head[0] ?? '', $columns);
    wf_check($t, 'the IPv6 table is hidden at first, under the WANs, with its columns', $columns[1] === ['Gateway', 'IPv6', 'Status', 'Loss',
        'Judgement', 'Rule', 'Refused', 'ID'] && str_contains($view, 'id="wanfailover-ipv6-box" style="display: none;"')
        && strpos($view, 'id="wanfailover-ipv6-box"') > strpos($view, 'id="failbackNowAct"'));
    wf_check($t, 'the boxes follow the IPv6 selection, also when it is cleared with the link, which raises no change',
        str_contains($script, "owners.on('change refreshed.bs.select', settle);")
        && str_contains($script, "enabledFollows(field('ipv6_gateways'), field('ipv6_create'), ")
        && str_contains($script, "enabledFollows(field('ipv6_gateways').add(field('ipv6_create')), field('ipv6_enabled'), "));
    wf_check($t, 'the question on Apply has its texts and can only be left by a button', $missing(['IPv6 will be refused now',
        'IPv6 may be refused now', '%s is lossy at the moment. After Apply, its open IPv6 connections end and devices use IPv4.',
        '%s has not been checked yet. If it is lossy now, its open IPv6 connections end after Apply and devices use IPv4.',
        'Cancel', 'Apply']) === []
        && str_contains($script, 'closable: false,') && str_contains($script, 'if (dialog.isOpened()) {'));
    wf_check($t, 'it is asked about each gateway that the form refuses on and the saved settings do not, after a status asked for then',
        str_contains($script, "return on('enabled') && !on('dry') && on('ipv6_create') && on('ipv6_enabled') ? ipv6Selected().get() : [];")
        && str_contains($script, 'return $.inArray(option.value, refusingSaved) === -1'
            . ' || (deselects && $.inArray($(option).text(), ipv6Duplicates) !== -1);')
        && str_contains($script, 'if (newlyRefusing().length === 0) {')
        && str_contains($script, 'refreshHolds(function (data) {')
        && str_contains($script, "            refusingSaved = refusingIds();\n        });\n")
        && str_contains($script, '$.each(newlyRefusing(), function (i, option) {')
        && str_contains($script, 'function () { refusingSaved = refusing; dfObj.resolve(); }'));
    wf_check($t, 'a gateway that another one on its interface kept out is new when the form deselects a gateway',
        str_contains($script, 'var deselects = refusingSaved.some(function (id) { return $.inArray(id, ids) === -1; });')
        && str_contains($script, 'ipv6Duplicates = $.map(data.ipv6 ? data.ipv6.duplicates : [], plain);'));
    wf_check($t, 'the title says that IPv6 will be refused only when one of them is lossy',
        str_contains($script, "lossy = lossy || about === 'lossy';") && str_contains($script, "title: asText(lossy ? tr(\"{{ lang._('IPv6 "
            . "will be refused now') }}\") : tr(\"{{ lang._('IPv6 may be refused now') }}\")),"));
    preg_match('/function questionAbout\(option, data\) \{\n(.*?)\n        \}\n/s', $script, $about);
    wf_check($t, 'a gateway that the status cannot answer for is in the question, one that can have no rule or is never judged is not',
        array_values(array_map('trim', preg_grep('/^\s*(if|return)\b/', explode("\n", $about[1] ?? '')))) === [
            'if (!isStatus(data) || !data.ipv6) { return unchecked; }',
            'if ($.inArray(option.value, data.ipv6.unresolved) !== -1) { return null; }',
            'if (!row) { return unchecked; }',
            'if (row.no_rule || row.unjudgeable) { return null; }',
            "if (row.state.indexOf('lossy') === 0) { return 'lossy'; }",
            'return !data.enabled || row.judgement === null ? unchecked : null;',
        ] && !str_contains($script, 'ipv6Rows'));
    preg_match('/function keepCurrent\(\) \{\n(.*?)\n        \}\n/s', $script, $current);
    wf_check($t, 'the page asks for the status again by itself only with something about IPv6 to show and while it is seen, at once when it is '
        . 'shown again, and a request without a reply for 30 s ends what it claims',
        array_map('trim', explode("\n", $current[1] ?? '')) === ['if (!watching || document.hidden) { return; }',
            'if (answered !== asked && Date.now() - askedAt > 30000) { showNoStatus(); }', 'if (answered === asked) { refreshHolds(); }']
        && substr_count($script, 'setInterval(') === 1 && str_contains($script, 'setInterval(keepCurrent, 10000);')
        && str_contains($script, "\$(document).on('visibilitychange', keepCurrent);")
        && substr_count($script, 'askedAt = Date.now();') === 1);
    wf_check($t, 'what waits for a status goes on also when showing it fails',
        str_contains($script, "showStatus(data);\n                    }\n                } finally {\n                    if (done) { done("));
    wf_check($t, 'without a status no note stands either',
        preg_match('/function showNoStatus\(\) \{.*?\$\(\'#wanfailover-notes, #wanfailover-ipv6-box\'\)\.hide\(\);\n        \}/s', $script) === 1);
    $watcherNote = strpos($view, '(data.contract || {}).watcher');
    $ipv6Note = strpos($view, '(data.contract || {}).ipv6');
    wf_check($t, 'the page notes an IPv6 drift, after the others', $watcherNote !== false && $ipv6Note !== false && $watcherNote < $ipv6Note
        && in_array('Core changed (no new IPv6 refusal; all end within 3 minutes if it lasts):', $through[1], true));
    wf_check($t, 'with fewer than two WANs the note speaks of IPv4 only while an IPv6 gateway is selected',
        in_array('Fewer than two IPv4 WAN gateways selected: no IPv4 WAN can be held.', $through[1], true)
        && in_array('Fewer than two IPv4 WAN gateways selected: nothing can be held.', $said, true)
        && !in_array('Fewer than two IPv4 WAN gateways selected: nothing can be held.', $through[1], true));
    wf_check($t, 'a selected gateway that is no internet connection has a note, in either family', $missing([
        '%s is a VPN tunnel. Deselect it: this plugin is for internet connections.',
        '%s is on a loopback interface. Deselect it: this plugin is for internet connections.']) === []
        && $keys('notInternet') === ['vpn', 'loopback']
        && str_contains($script, 'notes = notes.concat($.map(data.wans || [], notInternetNote));')
        && str_contains($script, 'notes = notes.concat($.map(data.ipv6.rows, notInternetNote));'));
    wf_check($t, 'with an IPv6 gateway and no IPv4 one the page says that IPv6 is never refused',
        $missing(['No IPv4 WAN gateway selected: IPv6 is never refused.']) === []
        && str_contains($script, 'if (usesIpv6(data) && data.wans.length === 0 && (data.unresolved || []).length === 0) { notes.push('));
    $mvc = dirname($path, 4);
    $form = simplexml_load_file("{$mvc}/controllers/OPNsense/WanFailover/forms/general.xml");
    $labels = [];
    foreach ($form === false ? [] : $form->field as $f) {
        $labels[] = [substr((string)$f->id, strlen('wanfailover.')), (string)$f->label];
    }
    wf_check($t, 'the form has the settings of each family under its heading, which says what the plugin does with it', $labels === [
        ['enabled', 'Enable'], ['dry', 'Dry run'], ['', 'IPv4: move to another WAN'], ['wans', 'IPv4 WAN gateways'],
        ['failback', 'Move connections back'], ['failback_delay', 'Failback delay (minutes)'], ['tailscale_restart', 'Restart Tailscale'],
        ['', 'IPv6: refuse it, so devices use IPv4'], ['ipv6_gateways', 'IPv6 WAN gateways'], ['ipv6_create', 'Create IPv6 rules'],
        ['ipv6_enabled', 'Enabled: IPv6 rules']]);
    $model = simplexml_load_file("{$mvc}/models/OPNsense/WanFailover/WanFailover.xml");
    wf_check($t, 'both lists are of the type that offers only internet connections', $model !== false
        && (string)$model->items->wans['type'] === '.\\InternetGatewayField'
        && (string)$model->items->ipv6_gateways['type'] === '.\\InternetGatewayField');
    wf_check($t, 'each of the two tables has its heading', preg_match_all('/<h3 [^>]*>\{\{ lang\._\(\'(IPv[46])\'\) \}\}<\/h3>/', $view, $h) === 2
        && $h[1] === ['IPv4', 'IPv6'] && strpos($view, $h[0][0]) < strpos($view, 'id="wanfailover-holds"'));
    wf_check($t, 'the button keeps its label', str_contains($view, "data-label=\"{{ lang._('Release holds') }}\""));

    return wf_tally_report('view', $t);
});
