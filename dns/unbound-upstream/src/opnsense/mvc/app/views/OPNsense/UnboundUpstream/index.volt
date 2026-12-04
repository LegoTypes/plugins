{#
 # Copyright (C) 2026 cayossarian
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without
 # modification, are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright
 #    notice, this list of conditions and the following disclaimer in the
 #    documentation and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

<script>
    $(document).ready(function () {
        /* the exact inverse of core's htmlspecialchars(..., ENT_NOQUOTES): &lt; &gt; and &amp; back, nothing else
           decoded */
        function plain(s) {
            return String(s === undefined || s === null ? '' : s).replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        }
        /* a text of this page as it is meant. Core's lang._() escapes it for HTML, quotes included (ViewTranslator,
           view_html_safe()), which .text() and .attr() would show as it is. Every text of this script goes through it,
           as a translation can hold any of these characters */
        function tr(s) {
            return plain(s.replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&#10;/g, '\n'));
        }
        /* a text with its %s filled in, in order */
        function fill(text, values) {
            var next = 0;
            return text.replace(/%s/g, function () { return values[next++]; });
        }
        /* the title, message or button label of a dialog: a text node, never a string, which BootstrapDialog would
           render as HTML */
        function asText(text) {
            return $('<span/>').text(text);
        }
        /* a link to one of core's pages, in a new tab: what is set on this page stays as it is */
        function link(text, href) {
            return $('<a/>').attr({href: href, target: '_blank', rel: 'noopener noreferrer'}).text(text);
        }
        /* core's deep links (opnsense_ui.js getUrlHash()): the page's grid filters on the hash value */
        function hashValue(value) {
            return encodeURIComponent(plain(value));
        }
        /* the Rules page filtered to one rule, and the live log of its entries: an automatic rule's ID is its label */
        function ruleHref(id) {
            return '/ui/firewall/filter#search=' + hashValue(id);
        }
        function ruleLogHref(id) {
            return '/ui/diagnostics/firewall/log#field=rid&operator==&value=' + hashValue(id);
        }
        function time(at) {
            return new Date(at * 1000).toLocaleString();
        }
        function yesno(b) {
            return b ? tr("{{ lang._('yes') }}") : tr("{{ lang._('no') }}");
        }
        function check(c) {
            if (!c) { return tr("{{ lang._('not yet') }}"); }
            return (c.ok ? tr("{{ lang._('ok') }}") : tr("{{ lang._('failed') }}")) + ' (' + plain(c.member) + ', ' + time(c.at) + ')';
        }
        /* the member's reading: a settled window qualifies it for choice, and so does the one before a monitor
           restart while the new window fills (carried) */
        var readings = {
            'settled': tr("{{ lang._('settled') }}"),
            'young': tr("{{ lang._('young (window not yet full)') }}"),
            'cached': tr("{{ lang._('cached (last reading of the gateway watcher)') }}"),
            'none': tr("{{ lang._('none') }}")
        };
        /* the firewall rules in one line, by the status's word for them, some with the mode; the word comes from what pf
           holds, never from the saved boxes alone. Only blocking, which is plain text, says that they block as set */
        var ruleSummaries = {
            'blocking': tr("{{ lang._('Blocking') }}"),
            'log': tr("{{ lang._('Log only. They block nothing.') }}"),
            'none': tr("{{ lang._('None: left to you') }}"),
            'leftover log': tr("{{ lang._('Blocking, although set to log only, until the next filter reload') }}"),
            'leftover off': tr("{{ lang._('Blocking, although set to none, until the next filter reload') }}"),
            'leftover block': tr("{{ lang._('Still blocking, until the next filter reload') }}"),
            'stale': tr("{{ lang._('Rules of the previous setting are in pf until the next filter reload. They block nothing.') }}"),
            'pending block': tr("{{ lang._('Not loaded yet: the rules do not block') }}"),
            'pending': tr("{{ lang._('Not loaded yet') }}"),
            'verifying': tr("{{ lang._('Being verified') }}"),
            'unknown': tr("{{ lang._('Not known: pf could not be read') }}"),
            'disabled': tr("{{ lang._('None: the plugin is off') }}"),
            'no_group': tr("{{ lang._('None: no gateway group, or it was not found') }}"),
            'footprint': tr("{{ lang._('Only for the address last used') }}"),
            'pf_off': tr("{{ lang._('Packet filtering is off: no rule blocks anything') }}")
        };
        var ruleSummaryInfo = ['log', 'none', 'disabled', 'no_group', 'footprint', 'verifying'];
        var ruleNames = {
            'pass': tr("{{ lang._('DNS through this tunnel') }}"),
            'count': tr("{{ lang._('Nothing else may reach the resolver (counted)') }}"),
            'backstop': tr("{{ lang._('Nothing else may reach the resolver') }}"),
            'log': tr("{{ lang._('Nothing else may reach the resolver') }}"),
            'footprint_pass': tr("{{ lang._('DNS through this tunnel (the address last used)') }}"),
            'footprint_block': tr("{{ lang._('Nothing else may reach the resolver (the address last used)') }}"),
            'footprint_log': tr("{{ lang._('Nothing else may reach the resolver (the address last used)') }}")
        };
        var ruleStates = {
            'pass': tr("{{ lang._('pass') }}"),
            'blocking': tr("{{ lang._('blocking') }}"),
            'log': tr("{{ lang._('log only') }}"),
            'wrong': tr("{{ lang._('not as the plugin writes it') }}"),
            'pending': tr("{{ lang._('not loaded yet') }}"),
            'leftover': tr("{{ lang._('still in pf until the next reload') }}"),
            'verifying': tr("{{ lang._('being verified') }}"),
            'unknown': tr("{{ lang._('not known') }}")
        };
        /* the states of a rule that pf holds: only those have something to open, and only those are without effect while
           packet filtering is off */
        function ruleInPf(rule) {
            return $.inArray(rule.state, ['pass', 'blocking', 'log', 'wrong', 'leftover']) !== -1;
        }
        function ruleStateText(rule, pfOff) {
            return pfOff && ruleInPf(rule) ? tr("{{ lang._('packet filtering is off') }}") : ruleStates[rule.state] || plain(rule.state);
        }
        /* where a rule goes to; the counting rule of each IP version goes to a table of pf's, which holds the addresses */
        function ruleTo(rule) {
            if (rule.kind !== 'count') {
                return plain(rule.to);
            }
            return rule.family === 'inet6' ? tr("{{ lang._('the resolvers\' IPv6 addresses') }}") : tr("{{ lang._('the resolvers\' IPv4 addresses') }}");
        }
        /* a rule's ID, its first characters, with the whole of it as the title; and its log, as every rule but a pass
           logs */
        function ruleIdCell(rule) {
            var id = plain(rule.label);
            var cell = $('<td/>');
            if (id === '') {
                return cell;
            }
            var short = id.substring(0, 8) + '…';
            if (!ruleInPf(rule)) {
                return cell.append($('<span class="text-muted"/>').attr('title', id).text(short));
            }
            cell.append(link(short, ruleHref(rule.label)).attr('title', id));
            if (rule.kind !== 'pass' && rule.kind !== 'footprint_pass') {
                cell.append(' ', $('<small/>').append(link(tr("{{ lang._('log') }}"), ruleLogHref(rule.label))));
            }
            return cell;
        }
        /* the rows shown, as they came, and whether pf was off: the table is built again only when they change, so a
           click on an ID or a selection of it outlives the next status */
        var rulesShown = null;
        function showRuleRows(rows, pfOff) {
            var now = JSON.stringify([rows, pfOff]);
            if (now === rulesShown) {
                return;
            }
            rulesShown = now;
            var body = $('#unboundupstream-rules tbody').empty();
            $.each(rows, function (i, rule) {
                body.append($('<tr/>')
                    .append($('<td/>').text(ruleNames[rule.kind] || plain(rule.kind)))
                    .append($('<td/>').text(rule.interface === '' ? tr("{{ lang._('any') }}") : plain(rule.interface_name)))
                    .append($('<td/>').text(ruleTo(rule)))
                    .append($('<td/>').text(ruleStateText(rule, pfOff)))
                    .append(ruleIdCell(rule)));
            });
            $('#unboundupstream-rules-list').toggle(rows.length > 0);
            /* where to see them, only once there is something to see */
            $('.unboundupstream-rules-place').toggle(rows.some(ruleInPf));
        }
        /* the firewall rules as pf holds them: the summary, when they were read and what they blocked, the gateways
           whose pings they would block, and a row per rule */
        function showRules(data) {
            var rules = data.rules;
            var info = $.inArray(rules.summary, ruleSummaryInfo) !== -1;
            $('#unboundupstream-rules-summary')
                .attr('class', rules.summary === 'blocking' ? '' : 'alert ' + (info ? 'alert-info' : 'alert-warning'))
                .text(ruleSummaries[rules.summary + ' ' + rules.mode] || ruleSummaries[rules.summary] || plain(rules.summary));
            var read = rules.verified_at === null ? [] : [tr("{{ lang._('Verified') }}") + ' ' + time(rules.verified_at)];
            /* by the mode: pf keeps the counting table for a while after its rule is gone */
            if (rules.mode === 'block') {
                read.push(data.counter_armed && data.blocked !== null
                    ? data.blocked + ' ' + tr("{{ lang._('blocked packets') }}") : tr("{{ lang._('counter not armed') }}"));
            }
            $('#unboundupstream-rules-read').text(read.join(', ')).toggle(read.length > 0);
            var monitors = $('#unboundupstream-rules-monitors').empty();
            $.each(rules.monitors, function (i, m) {
                monitors.append($('<p/>').text(fill(tr("{{ lang._('The gateway %s uses %s as its monitor address. Once the rules block, its pings are blocked too, at the latest when its monitor restarts.') }}"),
                    [plain(m.gateway), plain(m.address)])));
            });
            showRuleRows(rules.rows, rules.summary === 'pf_off');
        }
        /* a route as a route row shows it: its next hop and device, or reject, with its flags */
        function routeText(route) {
            return route.present
                ? (route.reject ? tr("{{ lang._('reject') }}") : plain(route.gateway + ' ' + route.interface))
                    + ' [' + plain((route.flags || []).join(' ')) + ']'
                    + (route.ours ? '' : ' ' + tr("{{ lang._('(not made by this plugin)') }}"))
                : tr("{{ lang._('absent') }}");
        }
        function lastDown(d) {
            return d ? time(d.at) + ': ' + plain(d.reason) : '';
        }
        function row(label, value) {
            return $('<tr/>').append($('<th/>').text(label)).append($('<td/>').text(value));
        }
        /* without a status nothing is claimed: what the last one said goes, the rules and the notes too */
        function showNoStatus() {
            $('#unboundupstream-rules-box, #unboundupstream-notes, #unboundupstream-tunnel-note').hide();
            $('#unboundupstream-members tbody').empty();
            $('#unboundupstream-state tbody').empty()
                .append($('<tr/>').append($('<td colspan="2"/>').text(tr("{{ lang._('Status unavailable.') }}"))));
        }
        /* counts the status requests: a reply that a newer one has overtaken is dropped, so an old state never comes
           back over the one after an Apply */
        var stateAsked = 0;
        var stateShown = 0;
        /* when the last reply was shown: a request can stay without one for minutes, and an old state must not stand that
           long */
        var stateShownAt = Date.now();
        var stateLimit = 30000;
        function refreshState() {
            var request = ++stateAsked;
            ajaxGet('/api/unboundupstream/service/state', {}, function (data, status) {
                if (request < stateShown) {
                    return;
                }
                stateShown = request;
                stateShownAt = Date.now();
                if (status !== 'success' || !$.isPlainObject(data) || data.status === 'failed') {
                    showNoStatus();
                    return;
                }
                var body = $('#unboundupstream-state tbody').empty();
                var members = $('#unboundupstream-members tbody').empty();
                $('#unboundupstream-tunnel-note').toggle(data.mode === 'tunnel' && !data.dry_run);
                showRules(data);
                $('#unboundupstream-rules-box').show();
                var route = data.route || {};
                var contract = data.contract || {};
                body.append(row(tr("{{ lang._('Mode') }}"), plain(data.mode) + (data.dry_run ? ' (' + tr("{{ lang._('dry run') }}") + ')' : '')));
                body.append(row(tr("{{ lang._('Member') }}"), data.member === null ? '' : plain(data.member) + ' (' + tr("{{ lang._('tier') }}") + ' ' + data.tier + ')'));
                body.append(row(tr("{{ lang._('Unbound') }}"), data.unbound.running ? (data.unbound.control_ok ? tr("{{ lang._('running') }}") : tr("{{ lang._('running, control channel silent') }}")) : tr("{{ lang._('not running') }}")));
                body.append(row(tr("{{ lang._('Live root forwarders') }}"), data.live_root === null ? tr("{{ lang._('unknown') }}") : plain(data.live_root.join(', '))));
                body.append(row(tr("{{ lang._('Configured root forwarders') }}"), plain((data.configured_root.addrs || []).join(', ')) + (data.configured_root.tls ? ' (TLS)' : '')));
                body.append(row(tr("{{ lang._('TLS flag last applied') }}"), data.tls_applied === null ? '' : yesno(data.tls_applied)));
                /* one address: one "Resolver route" row, from route; several: a row for each, named by its address */
                if ((data.addresses || []).length <= 1) {
                    body.append(row(tr("{{ lang._('Resolver route') }}"), routeText(route)));
                } else {
                    $.each(data.routes, function (addr, r) {
                        body.append(row(tr("{{ lang._('Resolver route') }}") + ' (' + plain(addr) + ')', routeText(r)));
                    });
                }
                body.append(row(tr("{{ lang._('Fail closed') }}"), plain((data.fail_closed || {}).label) || tr("{{ lang._('off') }}")));
                body.append(row(tr("{{ lang._('Last direct check') }}"), check((data.checks || {}).direct)));
                body.append(row(tr("{{ lang._('Last check through Unbound') }}"), check((data.checks || {}).unbound)));
                var ls = data.last_switch;
                body.append(row(tr("{{ lang._('Last switch') }}"), ls ? time(ls.at) + ': ' + plain(ls.from) + ' -> ' + plain(ls.to) + ' (' + plain(ls.reason) + ')' : ''));
                body.append(row(tr("{{ lang._('Next action') }}"), plain(data.next.action) + (data.next.reasons.length ? ' (' + plain(data.next.reasons.join('; ')) + ')' : '')));
                $.each(data.members || [], function (i, m) {
                    members.append($('<tr/>')
                        .append($('<td/>').text(plain(m.name)))
                        .append($('<td/>').text(m.tier))
                        .append($('<td/>').text(plain(m.resolver)))
                        .append($('<td/>').text((readings[m.kind] || plain(m.kind)) + (m.carried ? tr("{{ lang._(', monitor restarted') }}") : '')))
                        .append($('<td/>').text(m.verdict === null ? tr("{{ lang._('up') }}") : plain(m.verdict)))
                        .append($('<td/>').text(yesno(m.usable || m.carried)))
                        .append($('<td/>').text(m.resolver_failed_for === null ? '' : m.resolver_failed_for + ' s'))
                        .append($('<td/>').text(plain(m.healthy_for_text)))
                        .append($('<td/>').text(lastDown(m.last_down))));
                });
                var notes = [];
                $.each(contract.failures || [], function (i, f) { notes.push(tr("{{ lang._('Tunnel mode refused:') }}") + ' ' + plain(f)); });
                $.each(contract.notes || [], function (i, n) { notes.push(plain(n)); });
                /* one line per refusal or note, each set as text */
                var box = $('#unboundupstream-notes').empty();
                $.each(notes, function (i, n) { box.append($('<div/>').text(n)); });
                box.toggle(notes.length > 0);
            });
        }

        /* the two fail-closed rows mean nothing while the fallback is off */
        function toggleFailClosed() {
            var on = $('#unboundupstream\\.fallback').is(':checked');
            $('#unboundupstream\\.fail_closed, #unboundupstream\\.fail_closed_networks').closest('tr').toggle(on);
        }
        $('#unboundupstream\\.fallback').on('change', toggleFailClosed);
        /* a box is greyed out while the box it belongs to is off, and keeps its value, also in what is saved */
        function enabledFollows(owner, enabled) {
            var settle = function () { enabled.prop('disabled', !owner.prop('checked')); };
            owner.on('change', settle);
            settle();
        }
        enabledFollows($('#unboundupstream\\.rules_create'), $('#unboundupstream\\.rules_enabled'));
        /* the firewall rules' mode that the form asks for, when it would use the tunnel without rules that block: log or
           off. Null for block, and while the plugin is off or in dry run */
        function bareMode() {
            var on = function (field) { return $('#unboundupstream\\.' + field).prop('checked'); };
            if (!on('enabled') || on('dry_run')) {
                return null;
            }
            return !on('rules_create') ? 'off' : (on('rules_enabled') ? null : 'log');
        }
        /* whether the settings last read or saved use the tunnel without rules that block: the user knows, and is not
           asked again */
        var bareSaved = false;
        mapDataToFormUI({'frm_general': '/api/unboundupstream/settings/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            toggleFailClosed();
            bareSaved = bareMode() !== null;
        });
        /* the per-member resolvers: each row is saved by its own dialog, then applied (below) */
        /* core's row delete fires settings-changed whatever the reply, so a refused delete would be applied too;
           its delete-selected sends the rows in batches and fires it only when every batch succeeds, so a refused
           batch would leave another batch's saved deletion unapplied. Both commands here send all their rows in one
           call, which del_resolver deletes together or, refused, not at all, and fire it only when the reply says
           deleted */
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
        $('#{{ formGridResolver['table_id'] }}').UIBootgrid({
            search: '/api/unboundupstream/settings/search_resolver',
            get: '/api/unboundupstream/settings/get_resolver/',
            set: '/api/unboundupstream/settings/set_resolver/',
            add: '/api/unboundupstream/settings/add_resolver/',
            del: '/api/unboundupstream/settings/del_resolver/',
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
        });
        /* the question before the tunnel is used without rules of the plugin's that block: what that means, for the
           addresses the rules are for, the Default in the form and each saved row's. apply runs on Apply, cancel on
           Cancel, which are the only ways out. The form can change until the rows are there, so it is read then: when its
           rules block by now, there is nothing to ask */
        function askBare(apply, cancel) {
            ajaxCall('/api/unboundupstream/settings/search_resolver', {}, function (data, status) {
                var mode = bareMode();
                if (mode === null) {
                    apply();
                    return;
                }
                var addresses = [];
                if (status === 'success' && data && $.isArray(data.rows)) {
                    var rows = $.map(data.rows, function (r) { return plain(r.address); });
                    $.each([$.trim($('#unboundupstream\\.resolver').val())].concat(rows), function (i, address) {
                        if (address !== '' && $.inArray(address, addresses) === -1) {
                            addresses.push(address);
                        }
                    });
                }
                var text = mode === 'log'
                    ? tr("{{ lang._('The plugin\'s rules only log. When a tunnel restarts, Unbound\'s queries to %s can leave by the WAN unencrypted, unless rules of your own stop them. To let the plugin\'s rules stop them, turn Enabled on.') }}")
                    : tr("{{ lang._('The plugin writes no rules. When a tunnel restarts, Unbound\'s queries to %s can leave by the WAN unencrypted, unless rules of your own stop them. To let the plugin\'s rules stop them, turn Create and Enabled on.') }}");
                /* a dialog that is closing still takes clicks while it fades, so only the first click counts */
                var answer = function (run) {
                    return function (dialog) {
                        if (dialog.isOpened()) {
                            dialog.close();
                            run();
                        }
                    };
                };
                BootstrapDialog.show({
                    type: BootstrapDialog.TYPE_WARNING,
                    title: asText(tr("{{ lang._('The plugin\'s firewall rules do not block') }}")),
                    message: asText(fill(text, [addresses.join(', ') || tr("{{ lang._('the resolvers') }}")])),
                    closable: false,
                    buttons: [
                        {label: asText(tr("{{ lang._('Cancel') }}")), action: answer(cancel)},
                        {label: asText(tr("{{ lang._('Apply') }}")), cssClass: 'btn-warning', action: answer(apply)}
                    ]
                });
            });
        }
        $('#reconfigureAct').SimpleActionButton({
            onPreAction: function () {
                var dfObj = new $.Deferred();
                /* off until the settings are saved or not: a click before that would ask again, about a save that its
                   Cancel no longer stops. Core's button only changes its icon, so nothing else turns it on or off */
                var button = $('#reconfigureAct').prop('disabled', true);
                dfObj.always(function () { button.prop('disabled', false); });
                var save = function () {
                    var bare = bareMode() !== null;
                    saveFormToEndpoint('/api/unboundupstream/settings/set', 'frm_general', function () { bareSaved = bare; dfObj.resolve(); }, true, function () { dfObj.reject(); });
                };
                if (bareMode() === null || bareSaved) {
                    save();
                } else {
                    askBare(save, function () { dfObj.reject(); });
                }
                return dfObj;
            },
            onAction: function () { refreshState(); }
        });
        /* a row the grid saved or deleted is applied at once, as Apply applies the settings it saves: evaluations
           read the saved rows every minute, and only Apply's filter reload renders the rules a new resolver needs,
           so a row saved but not applied would fall back to Unbound's own forwarders; a refused add, edit or delete
           fires no settings-changed (the delete through the grid's own command above) and is not applied */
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
        refreshState();
        /* the plugin evaluates every minute and on gateway events: keep the page current */
        setInterval(function () {
            if (Date.now() - stateShownAt > stateLimit) {
                showNoStatus();
            }
            refreshState();
        }, 10000);
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general']) }}
</div>
<div class="content-box">
    <table class="table table-condensed">
        <tr><td><h3>{{ lang._('Per-member resolvers') }}</h3>
            <p>
            {{ lang._('Each row is applied as soon as it is saved or deleted; the settings above still need Apply.') }}
            </p>
        </td></tr>
        <tr><td>
            {{ partial('layout_partials/base_bootgrid_table', formGridResolver) }}
        </td></tr>
    </table>
</div>
<div class="content-box" id="unboundupstream-rules-box" style="display: none;">
    <div style="padding: 0 20px;">
        <h3>{{ lang._('Firewall rules') }}</h3>
        <div id="unboundupstream-rules-summary"></div>
        <p class="text-muted" id="unboundupstream-rules-read"></p>
        <div id="unboundupstream-rules-monitors"></div>
    </div>
    <p class="unboundupstream-rules-place" style="display: none; padding: 0 20px;"><a href="/ui/firewall/filter#interface=__any" target="_blank" rel="noopener noreferrer">{{ lang._('See them in the full list of rules') }}</a></p>
    <div class="table-responsive" id="unboundupstream-rules-list" style="display: none;">
        <table class="table table-condensed" id="unboundupstream-rules">
            <thead>
                <tr>
                    <th>{{ lang._('Rule') }}</th>
                    <th>{{ lang._('Interface') }}</th>
                    <th>{{ lang._('To') }}</th>
                    <th>{{ lang._('State') }}</th>
                    <th>{{ lang._('ID') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    </div>
    <div class="unboundupstream-rules-place" style="display: none; padding: 10px 20px;">
        <p>{{ lang._("They are in the group Automatically generated rules: after OPNsense's own rules and before all of yours.") }}</p>
        <p>{{ lang._('Open that group, as it is closed at first. An ID opens the rule alone, without its neighbours.') }}</p>
    </div>
</div>
<div class="content-box">
    <div class="alert alert-info" id="unboundupstream-notes" style="display: none;"></div>
    <div style="padding: 10px 20px 0;">
        <p id="unboundupstream-tunnel-note" style="display: none;">{{ lang._("Unbound's own settings page keeps showing its configured forwarders while the tunnel is in use") }}</p>
        <p><a href="https://legotypes.github.io/unbound-upstream/#working" target="_blank" rel="noopener noreferrer"><i class="fa fa-external-link fa-fw"></i>{{ lang._('How to check that it works') }}</a></p>
    </div>
    <table class="table table-condensed" id="unboundupstream-state">
        <tbody></tbody>
    </table>
    <table class="table table-condensed" id="unboundupstream-members">
        <thead>
            <tr>
                <th>{{ lang._('Member') }}</th>
                <th>{{ lang._('Tier') }}</th>
                <th>{{ lang._('Resolver') }}</th>
                <th>{{ lang._('Reading') }}</th>
                <th>{{ lang._('Verdict') }}</th>
                <th>{{ lang._('Usable') }}</th>
                <th>{{ lang._('Resolver failed for') }}</th>
                <th title="{{ lang._('How long the member has been continuously healthy. DNS returns to it only once this reaches the failback delay.') }}">{{ lang._('Healthy for') }}</th>
                <th>{{ lang._('Last down') }}</th>
            </tr>
        </thead>
        <tbody></tbody>
    </table>
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/unboundupstream/service/reconfigure'}) }}
{{ partial('layout_partials/base_dialog', ['fields': resolverForm, 'id': formGridResolver['edit_dialog_id'],
    'label': lang._('Edit per-member resolver')]) }}
