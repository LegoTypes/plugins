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
           view_html_safe()), which .text() and .attr() would show as it is */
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
        /* the note about a selected gateway that is no internet connection, or null. The lists do not offer one, so it was
           selected before they left it out */
        var notInternet = {
            'vpn': tr("{{ lang._('%s is a VPN tunnel. Deselect it: this plugin is for internet connections.') }}"),
            'loopback': tr("{{ lang._('%s is on a loopback interface. Deselect it: this plugin is for internet connections.') }}")
        };
        function notInternetNote(row) {
            return row.not_internet ? fill(notInternet[row.not_internet], [plain(row.name)]) : null;
        }
        /* one line per note, each set as text */
        function showNotes(box, notes) {
            box.empty();
            $.each(notes, function (i, n) { box.append($('<div/>').text(n)); });
            box.toggle(notes.length > 0);
        }
        function failbackText(f) {
            if (!f) { return ''; }
            if (f.state === 'moving') { return "{{ lang._('moving connections back') }}"; }
            var mins = Math.ceil(f.left / 60);
            if (f.state === 'waiting') { return "{{ lang._('pending: waiting for a clean reading, then') }} " + mins + " {{ lang._('min') }}"; }
            return "{{ lang._('pending:') }} " + mins + " {{ lang._('min left') }}";
        }
        /* IPv6 on a gateway. That it is refused comes from what pf does, never from what was decided */
        var ipv6States = {
            'in_service': tr("{{ lang._('in service') }}"),
            'refused': tr("{{ lang._('refused') }}"),
            'lossy_dry': tr("{{ lang._('lossy (dry run)') }}"),
            'lossy_log': tr("{{ lang._('lossy (log only)') }}"),
            'lossy_watch': tr("{{ lang._('lossy (watching only)') }}"),
            'lossy_pending': tr("{{ lang._('lossy, the rule is not loaded yet') }}"),
            'no_ipv4': tr("{{ lang._('lossy, no IPv4 good enough to use instead') }}"),
            'same_link': tr("{{ lang._('lossy, and IPv4 on the same link is too') }}")
        };
        /* a lossy one that should be refused and has its rule, or of which it is not known whether it is refused */
        var ipv6Pending = {
            'ready': tr("{{ lang._('lossy, not refused yet') }}"),
            'verifying': tr("{{ lang._('lossy, checking whether it is refused') }}"),
            'unknown': tr("{{ lang._('lossy, not known whether it is refused') }}")
        };
        /* the same doubt about one that is not known to be lossy */
        var ipv6Unsure = {
            'verifying': tr("{{ lang._('checking whether it is refused') }}"),
            'unknown': tr("{{ lang._('not known whether it is refused') }}")
        };
        /* why a gateway can have no rule */
        var ipv6NoRule = {
            'disabled': tr("{{ lang._('none: the gateway is disabled') }}"),
            'interface': tr("{{ lang._('none: its interface is off or has no device') }}"),
            'name': tr("{{ lang._('none: pf cannot take its name') }}")
        };
        var ruleStates = {
            'ready': tr("{{ lang._('ready') }}"),
            'refusing': tr("{{ lang._('refusing') }}"),
            'log': tr("{{ lang._('log only') }}"),
            'pending': tr("{{ lang._('not loaded yet') }}"),
            'leftover': tr("{{ lang._('still in pf until the next reload') }}"),
            'verifying': tr("{{ lang._('being verified') }}"),
            'unknown': tr("{{ lang._('not known') }}")
        };
        function ipv6StateText(row, pfOff) {
            if (row.unsure) { return (row.state === 'in_service' ? ipv6Unsure : ipv6Pending)[row.unsure]; }
            if (row.state === 'lossy_pending') {
                if (pfOff) { return tr("{{ lang._('lossy, not refused: packet filtering is off') }}"); }
                var missing = row.rules.some(function (rule) { return rule.kind === 'block' && rule.state === 'pending'; });
                return missing ? ipv6States[row.state] : ipv6Pending.ready;
            }
            return ipv6States[row.state] || plain(row.state);
        }
        /* the states of a rule that pf holds: only those have something to open, and only those are without effect while
           packet filtering is off */
        function ruleInPf(rule) {
            return $.inArray(rule.state, ['ready', 'refusing', 'log', 'leftover']) !== -1;
        }
        function ruleText(rule, pfOff) {
            var text = pfOff && ruleInPf(rule) ? tr("{{ lang._('packet filtering is off') }}") : ruleStates[rule.state] || plain(rule.state);
            return rule.kind === 'reset' ? tr("{{ lang._('resets:') }}") + ' ' + text : text;
        }
        /* what the Rule cell says when there is no rule and none is wanted */
        function noRuleText(data, row) {
            if (!data.enabled) { return tr("{{ lang._('none: the plugin is off') }}"); }
            return data.ipv6.mode === 'off' ? tr("{{ lang._('none: watching only') }}") : ipv6NoRule[row.no_rule] || '';
        }
        /* a rule's ID, its first characters, with the whole of it as the title; and its log, as every rule but the reset
           rule logs */
        function ruleId(rule) {
            var id = plain(rule.label);
            var short = id.substring(0, 8) + '…';
            var line = $('<div/>');
            if (!ruleInPf(rule)) {
                return line.append($('<span class="text-muted"/>').attr('title', id).text(short));
            }
            line.append(link(short, ruleHref(rule.label)).attr('title', id));
            if (rule.kind !== 'reset') {
                line.append(' ', $('<small/>').append(link(tr("{{ lang._('log') }}"), ruleLogHref(rule.label))));
            }
            return line;
        }
        /* a row per IPv6 gateway, with a line per rule. The table is built again only when something in it changed, so a
           click on an ID or a selection of it outlives the next status */
        var ipv6Shown = null;
        function showIpv6Rows(data) {
            var rows = data.ipv6.rows;
            var pfOff = data.ipv6.pf_on === false;
            var now = JSON.stringify([rows, pfOff, data.ipv6.mode, data.enabled]);
            if (now === ipv6Shown) {
                return;
            }
            ipv6Shown = now;
            var body = $('#wanfailover-ipv6 tbody').empty();
            $.each(rows, function (i, row) {
                var rules = $('<td/>');
                var ids = $('<td/>');
                if (row.rules.length === 0) { rules.text(noRuleText(data, row)); }
                $.each(row.rules, function (j, rule) {
                    rules.append($('<div/>').text(ruleText(rule, pfOff)));
                    ids.append(ruleId(rule));
                });
                body.append($('<tr/>')
                    .append($('<td/>').text(plain(row.name)))
                    .append($('<td/>').text(ipv6StateText(row, pfOff)))
                    .append($('<td/>').text(plain(row.status)))
                    .append($('<td/>').text(row.loss === null ? '~' : row.loss + ' %'))
                    .append($('<td/>').text(plain(row.judgement)))
                    .append(rules)
                    .append($('<td/>').text(plain(row.refused)))
                    .append(ids));
            });
            $('#wanfailover-ipv6-list').toggle(rows.length > 0);
            /* where to see the rules, only once there is one to see */
            $('#wanfailover-ipv6-place').toggle(rows.some(function (row) { return row.rules.some(ruleInPf); }));
        }
        /* whether an IPv6 gateway is selected, as far as can be read */
        function usesIpv6(data) {
            var six = data.ipv6;
            return !!six && (six.rows.length > 0 || six.duplicates.length > 0 || six.unresolved.length > 0 || six.error !== null);
        }
        /* whether there is anything to say about IPv6: without a selected gateway only what pf still has of an earlier one */
        function hasIpv6(data) {
            return usesIpv6(data) || (!!data.ipv6 && data.ipv6.deselected);
        }
        function showIpv6(data) {
            var shown = hasIpv6(data);
            $('#wanfailover-ipv6-box').toggle(shown);
            if (!shown) {
                return;
            }
            var notes = [];
            if (data.ipv6.error !== null) { notes.push(fill(tr("{{ lang._('The IPv6 status could not be read: %s') }}"), [plain(data.ipv6.error)])); }
            if (data.ipv6.deselected) { notes.push(tr("{{ lang._('IPv6 rules of a gateway that is no longer selected are still in pf. They go with the next evaluation or filter reload.') }}")); }
            if (usesIpv6(data) && data.wans.length === 0 && (data.unresolved || []).length === 0) { notes.push(tr("{{ lang._('No IPv4 WAN gateway selected: IPv6 is never refused.') }}")); }
            notes = notes.concat($.map(data.ipv6.rows, notInternetNote));
            $.each(data.ipv6.duplicates, function (i, n) { notes.push(fill(tr("{{ lang._('%s is not watched: another selected gateway is on the same interface. Select one of them.') }}"), [plain(n)])); });
            $.each(data.ipv6.unresolved, function (i, u) { notes.push(fill(tr("{{ lang._('A selected IPv6 gateway is not watched, as it no longer exists or its interface has no device: %s') }}"), [plain(u)])); });
            $.each(data.ipv6.rows, function (i, row) {
                if (row.unjudgeable === 'disabled') { notes.push(fill(tr("{{ lang._('%s is disabled, so IPv6 is never refused on it. Enable it under System: Gateways: Configuration, or deselect it.') }}"), [plain(row.name)])); }
                if (row.unjudgeable === 'monitor_disable') { notes.push(fill(tr("{{ lang._('%s has gateway monitoring disabled, so IPv6 is never refused on it. Enable monitoring under System: Gateways: Configuration, or deselect it.') }}"), [plain(row.name)])); }
            });
            showNotes($('#wanfailover-ipv6-notes'), notes);
            showIpv6Rows(data);
        }
        /* without a status nothing is claimed */
        function showNoStatus() {
            $('#wanfailover-holds tbody').empty()
                .append($('<tr/>').append($('<td colspan="6"/>').text("{{ lang._('Status unavailable.') }}")));
            $('#wanfailover-notes, #wanfailover-ipv6-box').hide();
        }
        /* counts the status requests: a reply that a newer one has overtaken is dropped, so an old state never comes
           back over the one after an Apply */
        var asked = 0;
        var answered = 0;
        var askedAt = 0;
        /* whether the last status had something about IPv6: the page then keeps itself current */
        var watching = false;
        /* the selected gateways that are not watched, as another one on their interface is */
        var ipv6Duplicates = [];
        /* whether a reply has a status in it: a request that failed has no WANs */
        function isStatus(data) {
            return !!data && data.status !== 'failed' && !!data.wans;
        }
        /* done, when given, runs with the reply once it is there, also when there is no status in it */
        function refreshHolds(done) {
            var request = ++asked;
            askedAt = Date.now();
            ajaxGet('/api/wanfailover/service/wan_status', {}, function (data) {
                try {
                    if (request > answered) {
                        answered = request;
                        showStatus(data);
                    }
                } finally {
                    if (done) { done(data); }
                }
            });
        }
        function showStatus(data) {
            if (!isStatus(data)) {
                showNoStatus();
                return;
            }
            watching = hasIpv6(data);
            ipv6Duplicates = $.map(data.ipv6 ? data.ipv6.duplicates : [], plain);
            var body = $('#wanfailover-holds tbody').empty();
            $.each(data.wans || [], function (i, w) {
                body.append($('<tr/>')
                    .append($('<td/>').text(plain(w.name)))
                    .append($('<td/>').text(w.held ? "{{ lang._('held') }}" : (w.simulated ? "{{ lang._('held (dry run, simulated)') }}" : (w.force_down ? "{{ lang._('forced down (not by this plugin)') }}" : "{{ lang._('in service') }}"))))
                    .append($('<td/>').text(plain(w.status)))
                    .append($('<td/>').text(w.loss === null ? '~' : w.loss + ' %'))
                    .append($('<td/>').text(plain(w.judgement || '')))
                    .append($('<td/>').text(failbackText(w.failback))));
            });
            var notes = [];
            if (data.dry) { notes.push("{{ lang._('Dry run: holds are simulated and logged; nothing is held, killed or restarted.') }}"); }
            if (data.enabled && (data.wans || []).length < 2) {
                notes.push(usesIpv6(data) ? tr("{{ lang._('Fewer than two IPv4 WAN gateways selected: no IPv4 WAN can be held.') }}")
                    : "{{ lang._('Fewer than two IPv4 WAN gateways selected: nothing can be held.') }}");
            }
            if (data.foreign > 0) { notes.push("{{ lang._('A hold record that does not belong to this plugin was ignored; its gateway keeps force_down until it is cleared by hand.') }}"); }
            if (data.state_corrupt) { notes.push("{{ lang._('The runtime state was unreadable and started fresh.') }}"); }
            $.each(data.unresolved || [], function (i, u) { notes.push("{{ lang._('A selected gateway no longer exists:') }} " + plain(u)); });
            notes = notes.concat($.map(data.wans || [], notInternetNote));
            $.each(data.wans || [], function (i, w) {
                if (w.unjudgeable === 'disabled') { notes.push("{{ lang._('%s is disabled: the plugin can never judge it, so it never backs a hold. Enable it under System: Gateways: Configuration, or deselect it.') }}".replace('%s', plain(w.name))); }
                if (w.unjudgeable === 'monitor_disable') { notes.push("{{ lang._('%s has gateway monitoring disabled: the plugin can never judge it, so it never backs a hold. Enable monitoring under System: Gateways: Configuration, or deselect it.') }}".replace('%s', plain(w.name))); }
            });
            $.each((data.contract || {}).judging || [], function (i, p) { notes.push("{{ lang._('Core changed (no new holds; all holds released if it lasts 3 minutes):') }} " + plain(p)); });
            $.each((data.contract || {}).command || [], function (i, p) { notes.push("{{ lang._('Core changed (no new holds):') }} " + plain(p)); });
            $.each((data.contract || {}).failback || [], function (i, p) { notes.push("{{ lang._('Core changed (failback suspended):') }} " + plain(p)); });
            $.each((data.contract || {}).tailscale || [], function (i, p) { notes.push("{{ lang._('Tailscale restarts off:') }} " + plain(p)); });
            $.each((data.contract || {}).removal || [], function (i, p) { notes.push("{{ lang._('Core changed (affects only a package removal when configd does not answer):') }} " + plain(p)); });
            $.each((data.contract || {}).names || [], function (i, p) { notes.push("{{ lang._('Core changed (a gateway name core accepts may read here as unresolved):') }} " + plain(p)); });
            $.each((data.contract || {}).watcher || [], function (i, p) { notes.push("{{ lang._('Core changed (every hold and release restarts all gateway monitors):') }} " + plain(p)); });
            $.each((data.contract || {}).ipv6 || [], function (i, p) { notes.push(tr("{{ lang._('Core changed (no new IPv6 refusal; all end within 3 minutes if it lasts):') }}") + ' ' + plain(p)); });
            showNotes($('#wanfailover-notes'), notes);
            showIpv6(data);
        }

        function field(name) {
            return $('#wanfailover\\.' + name);
        }
        function ipv6Selected() {
            return field('ipv6_gateways').find('option:selected');
        }
        /* a box is greyed out while what it belongs to is off, and keeps its value, also in what is saved. Core's links that
           clear or fill a selection raise no change, only the selection's refresh */
        function enabledFollows(owners, box, on) {
            var settle = function () { box.prop('disabled', !on()); };
            owners.on('change refreshed.bs.select', settle);
            settle();
        }
        enabledFollows(field('ipv6_gateways'), field('ipv6_create'), function () { return ipv6Selected().length > 0; });
        enabledFollows(field('ipv6_gateways').add(field('ipv6_create')), field('ipv6_enabled'), function () {
            return ipv6Selected().length > 0 && field('ipv6_create').prop('checked');
        });
        /* the options of the gateways that the form refuses on: their rules act as soon as the gateway is lossy */
        function refusingIn() {
            var on = function (name) { return field(name).prop('checked'); };
            return on('enabled') && !on('dry') && on('ipv6_create') && on('ipv6_enabled') ? ipv6Selected().get() : [];
        }
        /* the UUIDs of those that the settings last read or saved refuse on: about them there is nothing new to ask */
        var refusingSaved = [];
        function refusingIds() {
            return $.map(refusingIn(), function (option) { return option.value; });
        }
        /* a gateway that another one on its interface kept out is new too once a gateway is deselected: it can be the next one
           that is watched there */
        function newlyRefusing() {
            var ids = refusingIds();
            var deselects = refusingSaved.some(function (id) { return $.inArray(id, ids) === -1; });
            return $.grep(refusingIn(), function (option) {
                return $.inArray(option.value, refusingSaved) === -1 || (deselects && $.inArray($(option).text(), ipv6Duplicates) !== -1);
            });
        }
        /* what the question says of a gateway, by a status: that it is lossy, or that this is not known; null for one that does
           not belong in it. Not known is a gateway that has no row, as it is not saved yet, one that no evaluation has judged,
           each of them while the plugin is off, and each of them without a status. One that can have no rule or is never
           judged is never refused */
        function questionAbout(option, data) {
            var unchecked = 'unchecked';
            if (!isStatus(data) || !data.ipv6) { return unchecked; }
            if ($.inArray(option.value, data.ipv6.unresolved) !== -1) { return null; }
            var row = $.grep(data.ipv6.rows, function (r) { return plain(r.name) === $(option).text(); })[0];
            if (!row) { return unchecked; }
            if (row.no_rule || row.unjudgeable) { return null; }
            if (row.state.indexOf('lossy') === 0) { return 'lossy'; }
            return !data.enabled || row.judgement === null ? unchecked : null;
        }
        mapDataToFormUI({'frm_general': '/api/wanfailover/settings/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
            refusingSaved = refusingIds();
        });
        var ipv6Questions = {
            'lossy': tr("{{ lang._('%s is lossy at the moment. After Apply, its open IPv6 connections end and devices use IPv4.') }}"),
            'unchecked': tr("{{ lang._('%s has not been checked yet. If it is lossy now, its open IPv6 connections end after Apply and devices use IPv4.') }}")
        };
        /* the question before IPv6 is refused at once, as a selected gateway is lossy now or may be, by a status asked for here.
           apply runs on Apply, cancel on Cancel, which are the only ways out. The form can change until the status is there, so
           it is read then: when there is nothing to warn of, nothing is asked */
        function askRefusing(apply, cancel) {
            refreshHolds(function (data) {
                var message = $('<div/>');
                var lossy = false;
                $.each(newlyRefusing(), function (i, option) {
                    var about = questionAbout(option, data);
                    if (about === null) { return; }
                    lossy = lossy || about === 'lossy';
                    message.append($('<p/>').append(asText(fill(ipv6Questions[about], [$(option).text()]))));
                });
                if (message.children().length === 0) {
                    apply();
                    return;
                }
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
                    title: asText(lossy ? tr("{{ lang._('IPv6 will be refused now') }}") : tr("{{ lang._('IPv6 may be refused now') }}")),
                    message: message,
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
                var save = function () {
                    var refusing = refusingIds();
                    saveFormToEndpoint('/api/wanfailover/settings/set', 'frm_general', function () { refusingSaved = refusing; dfObj.resolve(); }, true, function () { dfObj.reject(); });
                };
                if (newlyRefusing().length === 0) {
                    save();
                } else {
                    /* off until the settings are saved or not: a click before that would ask again, about a save that its
                       Cancel no longer stops */
                    var button = $('#reconfigureAct').prop('disabled', true);
                    dfObj.always(function () { button.prop('disabled', false); });
                    askRefusing(save, function () { dfObj.reject(); });
                }
                return dfObj;
            },
            onAction: function () { refreshHolds(); }
        });
        $('#releaseAct').SimpleActionButton({onAction: function () { refreshHolds(); }});
        $('#failbackNowAct').SimpleActionButton({onAction: function () { refreshHolds(); }});
        refreshHolds();
        /* the plugin evaluates every minute and on gateway events: with an IPv6 gateway selected the page keeps itself current,
           one request at a time. A request can stay without a reply for minutes, and an old state must not stand that long.
           A page that nobody sees asks for nothing, and asks at once when it is shown again */
        function keepCurrent() {
            if (!watching || document.hidden) { return; }
            if (answered !== asked && Date.now() - askedAt > 30000) { showNoStatus(); }
            if (answered === asked) { refreshHolds(); }
        }
        setInterval(keepCurrent, 10000);
        $(document).on('visibilitychange', keepCurrent);
    });
</script>

<div class="content-box">
    {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general']) }}
</div>
<div class="content-box">
    <div class="alert alert-info" id="wanfailover-notes" style="display: none;"></div>
    <h3 style="padding: 0 20px;">{{ lang._('IPv4') }}</h3>
    <table class="table table-condensed" id="wanfailover-holds">
        <thead>
            <tr>
                <th>{{ lang._('Gateway') }}</th>
                <th>{{ lang._('Held') }}</th>
                <th>{{ lang._('Status') }}</th>
                <th>{{ lang._('Loss') }}</th>
                <th>{{ lang._('Judgement') }}</th>
                <th>{{ lang._('Failback') }}</th>
            </tr>
        </thead>
        <tbody></tbody>
    </table>
    <button class="btn btn-default" id="releaseAct" data-endpoint="/api/wanfailover/service/release" data-label="{{ lang._('Release holds') }}" type="button"></button>
    <button class="btn btn-default" id="failbackNowAct" data-endpoint="/api/wanfailover/service/failback_now" data-label="{{ lang._('Fail back now') }}" type="button"></button>
</div>
<div class="content-box" id="wanfailover-ipv6-box" style="display: none;">
    <h3 style="padding: 0 20px;">{{ lang._('IPv6') }}</h3>
    <div class="alert alert-info" id="wanfailover-ipv6-notes" style="display: none;"></div>
    <div class="table-responsive" id="wanfailover-ipv6-list" style="display: none;">
        <table class="table table-condensed" id="wanfailover-ipv6">
            <thead>
                <tr>
                    <th>{{ lang._('Gateway') }}</th>
                    <th>{{ lang._('IPv6') }}</th>
                    <th>{{ lang._('Status') }}</th>
                    <th>{{ lang._('Loss') }}</th>
                    <th>{{ lang._('Judgement') }}</th>
                    <th>{{ lang._('Rule') }}</th>
                    <th>{{ lang._('Refused') }}</th>
                    <th>{{ lang._('ID') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    </div>
    <div id="wanfailover-ipv6-place" style="display: none; padding: 10px 20px;">
        <p>{{ lang._("The rules are in the group Automatically generated rules: after OPNsense's own rules and before all of yours. Open that group, as it is closed at first.") }}</p>
        <p><a href="/ui/firewall/filter#interface=__any" target="_blank" rel="noopener noreferrer">{{ lang._('See them in the full list of rules') }}</a></p>
    </div>
</div>
{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/wanfailover/service/reconfigure'}) }}
