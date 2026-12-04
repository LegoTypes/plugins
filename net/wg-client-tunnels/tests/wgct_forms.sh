#!/bin/sh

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
#
# Forms test: the forms and the page are built from core parts. Every <help> is plain text, as core shows it (no
# markup, entity, quote or CDATA, printable ASCII only), and states no default and no range (the refusals state
# the ranges); no grid column has a fixed width; labels are in sentence case. The page has no inline style block
# and no width style, and uses core's apply button with its service controls, core's grids and core's help. The two
# block rules have their Enabled in Settings and their four boxes in Create; the page has the rows' Firewall rules
# and Stop managing, a text for every state and reason the command line has a word for, and no text in its script
# that is not translated. What a rule reads as, which rule is a link and which words are posted are held word for word:
# the page must not say Blocking of a rule that only logs, nor post what the boxes do not show. Every text of the script is
# decoded, the lines of changes wrap and stay apart, and the rows of boxes stay in place while one is changed. It reads the
# plugin tree directly, with POSIX sh, sed, awk and grep, so it runs on the Mac, like the header test.
#
# Usage: wgct_forms.sh /path/to/net/wg-client-tunnels

set -u
D="$1"
F="$D/src/opnsense/mvc/app/controllers/OPNsense/WGClientTunnels/forms"
V="$D/src/opnsense/mvc/app/views/OPNsense/WGClientTunnels/index.volt"
pass=0
fail=0

# report DESC BAD: PASS when BAD (the offending lines, evidence) is empty
report() {
    if [ -z "$2" ]; then
        pass=$((pass + 1)); echo "[PASS] $1"
    else
        fail=$((fail + 1)); echo "[FAIL] $1"
        printf '%s\n' "$2" | sed 's/^/      | /'
    fi
}

# forms PATTERN: the forms' lines matching PATTERN, as FILE:LINE:TEXT with the file's name only
forms() {
    grep -n -H -e "$1" "$F"/*.xml | sed "s|^$F/||"
}

# every <help> as FILE:LINE:TEXT; a <help> that does not close on its own line cannot be read, and is evidence itself
helps=$(forms '^[[:space:]]*<help>')
[ -n "$helps" ] || helps="no <help> in $F"
texts=$(printf '%s\n' "$helps" | sed -n 's|^\([^:]*:[0-9]*:\).*<help>\(.*\)</help>.*$|\1\2|p')
unclosed=$(printf '%s\n' "$helps" | grep -v '</help>')

bad=$(printf '%s\n' "$unclosed"; printf '%s\n' "$texts" | grep -e '[<>&"]'; printf '%s\n' "$texts" | LC_ALL=C grep -e '[^ -~]')
report "forms: help text is plain" "$(printf '%s\n' "$bad" | grep -v '^$')"

report "forms: no fixed column width" "$(forms '<width>')"

report "forms: no help states a default" "$(forms 'Normally')"

report "forms: no range in help" "$(printf '%s\n' "$texts" | grep -E -e '1 to 27|1280 to 1420|from 1280')"

# sentence case: after a label's first word, no word is one capital and lower case only (WAN, IPv6 and WireGuard
# are not)
labels=$(forms '^[[:space:]]*<label>' | sed -n 's|^\([^:]*:[0-9]*:\).*<label>\(.*\)</label>.*$|\1\2|p')
bad=$(forms 'Tunnel References'; printf '%s\n' "$labels" \
    | sed 's|^\([^:]*:[0-9]*:\)[^ ]*|\1|' | grep -E -e ' [A-Z][a-z]+( |$)')
report "forms: headings in sentence case" "$(printf '%s\n' "$bad" | grep -v '^$')"

report "forms: the Enable help says Apply with the plugin disabled stops it" \
    "$(grep -A4 -F '<id>wgclienttunnels.enabled</id>' "$F/general.xml" | grep -q -F 'Apply with the plugin disabled stops it' \
        || echo "general.xml: the Enable help does not say it")"

report "page: no inline style block and no width style" "$(grep -n -e '<style' -e 'style="[^"]*width' "$V")"

report "page: no brief beside core's help" "$(grep -n -e 'brief' "$V"; forms '<brief>')"

# The web page's sections are links on the page, never in help text (a link there puts markup and an address into
# translation): each sits in a block that carries its row's help key (data-for help_for_<field>), so the row's help
# icon and core's full help show and hide it with the help, and the page moves the block into the row
report "forms: no web address in help" "$(printf '%s\n' "$texts" | grep -e 'legotypes[.]github[.]io' -e 'https\{0,1\}:')"
# the page outside Volt and HTML comments, so a commented-out block counts as missing
live=$(awk '
    {
        s = $0; out = ""
        while (s != "") {
            if (c == 1) { i = index(s, "#}"); if (i == 0) s = ""; else { c = 0; s = substr(s, i + 2) } }
            else if (c == 2) { i = index(s, "-->"); if (i == 0) s = ""; else { c = 0; s = substr(s, i + 3) } }
            else {
                i = index(s, "{#"); j = index(s, "<!--")
                if (i == 0 && j == 0) { out = out s; s = "" }
                else if (j == 0 || (i != 0 && i < j)) { out = out substr(s, 1, i - 1); c = 1; s = substr(s, i + 2) }
                else { out = out substr(s, 1, j - 1); c = 2; s = substr(s, j + 4) }
            }
        }
        print out
    }
' "$V")
# each link as "<help key> <href>", from a block keyed data-for="help_for_<field>" to its </div>, on one line or many
links=$(printf '%s\n' "$live" | awk '
    { s = $0 }
    match(s, /data-for="help_for_wgclienttunnels[.][a-z0-9_]*"/) { k = substr(s, RSTART + 19, RLENGTH - 20); s = substr(s, RSTART + RLENGTH) }
    k != "" {
        while (match(s, /href="[^"]*"|<\/div>/)) {
            t = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
            if (t == "</div>") { k = ""; break }
            print k " " substr(t, 7, length(t) - 7)
        }
    }
')
want="wgclienttunnels.wan_pins https://legotypes.github.io/wg-upstream-tunnels/#wan-pins
wgclienttunnels.inner_source https://legotypes.github.io/wg-upstream-tunnels/#nat-only
wgclienttunnels.inner_source https://legotypes.github.io/wg-upstream-tunnels/after-setup/#vpn-only-tag"
bad=""
[ "$links" = "$want" ] || bad="the links by row's help key are:
${links:-none}
not:
$want"
# the fields of general.xml that have a non-empty <help>: only those rows have a help icon to show the links
helped=$(awk '
    /<id>/ { id = $0; sub(/.*<id>/, "", id); sub(/<\/id>.*/, "", id) }
    /<help>[^<]/ && id != "" { print id; id = "" }
    /<\/field>/ { id = "" }
' "$F/general.xml")
for f in wan_pins inner_source; do
    printf '%s\n' "$helped" | grep -q -x -F "wgclienttunnels.$f" \
        || bad="$bad${bad:+
}general.xml has no field wgclienttunnels.$f with help, so the row has no help icon to show its links"
    tag=$(printf '%s\n' "$live" | grep -o -e "<div [^>]*data-for=\"help_for_wgclienttunnels[.]$f\"[^>]*>")
    { printf '%s\n' "$tag" | grep -q -F "id=\"wgct-links-$f\"" && printf '%s\n' "$tag" | grep -q -F 'class="hidden"'; } \
        || bad="$bad${bad:+
}no block wgct-links-$f, hidden, keyed to its row's help"
done
# the move, as live code (not a // comment), and the first statement of the ready handler: nothing before it can
# throw and leave the blocks outside the form
first=$(printf '%s\n' "$live" | awk '
    seen { t = $0; sub(/^[[:space:]]+/, "", t)
           if (t != "" && substr(t, 1, 2) != "/" "*" && substr(t, 1, 1) != "*" && substr(t, 1, 2) != "//") { print; exit } }
    /^[[:space:]]*[$][(]document[)][.]ready[(]function [(][)] [{]$/ { seen = 1 }
')
printf '%s\n' "$first" | grep -q -E "^[[:space:]]*[\$][.]each[(][[]'wan_pins', 'inner_source'[]], function [(]i, f[)] [{]\$" \
    || bad="$bad${bad:+
}the ready handler does not start with the move of the links blocks (it starts: ${first:-nothing})"
printf '%s\n' "$live" | grep -q -E "^[[:space:]]*[\$][.]each[(][[]'wan_pins', 'inner_source'[]], function [(]i, f[)] [{]\$" \
    && printf '%s\n' "$live" | grep -q -E "^[[:space:]]*[\$][(]'#wgclienttunnels[\\\\][\\\\][.]' [+] f[)][.]closest[(]'tr'[)][.]children[(]'td'[)][.]eq[(]1[)][.]append[(][\$][(]'#wgct-links-' [+] f[)][.]detach[(][)][)];\$" \
    || bad="$bad${bad:+
}the page does not move each links block into its row"
# every link to the web page opens a new tab, as core's own outside links do (target _blank, rel noopener noreferrer);
# a tag split over lines escapes the per-tag match, so the tags matched must be every link to the web page
n_href=$(printf '%s\n' "$live" | grep -o -e 'href="https://legotypes' | wc -l | tr -d ' ')
n_tag=$(printf '%s\n' "$live" | grep -o -e '<a [^>]*href="https://legotypes[^"]*"[^>]*>' | wc -l | tr -d ' ')
[ "$n_href" = "$n_tag" ] || bad="$bad${bad:+
}$n_href links to the web page but $n_tag whole <a> tags on one line: write each tag on one line"
for a in $(printf '%s\n' "$live" | grep -o -e '<a [^>]*href="https://legotypes[^"]*"[^>]*>' | tr ' ' '\001'); do
    a=$(printf '%s' "$a" | tr '\001' ' ')
    { printf '%s\n' "$a" | grep -q -F 'target="_blank"' && printf '%s\n' "$a" | grep -q -E 'rel="[^"]*noopener' \
        && printf '%s\n' "$a" | grep -q -E 'rel="[^"]*noreferrer'; } \
        || bad="$bad${bad:+
}a web page link without target=\"_blank\" and rel noopener noreferrer: $a"
done
report "page: the WAN pins and NATed traffic rows link their web page sections inside the row's help" "$bad"

bad=""
grep -q -F "partial('layout_partials/base_apply_button', {'data_endpoint': '/api/wgclienttunnels/service/reconfigure', 'data_service_widget': 'wgclienttunnels'" "$V" \
    || bad="no base_apply_button for service/reconfigure with the service widget"
[ -z "$(grep -n -e 'id="reconfigureAct"' "$V")" ] || bad="$bad${bad:+
}a hand-made reconfigureAct button is left"
grep -q -F "updateServiceControlUI('wgclienttunnels');" "$V" || bad="$bad${bad:+
}the service controls are not loaded with the page"
report "page: Apply is core's apply button, with core's service controls" "$bad"

bad=""
grep -q -F "partial('layout_partials/base_bootgrid_table', formGridUnmanaged" "$V" || bad="no base_bootgrid_table over formGridUnmanaged"
grep -q -F "search: '/api/wgclienttunnels/tunnels/search_unmanaged'" "$V" || bad="$bad${bad:+
}the grid does not search tunnels/search_unmanaged"
[ -z "$(grep -n -e 'unmanaged-table' "$V")" ] || bad="$bad${bad:+
}the hand-made unmanaged table is left"
report "page: the unmanaged instances are core's grid over search_unmanaged" "$bad"

# fields FILE: a form's fields in their order, one line each: "<id> <type> <label>"
fields() {
    awk '
        /<id>/ { id = $0; sub(/.*<id>/, "", id); sub(/<\/id>.*/, "", id) }
        /<type>/ { type = $0; sub(/.*<type>/, "", type); sub(/<\/type>.*/, "", type) }
        /<label>/ { label = $0; sub(/.*<label>/, "", label); sub(/<\/label>.*/, "", label) }
        /<\/field>/ { print id " " type " " label; id = type = label = "" }
    ' "$F/$1"
}
# each has the label Create has for it, so a text can name it, as the findings of a rule that only logs do
bad=""
for f in wan_pins inner_source; do
    case "$f" in
    wan_pins) label="Enabled: WAN pins"; field=create.pins_enabled; code=pins-log-only ;;
    *) label="Enabled: only NATed traffic"; field=create.inner_enabled; code=nat-only-log-only ;;
    esac
    got=$(fields general.xml | grep -A1 -e "^wgclienttunnels[.]$f " | tail -1)
    [ "$got" = "wgclienttunnels.${f}_enabled checkbox $label" ] || bad="$bad${bad:+
}general.xml: after wgclienttunnels.$f comes \"$got\", not its checkbox $label"
    fields dialogCreate.xml | grep -q -x -F "$field checkbox $label" || bad="$bad${bad:+
}dialogCreate.xml: $field is not called $label"
    grep -A4 -F "<id>wgclienttunnels.$f</id>" "$F/general.xml" | grep -q -F "To review the rules before they block, turn off $label below" || bad="$bad${bad:+
}general.xml: the help of $f does not say that $label is how to review the rules"
    grep -q -F "'$code' => [false, \"Firewall rules on the tunnel's row, or $label in Settings\"]," \
        "$D/src/opnsense/scripts/OPNsense/WGClientTunnels/lib/tunnels.php" || bad="$bad${bad:+
}tunnels.php: the finding $code does not name $label in Settings"
    grep -A4 -F "<id>wgclienttunnels.${f}_enabled</id>" "$F/general.xml" | grep -q -F '<help>Off, the rules are log only for every tunnel: they block nothing and log each new connection they would have blocked, so you can review them first. A single tunnel is set under Firewall rules on its row.</help>' \
        || bad="$bad${bad:+
}general.xml: the help of ${f}_enabled does not say what log only means and where a single tunnel is set"
done
switch=$(printf '%s\n' "$texts" | grep -e 'Leave this switch on unless')
report "forms: each block rule has its Enabled right after it in Settings, and no help calls the switch the only choice" \
    "$bad${bad:+${switch:+
}}$switch"

want="create.nat6 select_multiple
create.pins_create checkbox
create.pins_enabled checkbox
create.inner_create checkbox
create.inner_enabled checkbox"
got=$(fields dialogCreate.xml | sed -n -e 's/^\(create[.][a-z0-9_]* [a-z_]*\) .*/\1/p' | grep -A4 -e '^create[.]nat6 ')
[ "$got" = "$want" ] && bad="" || bad="after the NAT sources come:
$got"
report "forms: Create has Create and Enabled of both block rules, under the NAT sources" "$bad"

# command NAME: the lines of a grid command's definition, to the brace that closes it
command() {
    printf '%s\n' "$live" | awk -v name="$1" '
        $0 ~ "^ *" name ": [{]$" { p = 1; match($0, /^ */); n = RLENGTH; next }
        p && match($0, /^ *[}]/) && RLENGTH == n + 1 { exit }
        p { print }
    '
}
# the commands: a name, an icon, the place in the row and the function it runs
bad=""
while read -r name icon sequence runs; do
    c=$(command "$name")
    { printf '%s\n' "$c" | grep -q -F "classname: 'fa fa-fw $icon'" && printf '%s\n' "$c" | grep -q -F "sequence: $sequence," \
        && printf '%s\n' "$c" | grep -q -F -e "$runs"; } || bad="$bad${bad:+
}no command $name with the icon $icon, at $sequence, that runs $runs: ${c:-none}"
done << 'EOF'
wgct_rules fa-shield 15 openRules(
wgct_stop fa-chain-broken 25 '/api/wgclienttunnels/tunnels/stop_managing/'
wgct_adopt fa-plus 10 openAdopt(
EOF
for u in rules set_rules adopt rebind; do
    printf '%s\n' "$live" | grep -q -F "'/api/wgclienttunnels/tunnels/$u/' + " || bad="$bad${bad:+
}the page never calls tunnels/$u"
done
report "page: a row has Firewall rules and Stop managing, and an unmanaged instance its Adopt dialog" "$bad"

# The command line's words name every state and reason a rule row can have (its self-test holds it to that), so the
# page must have a text for each: a reason for no rule goes with none, a shared endpoint with the states that have it
words=$(sed -n '/^const WGCT_CLI_RULE_STATES/,/^const WGCT_CLI_RULE_HOLDERS/p' "$D/src/opnsense/scripts/OPNsense/WGClientTunnels/lib/cli.php" \
    | grep -v 'WGCT_CLI_RULE_HOLDERS' | grep -o -e "'[a-z-]*' =>" | sed "s/^'\(.*\)' =>/\1/")
bad=""
[ "$(printf '%s\n' "$words" | grep -c .)" -ge 15 ] || bad="cli.php's states and reasons cannot be read: $words"
for w in $words; do
    case "$w" in
    none) keys="" ;;
    blocking | partial | log | pending | unknown) keys="$w" ;;
    shared-endpoint) keys="blocking+$w partial+$w log+$w none+$w" ;;
    *) keys="none+$w" ;;
    esac
    for k in $keys; do
        k=$(printf '%s' "$k" | tr '+' ' ')
        printf '%s\n' "$live" | grep -q -E "^ *'?$k'?: tr[(]\"[{][{] lang[.]_[(]'[^']" || bad="$bad${bad:+
}no text for a rule that reads \"$k\""
    done
done
report "page: every state and reason of a firewall rule has its text" "$bad"

# block START: the script's block that starts with the line START, to the line that closes it (an else goes on), without
# indentation and whole-line comments; every one, when several start so
block() {
    printf '%s\n' "$live" | awk -v start="$1" '
        { t = $0; sub(/^ +/, "", t); n = length($0) - length(t) }
        !p && t == start { p = 1; d = n; print t; next }
        p && t !~ /^(\/[*]|[*]|\/\/)/ { print t; if (n == d && t !~ /^[}] else/) p = 0 }
    '
}
# same WHAT GOT < WANT: adds to $bad when they differ
same() {
    want=$(cat)
    [ "$2" = "$want" ] || bad="$bad${bad:+
}$1:
${2:-nothing}
not:
$want"
}

# each state's text, with the reason it is for: "<state> <reason>|<text>". Only a state in which pf
# blocks something starts with Blocking
bad=""
got=$(block 'var ruleStates = {' | sed -e 1d -e '$d' | sed -e "s/^'\{0,1\}\([a-z -]*\)'\{0,1\}: tr(\"[{][{] lang[.]_('\(.*\)') [}][}]\"),\{0,1\}\$/\1|\2/" -e "s/\\\\'/'/g")
same "the states' texts are" "$got" << 'EOF'
blocking|Blocking
blocking shared-endpoint|Blocking: another tunnel with the same endpoint is enforced
partial|Blocking for some of its peers only: a peer with no route to a WAN has no rule
partial shared-endpoint|Blocking for some of its peers only, and only as another tunnel with the same endpoint is enforced: a peer with no route to a WAN has no rule
log|Log only
log shared-endpoint|Log only, though another enforced tunnel blocks one of its endpoints
pending|Not loaded yet
unknown|Not known: pf could not be read. Open this again.
none shared-endpoint|None of its own, though another enforced tunnel blocks one of its endpoints
none left-to-you|None: left to you
none option-off|None: off in Settings
none plugin-off|None: the plugin is disabled
none tunnel-off|None: the tunnel is disabled
none unbound|None: the tunnel is not bound to a WAN, use Rebind
none endpoint-unsupported|None: the peer's server address is not an IPv4 or global IPv6 address
none not-single-peer|None: the instance does not have exactly one peer
none not-assigned|None: the interface is not assigned
none interface-off|None: the interface is disabled
EOF
same "the rule types are called" "$(block 'var ruleLabels = {')" << 'EOF'
var ruleLabels = {
wan_pins: tr("{{ lang._('WAN pins') }}"),
inner_source: tr("{{ lang._('Only NATed traffic into tunnels') }}")
};
EOF
same "a state's text is found by" "$(block 'function ruleStateText(state, reason) {')" << 'EOF'
function ruleStateText(state, reason) {
var key = reason && state !== 'unknown' ? state + ' ' + reason : String(state);
if (Object.prototype.hasOwnProperty.call(ruleStates, key)) {
return ruleStates[key];
}
if (state === 'pending') {
return tr("{{ lang._('Still in pf until the next reload') }}");
}
return tr("{{ lang._('Unknown state') }}") + ': ' + key;
}
EOF
same "the lines that name ruleStateText, ruleStates or ruleSettled are" \
    "$(printf '%s\n' "$live" | grep -E -e 'ruleStateText|ruleStates([^T]|$)|ruleSettled' | sed 's/^ *//')" << 'EOF'
var ruleStates = {
function ruleStateText(state, reason) {
if (Object.prototype.hasOwnProperty.call(ruleStates, key)) {
return ruleStates[key];
function ruleSettled(row) {
var node = $('<div/>').append($('<div/>').append($('<strong/>').text(ruleStateText(plain(row.state), plain(row.reason)))));
if (!rows.every(ruleSettled)) {
var loaded = errors.length === 0 && rows.length > 0 && rows.every(ruleSettled);
EOF
report "page: each state of a firewall rule reads as it should, and one without a text as unknown" "$bad"

bad=""
same "pf holds what was asked for in" "$(block 'function ruleSettled(row) {')" << 'EOF'
function ruleSettled(row) {
return $.inArray(row.state, ['blocking', 'partial', 'log', 'none']) !== -1;
}
EOF
same "a rule's ID is shown by" "$(block 'if (rule.loaded === true) {')" << 'EOF'
if (rule.loaded === true) {
line.append(inNewTab($('<a/>').attr({href: ruleHref(rule.id), title: id}).text(short)), ' ',
$('<small/>').append(inNewTab($('<a/>').attr('href', ruleLogHref(rule.id)).text(tr("{{ lang._('log') }}")))));
} else {
line.append($('<span class="text-muted"/>').attr('title', id).text(short));
}
EOF
same "a shared rule is described by" "$(block 'if (rule.shared === true) {')" << 'EOF'
if (rule.shared === true) {
line.append(' ', $('<small/>').text(rule.everywhere === true
? tr("{{ lang._('This rule covers every enforced tunnel whose WAN the plugin cannot use, and blocks its connection on every interface.') }}")
: tr("{{ lang._('This rule covers every enforced tunnel on this WAN.') }}")));
}
EOF
same "a save is told by" "$(block 'if (saved) {')" << 'EOF'
if (saved) {
var loaded = errors.length === 0 && rows.length > 0 && rows.every(ruleSettled);
said.append($('<div class="alert"/>').addClass(errors.length ? 'alert-warning' : 'alert-info').text(loaded
? tr("{{ lang._('Saved. The firewall has loaded the rules as shown.') }}") : tr("{{ lang._('Saved.') }}")));
} else if (errors.length === 0) {
said.append($('<div class="alert alert-info"/>').text(tr("{{ lang._('Nothing to change.') }}")));
}
EOF
report "page: a rule's ID is a link, and a save says the firewall has loaded the rules, only when pf holds them" "$bad"

# from the boxes to the request: the word of a type, the words of a table of boxes, what a save leaves out, and every
# request that carries words
bad=""
same "the word of two boxes is" "$(block 'function ruleWord(create, enabled) {')" << 'EOF'
function ruleWord(create, enabled) {
return create ? (enabled ? 'block' : 'log') : 'off';
}
EOF
same "the changed types are" "$(block 'function changedRules(rows, words) {')" << 'EOF'
function changedRules(rows, words) {
var changed = {};
$.each(rows, function (i, row) {
var word = words[row.type];
if (word !== undefined && word !== ruleWord(row.create, row.enabled)) {
changed[row.type] = word;
}
});
return changed;
}
EOF
same "a type's boxes are" "$(block 'var t = {')" << 'EOF'
var t = {
create: box(row, tr("{{ lang._('Create') }}"), row.create),
enabled: box(row, tr("{{ lang._('Enabled') }}"), row.enabled),
stored: row.enabled === true,
chosen: row.enabled === true,
state: $('<div/>').append(ruleState(row))
};
EOF
same "Enabled follows Create by" "$(block 'var settle = function () {')" << 'EOF'
var settle = function () {
$.each(types, function (type, t) {
var create = t.create.prop('checked');
t.create.prop('disabled', !enabled);
t.enabled.prop('checked', create ? t.chosen : t.stored).prop('disabled', !enabled || !create);
});
};
EOF
same "the boxes' words are" "$(block 'words: function () {')" << 'EOF'
words: function () {
var words = {};
$.each(types, function (type, t) { words[type] = ruleWord(t.create.prop('checked'), t.enabled.prop('checked')); });
return words;
},
EOF
# requests FUNCTION: what a dialog's function posts, and what it posts it from
requests() {
    block "$1" | grep -E -e 'ajaxCall[(]|words[(]|rules = '
}
same "Firewall rules posts" "$(requests 'function openRules(t) {')" << 'EOF'
var changed = function () { return changedRules(stored, boxes.words()); };
var rules = changed();
ajaxCall(setUrl, {rules: rules}, function (r, status) {
ajaxCall(setUrl, {rules: rules, dry: '1'}, function (preview, previewStatus) {
EOF
same "Adopt posts" "$(requests 'function openAdopt(u) {')" << 'EOF'
ajaxCall(url, {dry: '1', rules: {wan_pins: 'block', inner_source: 'block'}}, function (first, firstStatus) {
ajaxCall(url, {dry: '1', rules: boxes.words()}, function (r, status) {
ajaxCall(url, {rules: boxes.words()}, function (r, status) {
EOF
report "page: what is posted for the firewall rules is what the boxes show, and for a tunnel only what was changed" "$bad"

# what the two dialogs with boxes keep while a box is changed: in Firewall rules the message stands under the table, in
# Adopt the notices above it and the states in it go at once and keep the room they had; neither closes on a click beside it
bad=""
same "Firewall rules opens with" "$(block 'function openRules(t) {' | grep -E -e 'closeBy|message: |keepHeight')" << 'EOF'
closeByBackdrop: false,
closeByKeyboard: false,
message: $('<div/>').append(table, said, ruleGroupNote(),
EOF
same "Adopt opens with" "$(block 'function openAdopt(u) {' | grep -E -e 'closeBy|message: |keepHeight|flow-root|empty|states[(]')" << 'EOF'
var said = $('<div style="display: flow-root;"/>').append(noticeList(first.notices));
keepHeight(said);
said.empty();
boxes.states([]);
boxes.states(errors.length ? [] : r.rules || []);
closeByBackdrop: false,
closeByKeyboard: false,
message: $('<div/>').append(said, boxes.table, $('#wgct-guide-adopt').children().clone()),
EOF
same "the height is kept by" "$(block 'function keepHeight(node) {')" << 'EOF'
function keepHeight(node) {
node.css('min-height', node.outerHeight());
}
EOF
same "the columns of boxes have the shares" "$(block 'function ruleBoxes(rows, onChange) {' | grep -o -e '<th class="[^"]*"/>')" << 'EOF'
<th class="col-xs-3"/>
<th class="col-xs-2"/>
<th class="col-xs-2"/>
<th class="col-xs-5"/>
EOF
same "Adopt's states change by" "$(block 'states: function (newRows) {')" << 'EOF'
states: function (newRows) {
$.each(types, function (type, t) {
keepHeight(t.state);
t.state.empty().append(dash());
});
$.each(newRows, function (i, row) {
if (types[row.type]) {
types[row.type].state.empty().append(ruleState(row));
}
});
},
EOF
report "page: the rows of the Firewall rules and Adopt dialogs stay where they are, and the dialogs open" "$bad"

# a save whose outcome is not known leaves no table that says what is stored or loaded; the rows are read again
bad=""
same "it is open whether a save went through by" "$(block 'function saveUnknown(r, status) {')" << 'EOF'
function saveUnknown(r, status) {
return status === 'success' ? !(r && 'saved' in r) : replyLost(r, status);
}
EOF
same "the table is drawn anew by" "$(block "if (saved || errors.length === 0 || saveUnknown(r, status)) {")" << 'EOF'
if (saved || errors.length === 0 || saveUnknown(r, status)) {
render(rows);
if (errors.length > 0 && rows.length === 0) {
readAgain();
}
}
EOF
same "the rows are read again by" "$(block 'var readAgain = function () {')" << 'EOF'
var readAgain = function () {
buttonBusy(saveButton, true);
ajaxGet(rulesUrl, {}, function (now, nowStatus) {
if (!dialog.isOpened()) {
return;
}
buttonBusy(saveButton, false);
if (errorList(now, nowStatus).length === 0) {
render(now.rules || []);
}
});
};
EOF
report "page: no table of rules is left when it is not known whether a save went through" "$bad"

# the rule's ID opens core's page with the rule in a closed group, whose name is core's own
block 'function ruleGroupNote() {' | grep -q -F 'Automatically generated rules' && bad="" || bad="ruleGroupNote() does not name the group"
[ "$(printf '%s\n' "$live" | grep -c -F 'ruleGroupNote()')" = 3 ] || bad="$bad${bad:+
}ruleGroupNote() is not used in both places that list rules by ID"
report "page: where a rule's ID opens Firewall: Rules, the group to open there is named" "$bad"

# lines of changes wrap: core's theme gives <pre> a break inside words, and no wrapping at spaces. Each is a block of its
# own with a hanging indent, so a line that wraps does not run into the next one
bad=$(printf '%s\n' "$live" | grep -e '<pre' | grep -v -F "\$('<pre style=\"white-space: pre-wrap; word-break: normal; overflow-wrap: anywhere;\"/>')")
[ "$(printf '%s\n' "$live" | grep -c -e '<pre')" = 1 ] || bad="$bad${bad:+
}the changes are not listed in one place"
same "the lines of changes are written by" "$(block 'function lineList(lines) {')" << 'EOF'
function lineList(lines) {
var list = $('<pre style="white-space: pre-wrap; word-break: normal; overflow-wrap: anywhere;"/>');
$.each(lines, function (i, line) {
list.append($('<div style="padding-left: 1.5em; text-indent: -1.5em; margin: 0.25em 0;"/>').text(line));
});
return list;
}
EOF
printf '%s\n' "$live" | grep -q -F 'body.append(lineList(lines));' || bad="$bad${bad:+
}resultBody() does not list the changes with lineList()"
report "page: the lines of changes wrap, each in a block of its own" "$bad"

# the log's page is named as the library names it
log=$(sed -n "s/^const WGCT_LOG_PAGE = '\(.*\)';\$/\1/p" "$D/src/opnsense/scripts/OPNsense/WGClientTunnels/lib/tunnels.php")
bad=$(printf '%s\n' "$live" | grep -o -e 'VPN > WireGuard > [^.]*' | grep -v -x -F -e "$log")
printf '%s\n' "$live" | grep -q -F -e "${log:-no WGCT_LOG_PAGE}" || bad="$bad${bad:+
}the page does not name the log's page"
report "page: the log's page has the library's name for it" "$bad"

# a WAN select with nothing to offer says what to do, for both IP versions
bad=""
for text in "(no saved IPv6 gateway: save the WAN\\'s DHCPv6 gateway once on System > Gateways)" \
    "(no saved IPv4 gateway: save the WAN\\'s gateway once on System > Gateways)"; do
    printf '%s\n' "$live" | grep -q -F -e "lang._('$text')" || bad="$bad${bad:+
}missing: $text"
done
report "page: a WAN select without a saved gateway says what to do" "$bad"

# core's theme has alert-success in green on green
report "page: no message is green on green" "$(printf '%s\n' "$live" | grep -n -e 'alert-success')"

report "page: no text calls a tunnel unprotected" "$(printf '%s\n' "$live" | grep -n -i -e 'unprotected'; forms '[Uu]nprotected')"

# the script's texts are its strings in double quotes: once the translated ones and the ids the view puts in are taken
# out, none is left that starts with a letter; and no string in single quotes reads as a sentence
script=$(printf '%s\n' "$live" | sed -n '/^<script>/,/^<\/script>/p' | grep -v -E -e '^ *(/[*]|[*]|//)' \
    | sed -E -e "s/[{][{] lang[.]_[(]'([^'\\\\]|\\\\.)*'[)] [}][}]/@/g" -e 's/[{][{][^}]*[}][}]/@/g')
# an attribute inside markup in single quotes is no text
bad=$(printf '%s\n' "$script" | sed -E -e "s/'[^']*'//g" | grep -n -e '"[A-Za-z]'
    printf '%s\n' "$script" | grep -n -E -e "'[A-Z][a-z]+ [a-z]+[^']*'")
report "page: every text of the script is translated" "$bad"

# core's lang._() escapes for HTML, also in the script, where .text() and .attr() would show the entities. A translation can
# have an apostrophe where the English text has none, so every text of the script is decoded, by tr()
bad=$(printf '%s\n' "$live" | sed -n '/^<script>/,/^<\/script>/p' | grep -v -E -e '^ *(/[*]|[*]|//)' \
    | sed -e "s/tr(\"[{][{] lang[.]_('/@/g" | grep -n -e 'lang[.]_')
same "a text of the page is decoded by" "$(block 'function tr(s) {')" << 'EOF'
function tr(s) {
return plain(s.replace(/&quot;/g, '"').replace(/&#039;/g, "'").replace(/&#10;/g, '\n'));
}
EOF
report "page: every text of the script is decoded, so no entity is shown" "$bad"

# what adopting means and what comes after it is a section of the web page, which the dialog links
printf '%s\n' "$live" | grep -q -F 'href="https://legotypes.github.io/wg-upstream-tunnels/#adopting-existing-tunnels"' && bad="" \
    || bad="no link to #adopting-existing-tunnels"
report "page: Adopt links its section of the web page" "$bad"

echo "forms: $pass/$((pass + fail)) passed"
[ "$fail" = 0 ]
