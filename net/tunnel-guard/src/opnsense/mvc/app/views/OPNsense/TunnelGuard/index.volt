{#
 # Copyright (C) 2026 Igor Toledo
 # SPDX-License-Identifier: GPL-3.0-or-later
 #}

<style>
    #tg-tree ul { list-style: none; margin: 0 0 0 .7em; padding: 0 0 0 1em; border-left: 1px solid rgba(128, 128, 128, .5); }
    #tg-tree > ul { border-left: 0; margin: 0; padding: 0; }
    #tg-tree li { padding: .3em 0; overflow-wrap: anywhere; }
    #tg-tree small { opacity: .8; }
    #tg-tree button { margin-left: .5em; }
</style>

<script>
    $(document).ready(function() {
        const L = {
            alive: "{{ lang._('Monitor running') }}", dead: "{{ lang._('Monitor not running') }}",
            late: "{{ lang._('busy or late: last report') }}", ago: "{{ lang._('ago') }}", read: "{{ lang._('read') }}",
            gate_nokey: "{{ lang._('OPEN WITHOUT a post-quantum key: press Check now') }}",
            gate_unapplied: "{{ lang._('saved but not applied: press Apply to put it in effect') }}",
            wan_old: "{{ lang._('as seen') }}", took: "{{ lang._('Key exchange') }}", took_hs: "{{ lang._('first handshake with it') }}", later: "{{ lang._('later') }}",
            handshake: "{{ lang._('Handshake') }}", never: "{{ lang._('none') }}", key: "{{ lang._('Post-quantum key') }}",
            active: "{{ lang._('active') }}", inactive: "{{ lang._('not active') }}", last: "{{ lang._('Last result') }}",
            cert: "{{ lang._('Client certificate: days left') }}", none: "{{ lang._('There is no WireGuard client tunnel.') }}",
            gate: "{{ lang._('Quantum Lockdown') }}", gate_open: "{{ lang._('post-quantum key in use, traffic released') }}",
            gate_closed: "{{ lang._('traffic blocked until there is a post-quantum key') }}", gate_missing: "{{ lang._('NOT in effect: the firewall rules are not loaded, apply again') }}",
            asking: "{{ lang._('asking the server...') }}", confirmed: "{{ lang._('confirmed by') }}", guessed: "{{ lang._('by its addresses, not confirmed by the server') }}",
            unknown: "{{ lang._('provider not recognised') }}",
            unwatched: "{{ lang._('not watched') }}", static_key: "{{ lang._('has a static pre-shared key, cannot be managed') }}",
            losses: "{{ lang._('Key losses in the last hour') }}",
            scripts: "{{ lang._('managed by the stand-alone scripts; they let go of it when you tick it') }}", no_pq: "{{ lang._('not available') }}",
            need_cert: "{{ lang._('Client certificate of this tunnel, issued by the provider with the post-quantum option (PEM)') }}",
            no_vpn: "{{ lang._('There is no WireGuard client tunnel.') }}", not_saved: "{{ lang._('Not saved') }}",
            loop: "{{ lang._('Route to the server') }}",
            loop_stale: "{{ lang._('leads into the tunnel itself, so no handshake can leave. It is a leftover: nothing in the configuration asks for it') }}",
            loop_configured: "{{ lang._('leads into the tunnel itself, so no handshake can leave. A gateway monitoring address, a DNS server or a static route asks for it: change it there, never use the address of the server') }}",
            loop_network: "{{ lang._('leads into the tunnel itself through a network or default route: add a static route to the server through the WAN') }}",
            loop_unknown: "{{ lang._('leads into the tunnel itself; the configuration could not be read') }}",
            loop_fix: "{{ lang._('Repair the route') }}",
            loop_confirm: "{{ lang._('This route will be deleted and the peer recreated. The interface is not restarted and the other tunnels are not touched.') }}",
            cert_other: "{{ lang._('Client certificate: belongs to another WireGuard key, no post-quantum key can be negotiated') }}",
            cert_fix: "{{ lang._('Replace the certificate') }}",
            cert_how: "{{ lang._('Ask the provider for a certificate with the post-quantum option for this Ed25519 public key, then paste it here (PEM).') }}",
            cert_apply: "{{ lang._('Save and apply') }}", cancel: "{{ lang._('Cancel') }}", failed: "{{ lang._('Not done') }}",
            recreate: "{{ lang._('Recreate the peer and negotiate again') }}",
            confirm: "{{ lang._('The tunnel stops for some seconds and uses the classical handshake until a new key is negotiated. The interface is not restarted. Continue?') }}"
        };
        const icon = function(level) {
            const m = {ok: 'fa-check-circle text-success', warn: 'fa-exclamation-circle text-warning', bad: 'fa-times-circle text-danger', off: 'fa-circle-o text-muted'};
            return $('<span class="fa fa-fw"></span>').addClass(m[level]);
        };
        const age = function(s) {
            if (s === null || s === undefined) { return L.never; }
            return s < 120 ? s + ' s' : (s < 7200 ? Math.floor(s / 60) + ' min' : Math.floor(s / 3600) + ' h');
        };
        /* text() everywhere: names and server messages are never treated as HTML */
        const node = function(level, title, detail) {
            const li = $('<li></li>').append(icon(level), ' ', $('<strong></strong>').text(title));
            if (detail) { li.append(' ', $('<small></small>').text(detail)); }
            return li;
        };
        /* a failed read keeps the last tree, marked as old: "no tunnel" would be a wrong answer */
        let busy = false, good = 0, fails = 0, asked = 0;
        /* old = two reads in a row failed, or one has been waiting for 15 s; a hidden tab reads nothing and is not "old" */
        const stamp = function() {
            const old = fails >= 2 || (busy && Date.now() - asked > 15000) || (good === 0 && fails > 0);
            $('#tg-read').text(good ? L.read + ' ' + new Date(good).toLocaleTimeString() : '').toggleClass('text-danger', old);
            $('#tg-lost').toggle(old);
            $('#tg-tree').css('opacity', old ? .5 : 1);
        };
        const complain = function(messages) {
            const text = $('<div></div>');
            messages.forEach(function(m) { text.append($('<p></p>').text(m)); });
            BootstrapDialog.show({type: BootstrapDialog.TYPE_WARNING, title: L.failed, message: text});
        };
        const button = function(text, action) {
            return $('<button type="button" class="btn btn-xs btn-primary"></button>').text(text).on('click', action);
        };
        /* the only things here that change something: both show what will be done and wait for the answer */
        const reroute = function(r) {
            const text = $('<div style="overflow-wrap:anywhere"></div>').append($('<p></p>').append($('<code></code>').text(r.loop.address + ' → ' + r.loop.gateway + ' (' + r.device + ')')),
                $('<p></p>').text(L.loop_confirm));
            BootstrapDialog.confirm({title: L.loop_fix + ': ' + r.name, message: text, type: BootstrapDialog.TYPE_WARNING, callback: function(ok) {
                if (!ok) { return; }
                ajaxCall('/api/tunnelguard/service/reroute/' + r.device, {}, function(answer) {
                    if (!answer || answer.status !== 'ok') { complain([(answer && answer.status_msg) || L.failed]); }
                    tree();
                });
            }});
        };
        const certificate = function(r) {
            const area = $('<textarea rows="8" class="form-control" style="max-width:100%"></textarea>').attr('aria-label', L.need_cert);
            const text = $('<div style="overflow-wrap:anywhere"></div>').append($('<p></p>').text(L.cert_how), $('<p></p>').append($('<code></code>').text(r.client_key)), area);
            BootstrapDialog.show({title: L.cert_fix + ': ' + r.name, message: text, buttons: [
                {label: L.cancel, action: function(d) { d.close(); }},
                {label: L.cert_apply, cssClass: 'btn-primary', action: function(d) {
                    this.disable();
                    const save = this;
                    ajaxCall('/api/tunnelguard/settings/certificate/' + r.device, {cert: area.val()}, function(answer) {
                        if (!answer || answer.result !== 'saved') {
                            save.enable();
                            complain((answer && answer.errors) || [L.not_saved]);
                            return;
                        }
                        ajaxCall('/api/tunnelguard/service/reconfigure', {}, function(applied) {
                            d.close();
                            if (!applied || applied.status !== 'ok') { complain([(applied && applied.status_msg) || L.failed]); }
                            setTimeout(tree, 3000);
                        });
                    });
                }}
            ]});
        };
        const worst = function(levels) {
            return ['bad', 'warn', 'ok'].find(function(l) { return levels.indexOf(l) >= 0; }) || 'off';
        };
        const tree = function() {
            if (busy) { return; }
            busy = true; asked = Date.now();
            ajaxGet('/api/tunnelguard/service/tree', {}, function(data) {
                busy = false;
                if (!data || data.status !== 'ok' || !Array.isArray(data.records)) {
                    fails += 1;
                    stamp();
                    return;
                }
                good = Date.now(); fails = 0;
                const records = data.records, others = data.others || [], wan = data.wan || {}, mon = data.monitor || {}, alive = mon.alive;
                const root = $('<ul></ul>'), kids = $('<ul></ul>');
                if (records.length + others.length === 0) {
                    $('#tg-tree').empty().append($('<p></p>').text(L.none));
                    stamp();
                    return;
                }
                root.append(node(alive ? (mon.late ? 'warn' : 'ok') : (records.length ? 'bad' : 'off'), alive ? L.alive : L.dead,
                    alive && mon.late ? L.late + ' ' + age(mon.age) + ' ' + L.ago : ''));
                /* the WAN is what the monitor saw last: without a fresh look it is not shown as good */
                const fresh = alive && wan.age !== null && wan.age !== undefined && wan.age <= 120;
                const w = node(!wan.status || !fresh ? 'off' : (wan.status === 'up' ? 'ok' : 'bad'), 'WAN ' + (wan.name || wan.device || ''),
                    (wan.gateway || '') + (wan.status && !fresh && wan.age ? ' · ' + L.wan_old + ' ' + age(wan.age) + ' ' + L.ago : ''));
                records.forEach(function(r) {
                    const up = r.handshake_age !== null && r.handshake_age <= 180;
                    const levels = [!up ? 'bad' : 'ok'];
                    if (r.negotiate) { levels.push(r.pq ? 'ok' : 'warn'); }
                    /* open without our key is the one state the kill switch exists to prevent */
                    const gate = r.gate === 'open' && !r.pq ? 'nokey' : r.gate;
                    if (gate) { levels.push({open: 'ok', closed: 'warn', missing: 'bad', nokey: 'bad', unapplied: 'bad'}[gate]); }
                    if (r.cert_days !== null) { levels.push(r.cert_days > 30 ? 'ok' : (r.cert_days > 0 ? 'warn' : 'bad')); }
                    const loop = r.loop && r.loop.kind;
                    if (loop || r.cert_other_key) { levels.push('bad'); }
                    const li = node(worst(levels), r.name, r.device + ' · ' + r.provider + (r.node ? ' · ' + r.node : ''));
                    li.append($('<button type="button" class="btn btn-xs btn-default"><span class="fa fa-refresh fa-fw"></span></button>')
                        .attr('title', L.recreate).attr('aria-label', L.recreate).on('click', function() {
                            BootstrapDialog.confirm({title: L.recreate, message: L.confirm, type: BootstrapDialog.TYPE_WARNING, callback: function(ok) {
                                if (ok) { ajaxCall('/api/tunnelguard/service/classical/' + r.device, {}, tree); }
                            }});
                        }));
                    const sub = $('<ul></ul>').append(node(up ? 'ok' : 'bad', L.handshake, age(r.handshake_age)));
                    if (loop) {
                        const line = node('bad', L.loop, r.loop.address + ' → ' + r.loop.gateway + ' · ' + L['loop_' + loop]);
                        if (loop === 'stale') { line.append(button(L.loop_fix, function() { reroute(r); })); }
                        sub.append(line);
                    }
                    if (r.negotiate) {
                        sub.append(node(r.pq ? 'ok' : 'warn', L.key, r.pq ? L.active + (r.key_age !== null ? ' · ' + age(r.key_age) : '') : L.inactive));
                    }
                    /* how long the post-quantum exchange with the server took, network included */
                    if (r.negotiate && r.losses > 0) { sub.append(node(r.losses > 2 ? 'warn' : 'off', L.losses, String(r.losses))); }
                    if (r.pq && r.result === 'active' && r.negotiate_ms !== null) {
                        sub.append(node('off', L.took, r.negotiate_ms + ' ms' + (r.handshake_ms !== null ? ' · ' + L.took_hs + ' ' + r.handshake_ms + ' ms ' + L.later : '')));
                    }
                    if (gate) {
                        sub.append(node({open: 'ok', closed: 'warn', missing: 'bad', nokey: 'bad', unapplied: 'bad'}[gate], L.gate, L['gate_' + gate]));
                    }
                    if (r.cert_other_key) {
                        sub.append(node('bad', L.cert_other).append(button(L.cert_fix, function() { certificate(r); })));
                    } else if (r.cert_days !== null) {
                        sub.append(node(r.cert_days > 30 ? 'ok' : (r.cert_days > 0 ? 'warn' : 'bad'), L.cert, String(r.cert_days)));
                    }
                    if (r.result) {
                        sub.append(node('off', L.last, r.result + ' · ' + r.detail + ' · ' + r.result_time));
                    }
                    kids.append(li.append(sub));
                });
                others.forEach(function(r) {
                    kids.append(node('off', r.name, r.device + ' · ' + r.provider + ' · ' + L.unwatched));
                });
                $('#tg-tree').empty().append(root.append(w.append(kids)));
                stamp();
            });
        };

        /* asks the servers, so only while the list is on the screen */
        const identify = function() {
            $('#tg-vpns .tg-node').text(L.asking);
            ajaxGet('/api/tunnelguard/settings/identify', {}, function(answer) {
                $('#tg-vpns tbody tr').each(function() {
                    const uuid = $(this).data('uuid'), hit = ((answer && answer.found) || {})[uuid];
                    if (hit) { $(this).find('.tg-provider').text(hit.provider); }
                    $(this).find('.tg-node').empty().append(hit ? [icon('ok'), ' ', document.createTextNode(L.confirmed + ' ' + hit.node)] : document.createTextNode($(this).find('.tg-lockdown').length ? L.guessed : L.unknown));
                });
            });
        };
        const vpns = function() {
            ajaxGet('/api/tunnelguard/settings/vpns', {}, function(data) {
                const body = $('#tg-vpns tbody').empty();
                (data.rows || []).forEach(function(r) {
                    const box = function(kind, on, off) {
                        return $('<input type="checkbox">').addClass('tg-' + kind).prop('checked', on).prop('disabled', off).attr('aria-label', kind + ' ' + r.name);
                    };
                    const watch = box('selected', r.selected, r.static_key);
                    const lock = box('lockdown', r.lockdown, !r.negotiate || !r.assigned);
                    const note = r.static_key ? L.static_key : (r.selected ? '' : (r.scripts ? L.scripts : ''));
                    const row = $('<tr></tr>').data('uuid', r.uuid).append(
                        $('<td></td>').append(watch),
                        $('<td></td>').append($('<strong></strong>').text(r.name), ' ', $('<small></small>').text(r.device), $('<div></div>').append($('<small></small>').text(note))),
                        $('<td></td>').append($('<span class="tg-provider"></span>').text(r.provider), $('<div></div>').append($('<small class="tg-node"></small>'))),
                        $('<td></td>').append(r.negotiate ? lock : $('<small></small>').text(L.no_pq)));
                    body.append(row);
                    if (r.needs_cert) {
                        const cert = $('<tr class="tg-cert"></tr>').append($('<td></td>'), $('<td colspan="3"></td>').append(
                            $('<small></small>').text(L.need_cert), $('<textarea rows="4" class="form-control" style="max-width:100%"></textarea>'))).toggle(r.selected);
                        row.data('cert', cert.find('textarea'));
                        watch.on('change', function() { cert.toggle(this.checked); });
                        body.append(cert);
                    }
                });
                if (!(data.rows || []).length) { body.append($('<tr></tr>').append($('<td colspan="4"></td>').text(L.no_vpn))); }
                $('#reconfigureAct').prop('disabled', false);
                if ($('#vpns').hasClass('active')) { identify(); }
            });
        };
        /* until the list is there, Apply would send nothing ticked */
        $('#reconfigureAct').prop('disabled', true);
        vpns();
        $("#{{ formGridTunnel['table_id'] }}").UIBootgrid({
            search: '/api/tunnelguard/settings/search_tunnel/',
            get: '/api/tunnelguard/settings/get_tunnel/',
            set: '/api/tunnelguard/settings/set_tunnel/',
            add: '/api/tunnelguard/settings/add_tunnel/',
            del: '/api/tunnelguard/settings/del_tunnel/',
            toggle: '/api/tunnelguard/settings/toggle_tunnel/'
        });
        $("#grid-events").UIBootgrid({
            search: '/api/tunnelguard/service/search_events',
            options: {multiSelect: false, rowSelect: false, selection: false}
        });
        $("#reconfigureAct").SimpleActionButton({
            onPreAction: function() {
                const dfObj = $.Deferred(), data = {};
                /* applied from the Advanced tab: what was saved there counts, not the older list */
                const rows = $('#tunnels').hasClass('active') ? $() : $('#tg-vpns tbody tr');
                rows.each(function() {
                    if ($(this).data('uuid')) {
                        data[$(this).data('uuid')] = {
                            selected: $(this).find('.tg-selected').is(':checked') ? '1' : '0',
                            lockdown: $(this).find('.tg-lockdown').is(':checked') ? '1' : '0',
                            cert: $(this).data('cert') ? $(this).data('cert').val() : ''
                        };
                    }
                });
                ajaxCall('/api/tunnelguard/settings/select', {vpns: Object.keys(data).length ? data : {none: '1'}}, function(answer) {
                    if (answer && answer.result === 'saved') {
                        dfObj.resolve();
                    } else {
                        const text = $('<div></div>');
                        ((answer && answer.errors) || [L.not_saved]).forEach(function(e) { text.append($('<p></p>').text(e)); });
                        BootstrapDialog.show({type: BootstrapDialog.TYPE_WARNING, title: L.not_saved, message: text});
                        dfObj.reject();
                    }
                });
                return dfObj;
            },
            onAction: function() { vpns(); setTimeout(tree, 3000); }
        });
        $("#runAct").SimpleActionButton({onAction: function() { setTimeout(tree, 3000); }});
        $('a[data-toggle="tab"]').on('shown.bs.tab', function(e) {
            if ($(e.target).attr('href') === '#activity') { $('#grid-events').bootgrid('reload'); }
            if ($(e.target).attr('href') === '#tunnels') { $('#{{ formGridTunnel['table_id'] }}').bootgrid('reload'); }
            if ($(e.relatedTarget).attr('href') === '#tunnels') { vpns(); }
            else if ($(e.target).attr('href') === '#vpns') { identify(); }
            if ($(e.target).attr('href') === '#monitor') { tree(); }
        });
        tree();
        setInterval(function() { if ($('#monitor').hasClass('active') && !document.hidden) { tree(); } stamp(); }, 10000);
        document.addEventListener('visibilitychange', function() { if (!document.hidden && $('#monitor').hasClass('active')) { tree(); } });
    });
</script>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#monitor">{{ lang._('Monitor') }}</a></li>
    <li><a data-toggle="tab" href="#vpns">{{ lang._('VPNs') }}</a></li>
    <li><a data-toggle="tab" href="#activity">{{ lang._('Activity') }}</a></li>
    <li><a data-toggle="tab" href="#tunnels">{{ lang._('Advanced') }}</a></li>
</ul>
<div class="tab-content content-box">
    <div id="monitor" class="tab-pane fade in active">
        <div class="col-md-12 __mt __mb">
            <div id="tg-lost" class="alert alert-warning" role="alert" style="display:none">{{ lang._('No answer from the firewall; what is below may be out of date') }}</div>
            <div id="tg-tree"></div>
            <p><small id="tg-read"></small></p>
            <button class="btn btn-default" id="runAct" data-endpoint="/api/tunnelguard/service/run"
                    data-label="{{ lang._('Check now') }}" data-error-title="{{ lang._('Error checking the tunnels') }}" type="button"></button>
        </div>
    </div>
    <div id="vpns" class="tab-pane fade in">
        <table id="tg-vpns" class="table table-condensed table-striped">
            <thead>
                <tr>
                    <th style="width:4em">{{ lang._('Watch') }}</th>
                    <th>{{ lang._('VPN') }}</th>
                    <th>{{ lang._('Provider') }}</th>
                    <th>{{ lang._('Quantum Lockdown') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
        <div class="col-md-12 __mb"><small>{{ lang._('Tick the VPNs to be watched and press Apply. A VPN that changes hands stops for some seconds. Quantum Lockdown blocks all traffic of the VPN while its post-quantum key is not in use.') }}</small></div>
    </div>
    <div id="tunnels" class="tab-pane fade in">
        {{ partial('layout_partials/base_bootgrid_table', formGridTunnel) }}
    </div>
    <div id="activity" class="tab-pane fade in">
        <table id="grid-events" class="table table-condensed table-hover table-striped table-responsive">
            <thead>
                <tr>
                    <th data-column-id="id" data-type="numeric" data-identifier="true" data-visible="false">#</th>
                    <th data-column-id="time" data-type="string" data-width="11em">{{ lang._('Time') }}</th>
                    <th data-column-id="device" data-type="string" data-width="6em">{{ lang._('Device') }}</th>
                    <th data-column-id="kind" data-type="string" data-width="6em">{{ lang._('Kind') }}</th>
                    <th data-column-id="text" data-type="string">{{ lang._('What happened') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
        </table>
    </div>
</div>

{{ partial('layout_partials/base_apply_button', {'data_endpoint': '/api/tunnelguard/service/reconfigure'}) }}
{{ partial('layout_partials/base_dialog', ['fields': formDialogTunnel, 'id': formGridTunnel['edit_dialog_id'], 'label': lang._('Edit tunnel')]) }}
