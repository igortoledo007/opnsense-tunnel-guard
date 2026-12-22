<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* the monitor does the work; this only makes sure it is there, also after a boot */
function tunnelguard_cron()
{
    return [
        ['autocron' => ['/usr/local/sbin/configctl -d tunnelguard watch', '*']],
    ];
}

/**
 * Kill switch. Priority 0 and quick: evaluated before every other rule. Blocked is
 * the default (empty table); the plugin fills the table while its key is in use.
 * What still leaves is what the firewall itself needs to get the key and to keep
 * the gateway monitored: a gateway seen as down could send the traffic elsewhere.
 */
function tunnelguard_firewall($fw)
{
    $model = new \OPNsense\TunnelGuard\TunnelGuard();
    if ((string)$model->general->enabled != '1') {
        return;
    }
    $providers = \OPNsense\TunnelGuard\Providers::all();
    foreach ($model->tunnels->tunnel->iterateItems() as $tunnel) {
        if ((string)$tunnel->enabled != '1' || (string)$tunnel->killswitch != '1') {
            continue;
        }
        $device = $model->deviceOf($tunnel);
        $interface = $model->interfaceOf($device);
        if ($device === null || $interface === null) {
            if ($device !== null) {
                log_msg("tunnelguard: Quantum Lockdown on {$device} is not enforced, the device has no assigned and enabled interface", LOG_WARNING);
            }
            continue;
        }
        $table = 'tg_pq_' . $device;
        $fw->registerTable($table, true);
        $manifest = $providers[(string)$tunnel->provider] ?? [];
        $service = (string)$tunnel->service != '' ? (string)$tunnel->service : ($manifest['service'] ?? '');
        /*
         * Source is "any": the filter sees the packet after outbound NAT, so a rule on
         * the tunnel address does not match when NAT rewrites the source. This also lets
         * forwarded packets reach these two destinations while the gate is closed.
         */
        $pass = [
            'type' => 'pass', 'direction' => 'out', 'quick' => true, 'interface' => $interface,
            'ipprotocol' => 'inet', 'from' => 'any', 'statetype' => 'keep'
        ];
        if (!empty($manifest['port']) && $service != '') {
            $fw->registerFilterRule(0, $pass + [
                'protocol' => 'tcp', 'to' => $service, 'to_port' => $manifest['port'],
                'descr' => 'Tunnel Guard: key exchange on ' . $device
            ]);
        }
        foreach ((new \OPNsense\Routing\Gateways())->gatewaysIndexedByName() as $gateway) {
            if (($gateway['if'] ?? '') == $device && filter_var($gateway['monitor'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $fw->registerFilterRule(0, $pass + [
                    'protocol' => 'icmp', 'to' => $gateway['monitor'],
                    'descr' => 'Tunnel Guard: gateway monitoring on ' . $device
                ]);
            }
        }
        foreach (['from', 'to'] as $side) {
            /* in: the remote end is the source; out: the destination */
            $fw->registerFilterRule(0, [
                'type' => 'block', 'direction' => $side == 'from' ? 'in' : 'out', 'quick' => true, 'log' => false,
                'interface' => $interface, 'ipprotocol' => 'inet46', $side => '<' . $table . '>', $side . '_not' => true,
                'descr' => 'Quantum Lockdown: no post-quantum key on ' . $device
            ]);
        }
    }
}

function tunnelguard_syslog()
{
    return [
        'tunnelguard' => ['facility' => ['tunnelguard']],
    ];
}

function tunnelguard_services()
{
    if ((string)(new \OPNsense\TunnelGuard\TunnelGuard())->general->enabled != '1') {
        return [];
    }
    return [[
        'name' => 'tunnelguard',
        'description' => gettext('Tunnel Guard monitor'),
        'configd' => ['start' => ['tunnelguard start'], 'stop' => ['tunnelguard stop'], 'restart' => ['tunnelguard restart']],
        'pidfile' => '/var/run/tunnelguard/monitor.pid',
    ]];
}
