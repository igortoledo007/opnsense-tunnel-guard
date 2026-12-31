<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\TunnelGuard\Providers;
use OPNsense\TunnelGuard\TunnelGuard;
use OPNsense\Wireguard\Server;

/**
 * Plain API controller: the monitor is started and stopped by reconfigure and by
 * the services page.
 *
 * Nothing here may ever call "wireguard restart", "wireguard configure" or
 * runInterfaceRegistration(): destroying a WireGuard interface that forwards
 * traffic can panic the kernel. Only our own configd actions are used.
 */
class ServiceController extends ApiControllerBase
{
    /**
     * write the configuration, export the certificates and put the tunnels that are
     * no longer managed back to classical (peer recreated, interface untouched)
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $backend = new Backend();
        /* the configuration file is generated inside this step, under the lock of the checks */
        $result = trim($backend->configdRun('tunnelguard configure') ?? '');
        /* configd answers OK, or "Error (<exit code>)": 2 is ours, anything else is the lock */
        if (strpos($result, 'Error (2)') !== false) {
            return ['status' => 'failed', 'status_msg' => gettext('Template generation failed.')];
        }
        if ($result !== 'OK') {
            return ['status' => 'failed', 'status_msg' => gettext('The tunnels are being checked, try again in a minute.')];
        }
        /* the kill switch lives in the firewall rules */
        $backend->configdRun('filter reload');
        $backend->configdRun('tunnelguard restart');
        return ['status' => 'ok'];
    }

    /**
     * one pass over the tunnels now, without waiting for the monitor
     */
    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        (new Backend())->configdRun('tunnelguard run', true);
        return ['status' => 'ok'];
    }

    /**
     * recreate the peer of one managed tunnel from the configuration OPNsense generated;
     * the next pass negotiates a new key
     */
    public function classicalAction($device = null)
    {
        if (!$this->request->isPost() || !preg_match('/^wg[0-9]{1,5}$/', (string)$device)) {
            return ['status' => 'failed'];
        }
        (new Backend())->configdpRun('tunnelguard classical', [$device]);
        return ['status' => 'ok'];
    }

    /**
     * delete the stale route that leads to the server of one tunnel through the tunnel
     * itself, then recreate the peer. The backend finds the route; no address is accepted here.
     */
    public function rerouteAction($device = null)
    {
        if (!$this->request->isPost() || !preg_match('/^wg[0-9]{1,5}$/', (string)$device)) {
            return ['status' => 'failed'];
        }
        $result = trim((new Backend())->configdpRun('tunnelguard reroute', [$device]) ?? '');
        if ($result === 'OK') {
            return ['status' => 'ok'];
        } elseif (strpos($result, 'Error (3)') !== false) {
            return ['status' => 'failed', 'status_msg' => gettext('There is no stale route any more, or the configuration asks for it.')];
        } elseif (strpos($result, 'Error (4)') !== false) {
            return ['status' => 'failed', 'status_msg' => gettext('The route could not be deleted.')];
        }
        return ['status' => 'failed', 'status_msg' => gettext('The tunnels are being checked, try again in a minute.')];
    }

    /**
     * the tree: WAN, tunnels and what the monitor knows; keys never leave the backend
     */
    public function treeAction()
    {
        $payload = json_decode((new Backend())->configdRun('tunnelguard status') ?? '', true);
        if (!is_array($payload) || !is_array($payload['records'] ?? null)) {
            return ['status' => 'failed'];
        }
        $names = [];
        foreach ((new Server())->servers->server->iterateItems() as $server) {
            $names[(string)$server->interface] = (string)$server->name;
        }
        $providers = Providers::all();
        foreach ($payload['records'] as &$record) {
            $record['negotiate'] = ($providers[$record['provider']]['negotiate'] ?? '') == 'yes';
            $record['provider'] = $providers[$record['provider']]['title'] ?? $record['provider'];
            $record['name'] = $names[$record['device']] ?? $record['device'];
        }
        unset($record);
        /* the other VPNs, so that the tree shows all there is */
        $seen = array_column($payload['records'], 'device');
        $payload['others'] = [];
        foreach ((new TunnelGuard())->candidates() as $item) {
            if (!in_array($item['device'], $seen)) {
                $payload['others'][] = [
                    'device' => $item['device'], 'name' => $item['name'],
                    'provider' => $providers[$item['provider']]['title'] ?? $item['provider']
                ];
            }
        }
        return $payload;
    }

    /**
     * what the plugin noticed and did, newest first
     */
    public function searchEventsAction()
    {
        $payload = json_decode((new Backend())->configdRun('tunnelguard events') ?? '', true);
        return $this->searchRecordsetBase($payload['records'] ?? []);
    }
}
