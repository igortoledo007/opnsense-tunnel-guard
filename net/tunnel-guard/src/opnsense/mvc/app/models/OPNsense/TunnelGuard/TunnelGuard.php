<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Wireguard\Client;
use OPNsense\Wireguard\Server;

class TunnelGuard extends BaseModel
{
    /**
     * WireGuard device (wgN) of an entry
     */
    public function deviceOf($tunnel)
    {
        $server = (new Server())->getNodeByReference('servers.server.' . (string)$tunnel->instance);
        return $server !== null ? 'wg' . (string)$server->instance : null;
    }

    /**
     * the single peer of an entry's instance, null when it has none or more than one
     */
    public function peerOf($tunnel)
    {
        $server = (new Server())->getNodeByReference('servers.server.' . (string)$tunnel->instance);
        $peers = $server !== null ? array_filter(explode(',', (string)$server->peers)) : [];
        return count($peers) == 1 ? (new Client())->getNodeByReference('clients.client.' . reset($peers)) : null;
    }

    /**
     * the client tunnels that exist (enabled instance, one peer, with an endpoint)
     * and what is known about each; the entry is null when it was never selected
     */
    public function candidates()
    {
        $entries = [];
        foreach ($this->tunnels->tunnel->iterateItems() as $tunnel) {
            $entries[(string)$tunnel->instance] = $tunnel;
        }
        $clients = new Client();
        $result = [];
        foreach ((new Server())->servers->server->iterateItems() as $server) {
            $peers = array_filter(explode(',', (string)$server->peers));
            $peer = count($peers) == 1 ? $clients->getNodeByReference('clients.client.' . reset($peers)) : null;
            if ((string)$server->enabled != '1' || $peer === null || (string)$peer->serveraddress == '') {
                continue;
            }
            $uuid = $server->getAttributes()['uuid'];
            $result[$uuid] = [
                'device' => 'wg' . (string)$server->instance,
                'name' => (string)$server->name,
                'provider' => Providers::detect((string)$server->tunneladdress, (string)$peer->serveraddress),
                'static_key' => (string)$peer->psk != '',
                'entry' => $entries[$uuid] ?? null
            ];
        }
        return $result;
    }

    /**
     * routing table for a new tunnel: 0 (main) unless the provider has the same
     * in-tunnel address everywhere; then one of its own, because the main table may
     * well point at another tunnel
     */
    public function freeTable($provider)
    {
        if ((Providers::all()[$provider]['sharedfib'] ?? '') != 'yes') {
            return 0;
        }
        $used = [];
        foreach ($this->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->provider == $provider) {
                $used[] = (int)(string)$tunnel->fib;
            }
        }
        for ($fib = 1; in_array($fib, $used); $fib++);
        return $fib;
    }

    /**
     * firewall interface (opt3) a device is assigned to, null when it has none
     */
    public function interfaceOf($device)
    {
        foreach (Config::getInstance()->object()->interfaces->children() as $key => $node) {
            if ($device !== null && (string)$node->if == $device && !empty((string)$node->enable)) {
                return $key;
            }
        }
        return null;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $providers = Providers::all();
        $fibs = [];
        foreach ($this->tunnels->tunnel->iterateItems() as $tunnel) {
            if ((string)$tunnel->enabled != '1') {
                continue;
            }
            $manifest = $providers[(string)$tunnel->provider] ?? [];
            foreach (array_filter(explode(' ', $manifest['requires'] ?? '')) as $field) {
                if (in_array($field, ['cert', 'service', 'server']) && trim((string)$tunnel->$field) == '') {
                    $messages->appendMessage(new Message(
                        gettext('This provider needs this setting.'),
                        $tunnel->__reference . '.' . $field
                    ));
                }
            }
            if ((string)$tunnel->killswitch == '1') {
                $text = null;
                if (($manifest['negotiate'] ?? '') != 'yes') {
                    $text = gettext('This provider has no post-quantum key exchange: the tunnel would stay blocked.');
                } elseif ($this->interfaceOf($this->deviceOf($tunnel)) === null) {
                    $text = gettext('Assign and enable the interface of this instance first, the firewall rules need it.');
                } elseif (($peer = $this->peerOf($tunnel)) !== null && trim((string)$peer->keepalive) == '') {
                    $text = gettext('Set a persistent keepalive on the peer first: an idle tunnel would stay blocked.');
                }
                if ($text !== null) {
                    $messages->appendMessage(new Message($text, $tunnel->__reference . '.killswitch'));
                }
            }
            if (($manifest['sharedfib'] ?? '') == 'yes') {
                $key = (string)$tunnel->provider . '/' . (string)$tunnel->fib;
                if (isset($fibs[$key])) {
                    $messages->appendMessage(new Message(
                        gettext('Another tunnel of this provider already uses this routing table.'),
                        $tunnel->__reference . '.fib'
                    ));
                }
                $fibs[$key] = true;
            }
        }
        return $messages;
    }
}
