<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\TunnelGuard\Providers;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'tunnelguard';
    protected static $internalModelClass = 'OPNsense\TunnelGuard\TunnelGuard';

    public function searchTunnelAction()
    {
        return $this->searchBase('tunnels.tunnel');
    }

    public function getTunnelAction($uuid = null)
    {
        return $this->getBase('tunnel', 'tunnels.tunnel', $uuid);
    }

    public function addTunnelAction()
    {
        return $this->addBase('tunnel', 'tunnels.tunnel');
    }

    public function setTunnelAction($uuid)
    {
        return $this->setBase('tunnel', 'tunnels.tunnel', $uuid);
    }

    public function delTunnelAction($uuid)
    {
        return $this->delBase('tunnels.tunnel', $uuid);
    }

    public function toggleTunnelAction($uuid, $enabled = null)
    {
        return $this->toggleBase('tunnels.tunnel', $uuid, $enabled);
    }

    /**
     * what the stand-alone scripts manage and the certificates they use (public material)
     */
    private function standalone()
    {
        return json_decode((new Backend())->configdRun('tunnelguard standalone') ?? '', true) ?: [];
    }

    /**
     * ask the servers who they are; only devices that exist are passed on
     */
    private function identify($devices)
    {
        if (count($devices) == 0) {
            return [];
        }
        $answer = (new Backend())->configdpRun('tunnelguard identify', [implode(',', $devices)], false, 120);
        return json_decode($answer ?? '', true) ?: [];
    }

    /**
     * provider of each VPN as told by the server itself
     */
    public function identifyAction()
    {
        $providers = Providers::all();
        $result = [];
        $candidates = $this->getModel()->candidates();
        $found = $this->identify(array_column($candidates, 'device'));
        foreach ($candidates as $uuid => $item) {
            if (isset($found[$item['device']])) {
                $name = $found[$item['device']]['provider'];
                $result[$uuid] = ['provider' => $providers[$name]['title'] ?? $name, 'node' => $found[$item['device']]['node']];
            }
        }
        return ['found' => $result];
    }

    /**
     * replace the client certificate of one managed tunnel. It must belong to the
     * WireGuard key in use; the caller applies the configuration afterwards.
     */
    public function certificateAction($device = null)
    {
        if (!$this->request->isPost() || !preg_match('/^wg[0-9]{1,5}$/', (string)$device)) {
            return ['result' => 'failed'];
        }
        $pem = trim((string)$this->request->getPost('cert'));
        $status = json_decode((new Backend())->configdRun('tunnelguard status') ?? '', true);
        $records = array_column($status['records'] ?? [], null, 'device');
        $wanted = $records[$device]['client_key'] ?? '';
        if ($wanted == '') {
            return ['result' => 'failed', 'errors' => [gettext('The key of this tunnel could not be read.')]];
        }
        $public = @openssl_pkey_get_public($pem);
        $details = $public !== false ? openssl_pkey_get_details($public) : false;
        if ($details === false || strpos($pem, 'BEGIN CERTIFICATE') === false) {
            return ['result' => 'failed', 'errors' => [gettext('A single certificate in PEM format is expected.')]];
        }
        $der = base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $details['key']));
        if (base64_encode(substr($der, -32)) !== $wanted) {
            return ['result' => 'failed', 'errors' => [gettext('This certificate belongs to another key. Nothing was changed.')]];
        }
        Config::getInstance()->lock();
        $model = $this->getModel();
        foreach ($model->tunnels->tunnel->iterateItems() as $tunnel) {
            if ($model->deviceOf($tunnel) === $device) {
                $tunnel->cert = $pem;
                $errors = [];
                foreach ($model->performValidation() as $message) {
                    $errors[] = $message->getMessage();
                }
                return count($errors) > 0 ? ['result' => 'failed', 'errors' => $errors] : $this->save();
            }
        }
        return ['result' => 'failed'];
    }

    /**
     * the existing VPNs, to be ticked
     */
    public function vpnsAction()
    {
        $model = $this->getModel();
        $providers = Providers::all();
        $standalone = $this->standalone();
        $rows = [];
        foreach ($model->candidates() as $uuid => $item) {
            $entry = $item['entry'];
            $provider = $entry !== null ? (string)$entry->provider : $item['provider'];
            $manifest = $providers[$provider] ?? [];
            $rows[] = [
                'uuid' => $uuid,
                'device' => $item['device'],
                'name' => $item['name'],
                'provider' => $manifest['title'] ?? $provider,
                'negotiate' => ($manifest['negotiate'] ?? '') == 'yes',
                'selected' => $entry !== null && (string)$entry->enabled == '1' && (string)$model->general->enabled == '1',
                'lockdown' => $entry !== null && (string)$entry->killswitch == '1',
                'assigned' => $model->interfaceOf($item['device']) !== null,
                'static_key' => $item['static_key'],
                'scripts' => in_array($item['device'], $standalone['managed'] ?? []),
                'needs_cert' => in_array('cert', explode(' ', $manifest['requires'] ?? '')) &&
                    ($entry === null || trim((string)$entry->cert) == '') && empty($standalone['certs'][$item['device']])
            ];
        }
        return ['rows' => $rows];
    }

    /**
     * store the ticks: {"vpns": {"<uuid>": {"selected": "1", "lockdown": "0", "cert": "..."}}}
     * Everything else is filled in here. An unticked entry is kept, disabled.
     */
    public function selectAction()
    {
        $vpns = $this->request->isPost() ? $this->request->getPost('vpns') : null;
        if (!is_array($vpns)) {
            return ['result' => 'failed'];
        }
        /* a VPN ticked for the first time gets the provider its server proves, or else the one of its addresses.
           Asked before the configuration is locked: the servers may take long to answer. */
        $new = array_filter((new \OPNsense\TunnelGuard\TunnelGuard())->candidates(), function ($item, $uuid) use ($vpns) {
            return $item['entry'] === null && ($vpns[$uuid]['selected'] ?? '0') == '1';
        }, ARRAY_FILTER_USE_BOTH);
        $proven = $this->identify(array_column($new, 'device'));
        Config::getInstance()->lock();
        $model = $this->getModel();
        $standalone = $this->standalone();
        $any = false;
        $names = [];
        $candidates = $model->candidates();
        foreach ($candidates as $uuid => $item) {
            if ($item['entry'] === null && isset($new[$uuid]) && isset($proven[$item['device']])) {
                $candidates[$uuid]['provider'] = $proven[$item['device']]['provider'];
            }
        }
        foreach ($candidates as $uuid => $item) {
            $want = $vpns[$uuid] ?? null;
            $entry = $item['entry'];
            if (!is_array($want)) {
                /* not in the list that was sent: leave it as it is */
                $any = $any || ($entry !== null && (string)$entry->enabled == '1');
                continue;
            }
            $selected = ($want['selected'] ?? '0') == '1';
            if ($entry === null) {
                if (!$selected) {
                    continue;
                }
                $fib = $model->freeTable($item['provider']);
                $entry = $model->tunnels->tunnel->Add();
                $entry->instance = $uuid;
                $entry->provider = $item['provider'];
                $entry->fib = (string)$fib;
                $entry->description = $item['name'];
            }
            $entry->enabled = $selected ? '1' : '0';
            $entry->killswitch = $selected && ($want['lockdown'] ?? '0') == '1' ? '1' : '0';
            if (trim((string)$entry->cert) == '') {
                $entry->cert = trim((string)($want['cert'] ?? '')) ?: trim($standalone['certs'][$item['device']] ?? '');
            }
            $names[$entry->__reference] = $item['name'];
            $any = $any || $selected;
        }
        /* every ticked entry counts, also one whose instance is disabled or left the list
           for now: its Lockdown rules and strict line must stay */
        foreach ($model->tunnels->tunnel->iterateItems() as $tunnel) {
            $any = $any || (string)$tunnel->enabled == '1';
        }
        $model->general->enabled = $any ? '1' : '0';
        $errors = [];
        foreach ($model->performValidation() as $message) {
            $field = (string)$message->getField();
            $errors[] = ($names[substr($field, 0, (int)strrpos($field, '.'))] ?? $field) . ': ' . $message->getMessage();
        }
        if (count($errors) > 0) {
            return ['result' => 'failed', 'errors' => $errors];
        }
        return $this->save();
    }
}
