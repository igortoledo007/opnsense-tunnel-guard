<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\System\Status;

use OPNsense\Core\Config;
use OPNsense\System\AbstractStatus;
use OPNsense\System\SystemStatusCode;

/**
 * Notice in System Status: a tunnel lost its post-quantum key and did not get it back,
 * or keeps losing it. For information only, nothing is collected or sent.
 * The files are written by common.sh, see "Key losses" there. This runs for every
 * page: no command is started and nothing may be thrown.
 */
class TunnelGuardStatus extends AbstractStatus
{
    private const CONF = '/usr/local/etc/tunnelguard/tunnelguard.conf';
    private const RUN = '/var/run/tunnelguard/';
    private const DB = '/var/db/tunnelguard/';
    private const GRACE = 120; /* a key that is back sooner is only in the activity list */

    public function __construct()
    {
        $this->internalPriority = 50;
        $this->internalTitle = gettext('Tunnel Guard');
        $this->internalLocation = '/ui/tunnelguard/';
    }

    private function read($path)
    {
        return is_file($path) ? trim((string)@file_get_contents($path)) : '';
    }

    /**
     * @return array managed device => Quantum Lockdown on
     */
    private function devices()
    {
        $conf = $this->read(self::CONF);
        preg_match_all('/^tunnel (wg[0-9]+) /m', $conf, $tunnels);
        preg_match_all('/^strict (wg[0-9]+)$/m', $conf, $strict);
        $result = [];
        foreach ($tunnels[1] as $device) {
            $result[$device] = in_array($device, $strict[1]);
        }
        return $result;
    }

    private function names()
    {
        $names = [];
        $wireguard = Config::getInstance()->object()->OPNsense->wireguard ?? null;
        foreach ($wireguard->server->servers->server ?? [] as $server) {
            $names['wg' . (string)$server->instance] = (string)$server->name;
        }
        return $names;
    }

    public function collectStatus()
    {
        $devices = $this->devices();
        if (empty($devices)) {
            return;
        }
        $now = time();
        $monitor = json_decode($this->read(self::RUN . 'monitor.json'), true);
        $monitor = is_array($monitor) ? $monitor : [];
        /* without a WAN there is nothing to say about a tunnel */
        $wan_down = ($monitor['wan']['status'] ?? '') == 'down';
        $names = null;
        $texts = [];
        foreach ($devices as $device => $lockdown) {
            $health = $monitor['tunnels'][$device]['health'] ?? '';
            $since = (int)$this->read(self::RUN . $device . '.nokey');
            $often = explode(' ', $this->read(self::DB . $device . '.often'));
            $text = null;
            if (
                $since > 0 && $now - $since >= self::GRACE && !$wan_down && $health != 'absent' &&
                !is_file(self::RUN . $device . '.nokey.seen')
            ) {
                if ($health == 'down') {
                    $effect = gettext('The tunnel is down.');
                } elseif ($lockdown) {
                    $effect = gettext('Quantum Lockdown is blocking its traffic.');
                } else {
                    $effect = gettext('It works with classical encryption only.');
                }
                $text = sprintf(gettext('without a post-quantum key for %d min.'), intdiv($now - $since, 60)) . ' ' . $effect;
                $this->internalStatus = SystemStatusCode::WARNING;
                $time = $since;
            } elseif (count($often) == 2 && (int)$often[0] > 0) {
                $text = sprintf(gettext('lost its post-quantum key %d times in an hour and got it back.'), (int)$often[1]);
                if ($since > 0) {
                    $text = sprintf(gettext('lost its post-quantum key %d times in an hour.'), (int)$often[1]);
                }
                if ($this->internalStatus == SystemStatusCode::OK) {
                    $this->internalStatus = SystemStatusCode::NOTICE;
                }
                $time = (int)$often[0];
            }
            if ($text !== null) {
                $names = $names ?? $this->names();
                $name = !empty($names[$device]) ? $names[$device] . ' (' . $device . ')' : $device;
                /* the page inserts the message as HTML */
                $texts[] = htmlspecialchars($name, ENT_QUOTES) . ': ' . $text;
                $this->internalTimestamp = max((int)$this->internalTimestamp, $time);
            }
        }
        if (!empty($texts)) {
            $texts[] = gettext(
                'For information only. This notice comes from the Tunnel Guard plugin, it is not an OPNsense error: ' .
                'please do not report it to the OPNsense project.'
            );
            $this->internalMessage = implode("\n", $texts);
        }
    }

    /**
     * gone until the next loss
     */
    public function dismissStatus()
    {
        foreach (array_keys($this->devices()) as $device) {
            @unlink(self::DB . $device . '.often');
            $since = (int)$this->read(self::RUN . $device . '.nokey');
            if ($since > 0 && time() - $since >= self::GRACE) {
                @touch(self::RUN . $device . '.nokey.seen');
            }
        }
    }
}
