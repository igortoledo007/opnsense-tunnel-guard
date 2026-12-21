#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/* writes certs/wgN.pem and certs/wgN.ca.pem (public material, still 0600) */

require_once('script/load_phalcon.php');

use OPNsense\TunnelGuard\TunnelGuard;
use OPNsense\Wireguard\Server;

$dir = '/usr/local/etc/tunnelguard/certs';
if (!is_dir($dir)) {
    mkdir($dir, 0700, true);
}
umask(0077);
$servers = new Server();
$keep = [];
foreach ((new TunnelGuard())->tunnels->tunnel->iterateItems() as $tunnel) {
    $server = $servers->getNodeByReference('servers.server.' . (string)$tunnel->instance);
    if ($server == null || (string)$server->instance == '') {
        continue;
    }
    foreach (['cert' => '', 'ca' => '.ca'] as $field => $suffix) {
        $pem = trim((string)$tunnel->$field);
        if ($pem == '') {
            continue;
        }
        $filename = sprintf('%s/wg%d%s.pem', $dir, (int)(string)$server->instance, $suffix);
        file_put_contents($filename . '.tmp', $pem . "\n");
        rename($filename . '.tmp', $filename);
        $keep[] = $filename;
    }
}
foreach (glob($dir . '/*') as $filename) {
    if (!in_array($filename, $keep)) {
        unlink($filename);
    }
}
