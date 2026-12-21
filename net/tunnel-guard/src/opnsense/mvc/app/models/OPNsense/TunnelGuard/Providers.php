<?php

/*
 * Copyright (C) 2026 Igor Toledo
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace OPNsense\TunnelGuard;

/**
 * Providers are directories with a manifest (key=value); adding one needs no
 * change in the model or in the interface.
 */
class Providers
{
    private const ROOT = '/usr/local/opnsense/scripts/tunnelguard/providers';

    public static function all()
    {
        $result = [];
        foreach (glob(self::ROOT . '/*/manifest') ?: [] as $filename) {
            $item = [];
            foreach (file($filename, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
                $parts = explode('=', $line, 2);
                if (count($parts) == 2 && $line[0] != '#') {
                    $item[trim($parts[0])] = trim($parts[1]);
                }
            }
            $result[basename(dirname($filename))] = $item;
        }
        ksort($result);
        return $result;
    }

    /**
     * provider of a tunnel, by the addresses its manifest knows; generic when unknown
     */
    public static function detect($address, $endpoint)
    {
        foreach (self::all() as $name => $item) {
            foreach (['address' => $address, 'endpoint' => $endpoint] as $key => $value) {
                if (!empty($item[$key]) && $value != '' && preg_match($item[$key], $value)) {
                    return $name;
                }
            }
        }
        return 'generic';
    }
}
