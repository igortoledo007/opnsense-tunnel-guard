#!/usr/local/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
"""Is the route to a tunnel's server leading into the tunnel itself? Then no handshake
can ever leave. It happens when the server's address is used as the gateway monitoring
address: OPNsense adds a host route for it through the tunnel, and keeps that route
after the monitoring address is changed.

    loop.py <wgX>    prints {} or {"kind", "address", "gateway"}; changes nothing

kind: stale       a host route that nothing in the configuration asks for: may be deleted
      configured  a gateway monitor, a DNS server or a static route asks for it: it would come back
      network     not a host route (a default or network route): not ours to judge
      unknown     the configuration could not be read
"""
import ipaddress
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ElementTree

CONFIG = '/conf/config.xml'


def command(*args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def address(text):
    try:
        return ipaddress.ip_address(text.strip())
    except ValueError:
        return None


def endpoint(device):
    """address of the only peer's server as WireGuard has it now, so a host name is already resolved"""
    lines = command('/usr/bin/wg', 'show', device, 'endpoints').splitlines()
    if len(lines) != 1 or '\t' not in lines[0]:
        return None
    return address(lines[0].split('\t')[1].rpartition(':')[0].strip('[]'))


def wanted():
    """addresses that have a host route by configuration; None when that cannot be told"""
    try:
        groups = json.loads(command('/usr/local/sbin/pluginctl', '-r', 'host_routes'))
        found = {address(host) for group in groups.values() for host in group}
        for route in ElementTree.parse(CONFIG).iter('route'):
            network = (route.findtext('network') or '').strip()
            if network and route.findtext('disabled') != '1' and route.findtext('enabled') != '0':
                try:
                    network = ipaddress.ip_network(network, strict=False)
                except ValueError:
                    continue            # an alias: never a host route of ours
                if network.num_addresses == 1:
                    found.add(network.network_address)
        return found
    except (ValueError, AttributeError, TypeError, OSError, ElementTree.ParseError):
        return None


def look(device):
    server = endpoint(device)
    if server is None:
        return {}
    text = command('/sbin/route', '-n', 'get', '-inet6' if server.version == 6 else '-inet', '-host', str(server))
    route = dict(re.findall(r'^\s*(destination|gateway|interface|flags): (\S+)', text, re.M))
    if route.get('interface') != device:
        return {}
    result = {'address': str(server), 'gateway': route.get('gateway', '')}
    if address(route.get('destination', '')) != server or 'HOST' not in route.get('flags', ''):
        return result | {'kind': 'network'}
    asked = wanted()
    if asked is None:
        return result | {'kind': 'unknown'}
    return result | {'kind': 'configured' if server in asked else 'stale'}


if __name__ == '__main__':
    if len(sys.argv) != 2 or not re.fullmatch(r'wg[0-9]{1,5}', sys.argv[1]):
        sys.exit(__doc__)
    print(json.dumps(look(sys.argv[1])))
