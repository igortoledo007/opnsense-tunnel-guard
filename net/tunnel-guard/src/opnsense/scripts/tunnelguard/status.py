#!/usr/local/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
"""One JSON record per managed tunnel. `wg show dump` has the private and the
pre-shared keys: only "is OUR key in use" leaves this script, never a key."""
import hashlib
import base64
import json
import os
import re
import subprocess
import time

import loop

ETC = '/usr/local/etc/tunnelguard'
RUN = '/var/run/tunnelguard'


def lines(path):
    try:
        with open(path) as handle:
            return handle.read().splitlines()
    except OSError:
        return []


def cert_days(device, now):
    path = f'{ETC}/certs/{device}.pem'
    if not os.path.exists(path):
        return None
    out = run('/usr/bin/openssl', 'x509', '-in', path, '-noout', '-enddate')
    try:
        end = time.mktime(time.strptime(out.strip().split('=', 1)[1], '%b %d %H:%M:%S %Y %Z'))
        return int((end - now) // 86400)
    except (IndexError, ValueError):
        return None


def run(*args):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def client_key(device):
    """Ed25519 public key a Proton VPN certificate of this instance must have (base64). Public."""
    return run('/usr/local/libexec/tunnelguard/pqproton', '-wg-key', f'/usr/local/etc/wireguard/{device}.conf',
               '-print-pubkey=raw').strip()


def cert_key(device):
    pem = run('/usr/bin/openssl', 'x509', '-in', f'{ETC}/certs/{device}.pem', '-noout', '-pubkey')
    try:
        return base64.b64encode(base64.b64decode(''.join(x for x in pem.splitlines() if '---' not in x))[-32:]).decode()
    except ValueError:
        return ''


now = int(time.time())
strict = {x.split()[1] for x in lines(f'{ETC}/tunnelguard.conf') if re.fullmatch(r'strict wg[0-9]+', x.strip())}
rules = run('/sbin/pfctl', '-q', '-s', 'rules')
# one call for every tunnel; the keys in it stay in this process
peers = {}
for peer in run('/usr/bin/wg', 'show', 'all', 'dump').splitlines():
    item = peer.split('\t')
    if len(item) == 9:
        peers.setdefault(item[0], []).append(item[1:])
records = []
for line in lines(f'{ETC}/tunnelguard.conf'):
    parts = line.split()
    if len(parts) != 8 or parts[0] != 'tunnel' or not re.fullmatch(r'wg[0-9]+', parts[1]):
        continue
    device = parts[1]
    state = dict(x.split('=', 1) for x in lines(f'{RUN}/{device}.state') if '=' in x)
    mark = ' '.join(lines(f'{RUN}/{device}.mark')).split()
    record = {'device': device, 'provider': parts[2], 'pq': False, 'handshake_age': None, 'key_age': None,
              'cert_days': cert_days(device, now), 'result': state.get('result', ''), 'node': state.get('node', ''),
              'detail': state.get('detail', ''), 'result_time': '', 'gate': None,
              'negotiate_ms': int(state['negotiate_ms']) if state.get('negotiate_ms', '').isdigit() else None,
              'handshake_ms': int(state['handshake_ms']) if state.get('handshake_ms', '').isdigit() else None}
    # the certificate is bound to the WireGuard key: a new key makes it useless
    record['client_key'] = client_key(device) if parts[2] == 'proton' else ''
    record['cert_other_key'] = bool(record['client_key'] and record['cert_days'] is not None
                                    and record['client_key'] != cert_key(device))
    record['loop'] = loop.look(device)
    # times the key went away in the last hour without the plugin taking it
    record['losses'] = sum(1 for x in lines(f'{RUN}/{device}.losses') if x.isdigit() and 0 <= now - int(x) < 3600)
    if state.get('time', '').isdigit():
        record['result_time'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(int(state['time'])))
    for item in peers.get(device, []):
        if len(item) == 8:
            if len(mark) == 2 and hashlib.sha256(item[1].encode()).hexdigest() == mark[0]:
                record['pq'] = True
                record['key_age'] = max(0, now - int(mark[1])) if mark[1].isdigit() else None
            if item[4].isdigit() and int(item[4]) > 0:
                record['handshake_age'] = now - int(item[4])
    loaded = bool(re.search(rf'^block .*quick on {device} .*! ?<tg_pq_{device}>', rules, re.M))
    if device in strict:
        # "missing": asked for, but the firewall rules are not loaded; must not look like protection
        if not loaded:
            record['gate'] = 'missing'
        else:
            record['gate'] = 'open' if run('/sbin/pfctl', '-q', '-t', f'tg_pq_{device}', '-T', 'show').strip() else 'closed'
    elif loaded:
        # saved without Apply: the rules block, and nothing will ever open them
        record['gate'] = 'unapplied'
    records.append(record)
monitor = {}
try:
    with open(f'{RUN}/monitor.json') as handle:
        monitor = json.load(handle)
except (OSError, ValueError):
    pass
if not isinstance(monitor, dict):
    monitor = {}
age = now - monitor['time'] if isinstance(monitor.get('time'), int) else None
# the monitor reports every 10 s, and after each repair; a repair can take minutes
monitor['age'] = age
monitor['alive'] = age is not None and -5 <= age < 300
monitor['late'] = age is not None and age > 45
for record in records:
    record.update({'health': 'unknown'} | monitor.get('tunnels', {}).get(record['device'], {}))
wan = monitor.get('wan') if isinstance(monitor.get('wan'), dict) else {}
wan['age'] = now - monitor['wan_time'] if isinstance(monitor.get('wan_time'), int) and monitor['wan_time'] else None
print(json.dumps({'status': 'ok', 'wan': wan, 'monitor': {k: monitor.get(k) for k in ('alive', 'late', 'age', 'time', 'since')},
                  'records': records}))
