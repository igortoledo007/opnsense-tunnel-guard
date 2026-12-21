#!/usr/local/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
"""One JSON record per managed tunnel. `wg show dump` has the private and the
pre-shared keys: only "is OUR key in use" leaves this script, never a key."""
import hashlib
import json
import os
import re
import subprocess
import time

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
    out = subprocess.run(['/usr/bin/openssl', 'x509', '-in', path, '-noout', '-enddate'], capture_output=True, text=True).stdout
    try:
        end = time.mktime(time.strptime(out.strip().split('=', 1)[1], '%b %d %H:%M:%S %Y %Z'))
        return int((end - now) // 86400)
    except (IndexError, ValueError):
        return None


def run(*args):
    return subprocess.run(args, capture_output=True, text=True).stdout


now = int(time.time())
strict = {x.split()[1] for x in lines(f'{ETC}/tunnelguard.conf') if re.fullmatch(r'strict wg[0-9]+', x.strip())}
rules = run('/sbin/pfctl', '-q', '-s', 'rules') if strict else ''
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
              'detail': state.get('detail', ''), 'result_time': '', 'gate': None}
    if state.get('time', '').isdigit():
        record['result_time'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(int(state['time'])))
    dump = subprocess.run(['/usr/bin/wg', 'show', device, 'dump'], capture_output=True, text=True)
    for peer in dump.stdout.splitlines()[1:]:
        item = peer.split('\t')
        if len(item) == 8:
            if len(mark) == 2 and hashlib.sha256(item[1].encode()).hexdigest() == mark[0]:
                record['pq'] = True
                record['key_age'] = now - int(mark[1])
            if item[4].isdigit() and int(item[4]) > 0:
                record['handshake_age'] = now - int(item[4])
    if device in strict:
        # "missing": asked for, but the firewall rules are not loaded; must not look like protection
        if not re.search(rf'^block .*quick on {device} .*! ?<tg_pq_{device}>', rules, re.M):
            record['gate'] = 'missing'
        else:
            record['gate'] = 'open' if run('/sbin/pfctl', '-q', '-t', f'tg_pq_{device}', '-T', 'show').strip() else 'closed'
    records.append(record)
monitor = {}
try:
    with open(f'{RUN}/monitor.json') as handle:
        monitor = json.load(handle)
except (OSError, ValueError):
    pass
monitor['alive'] = now - monitor.get('time', 0) < 300
for record in records:
    record.update({'health': 'unknown'} | monitor.get('tunnels', {}).get(record['device'], {}))
print(json.dumps({'status': 'ok', 'wan': monitor.get('wan', {}), 'monitor': {k: monitor.get(k) for k in ('alive', 'time', 'since')},
                  'records': records}))
