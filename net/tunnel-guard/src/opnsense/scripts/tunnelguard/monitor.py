#!/usr/local/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
"""Master monitor: looks at the connections as a tree and starts the script that
repairs the node that failed.

    WAN (default route and its gateway)
     +- tunnel (interface, peer)
         +- handshake (alive?)
             +- post-quantum key (ours, in use?)

The kill switch has a thread of its own, once a second: a tunnel that requires a
post-quantum key and lost it is closed at once, also while a repair is running.
Only run.sh opens it again.

A node is only repaired when its parent is healthy: with the WAN down a dead tunnel
is left alone. The monitor itself never changes anything; run.sh does, under
the same lock as every other action, and it alone decides about waiting times.

    monitor.py run      loop in the foreground (started by service.sh)
    monitor.py once     one look, print the tree
"""
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time

ETC = '/usr/local/etc/tunnelguard/tunnelguard.conf'
RUN = '/var/run/tunnelguard'
EVENTS = '/var/db/tunnelguard/events.tsv'
HERE = os.path.dirname(os.path.abspath(__file__))
INTERVAL = 10
ALIVE = 180             # WireGuard's own limit for a session without a new handshake
KEEP_EVENTS = 2000


def command(*args, timeout=20):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ''


def read(path):
    try:
        with open(path) as handle:
            return handle.read()
    except OSError:
        return ''


def event(device, kind, text):
    subprocess.run(['/usr/bin/logger', '-t', 'tunnelguard', f'{device}: [{kind}] {text}'], check=False)
    with open(EVENTS, 'a') as handle:
        handle.write(f'{int(time.time())}\t{device}\t{kind}\t{text}\n')


def trim_events():
    lines = read(EVENTS).splitlines(True)
    if len(lines) > KEEP_EVENTS + 500:
        with open(EVENTS + '.tmp', 'w') as handle:
            handle.writelines(lines[-KEEP_EVENTS:])
        os.replace(EVENTS + '.tmp', EVENTS)


def tunnels():
    result = {}
    for line in read(ETC).splitlines():
        parts = line.split()
        if len(parts) == 8 and parts[0] == 'tunnel' and re.fullmatch(r'wg[0-9]+', parts[1]):
            manifest = read(f'{HERE}/providers/{parts[2]}/manifest')
            result[parts[1]] = {
                'negotiate': 'negotiate=yes' in manifest.splitlines(),
                'renew': int((re.findall(r'^renew=(\d+)$', manifest, re.M) or ['0'])[0]),
            }
    return result


def strict():
    return [x.split()[1] for x in read(ETC).splitlines() if re.fullmatch(r'strict wg[0-9]+', x.strip())]


def key_in_use(device):
    keys = command('/usr/bin/wg', 'show', device, 'preshared-keys').split()
    mark = read(f'{RUN}/{device}.mark').split()
    return len(keys) == 2 and len(mark) == 2 and hashlib.sha256(keys[1].encode()).hexdigest() == mark[0]


def gate_open(device):
    return bool(command('/sbin/pfctl', '-q', '-t', f'tg_pq_{device}', '-T', 'show').strip())


def guard():
    """kill switch: close what has no key; the first look always closes, to drop old states"""
    seen = set()
    while True:
        try:
            for device in strict():
                if not key_in_use(device) and (device not in seen or gate_open(device)):
                    subprocess.run([f'{HERE}/service.sh', 'close', device], stdin=subprocess.DEVNULL, timeout=20, check=False)
                seen.add(device)
        except Exception as error:      # this thread must never end
            event('monitor', 'error', f'lockdown check failed: {type(error).__name__}')
            time.sleep(5)
        time.sleep(1)


def look_wan():
    route = command('/sbin/route', '-n', 'get', 'default')
    device = (re.findall(r'interface: (\S+)', route) or [''])[0]
    gateway = (re.findall(r'gateway: (\S+)', route) or [''])[0]
    wan = {'device': device, 'gateway': gateway, 'name': '', 'status': 'up'}
    if not device:
        wan['status'] = 'down'
        return wan
    try:
        data = json.loads(command('/usr/local/opnsense/scripts/routes/gateway_status.php') or '{}')
        for item in data.values() if isinstance(data, dict) else data:
            if item.get('address') == gateway or item.get('monitor') == gateway:
                wan['name'] = item.get('name', '')
                if item.get('status') in ('down', 'force_down'):
                    wan['status'] = 'down'
    except (ValueError, AttributeError):
        pass                # no information about the gateway is not a failure
    return wan


def look_tunnels(wanted):
    """health of every tunnel: absent, down, nokey, renew, blocked (key fine, kill switch closed), ok"""
    now = time.time()
    peers, present = {}, set()
    for line in command('/usr/bin/wg', 'show', 'all', 'dump').splitlines():
        item = line.split('\t')
        if len(item) == 5:
            present.add(item[0])
        elif len(item) == 9:
            peers.setdefault(item[0], []).append(item)
    closed = [d for d in strict() if not gate_open(d)]
    result = {}
    for device, info in wanted.items():
        if device not in present:
            result[device] = 'absent'
            continue
        if len(peers.get(device, [])) != 1:
            result[device] = 'down'
            continue
        peer = peers[device][0]
        handshake = int(peer[5]) if peer[5].isdigit() else 0
        if now - handshake > ALIVE:
            result[device] = 'down'
        elif not info['negotiate']:
            result[device] = 'ok'
        else:
            mark = read(f'{RUN}/{device}.mark').split()
            if len(mark) != 2 or hashlib.sha256(peer[2].encode()).hexdigest() != mark[0]:
                result[device] = 'nokey'
            elif info['renew'] and now - int(mark[1]) >= info['renew']:
                result[device] = 'renew'
            else:
                result[device] = 'ok'
        if result[device] == 'ok' and device in closed:
            result[device] = 'blocked'
    return result


def repair(device):
    # wg-gateway.lock: free for a WAN failover hook of yours that also touches the peers
    subprocess.run(['/usr/bin/lockf', '-s', '-t', '5', '/var/run/tunnelguard.lock',
                    '/usr/bin/lockf', '-s', '-t', '40', '/var/run/wg-gateway.lock',
                    f'{HERE}/run.sh', 'run', device], stdin=subprocess.DEVNULL, timeout=240, check=False)


def save(wan, health, since):
    path = f'{RUN}/monitor.json'
    with open(path + '.tmp', 'w') as handle:
        json.dump({'time': int(time.time()), 'since': since, 'wan': wan,
                   'tunnels': {k: {'health': v} for k, v in health.items()}}, handle)
    os.replace(path + '.tmp', path)


def loop():
    since, last_wan, wan, wan_time, settled = int(time.time()), None, {}, 0, set()
    event('monitor', 'info', 'monitor started')
    threading.Thread(target=guard, daemon=True).start()
    while True:
        wanted = tunnels()
        health = look_tunnels(wanted)
        sick = [d for d, h in health.items() if h in ('down', 'nokey', 'renew', 'blocked')]
        # the gateway check is the expensive one: only when it matters, or once a minute
        if sick or time.time() - wan_time >= 60:
            wan, wan_time = look_wan(), time.time()
            if any(h not in ('absent', 'down') for h in health.values()):
                wan['status'] = 'up'        # a tunnel with a live handshake proves it
            if wan['status'] != last_wan and (last_wan or wan['status'] == 'down'):
                event('WAN', 'detect' if wan['status'] == 'down' else 'ok',
                      f"{wan['name'] or wan['device'] or 'default route'} is {wan['status']}"
                      + (', dead tunnels are left alone until it is back' if wan['status'] == 'down' else ''))
            last_wan = wan['status']
        save(wan, health, since)
        # one more pass after a tunnel gets well: run.sh closes the incident and its state
        for device in sick + [d for d in health if health[d] == 'ok' and d not in settled]:
            if wan.get('status') == 'down' and health[device] == 'down':
                continue
            try:
                repair(device)
            except subprocess.TimeoutExpired:
                event(device, 'error', 'the repair script took too long and was stopped')
        settled = {d for d, h in health.items() if h == 'ok'}
        trim_events()
        time.sleep(INTERVAL)


if __name__ == '__main__':
    os.umask(0o077)
    os.makedirs(RUN, exist_ok=True)
    os.makedirs(os.path.dirname(EVENTS), exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if sys.argv[1:] == ['once']:
        print(json.dumps({'wan': look_wan(), 'tunnels': look_tunnels(tunnels())}, indent=1))
    elif sys.argv[1:] == ['run']:
        loop()
    else:
        sys.exit(__doc__)
