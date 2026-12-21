#!/usr/local/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
"""The activity list as JSON, newest first."""
import json
import time

records = []
try:
    with open('/var/db/tunnelguard/events.tsv', errors='replace') as handle:
        for number, line in enumerate(handle):
            item = line.rstrip('\n').split('\t', 3)
            if len(item) == 4 and item[0].isdigit():
                records.append({'id': number, 'time': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(int(item[0]))),
                                'device': item[1], 'kind': item[2], 'text': item[3]})
except OSError:
    pass
print(json.dumps({'records': records[::-1]}))
