#!/usr/bin/env python3
"""Checks the /api/pending reader lock on a throwaway database: python3 test_pending.py
Needs starlette and a tz database (Windows Python needs the tzdata package). Stubs the host's address list and `ip`. Prints PASS/FAIL lines (exit 1 on any FAIL)."""
import atexit
import asyncio
import contextlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

from starlette.requests import Request
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix='pwx-pending-test-')
atexit.register(shutil.rmtree, TMP, ignore_errors=True)   # the throwaway folder goes when the test exits
os.environ.update(PWX_DB=TMP + '/x.db', PWX_PUBLIC='https://exchange.example.com', PWX_OUTBOX=TMP)
sys.path.insert(0, HERE)
import exchange  # noqa: E402  after the sys.path and PWX_* env setup above

FAILS = []
def ok(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAILS.append(msg)

def req(host, key=None, extra=()):
    hdrs = [(b'host', b'172.17.0.1:8585'), *extra]
    if key is not None:
        hdrs.append((b'authorization', b'Bearer ' + key.encode()))
    return Request({'type': 'http', 'method': 'GET', 'path': '/api/pending', 'headers': hdrs,
                    'client': (host, 40000) if host is not None else None, 'query_string': b''})

with contextlib.redirect_stdout(io.StringIO()):
    exchange.cmd_add('alice', None)
out = io.StringIO()
with contextlib.redirect_stdout(out):
    exchange.cmd_add_reader('alice')
KEY = re.search(r'(pwr_[0-9a-f]+)', out.getvalue()).group(1)

# the host as seen by the service: public IP, a bridge's .1, its own VPN address
exchange._own_addresses = lambda: frozenset({'203.0.113.10', '192.0.2.1', '198.51.100.5', '127.0.0.1', '172.17.0.1'})

ok(exchange._reader_party(req('203.0.113.10', KEY)) == 'alice', 'host public IP with key')
ok(exchange._reader_party(req('172.17.0.1', KEY)) == 'alice', 'docker0 address with key')
ok(exchange._reader_party(req('127.0.0.1', KEY)) == 'alice', 'loopback with key')
ok(exchange._reader_party(req('192.0.2.2', KEY)) is None, 'container IP refused')
ok(exchange._reader_party(req('198.51.100.6', KEY)) is None, 'VPN peer refused')
ok(exchange._reader_party(req('203.0.113.99', KEY)) is None, 'internet address refused')
ok(exchange._reader_party(req('not-an-ip', KEY)) is None, 'malformed host refused')
ok(exchange._reader_party(req(None, KEY)) is None, 'no client address refused')
ok(exchange._reader_party(req('127.0.0.1')) is None, 'no key refused')
ok(exchange._reader_party(req('127.0.0.1', 'pwr_' + '0' * 48)) is None, 'wrong key refused')
for h in (b'x-forwarded-for', b'x-forwarded-host', b'x-forwarded-proto', b'cf-connecting-ip', b'forwarded', b'x-real-ip'):
    ok(exchange._reader_party(req('127.0.0.1', KEY, [(h, b'203.0.113.4')])) is None, f'{h.decode()} refused even from loopback')

# through the handler itself (asyncio.to_thread path): 404 refused, 200 accepted
r = asyncio.run(exchange.api_pending(req('192.0.2.2', KEY)))
ok(r.status_code == 404, 'api_pending: container IP -> 404')
r = asyncio.run(exchange.api_pending(req('203.0.113.10', KEY)))
ok(r.status_code == 200 and json.loads(r.body)['party'] == 'alice', 'api_pending: host public IP with key -> 200')

# the real listing, with `ip` stubbed
x2 = importlib.reload(exchange)
IP_JSON = json.dumps([
    {'ifname': 'lo', 'addr_info': [{'family': 'inet', 'local': '127.0.0.1'}, {'family': 'inet6', 'local': '::1'}]},
    {'ifname': 'ens6', 'addr_info': [{'family': 'inet', 'local': '203.0.113.10'}, {'family': 'inet6', 'local': 'FE80::1'}]},
    {'ifname': 'wg0', 'addr_info': [{'family': 'inet', 'local': '198.51.100.5', 'address': '198.51.100.6'}]},
    {'ifname': 'br-x', 'addr_info': [{'family': 'inet', 'local': '192.0.2.1'}]},
    {'ifname': 'odd', 'addr_info': [{'family': 'link', 'local': '00:11'}, 'junk']}, 'junk']).encode()
calls = []
def fake_run(*a, **k):
    calls.append(a)
    if FAIL[0]:
        raise subprocess.CalledProcessError(1, a[0])
    return subprocess.CompletedProcess(a[0], 0, stdout=OUT[0])
FAIL, OUT = [False], [IP_JSON]
real_run, subprocess.run = subprocess.run, fake_run
try:
    got = x2._own_addresses()
    ok(got == {'127.0.0.1', '::1', '203.0.113.10', 'fe80::1', '198.51.100.5', '192.0.2.1'},
       'ip -j parsed: local inet/inet6 only, lowercased, peers and odd entries skipped')
    ok(x2._is_own_address('203.0.113.10'), 'first call after start (e.g. right after boot) already has the list')
    x2._own_addresses()
    ok(len(calls) == 1, 'good listing cached (no second ip run)')
    x2._own_addr['next'] = 0
    FAIL[0] = True
    with contextlib.redirect_stderr(io.StringIO()):
        x2._own_addresses()
    ok(x2._is_own_address('127.0.0.1') and x2._is_own_address('172.17.0.1') and not x2._is_own_address('203.0.113.10'),
       'ip fails: only the fixed set counts')
    ok(x2._own_addr['next'] - __import__('time').monotonic() <= 5, 'failed listing retried within 5 s')
    x2._own_addr['next'] = 0
    FAIL[0] = False
    OUT[0] = b'{"not": "a list"}'
    ok(x2._own_addresses() == frozenset(), 'oddly shaped ip output: empty, no exception')
    ok(not x2._is_own_address('0.0.0.0') and not x2._is_own_address('::') and not x2._is_own_address(None),  # noqa: S104  a test input, not a bind
       'wildcards and None never count')
finally:
    subprocess.run = real_run

print('ALL PASS' if not FAILS else f'{len(FAILS)} FAILED')
sys.exit(1 if FAILS else 0)
