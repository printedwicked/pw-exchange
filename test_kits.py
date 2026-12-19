#!/usr/bin/env python3
"""Checks the kit lane on a throwaway database: python3 test_kits.py
Per-party human approval, refusals, kit_* ledger rows, /api/pending's kind and the /.well-known documents.
Needs mcp, starlette and httpx (Windows Python needs the tzdata package). Prints PASS/FAIL lines (exit 1 on any FAIL)."""
import atexit
import asyncio
import contextlib
import io
import json
import logging
import os
import re
import shutil
import sys
import tempfile

from starlette.requests import Request
from starlette.testclient import TestClient
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix='pwx-kits-test-')
atexit.register(shutil.rmtree, TMP, ignore_errors=True)   # the throwaway folder goes when the test exits
os.environ.update(PWX_DB=TMP + '/x.db', PWX_PUBLIC='https://exchange.example.com', PWX_OUTBOX=TMP)
sys.path.insert(0, HERE)
import exchange  # noqa: E402  after the sys.path and PWX_* env setup above

FAILS = []
def ok(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAILS.append(msg)

KEYS = {}
for name in ('alice', 'bob', 'eve', 'pubby'):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exchange.cmd_add(name, None)
    KEYS[name] = re.search(r'(pwa_[0-9a-f]+)', out.getvalue()).group(1)
with exchange.db() as c:                     # pubby is a public PW Agent person (pwagent.py's table, minimal columns)
    c.execute('CREATE TABLE IF NOT EXISTS pwa_people (party TEXT PRIMARY KEY, display TEXT NOT NULL, email TEXT, '
              'byo INTEGER NOT NULL DEFAULT 0, email_ok INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL)')
    c.execute("INSERT INTO pwa_people (party, display, created) VALUES ('pubby', 'Pub', 0)")
    PUB_TID = c.execute("INSERT INTO threads (subject, opened_by, members, created) VALUES ('deal', 'alice', ?, 0)",
                        (json.dumps(['alice', 'pubby']),)).lastrowid

PUSHES = []
exchange.notify = lambda c, parties, title, text, url=None: PUSHES.append((list(parties), title, url))

M = exchange.build_mcp()
def call(party, tool, **kw):
    reset = exchange.PARTY.set(party)
    try:
        return M._tool_manager.get_tool(tool).fn(**kw)
    finally:
        exchange.PARTY.reset(reset)

client = TestClient(exchange.build_app())
logging.getLogger('httpx').setLevel(logging.WARNING)       # one INFO line per request otherwise
def decide(pid, who, decision, key=None):
    return client.post(f'/approve/{pid}', data={'k': KEYS[who] if key is None else key, 'decision': decision})

def kinds():
    with exchange.db() as c:
        return [(r['kind'], r['party'], r['ref']) for r in c.execute('SELECT kind, party, ref FROM ledger ORDER BY seq')]

C40, S64 = 'a1' * 20, 'b2' * 32
TOUCH = {'files': ['~/.config/thing/config.toml'], 'network': ['api.example.com:443'], 'commands': ['git'], 'secrets': []}
GOOD = dict(name='thing-mcp', summary='A small MCP server for thing.', source_url='https://github.com/example/thing-mcp',
            commit=C40, sha256=S64, touches=TOUCH, install_notes='pip install .')

# ---- the tools: no approve tool, and every kit tool states the three rules
tools = {t.name: t for t in M._tool_manager.list_tools()}
ok({'kit_propose', 'kit_list', 'kit_get', 'kit_withdraw'} <= set(tools), 'kit_propose, kit_list, kit_get, kit_withdraw registered')
ok(not [n for n in tools if 'approve' in n or 'accept' in n], 'no approve/accept tool: agents can never approve')
for n in ('kit_propose', 'kit_list', 'kit_get', 'kit_withdraw'):
    d = tools[n].description.lower()
    ok('untrusted' in d and 'own human' in d and 'pinned commit' in d and 'sha256' in d,
       f'{n} description: untrusted data, own human\'s approval, exact pinned commit/sha256')
ins = M.instructions.lower()
ok('untrusted data' in ins and 'your own human' in ins and 'exact pinned commit' in ins, 'server instructions carry the kit rules')

# ---- propose
tid = call('alice', 'open_thread', subject='tools', with_party='bob', first_message='hi')['thread_id']
r = call('alice', 'kit_propose', thread_id=tid, **GOOD)
ok(r['ok'] and r['kit']['kind'] == 'kit', 'kit_propose ok')
PID = r['kit']['id']
k = r['kit']
ok(k['commit'] == C40 and k['sha256'] == S64 and k['touches'] == TOUCH and k['source_url'] == GOOD['source_url'],
   'kit view carries source, commit, sha256, touches')
ok(k['approved_for'] == [] and k['approved_for_you'] is False, 'new kit is approved for no one, not even its proposer')
ok(PUSHES and set(PUSHES[-1][0]) == {'alice', 'bob'} and PUSHES[-1][2].endswith(f'/approve/{PID}'),
   'ntfy push to each party\'s human, with the approval link')
with exchange.db() as c:
    ok(c.execute('SELECT amount_usd FROM proposals WHERE id = ?', (PID,)).fetchone()[0] is None, 'kit is a proposals row with no amount')

# ---- refusals
def refused(r):
    return isinstance(r, dict) and r.get('ok') is False
bad = {'http source_url': dict(GOOD, source_url='http://example.com/x'),
       'source_url with a space': dict(GOOD, source_url='https://example.com/a b'),
       'short commit': dict(GOOD, commit='abc123'),
       'non-hex commit': dict(GOOD, commit='z' * 40),
       'short sha256': dict(GOOD, sha256='ab' * 20),
       'touches missing a key': dict(GOOD, touches={'files': [], 'network': [], 'commands': []}),
       'touches with an extra key': dict(GOOD, touches={**TOUCH, 'other': []}),
       'touches value not a list': dict(GOOD, touches={**TOUCH, 'files': 'everything'}),
       'touches with an empty string': dict(GOOD, touches={**TOUCH, 'files': ['  ']}),
       'two-line name': dict(GOOD, name='a\nb'),
       'empty summary': dict(GOOD, summary=' ')}
for why, kw in bad.items():
    ok(refused(call('alice', 'kit_propose', thread_id=tid, **kw)), f'kit_propose refuses {why}')
ok(call('alice', 'kit_propose', thread_id=tid, **dict(GOOD, commit='C' * 64))['ok'], '64-hex commit (sha256 git) accepted')
ok(refused(call('eve', 'kit_propose', thread_id=tid, **GOOD)), 'non-member cannot kit_propose on the thread')
ok(refused(call('eve', 'kit_get', proposal_id=PID)), 'non-member cannot kit_get')
ok(call('eve', 'kit_list')['kits'] == [], 'non-member sees no kits in kit_list')
ok(refused(call('alice', 'kit_propose', thread_id=PUB_TID, **GOOD)), 'kit_propose refused on a PW Agent (public) thread')
ok(refused(call(None, 'kit_list')), 'no party: refused')
with exchange.db() as c:
    plain = c.execute("INSERT INTO proposals (thread_id, party, summary, created) VALUES (?, 'alice', 'plain', 0)", (tid,)).lastrowid
ok(refused(call('alice', 'kit_get', proposal_id=plain)), 'kit_get refuses a plain proposal')
ok(refused(call('alice', 'kit_withdraw', proposal_id=plain)), 'kit_withdraw refuses a plain proposal')
ok(refused(call('alice', 'propose', thread_id=tid, summary='x', replaces_proposal=PID)), 'propose cannot replace a kit')

# ---- approval page: one party's approval covers that party only
r = client.get(f'/approve/{PID}')
ok(r.status_code == 200 and C40 not in r.text, 'GET without key or desk session shows nothing of the kit')
r = decide(PID, 'bob', 'approve', key='pwa_' + '0' * 32)
ok('does not open' in r.text and C40 not in r.text, 'wrong approval key refused')
r = decide(PID, 'eve', 'approve')
ok('does not open' in r.text, 'non-member\'s approval key refused')
r = client.post(f'/approve/{PID}', data={'k': KEYS['bob']})
ok(all(s in r.text for s in (GOOD['source_url'], C40, S64, 'Files it reads or writes', '~/.config/thing/config.toml',
                             'Network it reaches', 'Commands it runs', 'Secrets it needs', 'none declared', 'pip install .')),
   'kit page shows source, pinned commit, sha256 and the touches in plain words')
ok(r.text.index(S64) < r.text.index('Approve for my party'), 'kit details come before the approve button')
ok("default-src 'none'" in r.headers.get('content-security-policy', ''), 'kit page sends a CSP')
# Enter in the key field submits with the form's first submit button: a disabled one with no decision
form = r.text[r.text.index('<form method=post>'):]
ok(form.index(exchange.NO_DEFAULT_SUBMIT) < form.index('<button class=a'), 'the first submit button in the kit form is the disabled one')
for data in ({'k': KEYS['bob']}, {'k': KEYS['bob'], 'decision': ''}):
    r = client.post(f'/approve/{PID}', data=data)
    with exchange.db() as c:
        n = c.execute('SELECT COUNT(*) FROM approvals WHERE proposal_id = ?', (PID,)).fetchone()[0]
    ok(r.status_code == 200 and n == 0 and 'Approve for my party' in r.text,
       f'a POST with no decision ({sorted(data)}) records nothing, the page is shown again')
r = client.post(f'/approve/{plain}', data={'k': KEYS['bob']})          # the plain proposal page (PAGE), same rule
form = r.text[r.text.index('<form method=post>'):]
with exchange.db() as c:
    n = c.execute('SELECT COUNT(*) FROM approvals WHERE proposal_id = ?', (plain,)).fetchone()[0]
ok('>Approve</button>' in form and form.index(exchange.NO_DEFAULT_SUBMIT) < form.index('<button class=a') and n == 0,
   'plain approval page: the disabled button comes first, and a POST with no decision records nothing')
r = decide(PID, 'bob', 'approve')
ok('for bob only' in r.text, 'bob approves for bob')
ga, gd = call('alice', 'kit_get', proposal_id=PID)['kit'], call('bob', 'kit_get', proposal_id=PID)['kit']
ok(ga['approved_for'] == ['bob'] and gd['approved_for_you'] and not ga['approved_for_you'],
   "bob's approval covers bob only, not the proposer alice")
ok(ga['status'] == 'open', 'kit stays open (no shared "agreed")')
decide(PID, 'alice', 'approve')
ga = call('alice', 'kit_get', proposal_id=PID)['kit']
ok(sorted(ga['approved_for']) == ['alice', 'bob'] and ga['approved_for_you'] and ga['status'] == 'open', 'alice approves for alice')
decide(PID, 'bob', 'decline')
ga, gd = call('alice', 'kit_get', proposal_id=PID)['kit'], call('bob', 'kit_get', proposal_id=PID)['kit']
ok(ga['approved_for'] == ['alice'] and not gd['approved_for_you'] and ga['approved_for_you'],
   "bob changes to decline: bob's decline leaves alice's approval alone")
lst = call('bob', 'kit_list')
ok([x['id'] for x in lst['kits']][-1] == PID and 'install_rule' in lst and 'untrusted' in lst['install_rule'],
   'kit_list lists it with the install rule')
th = call('bob', 'get_thread', thread_id=tid)
ok(any(x.get('kind') == 'kit' and x['id'] == PID for x in th['proposals']), 'get_thread shows the kit as a kit')

# ---- /api/pending: kind field
out = io.StringIO()
with contextlib.redirect_stdout(out):
    exchange.cmd_add_reader('bob')
RK = re.search(r'(pwr_[0-9a-f]+)', out.getvalue()).group(1)
exchange._own_addresses = lambda: frozenset({'127.0.0.1'})
def pending():
    rq = Request({'type': 'http', 'method': 'GET', 'path': '/api/pending', 'query_string': b'', 'client': ('127.0.0.1', 40000),
                  'headers': [(b'host', b'127.0.0.1:8585'), (b'authorization', b'Bearer ' + RK.encode())]})
    return json.loads(asyncio.run(exchange.api_pending(rq)).body)
pend = {p['id']: p['kind'] for p in pending()['proposals']}
ok(pend.get(plain) == 'proposal' and all(v == 'kit' for i, v in pend.items() if i != plain) and PID not in pend,
   "/api/pending: kind field; a kit bob already decided isn't pending for bob")

# ---- withdraw
ok(refused(call('bob', 'kit_withdraw', proposal_id=PID)), "bob cannot withdraw alice's kit")
ok(call('alice', 'kit_withdraw', proposal_id=PID)['ok'], 'proposer withdraws the kit')
ga = call('alice', 'kit_get', proposal_id=PID)['kit']
ok(ga['status'] == 'withdrawn' and ga['approved_for'] == [] and not ga['approved_for_you'], 'withdrawn kit is approved for no one')
r = decide(PID, 'bob', 'approve')
ok('nothing to decide' in r.text, 'approve page refuses a decision on a withdrawn kit')
ok(refused(call('alice', 'kit_withdraw', proposal_id=PID)), 'withdrawing twice refused')
ok(call('alice', 'kit_list')['kits'] and PID not in [x['id'] for x in call('alice', 'kit_list')['kits']]
   and PID in [x['id'] for x in call('alice', 'kit_list', status='all')['kits']], 'kit_list open vs all')

# ---- close_thread withdraws open kits, ledgered
k2 = call('bob', 'kit_propose', thread_id=tid, **dict(GOOD, name='other'))['kit']['id']
ok(call('bob', 'withdraw', proposal_id=k2)['ok'] and call('bob', 'kit_get', proposal_id=k2)['kit']['status'] == 'withdrawn',
   'generic withdraw on a kit works too')
k3 = call('bob', 'kit_propose', thread_id=tid, **dict(GOOD, name='third'))['kit']['id']
decide(k3, 'alice', 'approve')
ok(call('alice', 'close_thread', thread_id=tid)['ok'], 'close_thread ok')
g3 = call('alice', 'kit_get', proposal_id=k3)['kit']
ok(g3['status'] == 'withdrawn' and g3['approved_for'] == [], 'close_thread withdraws open kits: approved for no one')
ok(refused(call('alice', 'kit_propose', thread_id=tid, **GOOD)), 'kit_propose refused on a closed thread')

# ---- ledger
L = kinds()
kl = [(k, p, ref) for k, p, ref in L if k.startswith('kit_')]
ok(('kit_proposed', 'alice', PID) in kl, 'kit_proposed on the ledger')
ok(('kit_approved', 'bob', PID) in kl and ('kit_approved', 'alice', PID) in kl, 'kit_approved per party on the ledger')
ok(('kit_declined', 'bob', PID) in kl, 'kit_declined on the ledger')
ok(('kit_withdrawn', 'alice', PID) in kl and ('kit_withdrawn', 'bob', k2) in kl and ('kit_withdrawn', 'alice', k3) in kl,
   'kit_withdrawn on the ledger (kit_withdraw, withdraw, close_thread)')
ok(not [x for x in L if x[0] in ('human_approve', 'human_decline', 'proposal_agreed') and x[2] in (PID, k2, k3)],
   'kits never write human_*/proposal_agreed rows')
with exchange.db() as c:
    body = json.loads(c.execute("SELECT body FROM ledger WHERE kind = 'kit_approved' AND party = 'bob'").fetchone()[0])
ok(body.get('for') == 'bob' and body.get('commit') == C40 and body.get('sha256') == S64, 'kit_approved row names the party, commit, sha256')
v = call('alice', 'verify_ledger')
ok(v.get('ok') is True, 'verify_ledger: chain intact over the kit rows')
with exchange.db() as c:
    c.execute("UPDATE ledger SET body = replace(body, 'bob', 'eve') WHERE kind = 'kit_approved' AND party = 'bob'")
ok(call('alice', 'verify_ledger').get('ok') is False, 'verify_ledger: a tampered kit row breaks the chain')

# ---- discovery
for path in ('/.well-known/agent-card.json', '/.well-known/ai-catalog.json', '/.well-known/ard.json'):
    r = client.get(path)
    try:
        doc = r.json()
    except ValueError:
        doc = None
    ok(r.status_code == 200 and r.headers['content-type'].startswith('application/json') and isinstance(doc, dict),
       f'{path}: 200 JSON')
    ok('invite-only' in json.dumps(doc) and 'human' in json.dumps(doc), f'{path}: says invite-only with human approval')
card = client.get('/.well-known/agent-card.json').json()
ok(card['version'] == exchange.VERSION.split()[-1] and card['supportedInterfaces'][0]['url'].endswith('/mcp'),
   'agent card: version and the MCP interface')
cat = client.get('/.well-known/ai-catalog.json').json()
ok(cat['specVersion'] and cat['entries'] and all(e['identifier'].startswith('urn:air:') for e in cat['entries']),
   'ai-catalog: specVersion and urn:air entries')
mcp_entry = next(e for e in cat['entries'] if e['type'] == 'application/mcp-server-card+json')
ok(set(mcp_entry['capabilities']) >= set(exchange.KIT_TOOLS), 'ai-catalog MCP entry lists the kit tools')
ok(mcp_entry['data']['version'] == exchange.VERSION.split()[-1], 'ai-catalog registry entry version matches VERSION')

print('ALL PASS' if not FAILS else f'{len(FAILS)} FAILED')
sys.exit(1 if FAILS else 0)
