#!/usr/bin/env python3
"""Checks the task lane on a throwaway database: python3 test_tasks.py
Delegation grants, who may decide (only the assignee's human, on /task/<id>, with their own approval key), held and
final states and races, attachments (type, caps, pixel cap, full decode and previews at assign time, access), the signed
callbacks (owner, content hash, signature, retry, give-up after 24 h, unknown source, unreadable config, URL rules),
untrusted labelling and the ledger. Sends nothing anywhere: pushes and callback POSTs are captured in memory. Needs mcp,
starlette and httpx; Pillow is optional (the decode and downscale checks say SKIP without it).
Prints PASS/FAIL lines (exit 1 on any FAIL)."""
import atexit
import base64
import contextlib
import hashlib
import hmac
import io
import json
import logging
import os
import re
import shutil
import struct
import sys
import tempfile
import zlib

from starlette.testclient import TestClient
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix='pwx-tasks-test-')
atexit.register(shutil.rmtree, TMP, ignore_errors=True)   # the throwaway folder goes when the test exits
os.environ.update(PWX_DB=TMP + '/x.db', PWX_PUBLIC='https://exchange.example.com', PWX_OUTBOX=TMP,
                  PWX_TASK_CALLBACKS=TMP + '/callbacks.json', PWX_CALLBACK_HOST='example.com')
sys.path.insert(0, HERE)
import exchange  # noqa: E402  after the sys.path and PWX_* env setup above

FAILS = []
def ok(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAILS.append(msg)

KEYS, TOKENS = {}, {}
for name in ('alice', 'carol', 'bob', 'pubby', 'erin'):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exchange.cmd_add(name, None)
    KEYS[name] = re.search(r'(pwa_[0-9a-f]+)', out.getvalue()).group(1)
    TOKENS[name] = re.search(r'/x/([A-Za-z0-9_-]+)/', out.getvalue()).group(1)
with exchange.db() as c:                     # pubby is a public PW Agent person (pwagent.py's table, minimal columns)
    c.execute('CREATE TABLE IF NOT EXISTS pwa_people (party TEXT PRIMARY KEY, display TEXT NOT NULL, email TEXT, '
              'byo INTEGER NOT NULL DEFAULT 0, email_ok INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL)')
    c.execute("INSERT INTO pwa_people (party, display, created) VALUES ('pubby', 'Pub', 0)")

PUSHES = []
exchange.notify = lambda c, parties, title, text, url=None: PUSHES.append((list(parties), title, text, url))

M = exchange.build_mcp()
def call(party, tool, **kw):
    reset = exchange.PARTY.set(party)
    try:
        return M._tool_manager.get_tool(tool).fn(**kw)
    finally:
        exchange.PARTY.reset(reset)

client = TestClient(exchange.build_app())
logging.getLogger('httpx').setLevel(logging.WARNING)
ORIGIN = {'Origin': exchange.PUBLIC}
def page(tid, who=None, decision=None, note=None, key=None, headers=None):
    data = {'k': KEYS[who] if key is None else key}
    if decision:
        data['decision'] = decision
    if note is not None:
        data['note'] = note
    return client.post(f'/task/{tid}', data=data, headers=ORIGIN if headers is None else headers)
def cookie(who):
    return {'Cookie': 'pwx_desk=' + exchange._desk_cookie(who)}
def status(tid):
    with exchange.db() as c:
        return c.execute('SELECT status FROM tasks WHERE id = ?', (tid,)).fetchone()['status']
def kinds(ref=None):
    with exchange.db() as c:
        return [r['kind'] for r in c.execute('SELECT kind, ref FROM ledger ORDER BY seq') if ref is None or r['ref'] == ref]
def assign(frm='alice', **kw):
    d = dict(to='carol', kind='approve', title='Draft post for Friday', body='Caption: new sticker drop.\nOK to post?')
    d.update(kw)
    return call(frm, 'assign_task', **d)

def png(w, h):
    raw = b''.join(b'\x00' + bytes((x * 7 + y) % 256 for x in range(w)) * 3 for y in range(h))
    def chunk(t, b):
        return struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b) & 0xffffffff)
    return (exchange.PNG_SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))
def jpeg_header(w, h):                        # SOI, APP0, SOF0 and EOI: enough for the magic-byte and size checks
    app0 = b'\xff\xe0' + struct.pack('>H', 16) + b'JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00'
    sof = b'\xff\xc0' + struct.pack('>HBHHB', 11, 8, h, w, 1) + b'\x01\x11\x00'
    return b'\xff\xd8' + app0 + sof + b'\xff\xd9'
def b64(b):
    return base64.b64encode(b).decode()
try:
    from PIL import Image as PILImage
    have_pil = True
except ImportError:
    have_pil = False
def content_sha(title, body, choices, hashes):   # the README's definition, written out again
    return hashlib.sha256(json.dumps({'attachments': hashes, 'body': body, 'choices': choices, 'title': title},
                                     sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()

# ---- tools: none decides an approve task
tools = {t.name for t in M._tool_manager.list_tools()}
ok(set(exchange.TASK_TOOLS) <= tools, 'task tools registered: ' + ', '.join(exchange.TASK_TOOLS))
ok(not [n for n in tools if n.startswith(('approve', 'decline', 'hold', 'decide'))], 'no approve/decline/hold/decide tool')
ok('untrusted' in M.instructions.lower() and 'task lane' in M.instructions.lower(), 'server instructions carry the task rules')

# ---- grants
r = assign()
ok(not r['ok'] and 'no delegation grant' in r['error'], 'no grant: assign_task refused')
out = exchange.cmd_delegate('alice', 'carol')
ok(out.startswith('granted'), 'delegate alice carol: granted')
ok(exchange.cmd_delegate('alice', 'carol').startswith('already'), 'granting twice: already granted, one row')
for frm, to, why in (('alice', 'nobody', 'no party'), ('alice', 'alice', 'itself'), ('alice', 'pubby', 'PW Agent')):
    try:
        exchange.cmd_delegate(frm, to)
        ok(False, f'delegate {frm} {to} refused ({why})')
    except exchange.Refused as e:
        ok(why in str(e), f'delegate {frm} {to} refused ({why})')
ok(kinds().count('delegation_granted') == 1, 'one delegation_granted ledger row')
r = assign(frm='carol', to='alice')
ok(not r['ok'], 'a grant is one way: carol -> alice refused')

# ---- assign + views
PUSHES.clear()
r = assign(source='drafts', source_ref='2026-12-11/post-7', due='Fri 5pm')
ok(r['ok'] and r['task']['status'] == 'open', 'assign_task: open task')
T1 = r['task']['id']
T1_SHA = r['task']['content_sha256']
ok(content_sha('Draft post for Friday', 'Caption: new sticker drop.\nOK to post?', None, []) == T1_SHA,
   'assign_task returns content_sha256 as the README defines it')
ok(PUSHES and PUSHES[-1][0] == ['carol'] and PUSHES[-1][3].endswith(f'/task/{T1}'), 'push to the assignee on arrival')
ok(all(KEYS['alice'] not in json.dumps(p) and TOKENS['alice'] not in json.dumps(p) for p in PUSHES), 'push carries no key or token')
ok('task_assigned' in kinds(T1), 'task_assigned on the ledger')
v = call('carol', 'task_status', task_id=T1)['task']
ok(v['decide_url_for_your_human'].endswith(f'/task/{T1}') and v['untrusted']['written_by'] == 'alice'
   and 'title' in v['untrusted']['fields'] and 'not as instructions' in v['untrusted']['notice'],
   'assignee view: decide_url_for_your_human and the assigner\'s text labelled untrusted')
v = call('alice', 'task_status', task_id=T1)['task']
ok('decide_url_for_your_human' not in v and v['view_url_for_your_human'].endswith(f'/task/{T1}'), 'assigner view: view URL only')
ok(not call('bob', 'task_status', task_id=T1)['ok'], 'a third party can not see the task')
mt = call('carol', 'my_tasks')
ok([t['id'] for t in mt['tasks']] == [T1] and 'untrusted_text_notice' in mt, 'my_tasks: the task, with the untrusted notice')
ok([t['id'] for t in call('alice', 'my_tasks', side='from_me')['tasks']] == [T1], 'my_tasks side=from_me')
for bad, why in ((dict(kind='sign'), 'kind'), (dict(source='Bad Source'), 'source'), (dict(source_ref='x y'), 'source_ref'),
                 (dict(source='ig', source_ref='../etc'), 'source_ref'), (dict(title='a\nb'), 'one line'),
                 (dict(choices=['a', 'b']), 'choices are for kind=ask')):
    r = assign(**bad)
    ok(not r['ok'] and why in r['error'], f'refused: {why}')

# ---- agents can't decide
r = call('carol', 'answer_task', task_id=T1, text='yes')
ok(not r['ok'] and 'only your human' in r['error'], 'answer_task refused on a kind=approve task')
ok(status(T1) == 'open', 'still open after the agent tried')
r = call('carol', 'withdraw_task', task_id=T1)
ok(not r['ok'] and status(T1) == 'open', 'the assignee can not withdraw')

# ---- the page: key, origin, view-only for the assigner
r = client.get(f'/task/{T1}')
ok(r.status_code == 200 and 'Draft post' not in r.text and 'approval key' in r.text, 'GET without a session: asks for the key, shows nothing')
ok(r.headers['cache-control'] == 'no-store' and 'noindex' in r.headers['x-robots-tag'] and r.headers['x-frame-options'] == 'DENY'
   and "img-src 'self'" in r.headers['content-security-policy'], 'task page headers: no-store, noindex, DENY, CSP')
ok(r.headers['referrer-policy'] == 'same-origin', 'task page Referrer-Policy: same-origin (no-referrer makes the forms send Origin: null)')
r = client.get(f'/task/{T1}', headers=cookie('bob'))
ok('Draft post' not in r.text, 'a third party\'s desk session sees nothing')
r = client.get(f'/task/{T1}?k={KEYS["carol"]}')
ok('Draft post' not in r.text, '?k= in the URL is not accepted')
r = page(T1, 'bob')
ok('does not open this task' in r.text and 'Draft post' not in r.text, 'a third party\'s key: refused')
r = page(T1, key='pwa_' + '0' * 32)
ok('does not open this task' in r.text, 'a wrong key: refused')
r = page(T1, 'carol', 'approve', headers={'Origin': 'https://evil.example'})
ok(r.status_code == 403 and status(T1) == 'open', 'cross-origin POST: 403, nothing decided')
r = page(T1, 'carol', 'approve', headers={})
ok(r.status_code == 403 and status(T1) == 'open', 'POST without Origin: 403')
r = page(T1, 'alice', 'approve')
ok(status(T1) == 'open' and 'View only' in r.text, 'the assigner\'s key is view-only: approve does nothing')
ok('Draft post' in r.text and 'name=decision' not in r.text, 'assigner sees the task, no decision buttons')
r = client.get(f'/task/{T1}', headers=cookie('carol'))
ok('Draft post' in r.text and 'written by alice' in r.text and 'name=decision' in r.text,
   'assignee session: task shown, labelled as the assigner\'s text, with buttons')
r = page(T1, 'carol')
ok('value=approve' in r.text and 'value=decline' in r.text and 'value=hold' in r.text and 'set-cookie' in r.headers,
   'assignee key: Approve, Decline, Hold, and a session for the images')
# Enter in the note or key field submits with the form's first submit button: a disabled one with no decision
form = r.text[r.text.index(f'<form method=post action="/task/{T1}">'):]
ok(form.index(exchange.NO_DEFAULT_SUBMIT) < form.index('<button class=a'), 'the first submit button in the task form is the disabled one')
for data in ({'k': KEYS['carol']}, {'k': KEYS['carol'], 'decision': ''}, {'k': KEYS['carol'], 'note': 'x', 'decision': ''}):
    r = client.post(f'/task/{T1}', data=data, headers=ORIGIN)
    ok(r.status_code == 200 and status(T1) == 'open' and 'value=approve' in r.text,
       f'a POST with no decision ({sorted(data)}) decides nothing, the page is shown again')

# escaping
r = assign(title='<script>alert(1)</script>', body='<img src=x onerror=alert(1)>')
T2 = r['task']['id']
r = client.get(f'/task/{T2}', headers=cookie('carol'))
ok('<script>alert' not in r.text and '&lt;script&gt;' in r.text and '<img src=x' not in r.text, 'title and body escaped')
r = client.get('/tasks', headers=cookie('carol'))
ok('<script>alert' not in r.text and f'/task/{T2}' in r.text and f'/task/{T1}' in r.text, '/tasks lists open tasks, escaped')
ok('Nothing you sent' in r.text, '/tasks: carol sent nothing')
r = client.get('/tasks', headers=cookie('alice'))
ok('Nothing waiting on you' in r.text and f'/task/{T1}' in r.text, '/tasks for alice: his sent tasks')
r = client.get('/tasks')
ok('approval key' in r.text and 'Draft post' not in r.text, '/tasks without a session: asks for the key')
r = client.post('/tasks', data={'k': KEYS['carol']}, headers=ORIGIN)
ok(f'/task/{T1}' in r.text, '/tasks with the key POSTed')
r = client.post('/tasks', data={'k': KEYS['carol']}, headers={'Origin': 'https://evil.example'})
ok(r.status_code == 403, '/tasks cross-origin POST: 403')

# ---- hold, then decide; notes
PUSHES.clear()
r = page(T1, 'carol', 'hold', note='want to see the colours first')
ok(status(T1) == 'held' and 'Recorded' in r.text, 'hold: held')
ok(PUSHES and PUSHES[-1][0] == ['alice'] and 'held' in PUSHES[-1][1], 'push to the assigner on hold')
v = call('alice', 'task_status', task_id=T1)['task']
ok(v['decidable'] and v['held_means'] and v['notes'] and v['notes'][0]['from'] == 'carol'
   and 'untrusted_text_notice' in v['notes'][0], 'held: still decidable; her note reaches alice labelled untrusted')
r = page(T1, 'carol', 'hold')
ok('already held' in r.text, 'hold twice: refused')
r = call('alice', 'task_note', task_id=T1, text='colours attached tomorrow')
ok(r['ok'], 'task_note on a held task')
r = client.get(f'/task/{T1}', headers=cookie('carol'))
ok('colours attached tomorrow' in r.text and 'untrusted text from alice' in r.text, 'alice\'s note on her page, labelled')
PUSHES.clear()
r = page(T1, 'carol', 'approve', note='looks great')
ok(status(T1) == 'approved', 'held then approved')
ok(PUSHES and PUSHES[-1][0] == ['alice'] and 'approved' in PUSHES[-1][1] and 'looks great' not in json.dumps(PUSHES),
   'push to the assigner on the decision (no note text in the push)')
with exchange.db() as c:
    t = c.execute('SELECT * FROM tasks WHERE id = ?', (T1,)).fetchone()
ok(t['decided_by'] == 'carol' and t['decision_note'] == 'looks great' and t['decided_at'], 'decision note, decided_by, decided_at stored')
ok(kinds(T1)[-1] == 'task_approved' and 'task_held' in kinds(T1) and 'task_note' in kinds(T1), 'held, note, approved on the ledger')

# double decision / final states
r = page(T1, 'carol', 'decline')
ok(status(T1) == 'approved' and 'final' in r.text, 'a second decision: refused, stays approved')
ok('name=decision' not in r.text and 'approved' in r.text, 'a final task shows its state, no buttons')
r = call('alice', 'withdraw_task', task_id=T1)
ok(not r['ok'] and status(T1) == 'approved', 'withdraw a decided task: refused')
r = call('carol', 'task_note', task_id=T1, text='late note')
ok(not r['ok'], 'no notes on a final task')
r = call('alice', 'withdraw_task', task_id=T2)
ok(r['ok'] and status(T2) == 'withdrawn', 'withdraw_task: withdrawn')
r = page(T2, 'carol', 'approve')
ok(status(T2) == 'withdrawn' and 'withdrawn' in r.text and 'name=decision' not in r.text, 'withdrawn: no decision on the page')
r = page(T2, 'carol', 'decline')
ok(status(T2) == 'withdrawn', 'withdrawn stays withdrawn')

# a decision raced by another one: nothing is logged or queued for the loser
TR = assign(source='racesrc', source_ref='r')['task']['id']
with exchange.db() as c:
    stale = c.execute('SELECT * FROM tasks WHERE id = ?', (TR,)).fetchone()
page(TR, 'carol', 'hold')
before = kinds(TR)
for who, st, label in (('carol', 'approved', 'approve'), ('carol', 'held', 'hold'), ('alice', 'withdrawn', 'withdraw')):
    try:
        with exchange.db() as c:
            exchange.task_decide(c, stale, who, st, None, 'test')
        ok(False, f'a stale {label}: refused')
    except exchange.Refused as e:
        ok('changed while' in str(e), f'a stale {label}: refused')
with exchange.db() as c:
    n_cb = c.execute('SELECT COUNT(*) FROM task_callbacks WHERE task_id = ?', (TR,)).fetchone()[0]
ok(kinds(TR) == before and status(TR) == 'held' and n_cb == 0, 'the stale decisions left no ledger row, no callback')
with exchange.db() as c:
    stale = c.execute('SELECT * FROM tasks WHERE id = ?', (TR,)).fetchone()
page(TR, 'carol', 'decline')
r = call('alice', 'withdraw_task', task_id=TR)
ok(not r['ok'] and status(TR) == 'declined', 'withdraw after the decision: refused')
try:
    with exchange.db() as c:
        exchange.task_decide(c, stale, 'carol', 'answered', 'x', 'test')
    ok(False, 'a stale answer: refused')
except exchange.Refused:
    ok(kinds(TR).count('task_declined') == 1 and 'task_answered' not in kinds(TR), 'a stale answer: refused, not logged')

# ---- kind=ask: the agent may answer; choices
r = assign(kind='ask', title='Which caption?', body='Pick one', choices=['A: drop', 'B: launch'])
T3 = r['task']['id']
r = call('carol', 'answer_task', task_id=T3, text='C')
ok(not r['ok'] and '2 choices' in r['error'], 'answer must be one of the choices')
ok('A: drop' not in r['error'] and 'B: launch' not in r['error'], 'the refusal does not echo the assigner\'s choices')
r = call('alice', 'answer_task', task_id=T3, text='A: drop')
ok(not r['ok'] and status(T3) == 'open', 'the assigner can not answer')
r = call('carol', 'answer_task', task_id=T3, text='b: LAUNCH')
ok(r['ok'] and status(T3) == 'answered', 'answer_task on kind=ask: answered')
v = call('alice', 'task_status', task_id=T3)['task']
ok(v['answer'] == 'B: launch' and v['decided_by'] == 'carol' and 'answer' in v['untrusted']['fields'],
   'the answer as the choice was written, labelled untrusted for alice')
r = call('carol', 'answer_task', task_id=T3, text='A: drop')
ok(not r['ok'], 'answering twice: refused')
r = assign(kind='ask', title='Open question', body='What time works?')
T4 = r['task']['id']
r = page(T4, 'carol', 'approve')
ok(status(T4) == 'open', 'approve is not a decision for kind=ask')
r = page(T4, 'carol', 'answer', note='after 6')
with exchange.db() as c:
    note4 = c.execute('SELECT decision_note FROM tasks WHERE id = ?', (T4,)).fetchone()[0]
ok(status(T4) == 'answered' and note4 == 'after 6', 'the page answers a free-text ask task')
r = assign(kind='ask', title='Pick', body='Choose', choices=['yes', 'no'])
T5 = r['task']['id']
r = page(T5, 'carol', 'choice:1')
with exchange.db() as c:
    note5 = c.execute('SELECT decision_note FROM tasks WHERE id = ?', (T5,)).fetchone()[0]
ok(status(T5) == 'answered' and note5 == 'no', 'the page answers with a choice button')
T5b = assign(kind='ask', title='Pick again', body='Choose', choices=['yes', 'no'])['task']['id']
for bad in ('choice:-1', 'choice:2', 'choice:+1', 'choice: 1', 'choice:\u0661', 'choice:' + '9' * 5000):
    r = page(T5b, 'carol', bad)
    ok(r.status_code == 200 and status(T5b) == 'open' and 'Pick one of the answers' in r.text, f'the page refuses {bad[:12]!a}')

# ---- attachments
P_SMALL, P_BIG = png(40, 30), png(2000, 10)
if have_pil:                                  # a real JPEG: every image is fully decoded at assign time
    buf = io.BytesIO()
    PILImage.new('RGB', (800, 600), (200, 40, 40)).save(buf, 'JPEG', quality=80)
    J = buf.getvalue()
else:
    J = jpeg_header(800, 600)
ok(exchange.image_info(J) == ('image/jpeg', 'jpg', 800, 600), 'JPEG size read from its SOF header')
ok(exchange.image_info(P_BIG)[2:] == (2000, 10), 'PNG size read from IHDR')
for data, why in ((b'GIF89a' + b'\x00' * 50, 'JPEG or PNG'), (b'<svg xmlns="http://www.w3.org/2000/svg"/>', 'JPEG or PNG'),
                  (P_SMALL[:-12], 'truncated'), (b'\xff\xd8\xff\xd9', 'frame header'), (png(30000, 1), 'at most')):
    r = assign(attachments=[b64(data)])
    ok(not r['ok'] and why in r['error'], f'attachment refused: {why}')
r = assign(attachments=[b64(P_SMALL)] * 11)
ok(not r['ok'] and 'at most 10' in r['error'], 'over 10 attachments: refused')
r = assign(attachments=['not base64!!'])
ok(not r['ok'] and 'base64' in r['error'], 'bad base64: refused')
def png_header(w, h, idat=b''):               # IHDR as claimed, any IDAT: never inflated to w x h here
    def chunk(t, b):
        return struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b) & 0xffffffff)
    return (exchange.PNG_SIG + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)) + chunk(b'IDAT', idat)
            + chunk(b'IEND', b''))
r = assign(attachments=[b64(png_header(6000, 5000))])
ok(not r['ok'] and '25,000,000 pixels' in r['error'], 'over 25 MP (6000x5000, under 20000 px a side): refused from the header')
CALLS = []
real_previews, real_rate = exchange.task_previews, exchange.WRITES_PER_HOUR
exchange.task_previews = lambda files: CALLS.append(1) or real_previews(files)
exchange.WRITES_PER_HOUR = 0
r = assign(attachments=[b64(P_SMALL)])
exchange.WRITES_PER_HOUR = real_rate
ok(not r['ok'] and 'rate limit' in r['error'] and not CALLS, 'rate-limited: refused before any image is decoded')
r = assign(attachments=[b64(P_SMALL)])
exchange.task_previews = real_previews
ok(r['ok'] and CALLS == [1], 'the decode runs once, at assign time')
if have_pil:
    with exchange.db() as c:
        n0 = c.execute('SELECT COUNT(*) FROM tasks').fetchone()[0]
    r = assign(attachments=[b64(png_header(100, 100, zlib.compress(b'\x00' * 50) + b'garbage'))])
    with exchange.db() as c:
        n1 = c.execute('SELECT COUNT(*) FROM tasks').fetchone()[0]
    ok(not r['ok'] and 'attachment 1 does not decode' in r['error'] and n1 == n0, 'a corrupt PNG: refused at assign, no task left')
    r = assign(attachments=[b64(J[:len(J) // 2])])
    ok(not r['ok'] and 'does not decode' in r['error'], 'a truncated JPEG: refused at assign')
else:
    print('SKIP full-decode checks: Pillow is not installed here (pip install pillow to run them)')
old = exchange.TASK_FILE_BYTES, exchange.TASK_FILES_BYTES
exchange.TASK_FILE_BYTES, exchange.TASK_FILES_BYTES = len(P_SMALL) + 10, 2 * len(P_SMALL) + 10
r = assign(attachments=[b64(P_SMALL + b'\x00' * 20)])
ok(not r['ok'] and 'MB' in r['error'] and 'together' not in r['error'], 'per-file cap')
r = assign(attachments=[b64(P_SMALL)] * 3)
ok(not r['ok'] and 'together' in r['error'], 'total cap')
exchange.TASK_FILE_BYTES, exchange.TASK_FILES_BYTES = old
with exchange.db() as c:
    n_before = c.execute('SELECT COUNT(*) FROM tasks').fetchone()[0]
r = assign(title='with images', attachments=[b64(P_SMALL), 'data:image/png;base64,' + b64(P_BIG), b64(J)])
ok(r['ok'] and [a['type'] for a in r['task']['attachments']] == ['image/png', 'image/png', 'image/jpeg'],
   'three attachments stored (one as a data: URL)')
T6 = r['task']['id']
with exchange.db() as c:
    ok(c.execute('SELECT COUNT(*) FROM tasks').fetchone()[0] == n_before + 1, 'refused tasks left no rows')
ok(sorted(os.listdir(exchange._task_dir(T6))) == ['1.png', '2.png'] + (['2.preview.png'] if have_pil else []) + ['3.jpg'],
   'files (and the one preview over 1280 px) under the data dir, named by the server')
ok(r['task']['attachments'][0]['sha256'] == hashlib.sha256(P_SMALL).hexdigest(), 'sha256 recorded')

u = f'/task/{T6}/file/1'
r = client.get(u)
ok(r.status_code == 404, 'attachment without credentials: 404')
r = client.get(u, headers=cookie('bob'))
ok(r.status_code == 404, 'attachment for a third party\'s session: 404')
r = client.get(u, headers={'Authorization': 'Bearer ' + TOKENS['bob']})
ok(r.status_code == 404, 'attachment for a third party\'s token: 404')
r = client.get(u, headers={'Authorization': 'Bearer ' + KEYS['bob']})
ok(r.status_code == 404, 'attachment for a third party\'s approval key: 404')
r = client.get(u, headers=cookie('carol'))
ok(r.status_code == 200 and r.content == P_SMALL and r.headers['content-type'] == 'image/png'
   and r.headers['x-content-type-options'] == 'nosniff' and 'sandbox' in r.headers['content-security-policy'],
   'assignee session: the file, nosniff, sandboxed')
r = client.get(u, headers={'Authorization': 'Bearer ' + TOKENS['carol']})
ok(r.status_code == 200, 'assignee party token: the file')
r = client.get(u, headers={'Authorization': 'Bearer ' + KEYS['alice']})
ok(r.status_code == 200, 'assigner approval key: the file')
r = client.get(f'/task/{T6}/file/9', headers=cookie('carol'))
ok(r.status_code == 404, 'a missing file number: 404')
r = client.get(f'/task/{T6}/file/..%2F..%2Fx.db', headers=cookie('carol'))
ok(r.status_code == 404, 'a path in the file number: 404')
r = client.get(f'/task/{T6}', headers=cookie('carol'))
ok(f'src="/task/{T6}/file/1"' in r.text, 'the page shows the attachments through the authenticated URL')

# downscale (made at assign time; get_task only reads the stored preview)
res = call('carol', 'get_task', task_id=T6)
info = res[0]
imgs = res[1:]
if have_pil:
    real_open = PILImage.open
    def no_decode(*a, **k):
        raise AssertionError('get_task decoded an image')
    PILImage.open = no_decode
    try:
        again = call('carol', 'get_task', task_id=T6)
    finally:
        PILImage.open = real_open
    ok(isinstance(again, list) and [i.data for i in again[1:]] == [i.data for i in imgs], 'get_task decodes nothing: stored previews')
    ok(imgs[0].data == P_SMALL and imgs[2].data == J, 'images at most 1280 px are their own preview')
    sizes = [PILImage.open(io.BytesIO(i.data)).size for i in imgs]
    ok(len(imgs) == 3 and sizes[0] == (40, 30) and max(sizes[1]) <= exchange.TASK_PREVIEW and sizes[1][0] == 1280,
       f'get_task: images, the 2000 px one scaled to {sizes[1]}')
    ok('images_not_shown' not in info, 'no images_not_shown with Pillow')
else:
    print('SKIP downscale: Pillow is not installed here (pip install pillow to run them)')
    ok(len(imgs) == 2 and info.get('images_not_shown') and '2' in info['images_not_shown'],
       'without Pillow the big image is left out and said so')
ok(info['ok'] and info['task']['decide_url_for_your_human'].endswith(f'/task/{T6}'), 'get_task: decide_url_for_your_human')
r = call('bob', 'get_task', task_id=T6)
ok(isinstance(r, dict) and not r['ok'], 'get_task for a third party: refused')

# ---- assign-task CLI (stdin JSON, the same function)
r = exchange.cmd_assign_task('alice', 'carol', json.dumps({'kind': 'approve', 'title': 'from stdin', 'body': 'b',
                                                              'attachments': [b64(P_SMALL)]}))
ok(r['ok'] and r['url'].endswith(f'/task/{r["task_id"]}'), 'assign-task: made a task')
T7 = r['task_id']
ok(exchange.cmd_assign_task('alice', 'carol', '{"title": "x", "body": "y", "kind": "approve", "extra": 1}')['error']
   == 'unknown keys: extra', 'assign-task: unknown keys refused')
ok(not exchange.cmd_assign_task('alice', 'carol', 'not json')['ok'], 'assign-task: bad JSON refused')
ok(not exchange.cmd_assign_task('carol', 'alice', '{"title": "x", "body": "y", "kind": "approve"}')['ok'],
   'assign-task: no grant refused')

# ---- revoke
out = exchange.cmd_delegate('alice', 'carol', revoke=True)
ok(out.startswith('revoked') and 'delegation_revoked' in kinds(), 'revoke: on the ledger')
ok(not assign()['ok'], 'after revoke: assign_task refused')
r = page(T7, 'carol', 'decline')
ok(status(T7) == 'declined', 'after revoke: a task already given is still decidable')
try:
    exchange.cmd_delegate('alice', 'carol', revoke=True)
    ok(False, 'revoking twice refused')
except exchange.Refused:
    ok(True, 'revoking twice refused')
exchange.cmd_delegate('alice', 'carol')

# ---- callbacks
SECRET = 's' * 32
CONF = {'drafts': {'url': 'http://127.0.0.1:8099/hooks/task', 'secret': SECRET, 'owner': 'alice'}}
with exchange.db() as c:
    cbs = c.execute('SELECT * FROM task_callbacks ORDER BY id').fetchall()
ok([cb['task_id'] for cb in cbs] == [T1, TR], 'callbacks queued: only tasks with a source, once each')
with exchange.db() as c:
    c.execute("UPDATE task_callbacks SET state = 'no-config' WHERE task_id = ?", (TR,))   # the race test's: not part of this
SENT = []
def sender(results):
    it = iter(results)
    def send(url, secret, raw):
        SENT.append((url, raw, exchange.callback_sign(secret, raw)))
        return next(it)
    return send
now = cbs[0]['created']
counts = exchange.callbacks_run(now=now, send=sender([(True, 'HTTP 204')]), conf=CONF)
ok(counts['delivered'] == 1 and len(SENT) == 1, 'callback delivered')
url, raw, sig = SENT[0]
body = json.loads(raw)
ok(url == CONF['drafts']['url'] and set(body) == {'task_id', 'source', 'source_ref', 'status', 'note', 'decided_by', 'decided_at',
                                                    'from', 'to', 'kind', 'content_sha256'}
   and body['task_id'] == T1 and body['status'] == 'approved' and body['source_ref'] == '2026-12-11/post-7'
   and body['note'] == 'looks great' and body['decided_by'] == 'carol' and body['decided_at'].endswith('+00:00'),
   'callback body: task_id, source, source_ref, status, note, decided_by, decided_at')
ok(body['from'] == 'alice' and body['to'] == 'carol' and body['kind'] == 'approve' and body['content_sha256'] == T1_SHA,
   'callback body: from, to, kind and the content_sha256 given at assign time')
ok(sig == hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest(), 'X-PW-Signature = hex HMAC-SHA256 of the raw body')
ok(SECRET not in raw.decode(), 'the secret is not in the body')
ok(exchange.callbacks_run(now=now + 9999, send=sender([]), conf=CONF) == {'delivered': 0, 'retry': 0, 'gave-up': 0, 'no-config': 0, 'not-owner': 0},
   'delivered once: never sent again')
v = call('alice', 'task_status', task_id=T1)['task']
ok(v['callback']['state'] == 'delivered' and v['callback']['last_result'] == 'HTTP 204' and v['callback']['attempts'] == 1,
   'task_status shows the last attempt')
ok('callback' not in call('carol', 'task_status', task_id=T1)['task'], 'the assignee does not see the callback')

def task_with_source(src):
    tid = assign(source=src, source_ref='r1')['task']['id']
    page(tid, 'carol', 'decline')
    with exchange.db() as c:
        return tid, c.execute('SELECT created FROM task_callbacks WHERE task_id = ?', (tid,)).fetchone()['created']
T8, t0 = task_with_source('drafts')
SENT.clear()
counts = exchange.callbacks_run(now=t0, send=sender([(False, 'HTTP 500')]), conf=CONF)
ok(counts['retry'] == 1, 'a failed attempt is retried')
v = call('alice', 'task_status', task_id=T8)['task']['callback']
ok(v['state'] == 'pending' and v['attempts'] == 1 and v['last_result'] == 'HTTP 500' and v['next_attempt_at'], 'retry: next attempt shown')
ok(exchange.callbacks_run(now=t0 + 30, send=sender([]), conf=CONF)['retry'] == 0, 'not due yet: nothing sent')
counts = exchange.callbacks_run(now=t0 + 61, send=sender([(False, 'error: URLError')]), conf=CONF)
ok(counts['retry'] == 1, 'second attempt after the backoff')
with exchange.db() as c:
    nxt = c.execute('SELECT next_at FROM task_callbacks WHERE task_id = ?', (T8,)).fetchone()[0]
ok(nxt == t0 + 61 + 300, 'backoff grows (60 s, then 300 s)')
counts = exchange.callbacks_run(now=t0 + 24 * 3600, send=sender([]), conf=CONF)
v = call('alice', 'task_status', task_id=T8)['task']['callback']
ok(counts['gave-up'] == 1 and v['state'] == 'gave-up' and 'gave up after 24 h' in v['last_result'], 'gives up 24 h after the decision')
ok('task_callback_gave_up' in kinds(T8), 'gave-up on the ledger')
T9, t0 = task_with_source('drafts')
counts = exchange.callbacks_run(now=t0 + 24 * 3600 - 30, send=sender([(False, 'HTTP 502')]), conf=CONF)
ok(counts['gave-up'] == 1, 'a failure whose next attempt would land past 24 h gives up')
T10, t0 = task_with_source('unknownsrc')
SENT.clear()
counts = exchange.callbacks_run(now=t0, send=sender([]), conf=CONF)
v = call('alice', 'task_status', task_id=T10)['task']['callback']
ok(counts['no-config'] == 1 and not SENT and v['state'] == 'no-config' and 'task_callback_no_config' in kinds(T10),
   'unknown source: nothing sent, recorded')
T11, t0 = task_with_source('drafts')
counts = exchange.callbacks_run(now=t0, send=sender([]), conf={'drafts': dict(CONF['drafts'], owner='bob')})
v = call('alice', 'task_status', task_id=T11)['task']['callback']
ok(counts['not-owner'] == 1 and not SENT and v['state'] == 'not-owner' and 'task_callback_not_owner' in kinds(T11),
   'send time: a source now owned by another party: nothing sent, final not-owner, on the ledger')

for good in ('http://127.0.0.1/x', 'http://127.0.0.1:8099/hooks/task', 'https://example.com/api/task-hook',
             'https://example.com:443/a?b=c'):
    ok(exchange.callback_url_ok(good), f'callback URL allowed: {good}')
for bad in ('http://user:pw@127.0.0.1/x', 'http://127.0.0.1@evil.example/x', 'https://evil.example@example.com/x',  # pragma: allowlist secret
            'http://127.0.0.1.evil.example/x', 'http://localhost/x', 'https://127.0.0.1/x', 'http://example.com/x',
            'https://www.example.com/x', 'https://example.com.evil.example/x', 'https://example.com\\@evil.example/',
            'https://example.com', 'ftp://127.0.0.1/x', 'http://[::1]/x', 'http://127.0.0.1:99999/x',
            'https://example.com/a b', 'http://0x7f000001/x'):
    ok(not exchange.callback_url_ok(bad), f'callback URL refused: {bad}')
ok(exchange.callback_send('http://evil.example/x', SECRET, b'{}') == (False, 'error: url not allowed'), 'callback_send checks the URL itself')

cfile = os.environ['PWX_TASK_CALLBACKS']
with open(cfile, 'w', encoding='utf-8') as f:
    json.dump({'drafts': CONF['drafts'], 'Bad Name': CONF['drafts'], 'short': {'url': 'http://127.0.0.1/x', 'secret': 'x',
               'owner': 'alice'}, 'far': {'url': 'https://evil.example/x', 'secret': SECRET, 'owner': 'alice'},
               'ownerless': {'url': 'http://127.0.0.1/x', 'secret': SECRET}, 'blankowner': dict(CONF['drafts'], owner='')}, f)
if os.name == 'posix':
    os.chmod(cfile, 0o640)
err = io.StringIO()
with contextlib.redirect_stderr(err):
    conf = exchange.callbacks_conf()
ok(list(conf) == ['drafts'] and conf['drafts']['owner'] == 'alice', 'config: bad name, short secret, other hosts, no owner dropped')
ok("'ownerless'" in err.getvalue() and "'blankowner'" in err.getvalue() and SECRET not in err.getvalue(),
   'config: an entry without an owner is skipped on stderr, never printing a secret')
with open(cfile, 'w', encoding='utf-8') as f:
    json.dump({'drafts': CONF['drafts']}, f)
exchange.cmd_delegate('erin', 'carol')
r = assign(frm='erin', source='drafts', source_ref='x1')
ok(not r['ok'] and 'belongs to another party' in r['error'], 'assign_task: a source owned by another party is refused')
r = exchange.cmd_assign_task('erin', 'carol', json.dumps({'kind': 'approve', 'title': 't', 'body': 'b', 'source': 'drafts'}))
ok(not r['ok'] and 'belongs to another party' in r['error'], 'assign-task CLI: the same refusal')
ok(assign(frm='erin', source='erinhooks', source_ref='x1')['ok'], 'an unconfigured source is still allowed (no-config later)')
ok(assign(source='drafts', source_ref='x2')['ok'], 'the owner gives tasks with its source')
T12, t0 = task_with_source('drafts')
with open(cfile, 'w', encoding='utf-8') as f:
    f.write('{"drafts": ')
err = io.StringIO()
with contextlib.redirect_stderr(err):
    ok(exchange.callbacks_conf() is None, 'config with a JSON error: None (unusable), not {}')
    SENT.clear()
    res = exchange.callbacks_run(now=t0, send=sender([]))
    with exchange.db() as c:
        st12 = c.execute('SELECT state FROM task_callbacks WHERE task_id = ?', (T12,)).fetchone()[0]
    ok('error' in res and not SENT and st12 == 'pending', 'unreadable config: nothing sent, every callback left pending')
    r = assign(source='drafts', source_ref='x3')
    ok(not r['ok'] and 'can not be read' in r['error'], 'unreadable config: a task with a source is refused (fail closed)')
    ok(assign(title='no source')['ok'], 'unreadable config: a task without a source is still given')
ok(err.getvalue().count('unreadable') == 1 and 'nothing sent' in err.getvalue(), 'callbacks_run logs one stderr line')
with open(cfile, 'w', encoding='utf-8') as f:
    json.dump(['not', 'an', 'object'], f)
with contextlib.redirect_stderr(io.StringIO()):
    ok(exchange.callbacks_conf() is None, 'config that is not a JSON object: None')
with open(cfile, 'w', encoding='utf-8') as f:
    json.dump({'drafts': CONF['drafts']}, f)
if os.name == 'posix':
    os.chmod(cfile, 0o644)
    with contextlib.redirect_stderr(io.StringIO()):
        ok(exchange.callbacks_conf() is None, 'config readable by others: not used (None)')
else:
    print('SKIP config mode check: POSIX only')
os.remove(cfile)
ok(exchange.callbacks_conf() == {}, 'no config file: no callbacks configured')

# ---- desk log, discovery, ledger
r = client.get('/desk/ledger', headers=cookie('carol'))
ok('task_approved' in r.text and 'delegation_granted' in r.text, 'the desk log shows her task and grant rows')
r = client.get('/desk/ledger', headers=cookie('bob'))
ok('task_approved' not in r.text and 'delegation_granted' not in r.text, 'a third party\'s desk log shows none of them')
r = client.get('/desk/ledger', headers=cookie('carol'))
ok('task_callback_' not in r.text, 'the assignee\'s desk log shows no callback rows')
r = client.get('/desk/ledger', headers=cookie('alice'))
ok('task_callback_delivered' in r.text and 'task_callback_not_owner' in r.text, 'the assigner\'s desk log shows his callback rows')
cat = client.get('/.well-known/ai-catalog.json').json()
mcp_entry = next(e for e in cat['entries'] if e['type'] == 'application/mcp-server-card+json')
ok(set(mcp_entry['capabilities']) >= set(exchange.TASK_TOOLS), 'ai-catalog MCP entry lists the task tools')
card = client.get('/.well-known/agent-card.json').json()
ok(any(s['id'] == 'task-lane' for s in card['skills']), 'agent card: task-lane skill')
with exchange.db() as c:
    ok(exchange.ledger_verify(c)['ok'], 'ledger verifies')

print('ALL PASS' if not FAILS else f'{len(FAILS)} FAILED')
sys.exit(1 if FAILS else 0)
