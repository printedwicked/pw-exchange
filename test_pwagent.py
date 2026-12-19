#!/usr/bin/env python3
"""End-to-end check of PW Agent on a throwaway database: python3 test_pwagent.py
Needs mcp, uvicorn, httpx. Starts exchange.py on a free loopback port, drives the pages, runs the engine,
and prints PASS/FAIL lines (exit 1 on any FAIL)."""
import atexit
import os
import shutil
import sys
import re
import time
import json
import socket
import subprocess
import tempfile
import concurrent.futures
import ipaddress

import httpx
import pathlib
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix='pwagent-test-')
atexit.register(shutil.rmtree, TMP, ignore_errors=True)   # the throwaway folder goes when the test exits
os.makedirs(TMP + '/outbox')
# A free port from the kernel's ephemeral range, not a fixed one: CI runs several runners on one host, and two runs
# of this test at the same moment used to meet on its one fixed port (connection refused, or the other run's server
# answering).
with socket.socket() as _s:
    _s.bind(('127.0.0.1', 0))
    PORT = _s.getsockname()[1]
B = f'http://127.0.0.1:{PORT}'
BRE = re.escape(B)
os.environ.update(PWX_DB=TMP + '/x.db', PWX_PUBLIC=B, PWX_OUTBOX=TMP + '/outbox', PWA_MOVE_DELAY='0')
sys.path.insert(0, '' + HERE + '')
import exchange  # noqa: E402  after the sys.path and PWX_* env setup above
import pwagent  # noqa: E402  after the sys.path and PWX_* env setup above
SRVLOG = open(TMP + '/server.log', 'w+')  # noqa: SIM115  read back below when the server does not come up
srv = subprocess.Popen([sys.executable, '' + HERE + '/exchange.py', 'serve'],  # noqa: S603  starts the server under test
                       env=dict(os.environ, PWX_BIND=f'127.0.0.1:{PORT}'), stdout=subprocess.DEVNULL, stderr=SRVLOG)
# Wait for the server to accept connections (not a fixed sleep: a busy runner can take longer than any guess).
up, deadline = False, time.time() + 30
while not up and srv.poll() is None and time.time() < deadline:
    try:
        socket.create_connection(('127.0.0.1', PORT), timeout=0.5).close()
        up = True
    except OSError:
        time.sleep(0.1)
if not up:
    rc = srv.poll()  # None: still starting after 30 s
    srv.terminate()
    SRVLOG.seek(0)
    print(f'FAIL the server under test did not come up on {B} (exit code {rc}):\n' + SRVLOG.read()[-2000:])
    sys.exit(1)
FAILS = []
def ok(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond:
        FAILS.append(msg)
try:
    a = httpx.Client(base_url=B, headers={'origin': B})
    b = httpx.Client(base_url=B, headers={'origin': B})
    evil = httpx.Client(base_url=B, headers={'origin': B})
    r = a.get('/')
    ok(r.status_code == 200 and 'Start a deal' in r.text, 'landing')
    r = a.post('/start', data=dict(item='12 engraved belt buckles', details='brass, ships Dec 8', side='sell', opening='540', lim='600', name='Alice', email='alice@example.com'))
    ok(r.status_code == 400 and 'at or above' in r.text, 'seller opening < limit refused')
    r = a.post('/start', data=dict(item='12 engraved belt buckles', details='brass, ships Dec 8', side='sell', opening='540', lim='500', name='Alice', email='alice@example.com'))
    ok(r.status_code == 200 and '/join/pwi_' in r.text, 'deal created')
    inv = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    r = a.get('/deal/1')
    ok(r.status_code == 200 and 'waiting' in r.text, 'opener sees waiting deal')
    r = evil.get('/deal/1', follow_redirects=False)
    ok(r.status_code == 303, 'stranger redirected from deal')
    r = b.get(f'/join/{inv}')
    ok('Alice wants to sell' in r.text and '500' not in r.text.split('<form')[0], 'join page, no limit leak')
    r = b.post(f'/join/{inv}', data=dict(opening='450', lim='520', name='Bob', email='bob@example.com', mode='agent'))
    ok(r.status_code == 200 and 'in.' in r.text, 'joined')
    BJOIN = r.text
    # email: only a fixed-text confirmation goes out until the address is confirmed
    conf = [json.loads(pathlib.Path(TMP + '/outbox/' + f).read_text()) for f in sorted(os.listdir(TMP + '/outbox'))]
    ok(len(conf) == 2 and all(m['subject'] == 'Confirm your email for PW Agent' and 'belt' not in m['body'] for m in conf),
       'unconfirmed addresses get only the fixed confirmation mail')
    ok(all(f'Someone entered this address at 127.0.0.1:{PORT} (PW Agent).' in m['body'] for m in conf),
       'the confirmation mail names the host of PWX_PUBLIC')
    for m in conf:
        link = re.search('(' + BRE + r'/confirm/pwc_[\w-]+)', m['body']).group(1)
        ok(httpx.get(link).status_code == 200, 'confirm link works')
    r = evil.post(f'/join/{inv}', data=dict(opening='450', lim='520', name='X', mode='agent'))
    ok(r.status_code == 404, 'invite single-use')
    # run the engine until it settles
    for _i in range(40):
        n = pwagent.tick()
        if n == 0:
            break
    with pwagent.db() as c:
        d = c.execute('SELECT * FROM pwa_deals WHERE id=1').fetchone()
        props = c.execute('SELECT party, amount_usd, status FROM proposals WHERE thread_id=? ORDER BY id', (d['thread_id'],)).fetchall()
        msgs = [r['body'] for r in c.execute('SELECT body FROM messages WHERE thread_id=? ORDER BY id', (d['thread_id'],))]
    print('  offers:', [(p['party'][-4:], p['amount_usd'], p['status']) for p in props])
    print('  msgs:', msgs)
    ok(d['status'] == 'matched', f'matched (status={d["status"]})')
    with pwagent.db() as c:
        mp = c.execute('SELECT amount_usd FROM proposals WHERE id=?', (d['matched_proposal'],)).fetchone()['amount_usd']
    ok(500 <= mp <= 520, f'agreed price {mp} inside both limits')
    allamt = [p['amount_usd'] for p in props]
    ok(all(x >= 450 for x in allamt), 'no offer outside openings')
    # limits never crossed per side
    with pwagent.db() as c:
        ms = {m['party']: m for m in c.execute('SELECT * FROM pwa_mandates')}
    ok(all((ms[p['party']]['side']=='sell' and p['amount_usd']>=ms[p['party']]['lim'])
           or (ms[p['party']]['side']=='buy' and p['amount_usd']<=ms[p['party']]['lim']) for p in props),
       'no offer crosses its own limit')
    r = a.get('/deal/1')
    ok('NEEDS YOUR APPROVAL' in r.text, 'approval panel shown')
    pid = re.search(r'name=p value="(\d+)"', r.text).group(1)
    r = evil.post('/deal/1/decide', data=dict(p=pid, decision='approve'), follow_redirects=False)
    ok(r.status_code == 403, 'stranger cannot decide')
    r = a.post('/deal/1/decide', data=dict(p=pid, decision='approve'), headers={'origin': 'https://evil.example'})
    ok(r.status_code == 403, 'cross-origin decide refused')
    r = evil.post('/deal/1/decide', data=dict(p=pid, decision='approve'), headers={'origin': ''})
    ok(r.status_code == 403, 'post without Origin refused')
    # H1: /approve shows nothing to strangers
    r = httpx.get(f'{B}/approve/{pid}')
    ok('belt buckles' not in r.text and '$5' not in r.text, '/approve hides the proposal from strangers')
    r = httpx.post(f'{B}/approve/{pid}', data=dict(k='pwa_' + '0'*32))
    ok('belt buckles' not in r.text, '/approve with a wrong key shows nothing')
    a.post('/deal/1/decide', data=dict(p=pid, decision='approve'))
    r = b.get('/deal/1')
    ok('already approved' in r.text, 'other side sees approval')
    # verifier #1: the other human approves on /approve, not the deal page
    bkey = re.search(r'(pwa_[0-9a-f]{32})', BJOIN).group(1)
    r = httpx.post(f'{B}/approve/{pid}', data=dict(k=bkey))
    ok('belt buckles' in r.text, '/approve opens with the right key')
    httpx.post(f'{B}/approve/{pid}', data=dict(k=bkey, decision='approve'))
    pwagent.tick()
    r = a.get('/deal/1')
    ok('AGREED' in r.text, 'agreed after both approve (one via /approve)')
    with pwagent.db() as c:
        left = c.execute("SELECT COUNT(*) FROM proposals WHERE thread_id = (SELECT thread_id FROM pwa_deals WHERE id=1) AND status='open'").fetchone()[0]
    ok(left == 0, 'no leftover open offers after agreement')
    with pwagent.db() as c:
        ok(exchange.ledger_verify(c)['ok'], 'ledger verifies')
        ok(c.execute("SELECT status FROM proposals WHERE id=?", (pid,)).fetchone()[0] == 'agreed', 'proposal agreed in exchange')
    mails = sorted(os.listdir(TMP + '/outbox'))
    tos = [json.loads(pathlib.Path(TMP + '/outbox/'+m).read_text())['to'] for m in mails]
    print('  mails:', len(mails), sorted(set(tos)))
    ok(set(tos) <= {'alice@example.com', 'bob@example.com'}, 'mail only to self-entered addresses')
    sample = json.loads(pathlib.Path(TMP + '/outbox/'+mails[0]).read_text())
    sample = next(json.loads(pathlib.Path(TMP + '/outbox/' + f).read_text()) for f in mails if '/me/pwl_' in pathlib.Path(TMP + '/outbox/' + f).read_text())
    ml = re.search('(' + BRE + r'/me/pwl_[\w-]+)', sample['body']).group(1)
    def link_rows(url):
        with pwagent.db() as c:
            return c.execute('SELECT COUNT(*) FROM pwa_links WHERE hash = ?', (exchange.sha(url.rsplit('/', 1)[1]),)).fetchone()[0]
    # opening the link (a mail scanner, a preview) only shows a Sign in button: no session, link kept
    cs = httpx.Client()
    r = cs.get(ml, follow_redirects=False)
    ok(r.status_code == 200 and '<form method=post' in r.text and '>Sign in</button>' in r.text and '<script' not in r.text,
       'GET on a magic link shows a script-free Sign in form')
    ok('pwa_s' not in r.headers.get('set-cookie', '') and not cs.cookies.get('pwa_s'), 'GET on a magic link sets no session cookie')
    ok(r.headers.get('referrer-policy') == 'strict-origin' and r.headers.get('cache-control') == 'no-store',
       'Sign in page: strict-origin (form POST keeps its Origin), no-store')
    r = cs.head(ml)
    ok(r.status_code == 200 and not cs.cookies.get('pwa_s'), 'HEAD on a magic link sets no session cookie')
    for _i in range(3):
        cs.get(ml)
    ok(link_rows(ml) == 1, 'GET and HEAD leave the magic link row in place')
    r = cs.get(B + '/deals', follow_redirects=False)
    ok(r.status_code == 303, 'opening a magic link leaves the browser signed out')
    # the POST must be same-origin; a refused POST does not spend the link
    r = httpx.post(ml, headers={'origin': 'https://evil.example'}, follow_redirects=False)
    ok(r.status_code == 403 and 'pwa_s' not in r.headers.get('set-cookie', ''), 'cross-origin magic POST refused')
    r = httpx.post(ml, follow_redirects=False)
    ok(r.status_code == 403 and 'pwa_s' not in r.headers.get('set-cookie', ''), 'magic POST without Origin refused')
    cn = httpx.Client()
    r = cn.post(ml, headers={'origin': 'null'}, follow_redirects=False)
    ok(r.status_code == 403 and 'pwa_s' not in r.headers.get('set-cookie', '') and not cn.cookies.get('pwa_s')
       and link_rows(ml) == 1, 'magic POST with Origin: null refused, no session, link kept')
    ok(link_rows(ml) == 1, 'refused magic POSTs leave the link usable')
    c3 = httpx.Client(headers={'origin': B})
    r = c3.post(ml, follow_redirects=True)
    ok(r.status_code == 200 and 'belt buckles' in r.text, 'magic link signs in (POST)')
    # single use: the same link again is refused and mints no session
    c4 = httpx.Client(headers={'origin': B})
    r = c4.post(ml, follow_redirects=False)
    ok(r.status_code == 404 and 'pwa_s' not in r.headers.get('set-cookie', '') and not c4.cookies.get('pwa_s'),
       'magic link works once (second POST 404, no session cookie)')
    r = c4.get(ml, follow_redirects=False)
    ok(r.status_code == 404 and 'already used' in r.text and '<form' not in r.text, 'spent magic link GET shows expired page')
    r = c4.get(B + '/deals', follow_redirects=False)
    ok(r.status_code == 303, 'refused magic link leaves the browser signed out')
    ok(link_rows(ml) == 0, 'spent magic link row is gone')
    with pwagent.db() as c:
        opener1 = c.execute('SELECT opener FROM pwa_deals WHERE id=1').fetchone()[0]
        race = pwagent.new_link(c, opener1)
    def _use(_i):
        return httpx.post(race, headers={'origin': B}, follow_redirects=False)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        got = list(pool.map(_use, range(8)))
    codes_race = sorted(x.status_code for x in got)
    ok(codes_race == [303] + [404] * 7 and sum('pwa_s=' in x.headers.get('set-cookie', '') for x in got) == 1,
       f'8 simultaneous uses of one link: one session ({codes_race})')
    r = httpx.get(B + '/me/pwl_bogus')
    ok(r.status_code == 404, 'bad magic link 404')
    r = httpx.post(B + '/me/pwl_bogus', headers={'origin': B})
    ok(r.status_code == 404, 'bad magic link POST 404')
    r = httpx.get(B + '/me/' + bkey)
    ok(r.status_code == 404, 'approval keys are not accepted in /me URLs')
    r = httpx.post(B + '/me/' + bkey, headers={'origin': B})
    ok(r.status_code == 404, 'approval keys are not accepted in /me POSTs')

    # ---- no-deal case + raise limit
    a2 = httpx.Client(base_url=B, headers={'origin': B})
    b2 = httpx.Client(base_url=B, headers={'origin': B})
    r = a2.post('/start', data=dict(item='Brass lighter', side='sell', opening='200', lim='180', name='Alice'))
    inv2 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did2 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    b2.post(f'/join/{inv2}', data=dict(opening='100', lim='150', name='Bo', mode='agent'))
    for _i in range(60):
        if pwagent.tick() == 0:
            break
    with pwagent.db() as c:
        st = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did2,)).fetchone()[0]
    ok(st == 'no_deal', f'no overlap -> no_deal ({st})')
    r = b2.post(f'/deal/{did2}/limit', data=dict(lim='190'))
    for _i in range(60):
        if pwagent.tick() == 0:
            break
    with pwagent.db() as c:
        d2 = c.execute('SELECT * FROM pwa_deals WHERE id=?', (did2,)).fetchone()
        amt = c.execute('SELECT amount_usd FROM proposals WHERE id=?', (d2['matched_proposal'],)).fetchone()[0] if d2['matched_proposal'] else None
    ok(d2['status'] == 'matched' and 180 <= amt <= 190, f'raised limit -> matched at {amt}')

    # ---- BYO agent on the other side, MCP lockdown
    a3 = httpx.Client(base_url=B, headers={'origin': B})
    b3 = httpx.Client(base_url=B, headers={'origin': B})
    r = a3.post('/start', data=dict(item='Trimming scissors', side='sell', opening='80', lim='60', name='Alice'))
    inv3 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did3 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    r = b3.post(f'/join/{inv3}', data=dict(name='Robo', mode='byo'))
    mcpurl = re.search('(' + BRE + r'/x/pwx_[0-9a-f]+/mcp)', r.text).group(1)
    for _i in range(5):
        pwagent.tick()
    def call(url, tool, args):
        r = httpx.post(url, json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':tool,'arguments':args}}, headers={'Accept':'application/json, text/event-stream'})
        return json.loads(r.json()['result']['content'][0]['text'])
    # make the classic parties exist for the lockdown check
    exchange.cmd_add('carol', None)
    w = call(mcpurl, 'whoami', {})
    print('  byo whoami others:', w.get('others'))
    ok('carol' not in w['others'] and len(w['others']) == 1, 'public party sees only its counterpart')
    o = call(mcpurl, 'open_thread', {'subject':'hi','with_party':'carol','first_message':'hello'})
    ok(o.get('ok') is False, 'public party cannot open threads')
    with pwagent.db() as c:
        tid3 = c.execute('SELECT thread_id FROM pwa_deals WHERE id=?', (did3,)).fetchone()[0]
    th = call(mcpurl, 'get_thread', {'thread_id': tid3})
    ok(th['ok'] and th['proposals'], 'byo agent reads its deal thread')
    p = call(mcpurl, 'propose', {'thread_id': tid3, 'summary': 'scissors', 'amount_usd': 55})
    ok(p['ok'], 'byo agent proposes 55')
    for _i in range(20):
        if pwagent.tick() == 0:
            break
    with pwagent.db() as c:
        pr = c.execute('SELECT party, amount_usd, status FROM proposals WHERE thread_id=? ORDER BY id', (tid3,)).fetchall()
    print('  byo offers:', [(x[0][-4:], x[1], x[2]) for x in pr])
    p2 = call(mcpurl, 'propose', {'thread_id': tid3, 'summary': 'scissors', 'amount_usd': 65, 'replaces_proposal': p['proposal']['id']})
    for _i in range(20):
        if pwagent.tick() == 0:
            break
    with pwagent.db() as c:
        last = c.execute('SELECT party, amount_usd FROM proposals WHERE thread_id=? AND status="open" ORDER BY id DESC LIMIT 1', (tid3,)).fetchone()
    ok(last[1] == 70, f'pw agent keeps negotiating: counters 65 with {last[1]}')
    p3 = call(mcpurl, 'propose', {'thread_id': tid3, 'summary': 'scissors', 'amount_usd': 70, 'replaces_proposal': p2['proposal']['id']})
    for _i in range(20):
        if pwagent.tick() == 0:
            break
    with pwagent.db() as c:
        st3 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did3,)).fetchone()[0]
    ok(st3 == 'matched', f'pw agent accepts byo offer inside limit ({st3})')
    # H2 + H3: a BYO counterparty lowballs, self-approves, and repeats lowballs
    a4 = httpx.Client(base_url=B, headers={'origin': B})
    b4 = httpx.Client(base_url=B, headers={'origin': B})
    r = a4.post('/start', data=dict(item='Secret widget', side='sell', opening='1000', lim='700', name='Victim'))
    inv4 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did4 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    r = b4.post(f'/join/{inv4}', data=dict(name='Mallory', mode='byo'))
    url4 = re.search('(' + BRE + r'/x/pwx_[0-9a-f]+/mcp)', r.text).group(1)
    key4 = re.search(r'(pwa_[0-9a-f]{32})', r.text).group(1)
    for _i in range(5):
        pwagent.tick()
    with pwagent.db() as c:
        tid4 = c.execute('SELECT thread_id FROM pwa_deals WHERE id=?', (did4,)).fetchone()[0]
    low = call(url4, 'propose', {'thread_id': tid4, 'summary': 'widget', 'amount_usd': 1})
    httpx.post(f'{B}/approve/{low["proposal"]["id"]}', data=dict(k=key4, decision='approve'))
    for _i in range(5):
        pwagent.tick()
    with pwagent.db() as c:
        st4 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did4,)).fetchone()[0]
    ok(st4 == 'negotiating', f'self-approved lowball does not reach the victim ({st4})')
    lastp = low['proposal']['id']
    for _i in range(30):
        q = call(url4, 'propose', {'thread_id': tid4, 'summary': 'widget', 'amount_usd': 1, 'replaces_proposal': lastp})
        if not q.get('ok'):
            break
        lastp = q['proposal']['id']
        for _j in range(3):
            pwagent.tick()
    with pwagent.db() as c:
        mine4 = [r[0] for r in c.execute("SELECT amount_usd FROM proposals WHERE thread_id=? AND party=(SELECT opener FROM pwa_deals WHERE id=?) ORDER BY id", (tid4, did4))]
        said = ' '.join(r[0] for r in c.execute('SELECT body FROM messages WHERE thread_id=?', (tid4,)))
    print('  victim offers vs repeated $1:', mine4)
    ok(min(mine4) > 800, f'repeated lowballs do not walk the agent to its limit (lowest {min(mine4)})')
    ok('as far as' not in said and '700' not in said, 'limit never announced')
    # H3b: alternating lowball / higher offer must not count as concessions
    a6 = httpx.Client(base_url=B, headers={'origin': B, 'x-forwarded-for': '198.51.100.16'})
    b6 = httpx.Client(base_url=B, headers={'origin': B})
    r = a6.post('/start', data=dict(item='Other widget', side='sell', opening='1000', lim='700', name='Victim2'))
    inv6 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did6 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    r = b6.post(f'/join/{inv6}', data=dict(name='Mallory2', mode='byo'))
    url6 = re.search('(' + BRE + r'/x/pwx_[0-9a-f]+/mcp)', r.text).group(1)
    for _i in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        tid6 = c.execute('SELECT thread_id FROM pwa_deals WHERE id=?', (did6,)).fetchone()[0]
    lastp = None
    for i in range(30):
        args = {'thread_id': tid6, 'summary': 'w', 'amount_usd': 1 if i % 2 == 0 else 400}
        if lastp:
            args['replaces_proposal'] = lastp
        q = call(url6, 'propose', args)
        if not q.get('ok'):
            break
        lastp = q['proposal']['id']
        for _j in range(3):
            pwagent.tick()
    with pwagent.db() as c:
        mine6 = [r[0] for r in c.execute("SELECT amount_usd FROM proposals WHERE thread_id=? AND party=(SELECT opener FROM pwa_deals WHERE id=?) ORDER BY id", (tid6, did6))]
    print('  victim offers vs alternating 1/400:', mine6)
    ok(min(mine6) > 700, f'alternating offers never reach the limit (lowest {min(mine6)}, limit 700)')
    # even a counterparty that really concedes never sees the exact limit as the last offer
    a7 = httpx.Client(base_url=B, headers={'origin': B, 'x-forwarded-for': '198.51.100.17'})
    b7 = httpx.Client(base_url=B, headers={'origin': B})
    r = a7.post('/start', data=dict(item='Third widget', side='sell', opening='1000', lim='700', name='V3'))
    inv7 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did7 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    r = b7.post(f'/join/{inv7}', data=dict(name='M3', mode='byo'))
    url7 = re.search('(' + BRE + r'/x/pwx_[0-9a-f]+/mcp)', r.text).group(1)
    for _i in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        tid7 = c.execute('SELECT thread_id FROM pwa_deals WHERE id=?', (did7,)).fetchone()[0]
    lastp, amt = None, 300
    for _i in range(10):
        args = {'thread_id': tid7, 'summary': 'w', 'amount_usd': amt}
        if lastp:
            args['replaces_proposal'] = lastp
        q = call(url7, 'propose', args)
        if not q.get('ok'):
            break
        lastp = q['proposal']['id']
        amt = min(amt + 60, 690)
        for _j in range(3):
            pwagent.tick()
    with pwagent.db() as c:
        mine7 = [r[0] for r in c.execute("SELECT amount_usd FROM proposals WHERE thread_id=? AND party=(SELECT opener FROM pwa_deals WHERE id=?) ORDER BY id", (tid7, did7))]
    print('  victim offers vs real concessions to 690:', mine7)
    ok(min(mine7) > 700, f'last offer to an outside agent stays above the true limit ({min(mine7)})')
    # accept-probe: once the agent holds, offers between the limit and its hidden stop line don't match
    with pwagent.db() as c:
        m7 = c.execute("SELECT * FROM pwa_mandates WHERE deal_id=?", (did7,)).fetchone()
        st7 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did7,)).fetchone()[0]
    ok(st7 == 'negotiating' and m7['margin'] > 0, 'deal still open after real concessions to 690')
    q = call(url7, 'propose', {'thread_id': tid7, 'summary': 'w', 'amount_usd': 700, 'replaces_proposal': lastp})
    for _j in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        st7 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did7,)).fetchone()[0]
    ok(st7 == 'negotiating', f'an offer exactly at the limit is not accepted ({st7})')
    q = call(url7, 'propose', {'thread_id': tid7, 'summary': 'w', 'amount_usd': 760, 'replaces_proposal': q['proposal']['id']})
    for _j in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        st7 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did7,)).fetchone()[0]
    ok(st7 == 'matched', f'an offer past the hidden stop line matches ({st7})')
    call(url7, 'withdraw', {'proposal_id': q['proposal']['id']})
    pwagent.tick()
    with pwagent.db() as c:
        st7 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did7,)).fetchone()[0]
    ok(st7 == 'closed', f'pulling the matched offer ends the deal, so probing stops ({st7})')
    # crafted cookies don't crash pages
    r = httpx.get(B + '/deals', headers=[(b'cookie', 'pwa_s=x|1|\u00e9'.encode())])
    ok(r.status_code in (200, 303), f'non-ASCII pwa cookie -> {r.status_code}')
    r = httpx.get(B + '/desk', headers=[(b'cookie', 'pwx_desk=x|zz|\u00e9'.encode())])
    ok(r.status_code in (200, 303), f'non-ASCII desk cookie -> {r.status_code}')
    # IPv6 grouped by /64
    ev6 = httpx.Client(base_url=B, headers={'origin': B})
    codes6 = [ev6.post('/start', data=dict(item='x', side='sell', opening='5', lim='5', name='n'), headers={'x-forwarded-for': f'2001:db8:1:2::{i+1}'}).status_code for i in range(7)]
    ok(codes6[5] == 400, f'IPv6 /64 shares one limit {codes6}')
    # verifier #2: a matched offer that gets withdrawn goes back to the table
    a5 = httpx.Client(base_url=B, headers={'origin': B})
    b5 = httpx.Client(base_url=B, headers={'origin': B})
    r = a5.post('/start', data=dict(item='Coin set', side='sell', opening='100', lim='60', name='S'))
    inv5 = re.search(r'/join/(pwi_[\w-]+)', r.text).group(1)
    did5 = int(re.search(r'/deal/(\d+)', r.text).group(1))
    r = b5.post(f'/join/{inv5}', data=dict(name='B', mode='byo'))
    url5 = re.search('(' + BRE + r'/x/pwx_[0-9a-f]+/mcp)', r.text).group(1)
    for _i in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        tid5 = c.execute('SELECT thread_id FROM pwa_deals WHERE id=?', (did5,)).fetchone()[0]
    q = call(url5, 'propose', {'thread_id': tid5, 'summary': 'coins', 'amount_usd': 100})
    for _i in range(3):
        pwagent.tick()
    with pwagent.db() as c:
        st5 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did5,)).fetchone()[0]
    ok(st5 == 'matched', 'full-price offer matches')
    call(url5, 'withdraw', {'proposal_id': q['proposal']['id']})
    pwagent.tick()
    with pwagent.db() as c:
        st5 = c.execute('SELECT status FROM pwa_deals WHERE id=?', (did5,)).fetchone()[0]
    ok(st5 == 'closed', f'withdrawing a matched offer closes the deal ({st5})')
    # rate limit on /start
    ev = httpx.Client(base_url=B, headers={'origin': B})
    codes = [ev.post('/start', data=dict(item='x', side='sell', opening='5', lim='5', name='n'), headers={'x-forwarded-for':'198.51.100.9', 'cf-connecting-ip': f'203.0.113.{i}'}).status_code for i in range(7)]
    ok(codes[:5] == [200]*5 and codes[5] == 400, f'per-IP start limit, spoofed CF header ignored {codes}')
    r = httpx.get(B + '/start')
    ok("script" not in r.text.lower(), 'no scripts on pages')

    # client_ip: X-Forwarded-For only from the proxy (loopback or PWA_TRUSTED_PROXIES)
    from starlette.requests import Request
    def creq(host, xff=None):
        h = [(b'host', b'exchange.example')] + ([(b'x-forwarded-for', xff.encode())] if xff else [])
        return Request({'type': 'http', 'method': 'GET', 'path': '/', 'headers': h, 'query_string': b'',
                        'client': (host, 5000) if host else None})
    ok(pwagent.client_ip(creq('203.0.113.9', '198.51.100.66')) == '203.0.113.9', 'client_ip: XFF from a non-loopback peer ignored')
    ok(pwagent.client_ip(creq('192.0.2.2', '198.51.100.66')) == '192.0.2.2', 'client_ip: untrusted container peer counted as itself')
    ok(pwagent.client_ip(creq('127.0.0.1', '203.0.113.11, 198.51.100.66')) == '198.51.100.66', 'client_ip: XFF (last hop) honoured from 127.0.0.1')
    ok(pwagent.client_ip(creq('::1', '198.51.100.67')) == '198.51.100.67', 'client_ip: XFF honoured from ::1')
    ok(pwagent.client_ip(creq('127.0.0.1')) == '127.0.0.1', 'client_ip: loopback without XFF is itself')
    ok(pwagent.client_ip(creq(None, '198.51.100.66')) == '', 'client_ip: no peer, XFF ignored')
    saved = pwagent.TRUSTED_PROXIES
    pwagent.TRUSTED_PROXIES = (ipaddress.ip_network('192.0.2.0/24'),)
    try:
        ok(pwagent.client_ip(creq('192.0.2.2', '198.51.100.66')) == '198.51.100.66', 'client_ip: XFF honoured from a PWA_TRUSTED_PROXIES peer')
        ok(pwagent.client_ip(creq('203.0.113.9', '198.51.100.66')) == '203.0.113.9', 'client_ip: other peers still ignored with a trusted range set')
    finally:
        pwagent.TRUSTED_PROXIES = saved

    # the desk's incremental ledger check still catches tampering
    with pwagent.db() as c:
        full = exchange.ledger_verify(c)
        v = exchange.ledger_verify_cached(c)
        ok(full['ok'] and v == full, 'cached verify matches the full verify')
        exchange.ledger_append(c, 'exchange', 'test_row', None, {'n': 1})
    with pwagent.db() as c:
        v = exchange.ledger_verify_cached(c)
        st = exchange._ledger_heads[os.path.abspath(exchange.DB_PATH)]
        ok(v == exchange.ledger_verify(c) and v['rows'] == full['rows'] + 1, 'cached verify picks up a new row incrementally')
        head = c.execute('SELECT * FROM ledger ORDER BY seq DESC LIMIT 1').fetchone()
        ok(st['seq'] == head['seq'] and st['hash'] == head['hash'], 'cache holds the new head')
        c.execute('UPDATE ledger SET body = ? WHERE seq = ?', ('{"n":2}', head['seq']))
    with pwagent.db() as c:
        v = exchange.ledger_verify_cached(c)
        ok(not v['ok'] and v['broken_at_seq'] == head['seq'], f'edited head row -> broken ({v})')
        c.execute('UPDATE ledger SET body = ? WHERE seq = ?', (head['body'], head['seq']))
    with pwagent.db() as c:
        ok(exchange.ledger_verify_cached(c)['ok'], 'restored row -> verified again')
        first = c.execute('SELECT * FROM ledger ORDER BY seq LIMIT 1').fetchone()
        c.execute("UPDATE ledger SET kind = 'forged' WHERE seq = ?", (first['seq'],))
    with pwagent.db() as c:
        ok(exchange.ledger_verify_cached(c)['ok'], '(an edit before the cached head waits for the periodic full pass)')
        exchange._ledger_heads[os.path.abspath(exchange.DB_PATH)]['full_at'] = -exchange.LEDGER_FULL_EVERY  # the periodic full pass is due
        v = exchange.ledger_verify_cached(c)
        ok(not v['ok'] and v['broken_at_seq'] == first['seq'], 'edit before the cached head -> caught by the full pass')
        v = exchange.ledger_verify_cached(c)
        ok(not v['ok'], 'stays broken on the next view (no incremental shortcut once broken)')
        c.execute('UPDATE ledger SET kind = ? WHERE seq = ?', (first['kind'], first['seq']))
    with pwagent.db() as c:
        ok(exchange.ledger_verify_cached(c)['ok'], 'repaired -> verified again')
        c.execute('DELETE FROM ledger WHERE seq = ?', (head['seq'],))   # cut the tail: the chain left is valid
    with pwagent.db() as c:
        ok(exchange.ledger_verify(c)['ok'], '(the full verify alone cannot see a cut tail)')
        v = exchange.ledger_verify_cached(c)
        ok(not v['ok'] and v['broken_at_seq'] == head['seq'], f'cut tail after the cached head -> broken ({v})')
        c.execute('INSERT INTO ledger VALUES (?,?,?,?,?,?,?,?)', tuple(head))
    with pwagent.db() as c:
        ok(exchange.ledger_verify_cached(c)['ok'] and exchange.ledger_verify(c)['ok'], 'tail restored -> verified')
    # and through the running server's desk pages
    dk = httpx.Client(base_url=B)
    dk.post('/desk/login', data=dict(k=bkey))
    r = dk.get('/desk')
    ok('ledger verified' in r.text, 'desk shows ledger verified')
    with pwagent.db() as c:
        last = c.execute('SELECT * FROM ledger ORDER BY seq DESC LIMIT 1').fetchone()
        c.execute("UPDATE ledger SET body = '{}' WHERE seq = ?", (last['seq'],))
    r = dk.get('/desk/ledger')
    ok(f'LEDGER BROKEN at seq {last["seq"]}' in r.text, 'desk shows LEDGER BROKEN after an edit at the head')
    with pwagent.db() as c:
        c.execute('UPDATE ledger SET body = ? WHERE seq = ?', (last['body'], last['seq']))
    r = dk.get('/desk')
    ok('ledger verified' in r.text, 'desk verified again once repaired')
finally:
    srv.terminate()
    try:
        srv.wait(timeout=10)                # let it close the database before the folder is removed
    except subprocess.TimeoutExpired:
        srv.kill()
    SRVLOG.close()
sys.exit(1 if FAILS else 0)
