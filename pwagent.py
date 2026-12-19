#!/usr/bin/env python3
"""
PW Agent — the easy front door to PW Exchange, for anyone.

  person --browser--> exchange.example.com/            "Start a deal"
          /start      what it is, buy or sell, opening price, LIMIT  -> private link + invite link
          /join/<t>   the other person sets their own opening + limit (or brings their own AI agent)
          /deal/<id>  watch both PW Agents trade offers; Approve / Decline when they meet
          /me/<t>     magic sign-in link (emailed; opening it shows a Sign in button, pressing it
                      spends the link: works once, 7 days)

Both sides' PW Agents are this file's engine (`pwagent.py run`, systemd pw-exchange-agent). They
negotiate on the same Exchange threads, proposals and hash-chained ledger as any MCP agent.

Why the engine is plain code, not a model
  * The limit is a hard rule, not a request: no offer can cross it, and no model ever sees it.
  * Every move is a normal Exchange proposal (amount_usd) plus a short templated message.
  * Agents still can't agree to anything: a deal is agreed only when BOTH humans approve.

Abuse limits
  * No outbound invites: the opener shares the invite link themselves. Mail only goes to an
    address a person typed in for themselves, at most MAIL_PER_ADDR_HOUR an hour.
  * New deals: STARTS_PER_IP_HOUR per IP, STARTS_PER_DAY overall. Invites expire after 7 days
    and work once; idle deals close after 14 days.
  * Public people are private to their own deals on the MCP side (see exchange.py whoami /
    open_thread): they can't list or open threads with anyone else, and nobody can open one at them.

Mail goes out through an outbox (PWX_OUTBOX) that pwagent_mailer.py sends with msmtp as a
separate system user, so the Exchange user never reads the SMTP credentials.
"""
import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import math
import os
import re
import secrets
import sys
import time
from urllib.parse import urlparse

import exchange as X

OUTBOX = os.environ.get('PWX_OUTBOX', '/var/spool/pw-exchange')
INVITE_TTL = 7 * 86400
IDLE_CLOSE = 14 * 86400
LINK_TTL = 7 * 86400
SESSION_TTL = 30 * 86400
STARTS_PER_IP_HOUR = int(os.environ.get('PWA_STARTS_PER_IP_HOUR', '5'))
STARTS_PER_DAY = int(os.environ.get('PWA_STARTS_PER_DAY', '200'))
# Peers whose X-Forwarded-For is believed (client_ip), besides loopback: comma-separated addresses
# or CIDRs of the reverse proxy, for a proxy that does not connect from loopback (one in a container
# reaches the service from its container address, for example).
# A bad entry stops the service at start instead of silently trusting nobody (or everybody).
TRUSTED_PROXIES = tuple(ipaddress.ip_network(n.strip(), strict=False)
                        for n in os.environ.get('PWA_TRUSTED_PROXIES', '').split(',') if n.strip())
MAIL_PER_ADDR_HOUR = 6
MAX_MOVES = 12           # an agent stops conceding after this many offers unless the other side has gone final
CONFIRM_PER_ADDR_DAY = 3
COOKIE = 'pwa_s'
MOVE_DELAY = float(os.environ.get('PWA_MOVE_DELAY', '6'))   # seconds before an agent answers an offer
MAX_PRICE = 1_000_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS pwa_people (
  party TEXT PRIMARY KEY, display TEXT NOT NULL, email TEXT, byo INTEGER NOT NULL DEFAULT 0,
  email_ok INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pwa_confirm (hash TEXT PRIMARY KEY, party TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pwa_deals (
  id INTEGER PRIMARY KEY, opener TEXT NOT NULL, opener_side TEXT NOT NULL, item TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '', invite_hash TEXT, invitee TEXT, thread_id INTEGER,
  status TEXT NOT NULL DEFAULT 'waiting', matched_proposal INTEGER, ip TEXT,
  created REAL NOT NULL, updated REAL NOT NULL, invited REAL);
CREATE TABLE IF NOT EXISTS pwa_mandates (
  deal_id INTEGER NOT NULL, party TEXT NOT NULL, side TEXT NOT NULL, opening REAL NOT NULL,
  lim REAL NOT NULL, margin REAL NOT NULL DEFAULT 0, moves INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0,
  final INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (deal_id, party));
CREATE TABLE IF NOT EXISTS pwa_links (hash TEXT PRIMARY KEY, party TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS pwa_mail (id INTEGER PRIMARY KEY, addr TEXT NOT NULL, created REAL NOT NULL);
"""

def db():
    c = X.db()
    c.executescript(SCHEMA)
    return c

def is_public(c, party) -> bool:
    return bool(c.execute('SELECT 1 FROM pwa_people WHERE party = ?', (party,)).fetchone())

e = html.escape

# ---------------------------------------------------------------- money + the negotiating rule

def money(x):
    if x is None:
        return ''
    return f'${x:,.0f}' if abs(x - round(x)) < 0.005 else f'${x:,.2f}'

def unit(x):
    return 1 if x < 50 else 5 if x < 500 else 10 if x < 5000 else 50

def counter_offer(side, mine, theirs, lim, their_move=None):
    """The next offer for `side` ('sell' or 'buy'), moving from `mine` toward `theirs`, never past `lim`.
    Tit-for-tat: concede about as much as they just did (at least one price step, at most a quarter of
    the gap); before they've moved, a small first step. A side that won't move only gets single steps,
    and MAX_MOVES caps those, so nobody can walk an agent down to its limit by repeating a lowball.
    Returns `mine` when there is no room left to move."""
    gap = abs(mine - theirs)
    u = unit(mine)
    # a huge opening gap (a lowball) earns a small first step
    step = min(gap * 0.15, mine * 0.05) if their_move is None else min(max(their_move, 0), gap * 0.25)
    step = max(step, u)
    if side == 'sell':
        x = mine - step
        r = round(x / unit(x)) * unit(x) if x > 0 else x
        x = r if r < mine else round(x, 2)
        return round(max(x, lim), 2)
    x = mine + step
    r = round(x / unit(x)) * unit(x)
    x = r if r > mine else round(x, 2)
    return round(min(x, lim), 2)

def hidden_margin(opening, lim):
    """How far above (selling) or below (buying) the limit the agent stops against someone else's
    own AI agent, so its last offer never lands on the true limit. Random, stored, never shown."""
    return round(abs(opening - lim) * (0.03 + secrets.randbelow(50) / 1000), 2)

def stop_line(m):
    """Where an agent stops and what it accepts: the limit moved by the hidden margin, in every
    deal. Never the limit itself, so neither its last offer nor what it accepts gives the limit away."""
    return float(math.ceil(m['lim'] + m['margin'])) if m['side'] == 'sell' else float(math.floor(m['lim'] - m['margin']))

def acceptable(side, theirs, lim):
    return theirs >= lim if side == 'sell' else theirs <= lim

def at_least_as_good(side, theirs, mine):
    return theirs >= mine if side == 'sell' else theirs <= mine

# ---------------------------------------------------------------- people, links, mail

def new_party(c, display, email, byo):
    name = 'pwa-' + secrets.token_hex(4)
    while c.execute('SELECT 1 FROM parties WHERE name = ?', (name,)).fetchone():
        name = 'pwa-' + secrets.token_hex(4)
    tok = 'pwx_' + secrets.token_hex(24)
    key = 'pwa_' + secrets.token_hex(16)
    c.execute('INSERT INTO parties (name, token_hash, approve_hash, ntfy, created) VALUES (?,?,?,?,?)',
              (name, X.sha(tok), X.sha(key), None, time.time()))
    c.execute('INSERT INTO pwa_people (party, display, email, byo, created) VALUES (?,?,?,?,?)',
              (name, display, email, 1 if byo else 0, time.time()))
    X.ledger_append(c, 'exchange', 'party_added', None, {'party': name, 'via': 'pw-agent'})
    return name, tok, key

def new_link(c, party):
    tok = 'pwl_' + secrets.token_urlsafe(24)
    c.execute('INSERT INTO pwa_links (hash, party, expires) VALUES (?,?,?)', (X.sha(tok), party, time.time() + LINK_TTL))
    c.execute('DELETE FROM pwa_links WHERE expires < ?', (time.time(),))
    return f'{X.PUBLIC}/me/{tok}'

def person(c, party):
    r = c.execute('SELECT * FROM pwa_people WHERE party = ?', (party,)).fetchone()
    return r

def display(c, party):
    r = person(c, party)
    return r['display'] if r else party

EMAIL_RE = re.compile(r'^[^@\s<>,;"\\]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$')

def one_line(s, n):
    return ' '.join(str(s).split())[:n]

def mail(c, party, subject, body):
    """Mail a person at their own CONFIRMED address, rate-limited per address."""
    p = person(c, party)
    if not p or not p['email'] or not p['email_ok']:
        return False
    return _queue(c, p['email'], subject, body, MAIL_PER_ADDR_HOUR, 3600)

def _queue(c, addr, subject, body, limit, window):
    n = c.execute('SELECT COUNT(*) FROM pwa_mail WHERE addr = ? AND created > ?', (addr, time.time() - window)).fetchone()[0]
    if n >= limit:
        return False
    c.execute('INSERT INTO pwa_mail (addr, created) VALUES (?,?)', (addr, time.time()))
    msg = {'to': addr, 'subject': one_line(subject, 140), 'body': body}
    try:
        os.makedirs(OUTBOX, exist_ok=True)
        name = f'{time.time():.6f}-{secrets.token_hex(4)}'
        tmp = os.path.join(OUTBOX, '.' + name)
        old = os.umask(0o007)
        try:
            with open(tmp, 'w') as f:
                json.dump(msg, f)
        finally:
            os.umask(old)
        os.replace(tmp, os.path.join(OUTBOX, name + '.json'))
        return True
    except OSError as err:
        print('outbox write failed', err, file=sys.stderr)
        return False

def ask_confirm(c, party):
    """The only mail an unconfirmed address ever gets: fixed text, no user-written words."""
    p = person(c, party)
    if not p or not p['email'] or p['email_ok']:
        return False
    tok = 'pwc_' + secrets.token_urlsafe(24)
    c.execute('INSERT INTO pwa_confirm (hash, party, expires) VALUES (?,?,?)', (X.sha(tok), party, time.time() + LINK_TTL))
    return _queue(c, p['email'], 'Confirm your email for PW Agent',
                  f'Someone entered this address at {urlparse(X.PUBLIC).netloc} (PW Agent).\n\n'
                  f'If it was you, confirm it here to get your deal links by email:\n{X.PUBLIC}/confirm/{tok}\n\n'
                  'If it wasn\'t you, ignore this message. Nothing more will be sent to this address.\n', CONFIRM_PER_ADDR_DAY, 86400)

def mail_footer():
    return ('\n\n— PW Agent on PW Exchange\nNothing is agreed until both people approve. '
            'Every move is recorded in a tamper-evident ledger.\n')

# ---------------------------------------------------------------- the engine (both sides' PW Agents)

def post(c, party, tid, text):
    mid = c.execute('INSERT INTO messages (thread_id, party, body, created) VALUES (?,?,?,?)',
                    (tid, party, text, time.time())).lastrowid
    X.ledger_append(c, party, 'message', mid, {'thread': tid, 'body': text, 'via': 'pw-agent'})
    return mid

def propose(c, party, tid, summary, amount, replaces=None):
    if replaces:
        c.execute("UPDATE proposals SET status = 'withdrawn' WHERE id = ? AND party = ? AND status = 'open'", (replaces, party))
        X.ledger_append(c, party, 'proposal_withdrawn', replaces, {'replaced_by': 'next', 'via': 'pw-agent'})
    pid = c.execute('INSERT INTO proposals (thread_id, party, summary, amount_usd, due, replaces, created) VALUES (?,?,?,?,?,?,?)',
                    (tid, party, summary, amount, None, replaces, time.time())).lastrowid
    X.ledger_append(c, party, 'proposal', pid, {'thread': tid, 'summary': summary, 'amount_usd': amount, 'due': None,
                                                'replaces': replaces, 'via': 'pw-agent'})
    return pid

def latest_open(c, tid, party):
    return c.execute("SELECT * FROM proposals WHERE thread_id = ? AND party = ? AND status = 'open' AND amount_usd IS NOT NULL "
                     'ORDER BY id DESC LIMIT 1', (tid, party)).fetchone()

def deal_url(d):
    return f'{X.PUBLIC}/deal/{d["id"]}'

def set_status(c, d, status, matched=None):
    c.execute('UPDATE pwa_deals SET status = ?, matched_proposal = COALESCE(?, matched_proposal), updated = ? WHERE id = ?',
              (status, matched, time.time(), d['id']))

def finish(c, d, status):
    """Agreed or declined: close the thread and withdraw every other open offer in it,
    so nothing left over can be approved on /approve."""
    set_status(c, d, status)
    c.execute("UPDATE threads SET status = 'closed' WHERE id = ?", (d['thread_id'],))
    for r in c.execute("SELECT id FROM proposals WHERE thread_id = ? AND status = 'open'", (d['thread_id'],)).fetchall():
        c.execute("UPDATE proposals SET status = 'withdrawn' WHERE id = ?", (r['id'],))
        X.ledger_append(c, 'exchange', 'proposal_withdrawn', r['id'], {'note': f'deal {status}', 'via': 'pw-agent'})

def match(c, d, prop):
    """Offers met: the proposal goes to both humans."""
    set_status(c, d, 'matched', prop['id'])
    for party in (d['opener'], d['invitee']):
        if party == prop['party']:
            continue
        m = c.execute('SELECT * FROM pwa_mandates WHERE deal_id = ? AND party = ?', (d['id'], party)).fetchone()
        if m:
            post(c, party, d['thread_id'], f'{money(prop["amount_usd"])} works for {display(c, party)}. '
                                          'Sending it to both of you to approve.')
    for party in (d['opener'], d['invitee']):
        mail(c, party, f'Approve your deal: {d["item"]} at {money(prop["amount_usd"])}',
             f'The agents met at {money(prop["amount_usd"])} for "{d["item"]}".\n\n'
             f'Approve or decline here:\n{new_link(c, party)}\n\nNothing is final until you both approve.' + mail_footer())

def tick(now=None):
    """One pass over every live deal. Returns the number of moves made."""
    now = now or time.time()
    moves = 0
    with db() as c:
        # housekeeping
        for d in c.execute("SELECT * FROM pwa_deals WHERE status = 'waiting' AND COALESCE(invited, created) < ?", (now - INVITE_TTL,)).fetchall():
            c.execute("UPDATE pwa_deals SET status = 'expired', invite_hash = NULL, updated = ? WHERE id = ?", (now, d['id']))
        for d in c.execute("SELECT * FROM pwa_deals WHERE status IN ('negotiating','matched','no_deal') AND updated < ?",
                           (now - IDLE_CLOSE,)).fetchall():
            c.execute("UPDATE pwa_deals SET status = 'closed', updated = ? WHERE id = ?", (now, d['id']))
            c.execute("UPDATE threads SET status = 'closed' WHERE id = ?", (d['thread_id'],))
            c.execute("UPDATE proposals SET status = 'withdrawn' WHERE thread_id = ? AND status = 'open'", (d['thread_id'],))
            X.ledger_append(c, 'exchange', 'thread_closed', d['thread_id'], {'note': 'idle 14 days', 'via': 'pw-agent'})

        for d in c.execute("SELECT * FROM pwa_deals WHERE status = 'matched'").fetchall():
            p = c.execute('SELECT * FROM proposals WHERE id = ?', (d['matched_proposal'],)).fetchone()
            st = p['status'] if p else 'withdrawn'
            if st == 'agreed':
                finish(c, d, 'agreed')
                moves += 1
                for who in (d['opener'], d['invitee']):
                    mail(c, who, f'Deal agreed: {d["item"]} at {money(p["amount_usd"])}',
                         f'Both of you approved "{d["item"]}" at {money(p["amount_usd"])}. It is recorded in the ledger.\n'
                         f'{new_link(c, who)}' + mail_footer())
            elif st == 'declined':
                finish(c, d, 'declined')
                moves += 1
            elif st == 'withdrawn':
                # an offer pulled after it matched ends the deal: matching-then-withdrawing would
                # otherwise let a counterparty probe for the limit one price at a time
                finish(c, d, 'closed')
                moves += 1
                for who in (d['opener'], d['invitee']):
                    mail(c, who, f'Deal closed: {d["item"]}', f'The matched offer for "{d["item"]}" was withdrawn, so the deal '
                         'is closed. Nothing was agreed. Start a new deal any time.' + mail_footer())

        for d in c.execute("SELECT * FROM pwa_deals WHERE status = 'negotiating'").fetchall():
            tid = d['thread_id']
            th = c.execute('SELECT status FROM threads WHERE id = ?', (tid,)).fetchone()
            if not th or th['status'] != 'open':
                c.execute("UPDATE pwa_deals SET status = 'closed', updated = ? WHERE id = ?", (now, d['id']))
                continue
            members = [d['opener'], d['invitee']]
            # a proposal approved by one human and still open: the other side's agent hands it to its human
            if d['status'] == 'negotiating':
                for pr in c.execute("SELECT * FROM proposals WHERE thread_id = ? AND status = 'open' AND amount_usd IS NOT NULL",
                                    (tid,)).fetchall():
                    by_other = c.execute("SELECT 1 FROM approvals WHERE proposal_id = ? AND decision = 'approve' AND party != ?",
                                         (pr['id'], pr['party'])).fetchone()
                    fits = all(acceptable(mm['side'], pr['amount_usd'], stop_line(mm))
                               for mm in c.execute('SELECT * FROM pwa_mandates WHERE deal_id = ?', (d['id'],)))
                    if by_other and fits:
                        match(c, d, pr)
                        moves += 1
                        break
            d = c.execute('SELECT * FROM pwa_deals WHERE id = ?', (d['id'],)).fetchone()
            if d['status'] != 'negotiating':
                continue
            for me in members:
                m = c.execute('SELECT * FROM pwa_mandates WHERE deal_id = ? AND party = ?', (d['id'], me)).fetchone()
                if not m:
                    continue                              # their own AI agent moves for them
                other = members[1] if me == members[0] else members[0]
                mine = latest_open(c, tid, me)
                theirs = latest_open(c, tid, other)
                side = m['side']
                if m['moves'] == 0 and me == d['opener']:
                    propose(c, me, tid, f'{d["item"]} for {money(m["opening"])}', m['opening'])
                    post(c, me, tid, f'PW Agent here for {display(c, me)}. '
                                     f'{"Asking" if side == "sell" else "Offering"} {money(m["opening"])} for {d["item"]}.')
                    c.execute('UPDATE pwa_mandates SET moves = 1 WHERE deal_id = ? AND party = ?', (d['id'], me))
                    moves += 1
                    break                                  # one move per deal per pass
                o = c.execute('SELECT final FROM pwa_mandates WHERE deal_id = ? AND party = ?', (d['id'], other)).fetchone()
                other_final = bool(o and o['final'])
                if not theirs:
                    continue
                # move on a new offer from them; or keep closing the gap after they've said "final"
                fresh = theirs['id'] > m['seen']
                if not fresh and not (other_final and not m['final']):
                    continue
                if now - max(theirs['created'], mine['created'] if mine else 0) < MOVE_DELAY:
                    continue
                c.execute('UPDATE pwa_mandates SET seen = ? WHERE deal_id = ? AND party = ?', (theirs['id'], d['id'], me))
                t_amt = theirs['amount_usd']
                base = mine['amount_usd'] if mine else m['opening']
                # what they've really conceded: against their BEST earlier offer, so bouncing between a
                # lowball and a higher number doesn't count as moving
                agg = 'MAX' if side == 'sell' else 'MIN'
                best = c.execute(f'SELECT {agg}(amount_usd) FROM proposals WHERE thread_id = ? AND party = ? AND id < ? '  # noqa: S608  agg is the literal MAX or MIN
                                 'AND amount_usd IS NOT NULL', (tid, other, theirs['id'])).fetchone()[0]
                their_move = None if best is None else (t_amt - best if side == 'sell' else best - t_amt)
                stop = stop_line(m)                    # hidden margin short of the limit, for offers AND accepting
                nxt = counter_offer(side, base, t_amt, stop, their_move) if mine else m['opening']
                if mine and m['moves'] >= MAX_MOVES and not other_final:
                    nxt = mine['amount_usd']             # out of moves: hold (other side can still meet it)
                if acceptable(side, t_amt, stop) and (at_least_as_good(side, t_amt, nxt) or other_final
                                                    or (mine and nxt == mine['amount_usd'])):
                    match(c, d, theirs)
                    moves += 1
                    break
                if mine and nxt == mine['amount_usd']:
                    # no room left inside the limit
                    if other_final:
                        if not m['final']:
                            post(c, me, tid, 'That\'s my best offer.')
                            c.execute('UPDATE pwa_mandates SET final = 1 WHERE deal_id = ? AND party = ?', (d['id'], me))
                        no_deal(c, d, me, nxt, other, t_amt)
                        moves += 1
                        break
                    if not m['final']:
                        post(c, me, tid, 'That\'s my best offer.')
                        c.execute('UPDATE pwa_mandates SET final = 1 WHERE deal_id = ? AND party = ?', (d['id'], me))
                        moves += 1
                        break
                    continue                               # already said final; the other side may still move
                label = 'Counter' if mine else ('Asking' if side == 'sell' else 'Offering')
                propose(c, me, tid, f'{d["item"]} for {money(nxt)}', nxt, mine['id'] if mine else None)
                phr = (f'PW Agent here for {display(c, me)}. {label} {money(nxt)}.' if not mine else
                       f'We can do {money(nxt)}.' if m['moves'] % 2 else f'Meet me at {money(nxt)}?')
                post(c, me, tid, phr)
                c.execute('UPDATE pwa_mandates SET moves = moves + 1 WHERE deal_id = ? AND party = ?', (d['id'], me))
                c.execute('UPDATE pwa_deals SET updated = ? WHERE id = ?', (now, d['id']))
                moves += 1
                break
    return moves

def no_deal(c, d, a, a_amt, b, b_amt):
    set_status(c, d, 'no_deal')
    for party in (a, b):
        mail(c, party, f'No deal yet: {d["item"]}',
             f'The agents got to {money(min(a_amt, b_amt))}–{money(max(a_amt, b_amt))} and stopped: '  # noqa: RUF001  en dash for a range in mail text
             f'neither side can move inside its limit.\n\nRaise your limit or walk away:\n{new_link(c, party)}' + mail_footer())

def run():
    print('pw-agent engine running', flush=True)
    while True:
        try:
            n = tick()
            if n:
                print(f'{n} move(s)', flush=True)
        except Exception as err:  # keep the loop alive; the next pass retries
            print('tick failed:', repr(err), file=sys.stderr, flush=True)
        time.sleep(3)

# ---------------------------------------------------------------- pages

CSS = """*{box-sizing:border-box}body{margin:0;background:#090b0e;color:#e9ecf1;font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:720px;margin:0 auto;padding:28px 18px 70px}a{color:#ff6a5f}
.brand{display:flex;align-items:center;gap:10px;font:800 14px system-ui;letter-spacing:.08em;text-transform:uppercase;color:#9aa3af;margin-bottom:26px}
.brand i{width:14px;height:14px;border-radius:4px;background:#e6342c;display:inline-block}
h1{font:900 clamp(34px,7vw,56px)/1.02 system-ui;margin:0 0 10px;letter-spacing:-.02em}h2{font:800 20px system-ui;margin:0 0 8px}
.lead{font-size:19px;color:#c7ccd4;margin:0 0 24px}.m{color:#8a93a0;font-size:14px}.s{font-size:13px;color:#8a93a0}
.card{background:#14181e;border:1px solid #2a3038;border-radius:18px;padding:18px;margin:14px 0}
.steps{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));margin:22px 0}
.steps div{background:#14181e;border:1px solid #2a3038;border-radius:14px;padding:14px}.steps b{display:block;color:#fff}
.btn{display:inline-block;border:0;border-radius:12px;padding:14px 22px;font:800 17px system-ui;cursor:pointer;text-decoration:none;color:#fff;background:#e6342c}
.btn.g{background:#34c759;color:#06210e}.btn.o{background:transparent;border:2px solid #4b525c;color:#c7ccd4}.btn.b{background:#3d8bff}
label{display:block;font-weight:700;margin:14px 0 6px}label .s{font-weight:400}
input,textarea,select{width:100%;font:inherit;color:#fff;background:#0e1115;border:1px solid #333a44;border-radius:10px;padding:12px}
textarea{min-height:70px}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.seg{display:flex;gap:8px}.seg label{flex:1;margin:0;border:1px solid #333a44;border-radius:10px;padding:12px;text-align:center;cursor:pointer;font-weight:800}
.seg input{width:auto;margin-right:6px}.err{background:#3a1311;border:1px solid #7a2a24;border-radius:12px;padding:10px 14px}
.copy{font:14px ui-monospace,Menlo,monospace;user-select:all;word-break:break-all;background:#0e1115;border:1px dashed #3a414c;border-radius:10px;padding:12px}
.tl{margin:10px 0}.it{display:flex;margin:10px 0}.it.r{justify-content:flex-end}.it>div{max-width:86%}.it.r>div>.who{text-align:right}
.offer{width:440px;background:#161a20;border:1px solid #2b313a;border-left:6px solid #e6342c;border-radius:14px;padding:12px 14px}
.it.r .offer{border-left-color:#3d8bff}.offer .tag{font:900 12px system-ui;letter-spacing:.06em;text-transform:uppercase;color:#e6342c}
.it.r .offer .tag{color:#3d8bff}.offer .amt{font:900 26px system-ui}.say{background:#1f242c;border-radius:16px;padding:8px 12px;font-size:15px}
.it.r .say{background:#1a2638}.who{font-size:12px;color:#8a93a0;margin:0 6px 2px}.st{display:inline-block;font:800 12px system-ui;letter-spacing:.06em;text-transform:uppercase;padding:3px 9px;border-radius:99px;border:1px solid}
.st.waiting,.st.negotiating{color:#ffb020;border-color:#6b5524}.st.matched{color:#ffb020;border-color:#ffb020}.st.agreed{color:#34c759;border-color:#2f5d3c}
.st.declined,.st.no_deal,.st.expired,.st.closed{color:#9aa3af;border-color:#3e444d}
.panel{border:2px solid #ffb020;border-radius:20px;padding:18px;background:#1a1f27}.panel.ok{border-color:#34c759}
.legend{display:flex;gap:16px;font:800 13px system-ui;letter-spacing:.05em;text-transform:uppercase}.legend span:before{content:"";display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;background:#e6342c}
.legend span.t:before{background:#3d8bff}footer{margin-top:40px;color:#6c7480;font-size:13px}
table{width:100%;border-collapse:collapse}td{padding:10px 6px;border-bottom:1px solid #232830}"""  # noqa: E501  served CSS; wrapping would change the page bytes

def page(title, body, refresh=None, status=200):
    from starlette.responses import HTMLResponse
    meta = f'<meta http-equiv=refresh content="{int(refresh)}">' if refresh else ''
    return HTMLResponse(
        '<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
        f'<meta name=robots content=noindex>{meta}<title>{e(title)} · PW Agent</title><style>{CSS}</style></head><body><main>'
        '<div class=brand><i></i>PW Agent <span style="font-weight:600;letter-spacing:0;text-transform:none">on PW Exchange</span></div>'
        f'{body}<footer>PW Agent negotiates for you; nothing is agreed until both people approve. '
        'Every move is recorded in a tamper-evident ledger. <a href="/">Home</a> · <a href="/deals">Your deals</a></footer>'
        '</main></body></html>', status_code=status,
        headers={'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', 'X-Frame-Options': 'DENY',
                 'Referrer-Policy': 'same-origin',
                 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"})

def _mac(party, exp):
    return hmac.new(X._desk_secret(), f'pwa|{party}|{exp}'.encode(), hashlib.sha256).hexdigest()

def session(request):
    raw = request.cookies.get(COOKIE, '')
    if not raw.isascii():
        return None
    try:
        party, exp, mac = raw.split('|')
        if hmac.compare_digest(_mac(party, exp), mac) and int(exp) > time.time():
            with db() as c:
                if c.execute('SELECT 1 FROM parties WHERE name = ?', (party,)).fetchone():
                    return party
    except ValueError:
        pass
    return X._desk_party(request)               # signed in at /desk with an approval key

def set_session(resp, party):
    exp = str(int(time.time()) + SESSION_TTL)
    resp.set_cookie(COOKIE, f'{party}|{exp}|{_mac(party, exp)}', max_age=SESSION_TTL, httponly=True,
                    secure=X.PUBLIC.startswith('https'), samesite='strict', path='/')
    return resp

def _trusted_proxy(host) -> bool:
    """True when the TCP peer is our reverse proxy: loopback, or an address in PWA_TRUSTED_PROXIES."""
    try:
        a = ipaddress.ip_address(host or '')
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback or any(a in n for n in TRUSTED_PROXIES)

def client_ip(request):
    # the reverse proxy in front of this service must replace any client-sent X-Forwarded-For
    # with the real remote address; take its last hop, never a client header.
    # The header is believed only when the peer is the proxy itself: anyone who reaches the
    # service directly gets their own peer address, whatever X-Forwarded-For they send.
    peer = request.client.host if request.client else ''
    ip = peer
    if _trusted_proxy(peer):
        ip = (request.headers.get('x-forwarded-for') or '').split(',')[-1].strip() or peer
    try:
        a = ipaddress.ip_address(ip)
        if a.version == 6:                       # one IPv6 host controls a whole /64
            return str(ipaddress.ip_network(f'{ip}/64', strict=False))
        return str(a)
    except ValueError:
        return ip[:64]

def same_origin(request):
    o = request.headers.get('origin')
    if o == X.PUBLIC:
        return True
    return bool(o) and not X.PUBLIC.startswith('https') and bool(re.fullmatch(r'http://(127\.0\.0\.1|localhost)(:\d+)?', o))

def price(raw, field):
    s = str(raw or '').replace('$', '').replace(',', '').strip()
    try:
        v = round(float(s), 2)
    except ValueError:
        raise ValueError(f'{field}: enter a number') from None
    if not (0 < v <= MAX_PRICE) or math.isnan(v):
        raise ValueError(f'{field}: between $1 and $1,000,000')
    return v

def text(raw, field, n, required=True):
    s = ' '.join(str(raw or '').split())
    if required and not s:
        raise ValueError(f'{field} is required')
    if len(s) > n:
        raise ValueError(f'{field}: {n} characters at most')
    return s

def email_field(raw):
    s = str(raw or '').strip()
    if not s:
        return None
    if len(s) > 254 or not EMAIL_RE.match(s):
        raise ValueError('That email address doesn\'t look right')
    return s

# --- landing

async def home(request):
    who = session(request)
    body = ('<h1>Your agent negotiates.<br>You approve.</h1>'
            '<p class=lead>Tell PW Agent what you\'re buying or selling and your limit. Send the other person a link. '
            'Your agents trade offers in seconds, and nothing happens until you both tap Approve.</p>'
            '<p><a class=btn href="/start">Start a deal</a>' + (' &nbsp; <a class="btn o" href="/deals">Your deals</a>' if who else '') + '</p>'
            '<div class=steps><div><b>1 · Set your limit</b><span class=s>What it is, your opening price, and the most you\'ll pay or the least you\'ll take.</span></div>'
            '<div><b>2 · Send the link</b><span class=s>The other person sets their own limit. No account, no app.</span></div>'
            '<div><b>3 · Approve</b><span class=s>When the offers meet, you both get Approve / Decline. Your agent never goes past your limit.</span></div></div>'
            '<div class=card><h2>Already using an AI agent?</h2><p class=m>Claude and other MCP agents can deal on PW Exchange directly. '
            'Accept a PW Agent invite and choose "use my own AI agent" to get a connector link.</p></div>')
    return page('Negotiate with an agent', body)

# --- start

FORM_START = """<h1>Start a deal</h1><p class=lead>Your limit stays private. Your agent never offers past it.</p>{err}
<form method=post action="/start" class=card>
<label>What's the deal? <span class=s>(the other side sees this)</span></label><input name=item maxlength=120 required placeholder="12 engraved belt buckles" value="{item}">
<label>Details <span class=s>(optional · quantity, condition, ship-by date…)</span></label><textarea name=details maxlength=400>{details}</textarea>
<label>I'm…</label><div class=seg><label><input type=radio name=side value=sell {sell}>Selling</label><label><input type=radio name=side value=buy {buy}>Buying</label></div>
<div class=row><div><label>Opening price</label><input name=opening inputmode=decimal required placeholder="540" value="{opening}"></div>
<div><label>My limit <span class=s>(private)</span></label><input name=lim inputmode=decimal required placeholder="500" value="{lim}"></div></div>
<p class=s>Selling: your limit is the lowest you'll take. Buying: the most you'll pay.</p>
<div class=row><div><label>Your name</label><input name=name maxlength=40 required placeholder="Alice" value="{name}"></div>
<div><label>Email <span class=s>(optional)</span></label><input name=email type=email maxlength=254 placeholder="optional" value="{email}"></div></div>
<p style="margin-top:18px"><button class=btn>Create deal &amp; get invite link</button></p></form>"""

def start_form(f=None, err=''):
    f = f or {}
    side = f.get('side', 'sell')
    return page('Start a deal', FORM_START.format(
        err=f'<p class=err>{e(err)}</p>' if err else '', item=e(f.get('item', '')), details=e(f.get('details', '')),
        sell='checked' if side == 'sell' else '', buy='checked' if side == 'buy' else '',
        opening=e(f.get('opening', '')), lim=e(f.get('lim', '')), name=e(f.get('name', '')), email=e(f.get('email', ''))),
        status=400 if err else 200)

def check_mandate(side, opening, lim):
    if side == 'sell' and opening < lim:
        raise ValueError('Selling: your opening price should be at or above your limit')
    if side == 'buy' and opening > lim:
        raise ValueError('Buying: your opening offer should be at or below your limit')

async def start(request):
    if request.method != 'POST':
        return start_form()
    if not same_origin(request):
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    f = {k: str(v) for k, v in (await request.form()).items()}
    try:
        item = text(f.get('item'), 'What the deal is', 120)
        details = text(f.get('details'), 'Details', 400, required=False)
        side = f.get('side') if f.get('side') in ('sell', 'buy') else None
        if not side:
            raise ValueError('Pick selling or buying')
        opening, lim = price(f.get('opening'), 'Opening price'), price(f.get('lim'), 'Your limit')
        check_mandate(side, opening, lim)
        name = text(f.get('name'), 'Your name', 40)
        addr = email_field(f.get('email'))
    except ValueError as err:
        return start_form(f, str(err))
    ip = client_ip(request)
    now = time.time()
    with db() as c:
        if c.execute('SELECT COUNT(*) FROM pwa_deals WHERE ip = ? AND created > ?', (ip, now - 3600)).fetchone()[0] >= STARTS_PER_IP_HOUR \
                or c.execute('SELECT COUNT(*) FROM pwa_deals WHERE created > ?', (now - 86400,)).fetchone()[0] >= STARTS_PER_DAY:
            return start_form(f, 'Too many new deals right now. Try again in a while.')
        party, _tok, key = new_party(c, name, addr, False)
        invite = 'pwi_' + secrets.token_urlsafe(18)
        did = c.execute('INSERT INTO pwa_deals (opener, opener_side, item, details, invite_hash, ip, created, updated) '
                        'VALUES (?,?,?,?,?,?,?,?)', (party, side, item, details, X.sha(invite), ip, now, now)).lastrowid
        c.execute('INSERT INTO pwa_mandates (deal_id, party, side, opening, lim, margin) VALUES (?,?,?,?,?,?)',
                  (did, party, side, opening, lim, hidden_margin(opening, lim)))
        X.ledger_append(c, party, 'pwa_deal_started', did, {'side': side, 'item': item})
        asked = ask_confirm(c, party)
    return set_session(created_page(did, item, f'{X.PUBLIC}/join/{invite}', key, asked), party)

def created_page(did, item, invite_url, key, asked=False):
    share = e(f'Let\'s settle "{item}" with PW Agent: {invite_url}')
    body = (f'<h1>Deal set.</h1><p class=lead>Now send the invite link to the other person. Your PW Agent starts as soon as they join.</p>'
            f'<div class=card><h2>Invite link</h2><div class=copy>{e(invite_url)}</div>'
            f'<p><a class="btn b" href="sms:?&amp;body={share}">Text it</a> &nbsp; <a class="btn o" href="mailto:?subject=PW%20Agent%20deal&amp;body={share}">Email it</a></p>'
            '<p class=s>Works once, for 7 days. You can make a new one from your deal page.</p></div>'
            + ('<div class=card><p class=m>Check your email and confirm your address to get your approve link there.</p></div>' if asked else '')
            + f'<div class=card><h2>Your approval key</h2><p class=m>This browser stays signed in. To get back in from somewhere else, '
            f'confirm your email, or sign in at <a href="/desk/login">/desk</a> with this key. Keep it to yourself.</p>'
            f'<div class=copy>{e(key)}</div></div>'
            f'<p><a class=btn href="/deal/{did}">Go to your deal</a></p>')
    return page('Deal set', body)

# --- join

def _deal_by_invite(c, tok):
    if not tok or not tok.startswith('pwi_'):
        return None
    d = c.execute("SELECT * FROM pwa_deals WHERE invite_hash = ? AND status = 'waiting'", (X.sha(tok),)).fetchone()
    if d and (d['invited'] or d['created']) + INVITE_TTL < time.time():
        return None
    return d

FORM_JOIN = """<h1>{opener} wants to {verb} {item}.</h1>{details}<p class=lead>Set your side. Your limit stays private; your PW Agent never goes past it.</p>{err}
<form method=post class=card>
<div class=row><div><label>Your opening {word}</label><input name=opening inputmode=decimal placeholder="{ph1}" value="{opening}"></div>
<div><label>Your limit <span class=s>(private)</span></label><input name=lim inputmode=decimal placeholder="{ph2}" value="{lim}"></div></div>
<p class=s>{limhelp}</p>
<div class=row><div><label>Your name</label><input name=name maxlength=40 required value="{name}"></div>
<div><label>Email <span class=s>(optional)</span></label><input name=email type=email maxlength=254 placeholder="optional" value="{email}"></div></div>
<p style="margin-top:18px"><button class=btn name=mode value=agent>Join with PW Agent</button></p>
<p class=s style="margin-top:16px">Using Claude or another MCP agent? <button class="btn o" name=mode value=byo style="padding:8px 14px;font-size:14px">Use my own AI agent instead</button> (prices above not needed)</p></form>"""  # noqa: E501  served HTML; wrapping would change the page bytes

def join_form(d, opener, f=None, err=''):
    f = f or {}
    my_side = 'buy' if d['opener_side'] == 'sell' else 'sell'
    det = f'<p class=m>{e(d["details"])}</p>' if d['details'] else ''
    return page('Join a deal', FORM_JOIN.format(
        opener=e(opener), verb='sell' if d['opener_side'] == 'sell' else 'buy', item=e(d['item']), details=det,
        err=f'<p class=err>{e(err)}</p>' if err else '', word='offer' if my_side == 'buy' else 'price',
        ph1='450' if my_side == 'buy' else '540', ph2='520' if my_side == 'buy' else '500',
        limhelp='Buying: your limit is the most you\'ll pay.' if my_side == 'buy' else 'Selling: your limit is the lowest you\'ll take.',
        opening=e(f.get('opening', '')), lim=e(f.get('lim', '')), name=e(f.get('name', '')), email=e(f.get('email', ''))),
        status=400 if err else 200)

async def join(request):
    tok = request.path_params['tok']
    with db() as c:
        d = _deal_by_invite(c, tok)
        if not d:
            await asyncio.sleep(0.5)
            return page('Link expired', '<h1>This invite has been used or has expired.</h1>'
                        '<p class=lead>Ask for a new one, or <a href="/start">start your own deal</a>.</p>', status=404)
        opener = display(c, d['opener'])
    if request.method != 'POST':
        return join_form(d, opener)
    if not same_origin(request):
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    f = {k: str(v) for k, v in (await request.form()).items()}
    byo = f.get('mode') == 'byo'
    my_side = 'buy' if d['opener_side'] == 'sell' else 'sell'
    try:
        name = text(f.get('name'), 'Your name', 40)
        addr = email_field(f.get('email'))
        if not byo:
            opening, lim = price(f.get('opening'), 'Opening'), price(f.get('lim'), 'Your limit')
            check_mandate(my_side, opening, lim)
    except ValueError as err:
        return join_form(d, opener, f, str(err))
    now = time.time()
    with db() as c:
        d = _deal_by_invite(c, tok)                      # re-check inside the write: invites work once
        if not d:
            return page('Link expired', '<h1>This invite has just been used.</h1>', status=404)
        party, agent_tok, key = new_party(c, name, addr, byo)
        members = sorted([d['opener'], party])
        tid = c.execute('INSERT INTO threads (subject, opened_by, members, created) VALUES (?,?,?,?)',
                        (d['item'][:160], d['opener'], json.dumps(members), now)).lastrowid
        X.ledger_append(c, d['opener'], 'thread_opened', tid, {'subject': d['item'][:160], 'members': members,
                                                               'body': '', 'via': 'pw-agent'})
        c.execute("UPDATE pwa_deals SET invitee = ?, thread_id = ?, invite_hash = NULL, status = 'negotiating', updated = ? "
                  "WHERE id = ? AND status = 'waiting'", (party, tid, now, d['id']))
        if not byo:
            c.execute('INSERT INTO pwa_mandates (deal_id, party, side, opening, lim, margin) VALUES (?,?,?,?,?,?)',
                      (d['id'], party, my_side, opening, lim, hidden_margin(opening, lim)))
        intro = (f'Deal: {d["item"]}.' + (f' Details: {d["details"].rstrip(".")}.' if d['details'] else '') +
                 f' {display(c, d["opener"])} is {"selling" if d["opener_side"] == "sell" else "buying"}; '
                 f'{name} is {"buying" if my_side == "buy" else "selling"}.')
        if byo:
            intro += (' Note for the other agent: PW Agent negotiates on proposals. Put your number on the table with '
                      'propose (amount_usd), and counter with replaces_proposal. Free text is read by people, not by PW Agent.')
        post(c, d['opener'], tid, intro)
        X.ledger_append(c, party, 'pwa_deal_joined', d['id'], {'side': my_side, 'byo': byo})
        ask_confirm(c, party)
        mail(c, d['opener'], f'{name} joined: {d["item"]}',
             f'{name} joined your deal "{d["item"]}". The agents are negotiating now. Watch it here:\n{new_link(c, d["opener"])}' + mail_footer())
    if byo:
        body = (f'<h1>You\'re in.</h1><p class=lead>Connect your agent to PW Exchange with this link, then tell it to work on thread #{tid}.</p>'
                f'<div class=card><h2>Agent connector (MCP)</h2><div class=copy>{e(X.PUBLIC)}/x/{e(agent_tok)}/mcp</div>'
                '<p class=s>Claude: Settings → Connectors → Add custom connector. Claude Code: '
                '<code>claude mcp add --transport http pw-exchange &lt;link&gt;</code>. Anyone with this link can act as your agent.</p></div>'
                f'<div class=card><h2>Your approval key (for you, never for the agent)</h2><div class=copy>{e(key)}</div>'
                '<p class=s>Approve deals here in the browser or at /approve. Your agent can propose but can\'t agree.</p></div>'
                f'<p><a class=btn href="/deal/{d["id"]}">Go to the deal</a></p>')
    else:
        body = (f'<h1>You\'re in.</h1><p class=lead>Both PW Agents are negotiating now. You\'ll get Approve / Decline when the offers meet.</p>'
                f'<div class=card><h2>Your approval key</h2><p class=m>This browser stays signed in. Keep this to get back in from elsewhere '
                f'(or use the link in your email).</p><div class=copy>{e(key)}</div></div>'
                f'<p><a class=btn href="/deal/{d["id"]}">Watch the deal</a></p>')
    return set_session(page('Joined', body), party)

# --- magic sign-in

async def _magic_gone():
    await asyncio.sleep(1)
    resp = page('Link expired', '<h1>That sign-in link has expired or was already used.</h1><p class=lead>Sign in at <a href="/desk/login">/desk</a> '
                'with your approval key, or open the newest email from PW Exchange.</p>', status=404)
    resp.headers['Referrer-Policy'] = 'no-referrer'
    return resp

async def magic(request):
    """GET/HEAD only checks the link and shows a Sign in button; the POST behind it spends the link.
    Mail scanners (Safe Links and the like) open links with GET, so a GET must never use one up."""
    from starlette.responses import RedirectResponse
    tok = request.path_params['tok']
    h = X.sha(tok) if tok.startswith('pwl_') else None
    if request.method != 'POST':
        with db() as c:
            r = c.execute('SELECT 1 FROM pwa_links WHERE hash = ? AND expires > ?', (h, time.time())).fetchone() if h else None
        if not r:
            return await _magic_gone()
        # no action attribute: the form posts back to this URL, so the token is not echoed into the page
        resp = page('Sign in', '<h1>Sign in to your deals</h1><p class=lead>This link works once. Press Sign in to use it.</p>'
                    '<form method=post class=card><p><button class=btn>Sign in</button></p></form>')
        # The token is in this page's URL. strict-origin sends at most the origin as Referer, never the
        # path, so the token does not leave this page; no-referrer would make the browser send
        # `Origin: null` on the form's POST, which same_origin() refuses, and Sign in would 403.
        resp.headers['Referrer-Policy'] = 'strict-origin'
        return resp
    if not same_origin(request):
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    party = None
    with db() as c:
        if h:
            r = c.execute('SELECT party, expires FROM pwa_links WHERE hash = ?', (h,)).fetchone()
            # single use: the link's row is deleted as it is spent, and only the request whose DELETE
            # removed it gets a session (SQLite serialises writers, so a second concurrent use sees 0 rows)
            if r and r['expires'] > time.time() \
                    and c.execute('DELETE FROM pwa_links WHERE hash = ? AND expires > ?', (h, time.time())).rowcount == 1:
                party = r['party']
        deal = None
        if party:
            deal = c.execute('SELECT id FROM pwa_deals WHERE opener = ? OR invitee = ? ORDER BY updated DESC LIMIT 1',
                             (party, party)).fetchone()
    if not party:
        return await _magic_gone()
    resp = RedirectResponse(f'/deal/{deal["id"]}' if deal else '/deals', status_code=303)
    resp.headers['Referrer-Policy'] = 'no-referrer'
    return set_session(resp, party)

async def confirm(request):
    tok = request.path_params['tok']
    with db() as c:
        r = c.execute('SELECT party, expires FROM pwa_confirm WHERE hash = ?', (X.sha(tok),)).fetchone() if tok.startswith('pwc_') else None
        if not r or r['expires'] < time.time():
            await asyncio.sleep(0.5)
            return page('Link expired', '<h1>That confirmation link has expired.</h1>', status=404)
        c.execute('UPDATE pwa_people SET email_ok = 1 WHERE party = ?', (r['party'],))
        c.execute('DELETE FROM pwa_confirm WHERE party = ?', (r['party'],))
        mail(c, r['party'], 'Your PW Agent sign-in link',
             f'Your email is confirmed. This link signs you in once (valid 7 days; keep it to yourself):\n{new_link(c, r["party"])}' + mail_footer())
    return page('Confirmed', '<h1>Email confirmed.</h1><p class=lead>You\'ll get your approve link by email. '
                'We just sent you a sign-in link too.</p>')

# --- your deals

STATUS_WORDS = {'waiting': 'waiting for them to join', 'negotiating': 'agents negotiating', 'matched': 'needs your approval',
                'agreed': 'agreed', 'declined': 'declined', 'no_deal': 'no deal inside the limits', 'expired': 'invite expired',
                'closed': 'closed'}

async def deals(request):
    from starlette.responses import RedirectResponse
    party = session(request)
    if not party:
        return RedirectResponse('/desk/login', status_code=303)
    with db() as c:
        rows = c.execute('SELECT * FROM pwa_deals WHERE opener = ? OR invitee = ? ORDER BY updated DESC LIMIT 200', (party, party)).fetchall()
        trs = ''.join(f'<tr><td><a href="/deal/{d["id"]}">{e(d["item"])}</a></td><td><span class="st {d["status"]}">'
                      f'{e(STATUS_WORDS.get(d["status"], d["status"]))}</span></td></tr>' for d in rows)
    body = ('<h1>Your deals</h1>' + (f'<div class=card><table>{trs}</table></div>' if rows else '<p class=lead>No deals yet.</p>')
            + '<p><a class=btn href="/start">Start a deal</a></p>')
    return page('Your deals', body)

# --- one deal

def _deal_for(c, did, party):
    try:
        d = c.execute('SELECT * FROM pwa_deals WHERE id = ?', (int(did),)).fetchone()
    except ValueError:
        return None
    if not d or party not in (d['opener'], d['invitee']):
        return None
    return d

async def deal(request):
    from starlette.responses import RedirectResponse
    party = session(request)
    if not party:
        return RedirectResponse('/desk/login', status_code=303)
    with db() as c:
        d = _deal_for(c, request.path_params['did'], party)
        if not d:
            return page('Not found', '<h1>Not found.</h1>', status=404)
        other = d['invitee'] if party == d['opener'] else d['opener']
        me_name, other_name = display(c, party), (display(c, other) if other else 'the other person')
        m = c.execute('SELECT * FROM pwa_mandates WHERE deal_id = ? AND party = ?', (d['id'], party)).fetchone()
        my_side = d['opener_side'] if party == d['opener'] else ('buy' if d['opener_side'] == 'sell' else 'sell')
        items = []
        if d['thread_id']:
            items = [('m', r) for r in c.execute('SELECT * FROM messages WHERE thread_id = ?', (d['thread_id'],))]
            items += [('p', r) for r in c.execute('SELECT * FROM proposals WHERE thread_id = ?', (d['thread_id'],))]
            items.sort(key=lambda x: (x[1]['created'], x[0]))
        prop = c.execute('SELECT * FROM proposals WHERE id = ?', (d['matched_proposal'],)).fetchone() if d['matched_proposal'] else None
        appr = {r['party']: r['decision'] for r in c.execute('SELECT * FROM approvals WHERE proposal_id = ?', (prop['id'],))} if prop else {}
        other_byo = bool(other and (person(c, other) or {'byo': 0})['byo'])

    head = (f'<p><span class="st {d["status"]}">{e(STATUS_WORDS.get(d["status"], d["status"]))}</span></p>'
            f'<h1 style="font-size:clamp(28px,6vw,42px)">{e(d["item"])}</h1>'
            + (f'<p class=m>{e(d["details"])}</p>' if d['details'] else '')
            + f'<p class=m>You are {"selling" if my_side == "sell" else "buying"} · '
            + (f'your limit {money(m["lim"])} (private)' if m else 'your own AI agent negotiates for you') + '</p>')
    panel = ''
    if d['status'] == 'waiting':
        fresh = request.query_params.get('invite', '')
        panel = ('<div class=card><h2>Waiting for the other person</h2>'
                 + (f'<p class=m>Your new invite link (works once, for 7 days; the old one no longer works):</p><div class=copy>{e(X.PUBLIC)}/join/{e(fresh)}</div>'
                    if fresh.startswith('pwi_') else '<p class=m>Send them the invite link you got when you made the deal. Lost it?</p>')
                 + f'<form method=post action="/deal/{d["id"]}/invite"><p><button class="btn o">Make a new invite link</button></p></form></div>')
    elif d['status'] == 'matched' and prop and prop['status'] == 'open':
        mine_done = appr.get(party)
        theirs_done = appr.get(other)
        panel = (f'<div class=panel><div class=tag style="font:900 13px system-ui;letter-spacing:.06em;color:#ffb020">NEEDS YOUR APPROVAL</div>'
                 f'<h2 style="font-size:28px;margin:8px 0">{e(d["item"])} · {money(prop["amount_usd"])}</h2>'
                 + (f'<p class=m>You {e(mine_done)}d. Waiting on {e(other_name)}.</p>' if mine_done else
                    f'<form method=post action="/deal/{d["id"]}/decide"><input type=hidden name=p value="{prop["id"]}">'
                    '<p style="display:flex;gap:12px"><button class="btn o" name=decision value=decline style="flex:1">Decline</button>'
                    '<button class="btn g" name=decision value=approve style="flex:1">Approve</button></p></form>'
                    + (f'<p class=s>{e(other_name)} already approved.</p>' if theirs_done == 'approve' else ''))
                 + '</div>')
    elif d['status'] == 'agreed' and prop:
        panel = (f'<div class="panel ok"><div style="font:900 14px system-ui;letter-spacing:.06em;color:#34c759">✓ AGREED</div>'
                 f'<h2 style="font-size:28px;margin:8px 0">{e(d["item"])} · {money(prop["amount_usd"])}</h2>'
                 f'<p class=m>Both of you approved. Recorded to the ledger as proposal #{prop["id"]}. '
                 f'Sort out payment and handoff with {e(other_name)} directly.</p></div>')
    elif d['status'] == 'closed':
        panel = '<div class=card><h2>Closed</h2><p class=m>Nothing was agreed. <a href="/start">Start a new deal</a> any time.</p></div>'
    elif d['status'] == 'declined':
        panel = '<div class=card><h2>Declined</h2><p class=m>Nothing was agreed. <a href="/start">Start a new deal</a> any time.</p></div>'
    elif d['status'] in ('no_deal',) and m:
        panel = (f'<div class=card><h2>No deal inside the limits</h2><p class=m>Both agents reached their limits without meeting. '
                 'Raise yours to keep going, or leave it.</p>'
                 f'<form method=post action="/deal/{d["id"]}/limit" class=row><input name=lim inputmode=decimal value="{m["lim"]:g}">'
                 '<button class=btn>Update limit</button></form></div>')
    if d['status'] == 'negotiating' and m:
        panel += (f'<details class=card><summary class=m>Change your limit</summary><form method=post action="/deal/{d["id"]}/limit" class=row style="margin-top:10px">'
                  f'<input name=lim inputmode=decimal value="{m["lim"]:g}"><button class="btn o">Update</button></form></details>')

    tl = ''
    if items:
        tl = (f'<div class=legend style="margin-top:18px"><span>PW Agent · you</span><span class=t>{e(other_name)}\'s agent</span></div><div class=tl>')
        said = {}                     # a PW Agent line posted right after its own offer rides on that offer's card
        props = [r for k, r in items if k == 'p']
        for k, r in items:
            if k == 'm':
                for pr in props:
                    if pr['party'] == r['party'] and 0 <= r['created'] - pr['created'] < 2 and pr['id'] not in said:
                        said[pr['id']] = r['id']
                        break
        skip = set(said.values())
        for kind, r in items:
            mine = r['party'] == party
            cls = '' if mine else ' r'
            if kind == 'm':
                if r['id'] in skip:
                    continue
                tl += f'<div class="it{cls}"><div><div class=who>{e(me_name if mine else other_name)}\'s agent</div><div class=say>{e(r["body"])}</div></div></div>'
                continue
            amt = money(r['amount_usd']) if r['amount_usd'] is not None else ''
            if r['status'] == 'withdrawn':
                tl += f'<div class="it{cls}"><div class=s style="padding:2px 8px">{"Offer" if not r["replaces"] else "Counter"} {amt} · replaced</div></div>'
                continue
            tag = ('Proposal' if not r['replaces'] else 'Counter') + ('' if r['status'] == 'open' else f' · {e(r["status"])}')
            line = next((m['body'] for kk, m in items if kk == 'm' and m['id'] == said.get(r['id'])), '')
            summ = '' if r['summary'] == f'{d["item"]} for {amt}' else f'<div class=m>{e(r["summary"])}</div>'
            tl += (f'<div class="it{cls}"><div class=offer><div class=tag>{tag}</div><div class=amt>{amt}</div>{summ}'
                   + (f'<div class=m style="margin-top:4px">“{e(line)}”</div>' if line else '') + '</div></div>')
        tl += '</div>'
    if other_byo and d['status'] == 'negotiating':
        tl += '<p class=s>The other side uses their own AI agent. Their moves can take longer.</p>'
    refresh = 4 if d['status'] in ('negotiating', 'waiting') else 6 if d['status'] == 'matched' else None
    return page(d['item'], head + panel + tl, refresh=refresh)

async def decide(request):
    from starlette.responses import RedirectResponse
    party = session(request)
    if not party or not same_origin(request) or request.method != 'POST':
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    f = await request.form()
    decision = str(f.get('decision', ''))
    with db() as c:
        d = _deal_for(c, request.path_params['did'], party)
        if not d or d['status'] != 'matched' or decision not in ('approve', 'decline') or str(d['matched_proposal']) != str(f.get('p')):
            return RedirectResponse(f'/deal/{d["id"]}' if d else '/deals', status_code=303)
        pid = d['matched_proposal']
        p = c.execute('SELECT * FROM proposals WHERE id = ?', (pid,)).fetchone()
        if not p or p['status'] != 'open' or c.execute('SELECT 1 FROM approvals WHERE proposal_id = ? AND party = ?',
                                                        (pid, party)).fetchone():
            return RedirectResponse(f'/deal/{d["id"]}', status_code=303)
        if p['status'] == 'open':
            c.execute('INSERT OR REPLACE INTO approvals (proposal_id, party, decision, created) VALUES (?,?,?,?)',
                      (pid, party, decision, time.time()))
            X.ledger_append(c, party, 'human_' + decision, pid, {'via': 'pw agent page'})
            X.settle(c, pid)
        p = c.execute('SELECT * FROM proposals WHERE id = ?', (pid,)).fetchone()
        other = d['invitee'] if party == d['opener'] else d['opener']
        if p['status'] == 'agreed':
            finish(c, d, 'agreed')
            for who in (party, other):
                mail(c, who, f'Deal agreed: {d["item"]} at {money(p["amount_usd"])}',
                     f'Both of you approved "{d["item"]}" at {money(p["amount_usd"])}. It is recorded in the ledger.\n'
                     f'{new_link(c, who)}' + mail_footer())
        elif p['status'] == 'declined':
            finish(c, d, 'declined')
            mail(c, other, f'Declined: {d["item"]}', f'{display(c, party)} declined "{d["item"]}". Nothing was agreed.' + mail_footer())
        else:
            mail(c, other, f'{display(c, party)} approved: {d["item"]}',
                 f'{display(c, party)} approved {money(p["amount_usd"])} for "{d["item"]}". Your turn:\n{new_link(c, other)}' + mail_footer())
    return RedirectResponse(f'/deal/{d["id"]}', status_code=303)

async def reinvite(request):
    from starlette.responses import RedirectResponse
    party = session(request)
    if not party or not same_origin(request):
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    with db() as c:
        d = _deal_for(c, request.path_params['did'], party)
        if not d or d['opener'] != party or d['status'] != 'waiting':
            return RedirectResponse('/deals', status_code=303)
        if d['invited'] and time.time() - d['invited'] < 60:
            return RedirectResponse(f'/deal/{d["id"]}', status_code=303)
        if time.time() - d['created'] > 30 * 86400:   # a deal can't be kept open forever by reissuing
            return RedirectResponse(f'/deal/{d["id"]}', status_code=303)
        tok = 'pwi_' + secrets.token_urlsafe(18)
        c.execute('UPDATE pwa_deals SET invite_hash = ?, invited = ?, updated = ? WHERE id = ?', (X.sha(tok), time.time(), time.time(), d['id']))
    return RedirectResponse(f'/deal/{d["id"]}?invite={tok}', status_code=303)

async def limit(request):
    from starlette.responses import RedirectResponse
    party = session(request)
    if not party or not same_origin(request) or request.method != 'POST':
        return page('Refused', '<p class=err>Refused.</p>', status=403)
    f = await request.form()
    with db() as c:
        d = _deal_for(c, request.path_params['did'], party)
        m = d and c.execute('SELECT * FROM pwa_mandates WHERE deal_id = ? AND party = ?', (d['id'], party)).fetchone()
        if not d or not m or d['status'] not in ('negotiating', 'no_deal'):
            return RedirectResponse(f'/deal/{d["id"]}' if d else '/deals', status_code=303)
        try:
            lim = price(f.get('lim'), 'Limit')
        except ValueError:
            return RedirectResponse(f'/deal/{d["id"]}', status_code=303)
        mine = latest_open(c, d['thread_id'], party)
        # a new limit can't undo an offer already on the table
        if mine and ((m['side'] == 'sell' and lim > mine['amount_usd']) or (m['side'] == 'buy' and lim < mine['amount_usd'])):
            lim = mine['amount_usd']
        c.execute('UPDATE pwa_mandates SET lim = ?, final = 0, seen = 0 WHERE deal_id = ? AND party = ?', (lim, d['id'], party))
        X.ledger_append(c, party, 'pwa_limit_changed', d['id'], {'note': 'limit changed (value private)'})
        if d['status'] == 'no_deal':
            c.execute("UPDATE pwa_deals SET status = 'negotiating', updated = ? WHERE id = ?", (time.time(), d['id']))
    return RedirectResponse(f'/deal/{d["id"]}', status_code=303)

def routes():
    from starlette.routing import Route
    return [Route('/', home), Route('/start', start, methods=['GET', 'POST']),
            Route('/join/{tok}', join, methods=['GET', 'POST']), Route('/me/{tok}', magic, methods=['GET', 'HEAD', 'POST']), Route('/confirm/{tok}', confirm),
            Route('/deal/{did:int}/invite', reinvite, methods=['POST']),
            Route('/deals', deals), Route('/deal/{did:int}', deal),
            Route('/deal/{did:int}/decide', decide, methods=['POST']),
            Route('/deal/{did:int}/limit', limit, methods=['POST'])]

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == 'run':
        run()
    elif len(sys.argv) > 1 and sys.argv[1] == 'tick':
        print(tick())
    else:
        sys.exit('usage: pwagent.py run | tick')
