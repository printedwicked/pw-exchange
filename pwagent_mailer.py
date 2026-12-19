#!/usr/bin/env python3
"""
PW Agent mailer: sends the mail pwagent.py queued in the outbox, through msmtp (your SMTP
account in /etc/msmtprc). Runs as its own user from pw-exchange-mailer.timer, so the
Exchange user (pwx) never reads the SMTP credentials and the mailer never reads the Exchange.

Outbox: PWX_OUTBOX (default /var/spool/pw-exchange), one JSON file per message:
  {"to": "...", "subject": "...", "body": "..."}
Sender: PWX_MAIL_FROM (default "PW Exchange <no-reply@example.com>"). The envelope sender
(msmtp -f) and the Message-ID domain come from its address; the outbox's "from" is ignored.
Sent files are deleted. A message that fails 5 times moves to failed/.
"""
import email.utils
import json
import os
import re
import stat
import subprocess
import sys
from email.message import EmailMessage
import pathlib

OUTBOX = os.environ.get('PWX_OUTBOX', '/var/spool/pw-exchange')
ADDR = re.compile(r'^[^@\s<>,;"\\]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$')
MAX_PER_RUN = 50
FROM = os.environ.get('PWX_MAIL_FROM', 'PW Exchange <no-reply@example.com>').strip()
FROM_ADDR = email.utils.parseaddr(FROM)[1]
FROM_DOMAIN = FROM_ADDR.rsplit('@', 1)[-1]


def flat(s, n):
    return ' '.join(str(s).split())[:n]          # no CR/LF can reach a header


def main():
    if any(c in FROM for c in '\r\n') or not ADDR.match(FROM_ADDR):
        sys.exit('PWX_MAIL_FROM is not a usable sender: ' + repr(FROM)[:200])
    if not os.path.isdir(OUTBOX):
        return
    failed_dir = os.path.join(OUTBOX, 'failed')
    names = sorted(n for n in os.listdir(OUTBOX) if n.endswith('.json'))[:MAX_PER_RUN]
    for n in names:
        path = os.path.join(OUTBOX, n)
        m = None
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue                            # whoever writes the outbox can plant links: plain files only
            m = json.loads(pathlib.Path(path).read_text())
            to = str(m['to']).strip()
            if not ADDR.match(to):
                raise ValueError('bad address')
            msg = EmailMessage()
            msg['From'] = FROM                      # set by the unit: whoever writes the outbox can't pick the sender
            msg['To'] = to
            msg['Subject'] = flat(m.get('subject', 'PW Exchange'), 160)
            msg['Date'] = email.utils.formatdate(localtime=True)
            msg['Message-ID'] = email.utils.make_msgid(domain=FROM_DOMAIN)
            msg['Auto-Submitted'] = 'auto-generated'
            msg.set_content(str(m.get('body', ''))[:20000])
            r = subprocess.run(['/usr/bin/msmtp', '-t', '-f', FROM_ADDR], input=msg.as_bytes(),  # noqa: S603  fixed argv, no shell
                               capture_output=True, timeout=60)
            if r.returncode != 0:
                raise RuntimeError(r.stderr.decode(errors='replace')[:300])
            os.remove(path)
            print('sent', n)
        except Exception as err:
            try:
                tries = int(m.get('tries', 0)) + 1 if isinstance(m, dict) else 5
            except (TypeError, ValueError):
                tries = 5
            print('failed', n, tries, repr(err)[:300], file=sys.stderr)
            try:
                if tries >= 5:
                    os.makedirs(failed_dir, exist_ok=True)
                    os.replace(path, os.path.join(failed_dir, n))
                else:
                    m['tries'] = tries
                    fd = os.open(path + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o660)
                    with os.fdopen(fd, 'w') as f:      # O_EXCL: never write through a link planted as the .tmp
                        json.dump(m, f)
                    os.replace(path + '.tmp', path)
            except Exception as err2:
                print('could not update', n, err2, file=sys.stderr)


if __name__ == '__main__':
    main()
