"""Makes the files of a small invented case to practise on. Usage: python3 web/sample.py folder"""
import os
import random
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from pathlib import Path

NIGHT = datetime(2026, 3, 14, 2, 11, tzinfo=timezone.utc)
CHROME_ZERO = datetime(1601, 1, 1, tzinfo=timezone.utc)
LINK = 'http://files.example.net/invoice-4471'


def mail(path):
    message = EmailMessage()
    message['From'] = 'Flour & Co. Billing <billing@fl0ur-and-co.example>'
    message['To'] = 'Sam <sam@corner-bakery.example>'
    message['Subject'] = 'LAST NOTICE: invoice 4471 is overdue'
    message['Date'] = format_datetime(NIGHT)
    message['Message-ID'] = '<4471@fl0ur-and-co.example>'
    message.set_content(
        'Dear customer,\n\n'
        'your invoice is 30 days late. We stop all flour deliveries this morning\n'
        f'unless you check it tonight: {LINK}\n\n'
        'Flour & Co.\n'
    )
    path.write_bytes(bytes(message))
    return NIGHT


def history(path):
    visits = [
        (-9 * 60, 'https://weather.example.com/tomorrow', 'Weather for tomorrow'),
        (-8 * 60, 'https://recipes.example.org/rye-sourdough', 'Rye sourdough, the slow way'),
        (2, 'https://mail.example.com/inbox', 'Inbox (1)'),
        (3, LINK, 'Your invoice'),
        (6, 'https://search.example.com/?q=invoice+opens+black+window', 'invoice opens black window'),
        (7, 'https://search.example.com/?q=is+flour+and+co+spelled+with+a+zero', 'is flour and co spelled with a zero'),
    ]
    base = sqlite3.connect(path)
    base.execute('CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)')
    for minute, url, title in visits:
        when = (NIGHT + timedelta(minutes=minute) - CHROME_ZERO) // timedelta(microseconds=1)
        base.execute('INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, 1, ?)', (url, title, when))
    base.commit()
    base.close()
    return NIGHT + timedelta(minutes=7)


def download(path):
    noise = random.Random(4471)
    text = b'\0'.join([b'http://files.example.net/hello', b'updater/1.0', b'C:\\Users\\Public\\update.tmp', b'send: till.csv'])
    path.write_bytes(noise.randbytes(30_000) + b'\0' + text + b'\0' + noise.randbytes(12_000))
    return NIGHT + timedelta(minutes=4)


def server_log(path):
    lines = []
    for second in range(0, 420, 12):
        lines.append((second, f'sshd[{3100 + second}]: Failed password for sam from 203.0.113.50 port {40000 + second} ssh2'))
    lines.append((431, 'sshd[3531]: Accepted password for sam from 203.0.113.50 port 40431 ssh2'))
    lines.append((458, 'sudo: sam : TTY=pts/0 ; PWD=/srv/till ; USER=root ; COMMAND=/usr/bin/cp till.csv /tmp'))
    start = NIGHT + timedelta(minutes=9)
    path.write_text(''.join(f'{start + timedelta(seconds=s):%b %d %H:%M:%S} bakery {line}\n' for s, line in lines))
    return start + timedelta(seconds=458)


FILES = {'overdue.eml': mail, 'History': history, 'invoice-4471.bin': download, 'auth.log': server_log}


def make(folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    for name, write in FILES.items():
        path = folder / name
        path.unlink(missing_ok=True)
        changed = write(path).timestamp()
        os.utime(path, (changed, changed))


if __name__ == '__main__':
    make(sys.argv[1])
