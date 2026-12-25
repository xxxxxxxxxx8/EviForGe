"""Runs EviForge inside a browser tab, where there is no server, no job queue and no second thread."""
import json
import os
import re
import signal
import sys
from functools import lru_cache
from types import SimpleNamespace

import anyio.to_thread
import httpx
from passlib.context import CryptContext

import sample

SERVER = 'http://127.0.0.1:8000'
IMPORT_FOLDER = os.environ.setdefault('EVIFORGE_IMPORT_DIR', '/import')
CASE = 'The invoice that came at night'
LINK = re.compile(r'''(?<=["'`])/(?=(?:web|api|static)\b)''')

os.environ.setdefault('EVIFORGE_DATA_DIR', '/eviforge')
os.environ.update(
    EVIFORGE_JOB_EXECUTION='inline',
    EVIFORGE_LOGIN_RATE_LIMIT='0',
    EVIFORGE_ADMIN_USERNAME='demo',
    EVIFORGE_ADMIN_PASSWORD='demo',
    EVIFORGE_SECRET_KEY='every tab is its own server, so this key guards nothing',
)


def offline(*args, **options):
    raise ConnectionError('there is nothing to connect to inside a browser tab')


sys.modules['redis'] = SimpleNamespace(Redis=SimpleNamespace(from_url=offline))
sys.modules['rq'] = SimpleNamespace(Queue=offline, Worker=offline)
sys.modules['requests'] = SimpleNamespace(get=offline, put=offline)
if not hasattr(signal, 'alarm'):
    signal.alarm = lambda seconds: 0


async def run_here(function, *args, **options):
    return function(*args)


anyio.to_thread.run_sync = run_here

from eviforge.core import db  # noqa: E402

db.create_session_factory = lru_cache(db.create_session_factory)

from eviforge.api.main import app  # noqa: E402
from eviforge.api.routes import auth, cases  # noqa: E402
from eviforge.config import ACK_TEXT  # noqa: E402
from eviforge.core import auth as accounts, jobs  # noqa: E402

# Python in the browser cannot do PBKDF2, and the only password here is printed on the page.
accounts.pwd_context = CryptContext(['plaintext'])
auth.ACCESS_TOKEN_EXPIRE_MINUTES = 7 * 24 * 60
cases.execute_job_inline = lambda job, **options: jobs.execute_job_inline(job, async_mode=False)
client = httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=SERVER, headers={'X-EviForge': '1'})
prefix = ''


async def call(path, **body):
    reply = await client.post(path, **body)
    reply.raise_for_status()
    return reply.json()


async def start(address):
    """Opens the sample case. All pages will live under the given address."""
    global prefix
    prefix = address
    await app.router.lifespan_context(app).__aenter__()
    sample.make(IMPORT_FOLDER)
    await call('/api/auth/ack', json={'text': ACK_TEXT, 'actor': 'demo'})
    token = (await call('/api/auth/token', data={'username': 'demo', 'password': 'demo'}))['access_token']
    case = (await call('/api/cases', json={'name': CASE}))['id']
    for name, modules in {'overdue.eml': ['email'], 'History': ['browser'], 'invoice-4471.bin': ['strings', 'triage']}.items():
        evidence = (await call(f'/api/cases/{case}/evidence', json={'filename': name}))['id']
        for module in modules:
            await call(f'/api/cases/{case}/jobs', json={'module': module, 'evidence_id': evidence})
    return json.dumps({'token': token, 'page': f'{prefix}/web/cases/{case}'})


async def answer(method, path, headers, body):
    """Returns the status, the headers as JSON, and the content."""
    reply = await client.request(method, path, headers=json.loads(headers), content=bytes(body))
    kept = {name: value for name, value in reply.headers.items() if name not in {'content-length', 'set-cookie'}}
    if kept.get('location', '').startswith('/'):
        kept['location'] = prefix + kept['location']
    content = reply.content
    if path.startswith(('/web', '/api/docs')) and 'text/html' in kept.get('content-type', ''):
        content = LINK.sub(f'{prefix}/', reply.text).encode()
    elif '/artifacts/file' in path and reply.is_success:
        found = reply.json()
        content = json.dumps(found | {'download_url': prefix + found['download_url']}).encode()
    return reply.status_code, json.dumps(kept), content
