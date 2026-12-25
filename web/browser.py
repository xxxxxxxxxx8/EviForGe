"""Runs EviForge inside a browser tab, where there is no server, no second process and no thread."""
import json
import os
import re
import signal
import sys
import traceback
from contextlib import suppress
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote

import anyio.to_thread

os.environ.setdefault('EVIFORGE_DATA_DIR', '/eviforge')
os.environ.setdefault('EVIFORGE_IMPORT_DIR', '/import')
os.environ.update(
    EVIFORGE_JOB_EXECUTION='inline',
    EVIFORGE_LOGIN_RATE_LIMIT='0',
    EVIFORGE_ADMIN_USERNAME='demo',
    EVIFORGE_ADMIN_PASSWORD='demo',
    EVIFORGE_SECRET_KEY='each tab is a server of its own, so this key guards nothing',
    EVIFORGE_REDIS_URL='none, this tab does one job after the other',
    PYDANTIC_DISABLE_PLUGINS='__all__',
)


def offline(*args, **options):
    raise ConnectionError('A browser tab cannot connect to other computers')


class Passwords:
    """passlib is slow on purpose. This lock has nothing to guard, so a plain hash will do."""
    def __init__(self, **options): pass
    def hash(self, password): return sha256(password.encode()).hexdigest()
    def verify(self, password, known): return self.hash(password) == known


sys.modules['redis'] = SimpleNamespace(Redis=SimpleNamespace(from_url=offline))
sys.modules['rq'] = SimpleNamespace(Queue=offline, Worker=offline)
sys.modules['requests'] = SimpleNamespace(get=offline, put=offline, RequestException=OSError)
sys.modules['passlib'] = SimpleNamespace()
sys.modules['passlib.context'] = SimpleNamespace(CryptContext=Passwords)
sys.modules['ecdsa'] = sys.modules['ecdsa.ecdsa'] = SimpleNamespace(int_to_string=None)
sys.modules['jose.backends.ecdsa_backend'] = SimpleNamespace(ECDSAECKey=None)
sys.modules['hexdump'] = SimpleNamespace(hexdump=lambda data, result='return': bytes(data).hex(' '))
if not hasattr(signal, 'alarm'):
    signal.alarm = lambda seconds: 0


async def run_here(function, *args, **options):
    return function(*args)


anyio.to_thread.run_sync = run_here
# FastAPI brings models for a description of the API that nobody reads here. Built only when needed, they save a quarter of its start.
with suppress(ImportError):
    from pydantic._internal._config import config_defaults
    config_defaults['defer_build'] = True

from eviforge.core import jobs  # noqa: E402

jobs.execute_job_inline = lambda job, **options: None

from eviforge import sample  # noqa: E402
from eviforge.api.main import app  # noqa: E402
from eviforge.api.routes import auth  # noqa: E402
from eviforge.config import ACK_TEXT, load_settings  # noqa: E402
from eviforge.core.db import create_session_factory  # noqa: E402
from eviforge.core.models import Evidence, Job, JobStatus  # noqa: E402
from eviforge.modules.yara import YaraModule  # noqa: E402
from eviforge.worker import ensure_modules_registered, execute_module_task  # noqa: E402

LINK = re.compile(r'''(?<=["'`])(?<!next=")/(web|api|static)\b''')
HERE = '127.0.0.1:8000'
places = {}
login = ''
auth.ACCESS_TOKEN_EXPIRE_MINUTES = 7 * 24 * 60


def no_yara(self, path, out, **options):
    raise RuntimeError('YARA has no version for browsers, so this demo cannot run it. On your own computer EviForge brings the rules along.')


YaraModule.look = no_yara
YaraModule.fits = lambda self, kind: False
YaraModule.description = 'Known patterns of malware. Not in this demo, because YARA has no version for browsers'


async def ask(method, path, headers=(), body=b''):
    global login
    place, _, query = path.partition('?')
    # The program and its pages share one tab. Browsers hide these headers from a service worker, so they are written here.
    known = {name.lower(): value for name, value in headers} | {'cookie': login, 'host': HERE, 'origin': f'http://{HERE}', 'x-eviforge': '1'}
    # Older versions of the protocol wait for the visitor to hang up, which never happens here.
    scope = {'type': 'http', 'asgi': {'version': '3.0', 'spec_version': '2.4'}, 'http_version': '1.1', 'scheme': 'http', 'method': method, 'path': unquote(place), 'raw_path': place.encode(),
             'query_string': query.encode(), 'root_path': '', 'headers': [(name.encode(), value.encode('latin-1', 'replace')) for name, value in known.items()], 'client': ('this tab', 0), 'server': ('127.0.0.1', 8000)}
    status, answered, content = 500, {}, []

    async def receive():
        return {'type': 'http.request', 'body': body, 'more_body': False}

    async def send(message):
        nonlocal status
        global login
        if message['type'] == 'http.response.body':
            return content.append(message.get('body', b''))
        status = message['status']
        for name, value in ((name.decode(), value.decode('latin-1')) for name, value in message['headers']):
            if name == 'set-cookie':
                login = '' if 'max-age=0' in value.lower() else value.partition(';')[0]
            elif name != 'content-length':
                answered[name] = value

    try:
        await app(scope, receive, send)
    except Exception:
        traceback.print_exc()
    return status, answered, b''.join(content)


async def call(path, body, kind='application/json'):
    status, _, content = await ask('POST', path, [('content-type', kind)], body)
    if status != 200:
        raise RuntimeError(content.decode())


async def start(address, files):
    """Sign in, open the sample case and say where it is. Nothing is examined before somebody looks."""
    places.update(web=address, api=address, static=files)
    await app.router.lifespan_context(app).__aenter__()
    await call('/api/auth/token', b'username=demo&password=demo', 'application/x-www-form-urlencoded')
    await call('/api/auth/ack', json.dumps({'text': ACK_TEXT}).encode())
    folder = Path(os.environ['EVIFORGE_IMPORT_DIR'])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'price list.docx').write_bytes(sample.price_list())
    ensure_modules_registered()
    with create_session_factory(load_settings().database_url)() as session:
        case, _ = sample.open_sample(session, load_settings(), actor='demo')
        return f'{address}/web/cases/{case.id}'


def waiting():
    """The job that waits longest: its number, the module and the file."""
    with create_session_factory(load_settings().database_url)() as session:
        job = session.query(Job.id, Job.tool_name, Evidence.path).outerjoin(Evidence, Evidence.id == Job.evidence_id).filter(Job.status == JobStatus.PENDING).order_by(Job.created_at, Job.id).first()
    return [job.id, job.tool_name, Path(job.path or '').name] if job else None


def work(job):
    """Do one job. Says how many findings it brought."""
    return execute_module_task(job).get('preview', {}).get('findings', 0)


async def answer(method, path, headers, body):
    status, answered, content = await ask(method, path, json.loads(headers), bytes(body))
    if answered.get('location', '').startswith('/'):
        answered['location'] = places['web'] + answered['location']
    if path.startswith('/web') and 'text/html' in answered.get('content-type', ''):
        content = LINK.sub(lambda found: places[found[1]] + found[0], content.decode()).encode()
    return status, json.dumps(answered), content
