"""Packs Python, the libraries and EviForge for the browser. build.sh starts it, with the folders of the libraries and of the readers."""
import json
import marshal
import shutil
import sys
import urllib.request
import zlib
from compression import zstd
from hashlib import sha256
from importlib.util import MAGIC_NUMBER
from io import BytesIO
from pathlib import Path
from types import CodeType
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parent.parent
WEB, SITE, EVIFORGE, DOWNLOADS = ROOT / 'web', ROOT / 'site', ROOT / 'src/eviforge', ROOT / 'web/downloads'
VERSION = '314.0.8'
PYODIDE = f'https://cdn.jsdelivr.net/pyodide/v{VERSION}/full'
RUNTIME = {
    'pyodide.mjs': '1bb8cc14f9405aaa7cd4e00c12edd0a8539de9cc026618d6ee5a9663f367dc70',
    'pyodide.asm.mjs': '22514b8be6980e28a02c8b1d6387ce8dfe666fc4edf8d547cff5dce29ff4d972',
    'pyodide.asm.wasm': 'e14d49ceca9b4a0e274ea918f3a898de2d3880b6e5573a6cfe1a2267ecc70329',
}
STANDARD_LIBRARY = '2bd3394a145bfbbe5bbc9d9d6ab9136abbb986c6fef6c142b3a2962227aa5c28'
LICENCES = {
    f'Pyodide {VERSION}, https://github.com/pyodide/pyodide': (f'https://raw.githubusercontent.com/pyodide/pyodide/{VERSION}/LICENSE', '1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5'),
    'Python 3.14.2, https://github.com/python/cpython': ('https://raw.githubusercontent.com/python/cpython/v3.14.2/LICENSE', 'b0e25a78cffb43f4d92de8b61ccfa1f1f98ecbc22330b54b5251e7b6ba010231'),
}
# Python needs these before it can open a pack. If a new Pyodide does not start, the module its error names belongs here.
FIRST = set("""__future__ _collections_abc _colorize _opcode_metadata _py_warnings _pyodide _sitebuiltins _ssl _weakrefset abc annotationlib ast asyncio base64 bisect bz2 codecs codeop collections
compression concurrent/__init__ concurrent/futures/__init__ concurrent/futures/_base contextlib contextvars copy copyreg dataclasses dis encodings/__init__ encodings/aliases encodings/cp437 encodings/utf_8
enum fnmatch functools genericpath glob heapq importlib/__init__ importlib/_abc importlib/_bootstrap importlib/_bootstrap_external importlib/abc importlib/machinery importlib/util inspect io json keyword
linecache locale logging/__init__ lzma ntpath opcode operator os pathlib posixpath pyodide random re reprlib selectors shutil signal site socket ssl stat string struct subprocess tempfile textwrap
threading token tokenize traceback types typing unpack warnings weakref zipfile zipimport""".split())
# Nothing here is of use inside a browser tab, or it belongs to other databases and to tests.
LEFT_OUT = tuple("""_pyio _pyrepl/ cProfile compileall doctest ensurepip/ idlelib/ imaplib modulefinder multiprocessing/ pdb pickletools poplib profile pstats pydoc pydoc_data/ trace turtle unittest/ wave wsgiref/
xmlrpc/ anyio/_backends/_trio anyio/pytest_plugin fastapi/.agents/ olefile/olefile2 pydantic/deprecated/ pydantic/experimental/ pydantic/mypy pydantic/v1/ sqlalchemy/dialects/mssql/
sqlalchemy/dialects/mysql/ sqlalchemy/dialects/oracle/ sqlalchemy/dialects/postgresql/ sqlalchemy/ext/ sqlalchemy/testing/ eviforge/ui/ eviforge/cli eviforge/desktop eviforge/desktop_backend eviforge/look eviforge/serving eviforge/terminal eviforge/api/static/app.css
eviforge/api/static/icon.svg eviforge/api/static/js/""".split())


def download(address, checksum):
    """Fetch a file once, and never use one that differs from what was tested."""
    kept = DOWNLOADS / checksum
    data = kept.read_bytes() if kept.is_file() else urllib.request.urlopen(address, timeout=120).read()
    if sha256(data).hexdigest() != checksum:
        raise SystemExit(f'{address} is not the file that was tested')
    DOWNLOADS.mkdir(exist_ok=True)
    kept.write_bytes(data)
    return data


def one_line(code):
    """Let a function forget its line numbers. In the libraries they weigh more than the code."""
    whole, rest = divmod(len(code.co_code) // 2, 8)
    lines = b'\xef\0' * whole + (bytes([0xE7 + rest, 0]) if rest else b'')
    return code.replace(co_linetable=lines, co_consts=tuple(one_line(part) if isinstance(part, CodeType) else part for part in code.co_consts))


def compiled(source, name, own):
    code = compile(source, name, 'exec', dont_inherit=True, optimize=0 if own else 2)
    return marshal.dumps(code if own else one_line(code))


def modules(files):
    """Compile Python, keep the few files that code reads at run time, leave the rest out."""
    for name, data in files:
        path = Path(name)
        stem = name.removesuffix(path.suffix)
        if any(name.startswith(part) if part.endswith('/') else part in (name, stem) for part in LEFT_OUT) or {'__pycache__', 'bin', 'tests'} & set(path.parts):
            continue
        own = path.parts[0] in {'eviforge', 'browser.py', 'unpack.py'}
        if path.suffix == '.py':
            yield f'{stem}.pyc', compiled(data, name, own)
        elif own or path.name.startswith('_pydantic_core'):
            yield name, data


def folder(place, inside=''):
    return [(inside + path.relative_to(place).as_posix(), path.read_bytes()) for path in sorted(place.rglob('*')) if path.is_file()]


def zipped(files):
    """Python can start from a zip file, but only from one that is packed the old way."""
    out = BytesIO()
    with ZipFile(out, 'w') as pack:
        for name, data in files:
            pack.writestr(ZipInfo(name), MAGIC_NUMBER + bytes(12) + data, ZIP_DEFLATED, 9)
    return out.getvalue()


def packed(files):
    return zstd.compress(marshal.dumps(dict(files)), options={zstd.CompressionParameter.compression_level: 22, zstd.CompressionParameter.window_log: 25})


def licences(*places):
    yield 'The browser version of EviForge consists of these parts.'
    for name, (address, checksum) in LICENCES.items():
        yield f'{name}\n\n{download(address, checksum).decode()}'
    for about in sorted(info for place in places for info in place.glob('*.dist-info')):
        texts = [path.read_text('utf-8', 'replace') for path in sorted(about.rglob('*')) if path.is_file() and path.name.upper().startswith(('LICEN', 'COPYING', 'AUTHORS', 'NOTICE'))]
        terms = next((line for line in (about / 'METADATA').read_text('utf-8').splitlines() if line.startswith(('License: ', 'License-Expression: '))), 'The package names no licence')
        yield '\n\n'.join([about.name.removesuffix('.dist-info').replace('-', ' '), *(texts or [terms])])


def main(libraries, readers):
    with ZipFile(BytesIO(download(f'{PYODIDE}/python_stdlib.zip', STANDARD_LIBRARY))) as library:
        python = list(modules((name, library.read(name)) for name in sorted(library.namelist()) if not name.endswith('/')))
    first, rest = [], []
    for name, data in [*python, *modules([('unpack.py', (WEB / 'unpack.py').read_bytes())])]:
        stem = name.removesuffix('.pyc')
        (first if stem in FIRST or stem.split('/')[0] in FIRST else rest).append((name, data))

    runtime = {name: download(f'{PYODIDE}/{name}', checksum) for name, checksum in RUNTIME.items()}
    program = {name: (WEB / name).read_bytes() for name in ('page.js', 'style.css', 'worker.js')}
    program |= dict(folder(WEB / 'pictures', 'pictures/')) | dict(folder(EVIFORGE / 'api/static', 'static/'))
    program |= {'python.zip': zipped(first), 'readers.zst': packed(modules(folder(readers))), 'licences.txt': '\n\n\n'.join(licences(libraries, readers)).encode()}
    program['eviforge.zst'] = packed([*rest, *modules([*folder(libraries), *folder(EVIFORGE, 'eviforge/'), ('browser.py', (WEB / 'browser.py').read_bytes())])])

    pages = {name: (WEB / name).read_text('utf-8') for name in ('index.html', '404.html', 'sw.js')}
    names = {'python/': f'python-{VERSION}/', 'program/': sha256(b''.join(name.encode() + data for name, data in sorted(program.items())) + ''.join(pages.values()).encode()).hexdigest()[:10] + '/'}
    site = {names['python/'] + name: data for name, data in runtime.items()} | {names['program/'] + name: data for name, data in program.items()}

    def travels(name, data):
        """GitHub compresses programs and texts on the way, but no packs."""
        return len(data) if name.endswith(('.zip', '.zst')) else len(zlib.compress(data, 9))

    large = [names['python/'] + 'pyodide.asm.wasm', *(names['program/'] + name for name in ('python.zip', 'eviforge.zst', 'readers.zst'))]
    start = [names['python/'] + 'pyodide.asm.mjs', *large[:-1]]
    sizes = {name.split('/')[1]: [len(site[name]), travels(name, site[name])] for name in start}

    def filled(text, **known):
        for name, value in known.items():
            if f'const {name} = ' not in text:
                raise SystemExit(f'There is no place for {name}')
            text = text.replace(f'const {name} = [];', f'const {name} = {json.dumps(value)};')
        for short, name in names.items():
            text = text.replace(short, name)
        return text.encode()

    worker = names['program/'] + 'worker.js'
    site[worker] = filled(site[worker].decode(), sizes=list(sizes.items()))
    later = [*large, *(name for name in site if '/pictures/' in name or name.endswith('.txt'))]
    site |= {name: filled(pages[name]) for name in ('index.html', '404.html')}
    site['sw.js'] = filled(pages['sw.js'], files=sorted(set(site) - set(later)), later=later)

    shutil.rmtree(SITE, ignore_errors=True)
    for name, data in site.items():
        path = SITE / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for name, (whole, sent) in sizes.items():
        print(f'{sent:>10,} bytes on the way, {whole:>10,} unpacked  {name}')
    print(f'{sum(sent for _, sent in sizes.values()):>10,} bytes until the case is open')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
