"""Opens the packs of the browser version. Travels with the first modules of Python itself."""
import marshal
import sys
from compression import zstd
from importlib.machinery import ModuleSpec
from pathlib import Path


class Shelf:
    """Hands out modules that are in memory already. Python could read them from a zip file as well, but that takes a third longer."""

    def __init__(self, files, place):
        self.files, self.place = files, place

    def find_spec(self, name, path=None, target=None):
        stem = name.replace('.', '/')
        for file in (f'{stem}.pyc', f'{stem}/__init__.pyc'):
            if file in self.files:
                spec = ModuleSpec(name, self, origin=f'{self.place}/{file}', loader_state=file)
                spec.has_location = True
                if file.endswith('/__init__.pyc'):
                    spec.submodule_search_locations = [f'{self.place}/{stem}']
                return spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        exec(marshal.loads(self.files.pop(module.__spec__.loader_state)), module.__dict__)


def unpack(data, name):
    files = marshal.loads(zstd.decompress(data.to_py()))
    for path in [path for path in files if not path.endswith('.pyc')]:
        place = Path(f'/{name}', path)
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(files.pop(path))
    sys.meta_path.insert(0, Shelf(files, f'/{name}'))
