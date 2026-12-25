# Contributing

Small, finished changes are the easiest ones to take. If you plan something bigger, open an issue first, so that nobody works for nothing.

Real evidence never belongs here: not in the code, not in an issue, not in a picture, not even a small piece of it. Tests invent their own files.

## Set up

You need Python 3.11 or newer. With 3.14 you also need a C compiler, because `yara-python` has no ready-made package for it yet.

```bash
git clone https://github.com/xxxxxxxxxx8/EviForGe.git
cd EviForGe
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
python -m pytest
```

The tests need neither a network nor Redis. Pages, styles and scripts have no build step: change a file in `src/eviforge/api` and load the page again.

## Write a module

A module looks at one file and says what it sees. This one reads a hosts file, where malware likes to send the address of a bank or of a virus scanner somewhere else.

**1. Put it into `src/eviforge/modules/hosts.py`.**

```python
"""Reads a hosts file, which says where a name leads before anybody asks the network."""
from __future__ import annotations

import re
from itertools import islice
from pathlib import Path
from typing import Any

from eviforge.modules.base import FileModule, Skip, count, finding
from eviforge.modules.kinds import Kind

LINE = re.compile(r"\s*([0-9a-fA-F.:]{3,45})\s+([\w.-]{1,253})")
HERE = {"127.0.0.1", "0.0.0.0", "::1", "::"}


class HostsModule(FileModule):
    name = "hosts"
    description = "Names that a hosts file sends somewhere else"

    def fits(self, kind: Kind) -> bool:
        return kind.family == "text"

    def look(self, path: Path, out: Path, **options) -> dict[str, Any]:
        with path.open(encoding="utf-8", errors="replace") as file:
            lines = [line for line in islice(file, 100_000) if line.strip() and not line.startswith("#")]
        pairs = [match.groups() for line in lines if (match := LINE.match(line))]
        if not pairs or len(pairs) < len(lines):
            raise Skip("This is not a hosts file")
        moved = [(name, address) for address, name in pairs if address not in HERE]
        why = "Every program on that computer goes there without asking the network. Find out who set this up."
        return {"summary": f"{count(len(pairs), 'name')}, {len(moved)} leading elsewhere", "names": pairs,
                "findings": [finding(f"{name} leads to {address}", "medium", why, where=name) for name, address in moved]}
```

**2. Add `"hosts.HostsModule"` to `CLASSES` in `src/eviforge/worker.py`.** The order there is the order in which people see the results.

**3. Test it in `tests/test_hosts.py`** with a file that the test writes itself. Test the file that has nothing to hide as well, because a module that cries wolf is worse than none.

```python
import pytest

from eviforge.modules.base import Skip
from eviforge.modules.hosts import HostsModule


def test_a_name_that_leads_elsewhere(tmp_path):
    (tmp_path / "hosts").write_text("# Sam's laptop\n127.0.0.1 localhost\n203.0.113.7 www.bank.example\n")
    seen = HostsModule().look(tmp_path / "hosts", tmp_path / "out")
    assert [item["title"] for item in seen["findings"]] == ["www.bank.example leads to 203.0.113.7"]


def test_a_shopping_list_is_no_hosts_file(tmp_path):
    (tmp_path / "list.txt").write_text("flour\nsalt\n")
    with pytest.raises(Skip):
        HostsModule().look(tmp_path / "list.txt", tmp_path / "out")
```

**4. Add a line to the table in `README.md`.** It has the order of `CLASSES`, and a test compares the two.

What `look` returns becomes the result file of the exhibit. Three keys mean something everywhere: `summary` is one sentence, `findings` come from `finding()`, and `events` for the timeline come from `event()`. Everything else is yours. EviForge picks addresses, domains and hashes out of it by itself and compares them between exhibits.

Please keep to these rules:

- **The file is hostile.** It may be broken, endless or made to fool you. Read a limited amount, and never trust a length, an offset or a name that stands in the file.
- **Nothing gets out.** Do not run anything from the evidence and do not contact any address in it.
- **The evidence stays as it is.** Files that you recover go into the folder `out`, under names of your own choice.
- **Say when it is not your business.** `raise Skip("why")` is a normal answer. Any other exception marks the job as failed, and people will read its text.
- **Times are UTC.** `moment()` writes them down the usual way. If the file does not say which time zone it means, pass `zone_known=False` to `event()`.
- **It also runs in a browser.** The [demo](https://xxxxxxxxxx8.github.io/EviForGe/) uses the same modules, where there are no other programs and no threads.

For a pattern in bytes or text you do not need a module. A [YARA rule](src/eviforge/rules/README.md) is enough.

## How a finding should read

Somebody reads it at the end of a long day, and later perhaps in court.

| | Good | Not so good |
|---|---|---|
| The title says what happened, with names | `203.0.113.50 got in as sam after 35 wrong passwords` | `Brute force detected` |
| The text says how you know, and what to check | `The guessing started at 02:20:00 and worked at 02:27:11.` | `Suspicious activity. Please investigate immediately!` |
| It claims no more than the file shows | `It never got in, at least not in this file.` | `The attack failed.` |

Severity follows the damage, not the technique:

- **critical**: it worked, or the evidence itself cannot be trusted. Somebody got in, a web shell answers, a checksum does not match.
- **high**: there is hardly a harmless explanation. A program calls home every 60 seconds, a name hides its real ending.
- **medium**: it needs a look, but there may be a good reason for it. A new account, a locked archive.
- **low**: good to know. A photo that says where it was taken.

## Send it

One pull request for one thing. Say what changes and how you checked it. A commit message is a short sentence that says what the commit does, such as "Read exFAT disks".

What you send in comes under the [MIT licence](LICENSE), like the rest of EviForge. The Barlow fonts keep their own, the [SIL Open Font License](src/eviforge/api/static/fonts/LICENCE.txt). If you bring in a rule, a list or a piece of code from somewhere else, say where it comes from and check that its licence allows it.

## Make a release

For whoever looks after the repository:

1. Set the version in `src/eviforge/__init__.py`, and write a section with that number as its heading into `CHANGELOG.md`. A test fails as long as that section is missing.
2. Tag the commit with the same number and push the tag: `git tag v1.0.1 && git push origin v1.0.1`.

The rest happens by itself. The tests run once more, then the wheel, the source archive and the image are published. The section of the changelog becomes the text of the release.

The very first release leaves one thing to do by hand, because GitHub keeps a new image private. Open the package `eviforge` on your profile, then its settings, and change the visibility to public. This cannot be undone.
