# EviForge

A forensics workspace that stays on your own machine.

Give it a packet capture, a log or a disk image. It keeps a verified copy, writes down who touched it and when, and runs the analysis on the copy.

![Three pieces of evidence in a case, each with its hash](docs/evidence.png)

**[Try it in your browser](https://xxxxxxxxxx8.github.io/EviForGe/)** with a small invented case: an invoice, a late click and a bakery that should have gone to bed. Files you add there stay on your computer.

## What it does

- **Looks after the evidence.** Every file is hashed with MD5 and SHA-256, copied, then hashed again. If the two do not match, the copy is thrown away.
- **Remembers what happened.** Each custody entry contains the hash of the entry before it, so a changed line breaks the chain.
- **Runs the first steps for you.** Pick one of the 16 modules below, or run the whole set in one click.
- **Works offline.** No telemetry and no uploads.

![Twelve finished analysis jobs for the case](docs/jobs.png)

## Start it

You need Python 3.11 or newer.

```bash
git clone https://github.com/xxxxxxxxxx8/EviForGe.git
cd EviForGe
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
EVIFORGE_ADMIN_PASSWORD='pick your own' eviforge api
```

Open <http://127.0.0.1:8000/web> and log in as `admin`. The first page asks you to confirm that you are allowed to examine the evidence.

If you would rather use Docker, copy `.env.example` to `.env`, set the password there, and run `docker compose up -d --build`.

There is also a desktop version: `pip install -e '.[desktop]'`, then `eviforge-desktop`.

## Modules

| Module | What it gives you | Extra tool |
|---|---|---|
| `inventory` | Every file, with its size and dates | |
| `verify` | Proof that the evidence still matches its hashes | |
| `strings` | Readable text hidden in binary files | |
| `timeline` | File dates in the order they happened | |
| `triage` | File type and entropy, to spot packed or encrypted files | |
| `yara` | Matches against the rules in `rules/yara` | |
| `pcap` | DNS, HTTP and TLS traffic, and who talked to whom | `tshark` |
| `evtx` | Windows event logs | |
| `registry` | Windows registry hives | |
| `browser` | Chrome and Firefox history | |
| `email` | Messages from EML and MBOX files | |
| `exif` | Metadata inside pictures and documents | `exiftool` |
| `carve` | Files recovered from raw data | `foremost` |
| `bulk` | Emails, addresses and card numbers in raw data | `bulk_extractor` |
| `parse_text` | Text from office documents | Apache Tika |
| `report` | One HTML page that sums up the case | |

`eviforge doctor` tells you which of the extra tools it can find. A module without its tool says so, and the rest keep working.

## Settings

EviForge reads environment variables, or a `.env` file in the folder you start it from.

| Variable | Default | Meaning |
|---|---|---|
| `EVIFORGE_ADMIN_PASSWORD` | none | Password of the first admin account |
| `EVIFORGE_SECRET_KEY` | made on first start | Signs the logins. Kept in `secret.key` in the data folder |
| `EVIFORGE_DATA_DIR` | `./.eviforge` | Where the database and the evidence live |
| `EVIFORGE_BIND_HOST` | `127.0.0.1` | Change it only if other computers must reach the app |
| `EVIFORGE_JOB_EXECUTION` | `auto` | `inline` runs jobs in the app, `queue` sends them to Redis workers |

The full list is in [`.env.example`](.env.example). To put it on a server, use [`docker-compose.prod.yml`](docker-compose.prod.yml), which adds HTTPS and refuses to start without real passwords.

## API

Everything the web page does goes through the API, so you can script it. The documentation is at <http://127.0.0.1:8000/api/docs> while the app runs.

```bash
API=http://127.0.0.1:8000/api
TOKEN=$(curl -s $API/auth/token -d username=admin --data-urlencode "password=$EVIFORGE_ADMIN_PASSWORD" | jq -r .access_token)
CASE=$(curl -s $API/cases -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"name": "Night traffic"}' | jq -r .id)
curl -s $API/cases/$CASE/evidence/upload -H "Authorization: Bearer $TOKEN" -F file=@capture.pcap
```

## The browser version

[`web`](web) runs this same Python code inside a browser tab with [Pyodide](https://pyodide.org/). A service worker hands every request of the page to it, so there is no server at all. Modules that need an extra tool skip themselves there, and so does `yara`.

```bash
web/build.sh
python3 -m http.server --directory site
```

The invented case works in your own copy too. Run `python3 web/sample.py import`, then pick the files on the case page.

## Work on the code

```bash
pip install -e '.[test]'
pytest
```

| Folder | What is in it |
|---|---|
| `src/eviforge/api` | Web pages and API |
| `src/eviforge/core` | Cases, evidence, custody, accounts |
| `src/eviforge/modules` | One file per module |
| `src/eviforge/ui` | Desktop app |
| `rules/yara` | YARA rules. Add your own here |
| `web` | The browser version |

## Good reading

- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), how forensics fits into incident response
- [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227), what to collect first and how to keep it
- [Writing YARA rules](https://yara.readthedocs.io/)
- [`tshark` manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [MITRE ATT&CK](https://attack.mitre.org/), names for what you find

Use it only on systems and data you are allowed to examine. [SECURITY.md](SECURITY.md) explains what this project will not do.
