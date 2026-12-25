# EviForge

A forensics workspace that stays on your own machine.

Give it a packet capture, a log or a disk image. It keeps a verified copy, writes down who touched it and when, and runs the analysis on the copy.

![Three pieces of evidence in a case, each with its hash](docs/evidence.png)

**[Try it in your browser](https://xxxxxxxxxx8.github.io/EviForGe/)** with a small invented case: an invoice, a late click and a bakery that should have gone to bed. Files you add there stay on your computer.

## What it does

- **Looks after the evidence.** Every file is hashed with MD5 and SHA-256, copied, then hashed again. If the two do not match, the copy is thrown away.
- **Remembers what happened.** Each custody entry contains the hash of the entry before it, so a changed line breaks the chain.
- **Runs the first steps for you.** Examine a file, and the modules below that fit it do their work.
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

On Python 3.14, pip builds `yara-python` on your computer and needs a C compiler for it. Python 3.11 to 3.13 do not.

Open <http://127.0.0.1:8000/web> and log in as `admin`. The first page asks you to confirm that you are allowed to examine the evidence.

If you would rather use Docker, copy `.env.example` to `.env`, set the password there, and run `docker compose up -d --build`.

There is also a desktop version: `pip install -e '.[desktop]'`, then `eviforge-desktop`.

## Modules

| Module | What it gives you |
|---|---|
| `inventory` | What the file is, and every file inside an archive |
| `triage` | First impression: real type, honest name, packed or not |
| `email` | Who really sent a mail, where its links lead and what is attached |
| `browser` | Visits, searches, downloads and saved logins of Chrome, Firefox and Safari |
| `logs` | Break-in attempts in the logs of Linux and of web servers |
| `pcap` | Who talked to whom, what was looked up, sent, downloaded or scanned |
| `evtx` | Windows event logs in words: logons, services, cleared logs, PowerShell |
| `registry` | Startup programs, USB sticks, typed addresses and accounts in Windows registry files |
| `disk` | Files on a disk image or USB stick, including deleted ones |
| `program` | What a program can do, when it was built and whether it hides its code |
| `macros` | Code and traps in Office documents and PDF files |
| `parse_text` | The words in a document, a PDF or a web page, ready to search |
| `exif` | What a picture or document says about its author, device, place and date |
| `strings` | Readable text hidden in a file, also the kind Windows writes |
| `bulk` | Addresses, accounts, card numbers and secrets anywhere in the raw data |
| `yara` | Known patterns of malware, web shells and ransom notes |
| `carve` | Files hidden or lost inside other data, cut out and saved |
| `verify` | Proof that the stored copy still matches its hashes |
| `timeline` | Everything that happened in the case, in order, as JSON and CSV |
| `report` | A report of the whole case for reading and printing |

They need no other program. If ExifTool is installed, `exif` reads more kinds of pictures, and `EVIFORGE_TIKA_URL` can name an Apache Tika server that reads more kinds of documents. That server gets the whole file.

## Settings

EviForge reads environment variables, or a `.env` file in the folder you start it from.

| Variable | Default | Meaning |
|---|---|---|
| `EVIFORGE_ADMIN_PASSWORD` | none | Password of the first admin account |
| `EVIFORGE_SECRET_KEY` | made on first start | Signs the logins. Kept in `secret.key` in the data folder |
| `EVIFORGE_DATA_DIR` | `./.eviforge` | Where the database and the evidence live |
| `EVIFORGE_BIND_HOST` | `127.0.0.1` | Change it only if other computers must reach the app |
| `EVIFORGE_JOB_EXECUTION` | `auto` | `inline` runs jobs in the app, `queue` sends them to Redis workers |

The full list is in [`.env.example`](.env.example). To put it on a server, use [`docker-compose.prod.yml`](docker-compose.prod.yml), which adds HTTPS, Redis and a worker that cannot reach the internet. Write the name of your server into `.env` as `DOMAIN_NAME` first.

## API

Everything the web page does goes through the API, so you can script it. The documentation is at <http://127.0.0.1:8000/api/docs> while the app runs.

```bash
API=http://127.0.0.1:8000/api
TOKEN=$(curl -s $API/auth/token -d username=admin --data-urlencode "password=$EVIFORGE_ADMIN_PASSWORD" | jq -r .access_token)
CASE=$(curl -s $API/cases -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"name": "Night traffic"}' | jq -r .id)
curl -s $API/cases/$CASE/evidence/upload -H "Authorization: Bearer $TOKEN" -F file=@capture.pcap
```

## The browser version

[`web`](web) runs this same Python code inside a browser tab with [Pyodide](https://pyodide.org/). A service worker hands every request of the page to it, so there is no server at all. `yara` skips itself there.

```bash
web/build.sh
python3 -m http.server --directory site
```

Your own copy has the invented case too. A button on the page with all cases opens it.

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
| `src/eviforge/rules` | YARA rules. Your own go into a folder `rules` inside the data folder |
| `web` | The browser version |

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to write a module and how a finding should read.

## Good reading

- [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final), how forensics fits into incident response
- [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227), what to collect first and how to keep it
- [Writing YARA rules](https://yara.readthedocs.io/)
- [`tshark` manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [MITRE ATT&CK](https://attack.mitre.org/), names for what you find

Use it only on systems and data you are allowed to examine. [SECURITY.md](SECURITY.md) explains what this project will not do, and how to report a hole.

## Licence

EviForge is under the [MIT licence](LICENSE). Use it, change it and pass it on, as long as the licence text stays with it. The Barlow fonts inside keep their own open licence, the [SIL Open Font License](src/eviforge/api/static/fonts/LICENCE.txt).
