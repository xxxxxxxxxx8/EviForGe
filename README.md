# EviForge

A forensics workspace that stays on your own machine. Give it a strange mail, a log, a packet capture or a disk image, and it tells you in plain words what happened, when it happened and how it knows.

<p><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/darkroom.png">
  <img src="docs/case.png" alt="A case in EviForge. Six numbered markers stand for six files, a black and white scale shows when things happened, and the findings are sorted by how serious they look. The first one says: 203.0.113.50 got in as sam after 35 wrong passwords.">
</picture></p>

**[Try it in your browser](https://xxxxxxxxxx8.github.io/EviForGe/)** with a small invented case: an invoice, a late click and a bakery that should have gone to bed.

## Start it

### Without installing anything

Open [the demo](https://xxxxxxxxxx8.github.io/EviForGe/). It is the real program, running inside the browser tab. Files that you add there stay on your computer, and everything is gone when you close the tab. Only the YARA rules are missing.

### With uv or pip

You need git, and Python 3.11 or newer. [uv](https://docs.astral.sh/uv/getting-started/installation/) brings Python along.

```bash
uv tool install --python 3.13 git+https://github.com/xxxxxxxxxx8/EviForGe
```

The same with pip:

```bash
python3 -m venv ~/eviforge
. ~/eviforge/bin/activate
pip install git+https://github.com/xxxxxxxxxx8/EviForGe
```

With Python 3.14, pip needs a C compiler, because one library has no ready-made package for it yet. Python 3.11 to 3.13 do not.

Then try the invented case, or start with your own:

```bash
eviforge demo
eviforge serve
```

Both open your browser. What you do in the demo is gone when you stop it. `serve` keeps your cases in the folder `.eviforge`, right where you started it. The first time, it prints an address with a code that works once. Open that address to choose your name and your password.

There is a desktop app too. It needs one more library:

```bash
uv tool install --python 3.13 "eviforge[desktop] @ git+https://github.com/xxxxxxxxxx8/EviForGe"
eviforge-desktop
```

### In a container

You need Docker with Compose 2.24 or newer.

```bash
git clone https://github.com/xxxxxxxxxx8/EviForGe.git
cd EviForGe
docker compose up
```

Here, too, the first start prints an address with a code. Only your own computer can reach the server. It runs without root and cannot change its own system, and your cases are kept in the volume `eviforge_eviforge`.

### On a server, for a team

A second set-up adds HTTPS and a worker that opens the evidence where there is no way to the internet. The server needs a name that leads to it, and the ports 80 and 443.

```bash
cp .env.example .env
echo DOMAIN_NAME=cases.example.org >> .env
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml logs server
```

The last command shows the code. Open `/web/setup` under the name of your server and paste it there.

### Update

`uv tool upgrade eviforge` fetches the newest state. With pip, install again with `--force-reinstall`, because `--upgrade` does nothing as long as the version number stays the same. For a container, run `git pull` and then the same `docker compose` command as before, with `--build` at its end. Your cases stay.

## From a file to a report

![Three ways lead into one folder on your computer. In it, the modules read a verified copy of each file and turn it into findings, while the custody log grows. A report and an export come out. The list below explains the six numbers.](docs/parts.svg)

1. **Three ways in.** The pages in your browser, the desktop app and the command line work on the same folder. You can start in one and go on in another.
2. **A verified copy.** EviForge hashes a file with MD5 and SHA-256, copies it, and hashes the copy. If the two do not match, the copy is thrown away. After that, only the copy is used, and it is read-only.
3. **Modules.** Every module that knows this kind of file has a look at it. They work in a process of their own, with a limit for time and memory. So a file that was made to crash a program ends one job and not the server.
4. **Findings** say what happened, how EviForge knows and how serious it looks. You confirm them, dismiss them or add your own. Everything that has a time stands on one timeline, and an address or a hash that turns up in several files connects them.
5. **The custody log** notes who did what, and when.
6. **The report** is one HTML file to read or to print. **The export** is a ZIP with the report, all results, the timeline, the custody log and a list of checksums.

<img src="docs/timeline.png" width="49%" alt="The timeline of the invented case, minute by minute, from the mail at 02:11 on. Findings stand between the other events."> <img src="docs/report.png" width="49%" alt="The first page of the report: what was examined, who confirmed the authorisation, how many findings there are, and then the findings themselves.">

## What it reads and what you learn

EviForge looks at the content of a file and does not trust its name. These modules start when they fit:

| Module | Reads | What you learn |
|---|---|---|
| `inventory` | Any file | What it is, and what lies in a ZIP, TAR, gzip, bzip2 or xz archive. Warns of archives that write outside their folder or explode when unpacked |
| `triage` | Any file | Whether the name fits the content, and whether it is packed or encrypted |
| `email` | Mails and mailboxes, such as `.eml` and `.mbox` | Imitated senders, replies that go to somebody else, links that lie about where they lead, failed SPF, DKIM and DMARC checks. Saves the attachments |
| `browser` | The history, downloads, logins and cookies of Chrome, Firefox and Safari | Visits, searches and downloads, and which of those can run |
| `logs` | `auth.log`, `syslog` and the access logs of web servers | Guessed passwords, new accounts and administrators, attacks like SQL injection or Log4Shell, scanners, web shells |
| `pcap` | Packet captures (`.pcap`, `.pcapng`) | Who talked to whom. Passwords in plain text, downloaded programs, port scans, programs that call home, data that leaves through DNS |
| `evtx` | Windows event logs | Logons, guessed passwords, cleared logs, hidden PowerShell, remote control, new services, tasks and accounts |
| `registry` | `NTUSER.DAT`, `SYSTEM`, `SOFTWARE`, `SAM` and `Amcache.hve` | What starts with Windows, USB sticks, typed addresses, accounts, programs in strange places |
| `disk` | Raw images and EnCase `.E01` files with FAT, exFAT, NTFS or ext2 to ext4 | All files. Brings back deleted ones, and names those that came from the internet or hide what they are |
| `program` | Windows and Linux programs, Windows shortcuts | What it is able to do, when it was built, whether it hides its code |
| `macros` | Office, OpenDocument, RTF and PDF files | Macros, programs inside, things that load from elsewhere, JavaScript |
| `parse_text` | Office, OpenDocument, PDF, RTF, HTML and text | The words, ready to search |
| `exif` | Pictures, PDF and Office files | Author, device and dates, and where a photo was taken |
| `strings` | Everything that is not plain text | The readable text inside, and commands, also those hidden in base64 |
| `bulk` | Any file | Card and account numbers, passwords and keys, addresses of people and computers |
| `yara` | Any file | Known patterns of malware, web shells and ransom notes, from the rules inside and your own |
| `carve` | Disk images, pictures, programs and unknown data | Files that are hidden or lost inside other data, cut out and saved |
| `verify` | A stored copy, when you ask for it | Whether it still is the file that you added |
| `timeline` | The whole case | Everything that happened, in order, as JSON and CSV |
| `report` | The whole case | Everything above on a few pages, as one HTML file for reading and printing |

They need no other program. If [ExifTool](https://exiftool.org/) is installed, `exif` reads more kinds of files with it. `EVIFORGE_TIKA_URL` can name an [Apache Tika](https://tika.apache.org/) server for more kinds of documents, and that server gets the whole file.

Your own YARA rules go into the folder `rules` inside `.eviforge`. [This page](src/eviforge/rules/README.md) shows what a rule can tell the reader.

## What the custody log proves

Every entry carries the hash of the one before it, and the database remembers the newest one. So the check notices when

- somebody changed, removed or added an entry, also at the end of the log
- a copy is no longer the file that you added

It does not prove

- who sat at the keyboard, because the log knows accounts and not people
- where a file came from, or that it was genuine before you added it
- that the clock of the computer was right
- that nobody wrote the log and the database anew. Whoever controls the computer can do that. So the report prints the hash of the last entry. Keep it somewhere else, on paper or in a mail to a colleague, and you can compare it later

`eviforge verify` checks a case or an export. The other side does not even need EviForge for the files in an export: `sha256sum -c SHA256SUMS`, in the unpacked folder, compares them all.

## The command line

One question about one file needs no case. `look` keeps nothing:

```console
$ eviforge look auth.log
Level     File      Finding
critical  auth.log  203.0.113.50 got in as sam after 35 wrong passwords
                    The guessing started at 02:20:00 and worked at 02:27:11. Then sam ran as
                    root: /usr/bin/cp till.csv /tmp
                    2026-03-14 02:27:11

What happened, in UTC  File
2026-03-14 02:20:00    auth.log  203.0.113.50 starts guessing passwords
2026-03-14 02:27:11    auth.log  sam logged in from 203.0.113.50 with a password
2026-03-14 02:27:38    auth.log  sam ran as root: /usr/bin/cp till.csv /tmp

1 finding in 1 file: 1 critical.
```

A whole case works without the browser too:

```bash
eviforge case new "Night traffic"
eviforge case add night auth.log night.pcap --examine
eviforge case findings night
eviforge case timeline night --important
eviforge case report night
eviforge case export night
eviforge verify Night-traffic.zip
```

A case answers to its number, its name, or a part of the name that no other case has. These are all commands. Each one starts with `eviforge`:

| Command | What it does |
|---|---|
| `look` | Examines files at once. The exit code is 0 when nothing was found, 1 when something was, and 2 when a file could not be examined |
| `demo` | Opens the invented case |
| `serve` | Starts the pages and opens your browser |
| `case` | `new`, `list`, `add`, `examine`, `findings`, `timeline`, `report` and `export` |
| `verify` | Checks a ZIP, a folder, a custody log or a case, and names everything that does not fit |
| `api` | Starts the server without a browser, for scripts and services |
| `user` | `add`, `list` and `password`, for the accounts |
| `doctor` | Says what is missing on this computer |
| `ack`, `ack-set`, `ack-status` | Print, confirm and check the authorisation, for scripts |

`--help` explains the options of each one. In a pipe, the output is one line for each result with tabs in between, and many commands know `--json`. Everything that the pages do goes through an HTTP API as well. While the server runs, its description is at `http://127.0.0.1:8000/api/docs`.

## Settings

EviForge works without any. If you want something else, set environment variables, or write them into a file `.env` in the folder where you start it. [`.env.example`](.env.example) is a good beginning.

| Variable | Without it | What it does |
|---|---|---|
| `EVIFORGE_DATA_DIR` | `./.eviforge` | The folder for cases, copies and the database |
| `EVIFORGE_BIND_PORT` | `8000` | The port of the server |
| `EVIFORGE_BIND_HOST` | `127.0.0.1` | The address it listens on. Change it only if other computers have to reach it |
| `EVIFORGE_ADMIN_PASSWORD` | none | With a password here, the first account exists from the beginning and nobody needs a code |
| `EVIFORGE_ADMIN_USERNAME` | `admin` | The name of that account |
| `EVIFORGE_IMPORT_DIR` | `/import` or `./import` | Files in this folder can be added without an upload, which is better for large images |
| `EVIFORGE_MAX_UPLOAD_BYTES` | 1 GiB | The largest upload. The page with the settings can change it too |
| `EVIFORGE_JOB_MAX_MB` | `2048` | The memory for one job, on Linux |
| `EVIFORGE_JOB_TIMEOUT_SECONDS` | `900` | The time for one job |
| `EVIFORGE_YARA_RULES_DIR` | none | One more folder with YARA rules |
| `EVIFORGE_TIKA_URL` | none | An Apache Tika server. It gets the whole document |

<details>
<summary>All the others</summary>

| Variable | Without it | What it does |
|---|---|---|
| `EVIFORGE_VAULT_DIR` | `vault` in the data folder | The folder for the copies and results alone |
| `EVIFORGE_DATABASE_URL` | SQLite in the data folder | Another database. `postgresql+psycopg://` needs the extra `postgres` |
| `EVIFORGE_REDIS_URL` | none | A Redis server that hands jobs to workers. Start one with `python -m eviforge.worker` |
| `EVIFORGE_JOB_EXECUTION` | `auto` | `process` runs jobs next to the server, `queue` gives them to Redis, `inline` runs them inside the server. `auto` takes Redis if it answers, and a process if not |
| `EVIFORGE_MAX_ARTIFACT_PREVIEW_BYTES` | 1 MiB | The largest result that the pages show. Larger ones have to be saved first |
| `EVIFORGE_ENFORCE_ENV_ADMIN` | `1` | Sets the password of the first account again at every start. `0` leaves it alone |
| `EVIFORGE_SETUP_TOKEN` | a new one at every start | The code for the first account |
| `EVIFORGE_SETUP_ENABLED` | `0` | `1` lets anybody who reaches the server create the first account without a code |
| `EVIFORGE_SECRET_KEY` | made at the first start | Signs the sign-ins. It is kept in `secret.key` in the data folder |
| `EVIFORGE_LOGIN_RATE_LIMIT` | `25` | How often one address may try to sign in before it has to wait |
| `EVIFORGE_LOGIN_RATE_WINDOW_SECONDS` | `300` | The time in which those tries are counted |
| `EVIFORGE_COOKIE_SECURE` | `0` | `1` sends the cookie over HTTPS only |
| `EVIFORGE_COOKIE_SAMESITE` | `lax` | The SameSite rule of the cookie |
| `EVIFORGE_TRUST_PROXY` | `0` | `1` believes a proxy in front when it says who the visitor is |
| `EVIFORGE_ENABLE_FACECHECK_SERVICE` | off | `1` asks the photo removal service of FaceCheck whether it is there, for the page about privacy requests |
| `EVIFORGE_FACECHECK_API_URL` | none | The address of that service |
| `EVIFORGE_FACECHECK_API_KEY` | none | Your key for it |
| `EVIFORGE_DEBUG` | none | `1` shows the whole traceback when a command fails |
| `DOMAIN_NAME` | none | Only for `docker-compose.prod.yml`: the name of your server |
| `IMPORT_FOLDER` | `./import` | Only for `docker-compose.prod.yml`: the import folder on the server |

</details>

## What it cannot do

- **Findings are hints.** A module can overlook something, and it can be wrong. Before a finding goes to court, a person and a second program should agree with it.
- **It does not collect evidence.** It reads files that you already have. [RFC 3227](https://www.rfc-editor.org/rfc/rfc3227) says what to save first and how.
- **It does not read memory dumps**, encrypted disks, or EnCase images in several parts. Convert the disks of virtual machines first: `qemu-img convert -O raw disk.vmdk disk.img`.
- **It does not hide the cases.** They are not encrypted, and everybody who can sign in sees all of them.
- **It is tested on Linux only.** Nobody has tried macOS or Windows yet. The memory limit for jobs does not work there.

## Work on the code

```bash
git clone https://github.com/xxxxxxxxxx8/EviForGe.git
cd EviForGe
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[test]"
python -m pytest
```

| Folder | What is in it |
|---|---|
| `src/eviforge/modules` | One file for each module |
| `src/eviforge/core` | Cases, copies, custody, jobs, accounts |
| `src/eviforge/api` | The pages and the API |
| `src/eviforge/ui` | The desktop app |
| `src/eviforge/rules` | The YARA rules |
| `web` | The browser version. `web/build.sh` packs the same Python code for [Pyodide](https://pyodide.org/), and a service worker plays the server |

[CONTRIBUTING.md](CONTRIBUTING.md) shows how to write a module and how a finding should read.

Good to read: [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) on forensics in incident response, [MITRE ATT&CK](https://attack.mitre.org/) for the names of what you find, and [Writing YARA rules](https://yara.readthedocs.io/).

## Before you use it

Examine only what you are allowed to examine: your own devices, or those of somebody who agreed to it, best in writing. EviForge asks for your word once, and the report says who gave it and when. [SECURITY.md](SECURITY.md) says what it protects you from and what not, what it will never do, and how to report a hole.

## Licence

EviForge is under the [MIT licence](LICENSE). Use it, change it and pass it on, as long as the licence text stays with it. The Barlow fonts inside keep their own open licence, the [SIL Open Font License](src/eviforge/api/static/fonts/LICENCE.txt).
