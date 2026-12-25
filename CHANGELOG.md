# Changelog

## 1.0.0

This is the first release. EviForge looks at files that may be evidence. It tells you what happened, when it happened and how it knows, and it writes down everything that you do with them.

### What is in it

- **Cases.** Every file gets a number, a verified copy and a place in the custody log. Findings say in a sentence what happened and how serious it looks. Everything that has a time stands on one timeline, and values that turn up in more than one file connect them.
- **Twenty modules.** They read mails, browser histories, logs of Linux and of web servers, packet captures, event logs and registry files of Windows, disk images, programs, Office and PDF documents, and pictures. The [README](https://github.com/xxxxxxxxxx8/EviForGe#readme) has the whole list.
- **Reports and exports.** The report is one HTML file for reading and printing. The export is a ZIP whose files somebody else can check without EviForge.
- **Three ways in.** There are pages for the browser, a desktop app, and a command line that can look at a file without opening a case.
- **A demo.** [It runs inside a browser tab](https://xxxxxxxxxx8.github.io/EviForGe/) and has an invented case to practise on.
- **Containers.** One set-up is for one person. The other one is for a team, with HTTPS and a worker that cannot reach the internet.

### If you have used 0.1.0

- Your cases open as before. Examine the evidence again to get the findings and the timeline of the new modules.
- The set-ups for Docker are new. The old ones kept their cases in the folder `cases` and in a volume of Postgres. The new ones neither read nor delete them, so finish those cases with the old version.
- EviForge asks for Redis only if `EVIFORGE_REDIS_URL` names one, and for Apache Tika only if `EVIFORGE_TIKA_URL` does.
- A job may use 2 GB of memory instead of 1 GB. `EVIFORGE_JOB_CPU_SECONDS` is gone. `EVIFORGE_JOB_TIMEOUT_SECONDS` limits the time.
