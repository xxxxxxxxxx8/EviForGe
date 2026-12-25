# Security

## Report a hole

Please use [the private form on GitHub](https://github.com/xxxxxxxxxx8/EviForGe/security/advisories/new) and not a public issue. Say what you did, what happened, and which version it was. An invented file that shows the problem helps most. Never send real evidence.

Only the newest version gets repairs. There is no bounty and no promised time for an answer.

These count as a hole, among others:

- a file that runs code, reads or writes outside its case, or reaches the network while EviForge examines it
- a file, a name or a text from evidence that runs as a script in the page or in the report
- a way around the sign-in, or a viewer who can change something
- a single changed entry in the custody log that the check does not notice

A finding that is wrong or missing is an ordinary bug. [Open an issue](https://github.com/xxxxxxxxxx8/EviForGe/issues) for it.

## What EviForge expects

**Evidence is hostile.** Somebody may have made a file for the very program that opens it. That is why:

- Modules read and never run. No address from the evidence is contacted.
- They work on a copy inside the case. The original file is only read.
- They work in a process of their own, not in the web server. On Linux it gets at most 2 GB of memory, and 15 minutes for each job. A crash there ends a job and not the server.
- Archives are only listed. A file that a module recovers is saved under a new name inside the case.
- Files from evidence leave the server as downloads. Only the report opens as a page, and scripts are switched off there.

**Other websites are curious.** The server listens only on your own computer until you change that. It refuses changes that another website tries to make through your signed-in browser. After 25 sign-ins within five minutes, an address has to wait.

## What it does not protect you from

- **Whoever controls the computer controls the cases.** Evidence and results are not encrypted. If that matters, use an encrypted disk.
- **The custody log proves less than it seems to.** The check notices a single changed entry. It does not notice when somebody cuts off the last entries or writes the whole log anew. So write down the last hash somewhere else.
- **Everyone who can sign in sees every case.** Accounts differ in what they may do, not in which cases they see. Two teams that must not see each other need two installations.
- **Tika sees the whole file.** If you set `EVIFORGE_TIKA_URL`, documents are sent to that address. Point it only at a server of your own.
- **The readers can have holes too.** Some formats are read by other people's packages, and parts of those are written in C. For evidence that you expect to fight back, use the containers. They run without root, with a read-only system, and in the setup for a team the worker has no way to the internet.

## What it will not do

EviForge is for lawful, defensive work. It will not get features for breaking into systems, staying hidden, stealing or cracking passwords, getting past a lock, or collecting data from other people's computers.
