# Security

## Report a hole

Please use [the private form on GitHub](https://github.com/xxxxxxxxxx8/EviForGe/security/advisories/new) and not a public issue. Say what you did, what happened, and which version it was. An invented file that shows the problem helps most. Never send real evidence.

Only the newest version gets repairs. There is no bounty and no promised time for an answer.

These count as a hole, among others:

- a file that runs code, reads or writes outside its case, or reaches the network while EviForge examines it
- a file, a name or a text from evidence that runs as a script in the page or in the report
- a way around the sign-in, or an account that can do more than its role allows
- evidence or a custody log that somebody changed, and a check that calls it whole

A finding that is wrong or missing is an ordinary bug. [Open an issue](https://github.com/xxxxxxxxxx8/EviForGe/issues) for it.

## Who might try something

### Somebody who made the file

Evidence often comes from an attacker, so EviForge expects every file to fight back.

- Modules read a file and never run it. They do not contact any address that stands in it.
- In a case they work on a copy and not on your file.
- They work in a process of their own and not in the server. A job gets 15 minutes and, on Linux, 2 GB of memory. A crash ends the job and nothing else.
- Archives are only listed. What a module recovers is saved under a new name inside the case.
- The pages show names and lines from evidence as text. In exported tables they cannot act as formulas.
- Your browser draws the pictures that a module recovered. Every other file only leaves the server as a download. The report opens as a page, but with scripts switched off.

### Another website

While you are signed in, a page in the next tab can send requests to EviForge in your name. The server refuses the ones that would change something. Other websites cannot show its pages inside their own either.

### Somebody in your network

Until you change it, the server listens only on your own computer. The first account needs a code that only the output of the server shows. Strangers see the page for signing in, the help and the description of the API, but nothing about a case. After 25 tries to sign in within five minutes, an address has to wait.

The set-up for a team brings HTTPS along. If you open the server to a network in another way, put HTTPS in front of it. Otherwise passwords travel as plain text.

### Somebody with an account

A viewer reads. An analyst works on cases. Only an administrator takes evidence out, deletes cases and looks after accounts and settings, where a list shows who did what. A sign-in ends after an hour. It ends at once when its owner signs out, gets a new password or is locked out.

### Somebody who changes files on the disk

Every entry of the custody log carries the hash of the one before it, and the database knows the newest one. So the check notices when somebody changed, removed or added an entry, also at the end of the log. Before a module looks at a copy, EviForge makes sure that it still is the file that you added.

## What it cannot protect you from

- **Whoever controls the computer controls the cases.** They are not encrypted, so use an encrypted disk if that matters. Somebody who writes the custody log and the database anew can also make both fit again. The report prints the hash of the last entry. Keep it somewhere else, on paper or in a mail to a colleague.
- **Everybody who can sign in sees every case.** Two teams that must not see each other need two installations.
- **The readers can have holes too.** Some formats are read by other people's packages, and parts of those are written in C. For evidence from somebody who knows what they are doing, use the containers. They run without root and with a read-only system, and in the set-up for a team the worker has no way to the internet.
- **Tika gets the whole file.** If you set `EVIFORGE_TIKA_URL`, documents are sent to that address. Point it only at a server of your own.

## What it will not do

EviForge is for lawful, defensive work. It will not get features for breaking into systems, staying hidden, stealing or cracking passwords, getting past a lock, or collecting data from other people's computers.
