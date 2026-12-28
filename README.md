# Vigil

Drop in a login log and see who tried to break in, who managed it, and when.

Made by k1them0.

## What it does

- Reads Linux SSH logs, Windows Security logs saved as CSV, and simple CSV tables
- Finds password guessing, password spraying, break-ins, unusual logins, lockouts and direct admin logins
- Draws every login on a timeline, and zooms in on each case
- Links each case to MITRE ATT&CK, the standard list of attack types
- Writes the case up in plain English with AI, if you ask it to

## Design choices

**The log never leaves your browser.** Logs hold names and addresses, so they're read on your own computer.

**The AI never sees real names or addresses.** They're swapped for labels like USER1 and IP1 first, and swapped back when the answer returns.

**The AI is fact-checked.** Every number, time and label in its report has to be in the evidence. If one isn't, the whole report is thrown away.

**Rules find the attacks, not AI.** The same log always gives the same cases, and each one shows the exact lines behind it.

## Run it

You need [Node.js](https://nodejs.org) and a free Cloudflare account.

```
npm test          # run the tests
npm run dev       # run it on your computer (asks you to log in to Cloudflare for the AI)
npm run deploy    # put it online
```

`wrangler.toml` holds the web address the site goes on. Change it if you copy the project.

## Get a log to try

- **Linux:** `/var/log/auth.log`, or `/var/log/secure` on Red Hat and Fedora
- **Windows:** open Event Viewer as an administrator, go to Windows Logs > Security, then "Save All Events As" and pick CSV

Only use logs you're allowed to look at.

## Limits

- It looks for known patterns. A slow, careful attacker can slip past.
- An innocent person can trip a rule, so each case is a lead and not proof.
- The Windows reader expects English event text.
- It can't tell which country an address is in.
- The fact check catches made-up numbers and labels, not every possible mistake in the wording.
