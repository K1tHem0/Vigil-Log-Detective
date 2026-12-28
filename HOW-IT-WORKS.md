# How it works

Read this with the code open. The aim is that you could explain every part in an interview.

## The files

| File | Job |
| --- | --- |
| `public/parse.js` | Turns a log file into a list of logins |
| `public/detect.js` | The rules that find attacks |
| `public/ai-shared.js` | Hides names, tells the AI what to do, and fact-checks it |
| `public/ai.js` | Asks the server for the AI's report |
| `public/app.js` | Draws the page and the timeline |
| `public/scene.js` | Moves the town, the fog and the moon |
| `public/ascii.js` | Draws grids of characters, quickly |
| `public/art.js` | The pictures, already turned into characters |
| `public/samples.js` | The made-up logs |
| `src/worker.js` | Runs on Cloudflare and talks to the AI |
| `test/vigil.test.js` | Checks that it all still works |

## What it looks for

| Case | Rule |
| --- | --- |
| Password guessing | 5 or more failures from one address, each within 10 minutes of the last |
| Password spraying | The same, but across 4 or more names |
| Break-in | A login from that address within an hour, as a name it tried, where that person hadn't used the address before |
| Forgetful | The same, but from an address that person had used before |
| One name, many addresses | 4 or more addresses failing on one name, with gaps under 30 minutes |
| Unusual login | A correct password, but at night or from a new address, for someone with at least 5 earlier logins |

The numbers are all in `LIMITS` at the top of `detect.js`, so they're easy to change.

## Questions you might get asked

**What's the difference between guessing and spraying?**
Guessing tries many passwords on one account. Spraying tries a few passwords on many accounts, so no single account gets locked.

**Why not let AI find the attacks?**
It could miss some or invent them, and you couldn't say why. A rule gives the same answer every time and can point to the exact lines.

**How do you stop the AI making things up?**
Every number, time and label in its report has to appear in the evidence. If one doesn't, the server tries once more, then drops the report. The site shows a plain version written by code. The headline always comes from the rules, because in testing the AI called a break-in that worked an "attempt".

**How did you handle privacy?**
The log is read in the browser. The AI only gets counts, times and labels. The server also refuses anything that isn't in that exact shape.

**What is a false positive?**
An alarm about something innocent. Someone who forgets their password looks a lot like an attacker. That's why a login from a person's usual address is marked "forgetful" and not "break-in".

**What's the trickiest bug you handled?**
An attacker can choose any username, even one like `x from 10.0.0.1 port 22`. A careless reader would blame 10.0.0.1. This one trusts the last "from" on the line, because the server writes that part.

**What would you add next?**
Checking addresses against lists of known attackers, showing which country they're in, and watching a log live.
