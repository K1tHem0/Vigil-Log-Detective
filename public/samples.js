// Made-up logs. The outside addresses come from ranges reserved for examples,
// so they don't belong to anyone.

const two = n => String(n).padStart(2, '0');
const stamp = t => new Date(t).toISOString().slice(0, 19);

// The same "random" numbers every time, so the sample never changes.
function dice(seed) {
  let s = seed;
  return max => { s = (s * 1103515245 + 12345) % 2147483648; return Math.floor((s / 2147483648) * max); };
}

function ordinaryWeek(add, roll) {
  const staff = [['amorgan', '10.0.0.21'], ['bfraser', '10.0.0.34'], ['cdoyle', '10.0.0.47'], ['jreid', '10.0.0.52']];
  for (let day = 14; day <= 20; day++) {
    if (day === 19 || day === 20) continue; // the weekend
    for (const [user, ip] of staff) {
      for (const hour of [8 + roll(2), 13 + roll(2)]) {
        const t = Date.UTC(2026, 11, day, hour, roll(60), roll(60));
        if (roll(6) === 0) add(t - 9000, user, ip, false);
        add(t, user, ip, true);
      }
    }
  }
}

function breakIn() {
  const out = [];
  const add = (t, user, ip, ok, unknown) => out.push([t, `${stamp(t)}+00:00 web01 sshd[${2000 + out.length}]: ${ok ? 'Accepted' : 'Failed'} password for ${unknown ? 'invalid user ' : ''}${user} from ${ip} port ${40000 + out.length} ssh2`]);
  const roll = dice(7);
  ordinaryWeek(add, roll);
  // One address works through a list of common names.
  let t = Date.UTC(2026, 11, 19, 1, 40, 12);
  for (let i = 0; i < 36; i++) { add(t, ['root', 'admin', 'test', 'oracle', 'ubuntu', 'guest', 'postgres', 'backup', 'pi'][i % 9], '203.0.113.77', false, i % 9 > 0); t += 4000 + roll(9000); }
  // Another goes after one person, and gets in.
  t = Date.UTC(2026, 11, 20, 2, 51, 3);
  for (let i = 0; i < 64; i++) { add(t, 'jreid', '198.51.100.23', false); t += 9000 + roll(16000); }
  add(t + 5000, 'jreid', '198.51.100.23', true);
  // A right password, at an odd time, from somewhere new.
  add(Date.UTC(2026, 11, 20, 4, 18, 40), 'cdoyle', '192.0.2.140', true);
  return out.sort((a, b) => a[0] - b[0]).map(x => x[1]).join('\n');
}

function windowsLog() {
  const rows = [];
  const add = (t, user, ip, code) => {
    const d = new Date(t);
    const date = `${two(d.getUTCDate())}/${two(d.getUTCMonth() + 1)}/${d.getUTCFullYear()} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}:${two(d.getUTCSeconds())}`;
    const text = {
      4624: `An account was successfully logged on.\n\nSubject:\n\tAccount Name:\t\t-\n\nLogon Information:\n\tLogon Type:\t\t3\n\nNew Logon:\n\tAccount Name:\t\t${user}\n\nNetwork Information:\n\tSource Network Address:\t${ip}`,
      4625: `An account failed to log on.\n\nSubject:\n\tAccount Name:\t\t-\n\nLogon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tAccount Name:\t\t${user}\n\nNetwork Information:\n\tSource Network Address:\t${ip}`,
      4740: `A user account was locked out.\n\nSubject:\n\tAccount Name:\t\tDC01$\n\nAccount That Was Locked Out:\n\tAccount Name:\t\t${user}`,
    }[code];
    rows.push([t, `Audit ${code === 4625 ? 'Failure' : 'Success'},${date},Microsoft-Windows-Security-Auditing,${code},${code === 4740 ? 'User Account Management' : 'Logon'},"${text}"`]);
  };
  const roll = dice(21);
  ordinaryWeek((t, user, ip, ok) => add(t, user, ip, ok ? 4624 : 4625), roll);
  // Six machines take turns on one account until Windows locks it.
  let t = Date.UTC(2026, 11, 18, 22, 5, 30);
  for (let i = 0; i < 18; i++) { add(t, 'bfraser', `203.0.113.${10 + i % 6}`, 4625); t += 40000 + roll(50000); }
  add(t, 'bfraser', '', 4740);
  return 'Keywords,Date and Time,Source,Event ID,Task Category\n' + rows.sort((a, b) => a[0] - b[0]).map(x => x[1]).join('\n');
}

function quietWeek() {
  const rows = [];
  ordinaryWeek((t, user, ip, ok) => rows.push([t, `${stamp(t).replace('T', ' ')},${user},${ip},${ok ? 'success' : 'failed'}`]), dice(3));
  return 'time,user,ip,result\n' + rows.sort((a, b) => a[0] - b[0]).map(x => x[1]).join('\n');
}

export const SAMPLES = [
  { name: 'A break-in', make: breakIn },
  { name: 'A Windows lockout', make: windowsLog },
  { name: 'A quiet week', make: quietWeek },
];
