// The detective work. No AI in this file: same log in, same findings out.

const MINUTE = 60e3;
export const LIMITS = {
  failures: 5,             // this many failures in one burst is suspicious
  burstGap: 10 * MINUTE,   // failures closer together than this are one burst
  sprayUsers: 4,           // one address trying this many names is spraying
  manyPlaces: 4,           // one name tried from this many addresses is a team effort
  placesGap: 30 * MINUTE,
  afterwards: 60 * MINUTE, // a login this soon after a burst is linked to it
  nightEnds: 5,            // midnight to 5am counts as night
  usualLogins: 5,          // need this many logins before "usual" means anything
};

export const SEVERITY = { high: 3, medium: 2, low: 1 };
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const two = n => String(n).padStart(2, '0');

export function when(t) {
  const d = new Date(t);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())}`;
}

// The kinds of finding, with fixed advice. The attack numbers come from MITRE
// ATT&CK, a public list of the ways attackers work.
export const KINDS = {
  'break-in': {
    title: 'Guessed their way in', attack: 'T1110 Brute Force',
    why: 'A run of wrong passwords, then a login that worked, from an address this person hadn’t used before.',
    steps: ['Disable the account and end its open sessions.', 'Reset the password from a different, trusted device.', 'Check what the account did after it got in.', 'Block the address.', 'Turn on two-step sign-in.'],
  },
  spray: {
    title: 'One address tried lots of names', attack: 'T1110.003 Password Spraying',
    why: 'Trying a few passwords on many accounts avoids locking any one of them.',
    steps: ['Block the address.', 'Check that none of the names uses a common password.', 'Turn on two-step sign-in.'],
  },
  guessing: {
    title: 'Password guessing', attack: 'T1110.001 Password Guessing',
    why: 'Many wrong passwords in a row, faster or longer than a person who forgot theirs.',
    steps: ['Block the address.', 'Limit how many tries an address gets, for example with fail2ban or an account lockout rule.'],
  },
  'many-places': {
    title: 'One name tried from many addresses', attack: 'T1110 Brute Force',
    why: 'Attackers spread guesses over many machines so that no single address stands out.',
    steps: ['Blocking addresses won’t keep up, so protect the account instead.', 'Turn on two-step sign-in for it.', 'Ask the owner whether any of the tries were theirs.'],
  },
  forgetful: {
    title: 'Lots of failures, then a normal login', attack: '',
    why: 'It’s an address this person has used before, so they may have just forgotten their password.',
    steps: ['Ask the person whether it was them.'],
  },
  unusual: {
    title: 'Unusual login', attack: 'T1078 Valid Accounts',
    why: 'The password was right, but something about the login doesn’t fit this person’s habits.',
    steps: ['Ask the person whether it was them.', 'If it wasn’t, treat it as a break-in.'],
  },
  admin: {
    title: 'Direct login as an admin', attack: 'T1078 Valid Accounts',
    why: 'Shared admin accounts hide who did what, and attackers try them first.',
    steps: ['Log in with a personal account and switch to admin only when needed.', 'Turn off direct root login on SSH servers.'],
  },
  lockout: {
    title: 'Account locked', attack: 'T1110 Brute Force',
    why: 'Windows locked the account after too many wrong passwords.',
    steps: ['Find out where the wrong passwords came from before you unlock it.'],
  },
};

// Splits a list of events into bursts wherever there's a long enough gap.
function bursts(events, gap) {
  const out = [];
  for (const e of events) {
    const last = out[out.length - 1];
    if (last && e.t - last[last.length - 1].t <= gap) last.push(e); else out.push([e]);
  }
  return out;
}

const groupBy = (list, key) => list.reduce((map, item) => {
  const k = key(item);
  if (!map.has(k)) map.set(k, []);
  map.get(k).push(item);
  return map;
}, new Map());
const unique = list => [...new Set(list)];
const isAdmin = user => /^(?:root|admin|administrator)$/i.test(user);

export function detect(events) {
  const findings = [];
  const explained = new Set(); // logins already covered, so nothing is reported twice
  const add = (kind, severity, evidence, extra = {}) => {
    evidence.sort((a, b) => a.t - b.t);
    findings.push({
      kind, severity, evidence,
      users: unique(evidence.map(e => e.user)), ips: unique(evidence.map(e => e.ip)),
      start: evidence[0].t, end: evidence[evidence.length - 1].t,
      failures: evidence.filter(e => !e.ok && !e.lockout).length, reasons: [], ...extra,
    });
  };

  const logins = events.filter(e => e.ok);
  const failures = events.filter(e => !e.ok && !e.lockout);
  const loginsByIp = groupBy(logins, e => e.ip);
  const loginsByUser = groupBy(logins, e => e.user);

  // 1. Bursts of failures from one address, and whether they worked.
  for (const [ip, tries] of groupBy(failures, e => e.ip)) {
    const bad = bursts(tries, LIMITS.burstGap).filter(b => b.length >= LIMITS.failures);
    if (!bad.length) continue;
    const evidence = bad.flat();
    const names = unique(evidence.map(e => e.user));
    // A login linked to a burst: same address, one of the names it tried, soon enough after.
    const wins = (loginsByIp.get(ip) || []).filter(l => bad.some(b =>
      b.some(e => e.user === l.user) && l.t >= b[LIMITS.failures - 1].t && l.t <= b[b.length - 1].t + LIMITS.afterwards));
    const isUsual = l => (loginsByUser.get(l.user) || []).some(x => x.ip === ip && x.t < bad[0][0].t);
    const strange = wins.filter(l => !isUsual(l));

    if (strange.length) {
      strange.forEach(l => explained.add(l));
      add('break-in', 'high', [...evidence, ...strange], { victim: strange[0].user, gotIn: strange[0].t });
    } else if (wins.length && names.length < LIMITS.sprayUsers) {
      wins.forEach(l => explained.add(l));
      add('forgetful', 'low', [...evidence, ...wins]);
    } else if (names.length >= LIMITS.sprayUsers) add('spray', 'medium', evidence);
    else add('guessing', 'medium', evidence);
  }

  // 2. One name tried from lots of addresses.
  for (const [, tries] of groupBy(failures, e => e.user)) {
    for (const burst of bursts(tries, LIMITS.placesGap)) {
      if (unique(burst.map(e => e.ip)).length >= LIMITS.manyPlaces) add('many-places', 'medium', burst);
    }
  }

  // 3. Logins that worked but don't fit the person.
  const night = e => new Date(e.t).getUTCHours() < LIMITS.nightEnds;
  const day = e => Math.floor(e.t / 864e5);
  for (const [, mine] of loginsByUser) {
    const nights = unique(mine.filter(night).map(day));
    mine.forEach((login, i) => {
      if (explained.has(login) || i < LIMITS.usualLogins) return;
      const before = mine.slice(0, i);
      const reasons = [];
      if (night(login) && nights.length === 1) reasons.push('It was the middle of the night, and they don’t normally log in then.');
      if (unique(before.map(e => e.ip)).length <= 3 && !before.some(e => e.ip === login.ip)) reasons.push('They hadn’t used this address before.');
      if (reasons.length) add('unusual', reasons.length > 1 ? 'medium' : 'low', [login], { reasons });
    });
  }

  // 4. Admin accounts used directly, and Windows lockouts.
  for (const [user, mine] of loginsByUser) {
    const rest = mine.filter(l => !explained.has(l));
    if (isAdmin(user) && rest.length) add('admin', 'low', rest);
  }
  for (const [, locks] of groupBy(events.filter(e => e.lockout), e => e.user)) add('lockout', 'medium', locks);

  return findings.sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity] || b.failures - a.failures || a.start - b.start);
}

export function summarize(events) {
  return {
    total: events.length,
    logins: events.filter(e => e.ok).length,
    failures: events.filter(e => !e.ok && !e.lockout).length,
    users: unique(events.map(e => e.user)).length,
    ips: unique(events.map(e => e.ip)).length,
    start: events[0]?.t, end: events[events.length - 1]?.t,
  };
}

export function verdict(findings) {
  const has = (...kinds) => findings.some(f => kinds.includes(f.kind));
  if (has('break-in')) return ['It looks like someone got in', 'Start with the case marked High.'];
  if (has('spray', 'guessing', 'many-places', 'lockout')) return ['Someone tried, and I see no sign they got in', 'Block them, and check the unusual logins if there are any.'];
  if (findings.length) return ['No attacks, but a few things to check', 'These may be innocent. Ask the people involved.'];
  return ['Nothing suspicious found', 'That isn’t proof that nothing happened. It only means none of the rules matched.'];
}

// One plain sentence for each finding.
export function describe(f) {
  const n = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;
  const span = when(f.start) === when(f.end) ? `at ${when(f.start)}` : `between ${when(f.start)} and ${when(f.end)}`;
  switch (f.kind) {
    case 'break-in': return `${n(f.failures, 'failed try').replace('trys', 'tries')} from ${f.ips[0]}, then a login as ${f.victim} at ${when(f.gotIn)}.`;
    case 'spray': return `${f.ips[0]} tried ${n(f.users.length, 'name')} and failed ${n(f.failures, 'time')}, ${span}.`;
    case 'guessing': return `${f.ips[0]} failed ${n(f.failures, 'time')} as ${f.users.join(', ')}, ${span}.`;
    case 'many-places': return `${n(f.ips.length, 'address').replace('addresss', 'addresses')} failed ${n(f.failures, 'time')} as ${f.users[0]}, ${span}.`;
    case 'forgetful': return `${n(f.failures, 'failed try').replace('trys', 'tries')} from ${f.ips[0]} as ${f.users.join(', ')}, then a login, ${span}.`;
    case 'unusual': return `${f.users[0]} logged in from ${f.ips[0]} at ${when(f.start)}. ${f.reasons.join(' ')}`;
    case 'admin': return `${n(f.evidence.length, 'login')} as ${f.users[0]}, ${span}.`;
    default: return `${f.users[0]} was locked out ${n(f.evidence.length, 'time')}, ${span}.`;
  }
}
