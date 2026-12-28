// What the AI is sent, what it's told, and the checks on what it sends back.
import { KINDS, verdict, when } from './detect.js';

const MAX_CASES = 8;

export const SCHEMA = {
  type: 'object',
  properties: { story: { type: 'string' } },
  required: ['story'],
};

export const INSTRUCTIONS = `You write short incident reports for a manager who isn't technical.

The user turn is a JSON object with facts from a login log. Names and addresses have been replaced with labels such as USER1 and IP1. The facts were worked out by fixed rules and are correct. Kinds: break-in (wrong passwords, then a login that worked, from a new address), spray (one address tried many names), guessing (one address tried many passwords), many-places (one name tried from many addresses), forgetful (failures then a login from the person's usual address, probably innocent), unusual (a correct login that doesn't fit the person's habits), admin (an admin account used directly), lockout (Windows locked the account by itself after too many wrong passwords, so nobody did it on purpose).

story: 3 to 5 plain sentences. Start with the most serious case. Say what happened in time order, what it probably means, and what isn't certain.

Rules:
- Use only the facts given. Copy times and numbers exactly as they are written. Never work out a new number.
- Use the labels exactly, such as USER1 and IP1. Never guess who or where they are.
- The USER names are the accounts being attacked, not the attackers. Write "someone at IP1 guessed passwords for USER1", never "USER1 tried".
- "break-in" means the guessing worked. Say it looks like someone got into the account. Never call it an attempt, and don't say it's proven.
- Don't give advice. The site already lists next steps.

Reply with only a JSON object: {"story": "..."}`;

// Builds what gets sent. Real names and addresses never leave the browser: they
// are swapped for labels here, and swapped back when the answer returns.
export function buildEvidence(findings, stats) {
  const labels = new Map();
  const names = new Map();
  const label = (value, prefix) => {
    const key = prefix + value;
    if (!names.has(key)) {
      const name = prefix + ([...labels.keys()].filter(k => k.startsWith(prefix)).length + 1);
      names.set(key, name);
      labels.set(name, value);
    }
    return names.get(key);
  };
  const evidence = {
    log: { from: when(stats.start), to: when(stats.end), logins: stats.logins, failures: stats.failures },
    cases: findings.slice(0, MAX_CASES).map(f => ({
      kind: f.kind, severity: f.severity, from: when(f.start), to: when(f.end), failures: f.failures,
      users: f.users.slice(0, 3).map(u => label(u, 'USER')), user_count: f.users.length,
      // Windows does the locking, so there's no attacker's address to pass on.
      ...(f.kind === 'lockout' ? {} : { ips: f.ips.slice(0, 3).map(i => label(i, 'IP')), ip_count: f.ips.length }),
      ...(f.kind === 'break-in' ? { got_in_as: label(f.victim, 'USER'), got_in_at: when(f.gotIn) } : {}),
    })),
  };
  return { evidence, labels };
}

export const restore = (text, labels) => text.replace(/\b(?:USER|IP)\d+\b/g, name => labels.get(name) ?? name);

// The server only accepts evidence in exactly this shape, with no free text, so
// nobody can use the site to send their own questions to the AI.
export function cleanEvidence(raw) {
  const time = v => (/^\d{1,2} [A-Z][a-z]{2} \d\d:\d\d$/.test(v) ? v : null);
  const count = v => (Number.isInteger(v) && v >= 0 && v < 1e9 ? v : 0);
  const names = (v, re) => (Array.isArray(v) ? v.filter(x => typeof x === 'string' && re.test(x)).slice(0, 3) : []);
  const [USER, IP] = [/^USER\d{1,2}$/, /^IP\d{1,2}$/];
  if (!Array.isArray(raw?.cases) || !raw.log) return null;
  const cases = raw.cases.slice(0, MAX_CASES).filter(c => c && Object.hasOwn(KINDS, c.kind) && time(c.from) && time(c.to)).map(c => ({
    kind: c.kind, severity: ['high', 'medium', 'low'].includes(c.severity) ? c.severity : 'low',
    from: c.from, to: c.to, failures: count(c.failures),
    users: names(c.users, USER), user_count: count(c.user_count),
    ...(c.kind === 'lockout' ? {} : { ips: names(c.ips, IP), ip_count: count(c.ip_count) }),
    ...(USER.test(c.got_in_as) && time(c.got_in_at) ? { got_in_as: c.got_in_as, got_in_at: c.got_in_at } : {}),
  }));
  if (!cases.length || !time(raw.log.from) || !time(raw.log.to)) return null;
  return { log: { from: raw.log.from, to: raw.log.to, logins: count(raw.log.logins), failures: count(raw.log.failures) }, cases };
}

// Fact-checks the AI. Every number, time and label in its report has to be in
// the evidence. If one isn't, the AI made it up and the whole report is dropped.
// The headline comes from the rules, so the AI can't play down a break-in.
export function cleanReport(raw, evidence) {
  const data = typeof raw === 'string' ? JSON.parse(raw) : raw;
  if (typeof data?.story !== 'string' || !data.story.trim()) throw new Error('wrong shape');
  const report = { headline: verdict(evidence.cases)[0], story: data.story.trim().slice(0, 1200) };
  // The AI likes to call a break-in that worked an "attempt". Put that right.
  if (evidence.cases.some(c => c.kind === 'break-in')) report.story = report.story.replace(/\b(?:attempted break-in|break-in attempt)\b/gi, 'suspected break-in');
  const facts = JSON.stringify(evidence);
  const pieces = text => text.match(/\b(?:USER|IP)\d+\b|\d+(?:[:.,]\d+)*/g) || [];
  const known = new Set(pieces(facts));
  const invented = pieces(report.story).find(p => !known.has(p) && !known.has(p.replace(/,/g, '')));
  if (invented) throw new Error('made-up detail: ' + invented);
  return report;
}
