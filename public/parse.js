// Turns a log file into a plain list of logins. Understands Linux SSH logs,
// Windows Security logs saved as CSV, and simple CSV tables.
//
// Each event is { t, user, ip, ok, line, lockout }.
// t is the time exactly as the log shows it. It's kept in UTC form only so that
// this computer's own time zone can't shift it.

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function parseLog(text, now = Date.now()) {
  text = text.replace(/^\uFEFF/, '');
  const firstLine = text.slice(0, 2000).split(/\r?\n/).find(l => l.trim()) || '';
  let result;
  if (/event id/i.test(firstLine) && /date and time/i.test(firstLine)) result = parseWindows(text);
  else if (looksLikeTable(firstLine)) result = parseTable(text);
  else result = parseSSH(text, now);
  result.events.sort((a, b) => a.t - b.t || a.line - b.line);
  return result;
}

// ---------- Linux: /var/log/auth.log or /var/log/secure ----------

function parseSSH(text, now) {
  const events = [];
  let lineCount = 0;
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    lineCount++;
    const t = syslogTime(line, now);
    const said = line.match(/\bsshd(?:-session)?(?:\[\d+\])?: (.*)$/);
    if (t === null || !said) return;
    let message = said[1];
    let times = 1;
    const repeated = message.match(/^message repeated (\d+) times: \[ (.*)\]$/);
    if (repeated) { times = Math.min(Number(repeated[1]), 1000); message = repeated[2]; }

    // The (.*) grabs as much as it can on purpose. An attacker can put
    // " from 1.2.3.4 port 22" in a username to frame someone else, so the LAST
    // "from" on the line is the one to trust.
    const failed = message.match(/^Failed (?:password|keyboard-interactive\/pam) for (?:invalid user )?(.*) from (\S+) port \d+/);
    const accepted = message.match(/^Accepted \S+ for (.*) from (\S+) port \d+/);
    const m = failed || accepted;
    if (!m) return;
    for (let n = 0; n < times; n++) events.push({ t, user: m[1] || '(blank)', ip: m[2], ok: Boolean(accepted), line: i + 1 });
  });
  return { format: 'Linux SSH log', events, lines: lineCount };
}

function syslogTime(line, now) {
  let m = line.match(/^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)/);
  if (m) return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6]);
  m = line.match(/^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d)/);
  if (!m || !MONTHS.includes(m[1])) return null;
  // Older logs leave out the year. Use this year, unless that lands in the future.
  const at = year => Date.UTC(year, MONTHS.indexOf(m[1]), m[2], m[3], m[4], m[5]);
  const year = new Date(now).getUTCFullYear();
  return at(year) > now + 864e5 ? at(year - 1) : at(year);
}

// ---------- CSV ----------

// Handles quoted cells with commas and line breaks inside them.
export function parseCSV(text, separator = ',') {
  const rows = [];
  let row = [], cell = '', quoted = false, line = 1, start = 1;
  const endRow = () => {
    row.push(cell);
    if (row.some(c => c.trim())) rows.push({ cells: row, line: start });
    row = []; cell = ''; start = line;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '\n') line++;
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
    } else if (c === '"' && !cell) quoted = true;
    else if (c === separator) { row.push(cell); cell = ''; }
    else if (c === '\n') endRow();
    else if (c !== '\r') cell += c;
  }
  if (cell || row.length) endRow();
  return rows;
}

const separatorOf = line => [',', ';', '\t'].sort((a, b) => line.split(b).length - line.split(a).length)[0];

// 27/12/2026 in the UK is 12/27/2026 in the US, so look through every date for a clue.
function dateReader(samples) {
  const parts = samples.map(s => s.match(/^\s*(\d{1,2})[/.-](\d{1,2})[/.-]\d{4}/)).filter(Boolean);
  const monthFirst = parts.some(p => p[2] > 12) || (!parts.some(p => p[1] > 12) && samples.some(s => /[ap]m\s*$/i.test(s)));
  const unsure = parts.length > 0 && !parts.some(p => p[1] > 12 || p[2] > 12);
  const read = s => {
    let m = s.match(/^\s*(\d{4})-(\d\d)-(\d\d)[T ](\d{1,2}):(\d\d)(?::(\d\d))?/);
    if (m) return Date.UTC(m[1], m[2] - 1, m[3], m[4], m[5], m[6] || 0);
    m = s.match(/^\s*(\d{1,2})[/.-](\d{1,2})[/.-](\d{4}),? +(\d{1,2}):(\d\d)(?::(\d\d))?\s*([ap]m)?/i);
    if (!m) return null;
    const [day, month] = monthFirst ? [m[2], m[1]] : [m[1], m[2]];
    let hour = Number(m[4]);
    if (m[7]) hour = hour % 12 + (/p/i.test(m[7]) ? 12 : 0);
    return month > 12 ? null : Date.UTC(m[3], month - 1, day, hour, m[5], m[6] || 0);
  };
  const note = unsure ? `The dates could be read two ways. I’ve read them as ${monthFirst ? 'month first, like the US' : 'day first, like the UK'}.` : '';
  return { read, note };
}

// ---------- Windows: Event Viewer > Security > Save as CSV ----------

const WINDOWS = { 4624: 'New Logon:', 4625: 'Account For Which Logon Failed:', 4740: 'Account That Was Locked Out:' };
// Accounts Windows uses for itself. They log in all day and only add noise.
const ROBOTS = /\$$|^(?:SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+|-)$/i;

function parseWindows(text) {
  const rows = parseCSV(text, separatorOf(text.slice(0, 500).split('\n')[0]));
  const header = rows.shift().cells.map(c => c.trim().toLowerCase());
  const [time, id] = [header.indexOf('date and time'), header.indexOf('event id')];
  const dates = dateReader(rows.map(r => r.cells[time] || ''));
  const events = [];
  for (const { cells, line } of rows) {
    const code = Number(cells[id]);
    const message = cells.slice(header.length).join('\n') || cells[cells.length - 1];
    const t = dates.read(cells[time] || '');
    if (!WINDOWS[code] || t === null) continue;
    const from = message.indexOf(WINDOWS[code]);
    const user = from < 0 ? '' : (message.slice(from).match(/Account Name:[ \t]*([^\r\n]*)/)?.[1] || '').trim();
    if (code !== 4625 && (!user || ROBOTS.test(user))) continue;
    // Type 5 is a service starting and type 4 is a scheduled task, not a person.
    if (/Logon Type:\s*[45]\b/.test(message)) continue;
    const address = message.match(/Source Network Address:[ \t]*(\S+)/)?.[1] || '-';
    const ip = /^(?:-|127\.0\.0\.1|::1)$/.test(address) ? 'this PC' : address;
    events.push({ t, user: user && user !== '-' ? user : '(blank)', ip, ok: code === 4624, line, lockout: code === 4740 });
  }
  return { format: 'Windows Security log', events, lines: rows.length, note: dates.note };
}

// ---------- simple tables with time, user, IP and result columns ----------

const COLUMNS = {
  time: /^(?:time|date|timestamp|datetime|date and time|when)$/,
  user: /^(?:user|username|user name|account|email|login)$/,
  ip: /^(?:ip|ip address|source|source ip|src|src ip|address|from)$/,
  result: /^(?:result|status|outcome|success|action)$/,
};
const columnsOf = line => {
  const names = line.split(separatorOf(line)).map(c => c.trim().toLowerCase().replace(/^"|"$/g, '').replace(/[_-]/g, ' '));
  return Object.fromEntries(Object.entries(COLUMNS).map(([key, re]) => [key, names.findIndex(n => re.test(n))]));
};
const looksLikeTable = line => Object.values(columnsOf(line)).every(i => i >= 0);

function parseTable(text) {
  const firstLine = text.split(/\r?\n/).find(l => l.trim());
  const rows = parseCSV(text, separatorOf(firstLine));
  rows.shift();
  const at = columnsOf(firstLine);
  const dates = dateReader(rows.map(r => r.cells[at.time] || ''));
  const events = [];
  for (const { cells, line } of rows) {
    const t = dates.read(cells[at.time] || '');
    const result = (cells[at.result] || '').trim();
    // Check for failure first, because "unsuccessful" also contains "success".
    const failed = /fail|unsuccess|den(?:y|ied)|reject|invalid|block|^(?:false|0|no)$/i.test(result);
    const worked = /success|accept|allow|^(?:ok|true|1|yes|pass(?:ed)?)$/i.test(result);
    if (t === null || (!failed && !worked)) continue;
    events.push({ t, user: (cells[at.user] || '').trim() || '(blank)', ip: (cells[at.ip] || '').trim() || 'unknown', ok: !failed, line });
  }
  return { format: 'CSV table', events, lines: rows.length, note: dates.note };
}
