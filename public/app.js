// Connects the page to the reader, the detective and the AI.
import { parseLog } from './parse.js';
import { detect, summarize, verdict, describe, when, KINDS } from './detect.js';
import { buildEvidence, restore } from './ai-shared.js';
import { askAI, AI_NOTE } from './ai.js';
import { SAMPLES } from './samples.js';

const $ = id => document.getElementById(id);
const MAX_FILE = 20e6, MAX_CASES = 20, MAX_ROWS = 100, MAX_LANES = 8;

// Logs hold text that attackers chose, like fake usernames, so everything goes
// on the page as plain text and never as HTML.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function svg(tag, attributes, text) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  if (text !== undefined) node.textContent = text;
  return node;
}

let log = null; // { events, findings, stats }
let picked = -1;
let asking = 0;

// ---------- reading ----------

function open(text, name, isSample) {
  $('problem').textContent = '';
  const parsed = parseLog(text);
  if (!parsed.events.length) {
    $('problem').textContent = 'I couldn’t find any logins in that. Check it’s a login log in one of the formats listed above.';
    return false;
  }
  const findings = detect(parsed.events);
  log = { events: parsed.events, findings, stats: summarize(parsed.events) };
  picked = -1;
  asking++;

  const [title, advice] = verdict(findings);
  $('source').textContent = `${isSample ? 'Made-up log: ' : ''}${name}. ${parsed.format}, ${parsed.lines.toLocaleString('en-US')} entries, ${when(log.stats.start)} to ${when(log.stats.end)}. ${parsed.note || ''}`;
  $('verdict').textContent = title;
  $('advice').textContent = advice;
  // scene.js watches this and lights the window in the town.
  const has = level => findings.some(f => f.severity === level);
  $('town').dataset.alarm = has('high') ? 'in' : has('medium') ? 'tried' : 'quiet';
  $('stats').replaceChildren(...[['Failed tries', log.stats.failures], ['Logins', log.stats.logins], ['Names', log.stats.users], ['Addresses', log.stats.ips]].map(([label, n]) => {
    const pair = el('div');
    pair.append(el('dt', '', label), el('dd', '', n.toLocaleString('en-US')));
    return pair;
  }));
  $('ask').hidden = $('note').hidden = !findings.length;
  $('ask').disabled = false;
  $('ask').textContent = 'Write it up with AI';
  $('report').replaceChildren(...basicReport(findings));
  drawCases();
  pick(-1);
  return true;
}

// Used until the AI is asked, or if it can't help.
function basicReport(findings) {
  if (!findings.length) return [el('p', '', 'There’s nothing to write up. Every login fits the rules.')];
  return findings.slice(0, 4).map(f => el('p', '', `${KINDS[f.kind].title}: ${describe(f)}`));
}

async function openFile(file) {
  if (!file) return;
  if (file.size > MAX_FILE) { $('problem').textContent = 'That file is over 20 MB. Cut it down to the days you care about and try again.'; return; }
  const bytes = new Uint8Array(await file.arrayBuffer());
  // Windows often saves text as UTF-16, which starts with one of these marks.
  const type = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : 'utf-8';
  if (open(new TextDecoder(type).decode(bytes), file.name, false)) press(-1);
}

// ---------- cases and evidence ----------

function drawCases() {
  const { findings } = log;
  $('count').textContent = findings.length ? `${findings.length} case${findings.length === 1 ? '' : 's'}` : 'No cases';
  $('cases').replaceChildren(...findings.slice(0, MAX_CASES).map((f, i) => {
    const kind = KINDS[f.kind];
    const item = el('li');
    item.append(el('span', `tag ${f.severity}`, { high: 'High', medium: 'Medium', low: 'Low' }[f.severity]), el('h3', '', kind.title), el('p', '', describe(f)), el('p', 'small', kind.why));
    const more = el('details');
    const list = el('ul');
    list.append(...kind.steps.map(s => el('li', '', s)));
    more.append(el('summary', '', 'What to do'), list);
    if (kind.attack) more.append(el('p', 'small', `Known attack type: MITRE ATT&CK ${kind.attack}`));
    const show = el('button', 'plain', 'Show on the timeline');
    show.type = 'button';
    show.addEventListener('click', () => { pick(i); $('range').scrollIntoView({ block: 'start' }); });
    item.append(more, show);
    return item;
  }));
  for (const li of $('cases').querySelectorAll('ul li')) li.style.cssText = 'border:0;padding:2px 0';
  $('more').textContent = findings.length > MAX_CASES ? `And ${findings.length - MAX_CASES} smaller ones.` : '';
}

function pick(i) {
  picked = i;
  const f = log.findings[i];
  [...$('cases').children].forEach((li, n) => li.classList.toggle('on', n === i));
  const rows = f ? f.evidence : log.events;
  // Show the end of the story: the last events matter most in a long run of failures.
  const shown = rows.slice(-MAX_ROWS);
  $('evidence-title').textContent = f ? `Evidence: ${KINDS[f.kind].title.toLowerCase()}` : 'All logins';
  $('rows').replaceChildren(...shown.map(e => {
    const row = el('tr');
    row.append(el('td', '', when(e.t)), el('td', '', e.user.slice(0, 40)), el('td', '', e.ip), el('td', e.ok ? 'yes' : '', e.lockout ? 'Locked' : e.ok ? 'Got in' : 'Failed'), el('td', '', e.line));
    return row;
  }));
  $('rows-more').textContent = rows.length > shown.length ? `Showing the last ${shown.length} of ${rows.length.toLocaleString('en-US')}.` : '';
  $('scroller').scrollTop = f ? $('scroller').scrollHeight : 0; // a case ends with the part that matters
  $('whole').hidden = !f;
  drawTimeline();
}

// ---------- the timeline ----------

function lanes() {
  // Addresses in a case come first, then the busiest.
  const count = new Map();
  for (const e of log.events) if (!e.lockout) count.set(e.ip, (count.get(e.ip) || 0) + 1);
  const wanted = [...new Set([...(log.findings[picked]?.ips || []), ...log.findings.flatMap(f => f.ips), ...[...count].sort((a, b) => b[1] - a[1]).map(x => x[0])])].filter(ip => count.has(ip));
  if (wanted.length <= MAX_LANES) return { named: wanted, rest: 0 };
  return { named: wanted.slice(0, MAX_LANES - 1), rest: wanted.length - MAX_LANES + 1 };
}

function drawTimeline() {
  if (!log) return;
  const f = log.findings[picked];
  const { named, rest } = lanes();
  const names = rest ? [...named, `${rest} others`] : named;
  const width = $('plot').clientWidth;
  if (!width) return;
  const left = width < 560 ? 118 : 162, right = width - 24, laneHeight = 42, top = 14, bottom = top + names.length * laneHeight;

  let start = f ? f.start : log.stats.start, end = f ? f.end : log.stats.end;
  $('range').textContent = when(start) === when(end) ? when(start) : `${when(start)} to ${when(end)}`;
  const pad = Math.max((end - start) * (f ? 0.25 : 0.02), 5 * 60e3);
  start -= pad; end += pad;
  const x = t => left + ((t - start) / (end - start)) * (right - left);

  const root = $('timeline');
  root.setAttribute('viewBox', `0 0 ${width} ${bottom + 34}`);
  root.setAttribute('height', bottom + 34);
  root.replaceChildren();

  // Pick a tidy gap between time labels that leaves room to read them.
  const gaps = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 7200, 14400, 43200, 129600, 525600].map(m => m * 60e3);
  const gap = gaps.find(g => (g / (end - start)) * (right - left) >= 104) || gaps[gaps.length - 1];
  for (let t = Math.ceil(start / gap) * gap; t <= end; t += gap) {
    root.append(svg('line', { x1: x(t), x2: x(t), y1: top, y2: bottom }));
    const label = gap >= 864e5 ? when(t).slice(0, -6) : end - start > 864e5 ? when(t) : when(t).slice(-5);
    if (x(t) > left + 10 && x(t) < right - 14) root.append(svg('text', { x: x(t), y: bottom + 22, 'text-anchor': 'middle' }, label));
  }

  // Marks that would overlap are joined into one bigger mark.
  const bin = 18;
  names.forEach((name, lane) => {
    const y = top + lane * laneHeight + laneHeight / 2;
    root.append(svg('line', { x1: left, x2: right, y1: y, y2: y }));
    const limit = width < 560 ? 13 : 16;
    root.append(svg('text', { class: 'name', x: 14, y: y + 5 }, name.length > limit ? name.slice(0, limit - 1) + '…' : name));
    const marks = new Map();
    for (const e of log.events) {
      if (e.lockout || e.t < start || e.t > end) continue;
      const mine = named.includes(e.ip) ? named[lane] === e.ip : lane === named.length;
      if (!mine) continue;
      const key = `${Math.floor(x(e.t) / bin)}|${e.ok}`;
      const m = marks.get(key) || { ok: e.ok, first: e.t, last: e.t, n: 0, users: new Set() };
      m.n++; m.last = e.t; m.users.add(e.user);
      marks.set(key, m);
    }
    const inCase = !f || f.ips.includes(name);
    for (const m of [...marks.values()].sort((a, b) => a.ok - b.ok)) {
      const cx = (x(m.first) + x(m.last)) / 2;
      const r = Math.min(5 + Math.sqrt(m.n) * 1.3, 15);
      const cls = `${m.ok ? 'good' : 'bad'}${inCase ? '' : ' dim'}`;
      const shape = svg('text', { class: cls, x: cx, y: y + r * 0.86, style: `font-size:${r * 2.4}px`, 'text-anchor': 'middle' }, m.ok ? 'O' : 'X');
      const people = [...m.users];
      const who = people.slice(0, 3).join(', ') + (people.length > 3 ? ` and ${people.length - 3} more` : '');
      const time = when(m.first) === when(m.last) ? when(m.first) : `${when(m.first)} to ${when(m.last)}`;
      shape.addEventListener('pointerenter', () => {
        $('tip').replaceChildren(el('b', '', `${m.n} ${m.ok ? (m.n === 1 ? 'login' : 'logins') : 'failed'}`), el('div', '', time), el('div', '', who.slice(0, 120)));
        $('tip').hidden = false;
        $('tip').style.left = Math.max(4, Math.min(cx - 110, width - 244)) + 'px';
        $('tip').style.top = y + r + 18 + 'px';
      });
      shape.addEventListener('pointerleave', () => { $('tip').hidden = true; });
      root.append(shape);
    }
  });
}

// ---------- the AI write-up ----------

$('note').textContent = AI_NOTE;
$('ask').addEventListener('click', async () => {
  const mine = ++asking;
  const { evidence, labels } = buildEvidence(log.findings, log.stats);
  $('ask').disabled = true;
  $('ask').textContent = 'Writing…';
  try {
    const report = await askAI(evidence);
    if (mine !== asking) return;
    $('report').replaceChildren(el('p', 'headline', restore(report.headline, labels)), el('p', '', restore(report.story, labels)), el('p', 'small', 'Written by AI. Every number in it was checked against the log.'));
    $('ask').hidden = $('note').hidden = true;
  } catch (error) {
    if (mine !== asking) return;
    const lied = error.message.startsWith('made-up');
    $('report').replaceChildren(el('p', 'headline', lied ? 'The AI got a detail wrong, so I threw its report away.' : 'The AI isn’t available right now.'), el('p', '', 'Here’s the plain version:'), ...basicReport(log.findings));
    $('ask').disabled = false;
    $('ask').textContent = 'Try again';
  }
});

// ---------- wiring up the page ----------

const sampleButtons = SAMPLES.map((sample, i) => {
  const button = el('button', 'plain', sample.name);
  button.type = 'button';
  button.addEventListener('click', () => { open(sample.make(), sample.name, true); press(i); });
  return button;
});
$('samples').append(...sampleButtons);
const press = i => sampleButtons.forEach((b, n) => b.setAttribute('aria-pressed', n === i));

$('file').addEventListener('change', () => { openFile($('file').files[0]); $('file').value = ''; });
$('form').addEventListener('submit', event => {
  event.preventDefault();
  if (open($('text').value, 'Pasted text', false)) press(-1);
});
$('whole').addEventListener('click', () => pick(-1));
for (const type of ['dragover', 'dragleave', 'drop']) {
  // On the whole page, so a file dropped slightly off target doesn't replace the site.
  document.addEventListener(type, event => {
    event.preventDefault();
    $('drop').classList.toggle('over', type === 'dragover');
    if (type === 'drop') openFile(event.dataTransfer.files[0]);
  });
}

open(SAMPLES[0].make(), SAMPLES[0].name, true);
press(0);
const watcher = new ResizeObserver(() => drawTimeline());
watcher.observe($('plot'));
