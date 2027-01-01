// The town at night. The moon watches the pointer, and one window shows how bad
// the log is: red if someone got in, amber if they tried, dark if it's quiet.
import { Grid, start, at, hash, calm } from './ascii.js';
import { ART } from './art.js';

const COLORS = ['#35525f', '#4a7384', '#6f9dab', '#9cc0c9', '#ff4a62', '#ffc46b', '#29404c', '#f1e9e4'];
const FAR = 0, STONE = 2, PALE = 3, RED = 4, AMBER = 5, NEAR = 6, BONE = 7;
const small = () => innerWidth < 640;

function town(canvas) {
  const width = document.documentElement.clientWidth, art = ART.town, name = small() ? ART.titleSmall : ART.title;
  const cell = small() ? width / 72 : Math.max(7, width / art.cols);
  const cols = Math.ceil(width / cell), shift = Math.floor((art.cols - cols) / 2), left = Math.round(Math.max(18, (width - 1180) / 2, width * 0.04) / cell);
  // On middling screens the title would cover the house with the lit window, so add more sky.
  const over = left + name.cols + 2 > 109 - shift, sky = small() ? 14 : over ? Math.max(9, name.rows - 6) : 9, rows = sky + art.rows;
  const grid = new Grid(canvas, cols, rows, cols * cell);
  const moon = { c: Math.round(cols * (small() ? 0.76 : 0.72)), r: small() ? 19 : 13, size: small() ? 6 : 9 };
  let open = 1, lookC = 0, lookR = 0;
  return { grid, draw(t) {
    grid.touch(8);
    const alarm = canvas.dataset.alarm, p = grid.pointer();
    // The eye half closes on a quiet night, and blinks now and then.
    const blink = !calm && t % 7 > 6.8 ? 0.06 : alarm === 'quiet' ? 0.42 : 0.95;
    open += (blink - open) * (calm ? 1 : 0.35);
    const dc = p ? (p.c - moon.c) / 1.5 : Math.sin(t * 0.4) * 9, dr = p ? p.r - moon.r : 6, far = Math.max(1, Math.hypot(dc, dr) / (moon.size * 0.34));
    lookC += (dc / far - lookC) * 0.12; lookR += ((dr / far) * 0.6 - lookR) * 0.12;
    for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) {
      const i = r * cols + c, n = at(name, c - left, r - 2);
      if (n >= 0 && name.chars[n] !== ' ') { grid.cell(i, name.chars[n], BONE, t, AMBER, RED); continue; }
      // Leave clear sky around the title and in front of the eye.
      const clear = (r < name.rows + 4 && c < left + name.cols + 2) || (r < moon.r + moon.size * 0.86 && Math.hypot((c - moon.c) / 1.5, r - moon.r) < moon.size * 1.12);
      const a = clear ? -1 : at(art, c + shift, r - sky);
      let letter = a < 0 ? ' ' : art.chars[a], color = a < 0 ? 0 : parseInt(art.tint[a], 36);
      if (letter === ' ') {
        const x = (c - moon.c) / 1.5, y = r - moon.r, d = Math.hypot(x, y) / moon.size;
        if (d < 1) {
          const lid = Math.abs(y) / moon.size > open * Math.sqrt(1 - Math.min(1, (x / moon.size) ** 2) * 0.55);
          const e = Math.hypot(x - lookC, y - lookR) / moon.size;
          if (lid) { letter = d > 0.9 ? '#' : hash(c, r) > 0.5 ? '=' : '-'; color = d > 0.9 ? PALE : STONE; }
          else if (e < 0.2) letter = ' ';
          else if (e < 0.46) { letter = hash(c, r) > 0.4 ? '%' : '*'; color = alarm === 'in' ? RED : AMBER; }
          else { letter = d > 0.9 ? '@' : hash(c, r) > 0.7 ? 'M' : hash(c, r) > 0.35 ? '@' : '#'; color = d > 0.72 ? PALE : BONE; }
        } else if (d < 1.5 && hash(c, r, 2) > 0.45 + (d - 1) * 1.1) { letter = d < 1.2 ? ':' : '.'; color = FAR; }
        else if (hash(c, r, 7) > 0.988) { letter = hash(c, r, 8) > 0.7 ? '+' : '.'; color = hash(c, r, Math.floor(t + hash(c) * 3)) > 0.3 ? STONE : FAR; }
      } else if (color === RED) {
        color = alarm === 'in' ? (!calm && hash(Math.floor(t * 8)) > 0.93 ? NEAR : RED) : alarm === 'tried' ? AMBER : NEAR;
      } else if (color === AMBER && hash(Math.floor(c / 3), Math.floor(r / 3), Math.floor(t / 6)) > 0.75) color = NEAR; // people go to bed
      // Fog drifts through the streets.
      const low = (r - rows + 12) / 12;
      if (low > 0 && color !== RED && color !== AMBER) {
        const v = Math.sin(c * 0.07 + t * 0.35 + r * 0.8) + Math.sin(c * 0.031 - t * 0.22 + r * 0.4) + hash(c, r) * 0.6;
        if (v > 1.75 - low * 1.1) { letter = v > 1.9 - low * 0.5 ? '~' : '-'; color = v > 1.9 ? 1 : FAR; }
      }
      grid.cell(i, letter, color, t, STONE, AMBER);
    }
  } };
}

start(COLORS, () => [town(document.getElementById('town'))]);
