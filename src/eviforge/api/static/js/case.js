import { api, busy, fill, find, make } from './base.js';
import * as card from './case/card.js';
import * as custody from './case/custody.js';
import * as exhibits from './case/exhibits.js';
import * as files from './case/files.js';
import * as findings from './case/findings.js';
import { TABS, ask, chosen, here, move, readAddress } from './case/here.js';
import * as links from './case/links.js';
import * as scale from './case/scale.js';
import * as search from './case/search.js';
import * as timeline from './case/timeline.js';
import * as watchlist from './case/watchlist.js';

const VIEWS = { findings, timeline, links, files, watchlist, custody };
const panel = find('panel');
const tabs = Object.fromEntries(TABS.map(name => [name, find(`tab-${name}`)]));
let modules = [], waiting = null, turn = 0;

function drawFilter() {
  const item = chosen();
  const words = [item && `exhibit ${item.number}`, here.from && scale.inWords(here.from)].filter(Boolean).join(', ');
  const line = find('only');
  line.hidden = !words && !here.q;
  fill(line, here.q ? `Search for “${here.q}”` : `Only ${words}`, make('button', { type: 'button', class: 'quiet', onclick: () => move(here.q ? { q: '' } : { exhibit: null, from: null, to: null }) }, here.q ? 'Leave the search' : 'Show the whole case'));
}

async function drawPanel() {
  const mine = turn += 1;
  panel.setAttribute('aria-busy', 'true');
  for (const [name, tab] of Object.entries(tabs)) {
    const active = name === here.tab && !here.q;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active || (here.q && name === 'findings') ? 0 : -1;
  }
  panel.setAttribute('aria-labelledby', `tab-${here.tab}`);
  drawFilter();
  const stage = document.createElement('div');
  await (here.q ? search : VIEWS[here.tab]).show(stage, everything => (everything ? load() : drawPanel()));
  if (mine === turn) fill(panel, ...stage.childNodes);
}

/** Fetch what the page is about. While modules work, look again every second. */
async function load() {
  clearTimeout(waiting);
  const before = here.exhibits.reduce((sum, { running }) => sum + running, 0);
  here.exhibits = await ask('/evidence');
  const running = here.exhibits.reduce((sum, item) => sum + item.running, 0);
  exhibits.draw();
  if (running) waiting = setTimeout(() => busy(null, load), 1000);
  if (running && before && before - running < 6) return;
  await Promise.all([scale.draw(), drawPanel(), card.draw(load, modules), drawCounts()]);
}

async function drawCounts() {
  const { open } = await ask('/findings');
  fill(tabs.findings, 'Findings ', open > 0 && make('b', {}, String(open)));
}

function readNote({ note, closed_at }) {
  find('note').textContent = [note, closed_at && `Closed on ${closed_at.slice(0, 10)}`].filter(Boolean).join('\n');
}

for (const [name, tab] of Object.entries(tabs)) {
  tab.onclick = () => move({ tab: name, q: '' });
  tab.onkeydown = ({ key }) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[key];
    if (step) {
      const next = TABS.at((TABS.indexOf(name) + step) % TABS.length);
      tabs[next].focus();
      move({ tab: next, q: '' });
    }
  };
}
find('search').onsubmit = event => {
  event.preventDefault();
  move({ q: event.target.q.value.trim() });
};
find('export').onclick = card.exportWindow;
find('change').onclick = () => busy(null, async () => card.changeWindow(await ask('')));
find('runPipelineBtn').onclick = ({ currentTarget }) => busy(currentTarget, async () => { await ask('/examine', { method: 'POST' }); await load(); });
addEventListener('hashchange', () => {
  readAddress();
  find('search').q.value = here.q;
  exhibits.draw();
  busy(null, () => Promise.all([scale.draw(), drawPanel(), card.draw(load, modules)]));
});
addEventListener('keydown', event => {
  if (event.key === '/' && !event.target.closest('input, textarea, select')) {
    event.preventDefault();
    find('search').q.focus();
  }
});

readAddress();
exhibits.listen(load);
busy(null, async () => {
  const [about, catalog] = await Promise.all([ask(''), api('/modules/catalog')]);
  readNote(about);
  modules = catalog.modules;
  find('search').q.value = here.q;
  await load();
});
