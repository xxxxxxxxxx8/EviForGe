import { bindKeySwitch, busy, count, fill, find, keysAreOn, make, openWindow, say, trouble } from './base.js';
import * as card from './case/card.js';
import * as custody from './case/custody.js';
import * as exhibits from './case/exhibits.js';
import * as files from './case/files.js';
import * as findings from './case/findings.js';
import { TABS, ask, chosen, failures, forget, here, know, look, move, readAddress } from './case/here.js';
import * as links from './case/links.js';
import * as scale from './case/scale.js';
import * as search from './case/search.js';
import * as timeline from './case/timeline.js';
import * as watchlist from './case/watchlist.js';

const VIEWS = { findings, timeline, links, files, watchlist, custody };
/** Which choices a view follows. A file has no time, and the watchlist and the custody log always belong to the whole case. */
const FOLLOWS = { findings: ['exhibit', 'time'], timeline: ['exhibit', 'time'], links: ['exhibit'], files: ['exhibit'], watchlist: [], custody: [] };
const panel = find('panel');
const tabs = Object.fromEntries(TABS.map(name => [name, find(`tab-${name}`)]));
let waiting = null, turn = 0, since = 0;

const atWork = () => here.exhibits.reduce((sum, { running }) => sum + running, 0);

/** Above the panel stands what the page leaves out, each with a button that brings it back. */
function drawFilter() {
  const line = find('only'), follows = FOLLOWS[here.tab], item = follows.includes('exhibit') && chosen(), time = follows.includes('time') && here.from && scale.rangeInWords(here.from, here.to);
  const chip = (words, name, changes) => make('button', { type: 'button', class: 'small', 'aria-label': `Stop showing only ${name}`, onclick: () => { move(changes); panel.focus(); } }, words, make('span', { class: 'cross', 'aria-hidden': 'true' }, '×'));
  line.hidden = !here.q && !item && !time;
  if (here.q) return fill(line, make('span', {}, `Search for “${here.q}” in the whole case`), make('button', { type: 'button', class: 'small', onclick: () => { move({ q: '' }); panel.focus(); } }, 'Leave the search'));
  fill(line, make('span', {}, 'Only'), item && chip(`exhibit ${item.number}`, `exhibit ${item.number}`, { exhibit: null }), time && chip(time, time, { from: null, to: null }));
}

function markTabs() {
  for (const [name, tab] of Object.entries(tabs)) {
    const active = name === here.tab && !here.q;
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = name === here.tab ? 0 : -1;
  }
  if (here.q) panel.setAttribute('aria-label', 'Search results');
  else panel.removeAttribute('aria-label');
  here.q ? panel.removeAttribute('aria-labelledby') : panel.setAttribute('aria-labelledby', `tab-${here.tab}`);
}

async function drawPanel() {
  const mine = turn += 1;
  markTabs();
  drawFilter();
  panel.setAttribute('aria-busy', 'true');
  const stage = make('div');
  try {
    await (here.q ? search : VIEWS[here.tab]).show(stage, changed);
  } catch (error) {
    if (!error.status) console.error(error);
    fill(stage, trouble(error, drawPanel));
  }
  if (mine === turn) fill(panel, ...stage.childNodes);
}

/** While modules work, a list that grows under somebody's eyes is a nuisance. Whoever reads gets a button instead. */
function offerPanel() {
  // Whoever writes in a window still needs the line of the list that it belongs to.
  const place = document.querySelector('dialog[open]')?.opener ?? document.activeElement;
  const reading = panel.contains(place) || panel.getBoundingClientRect().top < 0;
  if (!reading) return drawPanel();
  panel.querySelector('.fresh')?.remove();
  panel.prepend(make('button', { type: 'button', class: 'small fresh', onclick: () => { panel.focus(); drawPanel(); } }, 'There are new results. Show them'));
}

async function drawCount() {
  const number = (await findings.current()).filter(({ status }) => status !== 'dismissed').length;
  fill(tabs.findings, 'Findings ', number > 0 && make('b', {}, number.toLocaleString('en')));
}

async function markUnfinished() {
  here.unfinished = new Set((await failures()).map(({ evidence_id }) => evidence_id));
  exhibits.draw();
}

const drawRest = () => Promise.all([scale.draw(true), card.draw(), drawCount(), markUnfinished()]);

/** Fetch everything anew after somebody changed something. A view that has already put itself right says so. */
async function changed(itself) {
  forget();
  await watch(true);
  await Promise.all([drawRest(), itself !== 'itself' && drawPanel()]);
}

async function tellResult() {
  const [{ findings: all }, failed] = await Promise.all([know('/findings'), failures()]);
  const number = all.filter(({ status }) => status !== 'dismissed').length;
  const found = number ? `The case has ${count(number, 'finding')}.` : failed.length ? 'The others found nothing suspicious.' : 'Nothing suspicious turned up.';
  say(failed.length ? `${count(failed.length, 'module')} did not finish. ${found}` : `Everything is examined. ${found}`);
}

/** While modules work, look at them again and again: every second at first, less often when it takes long. */
async function watch(quiet = false) {
  clearTimeout(waiting);
  const before = new Map(here.exhibits.map(item => [item.id, item.running]));
  here.exhibits = await ask('/evidence');
  exhibits.draw();
  const working = atWork();
  if (working) {
    since ||= Date.now();
    waiting = setTimeout(() => busy(null, watch), Math.min(5000, 1000 + (Date.now() - since) / 30));
  }
  const ready = here.exhibits.filter(item => before.get(item.id) && !item.running);
  if (ready.length) forget();
  if (since && !working) {
    since = 0;
    await tellResult();
  }
  if (quiet || !ready.length) return;
  await Promise.all([drawRest(), offerPanel()]);
}

for (const [name, tab] of Object.entries(tabs)) {
  tab.onclick = () => move({ tab: name, q: '' });
  tab.onkeydown = ({ key }) => {
    const next = { ArrowRight: TABS.indexOf(name) + 1, ArrowLeft: TABS.indexOf(name) - 1, Home: 0, End: -1 }[key];
    if (next === undefined) return;
    tabs[TABS.at(next % TABS.length)].focus();
    move({ tab: TABS.at(next % TABS.length), q: '' });
  };
}
const words = find('search').q;
find('search').onsubmit = event => {
  event.preventDefault();
  move({ q: words.value.trim() });
  if (words.value.trim()) panel.focus();
};
words.addEventListener('search', () => { if (!words.value && here.q) move({ q: '' }); });

if (find('export')) find('export').onclick = card.exportWindow;
if (find('change')) find('change').onclick = () => busy(null, async () => card.changeWindow(await ask('')));
if (find('reopen')) find('reopen').onclick = ({ currentTarget }) => busy(currentTarget, () => card.closeCase(false));
find('runPipelineBtn').onclick = ({ currentTarget }) => busy(currentTarget, async () => { await ask('/examine', { method: 'POST' }); await changed(); });

const note = find('note'), readAll = find('readAll');
if (readAll) {
  const measure = () => { readAll.hidden = note.classList.contains('long') && note.scrollHeight <= note.clientHeight + 2; };
  new ResizeObserver(measure).observe(note);
  readAll.onclick = () => {
    const long = note.classList.toggle('long');
    readAll.textContent = long ? 'Read all' : 'Show less';
    readAll.setAttribute('aria-expanded', String(!long));
  };
}

function keyWindow() {
  const inside = find('keys').content.cloneNode(true);
  bindKeySwitch(inside.querySelector('[name="keys"]'));
  openWindow('Keys', [inside, make('div', { class: 'buttons' }, make('button', { type: 'button', class: 'main', data: { close: '' } }, 'Close'))]);
}

addEventListener('keydown', event => {
  if (event.ctrlKey || event.metaKey || event.altKey || !keysAreOn() || event.target.closest('input:not([type="checkbox"]), textarea, select, dialog')) return;
  const { key } = event;
  if (key === '/') {
    event.preventDefault();
    words.focus();
    words.select();
  } else if (key === '?') keyWindow();
  else if (/^\d$/.test(key) && (key === '0' || here.exhibits.some(({ number }) => number === Number(key)))) look(Number(key) || null);
  else if (here.tab === 'findings' && !here.q && 'jkcdno'.includes(key)) findings.key(key);
});

function read() {
  readAddress();
  words.value = here.q;
}
addEventListener('hashchange', () => {
  read();
  exhibits.draw();
  busy(null, () => Promise.all([scale.draw(), drawPanel(), card.draw(), drawCount()]));
});

read();
exhibits.listen(changed);
card.listen(changed);
drawFilter();
markTabs();
busy(null, async () => {
  await watch(true);
  await Promise.all([drawRest(), drawPanel()]);
});
