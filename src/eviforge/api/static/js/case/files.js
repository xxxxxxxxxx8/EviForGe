import { base, busy, bytes, fill, make, marker, mayEdit, save, say } from '../base.js';
import { ask, here, id } from './here.js';

const PICTURES = /\.(png|jpe?g|gif|webp|bmp)$/i;
const GROUPS = [['recovered', 'Recovered files'], ['result', 'Results'], ['report', 'Reports']];
let open = null;

export const openFile = path => { open = path; };

function table([head, ...rows]) {
  return make('div', { class: 'wide' }, make('table', {}, make('thead', {}, make('tr', {}, head.map(text => make('th', {}, text)))), make('tbody', {}, rows.map(row => make('tr', {}, row.map(text => make('td', {}, text)))))));
}

async function picture(path) {
  const data = await (await fetch(`${base}/api/artifacts/${id}/${path.split('/').map(encodeURIComponent).join('/')}`)).blob();
  const address = URL.createObjectURL(new Blob([data], { type: 'image/*' }));
  return make('img', { src: address, alt: 'The recovered picture', onload: () => URL.revokeObjectURL(address) });
}

async function preview(file, node, reload) {
  const about = await ask(`/artifacts/file?path=${encodeURIComponent(file.path)}`);
  const shown = {
    json: () => make('pre', {}, JSON.stringify(about.data, null, 2)),
    jsonl: () => make('pre', {}, about.data.map(line => JSON.stringify(line)).join('\n')),
    csv: () => table(about.rows),
    text: () => make('pre', {}, about.text),
    binary: () => make('p', { class: 'soft' }, 'This file is not made of text. Save it and open it with the right program.'),
    too_large: () => make('p', { class: 'soft' }, 'This file is too large to show here. Save it to look at it.'),
  };
  const promote = make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, async () => {
    const fresh = await ask('/evidence/from-artifact', { method: 'POST', json: { path: file.path } });
    await ask(`/evidence/${fresh.id}/examine`, { method: 'POST' });
    say(`${fresh.name} is an exhibit of its own now`);
    reload(true);
  }) }, 'Make it an exhibit');
  fill(node, make('h2', {}, file.name), make('p', { class: 'soft' }, `${file.path.split('/')[0]}, ${bytes(file.size)}`),
    make('div', { class: 'buttons' }, make('button', { type: 'button', onclick: ({ currentTarget }) => busy(currentTarget, () => save(`/api/artifacts/${id}/${file.path.split('/').map(encodeURIComponent).join('/')}`, file.name)) }, 'Save'), file.kind === 'recovered' && mayEdit && promote),
    PICTURES.test(file.name) ? await picture(file.path) : shown[about.kind](), about.truncated && make('p', { class: 'soft' }, 'Only the beginning is shown.'));
}

export async function show(panel, reload) {
  const files = (await ask('/files')).filter(({ number }) => !here.exhibit || number === here.exhibit);
  if (!files.length) return fill(panel, make('div', { class: 'nothing' }, make('h2', {}, 'No files yet'), make('p', {}, 'Results, recovered files and reports are kept here.')));
  const view = make('div', { class: 'preview' }, make('p', { class: 'nothing' }, 'Choose a file to look inside.'));
  const buttons = new Map();
  const choose = file => busy(null, async () => {
    buttons.forEach((button, path) => button.setAttribute('aria-current', String(path === file.path)));
    await preview(file, view, reload);
  });
  const entry = file => {
    const button = make('button', { type: 'button', onclick: () => choose(file) }, !here.exhibit && [marker(file.number), file.number && ' '], file.name);
    buttons.set(file.path, button);
    return make('li', {}, button);
  };
  const groups = GROUPS.map(([kind, title]) => [title, files.filter(file => file.kind === kind)]).filter(([, found]) => found.length);
  fill(panel, make('div', { class: 'files' }, make('nav', { 'aria-label': 'Files' }, groups.map(([title, found]) => [make('h3', { class: 'bar' }, title), make('ul', {}, found.map(entry))])), view));
  const wanted = files.find(({ path }) => path === open);
  open = null;
  if (wanted) choose(wanted);
}
