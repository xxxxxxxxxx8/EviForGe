import { api, base, busy, clock, count, fill, find, make, mayEdit, trouble } from './base.js';

const node = find('job'), { id, case: owner, evidence, module } = node.dataset;
const STATES = { PENDING: 'Waits for its turn', RUNNING: 'Is working', COMPLETED: 'Done', FAILED: 'Did not finish' };

function lasted({ started_at, completed_at }) {
  const seconds = (new Date(completed_at) - new Date(started_at)) / 1000;
  return seconds < 1 ? 'less than a second' : seconds < 120 ? count(Math.round(seconds), 'second') : count(Math.round(seconds / 60), 'minute');
}

async function draw() {
  let job;
  try {
    job = await api(`/jobs/${id}`);
  } catch (error) {
    return fill(node, trouble(error, draw));
  }
  const fact = (name, value) => value && [make('dt', {}, name), make('dd', {}, value)];
  const file = job.output_files[0];
  const text = (title, words, open) => words && make('details', { open }, make('summary', {}, title), make('pre', { tabIndex: 0 }, words));
  fill(node,
    job.status === 'FAILED' && make('p', { class: 'wrong' }, job.error ?? 'The module stopped without giving a reason.'),
    job.result_preview?.summary && make('p', {}, job.result_preview.summary),
    make('dl', { class: 'facts' }, fact('State', STATES[job.status]), fact('Asked for', `${clock(job.queued_at)} UTC`), fact('Started', job.started_at && `${clock(job.started_at)} UTC`), fact('Took', job.completed_at && job.started_at && lasted(job)),
      fact('Result', file && make('a', { href: `${base}/web/cases/${owner}#${new URLSearchParams({ tab: 'files', file })}` }, 'Look at the result'))),
    text('Details for the people who run this server', job.stderr), text('What the module printed', job.stdout));
  const working = ['PENDING', 'RUNNING'].includes(job.status);
  find('again').hidden = working || !evidence || !mayEdit;
  if (working) setTimeout(draw, 1000);
}

find('again').onclick = ({ currentTarget }) => busy(currentTarget, async () => {
  const fresh = await api(`/cases/${owner}/jobs`, { method: 'POST', json: { module, evidence_id: evidence } });
  location.assign(`${base}/web/jobs/${fresh.id}`);
});
draw();
