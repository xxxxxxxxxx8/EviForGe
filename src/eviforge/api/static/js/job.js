import { api, busy, clock, count, fill, find, make } from './base.js';

const id = find('job').dataset.id;
const STATES = { PENDING: 'Waiting', RUNNING: 'Working', COMPLETED: 'Done', FAILED: 'Failed' };

async function draw() {
  const job = await api(`/jobs/${id}`);
  const fact = (name, value) => value && [make('dt', {}, name), make('dd', {}, value)];
  const text = (title, words) => words && [make('h2', {}, title), make('pre', {}, words)];
  fill(find('details'),
    make('dl', { class: 'facts' }, fact('State', STATES[job.status]), fact('Asked for', clock(job.queued_at)), fact('Started', clock(job.started_at)), fact('Finished', clock(job.completed_at)), fact('Files', job.output_files.length && count(job.output_files.length, 'file'))),
    text('What went wrong', job.error), text('Result', job.result_preview && JSON.stringify(job.result_preview, null, 2)), text('Technical details', job.stderr), text('Output', job.stdout));
  if (['PENDING', 'RUNNING'].includes(job.status)) setTimeout(() => busy(null, draw), 1000);
}
busy(null, draw);
