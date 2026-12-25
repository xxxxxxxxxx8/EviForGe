import { api, find, go, onSubmit } from './base.js';

const signIn = body => api('/auth/token', { method: 'POST', body: new URLSearchParams(body) });

const door = find('signIn');
if (door) onSubmit(door, async ({ username, password }) => {
  await signIn({ username, password });
  go(door.dataset.next);
});

const setUp = find('setUp');
if (setUp) onSubmit(setUp, async ({ username, password, setup_token }) => {
  await api('/auth/bootstrap', { method: 'POST', json: { username, password, setup_token: setup_token || null } });
  await signIn({ username, password });
  go('/web');
});

const authorise = find('authorise');
if (authorise) onSubmit(authorise, async () => {
  await api('/auth/ack', { method: 'POST', json: { text: authorise.dataset.text, actor: document.documentElement.dataset.user ?? 'local' } });
  go(authorise.dataset.next);
});
