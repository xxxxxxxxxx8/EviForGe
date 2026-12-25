(() => {
  const wish = localStorage.getItem('eviforge_light') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'off' : 'on');
  document.documentElement.dataset.light = wish;
})();

/** Somebody may press Enter before the script of the page is there. The browser would then send the form by itself, with the password in the address. */
addEventListener('submit', event => {
  if (!event.defaultPrevented) event.target.dataset.early = '';
  event.preventDefault();
});
