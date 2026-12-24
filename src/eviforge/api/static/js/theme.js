(() => {
  const wish = localStorage.getItem('eviforge_light') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'off' : 'on');
  document.documentElement.dataset.light = wish;
})();
