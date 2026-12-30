const find = selector => document.querySelector(selector);
const root = document.documentElement;
function theme(light) {
  root.classList.toggle('light', light);
  find('#theme').textContent = light ? '☾' : '☼';
}
theme(localStorage.getItem('theme') === 'light');
find('#theme').onclick = () => {
  theme(!root.classList.contains('light'));
  localStorage.setItem('theme', root.className || 'dark');
};
find('#toggle').onclick = () => {
  find('#toggle').setAttribute('aria-expanded', find('nav').classList.toggle('open'));
};
for (const a of document.querySelectorAll('aside a')) {
  if (a.pathname === location.pathname) {
    a.classList.add('current');
    a.setAttribute('aria-current', 'page');
  }
}
for (const block of document.querySelectorAll('pre')) {
  const button = document.createElement('button');
  button.className = 'copy';
  button.textContent = 'Copy';
  button.onclick = async () => {
    const code = block.querySelector('code');
    try {
      await navigator.clipboard.writeText(code.textContent.trimEnd());
      button.textContent = 'Copied';
    } catch {
      window.getSelection().selectAllChildren(code);
      button.textContent = 'Selected';
    }
    setTimeout(() => button.textContent = 'Copy', 1600);
  };
  block.append(button);
}
const dialog = find('dialog');
const input = find('input');
const results = find('#results');
let index;
function search() {
  const query = input.value.toLowerCase().trim();
  const matches = (index || []).map(([url, guide, title, body]) => {
    const rank = [title, guide, body].findIndex(text => text.toLowerCase().includes(query));
    return {url, guide, title, rank};
  }).filter(row => row.rank >= 0).sort((a,b) => a.rank - b.rank);
  results.replaceChildren();
  for (const row of matches) {
    const link = document.createElement('a');
    link.href = row.url;
    const subtitle = document.createElement('small');
    subtitle.textContent = row.guide;
    link.append(subtitle, row.title);
    link.onclick = () => dialog.close();
    results.append(link);
  }
  if (!matches.length) results.textContent = 'No matching sections. Try “offline” or “Rails”.';
}
input.oninput = search;
find('form').onsubmit = event => {
  if (!event.submitter && results.firstElementChild) {
    event.preventDefault();
    results.firstElementChild.click();
  }
};
input.onkeydown = event => {
  if (event.key === 'Enter') {
    event.preventDefault();
    results.firstElementChild?.click();
  }
};
find('#search').onclick = async () => {
  dialog.showModal();
  input.select();
  results.textContent = 'Loading…';
  try {
    index ||= await (await fetch('search.json')).json();
    search();
  } catch {
    results.textContent = 'Search unavailable. Browse the guides from Docs.';
  }
};
document.addEventListener('keydown', event => {
  if (event.key === '/' && !dialog.open) {
    event.preventDefault();
    find('#search').click();
  }
  if (event.key === 'Escape' && find('nav').classList.contains('open')) find('#toggle').click();
});
