(() => {
  const menu = document.getElementById('domain-lookups');
  let trigger;
  function open(event) {
    const cell = event.target.closest('[data-domain-cell]');
    if (!cell) return;
    event.preventDefault();
    const button = cell.querySelector('[data-domain]');
    if (trigger) trigger.setAttribute('aria-expanded', 'false');
    trigger = button;
    const name = button.dataset.domain;
    const domain = encodeURIComponent(name);
    menu.querySelector('strong').textContent = name;
    menu.querySelector('[data-talos]').href =
      'https://talosintelligence.com/reputation_center/lookup?search=' + domain;
    menu.querySelector('[data-vt]').href = 'https://www.virustotal.com/gui/domain/' + domain;
    const rect = button.getBoundingClientRect();
    const pointer = event.clientX || event.clientY;
    trigger.setAttribute('aria-expanded', 'true');
    menu.showPopover();
    const x = pointer ? event.clientX : rect.left;
    const y = pointer ? event.clientY : rect.bottom;
    menu.style.left = Math.max(4, Math.min(x, innerWidth - menu.offsetWidth - 8)) + 'px';
    menu.style.top = Math.max(4, Math.min(y, innerHeight - menu.offsetHeight - 8)) + 'px';
    menu.querySelector('a').focus({preventScroll: true});
  }
  document.addEventListener('contextmenu', open);
  document.addEventListener('click', event => {
    if (event.target.closest('[data-domain]')) open(event);
    if (event.target.closest('#domain-lookups a')) menu.hidePopover();
  });
  menu.addEventListener('toggle', event => {
    if (event.newState === 'closed') trigger?.setAttribute('aria-expanded', 'false');
  });
})();
