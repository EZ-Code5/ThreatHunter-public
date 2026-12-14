// hthAi — local AI answer helpers (plain browser JS, no modules, no libraries)

function hthAiIsRequest(path) {
  if (!path) return false;
  return path.indexOf('/ai/') !== -1 || path.indexOf('/ask') !== -1 || path.indexOf('/explain') !== -1;
}

function hthAiMarkdown(box) {
  if (!box) return null;
  const textEl = box.querySelector('.ai-text');
  if (!textEl) return null;
  let source = box.getAttribute('data-ai-source');
  if (!source) {
    const nearestBody = box.closest('#drawer-body');
    const pageHead = nearestBody ? nearestBody.querySelector('.page-head p') : null;
    source = pageHead ? pageHead.textContent.trim() : document.title;
  }
  source = String(source || '').replace(/\s+/g, ' ').trim();
  return '## Local AI answer\n\n**Source:** ' + source + '\n\n' + textEl.textContent.trim();
}

function hthCopyAi(button) {
  if (!button) return;
  try {
    const box = button.closest('.ai-box');
    const markdown = hthAiMarkdown(box);
    const label = button.textContent;
    const done = (msg) => {
      button.textContent = msg;
      setTimeout(() => { button.textContent = label; }, 1500);
    };

    if (markdown == null) { done('Copy failed'); return; }

    const fallback = () => {
      try {
        const ta = document.createElement('textarea');
        ta.value = markdown;
        ta.setAttribute('aria-hidden', 'true');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        done(ok ? 'Copied' : 'Copy failed');
      } catch (e) {
        done('Copy failed');
      }
    };

    if (navigator.clipboard && navigator.clipboard.writeText) {
      let settled = false;
      const timer = setTimeout(() => { if (!settled) { settled = true; fallback(); } }, 700);
      Promise.resolve(navigator.clipboard.writeText(markdown)).then(() => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        done('Copied');
      }).catch(() => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        fallback();
      });
    } else {
      fallback();
    }
  } catch (e) {
    // never throws
  }
}

function hthAiInitProgress() {
  const el = document.getElementById('ai-progress');
  if (!el) return;
  const hide = () => el.classList.remove('show');

  document.body.addEventListener('htmx:beforeRequest', (evt) => {
    const d = evt.detail || {};
    let path = (d.pathInfo && d.pathInfo.requestPath) ||
      (d.requestConfig && d.requestConfig.path) ||
      (d.elt && d.elt.getAttribute && (d.elt.getAttribute('hx-post') || d.elt.getAttribute('hx-get'))) ||
      (evt.target && (evt.target.getAttribute('hx-post') || evt.target.getAttribute('hx-get')));
    if (!path && evt.target && evt.target.closest) {
      const elTarget = evt.target.closest('[hx-post], [hx-get]');
      if (elTarget) {
        path = elTarget.getAttribute('hx-post') || elTarget.getAttribute('hx-get');
      }
    }
    if (hthAiIsRequest(path)) el.classList.add('show');
  });

  for (const name of ['htmx:afterRequest', 'htmx:sendError', 'htmx:timeout']) {
    document.body.addEventListener(name, hide);
  }
}

window.hthAiIsRequest = hthAiIsRequest;
window.hthAiMarkdown = hthAiMarkdown;
window.hthCopyAi = hthCopyAi;
window.hthAiInitProgress = hthAiInitProgress;
