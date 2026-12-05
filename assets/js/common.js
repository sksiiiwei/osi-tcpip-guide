/* Общий каркас: шапка, подвал, тема, всплывающие термины, оглавление, копирование */
(function () {
  'use strict';
  const PAGES = [
    ['index.html', 'Главная', 'index'],
    ['layers.html', 'Уровни', 'layers'],
    ['packet.html', 'Путь пакета', 'packet'],
    ['headers.html', 'Заголовки', 'headers'],
    ['tools.html', 'Инструменты', 'tools'],
    ['security.html', 'Взгляд ИБ', 'security'],
    ['quiz.html', 'Тест', 'quiz']
  ];
  const cur = document.body.dataset.page;
  const safe = (fn) => { try { return fn(); } catch (e) { return null; } };

  // тема
  const saved = safe(() => localStorage.getItem('theme'));
  if (saved === 'dark' || saved === 'light') document.documentElement.dataset.theme = saved;
  const isDark = () => document.documentElement.dataset.theme === 'dark' || (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme: dark)').matches);

  // шапка
  const hdr = document.createElement('header');
  hdr.className = 'site-header';
  hdr.innerHTML = `<div class="wrap">
    <a class="brand" href="index.html"><span class="brand-mark" aria-hidden="true"><i></i><i></i><i></i><i></i></span>OSI · TCP/IP</a>
    <nav class="nav" id="nav" aria-label="Разделы">${PAGES.map(p => `<a href="${p[0]}"${p[2] === cur ? ' aria-current="page"' : ''}>${p[1]}</a>`).join('')}
      <button class="icon-btn theme-btn" id="themeBtn" type="button" aria-label="Сменить тему" title="Сменить тему"></button></nav>
    <button class="icon-btn nav-toggle" id="navToggle" type="button" aria-label="Меню" aria-expanded="false">☰</button>
  </div>`;
  document.body.prepend(hdr);
  const tb = document.getElementById('themeBtn');
  const paintTheme = () => { tb.textContent = isDark() ? '☀' : '☾'; };
  paintTheme();
  tb.addEventListener('click', () => {
    const next = isDark() ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    safe(() => localStorage.setItem('theme', next));
    paintTheme();
  });
  const nt = document.getElementById('navToggle'), nav = document.getElementById('nav');
  nt.addEventListener('click', () => { const o = nav.classList.toggle('open'); nt.setAttribute('aria-expanded', o); });

  // подвал
  const ft = document.createElement('footer');
  ft.className = 'site-footer';
  ft.innerHTML = `<div class="wrap"><span>Учебное пособие по сетевым моделям OSI и TCP/IP. Адреса в примерах — из документационных диапазонов (RFC 5737), реальных хостов не затрагивают.</span><span><a href="glossary.html">Словарь терминов</a> · <a href="quiz.html">Проверить себя</a></span></div>`;
  document.body.appendChild(ft);

  // всплывающие термины
  let pop = null, popFor = null;
  function closePop() { if (pop) { pop.remove(); pop = null; } if (popFor) popFor.classList.remove('open'); popFor = null; }
  function openPop(el) {
    const g = (window.GLOSSARY || {})[el.dataset.g]; if (!g) return;
    if (popFor === el) return; closePop();
    pop = document.createElement('div'); pop.className = 'pop'; pop.setAttribute('role', 'tooltip');
    pop.innerHTML = `<b>${g[0]}</b>${g[1]}`;
    document.body.appendChild(pop); el.classList.add('open'); popFor = el;
    const r = el.getBoundingClientRect(), pr = pop.getBoundingClientRect();
    let x = r.left + scrollX, y = r.bottom + scrollY + 8;
    if (x + pr.width > scrollX + innerWidth - 10) x = scrollX + innerWidth - pr.width - 10;
    if (x < 8) x = 8;
    if (r.bottom + pr.height + 12 > innerHeight) y = r.top + scrollY - pr.height - 8;
    pop.style.left = x + 'px'; pop.style.top = y + 'px';
  }
  document.addEventListener('mouseover', e => { const t = e.target.closest && e.target.closest('.t[data-g]'); if (t) openPop(t); else if (pop && !e.target.closest('.pop')) closePop(); });
  document.addEventListener('click', e => { const t = e.target.closest && e.target.closest('.t[data-g]'); if (t) { popFor === t ? closePop() : openPop(t); } else if (!e.target.closest('.pop')) closePop(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closePop(); });
  document.addEventListener('focusin', e => { const t = e.target.closest && e.target.closest('.t[data-g]'); if (t) openPop(t); });
  document.querySelectorAll('.t[data-g]').forEach(t => { t.tabIndex = 0; });
  window.addEventListener('scroll', () => { if (pop) closePop(); }, { passive: true });

  // автооглавление по h2[id] внутри .prose / main
  const tocEl = document.getElementById('toc');
  if (tocEl) {
    const hs = [...document.querySelectorAll('[data-toc] h2[id]')];
    tocEl.innerHTML = '<b>На странице</b>' + hs.map(h => `<a href="#${h.id}">${h.dataset.short || h.textContent}</a>`).join('');
    const links = [...tocEl.querySelectorAll('a')];
    if ('IntersectionObserver' in window) {
      const io = new IntersectionObserver(es => {
        es.forEach(en => { if (en.isIntersecting) { links.forEach(l => l.classList.toggle('on', l.getAttribute('href') === '#' + en.target.id)); } });
      }, { rootMargin: '-80px 0px -70% 0px' });
      hs.forEach(h => io.observe(h));
    }
  }

  // копирование
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-copy]'); if (!b) return;
    const txt = b.dataset.copy;
    (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(() => { const o = b.textContent; b.textContent = 'скопировано'; setTimeout(() => b.textContent = o, 1100); }).catch(() => { });
  });

  window.$ = (s, r) => (r || document).querySelector(s);
  window.$$ = (s, r) => [...(r || document).querySelectorAll(s)];
  window.safeStore = {
    get: k => safe(() => localStorage.getItem(k)),
    set: (k, v) => safe(() => localStorage.setItem(k, v))
  };
  // helper: обёртка термина
  window.T = (k, text) => `<span class="t" data-g="${k}" tabindex="0">${text || (window.GLOSSARY[k] || [k])[0]}</span>`;
})();
