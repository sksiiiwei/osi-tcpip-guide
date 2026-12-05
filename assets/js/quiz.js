(function () {
  'use strict';
  const root = document.getElementById('quiz');
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const shuffle = a => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
  const all = window.QUIZ, TOP = window.TOPICS;
  let run = null;

  function setup() {
    const best = safeStore.get('quizBest');
    root.innerHTML = `
      <div class="setup-grid">
        <p class="lead" style="margin:0">В банке <b>${all.length}</b> вопросов: часть проверяет, что вы помните (<i>теория</i>), часть — как вы рассуждаете в реальных ситуациях (<i>понимание</i>). У каждого вопроса есть разбор и ссылка, где почитать. ${best ? `<br><span class="muted">Ваш лучший результат: <b>${esc(best)}</b></span>` : ''}</p>
        <fieldset><legend>Темы</legend><div class="chips" id="qTopics">${Object.keys(TOP).map(k => `<label class="chip on" style="cursor:pointer"><input type="checkbox" value="${k}" checked style="margin-right:6px">${TOP[k]} <span class="muted">(${all.filter(q => q.t === k).length})</span></label>`).join('')}</div></fieldset>
        <fieldset><legend>Тип вопросов</legend><div class="chips" id="qKind">
          <label class="chip on" style="cursor:pointer"><input type="radio" name="kind" value="all" checked style="margin-right:6px">Все</label>
          <label class="chip" style="cursor:pointer"><input type="radio" name="kind" value="theory" style="margin-right:6px">Теория (${all.filter(q => q.k === 'theory').length})</label>
          <label class="chip" style="cursor:pointer"><input type="radio" name="kind" value="think" style="margin-right:6px">Понимание (${all.filter(q => q.k === 'think').length})</label></div></fieldset>
        <fieldset><legend>Сколько вопросов</legend><div class="chips" id="qCount">
          <label class="chip" style="cursor:pointer"><input type="radio" name="cnt" value="10" style="margin-right:6px">10</label>
          <label class="chip on" style="cursor:pointer"><input type="radio" name="cnt" value="20" checked style="margin-right:6px">20</label>
          <label class="chip" style="cursor:pointer"><input type="radio" name="cnt" value="0" style="margin-right:6px">Все выбранные</label></div></fieldset>
        <div class="row"><button class="btn primary" id="qStart">Начать тест</button><span class="muted" id="qAvail"></span></div>
      </div>`;
    const upd = () => {
      root.querySelectorAll('.chip').forEach(c => { const i = c.querySelector('input'); c.classList.toggle('on', i.checked); });
      const n = pool().length; document.getElementById('qAvail').textContent = 'Доступно вопросов: ' + n; document.getElementById('qStart').disabled = n === 0;
    };
    root.addEventListener('change', upd); upd();
    document.getElementById('qStart').addEventListener('click', () => {
      let p = shuffle(pool()); const c = +root.querySelector('[name=cnt]:checked').value; if (c) p = p.slice(0, c); start(p);
    });
  }
  function pool() {
    const tp = [...root.querySelectorAll('#qTopics input:checked')].map(i => i.value), kind = root.querySelector('[name=kind]:checked').value;
    return all.filter(q => tp.includes(q.t) && (kind === 'all' || q.k === kind));
  }

  function start(list) { run = { list, i: 0, res: [], checked: false }; renderQ(); window.scrollTo({ top: 0, behavior: 'smooth' }); }
  function renderQ() {
    const q = run.list[run.i], multi = Array.isArray(q.a), correct = multi ? q.a : [q.a];
    const order = shuffle(q.o.map((_, i) => i)); run.cur = { order, sel: new Set(), correct };
    root.innerHTML = `
      <div class="qbar"><i style="width:${run.i / run.list.length * 100}%"></i></div>
      <div class="qcard">
        <div class="qmeta"><span>Вопрос ${run.i + 1} из ${run.list.length}</span><span class="pill">${TOP[q.t]}</span><span class="pill">${q.k === 'theory' ? 'теория' : 'понимание'}</span>${multi ? '<span class="pill" style="color:var(--l4);border-color:var(--l4)">несколько ответов</span>' : ''}</div>
        <p class="qtext">${esc(q.q)}</p>
        ${q.code ? `<pre class="qcode"><code>${esc(q.code)}</code></pre>` : ''}
        <p class="muted" style="margin:-6px 0 10px;font-size:.88rem">${multi ? 'Выберите все верные варианты.' : 'Выберите один вариант.'}</p>
        <ul class="opts" id="opts">${order.map((oi, k) => `<li><button type="button" class="opt${multi ? ' multi' : ''}" data-o="${oi}"><span class="mk">✓</span><span>${esc(q.o[oi])}</span></button></li>`).join('')}</ul>
        <div id="fb"></div>
        <div class="row"><button class="btn primary" id="qCheck" disabled>Проверить</button></div>
      </div>`;
    run.checked = false;
    document.getElementById('opts').addEventListener('click', e => {
      if (run.checked) return; const b = e.target.closest('.opt'); if (!b) return; const o = +b.dataset.o;
      if (multi) { run.cur.sel.has(o) ? run.cur.sel.delete(o) : run.cur.sel.add(o); b.classList.toggle('sel'); }
      else { run.cur.sel = new Set([o]); document.querySelectorAll('.opt').forEach(x => x.classList.toggle('sel', x === b)); }
      document.getElementById('qCheck').disabled = run.cur.sel.size === 0;
    });
    document.getElementById('qCheck').addEventListener('click', onCheck);
  }
  function onCheck() {
    const q = run.list[run.i], { sel, correct } = run.cur;
    const ok = sel.size === correct.length && correct.every(c => sel.has(c));
    run.checked = true; run.res.push({ q, ok, sel: [...sel] });
    document.querySelectorAll('.opt').forEach(b => {
      const o = +b.dataset.o, isC = correct.includes(o), isS = sel.has(o); b.disabled = true; b.classList.remove('sel');
      if (isC && isS) b.classList.add('right'); else if (isS && !isC) b.classList.add('wrong'); else if (isC) b.classList.add('missed');
      const mk = b.querySelector('.mk'); mk.textContent = isC ? '✓' : (isS ? '✕' : '');
    });
    const last = run.i === run.list.length - 1;
    document.getElementById('fb').innerHTML = `<div class="explain ${ok ? '' : 'bad'}"><b class="v">${ok ? 'Верно' : (sel.size && correct.some(c => sel.has(c)) && correct.length > 1 ? 'Не совсем' : 'Неверно')}</b><p>${esc(q.e)}</p>${q.ref ? `<p><a href="${q.ref}">Где почитать →</a></p>` : ''}</div>`;
    const btn = document.getElementById('qCheck'); btn.disabled = false; btn.textContent = last ? 'Показать результат' : 'Дальше →';
    btn.replaceWith(btn.cloneNode(true)); document.getElementById('qCheck').addEventListener('click', () => { if (last) result(); else { run.i++; renderQ(); } });
  }
  function result() {
    const n = run.list.length, right = run.res.filter(r => r.ok).length, pct = Math.round(right / n * 100);
    const by = {}; run.res.forEach(r => { const t = r.q.t; (by[t] = by[t] || [0, 0]); by[t][1]++; if (r.ok) by[t][0]++; });
    const verdict = pct >= 90 ? 'Отлично: картина сложилась.' : pct >= 70 ? 'Хороший уровень. Посмотрите разборы ошибок ниже — там самые тонкие места.' : pct >= 50 ? 'База есть, но есть пробелы. Вернитесь к разделам по слабым темам и пройдите тест ещё раз.' : 'Стоит ещё раз пройти материал: начните с «Уровней» и «Пути пакета».';
    const prev = safeStore.get('quizBest'); const bestPct = prev ? parseInt(prev) : -1;
    if (pct > bestPct) safeStore.set('quizBest', pct + '% (' + right + ' из ' + n + ')');
    const bad = run.res.filter(r => !r.ok);
    root.innerHTML = `
      <div class="qcard"><div class="row" style="gap:24px;align-items:flex-end"><div class="score-big">${right}<span class="muted" style="font-size:.4em;font-weight:500"> из ${n}</span></div><div><b style="font:650 1.3rem var(--f-head)">${pct}%</b><p style="margin:0">${verdict}</p></div></div>
      <h3>По темам</h3><div class="topic-res">${Object.keys(by).map(t => { const p = Math.round(by[t][0] / by[t][1] * 100); return `<div class="tr"><span>${TOP[t]}</span><div class="bar"><i class="${p < 50 ? 'low' : p < 80 ? 'mid' : ''}" style="width:${p}%"></i></div><span class="mono">${by[t][0]}/${by[t][1]}</span></div>`; }).join('')}</div>
      <div class="row"><button class="btn primary" id="again">Новый тест</button>${bad.length ? `<button class="btn" id="retry">Повторить ошибки (${bad.length})</button>` : ''}</div></div>
      ${bad.length ? `<h3 style="margin-top:2em">Разбор ошибок</h3>${bad.map(r => `<div class="mist"><div class="q">${esc(r.q.q)}</div><div class="muted" style="font-size:.9rem">Правильно: ${(Array.isArray(r.q.a) ? r.q.a : [r.q.a]).map(i => esc(r.q.o[i])).join('; ')}</div><p style="margin:6px 0 0">${esc(r.q.e)}${r.q.ref ? ` <a href="${r.q.ref}">Где почитать →</a>` : ''}</p></div>`).join('')}` : '<p class="callout tip" style="margin-top:1.6em"><b>Без ошибок</b>Все ответы верны. Попробуйте режим «Понимание» со всеми темами — он строже.</p>'}`;
    document.getElementById('again').addEventListener('click', setup);
    const rt = document.getElementById('retry'); if (rt) rt.addEventListener('click', () => start(shuffle(bad.map(r => r.q))));
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }
  setup();
})();
