/* Страница «Уровни»: просмотр уровней, демо, таблица протоколов */
(function () {
  'use strict';
  const view = $('#ldetail'), side = $('#sideStack');
  let cur = 7;

  function demoHtml(k) {
    return ({
      wave: `<div class="tool"><h3>Как бит становится сигналом</h3><p class="sub">Введите байт и сравните два способа кодирования. В NRZ длинная серия одинаковых битов — ровная линия, по которой не понять, сколько их было. В Manchester перепад есть в каждом бите — по нему приёмник синхронизируется.</p>
        <div class="row" style="margin-bottom:10px"><label class="f">Байт (hex)<input id="wv" class="mono" type="text" value="4B" maxlength="2" style="width:90px"></label>
        <div class="chips" style="align-self:end"><button class="chip" data-v="00">00 (нули)</button><button class="chip" data-v="FF">FF (единицы)</button><button class="chip" data-v="AA">AA (преамбула)</button><button class="chip" data-v="4B">4B (“K”)</button></div></div>
        <div id="wvOut"></div></div>`,
      switch: `<div class="tool"><h3>Симулятор коммутатора</h3><p class="sub">Таблица MAC изначально пуста. Отправьте несколько кадров и смотрите, как коммутатор учится и когда перестаёт «кричать на всех».</p>
        <div class="row" style="margin-bottom:12px"><label class="f">Откуда<select id="swFrom"><option>A</option><option>B</option><option>C</option><option>D</option></select></label>
        <label class="f">Кому<select id="swTo"><option>B</option><option>A</option><option>C</option><option>D</option><option value="*">все (broadcast)</option></select></label>
        <button class="btn primary" id="swSend" style="align-self:end">Отправить кадр</button><button class="btn" id="swReset" style="align-self:end">Сбросить</button></div>
        <div class="cols2"><div><div id="swPorts" class="chips" style="margin-bottom:10px"></div><div class="tbl-wrap"><table><thead><tr><th>MAC</th><th>Порт</th></tr></thead><tbody id="swTbl"><tr><td colspan="2" class="muted">пусто</td></tr></tbody></table></div></div>
        <div><b style="font:650 .95rem var(--f-head)">Что произошло</b><ol id="swLog" class="muted" style="padding-left:1.1em;font-size:.92rem"></ol></div></div></div>`,
      route: `<div class="tool"><h3>Таблица маршрутизации: longest prefix match</h3><p class="sub">Введите IP-адрес получателя. Подходящие записи подсвечены, но выбирается самая специфичная — с самым длинным префиксом.</p>
        <div class="row" style="margin-bottom:10px"><label class="f">Destination IP<input id="rtIp" class="mono" type="text" value="10.20.30.40" style="width:170px"></label>
        <div class="chips" style="align-self:end"><button class="chip" data-v="10.20.30.40">10.20.30.40</button><button class="chip" data-v="10.20.99.1">10.20.99.1</button><button class="chip" data-v="10.9.9.9">10.9.9.9</button><button class="chip" data-v="192.168.1.77">192.168.1.77</button><button class="chip" data-v="203.0.113.50">203.0.113.50</button></div></div>
        <div class="tbl-wrap"><table><thead><tr><th>Сеть</th><th>Следующий хоп</th><th>Интерфейс</th><th>Совпало?</th></tr></thead><tbody id="rtTbl"></tbody></table></div><div id="rtOut" class="callout tip" style="margin-top:0"></div></div>`,
      stream: `<div class="tool"><h3>Поток против сообщений</h3><p class="sub">Клиент вызывает send() дважды. Что увидит получатель, зависит от протокола.</p>
        <div class="row" style="margin-bottom:12px"><label class="f">Сообщение 1<input id="stA" type="text" value="HELLO" style="width:130px"></label><label class="f">Сообщение 2<input id="stB" type="text" value="WORLD" style="width:130px"></label>
        <label class="row" style="align-self:end;gap:6px"><input type="checkbox" id="stLoss"> потеря первого пакета в сети</label></div>
        <div class="row"><button class="btn primary" id="stTcp">Отправить по TCP</button><button class="btn primary" id="stUdp">Отправить по UDP</button></div>
        <div id="stOut" style="margin-top:14px"></div></div>`,
      enc: `<div class="tool"><h3>Как текст и числа превращаются в байты</h3><p class="sub">Один и тот же текст — разные байты в разных кодировках. А число в сети всегда идёт «старшим байтом вперёд».</p>
        <div class="grid2"><div><label class="f">Текст<input id="enT" type="text" value="Я ping" style="width:100%"></label><div id="enTOut" style="margin-top:10px"></div></div>
        <div><label class="f">Число (например, порт)<input id="enN" type="number" min="0" max="4294967295" value="80" style="width:100%"></label><div id="enNOut" style="margin-top:10px"></div></div></div></div>`
    })[k] || '';
  }

  /* ---------- демо: волна ---------- */
  function mountWave() {
    const inp = $('#wv'), out = $('#wvOut');
    function draw() {
      let v = parseInt(inp.value, 16); if (isNaN(v)) v = 0; v &= 255;
      const bits = v.toString(2).padStart(8, '0').split('').map(Number), W = 44, H = 34, m = 8;
      let nrz = `M0 ${bits[0] ? m : H + m}`, man = '';
      let prevN = null; const pts = [];
      bits.forEach((b, i) => { const x = i * W, y = b ? m : H + m; if (i === 0) pts.push(`M${x} ${y}`); else pts.push(`L${x} ${prevN} L${x} ${y}`); pts.push(`L${x + W} ${y}`); prevN = y; });
      nrz = pts.join(' ');
      const mp = []; let py = null;
      bits.forEach((b, i) => { const x = i * W, a = b ? H + m : m, c = b ? m : H + m; /* 1: вверх, 0: вниз */ if (i === 0) mp.push(`M${x} ${a}`); else if (py !== a) mp.push(`L${x} ${py} L${x} ${a}`); mp.push(`L${x + W / 2} ${a} L${x + W / 2} ${c} L${x + W} ${c}`); py = c; });
      man = mp.join(' ');
      const grid = bits.map((b, i) => `<line x1="${i * W}" x2="${i * W}" y1="0" y2="${(H + m) * 2 + 20}" stroke="var(--line)" stroke-dasharray="3 3"/><text x="${i * W + W / 2}" y="${(H + m) * 2 + 16}" text-anchor="middle" font-family="var(--f-mono)" font-size="13" fill="var(--ink)">${b}</text>`).join('');
      const svg = (path, title) => `<div style="margin-bottom:6px;font:600 .88rem var(--f-head)">${title}</div><svg viewBox="-4 -4 ${W * 8 + 8} ${H + m * 2 + 8}" width="100%" style="max-width:${W * 8 + 8}px;display:block;margin-bottom:10px"><g>${bits.map((b, i) => `<line x1="${i * W}" x2="${i * W}" y1="0" y2="${H + m * 2}" stroke="var(--line)" stroke-dasharray="3 3"/>`).join('')}</g><path d="${path}" fill="none" stroke="var(--l1)" stroke-width="2.5" stroke-linejoin="round"/></svg>`;
      out.innerHTML = `<div class="mono" style="margin-bottom:8px">биты: ${bits.join(' ')}</div>` + svg(nrz, 'NRZ: 1 — высокий уровень, 0 — низкий') + svg(man, 'Manchester: 1 — перепад вверх, 0 — вниз (так в IEEE 802.3; в другом варианте полярность обратная)');
    }
    inp.addEventListener('input', draw);
    $$('.chip[data-v]', view).forEach(c => c.addEventListener('click', () => { inp.value = c.dataset.v; draw(); }));
    draw();
  }

  /* ---------- демо: коммутатор ---------- */
  function mountSwitch() {
    const hosts = { A: '…:0a', B: '…:0b', C: '…:0c', D: '…:0d' }, port = { A: 1, B: 2, C: 3, D: 4 };
    let table = {}; const log = $('#swLog');
    const ports = $('#swPorts');
    ports.innerHTML = Object.keys(hosts).map(h => `<span class="chip" style="cursor:default">порт ${port[h]} — хост ${h} (<span class="mono">${hosts[h]}</span>)</span>`).join('');
    function paint() {
      const k = Object.keys(table);
      $('#swTbl').innerHTML = k.length ? k.map(h => `<tr><td class="mono">${hosts[h]} (${h})</td><td>${table[h]}</td></tr>`).join('') : '<tr><td colspan="2" class="muted">пусто</td></tr>';
    }
    $('#swSend').addEventListener('click', () => {
      const f = $('#swFrom').value, t = $('#swTo').value; const li = document.createElement('li');
      if (f === t) { li.textContent = 'Отправитель и получатель совпадают — выберите разные хосты.'; log.prepend(li); return; }
      const learned = table[f] === undefined; table[f] = port[f];
      const others = Object.keys(port).filter(h => h !== f).map(h => port[h]);
      let msg = `${f} → ${t === '*' ? 'все' : t}: коммутатор ${learned ? 'запомнил, что ' + f + ' — за портом ' + port[f] + '; ' : 'уже знает ' + f + '; '}`;
      if (t === '*') msg += `это broadcast (ff:ff:ff:ff:ff:ff) → рассылка на порты ${others.join(', ')}.`;
      else if (table[t] !== undefined) msg += `MAC получателя известен (порт ${table[t]}) → кадр уходит <b>только</b> на порт ${table[t]}. Остальные ничего не слышат.`;
      else msg += `MAC ${t} в таблице нет → <b>flooding</b>: кадр на порты ${others.join(', ')}. Ответ ${t} научит коммутатор.`;
      li.innerHTML = msg; log.prepend(li); paint();
    });
    $('#swReset').addEventListener('click', () => { table = {}; log.innerHTML = ''; paint(); });
  }

  /* ---------- демо: маршрутизация ---------- */
  const ROUTES = [['0.0.0.0', 0, '192.168.1.1', 'eth0 (шлюз по умолчанию)'], ['192.168.1.0', 24, '— (подключена)', 'eth0'], ['10.0.0.0', 8, '192.168.1.254', 'eth0 (корп. VPN)'], ['10.20.0.0', 16, '192.168.1.253', 'eth0'], ['10.20.30.0', 24, '192.168.1.252', 'eth0']];
  const ipn = s => { const p = s.trim().split('.').map(Number); if (p.length !== 4 || p.some(x => !(x >= 0 && x <= 255) || isNaN(x))) return null; return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; };
  function mountRoute() {
    const inp = $('#rtIp');
    function go() {
      const d = ipn(inp.value);
      if (d === null) { $('#rtTbl').innerHTML = ROUTES.map(r => `<tr><td class="mono">${r[0]}/${r[1]}</td><td class="mono">${r[2]}</td><td>${r[3]}</td><td>—</td></tr>`).join(''); $('#rtOut').innerHTML = '<b>Неверный адрес</b>Введите IPv4 в формате a.b.c.d, например 10.20.30.40.'; return; }
      let best = -1;
      const rows = ROUTES.map((r, i) => { const m = r[1] === 0 ? 0 : (0xFFFFFFFF << (32 - r[1])) >>> 0; const ok = ((d & m) >>> 0) === ((ipn(r[0]) & m) >>> 0); if (ok && (best < 0 || r[1] > ROUTES[best][1])) best = i; return ok; });
      $('#rtTbl').innerHTML = ROUTES.map((r, i) => `<tr class="${i === best ? 'hl' : ''}"><td class="mono">${r[0]}/${r[1]}</td><td class="mono">${r[2]}</td><td>${r[3]}</td><td>${rows[i] ? (i === best ? '<b class="pill-ok">да, самый длинный префикс</b>' : 'да, но короче') : '<span class="muted">нет</span>'}</td></tr>`).join('');
      const r = ROUTES[best];
      $('#rtOut').innerHTML = `<b>Решение</b>Выбран маршрут <code>${r[0]}/${r[1]}</code>. ` + (r[2].startsWith('—') ? `Получатель в той же сети: делаем ARP на сам адрес <code>${inp.value}</code> и шлём ему кадр напрямую.` : `Кадр уходит на ${r[2]}: сначала ARP на ${r[2]}, потом кадр с MAC этого хопа. IP получателя в пакете остаётся <code>${inp.value}</code>.`);
    }
    inp.addEventListener('input', go);
    $$('.chip[data-v]', view).forEach(c => c.addEventListener('click', () => { inp.value = c.dataset.v; go(); }));
    go();
  }

  /* ---------- демо: поток / сообщения ---------- */
  function mountStream() {
    const out = $('#stOut'), esc = PKT.esc;
    const box = (arr, cls) => '<div class="chips" style="margin-top:6px">' + arr.map(s => `<span class="chip" style="cursor:default;font-family:var(--f-mono)" >${s === '' ? '∅' : esc(s)}</span>`).join('') + '</div>';
    $('#stTcp').addEventListener('click', () => {
      const a = $('#stA').value, b = $('#stB').value, all = a + b, lost = $('#stLoss').checked;
      let parts = []; if (all.length < 2) parts = [all]; else { const cuts = 1 + Math.floor(Math.random() * 2); let pos = [...new Set(Array.from({ length: cuts }, () => 1 + Math.floor(Math.random() * (all.length - 1))))].sort((x, y) => x - y); let p = 0; pos.forEach(c => { parts.push(all.slice(p, c)); p = c; }); parts.push(all.slice(p)); }
      out.innerHTML = `<div><b>TCP.</b> Получатель вызывает recv() и получает <b>поток байт</b> «${esc(all)}» — границы между сообщениями исчезли. Порции чтения могут быть, например, такими:</div>${box(parts)}<p class="muted" style="margin-top:8px">${lost ? 'Первый сегмент потерялся — TCP заметил отсутствие ACK и отправил его повторно: данные дошли целыми и в порядке, но с задержкой.' : 'Как порезать поток на recv() — решает ОС и сеть, а не отправитель. Приложение само должно уметь находить границу сообщения (длина в начале, разделитель).'}</p>`;
    });
    $('#stUdp').addEventListener('click', () => {
      const a = $('#stA').value, b = $('#stB').value, lost = $('#stLoss').checked;
      out.innerHTML = `<div><b>UDP.</b> Каждый sendto() — отдельная датаграмма, и получатель видит <b>те же сообщения</b>:</div>${box(lost ? [b] : [a, b])}<p class="muted" style="margin-top:8px">${lost ? 'Первая датаграмма потерялась. Никто не повторит и не сообщит — UDP этим не занимается. Решать должно приложение (как DNS-клиент, который повторяет запрос по таймеру).' : 'Границы сохранены. Но при потере или перестановке в сети никаких гарантий нет: порядок датаграмм может измениться.'}</p>`;
    });
  }

  /* ---------- демо: кодировки ---------- */
  function mountEnc() {
    const h = x => x.toString(16).padStart(2, '0');
    const cp1251 = c => { if (c < 128) return [c]; if (c >= 0x410 && c <= 0x44f) return [c - 0x410 + 0xC0]; if (c === 0x401) return [0xA8]; if (c === 0x451) return [0xB8]; return [0x3f]; };
    function t() {
      const s = $('#enT').value, u8 = [...new TextEncoder().encode(s)], w = []; for (const ch of s) cp1251(ch.codePointAt(0)).forEach(x => w.push(x));
      const u16 = []; for (let i = 0; i < s.length; i++) { const c = s.charCodeAt(i); u16.push(c & 255, c >> 8); }
      $('#enTOut').innerHTML = `<div class="tbl-wrap"><table><tbody><tr><th>UTF-8</th><td class="mono">${u8.map(h).join(' ') || '—'}</td></tr><tr><th>Windows-1251</th><td class="mono">${w.map(h).join(' ') || '—'}</td></tr><tr><th>UTF-16LE</th><td class="mono">${u16.map(h).join(' ') || '—'}</td></tr></tbody></table></div>`;
    }
    function n() {
      let v = Math.max(0, Math.floor(+$('#enN').value || 0)); v = Math.min(v, 4294967295);
      const be = [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255], le = [...be].reverse();
      const be2 = [(v >> 8) & 255, v & 255], le2 = [...be2].reverse();
      $('#enNOut').innerHTML = `<div class="tbl-wrap"><table><tbody><tr><th>16 бит, сетевой порядок (big-endian)</th><td class="mono">${v < 65536 ? be2.map(h).join(' ') : '— (не влезает в 16 бит)'}</td></tr><tr><th>16 бит, little-endian (x86 в памяти)</th><td class="mono">${v < 65536 ? le2.map(h).join(' ') : '—'}</td></tr><tr><th>32 бита, big-endian</th><td class="mono">${be.map(h).join(' ')}</td></tr><tr><th>32 бита, little-endian</th><td class="mono">${le.map(h).join(' ')}</td></tr></tbody></table></div>`;
    }
    $('#enT').addEventListener('input', t); $('#enN').addEventListener('input', n); t(); n();
  }

  const MOUNT = { wave: mountWave, switch: mountSwitch, route: mountRoute, stream: mountStream, enc: mountEnc };

  /* ---------- детальный вид ---------- */
  function render(l) {
    cur = l; const d = LAYERS[l];
    view.dataset.l = l;
    view.innerHTML = `
      <div class="ld-head"><div class="ld-num">${l}</div><div><h2>${d.name} <span class="muted" style="font-weight:400;font-size:.6em">${d.en}</span></h2><p>${d.tag}</p></div></div>
      <div class="callout eli"><b>Простыми словами</b><p>${d.eli}</p></div>
      <dl class="facts">${d.facts.map(f => `<div><dt>${f[0]}</dt><dd>${f[1]}</dd></div>`).join('')}</dl>
      <h3>Протоколы и технологии</h3>
      <div class="proto-list">${d.protos.map(p => `<div><b>${p[0]}</b><span>${p[1]}</span></div>`).join('')}</div>
      <h3>Как это устроено</h3>
      <div class="deep">${d.deep}</div>
      ${d.demo ? demoHtml(d.demo) : ''}
      <h3>Нюансы, о которых редко пишут</h3>
      <div class="callout nuance"><b>Обратите внимание</b><ul>${d.nuances.map(n => `<li>${n}</li>`).join('')}</ul></div>
      <h3>Для ИБ: что здесь атакуют</h3>
      <div>${d.sec.map((s, i) => `<div class="atk" data-l="${l}"><button type="button" aria-expanded="false">${s[0]}</button><div class="more"><p>${s[1]}</p></div></div>`).join('')}</div>
      <h3>Что посмотреть руками</h3>
      <div class="toolrow">${d.tools.map(t => `<code>${PKT.esc(t)}</code>`).join('')}</div>
      <p><b>В Wireshark:</b> ${d.see}</p>
      <div class="row" style="margin-top:24px;justify-content:space-between">
        ${l < 7 ? `<button class="btn" data-go="${l + 1}">← L${l + 1} ${LAYERS[l + 1].name}</button>` : '<span></span>'}
        ${l > 1 ? `<button class="btn" data-go="${l - 1}">L${l - 1} ${LAYERS[l - 1].name} →</button>` : '<span></span>'}
      </div>`;
    $$('.atk > button', view).forEach(b => b.addEventListener('click', () => { const a = b.parentElement; const o = a.classList.toggle('open'); b.setAttribute('aria-expanded', o); }));
    $$('[data-go]', view).forEach(b => b.addEventListener('click', () => { go(+b.dataset.go, true); }));
    if (d.demo && MOUNT[d.demo]) MOUNT[d.demo]();
  }
  function go(l, scroll) {
    render(l); side.pick(l);
    history.replaceState(null, '', '#l' + l);
    if (scroll) $('#stack').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  renderModels(side, { onPick: l => go(l, false) });
  const m = /^#l([1-7])$/.exec(location.hash); go(m ? +m[1] : 7, false);
  window.addEventListener('hashchange', () => { const m2 = /^#l([1-7])$/.exec(location.hash); if (m2 && +m2[1] !== cur) go(+m2[1], false); });

  /* ---------- таблица протоколов ---------- */
  const tb = $('#protoBody'), q = $('#protoQ'); let lf = 'all';
  function drawProtos() {
    const s = q.value.trim().toLowerCase();
    const rows = PROTOS.filter(p => (lf === 'all' || p[2].toLowerCase().includes(lf)) && (!s || p.join(' ').toLowerCase().includes(s)));
    tb.innerHTML = rows.length ? rows.map(p => `<tr><td><b>${p[0]}</b></td><td><span class="lbadge" data-l="${(p[1].match(/\d/) || [3])[0]}">${p[2]}</span></td><td>${p[3]}</td><td><code>${p[4]}</code></td><td>${p[5]}</td></tr>`).join('') : '<tr><td colspan="5" class="muted">Ничего не найдено. Попробуйте «dns», «udp» или «443».</td></tr>';
  }
  q.addEventListener('input', drawProtos);
  $$('#protoFilter .chip').forEach(c => c.addEventListener('click', () => { $$('#protoFilter .chip').forEach(x => x.setAttribute('aria-pressed', 'false')); c.setAttribute('aria-pressed', 'true'); lf = c.dataset.f; drawProtos(); }));
  drawProtos();
})();
