/* Страница «Путь пакета» */
(function () {
  'use strict';
  const { META, SC, SCORDER, LINKS, NET, esc } = PKT;
  const S = { key: 'http', mode: 'enc', k: 0, hop: 0 };
  let pkt, pkts;

  const TXT = {
    http: { enc: 'Браузер (или curl) составляет текстовый HTTP-запрос: метод, путь, заголовки. Для сети это просто набор байт, который нужно доставить. Приложение ничего не знает ни про IP, ни про MAC — оно говорит «отправь это серверу example.org».', dec: 'Приложение-сервер получает те же байты, что отправил клиент, разбирает строку запроса и заголовки и формирует ответ. Всё остальное уже сыграло свою роль и исчезло: адреса, порты и номера были нужны только транспорту.' },
    tls: { enc: 'Библиотека TLS шифрует запрос и оформляет его как «запись»: 5 байт заголовка (тип 23, версия, длина) и шифротекст с 16-байтовым тегом аутентификации. Ключи согласованы ранее, в рукопожатии TLS. Дальше по стеку идут уже непрозрачные байты.', dec: 'TLS-библиотека сервера расшифровывает запись и проверяет тег. Если изменён хоть один бит — запись отбрасывается и соединение закрывается. Только после этого приложение получает открытый HTTP-запрос.' },
    dns: { enc: 'Системный резолвер формирует DNS-вопрос: случайный ID, флаг «нужна рекурсия» и имя, закодированное метками (длина + текст). Вопрос: «какой A-адрес у example.org?».', dec: 'DNS-сервер разбирает заголовок, читает имя и тип записи, ищет ответ в кэше или у авторитетного сервера и формирует ответ с тем же Transaction ID.' },
    tcp: { enc: 'TCP добавляет порт назначения (кому: 80/443), случайный временный порт отправителя (откуда ждать ответ), номер последовательности и подтверждения (порядок и надёжность), окно приёма и контрольную сумму, в которую включены ещё и IP-адреса (псевдозаголовок).', dec: 'TCP получателя проверяет контрольную сумму, по четвёрке «IP:порт ↔ IP:порт» находит нужный сокет, сверяет Sequence Number с ожидаемым, подтверждает получение (ACK) и кладёт данные в приёмный буфер. Приложение читает их оттуда.' },
    udp: { enc: 'UDP делает минимум: порт отправителя, порт получателя, длина и контрольная сумма. Ни рукопожатия, ни номеров, ни подтверждений — «отправил и забыл».', dec: 'UDP получателя проверяет контрольную сумму и по порту назначения (53) находит программу-слушателя. Если порт никем не занят, ОС вернёт ICMP «Port Unreachable».' },
    icmp: { enc: 'Ядро ОС (не пользовательская программа!) формирует ICMP-сообщение: тип, код, контрольная сумма и содержимое. Транспортного заголовка нет вообще — ICMP кладётся прямо в IP (Protocol = 1).', dec: 'Ядро получателя обрабатывает ICMP само. Для echo-запроса оно немедленно формирует echo-ответ с теми же Identifier, Sequence и данными; для ошибок (Time Exceeded) — доносит информацию до программы, чей пакет вызвал ошибку.' },
    arp: { enc: 'ОС знает IP шлюза, но не его MAC. Формируется ARP-запрос: «Кто имеет 192.168.1.1? Отвечайте 192.168.1.10 (мой MAC такой-то)». Target MAC — нули: именно его и ищем. IP-заголовка здесь нет вообще.', dec: 'Все хосты сегмента получают broadcast, но только владелец 192.168.1.1 отвечает — уже адресно (unicast), указывая свой MAC. Остальные запрос игнорируют. Результат кэшируется в ARP-таблице на минуты.' },
    ip: { enc: 'IP добавляет адреса отправителя и получателя, TTL (здесь 64 — типично для Linux), поле Protocol (кто внутри) и контрольную сумму заголовка. Теперь у данных есть «глобальный адрес», по которому их смогут маршрутизировать.', dec: 'IP получателя проверяет контрольную сумму заголовка, сверяет Destination IP со своим адресом, при необходимости собирает фрагменты и по полю Protocol передаёт содержимое нужному протоколу (6 → TCP, 17 → UDP, 1 → ICMP). Лишний «хвост» (padding) отбрасывается по полю Total Length.' },
    eth: { enc: 'ОС должна узнать MAC следующего хопа. Получатель в другой сети → следующий хоп — шлюз, его MAC берётся из ARP-кэша. Драйвер добавляет Ethernet-заголовок (Destination, Source, EtherType), при необходимости добивает кадр до минимума, а сетевая карта дописывает FCS.', dec: 'Сетевая карта проверяет FCS (не сошлась — кадр молча уничтожен), смотрит Destination MAC: свой, broadcast или подписанный multicast — принять, иначе отбросить. По EtherType (0x0800 → IPv4, 0x0806 → ARP) отдаёт содержимое драйверу и дальше вверх. Заголовок и FCS снимаются.' }
  };
  const TITLE = { http: 'Приложение формирует данные', tls: 'TLS шифрует данные', dns: 'Приложение формирует DNS-вопрос', tcp: 'Транспортный уровень: TCP', udp: 'Транспортный уровень: UDP', icmp: 'ICMP — прямо внутри IP', arp: 'ARP — прямо внутри кадра', ip: 'Сетевой уровень: IP', eth: 'Канальный уровень: Ethernet' };
  const DEC_TITLE = { http: 'Приложение получает данные', tls: 'TLS расшифровывает', dns: 'DNS-сервер читает вопрос', tcp: 'TCP находит соединение', udp: 'UDP находит программу', icmp: 'ОС обрабатывает ICMP', arp: 'Хост отвечает на ARP', ip: 'IP проверяет адрес', eth: 'Сетевая карта проверяет кадр' };

  function fv(p, id, name) { for (const s of p.segs) if (s.id === id) { const f = s.fields.find(f => f.n === name); if (f) return f.v; } return null; }
  function l4id(p) { const l = p.layers.find(l => ['tcp', 'udp', 'icmp'].includes(l.id)); return l ? l.id : null; }
  const infoFn = box => (seg, f) => {
    const m = META[f.sid || seg.id] || {}; box.classList.remove('empty');
    box.innerHTML = `<div class="fn">${esc(f.n)}</div><div class="fv">${esc(m.name || '')}${seg.part === 'trl' ? ' (хвост кадра)' : seg.part === 'pad' ? ' (добивка)' : ''} · смещение ${f.abs} · ${f.len} Б · значение: ${esc(f.v)}</div><div>${esc(f.d)}</div>`;
  };

  /* ---------- сценарии ---------- */
  const chips = $('#scChips');
  chips.innerHTML = SCORDER.map(k => `<button class="chip" data-k="${k}" aria-pressed="${k === S.key}">${SC[k].title}</button>`).join('');
  chips.addEventListener('click', e => { const b = e.target.closest('[data-k]'); if (b) setScenario(b.dataset.k); });

  function setScenario(k) {
    S.key = k; S.k = 0; S.hop = 0; S.mode = 'enc';
    $$('#scChips .chip').forEach(c => c.setAttribute('aria-pressed', c.dataset.k === k));
    $('#mEnc').setAttribute('aria-pressed', true); $('#mDec').setAttribute('aria-pressed', false);
    const n = SC[k].local ? 1 : LINKS.length;
    pkts = []; for (let i = 0; i < n; i++) pkts.push(PKT.build(k, i));
    pkt = pkts[0];
    $('#scIntro').innerHTML = `<b style="font:650 1.05rem var(--f-head)">${SC[k].title}</b><p style="margin:6px 0 0">${SC[k].intro}</p>`;
    history.replaceState(null, '', '#' + k);
    $('#finfo').className = 'fieldinfo empty'; $('#finfo').textContent = 'Наведите курсор на байт в дампе — здесь появится описание поля.';
    renderStepper(); renderStep(); renderRoute();
  }

  /* ---------- упаковка ---------- */
  const nLayers = () => pkt.layers.length;
  const total = () => nLayers() + 1;
  const fromOf = k => S.mode === 'enc' ? (k < nLayers() ? nLayers() - 1 - k : 0) : (k === 0 ? 0 : k - 1);
  function renderStepper() {
    const n = nLayers(), L = pkt.layers; let h = '';
    for (let k = 0; k <= n; k++) {
      let lab;
      if (S.mode === 'enc') lab = k === n ? 'Провод' : (k === 0 ? META[L[n - 1].id].name : '+ ' + META[L[n - 1 - k].id].name);
      else lab = k === 0 ? 'Провод' : '− ' + META[L[k - 1].id].name;
      h += `<button type="button" data-k="${k}" class="${k === S.k ? 'on' : k < S.k ? 'past' : ''}">${k + 1}. ${lab}</button>`;
    }
    $('#steps').innerHTML = h;
  }
  $('#steps').addEventListener('click', e => { const b = e.target.closest('[data-k]'); if (b) { S.k = +b.dataset.k; renderStepper(); renderStep(); } });
  $('#bNext').addEventListener('click', () => { if (S.k < total() - 1) { S.k++; renderStepper(); renderStep(); } });
  $('#bPrev').addEventListener('click', () => { if (S.k > 0) { S.k--; renderStepper(); renderStep(); } });
  $('#mEnc').addEventListener('click', () => setMode('enc'));
  $('#mDec').addEventListener('click', () => setMode('dec'));
  function setMode(m) { S.mode = m; S.k = 0; $('#mEnc').setAttribute('aria-pressed', m === 'enc'); $('#mDec').setAttribute('aria-pressed', m === 'dec'); renderStepper(); renderStep(); }

  function sizeBar(from) {
    const parts = pkt.segs.filter(s => s.li >= from);
    const sum = parts.reduce((a, s) => a + s.len, 0);
    const nm = s => s.part === 'trl' ? 'FCS' : s.part === 'pad' ? 'Padding' : META[s.id].name;
    return `<div class="sizebar" aria-hidden="true">${parts.map(s => `<i data-id="${s.id}" style="flex:${s.len}" title="${nm(s)}: ${s.len} Б"></i>`).join('')}</div>
      <div class="sizenote">${parts.map(s => nm(s) + ' ' + s.len).join(' + ')} = <b>${sum} Б</b></div>`;
  }
  function renderStep() {
    const n = nLayers(), k = S.k, enc = S.mode === 'enc', from = fromOf(k);
    const isWire = enc ? k === n : k === 0;
    PKT.renderNested($('#nest'), pkt, { from });
    PKT.renderHex($('#hex'), pkt, { from, info: infoFn($('#finfo')) });
    $('#legend').innerHTML = PKT.legendHtml(pkt);
    let h;
    if (isWire) {
      const frame = pkt.size, wire = 8 + frame + 12, b = pkt.bytes.slice(0, 6);
      h = `<h3>${enc ? 'Биты уходят в линию' : 'Сигнал превращается в биты'}</h3>
        <p>${enc ? 'Сетевая карта (L1) получила готовый кадр. Перед ним она отправляет <b>преамбулу</b> — 7 байт <code>10101010</code> и байт-ограничитель <code>10101011</code> — чтобы приёмник «поймал» такт, а после кадра выдерживает паузу в 12 байт (IFG).' : 'Приёмник ловит такт по преамбуле, находит ограничитель SFD и собирает биты в байты. Всё, что до SFD, в кадр не входит — поэтому Wireshark преамбулу никогда не показывает.'}</p>
        <dl class="kv"><dt>Преамбула + SFD</dt><dd>8 Б</dd><dt>Кадр (с FCS)</dt><dd>${frame} Б</dd><dt>Пауза (IFG)</dt><dd>12 Б</dd><dt>Итого «времени» в линии</dt><dd>${wire} Б</dd></dl>
        <p class="seg-bits" style="margin-top:12px">Первые 6 байт кадра — Destination MAC:<br><b>${b.map(x => PKT.H(x)).join(' ')}</b><br>${b.map(x => x.toString(2).padStart(8, '0')).join(' ')}<br><span class="muted">В линию каждый байт уходит <u>младшим битом вперёд</u>: первый байт ${b[0].toString(2).padStart(8, '0')} → ${b[0].toString(2).padStart(8, '0').split('').reverse().join('')}.</span></p>`;
      $('#nest').insertAdjacentHTML('beforeend', `<div class="nb-tail" style="margin-top:8px;--c:var(--l1);background:color-mix(in srgb,var(--l1) 18%,var(--surface))"><span>L1: преамбула 8 Б → кадр ${frame} Б → пауза 12 Б</span><span>${wire} Б</span></div>`);
    } else {
      const id = pkt.layers[enc ? n - 1 - k : k - 1].id;
      h = `<h3>${(enc ? TITLE : DEC_TITLE)[id]}</h3><p>${(TXT[id] || TXT.http)[enc ? 'enc' : 'dec']}</p>${sizeBar(from)}`;
    }
    $('#stepPanel').innerHTML = h;
  }

  /* ---------- маршрут ---------- */
  const NODES = () => [['Ваш ПК', NET.pc.ip, 7], ['Коммутатор', 'L2', 2], ['Шлюз + NAT', 'LAN ' + NET.gwl.ip + '<br>WAN ' + NET.gww.ip, 3], ['Роутер провайдера', 'L3', 3], ['Транзитный роутер', 'L3', 3], [SC[S.key].dip === NET.dns.ip ? 'DNS-резолвер' : 'Сервер', SC[S.key].dip, 7]];
  const LINK_OF = [0, 0, 1, 2, 3];
  function renderRoute() {
    const local = SC[S.key].local;
    $('#routeLocal').style.display = local ? '' : 'none'; $('#routeBox').style.display = local ? 'none' : '';
    if (local) return;
    const nodes = NODES(); let h = '';
    nodes.forEach((nd, i) => {
      const adj = (i > 0 && LINK_OF[i - 1] === S.hop) || (i < 5 && LINK_OF[i] === S.hop);
      h += `<div class="node${adj ? ' here' : ''}" data-l="${nd[2]}"><b>${nd[0]}</b><small>${nd[1]}</small><span class="tag">L${nd[2]}</span></div>`;
      if (i < 5) h += `<button type="button" class="link${LINK_OF[i] === S.hop ? ' on' : ''}${i === 0 || i === 1 ? ' sw' : ''}" data-h="${LINK_OF[i]}" aria-label="Звено ${LINK_OF[i] + 1}"><span>${LINK_OF[i] + 1}</span></button>`;
    });
    $('#net').innerHTML = h;
    renderHop();
  }
  $('#net').addEventListener('click', e => { const b = e.target.closest('[data-h]'); if (b) { S.hop = +b.dataset.h; renderRoute(); } });
  $('#hNext').addEventListener('click', () => { if (S.hop < LINKS.length - 1) { S.hop++; renderRoute(); } });
  $('#hPrev').addEventListener('click', () => { if (S.hop > 0) { S.hop--; renderRoute(); } });

  function renderHop() {
    const h = S.hop, p = pkts[h], prev = h > 0 ? pkts[h - 1] : null, L = LINKS[h], nodes = NODES();
    const from = [nodes[0][0] + ' → ' + nodes[2][0], 'Шлюз (WAN) → Роутер провайдера', 'Роутер провайдера → Транзитный роутер', 'Транзитный роутер → ' + nodes[5][0]][h];
    $('#hopTitle').textContent = `Звено ${h + 1}: ${from}`;
    const id = l4id(p), idName = id === 'icmp' ? 'Identifier' : 'Source Port', idLbl = id === 'icmp' ? 'ICMP Identifier' : 'порт отправителя';
    const v0 = fv(pkts[0], id, idName), v1 = pkts[1] ? fv(pkts[1], id, idName) : null;
    const dst = SC[S.key].dip;
    const T = [
      `ПК собрал кадр целиком. Получатель ${dst} — не в моей подсети, поэтому <b>Destination MAC — это MAC шлюза</b> (узнан через ARP), хотя Destination IP — настоящий сервер. Коммутатор по пути смотрит только Destination MAC, находит порт шлюза в своей таблице и пересылает кадр <b>без единого изменения</b>.`,
      `Шлюз принял кадр (MAC его), снял Ethernet, прочитал IP: получатель не он → маршрутизация. Он (1) уменьшил TTL до ${LINKS[1].ttl} и пересчитал контрольную сумму IP; (2) сделал <b>NAT</b>: Source IP ${NET.pc.ip} → ${NET.gww.ip}, ${idLbl} ${v0} → ${v1} (и запомнил это в таблице, чтобы вернуть ответ); (3) раз изменились адрес и порт — пересчитал контрольную сумму ${id === 'icmp' ? 'ICMP' : id.toUpperCase()}; (4) собрал <b>новый кадр</b> с MAC своего WAN-интерфейса и MAC роутера провайдера и посчитал новый FCS.`,
      `Роутер провайдера: Destination MAC его → снял кадр → по таблице маршрутизации (longest prefix match) выбрал следующий хоп. TTL −1, контрольная сумма IP заново, новый Ethernet-заголовок и FCS. Адреса и порты не тронуты — NAT здесь нет.`,
      `Последний роутер знает, что сеть получателя подключена к нему напрямую, и делает ARP на сам ${S.key === 'dns' ? 'резолвер' : 'сервер'} — поэтому Destination MAC теперь <b>MAC конечного получателя</b>. TTL ещё −1. На этом путь кончается: ${S.key === 'dns' ? 'резолвер' : 'сервер'} выполнит декапсуляцию (смотрите вкладку «Получатель» в разделе 1).`
    ];
    $('#hopTxt').innerHTML = `<p style="margin:6px 0 10px">${T[h]}</p>`;
    const rows = [['Source MAC', 'eth', 'Source MAC'], ['Destination MAC', 'eth', 'Destination MAC'], ['Source IP', 'ip', 'Source IP'], ['Destination IP', 'ip', 'Destination IP'], ['TTL', 'ip', 'TTL'], ['IP checksum', 'ip', 'Header Checksum'], [idLbl, id, idName], [id === 'icmp' ? 'ICMP checksum' : id.toUpperCase() + ' checksum', id, 'Checksum'], ['FCS', 'eth', 'FCS (CRC-32)']];
    $('#hopKv').innerHTML = rows.map(r => { const a = fv(p, r[1], r[2]), b = prev ? fv(prev, r[1], r[2]) : a; return `<dt>${r[0]}</dt><dd class="${a !== b ? 'chg' : ''}">${esc(a)}</dd>`; }).join('');
    const changed = {}; let cnt = 0;
    if (prev) p.bytes.forEach((b, i) => { if (b !== prev.bytes[i]) { changed[i] = 1; cnt++; } });
    PKT.renderHex($('#hopHex'), p, { changed, info: infoFn($('#hopInfo')) });
    if (prev) {
      const names = []; p.segs.forEach(s => s.fields.forEach(f => { for (let k = 0; k < f.len; k++) if (changed[f.abs + k]) { names.push(f.n); break; } }));
      $('#hopTxt').insertAdjacentHTML('beforeend', `<p class="muted" style="margin:0">Изменилось <b style="color:var(--bad)">${cnt}</b> из ${p.size} байт. Поля: ${names.map(n => '<code>' + esc(n) + '</code>').join(', ')}.</p>`);
    } else $('#hopTxt').insertAdjacentHTML('beforeend', `<p class="muted" style="margin:0">Это исходный кадр: сравнивать пока не с чем.</p>`);
    $('#hPrev').disabled = h === 0; $('#hNext').disabled = h === LINKS.length - 1;
  }

  const hs = location.hash.slice(1);
  setScenario(SC[hs] ? hs : 'http');
})();
