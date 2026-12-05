(function () {
  'use strict';
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const hex = (n, w) => (n >>> 0).toString(16).padStart(w || 2, '0');

  /* ---------- подсети ---------- */
  const toN = p => ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
  const toS = n => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  const parseIp = s => { const p = s.split('.'); if (p.length !== 4 || p.some(x => !/^\d{1,3}$/.test(x) || +x > 255)) return null; return toN(p.map(Number)); };
  function kind(n) {
    const a = n >>> 24, b = (n >>> 16) & 255;
    if (a === 10) return 'Частный (RFC 1918)'; if (a === 172 && b >= 16 && b <= 31) return 'Частный (RFC 1918)'; if (a === 192 && b === 168) return 'Частный (RFC 1918)';
    if (a === 127) return 'Loopback'; if (a === 169 && b === 254) return 'Link-local (APIPA)'; if (a === 100 && b >= 64 && b <= 127) return 'CGNAT (RFC 6598)';
    if (a >= 224 && a <= 239) return 'Multicast'; if (a >= 240) return 'Зарезервирован / broadcast';
    if ((n >>> 8) === 0xC00002 || (n >>> 8) === 0xC63364 || (n >>> 8) === 0xCB0071) return 'Документационный (RFC 5737)';
    if (a === 0) return 'Это сеть («0.0.0.0/8»)';
    return 'Публичный';
  }
  function snet() {
    const v = document.getElementById('snIn').value.trim(), out = document.getElementById('snOut');
    let ip, pre; const m = v.match(/^(\S+)\s*\/\s*(\d{1,2})$/), m2 = v.match(/^(\S+)\s+(\S+)$/);
    if (m) { ip = parseIp(m[1]); pre = +m[2]; if (pre > 32) ip = null; }
    else if (m2) { ip = parseIp(m2[1]); const mk = parseIp(m2[2]); if (mk === null) ip = null; else { const b = mk.toString(2).padStart(32, '0'); if (!/^1*0*$/.test(b)) { out.innerHTML = '<div class="callout warn"><b>Маска некорректна</b><p>В маске единицы должны идти подряд, затем нули.</p></div>'; return; } pre = (b.match(/1/g) || []).length; } }
    if (ip === null || ip === undefined || pre === undefined) { out.innerHTML = '<div class="callout warn"><b>Не получилось разобрать</b><p>Формат: <code>192.168.1.130/26</code> или <code>10.0.0.5 255.255.0.0</code>.</p></div>'; return; }
    const mask = pre === 0 ? 0 : (0xFFFFFFFF << (32 - pre)) >>> 0, net = (ip & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0, wc = (~mask) >>> 0;
    const total = Math.pow(2, 32 - pre);
    let first, last, hosts;
    if (pre === 32) { first = last = net; hosts = 1; } else if (pre === 31) { first = net; last = bc; hosts = 2; } else { first = net + 1; last = bc - 1; hosts = total - 2; }
    const bits = (n) => n.toString(2).padStart(32, '0');
    const colored = n => { const b = bits(n); let h = ''; for (let i = 0; i < 32; i++) { if (i % 8 === 0 && i) h += '</span><span class="oct">'; else if (i === 0) h += '<span class="oct">'; h += `<span class="${i < pre ? 'n' : 'h'}">${b[i]}</span>`; } return h + '</span>'; };
    const rows = [['Адрес сети', toS(net)], ['Broadcast', pre >= 31 ? (pre === 31 ? toS(bc) + ' (в /31 нет broadcast — оба адреса для хостов, RFC 3021)' : '— (/32 — один хост)') : toS(bc)], ['Маска', toS(mask) + '  (/' + pre + ')'], ['Wildcard', toS(wc)], ['Первый хост', toS(first)], ['Последний хост', toS(last)], ['Хостов', hosts.toLocaleString('ru-RU') + (pre < 31 ? ' (2^' + (32 - pre) + ' − 2)' : '')], ['Тип адреса', kind(ip)]];
    out.innerHTML = `<div class="grid2"><div class="tbl-wrap" style="margin:0"><table><tbody>${rows.map(r => `<tr><th style="position:static;width:150px">${r[0]}</th><td class="mono">${esc(r[1])}</td></tr>`).join('')}</tbody></table></div>
      <div><div class="bitrow"><small>Адрес</small><div class="bits">${colored(ip)}</div></div><div class="bitrow"><small>Маска</small><div class="bits">${colored(mask)}</div></div><div class="bitrow"><small>Адрес сети (адрес AND маска)</small><div class="bits">${colored(net)}</div></div>
      <p class="muted" style="font-size:.9rem;margin-top:12px">Из 32 бит ${pre} — сетевая часть, ${32 - pre} — хостовая. Всего в подсети ${total.toLocaleString('ru-RU')} адресов; ${net + total <= 0xFFFFFFFF ? 'следующая подсеть такого же размера начинается с ' + toS(net + total) : 'это последняя подсеть адресного пространства'}.</p></div></div>`;
  }
  document.getElementById('snIn').addEventListener('input', snet);
  document.querySelectorAll('#subnet ~ .tool .chip, .tool:has(#snIn) .chip').forEach(c => c.addEventListener('click', () => { document.getElementById('snIn').value = c.dataset.v; snet(); }));
  snet();

  /* ---------- MAC ---------- */
  const OUI = { '080027': 'PCS Systemtechnik / Oracle VirtualBox', '525400': 'QEMU / KVM (виртуальная машина)', '005056': 'VMware', '000c29': 'VMware', '000569': 'VMware', '00155d': 'Microsoft Hyper-V', 'b827eb': 'Raspberry Pi Foundation', 'dca632': 'Raspberry Pi Trading', '00000c': 'Cisco Systems' };
  function mac() {
    const raw = document.getElementById('mcIn').value.toLowerCase().replace(/[^0-9a-f]/g, ''), out = document.getElementById('mcOut');
    if (raw.length !== 12) { out.innerHTML = '<div class="callout warn"><b>Нужно 12 hex-цифр</b><p>MAC состоит из 6 байт, например <code>08:00:27:5e:9a:11</code>.</p></div>'; return; }
    const b = raw.match(/../g), f = parseInt(b[0], 16), grp = f & 1, loc = (f >> 1) & 1;
    const oui = b.slice(0, 3).join(''), bc = raw === 'ffffffffffff';
    let special = '—';
    if (bc) special = 'Broadcast: кадр получают все устройства сегмента';
    else if (oui === '01005e') special = 'Multicast IPv4: младшие 23 бита — из группового IP-адреса (' + '224–239.x.x.x' + ')';
    else if (b[0] + b[1] === '3333') special = 'Multicast IPv6: последние 4 байта — из группового IPv6-адреса';
    else if (oui === '0180c2') special = 'Служебный мультикаст L2 (STP, LLDP, LACP)';
    const vendor = loc ? 'не определён: адрес локальный (назначен программно)' : (OUI[oui] || 'нет в мини-таблице страницы — искать в реестре IEEE OUI');
    const bin = x => parseInt(x, 16).toString(2).padStart(8, '0');
    const first = bin(b[0]).split('').map((c, i) => i === 7 ? `<b style="color:var(--l6)">${c}</b>` : i === 6 ? `<b style="color:var(--l5)">${c}</b>` : c).join('');
    out.innerHTML = `<div class="grid2"><div class="tbl-wrap" style="margin:0"><table><tbody>
      <tr><th style="position:static;width:170px">Формат</th><td class="mono">${b.join(':')}</td></tr>
      <tr><th style="position:static">OUI (производитель)</th><td class="mono">${b.slice(0, 3).join(':')} — ${vendor}</td></tr>
      <tr><th style="position:static">Часть устройства</th><td class="mono">${b.slice(3).join(':')}</td></tr>
      <tr><th style="position:static">Тип адресата (I/G)</th><td>${grp ? 'Групповой (multicast/broadcast)' : 'Индивидуальный (unicast)'}</td></tr>
      <tr><th style="position:static">Администрирование (U/L)</th><td>${loc ? 'Локальный: назначен программно или случайный (privacy-MAC телефонов, виртуальные интерфейсы)' : 'Универсальный: «зашит» производителем'}</td></tr>
      <tr><th style="position:static">Особый адрес</th><td>${special}</td></tr></tbody></table></div>
      <div><p class="muted" style="margin-top:0">Первый байт <code>${b[0]}</code> = <span class="mono">${first}</span>. Два младших бита:</p><ul style="font-size:.93rem"><li><b style="color:var(--l6)">бит 0 (I/G)</b>: 0 — unicast, 1 — групповой;</li><li><b style="color:var(--l5)">бит 1 (U/L)</b>: 0 — универсальный, 1 — локальный.</li></ul><p class="muted" style="font-size:.9rem">Поэтому у «случайных» MAC современных телефонов вторая шестнадцатеричная цифра равна 2, 6, A или E. А наличие OUI — не доказательство: MAC меняется одной командой (<code>ip link set dev eth0 address …</code>).</p></div></div>`;
  }
  document.getElementById('mcIn').addEventListener('input', mac);
  document.querySelectorAll('.tool:has(#mcIn) .chip').forEach(c => c.addEventListener('click', () => { document.getElementById('mcIn').value = c.dataset.v; mac(); }));
  mac();

  /* ---------- флаги TCP ---------- */
  const FLAGS = [['CWR', 128, 'Congestion Window Reduced'], ['ECE', 64, 'ECN-Echo'], ['URG', 32, 'Urgent'], ['ACK', 16, 'Acknowledgment'], ['PSH', 8, 'Push'], ['RST', 4, 'Reset'], ['SYN', 2, 'Synchronize'], ['FIN', 1, 'Finish']];
  let fv = 0x02;
  const PRE = [['SYN', 0x02], ['SYN+ACK', 0x12], ['ACK', 0x10], ['PSH+ACK', 0x18], ['FIN+ACK', 0x11], ['RST', 0x04], ['RST+ACK', 0x14], ['NULL', 0], ['Xmas', 0x29], ['FIN', 0x01], ['SYN+FIN', 0x03]];
  function meaning(v) {
    const syn = v & 2, ack = v & 16, fin = v & 1, rst = v & 4, psh = v & 8, urg = v & 32;
    if (v === 0) return ['warn', 'NULL: ни одного флага. В нормальном TCP не бывает. Это «NULL-сканирование»: закрытый порт ответит RST, открытый промолчит (по RFC 793) — так сканер обходит простые фильтры.'];
    if (syn && fin) return ['bad', 'SYN+FIN: логически невозможное сочетание («открой» и «закрой»). Встречается при сканировании и в попытках обойти файрвол/IDS; такие пакеты принято отбрасывать.'];
    if (syn && rst) return ['bad', 'SYN+RST: невозможное сочетание. Признак сканирования или кривого стека.'];
    if (v === 0x29) return ['warn', 'Xmas (FIN+PSH+URG): «ёлка, горящая всеми огнями». Сканирование: закрытый порт ответит RST, открытый промолчит.'];
    if (v === 1) return ['warn', 'FIN без ACK: вне установленного соединения не бывает — это FIN-сканирование.'];
    if (v === 2) return ['ok', 'SYN: первый пакет рукопожатия, «хочу соединиться». Нормальный клиент шлёт его с MSS, SACK, Timestamp и Window Scale. Много SYN без продолжения — сканирование или SYN flood.'];
    if (v === 0x12) return ['ok', 'SYN+ACK: ответ открытого порта на SYN. «Согласен, вот мой номер».'];
    if (v === 0x10) return ['ok', 'ACK: подтверждение полученных данных / третий пакет рукопожатия.'];
    if (v === 0x18) return ['ok', 'PSH+ACK: передача данных «прямо сейчас» с подтверждением — типичный пакет с HTTP-запросом/ответом.'];
    if (v === 0x11) return ['ok', 'FIN+ACK: мягкое закрытие своей стороны с подтверждением.'];
    if (v === 0x04) return ['warn', 'RST: аварийный сброс. Ответ закрытого порта на SYN, либо обрыв соединения (или RST injection атакующего).'];
    if (v === 0x14) return ['ok', 'RST+ACK: типичный ответ на SYN, пришедший на закрытый порт.'];
    if (urg) return ['warn', 'URG: срочные данные. В современных приложениях почти не используется — повод присмотреться.'];
    return ['ok', 'Комбинация допустима' + (ack ? ', внутри соединения' : '') + (psh ? ', данные нужно отдать приложению сразу' : '') + '.'];
  }
  function flags() {
    const box = document.getElementById('fgBox');
    box.innerHTML = FLAGS.map(f => `<button type="button" aria-pressed="${!!(fv & f[1])}" data-b="${f[1]}" title="${f[2]}">${f[0]}<small>${f[1]}</small></button>`).join('');
    const m = meaning(fv), col = { ok: 'var(--ok)', warn: 'var(--warn)', bad: 'var(--bad)' }[m[0]];
    document.getElementById('fgOut').innerHTML = `<div class="grid2" style="margin-bottom:10px"><div>Байт флагов: <b>0x${hex(fv)}</b> = ${fv} = <span class="mono">${fv.toString(2).padStart(8, '0')}</span></div><div>Установлены: <b>${FLAGS.filter(f => fv & f[1]).map(f => f[0]).join(' + ') || 'нет'}</b></div></div><div class="callout" style="--c:${col};font-family:var(--f-body)"><p>${m[1]}</p></div>`;
  }
  document.getElementById('fgBox').addEventListener('click', e => { const b = e.target.closest('[data-b]'); if (b) { fv ^= +b.dataset.b; flags(); } });
  document.getElementById('fgPre').innerHTML = PRE.map(p => `<button class="chip" data-v="${p[1]}">${p[0]}</button>`).join('');
  document.getElementById('fgPre').addEventListener('click', e => { const b = e.target.closest('[data-v]'); if (b) { fv = +b.dataset.v; flags(); } });
  flags();

  /* ---------- контрольная сумма ---------- */
  function ck() {
    const t = document.getElementById('ckIn').value.trim().split(/[\s,]+/).filter(Boolean), out = document.getElementById('ckOut');
    if (!t.length || t.some(x => !/^[0-9a-fA-F]{1,4}$/.test(x))) { out.innerHTML = '<div class="callout warn"><b>Нужны 16-битные слова в hex</b><p>Например: <code>4500 0073 0000</code>. Слов может быть любое количество.</p></div>'; return; }
    let s = 0, steps = '';
    t.forEach((x, i) => { s += parseInt(x, 16); steps += `<tr><td>${i + 1}</td><td class="mono">${hex(parseInt(x, 16), 4)}</td><td class="mono">${s.toString(16).padStart(5, '0')}</td></tr>`; });
    const carry = s >>> 16; let f = s;
    while (f >>> 16) f = (f & 0xffff) + (f >>> 16);
    const c = (~f) & 0xffff;
    out.innerHTML = `<div class="grid2"><div class="tbl-wrap" style="margin:0;max-height:260px;overflow:auto"><table><thead><tr><th>№</th><th>Слово</th><th>Накопленная сумма</th></tr></thead><tbody>${steps}</tbody></table></div>
      <div class="res"><p>Сумма: <b>0x${s.toString(16)}</b>${carry ? `<br>Переполнение (старшие биты <b>${carry.toString(16)}</b>) прибавляем к младшим 16 битам → <b>0x${hex(f, 4)}</b>` : ''}<br>Инвертируем (NOT) → контрольная сумма <b style="font-size:1.2em">0x${hex(c, 4)}</b></p>
      <p class="muted" style="font-family:var(--f-body);font-size:.9rem">Проверка получателем: складываем слова вместе с этой суммой → после «заворота» получаем <b>0xffff</b>, инверсия даёт <b>0000</b> — всё цело.</p></div></div>`;
  }
  document.getElementById('ckIn').addEventListener('input', ck); ck();

  /* ---------- справочники ---------- */
  const REF = {
    ports: { head: ['Порт', 'Протокол', 'Служба', 'Комментарий для ИБ'], rows: [
      ['20/21', 'TCP', 'FTP (данные/управление)', 'Открытый текст, включая пароли. Заменять на SFTP/FTPS.'], ['22', 'TCP', 'SSH', 'Постоянная цель подбора паролей. Ключи + MFA, не выставлять без нужды.'], ['23', 'TCP', 'Telnet', 'Открытый текст. Если открыт — находка при аудите.'], ['25', 'TCP', 'SMTP (между серверами)', 'Open relay и подделка отправителя; SPF/DKIM/DMARC.'], ['53', 'UDP/TCP', 'DNS', 'Открытый резолвер — источник усиления DDoS; DNS-туннели.'], ['67/68', 'UDP', 'DHCP (сервер/клиент)', 'Rogue DHCP, starvation. DHCP snooping.'], ['69', 'UDP', 'TFTP', 'Без аутентификации, прошивки/конфиги оборудования.'], ['80', 'TCP', 'HTTP', 'Открытый текст.'], ['88', 'TCP/UDP', 'Kerberos', 'AS-REP roasting, Kerberoasting (в AD).'], ['110/995', 'TCP', 'POP3 / POP3S', ''], ['123', 'UDP', 'NTP', 'Усиление DDoS (monlist в старых версиях). Время важно для Kerberos и логов.'], ['137–139', 'UDP/TCP', 'NetBIOS', 'Устаревшее; утечки имён, relay-атаки.'], ['143/993', 'TCP', 'IMAP / IMAPS', ''], ['161/162', 'UDP', 'SNMP / trap', 'v1/v2c — «пароль» community открытым текстом. Предпочесть v3.'], ['389/636', 'TCP', 'LDAP / LDAPS', 'Каталог AD. Анонимные запросы, LDAP injection.'], ['443', 'TCP/UDP', 'HTTPS / HTTP/3 (QUIC)', 'Через него идёт всё — туннели, C2.'], ['445', 'TCP', 'SMB', 'Частая цель (EternalBlue, relay, brute-force). Не выставлять в интернет.'], ['465/587', 'TCP', 'SMTPS / Submission', 'Отправка почты клиентами.'], ['514', 'UDP', 'Syslog', 'Журналы без шифрования и подтверждения.'], ['993', 'TCP', 'IMAPS', ''], ['1433', 'TCP', 'MS SQL', 'Не выставлять в интернет.'], ['1521', 'TCP', 'Oracle', ''], ['3306', 'TCP', 'MySQL / MariaDB', 'Не выставлять в интернет.'], ['3389', 'TCP/UDP', 'RDP', 'Топ-вектор вымогателей. Только через VPN/шлюз и MFA.'], ['5432', 'TCP', 'PostgreSQL', ''], ['5900', 'TCP', 'VNC', 'Слабая аутентификация у старых версий.'], ['6379', 'TCP', 'Redis', 'Часто без пароля — полный доступ.'], ['8080/8443', 'TCP', 'Альтернативный HTTP/HTTPS', 'Часто админки и прокси.'], ['51820', 'UDP', 'WireGuard', ''], ['4789', 'UDP', 'VXLAN', 'L2-кадры внутри UDP. Без аутентификации.']] },
    ipp: { head: ['Номер', 'Протокол', 'Что это', 'Нюанс'], rows: [
      ['1', 'ICMP', 'Служебные сообщения IPv4', 'Нет портов. Лежит прямо в IP.'], ['2', 'IGMP', 'Подписка на multicast', ''], ['4', 'IP-in-IP', 'IPv4 внутри IPv4 (туннель)', 'Пакет в пакете.'], ['6', 'TCP', 'Транспорт с гарантиями', ''], ['17', 'UDP', 'Транспорт без гарантий', ''], ['41', 'IPv6-in-IPv4', 'Туннель 6in4', 'Часто обходит IPv4-фильтры.'], ['47', 'GRE', 'Универсальный туннель', 'Нет портов: фильтруется по номеру протокола.'], ['50', 'ESP', 'IPsec: шифрованное содержимое', 'Нет портов (за NAT — инкапсулируется в UDP/4500).'], ['51', 'AH', 'IPsec: аутентификация', 'Несовместим с NAT.'], ['58', 'ICMPv6', 'ICMP для IPv6', 'Включает NDP — блокировать нельзя.'], ['89', 'OSPF', 'Маршрутизация', 'Прямо в IP, без TCP/UDP.'], ['112', 'VRRP', 'Резервирование шлюза', ''], ['132', 'SCTP', 'Транспорт сообщений', '']] },
    eth: { head: ['EtherType', 'Протокол', 'Описание', 'Нюанс'], rows: [
      ['0x0800', 'IPv4', 'Основной протокол сетевого уровня', ''], ['0x0806', 'ARP', 'Сопоставление IP → MAC', 'Нет IP-заголовка.'], ['0x8100', '802.1Q', 'VLAN-тег', 'Дальше — «настоящий» EtherType.'], ['0x86DD', 'IPv6', '', ''], ['0x8847', 'MPLS', 'Метки MPLS (unicast)', '«Уровень 2,5».'], ['0x88A8', '802.1ad', 'Q-in-Q: внешний VLAN-тег провайдера', ''], ['0x88CC', 'LLDP', 'Обмен информацией о соседях', 'Раскрывает модель и ПО оборудования.'], ['0x88E5', 'MACsec', 'Шифрование кадров 802.1AE', ''], ['0x8863/8864', 'PPPoE', 'PPP поверх Ethernet (DSL)', ''], ['≤ 0x05DC', '(длина)', 'Формат IEEE 802.3: поле — длина, а не тип', 'Дальше LLC (STP использует его).']] }
  };
  let tab = 'ports';
  function ref() {
    const q = document.getElementById('refQ').value.trim().toLowerCase(), d = REF[tab];
    document.getElementById('refHead').innerHTML = '<tr>' + d.head.map(h => `<th>${h}</th>`).join('') + '</tr>';
    const rows = d.rows.filter(r => !q || r.join(' ').toLowerCase().includes(q));
    document.getElementById('refBody').innerHTML = rows.length ? rows.map(r => '<tr>' + r.map((c, i) => `<td>${i === 0 ? '<code>' + c + '</code>' : esc(c)}</td>`).join('') + '</tr>').join('') : '<tr><td colspan="4" class="muted">Ничего не найдено.</td></tr>';
  }
  document.getElementById('refTabs').addEventListener('click', e => { const b = e.target.closest('[data-t]'); if (!b) return; tab = b.dataset.t; document.querySelectorAll('#refTabs button').forEach(x => x.setAttribute('aria-selected', x === b)); ref(); });
  document.getElementById('refQ').addEventListener('input', ref); ref();

  /* ---------- фильтры ---------- */
  const FLT = [
    ['L2', 'Трафик конкретного MAC', 'eth.addr == 08:00:27:5e:9a:11', 'ether host 08:00:27:5e:9a:11'], ['L2', 'Broadcast-кадры', 'eth.dst == ff:ff:ff:ff:ff:ff', 'ether broadcast'], ['L2', 'Все ARP', 'arp', 'arp'], ['L2', 'ARP-ответы (для поиска спуфинга)', 'arp.opcode == 2', 'arp[6:2] == 2'], ['L2', 'Конкретный VLAN', 'vlan.id == 20', 'vlan 20'],
    ['L3', 'Хост (любое направление)', 'ip.addr == 203.0.113.50', 'host 203.0.113.50'], ['L3', 'Сеть', 'ip.addr == 192.168.1.0/24', 'net 192.168.1.0/24'], ['L3', 'Малый TTL (traceroute, странные пути)', 'ip.ttl < 5', 'ip[8] < 5'], ['L3', 'Фрагменты', 'ip.flags.mf == 1 || ip.frag_offset > 0', 'ip[6:2] & 0x3fff != 0'], ['L3', 'Весь ICMP', 'icmp', 'icmp'], ['L3', 'Только ping-запросы', 'icmp.type == 8', 'icmp[icmptype] == icmp-echo'], ['L3', 'ICMP «Time Exceeded» (traceroute)', 'icmp.type == 11', 'icmp[icmptype] == icmp-timxceed'],
    ['L4', 'Порт (любое направление)', 'tcp.port == 443', 'tcp port 443'], ['L4', 'Начало соединений (SYN без ACK)', 'tcp.flags.syn == 1 && tcp.flags.ack == 0', 'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn'], ['L4', 'Сбросы соединений', 'tcp.flags.reset == 1', 'tcp[tcpflags] & tcp-rst != 0'], ['L4', 'NULL / Xmas-сканирование', 'tcp.flags == 0x000 || tcp.flags == 0x029', 'tcp[tcpflags] == 0 or tcp[tcpflags] == 0x29'], ['L4', 'Повторные передачи (проблемы на канале)', 'tcp.analysis.retransmission', '—'], ['L4', 'UDP-порт', 'udp.port == 53', 'udp port 53'],
    ['L5–6', 'ClientHello (видно SNI)', 'tls.handshake.type == 1', 'tcp port 443 and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16)'], ['L5–6', 'Имя сайта в TLS', 'tls.handshake.extensions_server_name', '—'], ['L5–6', 'Алерты TLS (ошибки)', 'tls.record.content_type == 21', '—'],
    ['L7', 'HTTP-запросы', 'http.request', 'tcp port 80'], ['L7', 'POST-запросы', 'http.request.method == "POST"', '—'], ['L7', 'DNS-запросы к домену', 'dns.qry.name contains "example"', 'udp port 53'], ['L7', 'Ошибки DNS (NXDOMAIN)', 'dns.flags.rcode == 3', '—'], ['L7', 'Длинные DNS-имена (туннель?)', 'dns.qry.name.len > 50', '—'], ['L7', 'Поиск строки в любых данных', 'frame contains "password"', '—']
  ];
  const ld = { 'L2': 2, 'L3': 3, 'L4': 4, 'L5–6': 6, 'L7': 7 };
  document.getElementById('fltBody').innerHTML = FLT.map(r => `<tr><td><span class="lbadge" data-l="${ld[r[0]]}">${r[0]}</span></td><td>${r[1]}</td><td><button class="btn sm" data-copy="${esc(r[2])}" style="font-family:var(--f-mono);font-size:.78rem">${esc(r[2])}</button></td><td>${r[3] === '—' ? '<span class="muted">—</span>' : `<button class="btn sm" data-copy="${esc(r[3])}" style="font-family:var(--f-mono);font-size:.78rem">${esc(r[3])}</button>`}</td></tr>`).join('');
})();
