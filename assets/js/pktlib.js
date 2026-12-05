/* PKT — сборка настоящих пакетов (реальные байты и контрольные суммы) + визуализация.
   Ничего не «нарисовано от руки»: IP-чексумма, TCP/UDP/ICMP-чексумма (с псевдозаголовком) и Ethernet FCS (CRC-32) считаются здесь. */
(function (g) {
  'use strict';
  const H = (n, w = 2) => (n >>> 0).toString(16).padStart(w, '0');
  const u16 = n => [(n >> 8) & 255, n & 255];
  const u32 = n => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  const ip4 = s => s.split('.').map(Number);
  const mac = s => s.split(':').map(x => parseInt(x, 16));
  const utf8 = s => Array.from(new TextEncoder().encode(s));
  const hexs = a => a.map(x => H(x)).join(' ');
  const cat = (...a) => [].concat(...a);
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  function csum(bytes) {
    let s = 0;
    for (let i = 0; i < bytes.length; i += 2) s += (bytes[i] << 8) | (i + 1 < bytes.length ? bytes[i + 1] : 0);
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (~s) & 0xffff;
  }
  const CRC = (() => { const t = []; for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
  function crc32(b) { let c = 0xFFFFFFFF; for (const x of b) c = CRC[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; }
  function l4csum(src, dst, proto, seg) { return csum(cat(ip4(src), ip4(dst), [0, proto], u16(seg.length), seg)); }

  function Hdr() {
    const b = [], f = [];
    return {
      b, f,
      add(n, bytes, v, d) { f.push({ n, off: b.length, len: bytes.length, v: v == null ? hexs(bytes) : v, d: d || '' }); for (const x of bytes) b.push(x); return f.length - 1; },
      set(i, bytes, v) { const x = f[i]; for (let k = 0; k < bytes.length; k++) b[x.off + k] = bytes[k]; if (v != null) x.v = v; }
    };
  }

  const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 89: 'OSPF' };

  /* ---------- Ethernet ---------- */
  function eth(o) {
    const h = Hdr();
    const bc = o.dmac.toLowerCase() === 'ff:ff:ff:ff:ff:ff';
    h.add('Destination MAC', mac(o.dmac), o.dmac, bc ? 'Адрес получателя. ff:ff:ff:ff:ff:ff — широковещательный: кадр обязаны принять все устройства сегмента.' : 'MAC следующего устройства на этом участке сети. Это НЕ обязательно конечный получатель: для чужой сети здесь MAC шлюза.');
    h.add('Source MAC', mac(o.smac), o.smac, 'MAC отправителя этого кадра на этом участке. Роутер при пересылке пишет сюда свой MAC — поэтому он меняется от хопа к хопу.');
    h.add('EtherType', u16(o.type), '0x' + H(o.type, 4) + ({ 0x0800: ' (IPv4)', 0x0806: ' (ARP)', 0x86dd: ' (IPv6)' }[o.type] || ''), 'Что лежит внутри кадра: 0x0800 — IPv4, 0x0806 — ARP, 0x86DD — IPv6, 0x8100 — VLAN-тег. Значения ≥ 0x0600 — тип; меньшие — длина (старый формат 802.3).');
    const pl = o.payload, padN = Math.max(0, 46 - pl.length);
    const pad = padN ? Hdr() : null;
    if (pad) pad.add('Padding', new Array(padN).fill(0), padN + ' нулевых байт', 'Минимум данных в кадре — 46 байт (весь кадр ≥ 64 с FCS). Если внутри меньше, кадр добивают нулями. Получатель узнаёт реальную длину из поля Total Length в IP.');
    const c = crc32(cat(h.b, pl, pad ? pad.b : []));
    const t = Hdr();
    t.add('FCS (CRC-32)', [c & 255, (c >>> 8) & 255, (c >>> 16) & 255, (c >>> 24) & 255], '0x' + H(c, 8), 'Контрольная сумма всего кадра. Приёмник пересчитывает: не совпало — кадр молча выбрасывается (никаких уведомлений!). Обычно её добавляет и снимает сама сетевая карта, поэтому Wireshark FCS чаще не показывает.');
    return { id: 'eth', hdr: h, pad, trl: t };
  }

  /* ---------- ARP ---------- */
  function arp(o) {
    const h = Hdr();
    h.add('Hardware type', u16(1), '1 (Ethernet)', 'Тип канального уровня. 1 — Ethernet.');
    h.add('Protocol type', u16(0x0800), '0x0800 (IPv4)', 'Какие адреса сопоставляем. 0x0800 — IPv4.');
    h.add('HW size', [6], '6', 'Длина MAC-адреса: 6 байт.');
    h.add('Proto size', [4], '4', 'Длина IP-адреса: 4 байта.');
    h.add('Opcode', u16(o.op), o.op === 1 ? '1 (request)' : '2 (reply)', '1 — «у кого этот IP? ответьте мне», 2 — «это у меня, вот мой MAC».');
    h.add('Sender MAC', mac(o.sha), o.sha, 'MAC того, кто спрашивает.');
    h.add('Sender IP', ip4(o.spa), o.spa, 'IP того, кто спрашивает.');
    h.add('Target MAC', mac(o.tha), o.tha, 'В запросе — нули: именно этот MAC мы и хотим узнать.');
    h.add('Target IP', ip4(o.tpa), o.tpa, 'IP, чей MAC ищем.');
    return { id: 'arp', hdr: h };
  }

  /* ---------- IPv4 ---------- */
  function ipv4(o) {
    const h = Hdr(), total = 20 + o.payload.length;
    h.add('Version + IHL', [0x45], '0x45 → версия 4, IHL 5 (=20 байт)', 'Первые 4 бита — версия протокола (4). Следующие 4 — длина заголовка в 32-битных словах: 5×4 = 20 байт (без опций).');
    h.add('DSCP + ECN', [0], '0', 'Приоритет трафика (QoS) и признак перегрузки. В обычной сети — 0.');
    h.add('Total Length', u16(total), total + ' байт', 'Длина IP-пакета целиком: заголовок + данные. Именно по этому полю получатель отделяет данные от паддинга Ethernet.');
    h.add('Identification', u16(o.id), '0x' + H(o.id, 4), 'Идентификатор пакета. Если пакет фрагментируется, все фрагменты несут один и тот же ID — по нему их склеивают обратно.');
    h.add('Flags + Fragment Offset', u16(o.df ? 0x4000 : 0), o.df ? 'DF=1, MF=0, offset=0' : 'DF=0, MF=0, offset=0', 'Флаги: DF (Don\'t Fragment) — не фрагментировать, MF (More Fragments) — за этим есть ещё фрагменты. Offset — позиция фрагмента (в единицах по 8 байт).');
    h.add('TTL', [o.ttl], String(o.ttl), 'Time To Live — сколько роутеров пакет ещё может пройти. Каждый роутер вычитает 1. Дошло до 0 — пакет уничтожается, отправителю уходит ICMP Time Exceeded. Защита от вечных петель.');
    h.add('Protocol', [o.proto], o.proto + ' (' + (PROTO[o.proto] || '?') + ')', 'Кто лежит внутри IP: 6 — TCP, 17 — UDP, 1 — ICMP, 89 — OSPF, 50 — ESP. Поле называется «протокол», но это не обязательно L4!');
    const ci = h.add('Header Checksum', [0, 0], '', 'Контрольная сумма ТОЛЬКО заголовка IP (данные не покрывает). Роутер уменьшил TTL — значит, обязан пересчитать её.');
    h.add('Source IP', ip4(o.src), o.src, 'IP-адрес отправителя. Остаётся прежним по всему пути (если по дороге нет NAT).');
    h.add('Destination IP', ip4(o.dst), o.dst, 'IP-адрес конечного получателя. По нему роутеры выбирают маршрут.');
    const c = csum(h.b); h.set(ci, u16(c), '0x' + H(c, 4));
    return { id: 'ip', hdr: h };
  }

  /* ---------- TCP ---------- */
  const FL = { F: 1, S: 2, R: 4, P: 8, A: 16, U: 32, E: 64, C: 128 };
  const FLN = { F: 'FIN', S: 'SYN', R: 'RST', P: 'PSH', A: 'ACK', U: 'URG', E: 'ECE', C: 'CWR' };
  function tcp(o) {
    const h = Hdr(), opts = o.opts || [], off = (20 + opts.length) / 4;
    const fv = [...o.flags].reduce((a, c) => a | FL[c], 0);
    h.add('Source Port', u16(o.sport), String(o.sport), 'Порт отправителя — номер «двери» программы на отправляющем хосте. Клиент обычно берёт случайный временный (эфемерный) порт.');
    h.add('Destination Port', u16(o.dport), String(o.dport), 'Порт получателя — какая программа должна получить данные: 80 — HTTP, 443 — HTTPS, 22 — SSH.');
    h.add('Sequence Number', u32(o.seq), String(o.seq), 'Номер первого байта данных этого сегмента в потоке отправителя. Благодаря ему получатель восстанавливает порядок и замечает потери.');
    h.add('Acknowledgment Number', u32(o.ack), String(o.ack), 'Номер следующего байта, который ждёт отправитель этого сегмента. Работает только при флаге ACK.');
    h.add('Data Offset + Flags', u16((off << 12) | fv), 'offset=' + off + ' (' + off * 4 + ' байт), флаги: ' + ([...o.flags].map(c => FLN[c]).join('+') || '—'), 'Data Offset — длина TCP-заголовка в словах по 4 байта (опции делают её переменной). Флаги: SYN — открыть соединение, ACK — подтверждение, PSH — отдай данные приложению сразу, FIN — закрываю, RST — сброс.');
    h.add('Window', u16(o.win), String(o.win), 'Окно приёма: сколько байт я готов принять без подтверждения. Так получатель управляет скоростью отправителя (flow control).');
    const ci = h.add('Checksum', [0, 0], '', 'Контрольная сумма заголовка TCP, данных и «псевдозаголовка» (IP-адреса, протокол, длина). Поэтому NAT, меняя IP или порт, обязан пересчитать и её.');
    h.add('Urgent Pointer', [0, 0], '0', 'Указатель срочных данных (работает с флагом URG). Давно практически не используется.');
    if (opts.length) h.add('Options', opts, 'MSS 1460, SACK, Timestamps, NOP, Window Scale 7', 'Опции появляются в SYN: MSS — максимальный размер данных в сегменте, SACK — выборочные подтверждения, Timestamps — метки времени, Window Scale — множитель окна (иначе окно ≤ 64 КБ).');
    const c = l4csum(o.src, o.dst, 6, cat(h.b, o.payload)); h.set(ci, u16(c), '0x' + H(c, 4));
    return { id: 'tcp', hdr: h };
  }

  /* ---------- UDP ---------- */
  function udp(o) {
    const h = Hdr(), len = 8 + o.payload.length;
    h.add('Source Port', u16(o.sport), String(o.sport), 'Порт отправителя. Для UDP-запроса клиента обычно случайный; в ответе сервер вернёт его как порт назначения.');
    h.add('Destination Port', u16(o.dport), String(o.dport), 'Порт получателя: 53 — DNS, 123 — NTP, 67/68 — DHCP.');
    h.add('Length', u16(len), len + ' байт', 'Длина UDP-датаграммы: заголовок (8) + данные.');
    const ci = h.add('Checksum', [0, 0], '', 'Контрольная сумма с псевдозаголовком. В IPv4 необязательна (0 = «не считал»), в IPv6 обязательна.');
    let c = l4csum(o.src, o.dst, 17, cat(h.b, o.payload)); if (c === 0) c = 0xffff; h.set(ci, u16(c), '0x' + H(c, 4));
    return { id: 'udp', hdr: h };
  }

  /* ---------- ICMP ---------- */
  function icmpFinish(h, ci) { const c = csum(h.b); h.set(ci, u16(c), '0x' + H(c, 4)); }
  function icmpEcho(o) {
    const h = Hdr();
    h.add('Type', [8], '8 (Echo Request)', 'Тип сообщения: 8 — эхо-запрос («ping»), 0 — эхо-ответ.');
    h.add('Code', [0], '0', 'Уточнение типа. Для эха всегда 0.');
    const ci = h.add('Checksum', [0, 0], '', 'Контрольная сумма всего ICMP-сообщения (без псевдозаголовка, в отличие от TCP/UDP).');
    h.add('Identifier', u16(o.id), String(o.id), 'Идентификатор сеанса ping (обычно PID процесса). NAT использует его вместо порта, чтобы понять, кому вернуть ответ!');
    h.add('Sequence', u16(o.seq), String(o.seq), 'Порядковый номер запроса: ping по нему сопоставляет ответы и считает потери.');
    h.add('Data', o.data, o.data.length + ' байт (метка времени + узор)', 'Произвольные данные: ответ вернёт их без изменений. Размером этого поля проверяют MTU (ping -s).');
    icmpFinish(h, ci);
    return { id: 'icmp', hdr: h };
  }
  function icmpTimeExceeded(o) {
    const h = Hdr();
    h.add('Type', [11], '11 (Time Exceeded)', 'Тип 11: TTL истёк по дороге. Именно на этом построен traceroute.');
    h.add('Code', [0], '0 (TTL exceeded in transit)', '0 — TTL обнулился при пересылке; 1 — истекло время сборки фрагментов.');
    const ci = h.add('Checksum', [0, 0], '', 'Контрольная сумма ICMP-сообщения.');
    h.add('Unused', [0, 0, 0, 0], '0', 'Зарезервировано, нули.');
    h.add('Original IP header', o.origIp, '20 байт IP-заголовка того пакета, из-за которого возникла ошибка', 'ICMP-ошибка ВСЕГДА цитирует начало исходного пакета — иначе отправитель не поймёт, о каком из его пакетов речь. Заметьте: TTL в цитате уже «1» (так он пришёл к роутеру).');
    h.add('Original datagram (8 B)', o.origData, '8 байт — здесь это весь заголовок UDP', 'Плюс первые 8 байт данных оригинала — этого хватает, чтобы увидеть порты TCP/UDP и сопоставить ошибку с сокетом.');
    icmpFinish(h, ci);
    const a = h.f.length;
    return { id: 'icmp', hdr: h, sub: { 4: 'inner-ip', 5: 'inner-ip' } };
  }

  /* ---------- DNS ---------- */
  function dnsQuery(o) {
    const h = Hdr();
    h.add('Transaction ID', u16(o.id), '0x' + H(o.id, 4), 'Случайный идентификатор: ответ вернёт тот же ID. Если атакующий угадает его (и порт) — сможет подсунуть фальшивый ответ.');
    h.add('Flags', u16(0x0100), '0x0100 (стандартный запрос, RD=1)', 'QR=0 — это запрос; RD=1 — «Recursion Desired»: прошу резолвер сам обойти иерархию DNS.');
    h.add('Questions', u16(1), '1', 'Сколько вопросов в запросе.');
    h.add('Answer RRs', u16(0), '0', 'В запросе ответов нет.');
    h.add('Authority RRs', u16(0), '0', 'Записей об авторитетных серверах нет.');
    h.add('Additional RRs', u16(0), '0', 'Дополнительных записей нет.');
    const nm = []; o.name.split('.').forEach(l => { nm.push(l.length, ...utf8(l)); }); nm.push(0);
    h.add('Query Name', nm, o.name, 'Имя записано метками: перед каждой — байт длины (7 «example», 3 «org»), в конце 0. Точек в пакете нет.');
    h.add('Query Type', u16(1), '1 (A)', 'Какую запись просим: A — IPv4-адрес, AAAA — IPv6, MX — почта, TXT — текст.');
    h.add('Query Class', u16(1), '1 (IN)', 'Класс IN — Интернет. Других на практике почти не встречается.');
    return { id: 'dns', hdr: h, preview: 'DNS-вопрос: «какой A-адрес у ' + o.name + '?»' };
  }

  /* ---------- HTTP (открытый текст) ---------- */
  function http(o) {
    const h = Hdr();
    const lines = [
      ['Request line', 'GET / HTTP/1.1\r\n', 'Метод, путь и версия протокола. Здесь: получить главную страницу.'],
      ['Host', 'Host: ' + o.host + '\r\n', 'Обязателен в HTTP/1.1: на одном IP может жить много сайтов, и сервер выбирает нужный по этому заголовку.'],
      ['User-Agent', 'User-Agent: curl/8.5.0\r\n', 'Чем пользуется клиент.'],
      ['Accept', 'Accept: */*\r\n', 'Какие типы содержимого клиент готов принять.'],
      ['Пустая строка', '\r\n', 'CRLF CRLF — граница между заголовками и телом. Тела у GET нет.']
    ];
    lines.forEach(l => h.add(l[0], utf8(l[1]), JSON.stringify(l[1]).slice(1, -1), l[2]));
    return { id: 'http', hdr: h, preview: lines.map(l => l[1]).join('').replace(/\r/g, '').replace(/\n$/, '') };
  }

  /* ---------- TLS (зашифрованные данные) ---------- */
  function tls(o) {
    const h = Hdr(); let s = 0x5eed1234; const ct = [];
    for (let i = 0; i < o.len; i++) { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; ct.push(s >>> 24); }
    h.add('Content Type', [23], '23 (Application Data)', 'Тип записи TLS: 22 — рукопожатие, 23 — прикладные данные, 21 — alert. В TLS 1.3 снаружи почти всегда 23, а настоящий тип спрятан внутри шифротекста.');
    h.add('Legacy Version', u16(0x0303), '0x0303 (TLS 1.2)', 'Историческое значение «для совместимости с middlebox»: даже в TLS 1.3 тут 0x0303. Настоящую версию договаривают в рукопожатии.');
    h.add('Length', u16(o.len), o.len + ' байт', 'Длина зашифрованного содержимого записи.');
    h.add('Encrypted data', ct, o.len + ' байт шифротекста', 'Это HTTP-запрос, прошедший через AEAD-шифр (например AES-GCM или ChaCha20): в конце — 16-байтовый тег аутентификации. Без ключа это неотличимый от случайного набор байт. (Здесь байты — демонстрационные, не настоящий шифр.)');
    return { id: 'tls', hdr: h, preview: 'ЗАШИФРОВАНО. Внутри — тот же HTTP-запрос, но его не прочитать без ключа сессии.' };
  }

  /* ---------- сборка ---------- */
  const META = {
    eth: { name: 'Ethernet II', pdu: 'кадр (frame)', osi: 'L2', css: '--c-eth' },
    arp: { name: 'ARP', pdu: 'ARP-сообщение', osi: 'L2/L3', css: '--c-arp' },
    ip: { name: 'IPv4', pdu: 'пакет (packet)', osi: 'L3', css: '--c-ip' },
    icmp: { name: 'ICMP', pdu: 'ICMP-сообщение', osi: 'L3 (внутри IP)', css: '--c-icmp' },
    tcp: { name: 'TCP', pdu: 'сегмент (segment)', osi: 'L4', css: '--c-tcp' },
    udp: { name: 'UDP', pdu: 'датаграмма (datagram)', osi: 'L4', css: '--c-udp' },
    tls: { name: 'TLS', pdu: 'TLS-запись (record)', osi: 'L5–6', css: '--c-tls' },
    http: { name: 'HTTP', pdu: 'данные приложения', osi: 'L7', css: '--c-http' },
    dns: { name: 'DNS', pdu: 'данные приложения', osi: 'L7', css: '--c-dns' },
    pad: { name: 'Padding', pdu: '', osi: '', css: '--c-pad' },
    'inner-ip': { name: 'Цитата оригинала', pdu: '', osi: '', css: '--l1' }
  };

  function assemble(layers) {
    const bytes = [], segs = [];
    const push = (id, part, hd, li) => {
      if (!hd) return; const start = bytes.length;
      hd.b.forEach(x => bytes.push(x));
      segs.push({ id, part, li, start, len: hd.b.length, fields: hd.f.map(f => Object.assign({}, f, { abs: start + f.off })) });
    };
    layers.forEach((l, i) => {
      if (l.sub) {
        // слой с вложенной «цитатой»: поля помечаем другим цветом
        const start = bytes.length; l.hdr.b.forEach(x => bytes.push(x));
        segs.push({ id: l.id, part: 'hdr', li: i, start, len: l.hdr.b.length, fields: l.hdr.f.map((f, k) => Object.assign({}, f, { abs: start + f.off, sid: l.sub[k] || null })) });
      } else push(l.id, 'hdr', l.hdr, i);
    });
    for (let i = layers.length - 1; i >= 0; i--) { push('pad', 'pad', layers[i].pad, i); push(layers[i].id, 'trl', layers[i].trl, i); }
    const byteInfo = new Array(bytes.length);
    segs.forEach((s, si) => s.fields.forEach((f, fi) => { for (let k = 0; k < f.len; k++) byteInfo[f.abs + k] = { si, fi, id: f.sid || s.id }; }));
    return { bytes, segs, layers, byteInfo, size: bytes.length };
  }
  function pduSize(pkt, i) { // размер PDU слоя i (заголовок + всё внутри + хвост)
    let n = 0; pkt.segs.forEach(s => { if (s.li >= i) n += s.len; }); return n;
  }

  /* ---------- сеть и сценарии ---------- */
  const NET = {
    pc: { ip: '192.168.1.10', mac: '08:00:27:5e:9a:11' },
    gwl: { ip: '192.168.1.1', mac: '52:54:00:12:35:01' },
    gww: { ip: '198.51.100.7', mac: '52:54:00:12:35:02' },
    isp: { in: '00:1b:21:3a:c4:01', out: '00:1b:21:3a:c4:02' },
    tr: { in: 'f4:8e:38:7b:10:01', out: 'f4:8e:38:7b:10:02' },
    srv: { ip: '203.0.113.50', mac: '00:50:56:c0:00:08' },
    dns: { ip: '192.0.2.53' }
  };
  const LINKS = [
    { n: 1, from: 'Ваш ПК', to: 'Шлюз (LAN)', via: 'Коммутатор', smac: NET.pc.mac, dmac: NET.gwl.mac, sip: NET.pc.ip, sport: 51514, ttl: 64 },
    { n: 2, from: 'Шлюз (WAN)', to: 'Роутер ISP', smac: NET.gww.mac, dmac: NET.isp.in, sip: NET.gww.ip, sport: 40021, ttl: 63 },
    { n: 3, from: 'Роутер ISP', to: 'Транзит', smac: NET.isp.out, dmac: NET.tr.in, sip: NET.gww.ip, sport: 40021, ttl: 62 },
    { n: 4, from: 'Транзит', to: 'Сервер', smac: NET.tr.out, dmac: NET.srv.mac, sip: NET.gww.ip, sport: 40021, ttl: 61 }
  ];

  const SC = {};
  const tcpOpts = [2, 4, 5, 0xb4, 4, 2, 8, 10, 0x4c, 0x2b, 0x1f, 0x10, 0, 0, 0, 0, 1, 3, 3, 7];
  SC.http = {
    title: 'HTTP-запрос (GET /)', local: false, dip: NET.srv.ip,
    intro: 'Браузер или curl просит главную страницу по обычному HTTP (порт 80). Открытый текст — идеально, чтобы увидеть, где именно в пакете лежит ваш запрос.',
    build(c) {
      const a = http({ host: 'example.org' }); const pl = a.hdr.b;
      const t = tcp({ src: c.sip, dst: NET.srv.ip, sport: c.sport, dport: 80, seq: 2712847316, ack: 1584558209, flags: 'PA', win: 502, payload: pl });
      const i = ipv4({ src: c.sip, dst: NET.srv.ip, proto: 6, ttl: c.ttl, id: 0x3a7f, df: true, payload: cat(t.hdr.b, pl) });
      const e = eth({ smac: c.smac, dmac: c.dmac, type: 0x0800, payload: cat(i.hdr.b, t.hdr.b, pl) });
      return [e, i, t, a];
    }
  };
  SC.https = {
    title: 'HTTPS (TLS Application Data)', local: false, dip: NET.srv.ip,
    intro: 'То же самое, но по HTTPS (порт 443). Для всех уровней ниже TLS ничего не изменилось — зашифрован только «груз». Заголовки Ethernet, IP и TCP по-прежнему читаются любым роутером по дороге.',
    build(c) {
      const a = tls({ len: 64 }); const pl = a.hdr.b;
      const t = tcp({ src: c.sip, dst: NET.srv.ip, sport: c.sport, dport: 443, seq: 2712847316, ack: 1584558209, flags: 'PA', win: 502, payload: pl });
      const i = ipv4({ src: c.sip, dst: NET.srv.ip, proto: 6, ttl: c.ttl, id: 0x3a80, df: true, payload: cat(t.hdr.b, pl) });
      const e = eth({ smac: c.smac, dmac: c.dmac, type: 0x0800, payload: cat(i.hdr.b, t.hdr.b, pl) });
      return [e, i, t, a];
    }
  };
  SC.syn = {
    title: 'TCP SYN (первый пакет рукопожатия)', local: false, dip: NET.srv.ip,
    intro: 'Самый первый пакет TCP-соединения: «хочу поговорить, мой начальный номер — такой-то». Данных нет вообще — только заголовки, зато TCP-заголовок раздут опциями (MSS, SACK, Timestamps, Window Scale): 40 байт вместо минимальных 20.',
    build(c) {
      const t = tcp({ src: c.sip, dst: NET.srv.ip, sport: c.sport, dport: 443, seq: 2712847315, ack: 0, flags: 'S', win: 64240, opts: tcpOpts, payload: [] });
      const i = ipv4({ src: c.sip, dst: NET.srv.ip, proto: 6, ttl: c.ttl, id: 0x3a7e, df: true, payload: t.hdr.b });
      const e = eth({ smac: c.smac, dmac: c.dmac, type: 0x0800, payload: cat(i.hdr.b, t.hdr.b) });
      t.hdr.noPayload = true;
      return [e, i, t];
    }
  };
  SC.dns = {
    title: 'DNS-запрос (UDP/53)', local: false, dip: NET.dns.ip,
    intro: 'Прежде чем подключиться к сайту, ПК спрашивает у DNS-резолвера, какой у имени IP-адрес. DNS работает поверх UDP: никакого рукопожатия, один запрос — один ответ.',
    build(c) {
      const a = dnsQuery({ id: 0xb3c1, name: 'example.org' }); const pl = a.hdr.b;
      const u = udp({ src: c.sip, dst: NET.dns.ip, sport: c.sport, dport: 53, payload: pl });
      const i = ipv4({ src: c.sip, dst: NET.dns.ip, proto: 17, ttl: c.ttl, id: 0x1c05, df: false, payload: cat(u.hdr.b, pl) });
      const e = eth({ smac: c.smac, dmac: c.dmac, type: 0x0800, payload: cat(i.hdr.b, u.hdr.b, pl) });
      return [e, i, u, a];
    }
  };
  SC.ping = {
    title: 'ping: ICMP Echo Request', local: false, dip: NET.srv.ip, idName: 'Identifier',
    intro: 'Команда ping. Обратите внимание: между IP и ICMP НЕТ транспортного заголовка — ICMP лежит прямо в IP (Protocol = 1). Портов нет вообще.',
    build(c) {
      const data = []; for (let k = 0; k < 16; k++) data.push([0x65, 0x1c, 0x7a, 0x00, 0x00, 0x03, 0xa1, 0x2f, 0, 0, 0, 0, 0, 0x08, 0x9d, 0x31][k]); for (let k = 0x10; k <= 0x37; k++) data.push(k);
      const ic = icmpEcho({ id: c.sport === 51514 ? 6699 : c.sport, seq: 1, data });
      const i = ipv4({ src: c.sip, dst: NET.srv.ip, proto: 1, ttl: c.ttl, id: 0x5c21, df: true, payload: ic.hdr.b });
      const e = eth({ smac: c.smac, dmac: c.dmac, type: 0x0800, payload: cat(i.hdr.b, ic.hdr.b) });
      return [e, i, ic];
    }
  };
  SC.arp = {
    title: 'ARP-запрос «у кого 192.168.1.1?»', local: true,
    intro: 'ПК знает IP шлюза, но для кадра нужен его MAC. Он кричит на весь сегмент (broadcast). Здесь НЕТ ни IP-заголовка, ни TCP/UDP: ARP лежит прямо в Ethernet (EtherType 0x0806).',
    build(c) {
      const a = arp({ op: 1, sha: NET.pc.mac, spa: NET.pc.ip, tha: '00:00:00:00:00:00', tpa: NET.gwl.ip });
      const e = eth({ smac: NET.pc.mac, dmac: 'ff:ff:ff:ff:ff:ff', type: 0x0806, payload: a.hdr.b });
      return [e, a];
    }
  };
  SC.ttl = {
    title: 'traceroute: ICMP Time Exceeded', local: true,
    intro: 'Роутер получил пакет с TTL = 1, уменьшил до 0 и выбросил. Отправителю он шлёт ICMP-ошибку, внутри которой — «цитата» начала того самого пакета. Так работает traceroute.',
    build(c) {
      const pay = []; for (let k = 0; k < 32; k++) pay.push(0x40 + k);
      const u = udp({ src: NET.pc.ip, dst: NET.srv.ip, sport: 54321, dport: 33434, payload: pay });
      const oi = ipv4({ src: NET.pc.ip, dst: NET.srv.ip, proto: 17, ttl: 1, id: 0x7b11, df: false, payload: cat(u.hdr.b, pay) });
      const ic = icmpTimeExceeded({ origIp: oi.hdr.b, origData: u.hdr.b.slice(0, 8) });
      const i = ipv4({ src: NET.gwl.ip, dst: NET.pc.ip, proto: 1, ttl: 64, id: 0x0000, df: false, payload: ic.hdr.b });
      const e = eth({ smac: NET.gwl.mac, dmac: NET.pc.mac, type: 0x0800, payload: cat(i.hdr.b, ic.hdr.b) });
      return [e, i, ic];
    }
  };
  const SCORDER = ['http', 'https', 'syn', 'dns', 'ping', 'arp', 'ttl'];

  function build(key, linkIdx) {
    const s = SC[key], L = LINKS[linkIdx || 0];
    const ctx = Object.assign({}, L);
    const layers = s.build(ctx);
    const pkt = assemble(layers);
    pkt.layers.forEach(l => { if (l.preview == null && l.id !== 'eth') l.preview = ''; });
    return pkt;
  }

  /* ---------- визуализация ---------- */
  function renderHex(el, pkt, opt) {
    opt = opt || {};
    const B = pkt.bytes, vis = opt.from == null ? 0 : opt.from; // слои с индексом < from скрыты (приглушены)
    const liOf = i => pkt.segs[pkt.byteInfo[i].si].li;
    let html = '';
    for (let r = 0; r < B.length; r += 16) {
      let bs = '', asc = '';
      for (let k = 0; k < 16; k++) {
        const i = r + k;
        if (i < B.length) {
          const inf = pkt.byteInfo[i], seg = pkt.segs[inf.si];
          const dim = seg.li < vis ? ' dim' : '';
          const ch = opt.changed && opt.changed[i] ? ' ch' : '';
          const ch2 = B[i];
          bs += `<span class="b${k === 7 ? ' g8' : ''}${dim}${ch}" data-i="${i}" data-id="${inf.id}" data-part="${seg.part}">${H(ch2)}</span>`;
          const c = ch2 >= 32 && ch2 < 127 ? esc(String.fromCharCode(ch2)) : '·';
          asc += `<span class="${dim.trim()}" data-i="${i}" data-id="${inf.id}">${c}</span>`;
        } else { bs += `<span class="b empty${k === 7 ? ' g8' : ''}">&nbsp;&nbsp;</span>`; }
      }
      html += `<div class="ln"><span class="off">${H(r, 4)}</span><span class="bytes">${bs}</span><span class="asc">${asc}</span></div>`;
    }
    el.innerHTML = '<div class="hex">' + html + '</div>';
    if (opt.info) {
      const show = i => {
        el.querySelectorAll('.on').forEach(x => x.classList.remove('on'));
        const inf = pkt.byteInfo[i]; if (!inf) return;
        const f = pkt.segs[inf.si].fields[inf.fi];
        for (let k = 0; k < f.len; k++) el.querySelectorAll(`[data-i="${f.abs + k}"]`).forEach(x => x.classList.add('on'));
        opt.info(pkt.segs[inf.si], f, inf);
      };
      el.onmouseover = e => { const t = e.target.closest('[data-i]'); if (t) show(+t.dataset.i); };
      el.onclick = e => { const t = e.target.closest('[data-i]'); if (t) show(+t.dataset.i); };
    }
    el.highlight = (abs, len) => { el.querySelectorAll('.on').forEach(x => x.classList.remove('on')); for (let k = 0; k < len; k++) el.querySelectorAll(`[data-i="${abs + k}"]`).forEach(x => x.classList.add('on')); };
  }

  function renderNested(el, pkt, opt) {
    opt = opt || {}; const from = opt.from || 0, L = pkt.layers;
    const sizeOf = i => pduSize(pkt, i);
    function box(i) {
      const l = L[i], m = META[l.id], hl = l.hdr.b.length;
      const inner = i < L.length - 1 ? box(i + 1) : '';
      let body = '';
      if (i === L.length - 1 && l.preview) body = `<div class="nb-body">${esc(l.preview)}</div>`;
      else if (i === L.length - 1 && !l.preview && l.id !== 'icmp' && l.id !== 'arp' && l.hdr.noPayload) body = `<div class="nb-body">данных нет — только заголовки</div>`;
      let tails = '';
      if (l.pad) tails += `<div class="nb-tail"><span>Padding — добивка до минимума</span><span>${l.pad.b.length} Б</span></div>`;
      if (l.trl) tails += `<div class="nb-tail"><span>FCS — контрольная сумма кадра</span><span>4 Б</span></div>`;
      const hword = l.id === 'eth' ? 'заголовок' : (i === L.length - 1 ? 'содержимое' : 'заголовок');
      return `<div class="nb" data-id="${l.id}" data-li="${i}"><div class="nb-h"><b>${m.name}</b><em>${m.pdu}</em><i>${hword} ${hl} Б · всего ${sizeOf(i)} Б</i></div>${inner}${body}${tails}</div>`;
    }
    el.innerHTML = '<div class="nest">' + box(from) + '</div>';
    if (opt.onPick) el.onclick = e => { const b = e.target.closest('.nb'); if (b) opt.onPick(+b.dataset.li, b); };
  }

  function legendHtml(pkt) {
    const seen = []; pkt.segs.forEach(s => s.fields.forEach(f => { const id = f.sid || s.id; if (seen.indexOf(id) < 0) seen.push(id); }));
    return '<div class="legend">' + seen.map(id => `<span data-id="${id}"><i></i>${esc((META[id] || {}).name || id)}</span>`).join('') + '</div>';
  }

  g.PKT = { H, hexs, esc, csum, crc32, build, assemble, pduSize, renderHex, renderNested, legendHtml, NET, LINKS, SC, SCORDER, META, utf8, ip4, mac, u16, u32, cat, l4csum, FLN };
})(typeof window !== 'undefined' ? window : globalThis);
