/* Страница «Заголовки»: интерактивные схемы полей + диаграммы TCP.
   Загружается ДО common.js, чтобы оглавление увидело сгенерированные h2. */
(function () {
  'use strict';
  const T = (k, t) => `<span class="t" data-g="${k}" tabindex="0">${t}</span>`;
  const F = (n, bits, d, ex) => ({ n, bits, d, ex: ex || '' });

  const SPECS = [
    {
      id: 'ethernet', title: 'Ethernet II (кадр)', l: 2, color: '--l2', size: '14 байт заголовок + 4 байта FCS', cols: 48,
      intro: `Кадр — единица данных второго уровня. Всё, что вы видите ниже, — реальный порядок байт в линии. Перед кадром идут преамбула и SFD (8 байт), после — пауза (12 байт); обе части физического уровня и в кадр не входят.`,
      fields: {
        dst: F('Destination MAC', 48, 'Адрес получателя на этом звене сети. Может быть unicast, multicast (младший бит первого байта = 1) или broadcast (ff:ff:ff:ff:ff:ff). Если кадр идёт во внешнюю сеть — здесь MAC шлюза.', '52:54:00:12:35:01'),
        src: F('Source MAC', 48, 'Адрес отправителя на этом звене. На каждом роутере заменяется MAC-ом его интерфейса.', '08:00:27:5e:9a:11'),
        type: F('EtherType', 16, 'Тип содержимого: 0x0800 IPv4, 0x0806 ARP, 0x86DD IPv6, 0x8100 VLAN-тег, 0x88CC LLDP. Если значение ≤ 1500 — это не тип, а длина (формат 802.3 с LLC).', '0x0800'),
        data: F('Данные (payload)', 0, 'IP-пакет, ARP-сообщение и т. п. Размер от 46 до 1500 байт (MTU). Если меньше 46 — добивается нулями (padding).', 'IP-пакет'),
        fcs: F('FCS (CRC-32)', 32, 'Контрольная последовательность кадра: CRC-32 по всему кадру от Destination MAC до конца данных. Не совпало у приёмника — кадр выбрасывается без уведомления.', '0x…')
      },
      rows: [[['dst', 48]], [['src', 48]], [['type', 16], ['data', 32, '', 'var']], [['fcs', 32]]],
      notes: [
        '<b>Размеры:</b> минимум 64 байта (14 + 46 + 4), максимум 1518 (14 + 1500 + 4); с VLAN-тегом — 1522.',
        '<b>Wireshark не показывает FCS</b>, если её убрала сетевая карта. Не пугайтесь, что дамп на 4 байта короче «теоретического».',
        '<b>Ethernet II и 802.3 различаются третьим полем:</b> EtherType (≥ 0x0600) или Length (≤ 1500). Современный трафик — Ethernet II.',
        '<b>Для ИБ:</b> в кадре нет аутентификации. Любой хост может написать любой Source MAC.'
      ]
    },
    {
      id: 'vlan', title: '802.1Q (VLAN-тег)', l: 2, color: '--l2', size: '4 байта', cols: 32,
      intro: `Четыре байта, вставленные в Ethernet-кадр <b>между Source MAC и EtherType</b>. Так один физический канал (trunk) несёт кадры разных VLAN. Теперь EtherType самого кадра переезжает ниже, а на его месте стоит 0x8100.`,
      fields: {
        tpid: F('TPID', 16, 'Tag Protocol Identifier: 0x8100 — «дальше VLAN-тег». Занимает место EtherType.', '0x8100'),
        pcp: F('PCP', 3, 'Priority Code Point: приоритет кадра 0–7 (QoS). Например, для VoIP.', '0'),
        dei: F('DEI', 1, 'Drop Eligible Indicator: можно ли выбросить кадр при перегрузке.', '0'),
        vid: F('VLAN ID', 12, 'Номер VLAN, 1–4094 (0 и 4095 зарезервированы).', '20')
      },
      rows: [[['tpid', 16], ['pcp', 3], ['dei', 1], ['vid', 12]]],
      notes: ['<b>Q-in-Q (802.1ad):</b> провайдер может добавить второй тег поверх клиентского — «VLAN в VLAN».', '<b>Двойной тег = атака.</b> «VLAN hopping»: атакующий отправляет кадр с двумя тегами; первый снимается на trunk, второй доставляет в чужой VLAN.']
    },
    {
      id: 'arp', title: 'ARP', l: 2, color: '--arp', size: '28 байт', cols: 48,
      intro: `Узнаёт MAC-адрес по IP-адресу. Это <b>не</b> IP-протокол: сообщение лежит прямо внутри Ethernet-кадра (EtherType 0x0806). Поскольку полезная часть всего 28 байт, кадр добивается нулями до 46 — отсюда padding.`,
      fields: {
        htype: F('Hardware type', 16, 'Тип канального уровня. 1 — Ethernet.', '1'),
        ptype: F('Protocol type', 16, 'Какие адреса сопоставляем. 0x0800 — IPv4.', '0x0800'),
        hlen: F('HW size', 8, 'Длина MAC-адреса в байтах: 6.', '6'),
        plen: F('Proto size', 8, 'Длина IP-адреса в байтах: 4.', '4'),
        op: F('Opcode', 16, '1 — запрос (request), 2 — ответ (reply). Есть и «gratuitous ARP»: хост сам сообщает свою пару MAC/IP (при смене адреса, для проверки дубликата).', '1'),
        sha: F('Sender MAC', 48, 'MAC отправителя сообщения.', '08:00:27:5e:9a:11'),
        spa: F('Sender IP', 32, 'IP отправителя.', '192.168.1.10'),
        tha: F('Target MAC', 48, 'В запросе — нули (это и ищем); в ответе — MAC спросившего.', '00:00:00:00:00:00'),
        tpa: F('Target IP', 32, 'IP, чей MAC ищем.', '192.168.1.1')
      },
      rows: [[['htype', 16], ['ptype', 16], ['hlen', 8], ['plen', 8]], [['op', 16], ['sha', 32, '(1/2)']], [['sha', 16, '(2/2)'], ['spa', 32]], [['tha', 48]], [['tpa', 32]]],
      notes: ['<b>Запрос идёт broadcast</b> (ff:ff:ff:ff:ff:ff), ответ — unicast.', '<b>ARP не аутентифицируется и «верит» любому ответу</b>, даже если запроса не было. На этом строится ARP spoofing: «шлюз — это я». Защита: DAI, DHCP snooping, статические записи.', '<b>В IPv6 ARP нет:</b> его роль играет NDP (Neighbor Discovery) — это ICMPv6 типы 135 и 136.']
    },
    {
      id: 'ipv4', title: 'IPv4', l: 3, color: '--l3', size: '20 байт (до 60 с опциями)', cols: 32,
      intro: `Заголовок IP — основа маршрутизации. Обратите внимание на «слово» 32 бита: размеры заголовка считаются в таких словах, поэтому IHL = 5 означает 5×4 = 20 байт.`,
      fields: {
        ver: F('Version', 4, 'Версия протокола: 4.', '4'),
        ihl: F('IHL', 4, 'Internet Header Length — длина заголовка в 32-битных словах (минимум 5 = 20 байт, максимум 15 = 60).', '5'),
        dscp: F('DSCP', 6, 'Differentiated Services — класс обслуживания (QoS). Например, EF (46) — для голоса.', '0'),
        ecn: F('ECN', 2, 'Explicit Congestion Notification — роутер помечает «перегрузка рядом», не выбрасывая пакет.', '0'),
        len: F('Total Length', 16, 'Длина всего IP-пакета (заголовок + данные) в байтах. Максимум 65 535. По нему получатель отделяет данные от padding Ethernet.', '114'),
        id: F('Identification', 16, 'Идентификатор пакета; у всех фрагментов одного пакета одинаковый.', '0x3a7f'),
        flags: F('Flags', 3, 'Бит 0 — зарезервирован (0). Бит 1 — DF (Don\'t Fragment). Бит 2 — MF (More Fragments).', 'DF=1'),
        frag: F('Fragment Offset', 13, 'Смещение фрагмента относительно начала исходных данных, в единицах по 8 байт.', '0'),
        ttl: F('TTL', 8, 'Time To Live. Каждый роутер вычитает 1; на нуле пакет уничтожается и отправителю уходит ICMP Time Exceeded.', '64'),
        proto: F('Protocol', 8, 'Что внутри: 1 ICMP, 2 IGMP, 6 TCP, 17 UDP, 47 GRE, 50 ESP, 89 OSPF. Не обязательно L4!', '6'),
        csum: F('Header Checksum', 16, 'Сумма только заголовка (данные не покрывает). После уменьшения TTL роутер пересчитывает её. В IPv6 этого поля нет.', '0x…'),
        src: F('Source Address', 32, 'IP-адрес отправителя. Не проверяется получателем — подделывается (spoofing).', '192.168.1.10'),
        dst: F('Destination Address', 32, 'IP-адрес получателя. По нему роутеры выбирают маршрут.', '203.0.113.50'),
        opt: F('Options', 0, 'Редкие опции: Record Route, Timestamp, Source Routing (опасная, обычно отключена). Современные сети их часто режут.', 'обычно отсутствуют')
      },
      rows: [[['ver', 4], ['ihl', 4], ['dscp', 6], ['ecn', 2], ['len', 16]], [['id', 16], ['flags', 3], ['frag', 13]], [['ttl', 8], ['proto', 8], ['csum', 16]], [['src', 32]], [['dst', 32]], [['opt', 32, '', 'var']]],
      notes: ['<b>Фрагментация:</b> если пакет больше MTU канала и DF = 0, роутер разбивает его: у всех кусков одинаковый ID, у каждого — свой Fragment Offset, у всех кроме последнего MF = 1. Собирает только получатель.', '<b>Классические значения TTL:</b> Linux/macOS — 64, Windows — 128, сетевое оборудование — 255. По TTL в ответе видно примерное расстояние и ОС.', '<b>DF=1 + большой пакет</b> = роутер отбросит его и вернёт ICMP «Fragmentation needed» (тип 3, код 4). Если ICMP зарезан файрволом, соединение «зависает» на больших пакетах (PMTU black hole).']
    },
    {
      id: 'ipv6', title: 'IPv6', l: 3, color: '--l3', size: '40 байт (фиксированный)', cols: 32,
      intro: `Заголовок IPv6 проще по структуре: фиксированная длина, нет контрольной суммы и фрагментации на роутерах. Дополнительные возможности вынесены в «заголовки расширения», которые цепочкой идут через поле Next Header.`,
      fields: {
        ver: F('Version', 4, 'Версия: 6.', '6'),
        tc: F('Traffic Class', 8, 'Аналог DSCP+ECN из IPv4.', '0'),
        fl: F('Flow Label', 20, 'Метка потока: роутер может направлять пакеты одного потока одним путём, не разбирая заголовки выше.', '0x12345'),
        pl: F('Payload Length', 16, 'Длина данных после этого заголовка (без самого заголовка).', '…'),
        nh: F('Next Header', 8, 'Что дальше: 6 TCP, 17 UDP, 58 ICMPv6 или заголовок расширения (например, Fragment = 44).', '6'),
        hl: F('Hop Limit', 8, 'Аналог TTL.', '64'),
        src: F('Source Address', 128, '128-битный адрес отправителя, записывается как 8 групп по 16 бит: 2001:db8::1. Делится на 4 части на схеме.', '2001:db8::10'),
        dst: F('Destination Address', 128, '128-битный адрес получателя.', '2001:db8:1::50')
      },
      rows: [[['ver', 4], ['tc', 8], ['fl', 20]], [['pl', 16], ['nh', 8], ['hl', 8]], [['src', 32, '(1/4)']], [['src', 32, '(2/4)']], [['src', 32, '(3/4)']], [['src', 32, '(4/4)']], [['dst', 32, '(1/4)']], [['dst', 32, '(2/4)']], [['dst', 32, '(3/4)']], [['dst', 32, '(4/4)']]],
      notes: ['<b>Нет broadcast</b> — только unicast, multicast и anycast. Роль «всем в сегменте» играет multicast ff02::1.', '<b>ARP заменён на NDP</b> (ICMPv6): без ICMPv6 IPv6 просто не работает. Блокировать ICMPv6 целиком нельзя.', '<b>Для ИБ:</b> IPv6 включён по умолчанию в большинстве ОС, даже если сеть «только IPv4». Атаки через rogue Router Advertisement (подмена шлюза) и обход IPv4-файрволов реальны.']
    },
    {
      id: 'tcp', title: 'TCP', l: 4, color: '--l4', size: '20 байт (до 60 с опциями)', cols: 32,
      intro: `Заголовок TCP — самый «нагруженный». Он несёт всё необходимое для надёжной доставки: порты, нумерацию байт, подтверждения, управление потоком. Кликайте по полям.`,
      fields: {
        sport: F('Source Port', 16, 'Порт отправителя. У клиента — случайный эфемерный.', '51514'),
        dport: F('Destination Port', 16, 'Порт получателя: какая программа ждёт данные.', '443'),
        seq: F('Sequence Number', 32, 'Номер первого байта данных этого сегмента в потоке отправителя. В SYN — начальный номер (ISN), выбирается случайно. Сам SYN «занимает» один номер.', '2712847316'),
        ack: F('Acknowledgment Number', 32, 'Следующий байт, который ждёт отправитель этого сегмента (подтверждает всё до него). Осмыслен при флаге ACK.', '1584558209'),
        off: F('Data Offset', 4, 'Длина TCP-заголовка в 32-битных словах (5…15). Нужна, потому что опции делают заголовок переменной длины.', '5'),
        rsv: F('Reserved + NS', 4, 'Зарезервированные биты (и бит NS из старого расширения ECN-nonce). В норме нули.', '0'),
        flags: F('Flags', 8, 'Восемь однобитных флагов: CWR, ECE, URG, ACK, PSH, RST, SYN, FIN. Разобраны ниже.', 'PSH, ACK'),
        win: F('Window', 16, 'Окно приёма: сколько байт получатель готов принять без подтверждения. С опцией Window Scale умножается (до ~1 ГБ).', '502'),
        csum: F('Checksum', 16, 'Контрольная сумма заголовка + данных + псевдозаголовка (IP-адреса, протокол, длина).', '0x…'),
        urg: F('Urgent Pointer', 16, 'Указатель на срочные данные (только при URG). Практически не используется — но на нём были атаки.', '0'),
        opt: F('Options', 0, 'MSS (макс. размер сегмента), Window Scale, SACK, Timestamps, NOP-выравнивание. Чаще всего есть в SYN и SYN-ACK. Набор опций — «отпечаток» ОС (p0f, nmap -O).', 'MSS 1460, SACK, TS, WS 7')
      },
      rows: [[['sport', 16], ['dport', 16]], [['seq', 32]], [['ack', 32]], [['off', 4], ['rsv', 4], ['flags', 8], ['win', 16]], [['csum', 16], ['urg', 16]], [['opt', 32, '', 'var']]],
      subs: [{
        title: 'Поле Flags — 8 бит', cols: 8, fields: {
          cwr: F('CWR', 1, 'Congestion Window Reduced: «я снизил скорость в ответ на ECE».', '0x80'),
          ece: F('ECE', 1, 'ECN-Echo: «сеть сообщила о перегрузке».', '0x40'),
          urg: F('URG', 1, 'Urgent: Urgent Pointer значим. Не используется.', '0x20'),
          ack: F('ACK', 1, 'Acknowledgment: поле ACK-номера осмысленно. Установлен во всех сегментах, кроме первого SYN.', '0x10'),
          psh: F('PSH', 1, 'Push: получатель должен сразу отдать данные приложению, не копя в буфере.', '0x08'),
          rst: F('RST', 1, 'Reset: аварийно сбросить соединение. Ответ закрытого порта на SYN.', '0x04'),
          syn: F('SYN', 1, 'Synchronize: начало соединения, содержит начальный номер последовательности.', '0x02'),
          fin: F('FIN', 1, 'Finish: «у меня больше нет данных», мягкое закрытие своей стороны.', '0x01')
        }, rows: [[['cwr', 1], ['ece', 1], ['urg', 1], ['ack', 1], ['psh', 1], ['rst', 1], ['syn', 1], ['fin', 1]]]
      }],
      notes: ['<b>Четверка:</b> TCP-соединение — это (IP клиента, порт клиента, IP сервера, порт сервера). Порт сервера обычно известный, порт клиента — случайный.', '<b>Невозможные комбинации флагов</b> используются сканерами и IDS: SYN+FIN (не бывает), NULL (нет флагов), Xmas (FIN+PSH+URG). Они «выдают» сканирование: см. конструктор флагов на странице <a href="tools.html#flags">«Инструменты»</a>.', '<b>Seq/Ack считают байты, а не сегменты.</b> Получив сегмент с seq=1001 и 74 байтами, ответ будет ack=1075.', '<b>Контрольная сумма 16-битная и слабая.</b> Не защищает от злоумышленника — для этого нужен TLS/IPsec.']
    },
    {
      id: 'udp', title: 'UDP', l: 4, color: '--l4', size: '8 байт', cols: 32,
      intro: `Самый короткий транспортный заголовок: ровно четыре поля по 16 бит. Всё остальное, что делает TCP, здесь — забота приложения.`,
      fields: {
        sport: F('Source Port', 16, 'Порт отправителя. Куда сервер пошлёт ответ. Для «односторонних» отправок может быть 0.', '40000'),
        dport: F('Destination Port', 16, 'Порт получателя (53 — DNS, 67/68 — DHCP, 123 — NTP, 443 — QUIC).', '53'),
        len: F('Length', 16, 'Длина датаграммы: заголовок + данные. Минимум 8.', '39'),
        csum: F('Checksum', 16, 'Сумма по псевдозаголовку, заголовку и данным. В IPv4 необязательна (0 = не считалась), в IPv6 обязательна.', '0x…')
      },
      rows: [[['sport', 16], ['dport', 16]], [['len', 16], ['csum', 16]]],
      notes: ['<b>Нет соединения и состояния.</b> Поэтому UDP легко подделывать (src IP) — основа DDoS-«отражения».', '<b>Размер датаграммы ограничен</b> размером IP-пакета (≈ 65 507 байт данных), а практически — MTU: большие сообщения приводят к фрагментации.']
    },
    {
      id: 'pseudo', title: 'Псевдозаголовок', l: 4, color: '--l4', size: '12 байт (не передаётся)', cols: 32,
      intro: `Этих байтов в пакете <b>нет</b>. Приёмник и отправитель мысленно «приставляют» их перед TCP/UDP-заголовком при расчёте контрольной суммы. Зачем: чтобы сегмент, доставленный не тому адресату из-за ошибки в IP, не прошёл проверку.`,
      fields: {
        src: F('Source IP', 32, 'Берётся из IP-заголовка.', '192.168.1.10'),
        dst: F('Destination IP', 32, 'Берётся из IP-заголовка.', '203.0.113.50'),
        zero: F('Zero', 8, 'Нулевой байт-выравнивание.', '0'),
        proto: F('Protocol', 8, '6 (TCP) или 17 (UDP).', '6'),
        len: F('TCP/UDP Length', 16, 'Длина TCP-/UDP-части в байтах (заголовок + данные).', '…')
      },
      rows: [[['src', 32]], [['dst', 32]], [['zero', 8], ['proto', 8], ['len', 16]]],
      notes: ['<b>Следствие для NAT:</b> меняя Source IP или порт, NAT обязан пересчитать TCP/UDP-сумму — иначе приёмник отбросит сегмент. Вы видели это на странице «Путь пакета».']
    },
    {
      id: 'icmp', title: 'ICMP', l: 3, color: '--icmp', size: '8 байт + данные', cols: 32,
      intro: `Служебный протокол IP: диагностика и ошибки. Упакован <b>прямо в IP</b> (Protocol = 1), без TCP/UDP и без портов. Формат первой половины фиксирован, вторая зависит от типа.`,
      fields: {
        type: F('Type', 8, 'Тип сообщения: 0 echo reply, 3 destination unreachable, 5 redirect, 8 echo request, 11 time exceeded.', '8'),
        code: F('Code', 8, 'Уточнение типа. Для Type 3: 0 — сеть недоступна, 1 — хост, 3 — порт, 4 — нужна фрагментация, 13 — запрещено администратором.', '0'),
        csum: F('Checksum', 16, 'Сумма ICMP-сообщения (без псевдозаголовка).', '0x…'),
        rest: F('Rest of Header', 32, 'Зависит от типа. Для echo — Identifier + Sequence (см. ниже). Для ошибок — обычно нули либо «следующий MTU».', 'id/seq'),
        data: F('Data', 0, 'Для echo — произвольные данные (ответ вернёт их). Для ошибок — IP-заголовок исходного пакета + первые 8 байт данных.', '…')
      },
      rows: [[['type', 8], ['code', 8], ['csum', 16]], [['rest', 32]], [['data', 32, '', 'var']]],
      subs: [{
        title: 'Rest of Header для echo (ping)', cols: 32, fields: {
          id: F('Identifier', 16, 'Идентификатор сеанса ping (часто PID). NAT использует его вместо порта.', '6699'),
          sq: F('Sequence', 16, 'Порядковый номер запроса; по нему видны потери.', '1')
        }, rows: [[['id', 16], ['sq', 16]]]
      }],
      table: {
        head: ['Type', 'Code', 'Название', 'Когда бывает'],
        rows: [['0', '0', 'Echo Reply', 'Ответ на ping.'], ['3', '0', 'Network Unreachable', 'У роутера нет маршрута в сеть.'], ['3', '1', 'Host Unreachable', 'Сеть есть, а хост не отвечает на ARP.'], ['3', '3', 'Port Unreachable', 'UDP-порт закрыт. Так UDP-сканеры понимают «закрыто».'], ['3', '4', 'Fragmentation Needed (DF set)', 'Пакет не пролез в MTU, а DF=1. Основа PMTUD.'], ['3', '13', 'Administratively Prohibited', 'Фильтр файрвола, который «честно» сообщает об отказе.'], ['5', '0–3', 'Redirect', '«Для этой сети есть лучший шлюз». Часто отключают из-за подмены маршрутов.'], ['8', '0', 'Echo Request', 'Сам ping.'], ['11', '0', 'Time Exceeded (TTL)', 'TTL дошёл до 0. Основа traceroute.'], ['11', '1', 'Fragment Reassembly Time Exceeded', 'Не дождался всех фрагментов.'], ['12', '—', 'Parameter Problem', 'Некорректное поле в IP-заголовке.']]
      },
      notes: ['<b>Нет L4, нет портов.</b> Фраза «пингануть порт» бессмысленна; для проверки порта нужен TCP/UDP-запрос (nc, nmap).', '<b>ICMP-ошибки цитируют исходный пакет</b> (IP-заголовок + 8 байт), поэтому отправитель находит нужный сокет. Сценарий «traceroute» на странице «Путь пакета» показывает это в байтах.', '<b>Не блокируйте ICMP целиком:</b> сломаются PMTUD и диагностика. Разрешайте нужные типы (3, 11, 0/8 по политике), режьте остальное.']
    },
    {
      id: 'dns', title: 'DNS', l: 7, color: '--l7', size: '12 байт заголовок + секции', cols: 32,
      intro: `DNS-сообщение одинаково для запроса и ответа: заголовок из шести 16-битных полей, затем секции Question, Answer, Authority, Additional. Обычно путешествует по UDP/53 (TCP — для больших ответов и зонных передач).`,
      fields: {
        id: F('Transaction ID', 16, 'Случайный идентификатор: ответ его повторяет. Вместе с UDP-портом — единственная «защита» от подмены ответа.', '0xb3c1'),
        flags: F('Flags', 16, 'QR (запрос/ответ), Opcode, AA, TC, RD, RA, Z, AD, CD, RCODE. Разобраны ниже.', '0x0100'),
        qd: F('QDCOUNT', 16, 'Сколько вопросов (практически всегда 1).', '1'),
        an: F('ANCOUNT', 16, 'Сколько записей в ответе.', '0'),
        ns: F('NSCOUNT', 16, 'Записей об авторитетных серверах.', '0'),
        ar: F('ARCOUNT', 16, 'Дополнительных записей (например, EDNS0).', '0'),
        qname: F('QNAME', 0, 'Имя в виде меток: перед каждой — байт длины. example.org → 07 example 03 org 00.', '07 example 03 org 00'),
        qtype: F('QTYPE', 16, 'Тип записи: 1 A, 28 AAAA, 15 MX, 16 TXT, 2 NS, 5 CNAME, 12 PTR, 255 ANY.', '1'),
        qclass: F('QCLASS', 16, 'Класс: 1 — IN (Интернет).', '1')
      },
      rows: [[['id', 16], ['flags', 16]], [['qd', 16], ['an', 16]], [['ns', 16], ['ar', 16]], [['qname', 32, '', 'var']], [['qtype', 16], ['qclass', 16]]],
      subs: [{
        title: 'Поле Flags — 16 бит', cols: 16, fields: {
          qr: F('QR', 1, '0 — запрос, 1 — ответ.', ''), op: F('Opcode', 4, '0 — стандартный запрос.', ''), aa: F('AA', 1, 'Authoritative Answer: ответил сервер, ответственный за зону.', ''), tc: F('TC', 1, 'Truncated: ответ не влез в UDP, повторите по TCP.', ''), rd: F('RD', 1, 'Recursion Desired: клиент просит выполнить рекурсивный разбор.', ''), ra: F('RA', 1, 'Recursion Available: сервер умеет рекурсию.', ''), z: F('Z', 1, 'Зарезервирован.', ''), ad: F('AD', 1, 'Authenticated Data: ответ проверен через DNSSEC.', ''), cd: F('CD', 1, 'Checking Disabled: не проверять DNSSEC.', ''), rc: F('RCODE', 4, 'Код ответа: 0 — ок, 2 — SERVFAIL, 3 — NXDOMAIN (нет такого имени), 5 — REFUSED.', '')
        }, rows: [[['qr', 1], ['op', 4], ['aa', 1], ['tc', 1], ['rd', 1], ['ra', 1], ['z', 1], ['ad', 1], ['cd', 1], ['rc', 4]]]
      }],
      notes: ['<b>Сжатие имён:</b> в ответах повторяющиеся имена заменяются указателем (два байта, начинающихся с 0b11): <code>c0 0c</code> — «возьми имя по смещению 12».', '<b>Для ИБ:</b> длинные случайные поддомены и сотни TXT-запросов — признак DNS-туннеля. Угадал ID и порт — подсунул фальшивый ответ (cache poisoning).']
    },
    {
      id: 'tls', title: 'TLS (запись)', l: 6, color: '--l6', size: '5 байт заголовок', cols: 40,
      intro: `Каждая порция данных TLS упаковывается в «запись» (record). Снаружи видны только тип, версия и длина — всё остальное зашифровано.`,
      fields: {
        type: F('Content Type', 8, '20 ChangeCipherSpec, 21 Alert, 22 Handshake, 23 Application Data. В TLS 1.3 наружу почти всегда 23, а настоящий тип спрятан внутри.', '23'),
        ver: F('Legacy Version', 16, 'Историческое: 0x0303 (TLS 1.2) даже в TLS 1.3 — для совместимости с промежуточным оборудованием.', '0x0303'),
        len: F('Length', 16, 'Длина зашифрованного содержимого (до 16 КБ + накладные).', '64'),
        payload: F('Encrypted payload', 0, 'Шифротекст + тег аутентификации AEAD (обычно 16 байт). Содержимое неотличимо от случайного.', '…')
      },
      rows: [[['type', 8], ['ver', 16], ['len', 16]], [['payload', 40, '', 'var']]],
      notes: ['<b>Что видит наблюдатель:</b> размеры и время записей, SNI (имя сайта) в открытом ClientHello, IP-адреса. ECH (Encrypted Client Hello) прячет и SNI.', '<b>Handshake</b> (тип 22) идёт открытым только в начале: ClientHello (поддерживаемые версии и шифры, SNI), ServerHello, сертификат (в TLS 1.3 уже шифруется).']
    }
  ];

  /* ---------- рендер схем ---------- */
  function diagram(spec, host) {
    const f = spec.fields, cols = spec.cols;
    let scale = '', step = cols <= 16 ? 4 : 8;
    if (cols === 32) scale = '<div class="hd-scale"><span>0</span><span>8</span><span>16</span><span>24</span><span>31</span></div>';
    else if (cols === 48) scale = '<div class="hd-scale"><span>0</span><span>16</span><span>32</span><span>47</span></div>';
    const rows = spec.rows.map(r => {
      const tot = r.reduce((a, c) => a + c[1], 0);
      return '<div class="hd-row">' + r.map(c => {
        const d = f[c[0]]; const w = c[1] / cols * 100;
        const label = d.n + (c[2] && c[2][0] === '(' ? ' ' + c[2] : '');
        return `<button type="button" class="hd-cell${c[3] === 'var' ? ' var' : ''}" data-k="${c[0]}" style="flex:0 0 ${w}%;max-width:${w}%;--c:var(${spec.color})" title="${label}">${label}<small>${d.bits ? d.bits + ' бит' : 'перем.'}</small></button>`;
      }).join('') + (tot < cols ? `<span style="flex:1"></span>` : '') + '</div>';
    }).join('');
    return `<div class="hd">${scale}<div class="hd-rows">${rows}</div></div>`;
  }
  function bindDiagram(root, fieldsMap, infoEl, color) {
    root.addEventListener('click', e => {
      const b = e.target.closest('.hd-cell'); if (!b) return;
      root.querySelectorAll('.hd-cell').forEach(x => x.classList.toggle('on', x.dataset.k === b.dataset.k));
      const d = fieldsMap[b.dataset.k];
      infoEl.classList.remove('empty');
      infoEl.innerHTML = `<div class="fn">${d.n}</div><div class="fv">${d.bits ? d.bits + ' бит (' + (d.bits / 8) + ' Б)' : 'переменная длина'}${d.ex ? ' · пример: ' + d.ex : ''}</div><div>${d.d}</div>`;
    });
  }

  const host = document.getElementById('protocols');
  host.innerHTML = SPECS.map(s => `
    <section class="block" id="${s.id}-sec">
      <h2 id="${s.id}" data-short="${s.title}">${s.title} <span class="lbadge" data-l="${s.l}" style="vertical-align:middle;margin-left:6px">L${s.l}</span></h2>
      <p class="hd-meta">Размер: <b>${s.size}</b></p>
      <p style="max-width:72ch">${s.intro}</p>
      <div data-spec="${s.id}">${diagram(s)}</div>
      <div class="fieldinfo empty hd-info" data-info="${s.id}">Нажмите на поле схемы — здесь появится объяснение.</div>
      ${(s.subs || []).map((sb, i) => `<h4>${sb.title}</h4><div data-sub="${s.id}:${i}">${diagram({ fields: sb.fields, rows: sb.rows, cols: sb.cols, color: s.color })}</div><div class="fieldinfo empty hd-info" data-subinfo="${s.id}:${i}">Нажмите на поле.</div>`).join('')}
      ${s.table ? `<h4>Основные типы</h4><div class="tbl-wrap"><table><thead><tr>${s.table.head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${s.table.rows.map(r => `<tr>${r.map((c, i) => `<td>${i < 2 ? '<code>' + c + '</code>' : c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : ''}
      ${s.id === 'tcp' ? '<div id="tcpseq"></div>' : ''}
      <div class="callout nuance"><b>Что важно знать</b><ul>${s.notes.map(n => `<li>${n}</li>`).join('')}</ul></div>
    </section>`).join('');
  SPECS.forEach(s => {
    bindDiagram(host.querySelector(`[data-spec="${s.id}"]`), s.fields, host.querySelector(`[data-info="${s.id}"]`));
    (s.subs || []).forEach((sb, i) => bindDiagram(host.querySelector(`[data-sub="${s.id}:${i}"]`), sb.fields, host.querySelector(`[data-subinfo="${s.id}:${i}"]`)));
  });

  /* ---------- HTTP (текстовый) ---------- */
  const HTTP = [
    ['GET / HTTP/1.1', 'Строка запроса: <b>метод</b> (GET — получить; POST — отправить; PUT, DELETE, HEAD…), <b>путь</b> и <b>версия</b>. Строка заканчивается CRLF (\\r\\n, байты 0d 0a).'],
    ['Host: example.org', 'Какой сайт нужен. На одном IP живёт много сайтов — выбор по Host (или по SNI в TLS). Единственный обязательный заголовок в HTTP/1.1.'],
    ['User-Agent: curl/8.5.0', 'Клиентская программа. Подделывается тривиально; для ИБ — слабый признак (ботов выдают нетипичные UA).'],
    ['Accept: */*', 'Какие типы содержимого готов принять клиент.'],
    ['Cookie: sid=9f3a…', 'Идентификатор сеанса. Если он идёт по HTTP без шифрования — его может прочитать любой в сети (session hijacking).'],
    ['', 'Пустая строка (CRLF CRLF) — граница заголовков и тела. Для POST дальше идёт тело.']
  ];
  const hb = document.getElementById('httpBody');
  if (hb) {
    hb.innerHTML = '<div class="hexwrap"><div class="hex" style="padding:10px">' + HTTP.map((l, i) => `<div class="ln"><button type="button" class="hd-cell" style="--c:var(--l7);flex:1;justify-content:flex-start;text-align:left;font:500 .9rem var(--f-mono);min-height:36px;padding:6px 10px;max-width:none" data-i="${i}">${l[0] || '⏎ (пустая строка)'}</button></div>`).join('') + '</div></div><div class="fieldinfo empty" id="httpInfo">Нажмите на строку запроса.</div>';
    hb.addEventListener('click', e => { const b = e.target.closest('[data-i]'); if (!b) return; hb.querySelectorAll('.hd-cell').forEach(x => x.classList.toggle('on', x === b)); const i = hb.querySelector('#httpInfo'); i.classList.remove('empty'); i.innerHTML = `<div class="fn">${HTTP[+b.dataset.i][0] || 'Пустая строка'}</div><div>${HTTP[+b.dataset.i][1]}</div>`; });
  }

  /* ---------- TCP: диаграммы обмена ---------- */
  const SEQS = [
    {
      id: 'hs', title: 'Установка (3-way handshake)', msgs: [
        { d: 'l2r', l: 'SYN', s: 'seq=1000', cs: 'SYN_SENT', ss: 'LISTEN', i: 'Клиент говорит: «хочу соединиться, мои байты будут нумероваться начиная с 1000» (ISN, выбирается случайно). SYN <b>«съедает» один номер</b>, поэтому следующий байт клиента будет 1001. Данных нет.' },
        { d: 'r2l', l: 'SYN, ACK', s: 'seq=5000 ack=1001', cs: 'SYN_SENT', ss: 'SYN_RECEIVED', i: 'Сервер отвечает двумя вещами сразу: подтверждает SYN клиента (<code>ack=1001</code> — «жду байт 1001») и объявляет свой начальный номер 5000. Пока клиент не ответит ACK, сервер держит «полуоткрытое» соединение в очереди — переполнение этой очереди и есть <b>SYN flood</b>.' },
        { d: 'l2r', l: 'ACK', s: 'seq=1001 ack=5001', cs: 'ESTABLISHED', ss: 'ESTABLISHED', i: 'Клиент подтверждает SYN сервера (<code>ack=5001</code>). Теперь обе стороны знают номера друг друга: соединение установлено. Именно на этом шаге у обычного клиента и появляется «возможность послать данные».' }
      ]
    },
    {
      id: 'data', title: 'Передача данных', msgs: [
        { d: 'l2r', l: 'PSH, ACK', s: 'seq=1001 ack=5001 len=74', cs: 'ESTABLISHED', ss: 'ESTABLISHED', i: 'Клиент отправляет HTTP-запрос — 74 байта. Нумеруются они 1001…1074. PSH просит получателя сразу отдать данные приложению.' },
        { d: 'r2l', l: 'ACK', s: 'seq=5001 ack=1075', cs: 'ESTABLISHED', ss: 'ESTABLISHED', i: 'Сервер подтверждает: «получил всё до 1074 включительно, жду 1075». Подтверждение — не «получил этот пакет», а «получил всё подряд до такого-то байта» (кумулятивное).' },
        { d: 'r2l', l: 'PSH, ACK', s: 'seq=5001 ack=1075 len=1460', cs: 'ESTABLISHED', ss: 'ESTABLISHED', i: 'Сервер отправляет начало ответа. 1460 — типичный MSS при MTU 1500. Большой ответ будет разбит на много таких сегментов.' },
        { d: 'l2r', l: 'ACK', s: 'seq=1075 ack=6461', cs: 'ESTABLISHED', ss: 'ESTABLISHED', i: 'Клиент подтверждает 1460 байт: 5001 + 1460 = 6461. Если бы сегмент потерялся, ACK остался бы прежним (5001) — после трёх таких «дубликатов» сервер сделал бы fast retransmit.' }
      ]
    },
    {
      id: 'fin', title: 'Закрытие (4 шага)', msgs: [
        { d: 'l2r', l: 'FIN, ACK', s: 'seq=1075 ack=6461', cs: 'FIN_WAIT_1', ss: 'ESTABLISHED', i: 'Клиент: «мне больше нечего передавать». FIN тоже занимает один номер. Это закрывает только <i>его</i> направление — сервер ещё может слать данные (half-close).' },
        { d: 'r2l', l: 'ACK', s: 'seq=6461 ack=1076', cs: 'FIN_WAIT_2', ss: 'CLOSE_WAIT', i: 'Сервер подтвердил FIN клиента. Сервер в состоянии CLOSE_WAIT: он должен закончить свои дела и закрыть свою сторону (если приложение забывает — висят «зомби»-сокеты CLOSE_WAIT).' },
        { d: 'r2l', l: 'FIN, ACK', s: 'seq=6461 ack=1076', cs: 'FIN_WAIT_2', ss: 'LAST_ACK', i: 'Сервер тоже закончил и посылает свой FIN.' },
        { d: 'l2r', l: 'ACK', s: 'seq=1076 ack=6462', cs: 'TIME_WAIT', ss: 'CLOSED', i: 'Клиент подтверждает. Сервер закрыт сразу, а клиент остаётся в <b>TIME_WAIT</b> примерно 60 с (2×MSL): вдруг последний ACK потерялся и сервер повторит FIN, плюс чтобы запоздавшие сегменты старого соединения не попали в новое. На загруженных клиентах тысячи TIME_WAIT — норма.' }
      ]
    },
    {
      id: 'rst', title: 'Закрытый порт и RST', msgs: [
        { d: 'l2r', l: 'SYN', s: 'seq=1000 → порт 8081', cs: 'SYN_SENT', ss: '(порт не слушается)', i: 'Клиент пытается подключиться к порту, на котором никто не слушает.' },
        { d: 'r2l', l: 'RST, ACK', s: 'seq=0 ack=1001', cs: 'CLOSED', ss: '—', i: 'ОС сервера отвечает RST: «такого соединения нет». Клиент сразу получает «Connection refused». Если вместо RST — тишина, значит, где-то стоит файрвол, молча отбрасывающий пакеты (порт <b>filtered</b>), и клиент будет ждать таймаут.' }
      ]
    },
    {
      id: 'scan', title: 'SYN-сканирование (nmap -sS)', msgs: [
        { d: 'l2r', l: 'SYN', s: '→ порт 443', cs: 'сканер', ss: 'LISTEN', i: 'Сканер посылает SYN на порт — как обычный клиент.' },
        { d: 'r2l', l: 'SYN, ACK', s: 'порт открыт', cs: 'сканер', ss: 'SYN_RECEIVED', i: 'Открытый порт отвечает SYN-ACK. Для сканера этого достаточно, чтобы пометить порт как <b>open</b>.' },
        { d: 'l2r', l: 'RST', s: 'вместо ACK', cs: 'сканер', ss: 'LISTEN', i: 'Сканер не завершает рукопожатие, а рвёт его RST — поэтому приложение на сервере может даже не узнать о попытке («полуоткрытое» сканирование, half-open). Для закрытых портов приходит RST (closed), а если ответа нет вовсе — filtered. <b>В журналах:</b> множество SYN на разные порты с одного IP и «оборванные» рукопожатия.' }
      ]
    }
  ];
  const sq = document.getElementById('tcpseq');
  if (sq) {
    sq.innerHTML = `<h4>Как TCP общается во времени</h4><p class="muted" style="max-width:70ch">Нажимайте на стрелки — слева и справа меняются состояния сторон, ниже — объяснение, откуда взялись числа.</p>
      <div class="tabs" role="tablist" id="sqTabs">${SEQS.map((s, i) => `<button role="tab" data-i="${i}" aria-selected="${i === 0}">${s.title}</button>`).join('')}</div>
      <div class="seq"><div class="seq-head"><span>Клиент</span><span>Сервер</span></div><div class="seq-msgs" id="sqMsgs"></div>
      <div class="seq-state" style="margin-top:10px"><span>Клиент: <b id="stC">—</b></span><span>Сервер: <b id="stS">—</b></span></div></div>
      <div class="fieldinfo empty" id="sqInfo" style="margin-top:10px">Нажмите на стрелку.</div>`;
    let cur = 0;
    const draw = () => {
      document.getElementById('sqMsgs').innerHTML = SEQS[cur].msgs.map((m, i) => `<div class="seq-msg ${m.d}" data-m="${i}" tabindex="0" role="button"><div class="arrow"><span>${m.l}</span></div><div class="sub">${m.s}</div></div>`).join('');
      document.getElementById('stC').textContent = '—'; document.getElementById('stS').textContent = '—';
      const i = document.getElementById('sqInfo'); i.className = 'fieldinfo empty'; i.textContent = 'Нажмите на стрелку.';
    };
    const pick = i => {
      const m = SEQS[cur].msgs[i];
      document.querySelectorAll('#sqMsgs .seq-msg').forEach((x, k) => x.classList.toggle('on', k === i));
      document.getElementById('stC').textContent = m.cs; document.getElementById('stS').textContent = m.ss;
      const inf = document.getElementById('sqInfo'); inf.classList.remove('empty');
      inf.innerHTML = `<div class="fn">${i + 1}. ${m.l}</div><div class="fv">${m.s}</div><div>${m.i}</div>`;
    };
    sq.addEventListener('click', e => {
      const t = e.target.closest('#sqTabs button'); if (t) { cur = +t.dataset.i; document.querySelectorAll('#sqTabs button').forEach(b => b.setAttribute('aria-selected', b === t)); draw(); return; }
      const m = e.target.closest('.seq-msg'); if (m) pick(+m.dataset.m);
    });
    sq.addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.classList.contains('seq-msg')) { e.preventDefault(); pick(+e.target.dataset.m); } });
    draw();
  }
})();
