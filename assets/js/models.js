/* Интерактивное соответствие OSI ↔ TCP/IP */
(function () {
  'use strict';
  const OSI = [
    [7, 'Прикладной', 'Application', 'HTTP, DNS, SSH'],
    [6, 'Представления', 'Presentation', 'кодировки, TLS?'],
    [5, 'Сеансовый', 'Session', 'сеансы, RPC'],
    [4, 'Транспортный', 'Transport', 'TCP, UDP'],
    [3, 'Сетевой', 'Network', 'IP, ICMP'],
    [2, 'Канальный', 'Data Link', 'Ethernet, Wi-Fi'],
    [1, 'Физический', 'Physical', 'кабель, радио']
  ];
  const TCPIP = [
    ['Прикладной', 'Application', [7, 6, 5], 1, 4],
    ['Транспортный', 'Transport', [4], 4, 5],
    ['Интернет', 'Internet', [3], 5, 6],
    ['Канальный (доступ к сети)', 'Link', [2, 1], 6, 8]
  ];
  window.renderModels = function (el, opt) {
    opt = opt || {};
    let h = '';
    OSI.forEach((o, i) => { h += `<button type="button" class="mbox" data-l="${o[0]}" style="grid-column:1;grid-row:${i + 1}"><b>${o[0]}</b>${o[1]}<small>${o[3]}</small></button>`; });
    TCPIP.forEach((t, i) => { h += `<span class="mbrace" data-t="${i}" style="grid-column:2;grid-row:${t[3]}/${t[4]}"></span>`; });
    TCPIP.forEach((t, i) => { h += `<button type="button" class="mbox" data-t="${i}" data-l="${t[2][0]}" style="grid-column:3;grid-row:${t[3]}/${t[4]}"><span>${t[0]}<br><small style="margin:0;text-align:left">${t[1]}</small></span></button>`; });
    el.classList.add('models');
    el.innerHTML = h;
    const boxes = [...el.querySelectorAll('.mbox')], braces = [...el.querySelectorAll('.mbrace')];
    function pick(group, tIdx) {
      boxes.forEach(b => {
        const isT = b.dataset.t !== undefined;
        const on = isT ? +b.dataset.t === tIdx : group.includes(+b.dataset.l);
        b.classList.toggle('on', on); b.classList.toggle('dim', !on);
      });
      braces.forEach(b => b.classList.toggle('on', +b.dataset.t === tIdx));
    }
    function clear() { boxes.forEach(b => b.classList.remove('on', 'dim')); braces.forEach(b => b.classList.remove('on')); }
    el.addEventListener('click', e => {
      const b = e.target.closest('.mbox'); if (!b) return;
      if (b.dataset.t !== undefined) { const t = TCPIP[+b.dataset.t]; pick(t[2], +b.dataset.t); opt.onPick && opt.onPick(t[2][0], true); }
      else { const l = +b.dataset.l, ti = TCPIP.findIndex(t => t[2].includes(l)); pick([l], ti); opt.onPick && opt.onPick(l, false); }
    });
    el.pick = l => { const ti = TCPIP.findIndex(t => t[2].includes(l)); pick([l], ti); };
    el.clear = clear;
  };
})();
