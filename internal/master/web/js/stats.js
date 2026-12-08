(() => {
  'use strict';
  const C = window.CDN;

  const localInput = (d) => {
    const p = n => String(n).padStart(2, '0');
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  };

  C.pages.stats = async (fromISO, toISO) => {
    const box = document.getElementById('stats-content');
    const now = new Date();
    const from = fromISO ? new Date(fromISO) : new Date(now.getTime() - 3600 * 1000);
    const to = toISO ? new Date(toISO) : now;
    let data;
    try {
      data = await C.api('/stats?from=' + encodeURIComponent(from.toISOString()) + '&to=' + encodeURIComponent(to.toISOString()));
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    const s = data.stats || {};
    let html = C.head('统计报表', '按心跳间隔写入 MySQL，可自定义查询范围');
    html += '<div class="panel"><form id="st-form" class="form-row">' +
      '<div class="field"><label>开始时间</label><input id="st-from" type="datetime-local" value="' + localInput(from) + '"></div>' +
      '<div class="field"><label>结束时间</label><input id="st-to" type="datetime-local" value="' + localInput(to) + '"></div>' +
      '<button class="btn primary" type="submit">查询</button></form></div>';
    html += '<div class="cards">' +
      C.card('请求数', C.fmtNum(s.requests)) +
      C.card('缓存命中', C.fmtNum(s.hits), '命中率 ' + ((Number(data.hit_rate) || 0) * 100).toFixed(1) + '%') +
      C.card('回源次数', C.fmtNum(s.misses)) + C.card('重校验', C.fmtNum(s.revalidated)) +
      C.card('发送流量', C.fmtBytes(s.bytes_sent)) + C.card('回源流量', C.fmtBytes(s.origin_bytes)) +
      C.card('错误数', C.fmtNum(s.errors)) + '</div>';
    html += '<div class="panel"><div class="panel-title">原始指标</div><table><thead><tr><th>字段</th><th>数值</th></tr></thead><tbody>' +
      Object.keys(s).map(k => '<tr><td class="mono">' + C.esc(k) + '</td><td>' + C.fmtNum(s[k]) + '</td></tr>').join('') + '</tbody></table></div>';
    box.innerHTML = html;
    document.getElementById('st-form').addEventListener('submit', (e) => {
      e.preventDefault();
      C.pages.stats(new Date(document.getElementById('st-from').value).toISOString(),
        new Date(document.getElementById('st-to').value).toISOString());
    });
  };
})();
