(() => {
  'use strict';
  const C = window.CDN;

  const protoLabel = (l) => {
    const sch = (l.scheme || '').toUpperCase();
    const p = l.protocol || '';
    if (sch && p) return sch + ' · ' + p;
    return sch || p || '-';
  };
  const statusClass = (code) => code >= 500 ? 'tag red' : code >= 400 ? 'tag amber' : 'tag green';

  // 最近访问日志：与「访问日志」页保持同样的字段与顺序，
  // 概览页只取最近 8 条，表格过宽时横向滚动。
  const logPanel = (logs) => '<div class="panel"><div class="panel-title">最近访问日志</div>' +
    (logs.length ? '<div class="table-scroll"><table><thead><tr>' +
        '<th>时间</th><th>域名</th><th>协议</th><th>方法</th><th>URL</th><th>状态码</th>' +
        '<th>访问者 IP</th><th>User-Agent</th><th>缓存状态</th><th>响应字节</th></tr></thead><tbody>' +
      logs.slice(0, 8).map(l => {
        const fullURL = l.url || l.path || '-';
        return '<tr><td class="nowrap">' + C.esc(C.fmtTime(l.ts)) + '</td>' +
          '<td class="nowrap">' + C.esc(l.domain || '-') + '</td>' +
          '<td class="nowrap mono">' + C.esc(protoLabel(l)) + '</td>' +
          '<td class="mono">' + C.esc(l.method || '-') + '</td>' +
          '<td class="mono url-cell" title="' + C.esc(fullURL) + '"><a href="' + C.esc(fullURL) + '" target="_blank" rel="noopener noreferrer">' + C.esc(fullURL) + '</a></td>' +
          '<td><span class="' + statusClass(l.status) + '">' + C.esc(l.status) + '</span></td>' +
          '<td class="mono nowrap">' + C.esc(l.ip || '-') + '</td>' +
          '<td class="mono ua-cell" title="' + C.esc(l.ua || '') + '">' + C.esc(l.ua || '-') + '</td>' +
          '<td class="mono">' + C.esc(l.cache || '-') + '</td>' +
          '<td class="num">' + C.fmtNum(l.bytes) + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="empty">暂无访问日志</div>') + '</div>';

  C.pages.overview = async () => {
    const box = document.getElementById('overview-content');
    const isAdmin = C.currentUser && C.currentUser.role === 'admin';
    const results = await Promise.allSettled([
      C.api('/stats'),
      // 节点列表仅管理员可读；普通用户直接给空列表，避免无意义的 403。
      isAdmin ? C.api('/nodes') : Promise.resolve({ nodes: [] }),
      C.api('/domains'),
      C.api('/logs'),
    ]);
    if (results[0].status === 'rejected') { box.innerHTML = C.errorBlock(results[0].reason); return; }
    const stats = results[0].value.stats || {};
    const nodes = results[1].status === 'fulfilled' ? (results[1].value.nodes || []) : [];
    const dm = results[2].status === 'fulfilled' ? (results[2].value.domains || []) : [];
    const logData = results[3].status === 'fulfilled' ? (results[3].value || {}) : {};
    const logs = logData.logs || [];
    const logTotal = Number(logData.total) || logs.length;
    const rate = ((Number(stats.hits) || 0) / Math.max(1, Number(stats.requests) || 0) * 100).toFixed(1);

    let html = C.head('概览', '最近 1 小时数据，每 15 秒自动刷新', '<button class="btn" id="ov-refresh">刷新</button>');
    html += '<div class="cards">' +
      C.card('请求数', C.fmtNum(stats.requests), '命中 + 未命中') +
      C.card('缓存命中率', rate + '%', C.fmtNum(stats.hits) + ' 次命中') +
      C.card('发送流量', C.fmtBytes(stats.bytes_sent), '向客户端') +
      C.card('回源流量', C.fmtBytes(stats.origin_bytes), '从源站获取') +
      C.card('加速域名', C.fmtNum(dm.length), dm.filter(d => d.enabled).length + ' 个启用中') +
      (isAdmin ? C.card('在线节点', nodes.filter(n => n.status === 'online').length + ' / ' + nodes.length, '心跳正常 / 总数')
        : C.card('访问日志', C.fmtNum(logTotal), '日志总条数')) + '</div>';

    if (isAdmin) {
      html += '<div class="panel"><div class="panel-title">节点状态</div>' +
        (nodes.length ? '<table><thead><tr><th>显示名称</th><th>类型</th><th>区域</th><th>数据面</th><th>状态</th><th>最后心跳</th></tr></thead><tbody>' +
          nodes.slice(0, 10).map(n => '<tr><td>' + C.esc(n.display_name || n.name || '-') + '</td><td>' +
            (n.is_l2 ? '<span class="tag blue">L2</span>' : '<span class="tag gray">边缘</span>') +
            '</td><td>' + C.esc(n.region || '-') + '</td><td class="mono">' + C.esc(n.address || '-') +
            '</td><td>' + C.statusTag(n.status) + '</td><td class="nowrap">' + C.esc(C.fmtTime(n.last_heartbeat)) + '</td></tr>').join('') +
          '</tbody></table>' : '<div class="empty">暂无节点</div>') + '</div>';
      // 站点概览：所有站点按域名聚合的最近 1 小时指标。
      const sites = results[0].value.sites || [];
      html += '<div class="panel"><div class="panel-title">站点概览（所有站点 · 最近 1 小时）</div>' +
        (sites.length ? '<table><thead><tr><th>域名</th><th>请求数</th><th>命中率</th><th>发送流量</th></tr></thead><tbody>' +
          sites.map(st => { const r = Number(st.requests) || 0, h = Number(st.hits) || 0;
            const siteRate = r > 0 ? (h / r * 100).toFixed(1) + '%' : '-';
            return '<tr><td class="mono">' + C.esc(st.domain) + '</td><td>' + C.fmtNum(r) + '</td><td>' + siteRate + '</td><td>' + C.fmtBytes(st.bytes_sent) + '</td></tr>'; }).join('') +
          '</tbody></table>' : '<div class="empty">最近 1 小时暂无站点流量</div>') + '</div>';
    }
    html += logPanel(logs);

    box.innerHTML = html;
    document.getElementById('ov-refresh').onclick = () => C.renderPage('overview');
  };
})();
