(() => {
  'use strict';
  const C = window.CDN;
  const SIZES = [10, 25, 50, 100];

  // 日志列：时间 / 域名 / 协议 / 方法 / URL / 状态码 / 访问者 IP / User-Agent / 缓存状态 / 响应字节
  const protoLabel = (l) => {
    const sch = (l.scheme || '').toUpperCase();
    const p = l.protocol || '';
    if (sch && p) return sch + ' · ' + p;
    return sch || p || '-';
  };
  const statusClass = (code) => code >= 500 ? 'tag red' : code >= 400 ? 'tag amber' : 'tag green';

  const logRows = (logs) => logs.length ? '<div class="table-scroll"><table><thead><tr>' +
      '<th>时间</th><th>域名</th><th>协议</th><th>方法</th><th>URL</th><th>状态码</th>' +
      '<th>访问者 IP</th><th>User-Agent</th><th>缓存状态</th><th>响应字节</th></tr></thead><tbody>' +
    logs.map(l => {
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
    }).join('') + '</tbody></table></div>' : '<div class="empty">暂无访问日志（需在站点设置中开启访问日志）</div>';

  // 读取分页状态：搜索关键字变化时回到第 1 页。
  const state = () => {
    C.logPage = Math.max(1, Number(C.logPage) || 1);
    C.logSize = SIZES.includes(Number(C.logSize)) ? Number(C.logSize) : 25;
    return { page: C.logPage, size: C.logSize, search: C.logSearch || '' };
  };

  // 只重绘日志表格与分页条，避免翻页时重建整页（搜索框会失焦）。
  const renderTable = (box, data) => {
    const logs = data.logs || [];
    const holder = document.getElementById('lg-table');
    if (!holder) return;
    holder.innerHTML = logRows(logs) +
      (data.total > 0 ? C.pager({ page: data.page, pages: data.pages, size: data.size, total: data.total }, SIZES) : '');
    const pager = holder.querySelector('.pager');
    // 翻页后回到表格顶部，避免停在上一页的底部位置。
    const scrollTop = () => holder.scrollIntoView({ behavior: 'smooth', block: 'start' });
    C.bindPager(pager,
      (p) => { C.logPage = p; load().then(scrollTop); },
      (s) => { C.logSize = s; C.logPage = 1; load().then(scrollTop); });
  };

  let currentBox = null;
  const load = async () => {
    const box = currentBox || document.getElementById('logs-content');
    const holder = document.getElementById('lg-table');
    if (!holder) return;
    const st = state();
    const qs = [];
    if (st.search) qs.push('search=' + encodeURIComponent(st.search));
    qs.push('page=' + st.page, 'size=' + st.size);
    if (C.logDomain) qs.push('domain=' + encodeURIComponent(C.logDomain));
    try {
      const data = await C.api('/logs?' + qs.join('&'));
      // 页码越界时后端会回填，这里同步本地状态，避免上一页按钮状态错乱。
      C.logPage = Number(data.page) || 1;
      C.logSize = Number(data.size) || st.size;
      renderTable(box, data);
    } catch (e) {
      holder.innerHTML = C.errorBlock(e);
    }
  };

  C.pages.logs = async () => {
    const box = document.getElementById('logs-content');
    currentBox = box;
    const isAdmin = C.currentUser && C.currentUser.role === 'admin';
    const st = state();
    let data = { logs: [], total: 0, page: st.page, size: st.size, pages: 1 }, retention = null;
    // 站点筛选：管理员可选所有站点（含「全部站点」），普通用户只列自己的站点。
    try { await C.loadDomains(); } catch (_) { /* 域名列表加载失败时保留「全部站点」筛选 */ }
    try {
      const qs = [];
      if (st.search) qs.push('search=' + encodeURIComponent(st.search));
      qs.push('page=' + st.page, 'size=' + st.size);
      data = await C.api('/logs?' + qs.join('&'));
      C.logPage = Number(data.page) || 1;
      C.logSize = Number(data.size) || st.size;
      if (isAdmin) retention = await C.api('/admin/log-retention');
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }

    let html = C.head('访问日志', '时间、域名、协议、方法、URL、状态码、访问者 IP、UA、缓存状态与响应字节' +
      (isAdmin ? '（管理员可见所有站点）' : ''), '<button class="btn" id="lg-refresh">刷新</button>');
    const domainOpts = [['', '全部站点']].concat((C.domains || []).map(d => [d.name, d.name]));
    html += '<div class="panel"><form id="lg-search" class="form-row">' +
      '<div class="field"><label>站点</label>' + C.optSel('lg-domain', domainOpts, C.logDomain || '') + '</div>' +
      '<div class="field"><label>搜索关键字</label><input id="lg-q" placeholder="域名、IP、URL、状态码、协议、缓存状态、UA" value="' + C.esc(C.logSearch) + '"></div>' +
      '<div class="field"><label>每页条数</label>' +
        '<select id="lg-size">' + SIZES.map(s => '<option value="' + s + '"' + (s === st.size ? ' selected' : '') + '>' + s + ' 条</option>').join('') + '</select></div>' +
      '<button class="btn primary" type="submit">搜索</button><button class="btn" type="button" id="lg-clear">清空</button></form></div>';
    if (isAdmin && retention) {
      const opts = (retention.options || [1, 3, 7, 14, 30, 60, 90]).map(d => [d, d + ' 天']);
      html += '<div class="panel"><div class="panel-title">日志保留策略</div><div class="form-row">' +
        '<div class="field"><label>保留天数</label>' + C.optSel('lg-days', opts, retention.days) + '</div>' +
        '<button class="btn primary" type="button" id="lg-save-days">保存策略</button>' +
        '<button class="btn danger" type="button" id="lg-cleanup">立即删除过期日志</button></div></div>';
    }
    html += '<div class="panel" id="lg-table"></div>';
    box.innerHTML = html;
    renderTable(box, data);

    document.getElementById('lg-refresh').onclick = () => C.renderPage('logs');
    document.getElementById('lg-search').addEventListener('submit', (e) => {
      e.preventDefault();
      C.logSearch = document.getElementById('lg-q').value.trim();
      C.logPage = 1;
      load();
    });
    document.getElementById('lg-size').onchange = (e) => {
      C.logSize = parseInt(e.target.value, 10) || 25;
      C.logPage = 1;
      load();
    };
    const domainSel = document.getElementById('lg-domain');
    if (domainSel) domainSel.addEventListener('change', () => {
      C.logDomain = domainSel.value;
      C.logPage = 1;
      load();
    });
    document.getElementById('lg-clear').onclick = () => {
      C.logSearch = ''; C.logDomain = ''; C.logPage = 1; C.renderPage('logs');
    };
    if (isAdmin && retention) {
      document.getElementById('lg-save-days').onclick = async () => {
        try { await C.api('/admin/log-retention', { method: 'PUT', body: { days: parseInt(document.getElementById('lg-days').value, 10) } });
          C.toast('保留策略已保存'); } catch (err) { C.toast(err.message, true); }
      };
      document.getElementById('lg-cleanup').onclick = async () => {
        if (!confirm('确定删除超出保留天数的访问日志？')) return;
        try { await C.api('/admin/logs/cleanup', { method: 'POST' }); C.toast('过期日志已清理'); C.logPage = 1; C.renderPage('logs'); }
        catch (err) { C.toast(err.message, true); }
      };
    }
  };
})();
