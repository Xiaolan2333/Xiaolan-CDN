(() => {
  'use strict';
  const C = window.CDN;

  C.pages['cache-ops'] = async () => {
    const box = document.getElementById('cache-ops-content');
    try { await C.loadDomains(); } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    let purgeTasks = [], preTasks = [];
    try { purgeTasks = (await C.api('/purge')).tasks || []; } catch (e) { }
    try { preTasks = (await C.api('/prefetch')).tasks || []; } catch (e) { }
    const opts = C.domains.map(d => '<option value="' + C.esc(d.name) + '">' + C.esc(d.name) + '</option>').join('');
    let html = C.head('刷新与预热', '刷新清除已缓存内容；预热提前把路径缓存到所有在线节点', '<button class="btn" id="co-refresh">刷新</button>');
    html += '<div class="panel"><div class="panel-title">缓存刷新</div><form id="co-purge" class="form-row">' +
      '<div class="field"><label>域名</label><input id="cp-domain" list="co-domains" placeholder="static.example.com" required></div>' +
      '<datalist id="co-domains">' + opts + '</datalist>' +
      '<div class="field"><label>路径</label><input id="cp-path" placeholder="/index.html"></div>' +
      '<div class="field"><label>清空整个域名</label>' + C.optSel('cp-all', [['0', '否'], ['1', '是']], '0') + '</div>' +
      '<button class="btn primary" type="submit">提交刷新</button></form>' +
      (purgeTasks.length ? '<table style="margin-top:14px"><thead><tr><th>ID</th><th>域名</th><th>路径</th><th>状态</th><th>重试</th><th>错误</th></tr></thead><tbody>' +
        purgeTasks.slice(0, 10).map(t => '<tr><td>' + t.id + '</td><td>' + C.esc(t.domain) + '</td><td class="mono">' + C.esc(t.path || '(全部)') +
          '</td><td>' + C.statusTag(t.status) + '</td><td>' + t.attempts + '</td><td>' + C.esc(t.error || '-') + '</td></tr>').join('') + '</tbody></table>' :
        '<div class="empty">暂无刷新任务</div>') + '</div>';
    html += '<div class="panel"><div class="panel-title">缓存预热</div><form id="co-prefetch" class="form-row">' +
      '<div class="field"><label>域名</label><select id="cw-domain">' + opts + '</select></div>' +
      '<div class="field"><label>路径（每行一个）</label><textarea id="cw-paths" rows="3">/index.html</textarea></div>' +
      '<button class="btn primary" type="submit">提交预热</button></form>' +
      (preTasks.length ? '<table style="margin-top:14px"><thead><tr><th>ID</th><th>域名</th><th>路径</th><th>状态</th><th>重试</th><th>错误</th></tr></thead><tbody>' +
        preTasks.slice(0, 10).map(t => '<tr><td>' + t.id + '</td><td>' + C.esc(t.domain) + '</td><td class="mono">' + C.esc(t.path) +
          '</td><td>' + C.statusTag(t.status) + '</td><td>' + t.attempts + '</td><td>' + C.esc(t.error || '-') + '</td></tr>').join('') + '</tbody></table>' :
        '<div class="empty">暂无预热任务</div>') + '</div>';
    box.innerHTML = html;
    document.getElementById('co-refresh').onclick = () => C.renderPage('cache-ops');
    document.getElementById('co-purge').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await C.api('/purge', { method: 'POST', body: { domain: document.getElementById('cp-domain').value.trim(),
          path: document.getElementById('cp-path').value.trim(), all: document.getElementById('cp-all').value === '1' } });
        C.toast('刷新任务已提交'); await C.renderPage('cache-ops');
      } catch (err) { C.toast(err.message, true); }
    });
    document.getElementById('co-prefetch').addEventListener('submit', async (e) => {
      e.preventDefault();
      const paths = document.getElementById('cw-paths').value.split('\n').map(s => s.trim()).filter(Boolean);
      if (!paths.length) { C.toast('请填写至少一个路径', true); return; }
      try {
        await C.api('/prefetch', { method: 'POST', body: { domain: document.getElementById('cw-domain').value, paths } });
        C.toast('预热任务已提交'); await C.renderPage('cache-ops');
      } catch (err) { C.toast(err.message, true); }
    });
  };
})();
