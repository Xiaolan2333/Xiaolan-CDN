(() => {
  'use strict';
  const C = window.CDN;

  const detailTabs = [
    ['basic', '基础信息'], ['cache', '缓存策略'], ['https', 'HTTPS/压缩'], ['origin', '回源配置'],
    ['security', '安全与日志'], ['rules', '规则引擎'], ['waf', '安全防护'],
    ['origin-routes', '分路径回源'], ['redirects', '重定向'], ['traffic', '流量统计'],
  ];

  // ---- 可视化 HTTP 头编辑器 ----
  const headerRowHtml = (k, v) => '<div class="header-row"><input class="hk" placeholder="头名称" value="' + C.esc(k) +
    '"><input class="hv" placeholder="值" value="' + C.esc(v) +
    '"><button class="btn sm danger" type="button" data-del-header>删除</button></div>';
  const headerListHtml = (map) => {
    const entries = Object.entries(map || {});
    return entries.length ? entries.map(([k, v]) => headerRowHtml(k, v)).join('') : headerRowHtml('', '');
  };
  function bindHeaderEditor(containerId, addBtnId) {
    const box = document.getElementById(containerId);
    document.getElementById(addBtnId).onclick = () => box.insertAdjacentHTML('beforeend', headerRowHtml('', ''));
    box.querySelectorAll('[data-del-header]').forEach(b => {
      b.onclick = () => {
        const rows = box.querySelectorAll('.header-row');
        if (rows.length <= 1) { rows[0].querySelector('.hk').value = ''; rows[0].querySelector('.hv').value = ''; }
        else b.closest('.header-row').remove();
      };
    });
  }
  function collectHeaders(containerId) {
    const out = {};
    document.querySelectorAll('#' + containerId + ' .header-row').forEach(row => {
      const k = row.querySelector('.hk').value.trim();
      const v = row.querySelector('.hv').value.trim();
      if (k) out[k] = v;
    });
    return out;
  }

  // ---- 域名列表 ----
  C.pages.domains = async () => {
    const box = document.getElementById('domains-content');
    try { await C.loadDomains(); } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    let html = C.head('站点管理', '站点基础信息与所有加速设置均可在「设置」弹窗中修改',
      '<button class="btn primary" id="btn-add-domain">新增域名</button>');
    html += '<div class="panel"><div class="panel-title">域名列表</div>' +
      (C.domains.length ? '<table><thead><tr><th>ID</th><th>域名</th><th>CNAME</th><th>归属用户</th><th>源站</th><th>TTL</th><th>状态</th><th>更新时间</th><th>操作</th></tr></thead><tbody>' +
        C.domains.map(x => '<tr><td>' + x.id + '</td><td>' + C.esc(x.name) + '</td><td class="mono">' + C.esc(C.globalCname) +
          '</td><td>' + C.esc(x.owner_id || 0) + '</td><td class="mono">' + C.esc(x.origin) + '</td><td>' + C.fmtNum(x.default_ttl) +
          '</td><td>' + (x.enabled ? '<span class="tag green">启用</span>' : '<span class="tag gray">停用</span>') +
          '</td><td class="nowrap">' + C.esc(C.fmtTime(x.updated_at)) + '</td><td class="actions">' +
          '<button class="btn sm primary" data-detail="' + x.id + '">设置</button>' +
          '<button class="btn sm danger" data-del-domain="' + x.id + '">删除</button></td></tr>').join('') +
        '</tbody></table>' : '<div class="empty">暂无域名，请点击右上角「新增域名」</div>') + '</div>';
    box.innerHTML = html;
    document.getElementById('btn-add-domain').onclick = openCreateModal;
    box.querySelectorAll('[data-detail]').forEach(b => b.onclick = () => C.openDomainModal(Number(b.dataset.detail)));
    box.querySelectorAll('[data-del-domain]').forEach(b => b.onclick = async () => {
      if (!confirm('确定删除该域名及其所有缓存规则？')) return;
      try { await C.api('/domains/' + b.dataset.delDomain, { method: 'DELETE' }); C.toast('域名已删除'); await C.pages.domains(); }
      catch (err) { C.toast(err.message, true); }
    });
  };

  function openCreateModal() {
    document.getElementById('dc-name').value = '';
    document.getElementById('dc-origin').value = '';
    document.getElementById('dc-ttl').value = '15';
    document.getElementById('dc-enabled').value = '1';
    document.getElementById('dc-owner').value = '0';
    document.getElementById('dc-owner-field').style.display = C.currentUser && C.currentUser.role === 'admin' ? '' : 'none';
    document.getElementById('domain-create-modal').style.display = 'flex';
  }

  document.getElementById('domain-create-close').onclick = () => {
    document.getElementById('domain-create-modal').style.display = 'none';
  };
  document.getElementById('domain-create-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = {
      name: document.getElementById('dc-name').value.trim(),
      origin: document.getElementById('dc-origin').value.trim(),
      default_ttl: parseInt(document.getElementById('dc-ttl').value, 10) || 0,
      enabled: document.getElementById('dc-enabled').value === '1',
    };
    if (C.currentUser && C.currentUser.role === 'admin') body.owner_id = parseInt(document.getElementById('dc-owner').value, 10) || 0;
    try {
      await C.api('/domains', { method: 'POST', body });
      document.getElementById('domain-create-modal').style.display = 'none';
      C.toast('域名已创建');
      await C.pages.domains();
    } catch (err) { C.toast(err.message, true); }
  });

  // ---- 域名设置弹窗 ----
  C.openDomainModal = (id) => {
    C.selectedDomainId = id;
    C.detailTab = 'basic';
    document.getElementById('domain-modal').style.display = 'flex';
    C.renderDomainModal();
  };
  function closeDomainModal() {
    document.getElementById('domain-modal').style.display = 'none';
    C.selectedDomainId = null;
  }
  document.getElementById('domain-modal-close').onclick = closeDomainModal;

  C.renderDomainModal = async () => {
    if (!C.selectedDomainId) { closeDomainModal(); return; }
    try { await C.loadDomains(); } catch (e) { C.toast(e.message, true); return; }
    const domain = C.domains.find(d => d.id === C.selectedDomainId);
    if (!domain) { C.toast('无权访问该域名或域名已被删除', true); closeDomainModal(); return; }
    document.getElementById('domain-modal-title').textContent = '域名设置 · ' + domain.name;
    const tabBox = document.getElementById('domain-modal-tabs');
    tabBox.innerHTML = detailTabs.map(t => '<button class="btn sm' + (t[0] === C.detailTab ? ' primary' : '') +
      '" data-tab="' + t[0] + '">' + t[1] + '</button>').join('');
    tabBox.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { C.detailTab = b.dataset.tab; C.renderDomainModal(); });
    const box = document.getElementById('detail-content');
    box.innerHTML = '<div class="loading">正在加载…</div>';
    try { await renderDetailTab(domain); } catch (e) { box.innerHTML = C.errorBlock(e); }
  };

  async function renderDetailTab(domain) {
    const box = document.getElementById('detail-content');
    const id = C.selectedDomainId;
    const st = await C.api('/domains/' + id + '/settings');

    if (C.detailTab === 'basic') {
      box.innerHTML = '<div class="panel"><form id="d-basic" class="form-row">' +
        '<div class="field"><label>加速域名</label><input id="b-name" value="' + C.esc(domain.name) + '" required></div>' +
        '<div class="field"><label>源站 URL</label><input id="b-origin" value="' + C.esc(domain.origin) + '" required></div>' +
        '<div class="field"><label>默认 TTL</label><input id="b-ttl" type="number" value="' + C.esc(domain.default_ttl) + '"></div>' +
        '<div class="field"><label>启用</label>' + C.boolSel('b-enabled', domain.enabled) + '</div>' +
        (C.currentUser && C.currentUser.role === 'admin' ? '<div class="field"><label>归属用户 ID</label><input id="b-owner" type="number" value="' + C.esc(domain.owner_id || 0) + '"></div>' : '') +
        '<button class="btn primary" type="submit">保存基础信息</button></form></div>';
      document.getElementById('d-basic').addEventListener('submit', async (e) => {
        e.preventDefault();
        const body = { name: document.getElementById('b-name').value.trim(),
          origin: document.getElementById('b-origin').value.trim(),
          default_ttl: parseInt(document.getElementById('b-ttl').value, 10) || 0,
          enabled: document.getElementById('b-enabled').value === '1' };
        if (document.getElementById('b-owner')) body.owner_id = parseInt(document.getElementById('b-owner').value, 10) || 0;
        try { await C.api('/domains/' + id, { method: 'PUT', body }); C.toast('基础信息已保存'); await C.renderDomainModal(); }
        catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'cache') {
      const rules = (await C.api('/cache-rules?domain_id=' + id)).rules || [];
      const matchTypes = [['all', '全站'], ['home', '首页'], ['suffix', '文件扩展名'],
        ['prefix', 'URL 目录前缀'], ['exact', 'URL 完整路径'], ['glob', 'URL 通配符'],
        ['regex', 'URL 正则匹配'], ['param', '参数匹配']];
      const typeHint = {
        all: '匹配站点全部请求', home: '仅匹配 / 与 /index.html',
        suffix: '逗号分隔，如 js,css（可带点）', prefix: '以 / 开头，如 /static',
        exact: '完整路径，如 /index.html', glob: '支持 *，如 /img/* 或 *.jpg',
        regex: '仅匹配路径，如 ^/api/(v1|v2)/', param: '参数存在写 debug，等于写 id=1，多组用 & 连接',
      };
      const typeLabel = t => (matchTypes.find(x => x[0] === t) || ['', '自动（旧语法）'])[1];
      box.innerHTML = '<div class="panel"><div class="panel-title">缓存策略</div><form id="d-cache" class="form-row">' +
        '<div class="field"><label>浏览器缓存 TTL (秒)</label><input id="c-browser" type="number" value="' + C.esc(st.browser_ttl) + '"></div>' +
        '<div class="field"><label>状态码缓存 TTL (秒)</label><input id="c-status" type="number" value="' + C.esc(st.status_ttl) + '"></div>' +
        '<div class="field"><label>查询字符串</label>' + C.optSel('c-query', [['all', '保留所有参数'], ['ignore', '忽略所有参数']], st.cache_key_query) + '</div>' +
        '<div class="field"><label>大小写</label>' + C.optSel('c-case', [['sensitive', '区分大小写'], ['insensitive', '忽略大小写']], st.cache_key_case) + '</div>' +
        '<div class="field"><label>缓存预刷新 (秒)</label><input id="c-prefetch" type="number" value="' + C.esc(st.cache_prefetch_sec) + '"></div>' +
        '<div class="field"><label>透传模式</label>' + C.boolSel('c-passthrough', st.passthrough) +
        '<div class="hint">开启后跳过缓存、5 秒盾、安全防护和规则匹配；站点暂停、流量上限、强制 HTTPS 与站点重定向仍生效。</div></div>' +
        '<div class="field"><label>过时缓存兜底</label>' + C.boolSel('c-stale', st.stale_enabled) + '</div>' +
        '<div class="field"><label>陈旧内容可返回时长 (秒)</label><input id="c-stale-window" type="number" value="' + C.esc(st.stale_window_sec || 86400) + '"></div>' +
        '<button class="btn primary" type="submit">保存</button></form>' +
        '<div class="sub" style="margin-top:6px">开启兜底后，源站故障或缓存更新失败时继续返回旧内容（响应头 X-Cdn-Cache: STALE），' +
        '时长内无可用内容则返回错误。</div></div>' +
        '<div class="panel"><div class="panel-title">缓存规则</div><form id="d-rule" class="form-row">' +
        '<div class="field"><label>匹配类型</label>' + C.optSel('cr-type', matchTypes, 'suffix') + '</div>' +
        '<div class="field"><label>匹配内容</label><input id="cr-pattern" placeholder="/static" required></div>' +
        '<div class="field"><label>TTL (秒，0=不缓存)</label><input id="cr-ttl" type="number" value="604800"></div>' +
        '<div class="field"><label>优先级</label><input id="cr-priority" type="number" value="0"></div>' +
        '<button class="btn" type="submit">添加规则</button></form>' +
        '<div class="sub" id="cr-hint" style="margin-top:6px">' + C.esc(typeHint.suffix) + '</div>' +
        (rules.length ? '<table style="margin-top:14px"><thead><tr><th>类型</th><th>匹配内容</th><th>TTL</th><th>优先级</th><th>操作</th></tr></thead><tbody>' +
          rules.map(r => '<tr><td>' + C.esc(typeLabel(r.type)) + '</td><td class="mono">' + C.esc(r.pattern || '-') + '</td><td>' + r.ttl + '</td><td>' + r.priority +
            '</td><td><button class="btn sm danger" data-del-cache-rule="' + r.id + '">删除</button></td></tr>').join('') + '</tbody></table>' :
          '<div class="empty">暂无缓存规则</div>') + '</div>';
      const typeSel = document.getElementById('cr-type');
      const patternInput = document.getElementById('cr-pattern');
      const hint = document.getElementById('cr-hint');
      const syncRuleForm = () => {
        const t = typeSel.value;
        hint.textContent = typeHint[t] || '';
        patternInput.disabled = t === 'all' || t === 'home';
        patternInput.placeholder = typeHint[t] || '';
        if (patternInput.disabled) patternInput.value = '';
      };
      typeSel.onchange = syncRuleForm;
      syncRuleForm();
      document.getElementById('d-cache').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await C.patchSettings({ browser_ttl: parseInt(document.getElementById('c-browser').value, 10) || 0,
            status_ttl: parseInt(document.getElementById('c-status').value, 10) || 0,
            cache_key_query: document.getElementById('c-query').value,
            cache_key_case: document.getElementById('c-case').value,
            cache_prefetch_sec: parseInt(document.getElementById('c-prefetch').value, 10) || 0,
            passthrough: document.getElementById('c-passthrough').value === '1',
            stale_enabled: document.getElementById('c-stale').value === '1',
            stale_window_sec: parseInt(document.getElementById('c-stale-window').value, 10) || 86400 });
          C.toast('缓存策略已保存'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      document.getElementById('d-rule').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await C.api('/cache-rules', { method: 'POST', body: { domain_id: id,
            type: typeSel.value,
            pattern: patternInput.value.trim(),
            ttl: parseInt(document.getElementById('cr-ttl').value, 10) || 0,
            priority: parseInt(document.getElementById('cr-priority').value, 10) || 0 } });
          C.toast('规则已添加'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-del-cache-rule]').forEach(b => b.onclick = async () => {
        if (!confirm('删除该缓存规则？')) return;
        try { await C.api('/cache-rules/' + b.dataset.delCacheRule, { method: 'DELETE' }); await C.renderDomainModal(); }
        catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'https') {
      const hstsDays = st.hsts_max_age_days || Math.round((st.hsts_max_age || 31536000) / 86400);
      box.innerHTML = '<div class="panel"><form id="d-https" class="form-row">' +
        '<div class="field"><label>强制 HTTPS</label>' + C.boolSel('h-force', st.force_https) + '</div>' +
        '<div class="field" id="h-force-status-field"><label>强制跳转状态码</label>' + C.optSel('h-force-status', [['301', '301 永久重定向'], ['302', '302 临时重定向']], String(st.force_https_status || 301)) + '</div>' +
        '<div class="field"><label>HSTS</label>' + C.boolSel('h-hsts', st.hsts) + '</div>' +
        '<div class="field" id="h-age-field"><label>HSTS 有效期（天）</label><input id="h-age" type="number" min="1" value="' + C.esc(hstsDays) + '"></div>' +
        '<div class="field"><label>TLS 版本（勾选即启用）</label><div id="h-tls" class="tls-checks">' +
        ['1.0', '1.1', '1.2', '1.3'].map(v => '<label class="tls-item"><input type="checkbox" value="' + v + '"' +
          ((st.tls_versions || '1.2,1.3').split(',').map(x => x.trim()).includes(v) ? ' checked' : '') + '> ' + v + '</label>').join('') +
        '</div></div>' +
        '<div class="field"><label>智能压缩 (gzip)</label>' + C.boolSel('h-gzip', st.gzip) + '</div>' +
        '<div class="field"><label>HTTP/2</label>' + C.boolSel('h-http2', st.http2) + '</div>' +
        '<div class="field"><label>HTTP/3 (QUIC)</label>' + C.boolSel('h-http3', st.http3) + '</div>' +
        '<div class="field"><label>HTTP/2 回源</label>' + C.boolSel('h-origin2', st.http2_origin) + '</div>' +
        '<div class="field"><label>OCSP 装订</label>' + C.boolSel('h-ocsp', st.ocsp_stapling) + '</div>' +
        '<button class="btn primary" type="submit">保存</button></form>' +
        '<div class="sub" style="margin-top:8px">OCSP 装订开启后，主控会向证书中的 OCSP 地址拉取响应并随配置下发；' +
        '关闭 HSTS 时不会返回 Strict-Transport-Security 响应头。</div></div>';
      // 强制 HTTPS 关闭时隐藏跳转状态码，避免显示无效配置。
      const forceSel = document.getElementById('h-force');
      const forceStatusField = document.getElementById('h-force-status-field');
      const syncForceHttps = () => { forceStatusField.style.display = forceSel.value === '1' ? '' : 'none'; };
      forceSel.onchange = syncForceHttps;
      syncForceHttps();
      // HSTS 关闭时隐藏有效期输入，避免误解。
      const hstsSel = document.getElementById('h-hsts');
      const ageField = document.getElementById('h-age-field');
      const syncHsts = () => { ageField.style.display = hstsSel.value === '1' ? '' : 'none'; };
      hstsSel.onchange = syncHsts;
      syncHsts();
      document.getElementById('d-https').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await C.patchSettings({ force_https: document.getElementById('h-force').value === '1',
            force_https_status: parseInt(document.getElementById('h-force-status').value, 10) === 302 ? 302 : 301,
            hsts: document.getElementById('h-hsts').value === '1',
            hsts_max_age_days: parseInt(document.getElementById('h-age').value, 10) || 365,
            tls_versions: [...document.querySelectorAll('#h-tls input:checked')].map(x => x.value).join(','),
            gzip: document.getElementById('h-gzip').value === '1',
            http2: document.getElementById('h-http2').value === '1',
            http3: document.getElementById('h-http3').value === '1',
            http2_origin: document.getElementById('h-origin2').value === '1',
            ocsp_stapling: document.getElementById('h-ocsp').value === '1' });
          C.toast('HTTPS 配置已保存'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'origin') {
      let l2Nodes = [];
      try { l2Nodes = (await C.api('/nodes/l2')).nodes || []; } catch (_) { }
      const l2Opts = [['', '请选择 L2 节点']].concat(l2Nodes.map(n => [n.id,
        (n.display_name || n.name) + (n.status === 'online' ? '' : '（离线）')]));
      box.innerHTML = '<div class="panel"><form id="d-origin" class="form-row">' +
        '<div class="field"><label>Host 重写</label><input id="o-host" placeholder="留空使用系统默认 / 源站地址" value="' + C.esc(st.host_rewrite || '') + '">' +
        '<div class="hint">留空时：若「系统设置 → 回源默认值」配置了默认回源 Host 重写则用默认值，否则 HTTPS 回源使用源站地址作为 Host/SNI。源站按 SNI/Host 绑定虚拟主机（strict SNI）时请填写源站证书对应的域名。</div></div>' +
        '<div class="field"><label>回源参数</label>' + C.optSel('o-params', [['all', '保留所有参数'], ['ignore', '忽略所有参数']], st.origin_params) + '</div>' +
        '<div class="field"><label>跟随重定向</label>' + C.boolSel('o-follow', st.follow_redirect) + '</div>' +
        '<div class="field"><label>HTTPS 回源忽略证书</label>' + C.boolSel('o-insecure', st.origin_insecure) + '</div>' +
        '<div class="field"><label>使用 L2 节点回源</label>' + C.boolSel('o-l2-enabled', st.l2_enabled) + '</div>' +
        '<div class="field" id="o-l2-field"><label>L2 节点</label>' + C.optSel('o-l2-node', l2Opts, st.l2_node_id || '') +
        '<div class="hint">L2 节点离线或回源失败时自动回退源站；L2 节点仍可正常参与其他站点调度。</div></div>' +
        '<button class="btn primary" type="submit">保存回源配置</button></form></div>' +
        '<div class="panel"><div class="panel-title">修改节点响应头</div><div id="resp-headers">' + headerListHtml(st.response_headers) + '</div>' +
        '<button class="btn" type="button" id="resp-add">+ 添加响应头</button></div>' +
        '<div class="panel"><div class="panel-title">修改回源请求头</div><div id="req-headers">' + headerListHtml(st.request_headers) + '</div>' +
        '<button class="btn" type="button" id="req-add">+ 添加请求头</button>' +
        '<button class="btn primary" type="button" id="save-headers" style="margin-top:12px">保存 HTTP 头配置</button></div>';
      document.getElementById('d-origin').addEventListener('submit', async (e) => {
        e.preventDefault();
        const l2Enabled = document.getElementById('o-l2-enabled').value === '1';
        try {
          await C.patchSettings({ host_rewrite: document.getElementById('o-host').value.trim(),
            origin_params: document.getElementById('o-params').value,
            follow_redirect: document.getElementById('o-follow').value === '1',
            origin_insecure: document.getElementById('o-insecure').value === '1',
            l2_enabled: l2Enabled,
            l2_node_id: l2Enabled ? document.getElementById('o-l2-node').value : '' });
          C.toast('回源配置已保存'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      // 未启用 L2 回源时隐藏节点选择，避免无效配置。
      const l2Sel = document.getElementById('o-l2-enabled');
      const l2Field = document.getElementById('o-l2-field');
      const syncL2 = () => { l2Field.style.display = l2Sel.value === '1' ? '' : 'none'; };
      l2Sel.onchange = syncL2;
      syncL2();
      bindHeaderEditor('resp-headers', 'resp-add');
      bindHeaderEditor('req-headers', 'req-add');
      document.getElementById('save-headers').onclick = async () => {
        try {
          await C.patchSettings({ response_headers: collectHeaders('resp-headers'), request_headers: collectHeaders('req-headers') });
          C.toast('HTTP 头配置已保存'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      };
      return;
    }

    if (C.detailTab === 'security') {
      box.innerHTML = '<div class="panel"><form id="d-sec" class="form-row">' +
        '<div class="field"><label>暂停站点</label>' + C.boolSel('s-paused', st.paused) + '</div>' +
        '<div class="field"><label>流量上限 (MB，0=不限)</label><input id="s-limit" type="number" min="0" value="' + C.fmtNum(Math.round((st.traffic_limit_bytes || 0) / 1048576)) + '"></div>' +
        '<div class="field"><label>访问日志</label>' + C.boolSel('s-log', st.access_log) + '</div>' +
        '<div class="field"><label>5 秒盾</label>' + C.boolSel('s-shield', st.five_second_shield) + '</div>' +
        '<div class="field"><label>盾验证有效期 (秒)</label><input id="s-shield-ttl" type="number" min="60" value="' + C.esc(st.five_second_ttl_sec || 600) + '"></div>' +
        '<div class="field"><label>302 跳转防护</label>' + C.boolSel('s-guard', st.guard_redirect) + '</div>' +
        '<div class="field"><label>跳转次数上限</label><input id="s-guard-hops" type="number" min="1" value="' + C.esc(st.guard_max_hops || 5) + '"></div>' +
        '<div class="field" style="grid-column:1/-1"><label>5 秒盾页面 HTML（可选，支持 {url} 与 {wait}）</label>' +
        '<textarea id="s-shield-page" rows="5" spellcheck="false" placeholder="留空使用全局默认页面">' + C.esc(st.shield_page || '') + '</textarea>' +
        '<div class="hint">页面中 {url} 会替换为原请求地址，{wait} 为等待秒数（默认 5）。若自定义页面未包含 &lt;script&gt;，系统会自动追加跳转脚本。</div></div>' +
        '<div class="field"><label>自定义错误页面 (HTML)</label><textarea id="s-error" rows="3">' + C.esc(st.custom_error_page || '') + '</textarea></div>' +
        '<button class="btn primary" type="submit">保存</button></form>' +
        '<div class="sub" style="margin-top:6px">5 秒盾：首次访问返回等待页，浏览器 5 秒后自动带验证 Cookie 重试。' +
        '302 跳转防护：仅允许同域跳转并限制跳转层级，拦截开放重定向与 javascript:/data: 等危险协议。</div></div>';
      document.getElementById('d-sec').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await C.patchSettings({ paused: document.getElementById('s-paused').value === '1',
            traffic_limit_bytes: (parseInt(document.getElementById('s-limit').value, 10) || 0) * 1048576,
            access_log: document.getElementById('s-log').value === '1',
            five_second_shield: document.getElementById('s-shield').value === '1',
            five_second_ttl_sec: parseInt(document.getElementById('s-shield-ttl').value, 10) || 600,
            guard_redirect: document.getElementById('s-guard').value === '1',
            guard_max_hops: parseInt(document.getElementById('s-guard-hops').value, 10) || 5,
            shield_page: document.getElementById('s-shield-page').value,
            custom_error_page: document.getElementById('s-error').value });
          C.toast('安全设置已保存'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'rules' || C.detailTab === 'waf') {
      const category = C.detailTab === 'rules' ? 'rewrite' : 'security';
      const rules = (await C.api('/domains/' + id + '/rules?category=' + category)).rules || [];
      const fieldNames = [['path', '路径'], ['url', '完整 URL'], ['host', '域名'], ['method', '请求方法'],
        ['ip', '客户端 IP'], ['referer', '来源 Referer'], ['ua', 'User-Agent'], ['geo', '地区'], ['asn', 'ASN'], ['header', '请求头']];
      const opNames = [['prefix', '开头是'], ['eq', '等于'], ['suffix', '结尾是'], ['contains', '包含'], ['regex', '正则匹配'], ['in', '属于列表']];
      const actionNames = category === 'security'
        ? [['deny', '拦截请求'], ['observe', '观察（仅记录）'], ['rate_limit', '速率限制']]
        : [['cache_ttl', '节点缓存 TTL'], ['browser_ttl', '浏览器缓存 TTL'], ['status_ttl', '状态码缓存 TTL'],
          ['add_resp_header', '添加响应头'], ['set_resp_header', '设置响应头'],
          ['add_req_header', '添加回源请求头'], ['set_req_header', '设置回源请求头'],
          ['redirect', '访问 URL 重定向'], ['rewrite', '回源 URL 重写'], ['custom_response', 'HTTP 应答']];
      const labelOf = (list, key) => (list.find(x => x[0] === key) || [key])[1];
      const condText = r => (r.conditions || []).map(c => labelOf(fieldNames, c.field) + ' ' + labelOf(opNames, c.op) + ' ' + c.value).join(' 且 ') || '全部请求';
      const actText = r => (r.actions || []).map(a => labelOf(actionNames, a.type) + (a.key ? ' [' + a.key + ']' : '') +
        (a.value ? ' ' + a.value : '') + (a.window ? ' 窗口' + a.window + 's' : '') +
        (a.threshold ? ' 阈值' + a.threshold : '') + (a.ban ? ' 封禁' + a.ban + 's' : '')).join('，');
      box.innerHTML = '<div class="panel"><div class="panel-title">' +
        (category === 'security' ? '安全防护规则（合计最多 5 条）' : '规则引擎（最多 20 条，按优先级匹配）') + '</div>' +
        '<form id="d-edge" class="form-row">' +
        '<div class="field"><label>名称</label><input id="er-name"></div>' +
        '<div class="field"><label>优先级</label><input id="er-priority" type="number" value="0"></div>' +
        '<div class="rule-row"><div class="field"><label>匹配字段</label><select id="er-field">' + fieldNames.map(o => '<option value="' + o[0] + '">' + o[1] + '</option>').join('') + '</select></div>' +
        '<div class="field"><label>匹配方式</label><select id="er-op">' + opNames.map(o => '<option value="' + o[0] + '">' + o[1] + '</option>').join('') + '</select></div>' +
        '<div class="field"><label>匹配值</label><input id="er-value" placeholder="/api/"></div></div>' +
        '<div class="rule-row"><div class="field"><label>执行动作</label><select id="er-action">' + actionNames.map(o => '<option value="' + o[0] + '">' + o[1] + '</option>').join('') + '</select></div>' +
        '<div class="field er-val"><label>值 / 目标地址</label><input id="er-avalue"></div>' +
        '<div class="field er-key"><label>头名称 / 统计特征</label><input id="er-key" placeholder="X-Test 或 ip"></div>' +
        '<div class="field er-status"><label>响应状态码</label><input id="er-status" type="number" value="200"></div>' +
        '<div class="field er-rate"><label>窗口(秒)</label><input id="er-window" type="number" value="10"></div>' +
        '<div class="field er-rate"><label>阈值</label><input id="er-threshold" type="number" value="60"></div>' +
        '<div class="field er-rate"><label>封禁(秒)</label><input id="er-ban" type="number" value="120"></div></div>' +
        '<button class="btn primary" type="submit">添加规则</button></form>' +
        (rules.length ? '<table style="margin-top:14px"><thead><tr><th>名称</th><th>优先级</th><th>条件</th><th>动作</th><th>操作</th></tr></thead><tbody>' +
          rules.map(r => '<tr><td>' + C.esc(r.name || '-') + '</td><td>' + r.priority + '</td><td>' + C.esc(condText(r)) +
            '</td><td>' + C.esc(actText(r)) + '</td><td><button class="btn sm danger" data-del-edge="' + r.id + '">删除</button></td></tr>').join('') +
          '</tbody></table>' : '<div class="empty">暂无规则</div>') + '</div>';
      const actionSel = document.getElementById('er-action');
      const toggle = () => {
        const t = actionSel.value;
        const headerActions = ['add_resp_header', 'set_resp_header', 'add_req_header', 'set_req_header'];
        const valueActions = ['cache_ttl', 'browser_ttl', 'status_ttl', 'redirect', 'rewrite', 'custom_response'].concat(headerActions);
        box.querySelectorAll('.er-val').forEach(el => el.style.display = valueActions.includes(t) ? '' : 'none');
        box.querySelectorAll('.er-key').forEach(el => el.style.display = headerActions.includes(t) || t === 'rate_limit' ? '' : 'none');
        box.querySelectorAll('.er-status').forEach(el => el.style.display = t === 'custom_response' ? '' : 'none');
        box.querySelectorAll('.er-rate').forEach(el => el.style.display = t === 'rate_limit' ? '' : 'none');
      };
      actionSel.addEventListener('change', toggle);
      toggle();
      document.getElementById('d-edge').addEventListener('submit', async (e) => {
        e.preventDefault();
        const t = actionSel.value;
        const act = { type: t };
        if (['cache_ttl', 'browser_ttl', 'status_ttl', 'redirect', 'rewrite', 'custom_response'].includes(t)) act.value = document.getElementById('er-avalue').value.trim();
        if (['add_resp_header', 'set_resp_header', 'add_req_header', 'set_req_header'].includes(t)) {
          act.key = document.getElementById('er-key').value.trim();
          act.value = document.getElementById('er-avalue').value.trim();
        }
        if (t === 'custom_response') act.status = parseInt(document.getElementById('er-status').value, 10) || 200;
        if (t === 'rate_limit') {
          act.key = document.getElementById('er-key').value.trim() || 'ip';
          act.window = parseInt(document.getElementById('er-window').value, 10) || 10;
          act.threshold = parseInt(document.getElementById('er-threshold').value, 10) || 60;
          act.ban = parseInt(document.getElementById('er-ban').value, 10) || 120;
        }
        try {
          await C.api('/domains/' + id + '/rules', { method: 'POST', body: { domain_id: id,
            name: document.getElementById('er-name').value, category,
            priority: parseInt(document.getElementById('er-priority').value, 10) || 0,
            conditions: [{ field: document.getElementById('er-field').value,
              op: document.getElementById('er-op').value, value: document.getElementById('er-value').value.trim() }],
            actions: [act] } });
          C.toast('规则已添加'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-del-edge]').forEach(b => b.onclick = async () => {
        if (!confirm('删除该规则？')) return;
        try { await C.api('/rules/' + b.dataset.delEdge, { method: 'DELETE' }); await C.renderDomainModal(); }
        catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'origin-routes') {
      const routes = (await C.api('/domains/' + id + '/origin-routes')).routes || [];
      box.innerHTML = '<div class="panel"><div class="panel-title">分路径回源（按优先级从高到低，命中第一条生效）</div>' +
        '<div class="sub" style="margin-bottom:10px">匹配客户端请求的 URL Path（不含 Query）。前缀匹配带路径边界：/api 匹配 /api 与 /api/...，不匹配 /apix；也支持 regex:^/api(?:/|$) 形式。</div>' +
        '<form id="or-form" class="form-row">' +
        '<div class="field"><label>路径匹配（前缀或正则）</label><input id="or-path" placeholder="/api 或 regex:^/api(?:/|$)" required>' +
        '<div class="hint">前缀必须从 / 开始；命中前缀后的剩余路径会用于拼接回源路径。</div></div>' +
        '<div class="field"><label>回源地址（留空用默认源站）</label><input id="or-origin" placeholder="https://api.example.com">' +
        '<div class="hint">使用该地址的 scheme://host[:port]；域名的「HTTPS 回源忽略证书」对分路径源站同样生效。</div></div>' +
        '<div class="field"><label>回源 Host</label><input id="or-host" placeholder="api.example.com">' +
        '<div class="hint">留空时使用访问者访问的 Host。</div></div>' +
        '<div class="field"><label>回源路径前缀</label><input id="or-rewrite" placeholder="/api">' +
        '<div class="hint">按前缀映射拼接：请求 /api/a.png、匹配 /api、回源路径填 /api，则回源为 /api/a.png；Query 原样保留。仍兼容 {path} 表示完整原始路径。</div></div>' +
        '<div class="field"><label>优先级</label><input id="or-priority" type="number" value="0"></div>' +
        '<button class="btn primary" type="submit">添加</button></form>' +
        (routes.length ? '<table style="margin-top:14px"><thead><tr><th>路径</th><th>回源地址</th><th>Host</th><th>路径重写</th><th>优先级</th><th>操作</th></tr></thead><tbody>' +
          routes.map(r => '<tr><td class="mono">' + C.esc(r.path_pattern) + '</td><td class="mono">' + C.esc(r.origin || '默认') +
            '</td><td class="mono">' + C.esc(r.host_rewrite || '-') + '</td><td class="mono">' + C.esc(r.path_rewrite || '-') +
            '</td><td>' + r.priority + '</td><td><button class="btn sm danger" data-del-route="' + r.id + '">删除</button></td></tr>').join('') +
          '</tbody></table>' : '<div class="empty">暂无分路径回源规则</div>') + '</div>';
      document.getElementById('or-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const pattern = document.getElementById('or-path').value.trim();
        if (pattern.startsWith('regex:')) {
          try { new RegExp(pattern.slice(6)); }
          catch (err) { C.toast('正则表达式无效：' + err.message, true); return; }
        } else if (!pattern.startsWith('/')) {
          C.toast('前缀匹配必须从 / 开始', true); return;
        }
        try {
          await C.api('/domains/' + id + '/origin-routes', { method: 'POST', body: {
            path_pattern: pattern,
            origin: document.getElementById('or-origin').value.trim(),
            host_rewrite: document.getElementById('or-host').value.trim(),
            path_rewrite: document.getElementById('or-rewrite').value.trim(),
            priority: parseInt(document.getElementById('or-priority').value, 10) || 0,
          }});
          C.toast('回源规则已添加'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-del-route]').forEach(b => b.onclick = async () => {
        if (!confirm('删除该回源规则？')) return;
        try { await C.api('/origin-routes/' + b.dataset.delRoute, { method: 'DELETE' }); await C.renderDomainModal(); }
        catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'redirects') {
      const rules = (await C.api('/domains/' + id + '/redirects')).redirects || [];
      const wildcard = domain.name.startsWith('*.');
      const base = (wildcard ? domain.name.slice(2) : domain.name).toLowerCase();
      const domainHint = wildcard
        ? '只能填写站点 ' + domain.name + ' 范围内的具体子域名，例如 sub.' + base
        : '单域名站点只能填写站点域名 ' + domain.name;
      const typeLabel = t => t === 'url' ? 'URL' : '域名';
      box.innerHTML = '<div class="panel"><div class="panel-title">重定向（按添加顺序匹配第一条）</div>' +
        '<form id="rd-form" class="form-row">' +
        '<div class="field"><label>匹配规则</label>' + C.optSel('rd-type', [['domain', '域名'], ['url', 'URL']], 'domain') + '</div>' +
        '<div class="field"><label>匹配内容</label><input id="rd-value" required placeholder="' + C.esc(domain.name) + '">' +
        '<div class="hint" id="rd-hint">' + C.esc(domainHint) + '</div></div>' +
        '<div class="field"><label>跳转地址</label><input id="rd-target" required placeholder="https://www.example.com/new"></div>' +
        '<div class="field"><label>跳转方式</label>' + C.optSel('rd-status', [['301', '301 永久重定向'], ['302', '302 临时重定向']], '302') + '</div>' +
        '<div class="field"><label>保留 URL 参数</label>' + C.boolSel('rd-keep', true) + '</div>' +
        '<button class="btn primary" type="submit">添加重定向</button></form>' +
        (rules.length ? '<table style="margin-top:14px"><thead><tr><th>匹配规则</th><th>匹配内容</th><th>跳转地址</th><th>方式</th><th>保留参数</th><th>操作</th></tr></thead><tbody>' +
          rules.map(rule => '<tr><td>' + C.esc(typeLabel(rule.match_type)) + '</td><td class="mono">' + C.esc(rule.match_value) +
            '</td><td class="mono">' + C.esc(rule.target_url) + '</td><td>' + rule.status_code + '</td><td>' +
            (rule.keep_query ? '<span class="tag green">是</span>' : '<span class="tag gray">否</span>') +
            '</td><td><button class="btn sm danger" data-del-redirect="' + rule.id + '">删除</button></td></tr>').join('') +
          '</tbody></table>' : '<div class="empty">暂无重定向规则</div>') + '</div>';

      const typeSel = document.getElementById('rd-type');
      const valueInput = document.getElementById('rd-value');
      const hint = document.getElementById('rd-hint');
      const syncRedirectForm = () => {
        if (typeSel.value === 'url') {
          valueInput.placeholder = '/old 或 /old/*';
          hint.textContent = '按 URL 路径匹配，支持 * 通配符；查询参数不参与匹配。';
        } else {
          valueInput.placeholder = wildcard ? 'sub.' + base : domain.name;
          hint.textContent = domainHint;
        }
      };
      typeSel.onchange = syncRedirectForm;
      syncRedirectForm();

      document.getElementById('rd-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const matchType = typeSel.value;
        const matchValue = valueInput.value.trim();
        const target = document.getElementById('rd-target').value.trim();
        const status = parseInt(document.getElementById('rd-status').value, 10) === 301 ? 301 : 302;
        const keepQuery = document.getElementById('rd-keep').value === '1';
        if (!matchValue) { C.toast('请填写匹配内容', true); return; }
        if (!target) { C.toast('请填写跳转地址', true); return; }
        if (matchType === 'domain') {
          const host = matchValue.toLowerCase().replace(/\.$/, '');
          if (host.includes('://') || /[\/\s]/.test(host) || host.startsWith('.') || host.includes('..')) {
            C.toast('域名匹配只能填写有效主机名', true); return;
          }
          const valid = wildcard
            ? host.length > base.length && host.endsWith('.' + base)
            : host === domain.name.toLowerCase();
          if (!valid) { C.toast(domainHint, true); return; }
        } else if (!matchValue.startsWith('/') && !/^https?:\/\//i.test(matchValue)) {
          C.toast('URL 匹配必须以 / 开头，或填写完整的 http(s) URL', true); return;
        }
        try {
          await C.api('/domains/' + id + '/redirects', { method: 'POST', body: {
            match_type: matchType, match_value: matchValue, target_url: target,
            status_code: status, keep_query: keepQuery,
          }});
          C.toast('重定向规则已添加'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-del-redirect]').forEach(b => b.onclick = async () => {
        if (!confirm('删除该重定向规则？')) return;
        try {
          await C.api('/redirects/' + b.dataset.delRedirect, { method: 'DELETE' });
          C.toast('重定向规则已删除'); await C.renderDomainModal();
        } catch (err) { C.toast(err.message, true); }
      });
      return;
    }

    if (C.detailTab === 'traffic') {
      const data = await C.api('/traffic');
      const row = (data.traffic || []).find(t => t.domain_id === id);
      const bytes = row ? row.bytes : 0;
      const limit = row ? row.limit : 0;
      box.innerHTML = '<div class="cards">' +
        C.card('域名流量', C.fmtBytes(bytes), '最近 30 天') +
        C.card('请求数', C.fmtNum(row ? row.requests : 0)) +
        C.card('流量上限', limit > 0 ? C.fmtBytes(limit) : '不限') +
        C.card('使用率', limit > 0 ? (bytes / limit * 100).toFixed(1) + '%' : '-') + '</div>';
    }
  }
})();
