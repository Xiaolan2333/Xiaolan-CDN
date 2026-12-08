(() => {
  'use strict';
  const C = window.CDN;

  let zones = [], backups = [], configs = [], events = [];
  let editingID = 0;

  const sel = (id) => document.getElementById(id);
  const val = (id) => sel(id) ? sel(id).value : '';
  const boolVal = (id) => val(id) === '1';
  const num = (id, fallback) => {
    const v = Number(val(id));
    return Number.isFinite(v) ? v : fallback;
  };
  const stateTag = (state) => state === 'disaster'
    ? '<span class="tag red">容灾中</span>'
    : '<span class="tag green">正常</span>';
  const fmtLoss = (v) => Number(v || 0).toFixed(2) + '%';

  function fillZones(selected) {
    const items = zones.map(z => [z.id, z.name + (z.record_count ? '（' + z.record_count + ' 条记录）' : '')]);
    sel('dc-zone').innerHTML = C.optSel('dc-zone', [['', '请先点击右侧“拉取”']].concat(items), selected || '');
  }

  function fillRecordsets(selected, items) {
    const opts = (items || []).map(r => {
      const recs = (r.records || []).join(', ');
      const tag = r.type === 'NS' || r.type === 'SOA' ? '（系统记录）' : '';
      return [r.id, r.name + tag + '  ' + r.type + '  ' + recs];
    });
    sel('dc-recordset').innerHTML = C.optSel('dc-recordset', [['', '请选择解析记录']].concat(opts), selected || '');
    // 把记录名/类型/原始记录挂到 option 上：从显示文本里 split 解析
    // 会在名称或记录值含空格时错位，且无法可靠取回原始记录用于恢复。
    (items || []).forEach((r, i) => {
      const opt = sel('dc-recordset').options[i + 1];
      if (!opt) return;
      opt.dataset.name = r.name || '';
      opt.dataset.type = r.type || '';
      opt.dataset.records = JSON.stringify(r.records || []);
      opt.dataset.ttl = String(r.ttl || 0);
      opt.dataset.system = (r.type === 'NS' || r.type === 'SOA') ? '1' : '0';
    });
  }

  // selectedRecordset 返回当前下拉选中项的元数据。
  function selectedRecordset() {
    const box = sel('dc-recordset');
    const opt = box && box.selectedOptions[0];
    if (!opt || !opt.value) return null;
    let records = [];
    try { records = JSON.parse(opt.dataset.records || '[]'); } catch (_) { records = []; }
    return {
      id: opt.value,
      name: opt.dataset.name || '',
      type: opt.dataset.type || 'A',
      ttl: Number(opt.dataset.ttl) || 0,
      originalRecords: records,
      system: opt.dataset.system === '1',
    };
  }

  function fillBackups(selected) {
    const items = backups.map(b => [String(b.id), b.name + '（' + b.type + ' → ' + b.value + '）']);
    sel('dc-backup').innerHTML = C.optSel('dc-backup', items, selected ? String(selected) : '');
  }

  function toggleBackup() {
    const wrap = sel('dc-backup-wrap');
    if (wrap) wrap.style.display = val('dc-switch') === 'backup' ? 'flex' : 'none';
  }

  // 检测方式联动：ICMP 不用端口与 HTTP 路径，TCPING 只用端口，HTTP 两者都用。
  function toggleCheckFields() {
    const method = val('dc-method');
    const portWrap = sel('dc-port-field');
    const pathWrap = sel('dc-path-field');
    if (portWrap) portWrap.style.display = method === 'ICMP' ? 'none' : 'flex';
    if (pathWrap) pathWrap.style.display = method === 'HTTP' ? 'flex' : 'none';
  }

  function openConfig(cfg) {
    editingID = cfg ? cfg.id : 0;
    sel('dc-title').textContent = cfg ? '编辑 DNS 容灾配置' : '新增 DNS 容灾配置';
    fillZones(cfg ? cfg.zone_id : '');
    fillRecordsets(cfg ? cfg.recordset_id : '', cfg ? [{
      id: cfg.recordset_id, name: cfg.record_name, type: cfg.record_type,
      records: cfg.original_records, ttl: cfg.original_ttl,
    }] : []);
    fillBackups(cfg ? cfg.backup_target_id : 0);
    sel('dc-name').value = cfg ? cfg.name : '';
    sel('dc-enabled').value = cfg && !cfg.enabled ? '0' : '1';
    sel('dc-target').value = cfg ? cfg.check_target : '';
    sel('dc-port').value = cfg ? cfg.check_port : 80;
    sel('dc-path').value = cfg ? (cfg.check_path || '/') : '/';
    sel('dc-method').value = cfg ? cfg.check_method : 'TCPING';
    sel('dc-timeout').value = cfg ? cfg.timeout_ms : 1000;
    sel('dc-interval').value = cfg ? cfg.interval_sec : 10;
    sel('dc-fail').value = cfg ? cfg.fail_threshold : 3;
    sel('dc-samples').value = cfg ? cfg.sample_count : 3;
    sel('dc-trigger').value = cfg ? cfg.loss_trigger_pct : 50;
    sel('dc-recover').value = cfg ? cfg.loss_recover_pct : 10;
    sel('dc-confirm').value = cfg ? cfg.confirm_count : 2;
    sel('dc-switch').value = cfg ? cfg.switch_mode : 'pause';
    toggleBackup();
    toggleCheckFields();
    sel('dns-config-modal').style.display = 'flex';
  }

  async function pullZones() {
    try {
      const data = await C.api('/admin/dns-failover/zones/pull', { method: 'POST' });
      zones = data.zones || [];
      fillZones('');
      fillRecordsets('');
      C.toast('已拉取 ' + zones.length + ' 个华为云域名');
    } catch (err) { C.toast(err.message, true); }
  }

  async function loadRecordsets() {
    const zoneID = val('dc-zone');
    if (!zoneID) { C.toast('请先拉取并选择华为云域名', true); return; }
    try {
      const data = await C.api('/admin/dns-failover/recordsets', {
        method: 'POST', body: { zone_id: zoneID },
      });
      fillRecordsets('', data.recordsets || []);
      C.toast('解析记录已加载');
    } catch (err) { C.toast(err.message, true); }
  }

  sel('dc-close').onclick = () => { sel('dns-config-modal').style.display = 'none'; };
  sel('db-close').onclick = () => { sel('dns-backup-modal').style.display = 'none'; };
  sel('dc-pull').onclick = pullZones;
  sel('dc-load-recordsets').onclick = loadRecordsets;
  sel('dc-switch').addEventListener('change', toggleBackup);
  sel('dc-method').addEventListener('change', toggleCheckFields);

  sel('dc-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const trigger = num('dc-trigger', 0), recover = num('dc-recover', 0);
    if (recover >= trigger) { C.toast('恢复阈值必须低于触发阈值', true); return; }
    const zone = zones.find(z => z.id === val('dc-zone'));
    const rs = selectedRecordset();
    if (!rs) { C.toast('请选择解析记录集', true); return; }
    if (rs.system) { C.toast('NS / SOA 是系统记录，不能用于容灾', true); return; }
    const body = {
      name: val('dc-name').trim(), enabled: boolVal('dc-enabled'),
      zone_id: val('dc-zone'), zone_name: zone ? zone.name : '',
      recordset_id: rs.id, record_name: rs.name, record_type: rs.type,
      original_records: rs.originalRecords, original_ttl: rs.ttl,
      check_method: val('dc-method'), check_target: val('dc-target').trim(),
      check_port: num('dc-port', 80), check_path: val('dc-path').trim() || '/',
      timeout_ms: num('dc-timeout', 1000), interval_sec: num('dc-interval', 10),
      fail_threshold: num('dc-fail', 3), sample_count: num('dc-samples', 3),
      loss_trigger_pct: trigger, loss_recover_pct: recover, confirm_count: num('dc-confirm', 2),
      switch_mode: val('dc-switch'), backup_target_id: num('dc-backup', 0),
    };
    if (!body.recordset_id) { C.toast('请选择解析记录集', true); return; }
    try {
      const path = editingID ? '/admin/dns-failover/configs/' + editingID : '/admin/dns-failover/configs';
      await C.api(path, { method: editingID ? 'PUT' : 'POST', body });
      sel('dns-config-modal').style.display = 'none';
      C.toast(editingID ? '容灾配置已更新' : '容灾配置已创建');
      await C.renderPage('dns-failover');
    } catch (err) { C.toast(err.message, true); }
  });

  sel('db-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/admin/dns-failover/backups', { method: 'POST', body: {
        name: val('db-name').trim(), type: val('db-type'), value: val('db-value').trim(),
      } });
      sel('dns-backup-modal').style.display = 'none';
      C.toast('备用解析已添加'); await C.renderPage('dns-failover');
    } catch (err) { C.toast(err.message, true); }
  });

  C.pages['dns-failover'] = async () => {
    const box = sel('dns-failover-content');
    try {
      const [cRes, zRes, bRes, cfgRes, eRes] = await Promise.allSettled([
        C.api('/admin/dns-failover/credentials'), C.api('/admin/dns-failover/zones'),
        C.api('/admin/dns-failover/backups'), C.api('/admin/dns-failover/configs'),
        C.api('/admin/dns-failover/events'),
      ]);
      if (cRes.status === 'rejected') throw cRes.reason;
      const creds = cRes.value || {};
      zones = zRes.status === 'fulfilled' ? (zRes.value.zones || []) : [];
      backups = bRes.status === 'fulfilled' ? (bRes.value.targets || []) : [];
      configs = cfgRes.status === 'fulfilled' ? (cfgRes.value.configs || []) : [];
      events = eRes.status === 'fulfilled' ? (eRes.value.events || []) : [];

      let html = C.head('DNS 容灾', '华为云（Intl）DNS 检测、切换与恢复，支持丢包率触发与阈值可配置',
        '<button class="btn" id="df-refresh">刷新</button>');
      html += '<div class="panel"><div class="panel-title">华为云（Intl）DNS 凭据与接入地址</div><form id="df-cred" class="form-row">' +
        '<div class="field"><label>Access Key (AK)</label><input id="df-ak" value="' + C.esc(creds.ak || '') + '" autocomplete="off"></div>' +
        '<div class="field"><label>Secret Key (SK，留空保持原值)</label><input id="df-sk" type="password" value="' + C.esc(creds.sk || '') + '" autocomplete="new-password"></div>' +
        '<div class="field"><label>CNAME 接入地址</label><input id="df-cname" value="' + C.esc(creds.default_cname || '') + '" placeholder="cname.example.com">' +
        '<div class="hint">站点接入用 CNAME 地址，展示在域名列表；留空保存后回落默认 cname.example.com。</div></div>' +
        '<button class="btn primary" type="submit">保存</button></form>' +
        '<div class="hint" style="margin-top:10px">区域固定为 <b>ap-southeast-3</b>（亚太-新加坡）。公网域名是全局资源，华为云官方要求在该区域调用，选错区域会导致查询为空或创建失败，因此不提供切换选项。</div></div>';

      html += '<div class="panel"><div class="panel-title">容灾配置</div><button class="btn primary" id="df-add">新增配置</button>' +
        (configs.length ? '<table><thead><tr><th>名称</th><th>域名 / 记录</th><th>检测</th><th>状态</th><th>丢包率</th><th>切换方式</th><th>最近检测</th><th>操作</th></tr></thead><tbody>' +
        configs.map(c => '<tr><td>' + C.esc(c.name) + '</td><td class="mono">' + C.esc(c.record_name || '-') +
          '</td><td>' + C.esc(c.check_method) + '</td><td>' + stateTag(c.state) + '</td><td>' + fmtLoss(c.loss_pct) +
          '</td><td>' + (c.switch_mode === 'backup' ? '备用解析' : '暂停解析') + '</td><td class="nowrap">' + C.esc(C.fmtTime(c.last_check_at)) +
          '</td><td class="actions"><button class="btn sm" data-df-check="' + c.id + '">检测</button>' +
          '<button class="btn sm" data-df-edit="' + c.id + '">编辑</button>' +
          '<button class="btn sm danger" data-df-del="' + c.id + '">删除</button></td></tr>').join('') +
        '</tbody></table>' : '<div class="empty">暂无容灾配置</div>') + '</div>';

      html += '<div class="panel"><div class="panel-title">备用解析对象</div><button class="btn primary" id="df-add-backup">新增目标</button>' +
        (backups.length ? '<table><thead><tr><th>名称</th><th>类型</th><th>解析目标</th><th>操作</th></tr></thead><tbody>' +
        backups.map(b => '<tr><td>' + C.esc(b.name) + '</td><td>' + C.esc(b.type) + '</td><td class="mono">' + C.esc(b.value) +
          '</td><td><button class="btn sm danger" data-db-del="' + b.id + '">删除</button></td></tr>').join('') +
        '</tbody></table>' : '<div class="empty">暂无备用解析目标</div>') + '</div>';

      html += '<div class="panel"><div class="panel-title">容灾事件日志</div>' +
        (events.length ? '<table><thead><tr><th>时间</th><th>域名</th><th>状态</th><th>事件</th><th>丢包率</th><th>详情</th></tr></thead><tbody>' +
        events.map(e => '<tr><td class="nowrap">' + C.esc(C.fmtTime(e.created_at)) + '</td><td>' + C.esc(e.domain) +
          '</td><td>' + stateTag(e.state) + '</td><td>' + C.esc(e.event) + '</td><td>' + fmtLoss(e.loss_pct) +
          '</td><td class="detail" title="' + C.esc(e.detail) + '">' + C.esc(e.detail) + '</td></tr>').join('') +
        '</tbody></table>' : '<div class="empty">暂无事件</div>') + '</div>';
      box.innerHTML = html;

      sel('df-refresh').onclick = () => C.renderPage('dns-failover');
      sel('df-cred').addEventListener('submit', async (ev) => {
        ev.preventDefault();
        try {
          await C.api('/admin/dns-failover/credentials', { method: 'PUT', body: {
            ak: val('df-ak').trim(), sk: val('df-sk').trim(),
            default_cname: val('df-cname').trim(),
          } });
          C.toast('凭据与 CNAME 接入地址已保存'); await C.renderPage('dns-failover');
        } catch (err) { C.toast(err.message, true); }
      });
      sel('df-add').onclick = () => openConfig(null);
      sel('df-add-backup').onclick = () => {
        sel('db-name').value = ''; sel('db-value').value = ''; sel('db-type').value = 'A';
        sel('dns-backup-modal').style.display = 'flex';
      };
      box.querySelectorAll('[data-df-edit]').forEach(b => b.onclick = () => {
        const c = configs.find(x => x.id === Number(b.dataset.dfEdit));
        if (c) openConfig(c);
      });
      box.querySelectorAll('[data-df-check]').forEach(b => b.onclick = async () => {
        try {
          const updated = await C.api('/admin/dns-failover/configs/' + b.dataset.dfCheck + '/check', { method: 'POST' });
          C.toast('检测完成，丢包率 ' + fmtLoss(updated.loss_pct));
          await C.renderPage('dns-failover');
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-df-del]').forEach(b => b.onclick = async () => {
        if (!confirm('确定删除该容灾配置？')) return;
        try {
          await C.api('/admin/dns-failover/configs/' + b.dataset.dfDel, { method: 'DELETE' });
          C.toast('配置已删除'); await C.renderPage('dns-failover');
        } catch (err) { C.toast(err.message, true); }
      });
      box.querySelectorAll('[data-db-del]').forEach(b => b.onclick = async () => {
        if (!confirm('确定删除该备用解析目标？')) return;
        try {
          await C.api('/admin/dns-failover/backups/' + b.dataset.dbDel, { method: 'DELETE' });
          C.toast('备用解析已删除'); await C.renderPage('dns-failover');
        } catch (err) { C.toast(err.message, true); }
      });
    } catch (err) {
      box.innerHTML = C.errorBlock(err);
    }
  };
})();
