(() => {
  'use strict';
  const C = window.CDN;

  document.getElementById('pcm-close').onclick = () => { document.getElementById('plan-create-modal').style.display = 'none'; };
  document.getElementById('pcm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/admin/plans', { method: 'POST', body: {
        name: document.getElementById('pcm-name').value,
        price: parseFloat(document.getElementById('pcm-price').value) || 0,
        duration_days: parseInt(document.getElementById('pcm-days').value, 10) || 30,
        domain_limit: parseInt(document.getElementById('pcm-domain').value, 10) || 0,
        node_limit: parseInt(document.getElementById('pcm-node').value, 10) || 0,
        rule_limit: parseInt(document.getElementById('pcm-rule').value, 10) || 0,
        traffic_limit_bytes: (parseInt(document.getElementById('pcm-traffic').value, 10) || 0) * 1048576,
        is_active: true,
      }});
      document.getElementById('plan-create-modal').style.display = 'none';
      C.toast('套餐已创建'); await C.renderPage('plans');
    } catch (err) { C.toast(err.message, true); }
  });

  let editingPlanId = null;
  document.getElementById('pem-close').onclick = () => { document.getElementById('plan-edit-modal').style.display = 'none'; };
  window.openPlanEditor = (p) => {
    editingPlanId = p.id;
    document.getElementById('pem-name').value = p.name || '';
    document.getElementById('pem-desc').value = p.description || '';
    document.getElementById('pem-price').value = p.price;
    document.getElementById('pem-days').value = p.duration_days;
    document.getElementById('pem-domain').value = p.domain_limit;
    document.getElementById('pem-node').value = p.node_limit;
    document.getElementById('pem-rule').value = p.rule_limit;
    document.getElementById('pem-traffic').value = Math.round((p.traffic_limit_bytes || 0) / 1048576);
    document.getElementById('pem-active').value = p.is_active ? '1' : '0';
    document.getElementById('plan-edit-modal').style.display = 'flex';
  };
  document.getElementById('pem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/admin/plans/' + editingPlanId, { method: 'PUT', body: {
        name: document.getElementById('pem-name').value,
        description: document.getElementById('pem-desc').value,
        price: parseFloat(document.getElementById('pem-price').value) || 0,
        duration_days: parseInt(document.getElementById('pem-days').value, 10) || 30,
        domain_limit: parseInt(document.getElementById('pem-domain').value, 10) || 0,
        node_limit: parseInt(document.getElementById('pem-node').value, 10) || 0,
        rule_limit: parseInt(document.getElementById('pem-rule').value, 10) || 0,
        traffic_limit_bytes: (parseInt(document.getElementById('pem-traffic').value, 10) || 0) * 1048576,
        is_active: document.getElementById('pem-active').value === '1',
      }});
      document.getElementById('plan-edit-modal').style.display = 'none';
      C.toast('套餐已更新'); await C.renderPage('plans');
    } catch (err) { C.toast(err.message, true); }
  });

  C.pages.plans = async () => {
    const box = document.getElementById('plans-content');
    const isAdmin = C.currentUser && C.currentUser.role === 'admin';
    let plans = [], my = null, orders = [], epay = null, adminPlans = [], balance = 0, balanceLogs = [];
    try {
      plans = (await C.api('/plans')).plans || [];
      if (!isAdmin) {
        // 无有效套餐时 /me/plan 返回 404，不应让整页渲染失败，
        // 否则用户连套餐列表与充值入口都看不到。
        try { my = await C.api('/me/plan'); } catch (_) { my = null; }
        try { balance = (await C.api('/me/balance')).balance || 0; } catch (_) { balance = 0; }
        try { balanceLogs = (await C.api('/balance/logs')).logs || []; } catch (_) { balanceLogs = []; }
      }
      orders = (await C.api('/orders' + (isAdmin ? '?all=1' : ''))).orders || [];
      if (isAdmin) {
        adminPlans = (await C.api('/admin/plans')).plans || [];
        epay = await C.api('/admin/epay');
      }
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }

    let html = C.head('套餐与订单', isAdmin ? '管理套餐、易支付配置与订单' : '查看套餐用量、购买或续期套餐', '<button class="btn" id="pl-refresh">刷新</button>');
    if (!isAdmin && my && my.plan) {
      html += '<div class="cards">' +
        C.card('当前套餐', C.esc(my.plan.name), '到期 ' + C.esc(C.fmtTime(my.expires_at))) +
        C.card('账号余额', '¥' + C.esc(balance.toFixed(2)), '可用于购买套餐') +
        C.card('域名', my.usage.domains + ' / ' + (my.plan.domain_limit || '不限')) +
        C.card('规则', my.usage.rules + ' / ' + (my.plan.rule_limit || '不限')) +
        C.card('节点', my.usage.nodes + ' / ' + (my.plan.node_limit || '不限')) + '</div>';
      html += '<div class="panel"><div class="panel-title">余额充值</div><form id="pl-recharge" class="form-row">' +
        '<div class="field"><label>充值金额 (元)</label><input id="pl-amount" type="number" step="0.01" min="1" value="10"></div>' +
        '<div class="field"><label>支付方式</label>' + C.optSel('pl-pay', [['alipay', '支付宝'], ['wechat', '微信支付']], 'alipay') + '</div>' +
        '<button class="btn primary" type="submit">充值</button></form></div>';
      html += '<div class="panel"><div class="panel-title">余额明细</div>' + (balanceLogs.length ? '<table><thead><tr><th>时间</th><th>变动</th><th>余额</th><th>类型</th><th>备注</th></tr></thead><tbody>' +
        balanceLogs.map(l => '<tr><td class="nowrap">' + C.esc(C.fmtTime(l.created_at)) + '</td><td>' + (l.amount >= 0 ? '+' : '') + C.esc(l.amount) +
          '</td><td>' + C.esc(l.balance_after) + '</td><td>' + C.esc(l.kind) + '</td><td>' + C.esc(l.remark || '-') + '</td></tr>').join('') +
        '</tbody></table>' : '<div class="empty">暂无余额变动</div>') + '</div>';
    }
    const planMode = p => {
      if (!my || !my.plan) return { label: '购买', amount: p.price };
      if (my.plan.id === p.id) return { label: '续费', amount: p.price };
      return { label: '升级', amount: Math.max(0, p.price - my.plan.price) };
    };
    html += '<div class="panel"><div class="panel-title">可选套餐（每用户同一时间仅一个套餐，同套餐续费、升级补差价）</div>' +
      (plans.length ? '<table><thead><tr><th>名称</th><th>价格</th><th>实付</th><th>有效期</th><th>域名</th><th>节点</th><th>规则</th><th>流量</th><th>操作</th></tr></thead><tbody>' +
        plans.map(p => { const m = planMode(p); return '<tr><td>' + C.esc(p.name) + '<div class="sub">' + C.esc(p.description) + '</div></td><td>¥' + C.esc(p.price) +
          '</td><td>' + (isAdmin ? '-' : '¥' + C.esc(m.amount.toFixed(2))) + '</td><td>' + p.duration_days + ' 天</td><td>' + (p.domain_limit || '不限') +
          '</td><td>' + (p.node_limit || '不限') + '</td><td>' + (p.rule_limit || '不限') + '</td><td>' + (p.traffic_limit_bytes ? C.fmtBytes(p.traffic_limit_bytes) : '不限') +
          '</td><td>' + (isAdmin ? '-' : '<select id="pl-buy-' + p.id + '" class="small"><option value="balance">余额</option><option value="alipay">支付宝</option><option value="wechat">微信</option></select> <button class="btn sm primary" data-buy="' + p.id + '">' + m.label + '</button>') + '</td></tr>'; }).join('') +
        '</tbody></table>' : '<div class="empty">暂无可选套餐</div>') + '</div>';
    html += '<div class="panel"><div class="panel-title">订单记录</div>' + (orders.length ? '<table><thead><tr><th>订单号</th><th>套餐</th><th>金额</th><th>状态</th><th>方式</th><th>类型</th><th>时间</th>' + (isAdmin ? '<th>操作</th>' : '') + '</tr></thead><tbody>' +
      orders.map(o => '<tr><td class="mono">' + C.esc(o.out_trade_no) + '</td><td>' + C.esc(o.plan_name) + '</td><td>¥' + C.esc(o.amount) +
        '</td><td>' + (o.status === 'paid' ? '<span class="tag green">已支付</span>' : '<span class="tag amber">待支付</span>') +
        '</td><td>' + C.esc(o.pay_type) + '</td><td>' + C.esc(o.mode || o.kind) + '</td><td class="nowrap">' + C.esc(C.fmtTime(o.created_at)) + '</td>' +
        (isAdmin ? '<td>' + (o.status !== 'paid' ? '<button class="btn sm" data-mark-paid="' + C.esc(o.out_trade_no) + '">标记已支付</button>' : '-') + '</td>' : '') + '</tr>').join('') +
      '</tbody></table>' : '<div class="empty">暂无订单</div>') + '</div>';
    if (isAdmin && epay) {
      html += '<div class="panel"><div class="panel-title">易支付配置</div><form id="pl-epay" class="form-row">' +
        '<div class="field"><label>网关地址</label><input id="pl-url" value="' + C.esc(epay.epay_url || '') + '"></div>' +
        '<div class="field"><label>PID</label><input id="pl-pid" value="' + C.esc(epay.epay_pid || '') + '"></div>' +
        '<div class="field"><label>密钥 KEY</label><input id="pl-key" value="' + C.esc(epay.epay_key || '') + '"></div>' +
        '<button class="btn primary" type="submit">保存</button></form></div>';
      html += '<div class="panel-title" style="margin:14px 0 8px">套餐管理 <button class="btn primary" id="pl-create">新增套餐</button></div>' +
        '<div class="panel">' +
        '<table style="margin-top:14px"><thead><tr><th>名称</th><th>价格</th><th>域名</th><th>启用</th><th>操作</th></tr></thead><tbody>' +
        adminPlans.map(p => '<tr><td>' + C.esc(p.name) + '</td><td>¥' + C.esc(p.price) + '</td><td>' + p.domain_limit +
          '</td><td>' + (p.is_active ? '是' : '否') + '</td><td class="actions">' +
          '<button class="btn sm" data-edit-plan="' + p.id + '">编辑</button>' +
          '<button class="btn sm danger" data-del-plan="' + p.id + '">删除</button></td></tr>').join('') + '</tbody></table></div>';
    }
    box.innerHTML = html;
    document.getElementById('pl-refresh').onclick = () => C.renderPage('plans');
    const recharge = document.getElementById('pl-recharge');
    if (recharge) recharge.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await C.api('/pay/recharge', { method: 'POST', body: { amount: parseFloat(document.getElementById('pl-amount').value),
          pay_type: document.getElementById('pl-pay').value } });
        window.open(r.pay_url, '_blank'); C.toast('充值订单已创建，请在支付窗口完成付款');
      } catch (err) { C.toast(err.message, true); }
    });
    box.querySelectorAll('[data-buy]').forEach(b => b.onclick = async () => {
      try {
        const r = await C.api('/pay/create', { method: 'POST', body: { plan_id: Number(b.dataset.buy),
          pay_type: document.getElementById('pl-buy-' + b.dataset.buy).value } });
        if (r.status === 'paid') C.toast((r.mode === 'renew' ? '续费' : r.mode === 'upgrade' ? '升级' : '购买') + '成功，套餐已生效');
        else { window.open(r.pay_url, '_blank'); C.toast('已创建订单，请在支付窗口完成付款'); }
        await C.renderPage('plans');
      } catch (err) { C.toast(err.message, true); }
    });
    box.querySelectorAll('[data-mark-paid]').forEach(b => b.onclick = async () => {
      if (!confirm('确定将该订单标记为已支付？')) return;
      try { await C.api('/admin/orders/' + encodeURIComponent(b.dataset.markPaid) + '/paid', { method: 'POST' });
        C.toast('订单已标记支付'); await C.renderPage('plans'); } catch (err) { C.toast(err.message, true); }
    });
    if (isAdmin && epay) {
      document.getElementById('pl-epay').addEventListener('submit', async (e) => {
        e.preventDefault();
        try { await C.api('/admin/epay', { method: 'PUT', body: { epay_url: document.getElementById('pl-url').value,
          epay_pid: document.getElementById('pl-pid').value, epay_key: document.getElementById('pl-key').value } });
          C.toast('易支付配置已保存'); await C.renderPage('plans'); } catch (err) { C.toast(err.message, true); }
      });
      document.getElementById('pl-create').onclick = () => {
        // 管理员页面没有「充值」表单（pl-* 输入只在普通用户侧渲染），
        // 旧代码无条件从 pl-* 复制值会因元素不存在抛错，导致弹窗打不开。
        // 这里只做「重置为默认值」，不再跨表单取值。
        document.getElementById('pcm-name').value = '';
        document.getElementById('pcm-price').value = '9.9';
        document.getElementById('pcm-days').value = '30';
        document.getElementById('pcm-domain').value = '3';
        document.getElementById('pcm-node').value = '0';
        document.getElementById('pcm-rule').value = '10';
        document.getElementById('pcm-traffic').value = '1024';
        document.getElementById('plan-create-modal').style.display = 'flex';
      };
      box.querySelectorAll('[data-edit-plan]').forEach(b => b.onclick = () => {
        const p = adminPlans.find(x => x.id === Number(b.dataset.editPlan));
        if (p) window.openPlanEditor(p);
      });
      box.querySelectorAll('[data-del-plan]').forEach(b => b.onclick = async () => {
        if (!confirm('删除该套餐？')) return;
        try { await C.api('/admin/plans/' + b.dataset.delPlan, { method: 'DELETE' }); await C.renderPage('plans'); }
        catch (err) { C.toast(err.message, true); }
      });
    }
  };
})();
