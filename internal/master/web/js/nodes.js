(() => {
  'use strict';
  const C = window.CDN;

  const splitAddress = (address) => {
    const parts = String(address || '').split(':');
    return { ip: parts[0] || '', port: parts.slice(1).join(':') || '' };
  };
  const displayName = (n) => (n && (n.display_name || n.name)) || '-';
  // 字节 → MB（整数，便于编辑；0 表示节点默认）。
  const toMB = (bytes) => (bytes > 0 ? Math.round(bytes / 1048576) : 0);
  const fromMB = (mb) => {
    const n = parseInt(mb, 10) || 0;
    return n > 0 ? n * 1048576 : 0;
  };

  let editingNodeId = null;
  document.getElementById('nem-close').onclick = () => { document.getElementById('node-edit-modal').style.display = 'none'; };
  window.openNodeEditor = (n) => {
    editingNodeId = n.id;
    const addr = splitAddress(n.address);
    const adminAddr = splitAddress(n.admin_address || n.address);
    document.getElementById('nem-name').value = n.name || '';
    document.getElementById('nem-display').value = n.display_name || '';
    document.getElementById('nem-l2').checked = !!n.is_l2;
    document.getElementById('nem-ip').value = addr.ip;
    document.getElementById('nem-admin-port').value = adminAddr.port || '';
    document.getElementById('nem-max-object').value = toMB(n.max_object_bytes);
    document.getElementById('nem-max-total').value = toMB(n.max_total_bytes);
    document.getElementById('nem-token').value = '';
    document.getElementById('node-edit-modal').style.display = 'flex';
  };
  document.getElementById('nem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/nodes/' + editingNodeId, { method: 'PUT', body: {
        name: document.getElementById('nem-name').value.trim(),
        display_name: document.getElementById('nem-display').value.trim(),
        is_l2: document.getElementById('nem-l2').checked,
        ip: document.getElementById('nem-ip').value.trim(),
        admin_port: document.getElementById('nem-admin-port').value.trim(),
        max_object_bytes: fromMB(document.getElementById('nem-max-object').value),
        max_total_bytes: fromMB(document.getElementById('nem-max-total').value),
        token: document.getElementById('nem-token').value.trim(),
      }});
      document.getElementById('node-edit-modal').style.display = 'none';
      C.toast('节点已更新'); await C.renderPage('nodes');
    } catch (err) { C.toast(err.message, true); }
  });

  document.getElementById('node-modal-close').onclick = () => {
    document.getElementById('node-modal').style.display = 'none';
  };
  document.getElementById('node-add-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('na-id').value.trim() ||
      (window.crypto && crypto.randomUUID ? crypto.randomUUID().replace(/-/g, '').slice(0, 16) : 'node-' + Date.now());
    try {
      const created = await C.api('/nodes', { method: 'POST', body: { id,
        name: document.getElementById('na-name').value.trim(),
        display_name: document.getElementById('na-display').value.trim(),
        is_l2: document.getElementById('na-l2').checked,
        ip: document.getElementById('na-ip').value.trim(),
        admin_port: document.getElementById('na-admin-port').value.trim(),
        max_object_bytes: fromMB(document.getElementById('na-max-object').value),
        max_total_bytes: fromMB(document.getElementById('na-max-total').value),
        token: document.getElementById('na-token').value.trim(),
      } });
      document.getElementById('node-modal').style.display = 'none';
      C.toast('节点已添加，令牌: ' + (created.token || ''));
      await C.renderPage('nodes');
    } catch (err) { C.toast(err.message, true); }
  });

  C.pages.nodes = async () => {
    const box = document.getElementById('nodes-content');
    let nodes = [];
    try {
      nodes = (await C.api('/nodes')).nodes || [];
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    let html = C.head('节点控制', '主控每 5 秒轮询节点管理面采集状态并推送配置；节点不主动连接主控',
      '<button class="btn primary" id="nd-add">添加节点</button> <button class="btn" id="nd-refresh">刷新</button>');
    html += '<div class="panel">' + (nodes.length ? '<table><thead><tr><th>显示名称</th><th>类型</th><th>通信令牌</th><th>IP</th><th>端口</th><th>单文件上限</th><th>总容量上限</th><th>状态</th><th>最后心跳</th><th>操作</th></tr></thead><tbody>' +
      nodes.map(n => {
        const addr = splitAddress(n.address);
        const obj = n.max_object_bytes > 0 ? C.fmtBytes(n.max_object_bytes) : '节点默认';
        const total = n.max_total_bytes > 0 ? C.fmtBytes(n.max_total_bytes) : '节点默认';
        return '<tr><td>' + C.esc(displayName(n)) + '</td>' +
          '<td>' + (n.is_l2 ? '<span class="tag blue">L2</span>' : '<span class="tag gray">边缘</span>') + '</td>' +
          '<td class="mono node-token" title="' + C.esc(n.token || '') + '">' + C.esc(n.token || '-') + '</td>' +
          '<td class="mono">' + C.esc(addr.ip || '-') + '</td><td class="mono">' + C.esc(addr.port || '-') + '</td>' +
          '<td class="nowrap">' + C.esc(obj) + '</td><td class="nowrap">' + C.esc(total) + '</td>' +
          '<td>' + C.statusTag(n.status) + '</td><td class="nowrap">' + C.esc(C.fmtTime(n.last_heartbeat)) + '</td>' +
          '<td class="actions"><button class="btn sm" data-edit-node="' + C.esc(n.id) + '">编辑</button>' +
          '<button class="btn sm danger" data-del-node="' + C.esc(n.id) + '">移除</button></td></tr>';
      }).join('') + '</tbody></table>' : '<div class="empty">暂无节点</div>') + '</div>';
    box.innerHTML = html;
    box.querySelectorAll('[data-edit-node]').forEach(b => b.onclick = () => {
      const n = nodes.find(x => x.id === b.dataset.editNode);
      if (n) window.openNodeEditor(n);
    });
    document.getElementById('nd-add').onclick = () => {
      document.getElementById('na-id').value = '';
      document.getElementById('na-name').value = '';
      document.getElementById('na-display').value = '';
      document.getElementById('na-l2').checked = false;
      document.getElementById('na-ip').value = '127.0.0.1';
      document.getElementById('na-admin-port').value = '';
      document.getElementById('na-max-object').value = '0';
      document.getElementById('na-max-total').value = '0';
      document.getElementById('na-token').value = '';
      document.getElementById('node-modal').style.display = 'flex';
    };
    document.getElementById('nd-refresh').onclick = () => C.renderPage('nodes');
    box.querySelectorAll('[data-del-node]').forEach(b => b.onclick = async () => {
      if (!confirm('确定移除该节点？节点下次心跳会重新注册。')) return;
      try { await C.api('/nodes/' + encodeURIComponent(b.dataset.delNode), { method: 'DELETE' }); C.toast('节点已移除'); await C.renderPage('nodes'); }
      catch (err) { C.toast(err.message, true); }
    });
  };
})();
