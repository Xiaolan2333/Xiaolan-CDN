(() => {
  'use strict';
  const C = window.CDN;

  document.getElementById('ucm-close').onclick = () => { document.getElementById('user-create-modal').style.display = 'none'; };
  window.openUserCreate = () => {
    document.getElementById('ucm-name').value = '';
    document.getElementById('ucm-pass').value = '';
    document.getElementById('ucm-role').value = 'user';
    document.getElementById('user-create-modal').style.display = 'flex';
  };
  document.getElementById('ucm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/users', { method: 'POST', body: {
        username: document.getElementById('ucm-name').value.trim(),
        password: document.getElementById('ucm-pass').value,
        role: document.getElementById('ucm-role').value,
      }});
      document.getElementById('user-create-modal').style.display = 'none';
      C.toast('用户已创建'); await C.renderPage('users');
    } catch (err) { C.toast(err.message, true); }
  });

  let editingUserId = null;
  document.getElementById('uem-close').onclick = () => { document.getElementById('user-edit-modal').style.display = 'none'; };
  window.openUserEditor = (u) => {
    editingUserId = u.id;
    document.getElementById('uem-name').value = u.username;
    document.getElementById('uem-role').value = u.role;
    document.getElementById('uem-pass').value = '';
    document.getElementById('user-edit-modal').style.display = 'flex';
  };
  document.getElementById('uem-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await C.api('/users/' + editingUserId, { method: 'PUT', body: {
        username: document.getElementById('uem-name').value.trim(),
        role: document.getElementById('uem-role').value,
        password: document.getElementById('uem-pass').value,
      }});
      document.getElementById('user-edit-modal').style.display = 'none';
      C.toast('用户已更新'); await C.renderPage('users');
    } catch (err) { C.toast(err.message, true); }
  });

  document.getElementById('upm-close').onclick = () => { document.getElementById('user-plan-modal').style.display = 'none'; };
  document.getElementById('ubm-close').onclick = () => { document.getElementById('user-balance-modal').style.display = 'none'; };
  document.getElementById('upm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const modal = document.getElementById('user-plan-modal');
    const expiry = document.getElementById('upm-expiry').value;
    try {
      await C.api('/users/' + modal.dataset.user + '/plan', { method: 'PUT', body: {
        plan_id: Number(document.getElementById('upm-plan').value),
        expires_at: expiry ? new Date(expiry).toISOString() : '' } });
      modal.style.display = 'none';
      C.toast('用户套餐已设置'); await C.renderPage('users');
    } catch (err) { C.toast(err.message, true); }
  });
  document.getElementById('ubm-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const modal = document.getElementById('user-balance-modal');
    try {
      await C.api('/users/' + modal.dataset.user + '/balance', { method: 'PUT', body: {
        balance: parseFloat(document.getElementById('ubm-balance').value) || 0,
        remark: document.getElementById('ubm-remark').value } });
      modal.style.display = 'none';
      C.toast('用户余额已设置'); await C.renderPage('users');
    } catch (err) { C.toast(err.message, true); }
  });

  C.pages.users = async () => {
    const box = document.getElementById('users-content');
    let users = [], allPlans = [];
    try {
      users = (await C.api('/users')).users || [];
      allPlans = (await C.api('/admin/plans')).plans || [];
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    let html = C.head('用户管理', '管理员可创建用户、调整角色与套餐余额；用户只能管理自己的站点',
      '<button class="btn primary" id="us-create">新建用户</button>');
    html += '<div class="panel"><table><thead><tr><th>ID</th><th>账号</th><th>角色</th><th>余额</th><th>创建时间</th><th>操作</th></tr></thead><tbody>' +
      users.map(u => '<tr><td>' + u.id + '</td><td>' + C.esc(u.username) + '</td><td>' +
        (u.role === 'admin' ? '<span class="tag blue">管理员</span>' : '<span class="tag gray">用户</span>') +
        '</td><td>¥' + C.esc((u.balance || 0).toFixed(2)) + '</td><td class="nowrap">' + C.esc(C.fmtTime(u.created_at)) + '</td><td class="actions">' +
        '<button class="btn sm" data-edit-user="' + u.id + '">编辑</button>' +
        '<button class="btn sm primary" data-set-plan="' + u.id + '">套餐</button>' +
        '<button class="btn sm primary" data-set-balance="' + u.id + '">余额</button>' +
        '<button class="btn sm" data-role-user="' + u.id + '">设为用户</button>' +
        '<button class="btn sm" data-role-admin="' + u.id + '">设为管理员</button>' +
        '<button class="btn sm danger" data-del-user="' + u.id + '">删除</button></td></tr>').join('') + '</tbody></table></div>';
    box.innerHTML = html;
    document.getElementById('us-create').onclick = window.openUserCreate;
    box.querySelectorAll('[data-role-user], [data-role-admin]').forEach(b => b.onclick = async () => {
      const id = b.dataset.roleUser || b.dataset.roleAdmin;
      const role = b.dataset.roleUser ? 'user' : 'admin';
      try { await C.api('/users/' + id + '/role', { method: 'PUT', body: { role } }); C.toast('角色已更新'); await C.renderPage('users'); }
      catch (err) { C.toast(err.message, true); }
    });
    box.querySelectorAll('[data-edit-user]').forEach(b => b.onclick = () => {
      const u = users.find(x => x.id === Number(b.dataset.editUser));
      if (u) window.openUserEditor(u);
    });
    box.querySelectorAll('[data-set-plan]').forEach(b => b.onclick = () => {
      document.getElementById('upm-plan').innerHTML = allPlans.map(p => '<option value="' + p.id + '">' + C.esc(p.name) + '</option>').join('');
      document.getElementById('upm-expiry').value = '';
      document.getElementById('user-plan-modal').dataset.user = b.dataset.setPlan;
      document.getElementById('user-plan-modal').style.display = 'flex';
    });
    box.querySelectorAll('[data-set-balance]').forEach(b => b.onclick = () => {
      const u = users.find(x => x.id === Number(b.dataset.setBalance));
      document.getElementById('ubm-balance').value = u ? u.balance : 0;
      document.getElementById('ubm-remark').value = '';
      document.getElementById('user-balance-modal').dataset.user = b.dataset.setBalance;
      document.getElementById('user-balance-modal').style.display = 'flex';
    });
    box.querySelectorAll('[data-del-user]').forEach(b => b.onclick = async () => {
      if (!confirm('确定删除该用户？其站点将变为未归属。')) return;
      try { await C.api('/users/' + b.dataset.delUser, { method: 'DELETE' }); C.toast('用户已删除'); await C.renderPage('users'); }
      catch (err) { C.toast(err.message, true); }
    });
  };
})();
