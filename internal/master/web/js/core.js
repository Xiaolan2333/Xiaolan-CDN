/* CDN 控制台核心：共享状态、工具函数、登录鉴权、页面路由与按需加载。 */
(() => {
  'use strict';

  const main = document.getElementById('main');
  const toastEl = document.getElementById('toast');

  const CDN = {
    API: '/api/v1',
    main,
    token: localStorage.getItem('cdn_token') || '',
    currentUser: null,
    page: document.body.dataset.page || 'overview',
    domains: [],
    globalCname: '',
    selectedDomainId: null,
    detailTab: 'basic',
    logSearch: '',
    logPage: 1,
    logSize: 25,
    logDomain: '',
    pages: {},
    loadedStyles: new Set(),
    loadedScripts: new Set(),
  };
  window.CDN = CDN;

  CDN.esc = (v) => String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  CDN.fmtNum = (n) => (Number(n) || 0).toLocaleString('zh-CN');
  CDN.fmtBytes = (n) => {
    n = Number(n) || 0;
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(n >= 100 ? 0 : 1) + ' ' + units[i];
  };
  CDN.fmtTime = (v) => {
    if (!v) return '-';
    const d = new Date(v);
    return isNaN(d.getTime()) ? String(v) : d.toLocaleString('zh-CN', { hour12: false });
  };
  CDN.statusTag = (s) => {
    const cls = s === 'online' || s === 'done' || s === 'paid' ? 'green' :
      (s === 'failed' || s === 'offline' ? 'red' : 'amber');
    return '<span class="tag ' + cls + '">' + CDN.esc(s) + '</span>';
  };
  CDN.card = (label, value, hint) => '<div class="card"><div class="label">' + CDN.esc(label) +
    '</div><div class="value">' + CDN.esc(value) + '</div>' +
    (hint ? '<div class="hint">' + CDN.esc(hint) + '</div>' : '') + '</div>';
  CDN.head = (title, sub, extra) => '<div class="page-head"><div><h1>' + CDN.esc(title) + '</h1>' +
    (sub ? '<div class="sub">' + CDN.esc(sub) + '</div>' : '') + '</div><div>' + (extra || '') + '</div></div>';
  CDN.errorBlock = (e) => '<div class="error">' + CDN.esc((e && e.message) || e) + '</div>';
  CDN.boolSel = (id, val) => '<select id="' + id + '"><option value="1"' + (val ? ' selected' : '') +
    '>开启</option><option value="0"' + (!val ? ' selected' : '') + '>关闭</option></select>';
  CDN.optSel = (id, options, val) => '<select id="' + id + '">' + options.map(o =>
    '<option value="' + o[0] + '"' + (o[0] === val ? ' selected' : '') + '>' + CDN.esc(o[1]) + '</option>').join('') + '</select>';

  // 分页条：上一页 / 页码 / 下一页 / 每页条数。
  // info 需要包含 page、pages、size、total（pages 至少为 1）。
  CDN.pager = (info, sizeOptions) => {
    const page = Math.max(1, Number(info.page) || 1);
    const pages = Math.max(1, Number(info.pages) || 1);
    const total = Number(info.total) || 0;
    const sizes = sizeOptions || [10, 25, 50, 100];
    const btn = (label, target, disabled, extra) => '<button type="button" class="btn sm pager-btn' +
      (extra ? ' ' + extra : '') + '" data-page="' + target + '"' + (disabled ? ' disabled' : '') + '>' + label + '</button>';
    // 页码窗口：始终包含首尾页，当前页前后各 2 页，间隔用省略号。
    const nums = new Set([1, pages]);
    for (let p = page - 2; p <= page + 2; p++) { if (p >= 1 && p <= pages) nums.add(p); }
    const sorted = [...nums].sort((a, b) => a - b);
    let pageBtns = '';
    let prev = 0;
    sorted.forEach(p => {
      if (prev && p - prev > 1) pageBtns += '<span class="pager-gap">…</span>';
      pageBtns += '<button type="button" class="btn sm pager-btn' + (p === page ? ' active' : '') +
        '" data-page="' + p + '">' + p + '</button>';
      prev = p;
    });
    return '<div class="pager">' +
      '<div class="pager-info">共 ' + CDN.fmtNum(total) + ' 条 · 第 ' + page + ' / ' + pages + ' 页</div>' +
      '<div class="pager-nav">' +
        btn('上一页', page - 1, page <= 1) +
        pageBtns +
        btn('下一页', page + 1, page >= pages) +
      '</div>' +
      '<div class="pager-size"><label>每页</label>' +
        '<select class="pager-size-sel">' + sizes.map(s =>
          '<option value="' + s + '"' + (s === (Number(info.size) || sizes[0]) ? ' selected' : '') + '>' + s + ' 条</option>').join('') +
        '</select></div>' +
      '</div>';
  };
  // 绑定分页事件：翻页回调 (page) 与改条数回调 (size)。
  CDN.bindPager = (root, onPage, onSize) => {
    if (!root) return;
    root.querySelectorAll('.pager-btn[data-page]').forEach(b => {
      b.addEventListener('click', () => {
        if (b.disabled || b.classList.contains('active')) return;
        onPage(parseInt(b.dataset.page, 10) || 1);
      });
    });
    const sel = root.querySelector('.pager-size-sel');
    if (sel) sel.addEventListener('change', () => onSize(parseInt(sel.value, 10) || 10));
  };

  let toastTimer = null;
  CDN.toast = (msg, isErr) => {
    toastEl.textContent = msg;
    toastEl.className = 'toast show' + (isErr ? ' err' : '');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastEl.className = 'toast'; }, 2600);
  };

  CDN.api = async (path, options = {}) => {
    const opts = Object.assign({ method: 'GET', headers: {} }, options);
    opts.headers = Object.assign({ 'Authorization': 'Bearer ' + CDN.token }, opts.headers);
    if (opts.body && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(CDN.API + path, opts);
    if (resp.status === 204 || resp.status === 304) return null;
    let data;
    try { data = await resp.json(); } catch (_) { data = null; }
    if (!resp.ok) {
      const msg = (data && data.error) || resp.statusText || '请求失败';
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  };

  CDN.loadDomains = async () => {
    const data = await CDN.api('/domains');
    CDN.domains = data.domains || [];
    CDN.globalCname = data.cname || '';
    return CDN.domains;
  };

  CDN.patchSettings = async (patch) => {
    const st = await CDN.api('/domains/' + CDN.selectedDomainId + '/settings');
    return CDN.api('/domains/' + CDN.selectedDomainId + '/settings', {
      method: 'PUT', body: Object.assign({}, st, patch),
    });
  };

  function showLogin(show) {
    document.getElementById('login-overlay').style.display = show ? 'flex' : 'none';
    if (show) setTimeout(() => document.getElementById('login-user').focus(), 50);
  }

  function applyUser(u) {
    CDN.currentUser = u;
    const info = document.getElementById('user-info');
    info.textContent = u ? u.username + (u.role === 'admin' ? ' · 管理员' : ' · 用户') : '未登录';
    info.className = 'status ' + (u ? 'ok' : 'bad');
    document.querySelectorAll('.admin-only').forEach(el => {
      el.style.display = u && u.role === 'admin' ? '' : 'none';
    });
  }
  CDN.applyUser = applyUser;
  CDN.showLogin = showLogin;

  // 任一弹窗打开时锁定背景滚动，避免移动端在弹窗下方误滚动页面。
  (() => {
    const overlays = Array.from(document.querySelectorAll('.login-overlay'));
    if (!overlays.length) return;
    const syncLock = () => {
      const open = overlays.some(el => el.style.display && el.style.display !== 'none');
      document.body.classList.toggle('modal-open', open);
    };
    overlays.forEach(el => {
      new MutationObserver(syncLock).observe(el, { attributes: true, attributeFilter: ['style'] });
    });
    syncLock();
  })();

  // 移动端导航：窄屏下将侧栏收起为抽屉，避免导航占用首屏空间。
  (() => {
    const nav = document.getElementById('nav');
    const topbar = document.querySelector('.topbar');
    const brand = topbar && topbar.querySelector('.brand');
    if (!nav || !brand) return;

    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'mobile-nav-toggle';
    toggle.setAttribute('aria-label', '打开导航菜单');
    toggle.setAttribute('aria-controls', 'nav');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.innerHTML = '<span></span><span></span><span></span>';
    brand.insertBefore(toggle, brand.firstChild);

    const backdrop = document.createElement('div');
    backdrop.className = 'nav-backdrop';
    backdrop.setAttribute('aria-hidden', 'true');
    document.body.appendChild(backdrop);

    const isMobile = () => window.matchMedia('(max-width: 760px)').matches;
    const setOpen = (open) => {
      if (!isMobile()) open = false;
      nav.classList.toggle('open', open);
      document.body.classList.toggle('nav-open', open);
      toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggle.setAttribute('aria-label', open ? '关闭导航菜单' : '打开导航菜单');
      if (open) {
        const active = nav.querySelector('a.active') || nav.querySelector('a');
        if (active) setTimeout(() => active.focus(), 60);
      }
    };

    toggle.addEventListener('click', () => setOpen(!nav.classList.contains('open')));
    backdrop.addEventListener('click', () => setOpen(false));
    nav.addEventListener('click', (e) => {
      if (e.target && e.target.closest && e.target.closest('a')) setOpen(false);
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && nav.classList.contains('open')) {
        setOpen(false);
        toggle.focus();
      }
    });
    window.addEventListener('resize', () => { if (!isMobile()) setOpen(false); });
  })();


  CDN.verifyToken = async () => {
    try {
      applyUser(await CDN.api('/auth/me'));
      return true;
    } catch (e) {
      applyUser(null);
      showLogin(true);
      return false;
    }
  };

  // 多页模式：页面切换直接跳转独立 HTML；同页刷新只重绘内容。
  // 面板路径可配置，从当前 location 推导前缀，避免硬编码 /admin。
  CDN.basePath = (() => {
    const path = location.pathname;
    const slash = path.lastIndexOf('/');
    return slash > 0 ? path.slice(0, slash) : '';
  })();

  // 给所有数据表加统一的横向滚动容器，移动端表格不会被压缩到不可读。
  (() => {
    const applyTableWidth = (table) => {
      const cols = Number(table.dataset.cols) || 0;
      if (cols > 2 && window.matchMedia('(max-width: 760px)').matches) {
        table.style.minWidth = Math.min(1180, Math.max(540, cols * 118)) + 'px';
      } else {
        table.style.removeProperty('min-width');
      }
    };
    const enhanceTables = () => {
      document.querySelectorAll('table').forEach((table) => {
        if (!table.dataset.cols) {
          const cols = table.querySelectorAll('thead th').length ||
            (table.rows && table.rows[0] ? table.rows[0].cells.length : 0);
          table.dataset.cols = String(cols || 1);
        }
        applyTableWidth(table);
        const parent = table.parentElement;
        if (parent && parent.classList.contains('table-scroll')) {
          parent.tabIndex = Number(table.dataset.cols) > 2 ? 0 : -1;
          return;
        }
        const wrap = document.createElement('div');
        wrap.className = 'table-scroll';
        wrap.tabIndex = Number(table.dataset.cols) > 2 ? 0 : -1;
        parent.insertBefore(wrap, table);
        wrap.appendChild(table);
      });
    };
    let scheduled = false;
    const scheduleEnhance = () => {
      if (scheduled) return;
      scheduled = true;
      requestAnimationFrame(() => { scheduled = false; enhanceTables(); });
    };
    new MutationObserver(scheduleEnhance).observe(document.body, { childList: true, subtree: true });
    window.addEventListener('resize', scheduleEnhance);
    enhanceTables();
  })();

  CDN.renderPage = async (name) => {
    if (name !== CDN.page) {
      location.href = (CDN.basePath || '') + '/' + name + '.html';
      return;
    }
    try {
      if (CDN.pages[name]) await CDN.pages[name]();
    } catch (e) {
      main.innerHTML = CDN.head(name) + CDN.errorBlock(e);
    }
  };

  document.querySelectorAll('#nav a').forEach(a => {
    a.classList.toggle('active', a.dataset.page === CDN.page);
  });

  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const box = document.getElementById('login-error');
    box.style.display = 'none';
    try {
      const data = await CDN.api('/auth/login', { method: 'POST', body: {
        username: document.getElementById('login-user').value.trim(),
        password: document.getElementById('login-pass').value,
      }});
      CDN.token = data.token;
      localStorage.setItem('cdn_token', CDN.token);
      applyUser(data.user);
      showLogin(false);
      CDN.toast('登录成功');
      await CDN.renderPage('overview');
    } catch (err) {
      box.textContent = err.message;
      box.style.display = '';
    }
  });

  document.getElementById('btn-logout').onclick = async () => {
    try { await CDN.api('/auth/logout', { method: 'POST' }); } catch (_) { }
    CDN.token = '';
    localStorage.removeItem('cdn_token');
    applyUser(null);
    showLogin(true);
  };

  document.getElementById('btn-pwd').onclick = () => {
    if (!CDN.currentUser || (CDN.currentUser.role === 'admin' && CDN.currentUser.id === 0)) {
      CDN.toast('内置管理员令牌不支持改密，请创建用户账号', true);
      return;
    }
    document.getElementById('pwd-overlay').style.display = 'flex';
  };
  document.getElementById('pwd-cancel').onclick = () => {
    document.getElementById('pwd-overlay').style.display = 'none';
  };
  document.getElementById('pwd-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await CDN.api('/auth/password', { method: 'POST', body: {
        old_password: document.getElementById('pwd-old').value,
        new_password: document.getElementById('pwd-new').value,
      }});
      document.getElementById('pwd-overlay').style.display = 'none';
      CDN.toast('密码已修改');
    } catch (err) { CDN.toast(err.message, true); }
  });

  setInterval(() => {
    if (!CDN.currentUser) return;
    if (CDN.page === 'overview' || CDN.page === 'nodes' || CDN.page === 'cache-ops' || CDN.page === 'dns-failover') CDN.renderPage(CDN.page);
  }, 15000);

  document.addEventListener('DOMContentLoaded', () => {
    CDN.verifyToken().then(ok => { if (ok) CDN.renderPage(CDN.page); });
  });
})();
