(() => {
  'use strict';
  const C = window.CDN;

  const faviconHint = (info) => {
    if (!info || !info.favicon_custom) return '当前使用内置默认图标。支持 ICO 或 PNG，建议 32×32 或 64×64，不超过 512KB。';
    const kb = ((Number(info.favicon_size) || 0) / 1024).toFixed(1);
    return '当前使用自定义图标（' + (info.favicon_type === 'image/png' ? 'PNG' : 'ICO') + '，' + kb + 'KB）。';
  };

  C.pages.settings = async () => {
    const box = document.getElementById('settings-content');
    if (!C.currentUser || C.currentUser.role !== 'admin') {
      box.innerHTML = C.head('系统设置') + '<div class="error">仅管理员可修改面板设置</div>';
      return;
    }
    let panel;
    try { panel = await C.api('/admin/panel'); } catch (e) { box.innerHTML = C.errorBlock(e); return; }

    box.innerHTML = C.head('系统设置', '品牌、网站图标、面板路径、监听端口与 HTTPS') +
      '<div class="panel"><div class="panel-title">品牌与外观</div><form id="set-brand" class="form-row">' +
        '<div class="field"><label>左上角品牌文字</label><input id="p-brand-text" value="' + C.esc(panel.brand_text || 'Xiaolan-CDN') + '" placeholder="Xiaolan-CDN" maxlength="40">' +
        '<div class="hint">显示在控制台左上角、浏览器标题与登录框，留空使用默认「Xiaolan-CDN」。</div></div>' +
        '<div class="field"><label>左上角徽标文字</label><input id="p-brand-badge" value="' + C.esc(panel.brand_badge || '') + '" placeholder="V0.2.0，留空则不显示" maxlength="16">' +
        '<div class="hint">品牌文字右侧的小标记，例如 V0.2.0、MASTER、生产环境；留空则隐藏。</div></div>' +
        '<button class="btn primary" type="submit">保存品牌设置</button></form>' +
        '<div class="favicon-row">' +
          '<div class="favicon-preview"><img id="p-favicon-img" src="' + (C.basePath || '/admin') + '/favicon.ico?v=' + C.esc((panel.favicon && panel.favicon.favicon_version) || 'default') + '" alt="网站图标"></div>' +
          '<div class="favicon-meta"><div class="favicon-title">网站图标（Favicon）</div>' +
            '<div class="hint" id="p-favicon-hint">' + faviconHint(panel.favicon) + '</div>' +
            '<div class="favicon-actions"><input type="file" id="p-favicon-file" accept=".ico,.png,image/x-icon,image/png" hidden>' +
            '<button class="btn" type="button" id="p-favicon-pick">选择图标</button>' +
            '<button class="btn" type="button" id="p-favicon-reset">恢复默认</button></div>' +
          '</div>' +
        '</div></div>' +

      '<div class="panel"><div class="panel-title">Web 控制台</div><form id="set-panel" class="form-row">' +
        '<div class="field"><label>面板路径</label><input id="p-path" value="' + C.esc(panel.path || '/admin') + '" placeholder="/admin">' +
        '<div class="hint">必须以 / 开头，仅支持字母、数字、下划线、中划线。</div></div>' +
        '<div class="field"><label>面板端口</label><input id="p-port" value="' + C.esc(panel.port || '') + '" placeholder="留空表示与主控同端口">' +
        '<div class="hint">修改端口后需重启主控生效。</div></div>' +
        '<div class="field"><label>面板标题</label><input id="p-title" value="' + C.esc(panel.title || '') + '" placeholder="Xiaolan-CDN"></div>' +
        '<div class="field"><label>启用 HTTPS</label>' + C.boolSel('p-https', panel.https) + '</div>' +
        '<button class="btn primary" type="submit">保存面板设置</button></form>' +
        '<div class="sub" style="margin-top:8px">当前证书：' + (panel.has_cert ? C.esc(panel.cert_domain || '已配置') : '未配置') + '</div></div>' +

      '<div class="panel"><div class="panel-title">5 秒盾页面</div><form id="set-shield" class="form-row">' +
        '<div class="field shield-field"><label>默认盾页面 HTML</label>' +
          '<textarea id="p-shield" rows="8" spellcheck="false" placeholder="留空使用内置等待页">' + C.esc(panel.shield_page || '') + '</textarea>' +
          '<div class="hint">支持 <code>{url}</code>（原请求地址）与 <code>{wait}</code>（等待秒数，默认 5）。' +
          '若页面中没有 <code>&lt;script&gt;</code>，系统会自动追加跳转脚本；站点可在「站点管理 → 安全」中单独覆盖此页面。</div>' +
          '<div class="shield-actions">' +
            '<button class="btn" type="button" data-shield-insert="{url}">插入 {url}</button>' +
            '<button class="btn" type="button" data-shield-insert="{wait}">插入 {wait}</button>' +
            '<button class="btn" type="button" id="p-shield-template">插入示例模板</button>' +
            '<button class="btn" type="button" id="p-shield-preview">预览</button>' +
          '</div></div>' +
        '<button class="btn primary" type="submit">保存盾页面</button></form>' +
        '<div class="sub" style="margin-top:8px">保存后立即下发到全部在线节点（无需重启）；未设置时使用内置默认页面。</div>' +
        '<div id="p-shield-preview-box" class="shield-preview" style="display:none">' +
          '<div class="shield-preview-bar"><span>预览（{url} 已替换为当前站点示例地址）</span>' +
          '<button class="btn sm" type="button" id="p-shield-preview-close">关闭</button></div>' +
          '<iframe id="p-shield-preview-frame" sandbox="allow-scripts" title="5 秒盾页面预览"></iframe></div></div>' +

      '<div class="panel"><div class="panel-title">回源默认值</div><form id="set-origin-default" class="form-row">' +
        '<div class="field"><label>默认回源 Host 重写</label><input id="p-default-rewrite" value="' + C.esc(panel.default_host_rewrite || '') + '" placeholder="例如 www.example.com">' +
        '<div class="hint">站点未在「回源配置」中单独设置 Host 重写时使用该值（同时作为 TLS SNI）。' +
        '源站按 SNI 绑定证书/虚拟主机（strict SNI）时可在这里统一填写源站证书对应的域名，无需逐站点配置；留空表示不启用。</div></div>' +
        '<button class="btn primary" type="submit">保存回源默认值</button></form>' +
        '<div class="sub" style="margin-top:8px">保存后立即随配置快照下发到全部在线节点；站点自己的 Host 重写优先。</div></div>' +

      '<div class="panel"><div class="panel-title">面板 HTTPS 证书</div><form id="set-cert" class="form-row">' +
        '<div class="field"><label>证书 PEM（.crt / .pem）</label><input type="file" id="p-cert-file" accept=".pem,.crt,.cer">' +
        '<textarea id="p-cert" rows="5" placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea></div>' +
        '<div class="field"><label>私钥 PEM（.key / .pem）</label><input type="file" id="p-key-file" accept=".pem,.key">' +
        '<textarea id="p-key" rows="5" placeholder="-----BEGIN PRIVATE KEY-----" spellcheck="false"></textarea></div>' +
        '<button class="btn primary" type="submit">上传并启用</button>' +
        '<div class="hint">保存后需重启主控生效；证书需与面板访问域名匹配。</div></form></div>';

    document.getElementById('set-origin-default').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await C.api('/admin/panel', { method: 'PUT', body: {
          default_host_rewrite: document.getElementById('p-default-rewrite').value.trim(),
        }});
        C.toast('回源默认值已保存'); await C.renderPage('settings');
      } catch (err) { C.toast(err.message, true); }
    });

    document.getElementById('set-brand').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await C.api('/admin/panel', { method: 'PUT', body: {
          brand_text: document.getElementById('p-brand-text').value.trim(),
          brand_badge: document.getElementById('p-brand-badge').value.trim(),
        }});
        C.toast('品牌设置已保存，刷新页面后生效');
      } catch (err) { C.toast(err.message, true); }
    });

    // 网站图标：选中文件后读为 Base64 上传，成功后立即刷新预览与页面图标。
    const faviconFile = document.getElementById('p-favicon-file');
    const readAsDataURL = (file) => new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ''));
      reader.onerror = () => reject(new Error('读取图标文件失败'));
      reader.readAsDataURL(file);
    });
    const refreshFavicon = (version) => {
      const href = (C.basePath || '/admin') + '/favicon.ico?v=' + encodeURIComponent(version || Date.now());
      let link = document.querySelector('link[rel="icon"]');
      if (!link) {
        link = document.createElement('link');
        link.rel = 'icon';
        document.head.appendChild(link);
      }
      link.href = href;
      const img = document.getElementById('p-favicon-img');
      if (img) img.src = href;
    };

    document.getElementById('p-favicon-pick').addEventListener('click', () => faviconFile.click());
    faviconFile.addEventListener('change', async () => {
      const file = faviconFile.files && faviconFile.files[0];
      if (!file) return;
      if (file.size > 512 * 1024) { C.toast('图标不能超过 512KB', true); faviconFile.value = ''; return; }
      try {
        const dataUrl = await readAsDataURL(file);
        const out = await C.api('/admin/favicon', { method: 'PUT', body: { data: dataUrl } });
        refreshFavicon(out.version);
        document.getElementById('p-favicon-hint').textContent =
          '当前使用自定义图标（' + (out.type === 'image/png' ? 'PNG' : 'ICO') + '，' + (out.size / 1024).toFixed(1) + 'KB）。';
        C.toast('网站图标已更新');
      } catch (err) { C.toast(err.message, true); }
      faviconFile.value = '';
    });

    document.getElementById('p-favicon-reset').addEventListener('click', async () => {
      try {
        await C.api('/admin/favicon', { method: 'DELETE' });
        refreshFavicon('default');
        document.getElementById('p-favicon-hint').textContent =
          '当前使用内置默认图标。支持 ICO 或 PNG，建议 32×32 或 64×64，不超过 512KB。';
        C.toast('已恢复默认图标');
      } catch (err) { C.toast(err.message, true); }
    });

    document.getElementById('set-panel').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await C.api('/admin/panel', { method: 'PUT', body: {
          path: document.getElementById('p-path').value.trim(),
          port: document.getElementById('p-port').value.trim(),
          title: document.getElementById('p-title').value.trim(),
          https: document.getElementById('p-https').value === '1',
        }});
        C.toast('面板设置已保存，修改路径/端口/HTTPS 需重启主控');
        await C.renderPage('settings');
      } catch (err) { C.toast(err.message, true); }
    });

    // 5 秒盾页面：占位符插入、示例模板、保存与沙箱预览。
    const shieldArea = document.getElementById('p-shield');
    document.querySelectorAll('[data-shield-insert]').forEach(btn => {
      btn.addEventListener('click', () => {
        const token = btn.dataset.shieldInsert;
        const start = shieldArea.selectionStart ?? shieldArea.value.length;
        const end = shieldArea.selectionEnd ?? start;
        shieldArea.value = shieldArea.value.slice(0, start) + token + shieldArea.value.slice(end);
        shieldArea.focus();
        shieldArea.selectionStart = shieldArea.selectionEnd = start + token.length;
      });
    });

    const shieldTemplate = '<!doctype html><html><head><meta charset="utf-8">\n' +
      '<meta name="viewport" content="width=device-width,initial-scale=1">\n' +
      '<title>安全检查中</title>\n<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;' +
      'display:flex;align-items:center;justify-content:center;height:100vh;margin:0}' +
      '.box{text-align:center}h1{font-size:20px;margin:0 0 10px}p{color:#94a3b8;margin:0}</style></head>\n' +
      '<body><div class="box"><h1>正在检查您的浏览器</h1>\n<p>{wait} 秒后自动跳转</p></div>\n' +
      '<script>setTimeout(function(){location.replace("{url}");},' + '5000);</script>\n</body></html>';
    document.getElementById('p-shield-template').addEventListener('click', () => {
      if (shieldArea.value.trim() && !confirm('当前内容会被模板覆盖，继续？')) return;
      shieldArea.value = shieldTemplate;
      C.toast('已插入示例模板，可继续修改后保存');
    });

    document.getElementById('p-shield-preview').addEventListener('click', () => {
      const box = document.getElementById('p-shield-preview-box');
      const frame = document.getElementById('p-shield-preview-frame');
      let html = shieldArea.value.trim();
      const wait = 5;
      if (!html) {
        html = C.esc('留空将使用内置默认盾页面：5 秒后自动跳回原地址。');
        box.style.display = '';
        frame.srcdoc = '<!doctype html><meta charset="utf-8"><body style="font-family:system-ui;padding:24px;color:#616161">' +
          '当前未设置自定义页面，节点会使用内置默认等待页（等待 5 秒后自动跳转）。</body>';
        return;
      }
      // 与服务端 renderShieldPage 保持一致：先替换占位符，再在缺少 script 时补跳转。
      const target = "https://example.com/current/path?from=shield-preview";
      const escaped = JSON.stringify(target).slice(1, -1);
      html = html.split('{url}').join(escaped).split('{wait}').join(String(wait));
      if (html.indexOf('<script') === -1) {
        html += '<script>setTimeout(function(){location.replace(' + JSON.stringify(target) + ');},' + (wait * 1000) + ');<\/script>';
      }
      frame.srcdoc = html;
      box.style.display = '';
      C.toast('预览已加载（跳转会指向示例地址）');
    });
    document.getElementById('p-shield-preview-close').addEventListener('click', () => {
      document.getElementById('p-shield-preview-box').style.display = 'none';
      document.getElementById('p-shield-preview-frame').srcdoc = '';
    });

    document.getElementById('set-shield').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await C.api('/admin/panel', { method: 'PUT', body: {
          shield_page: shieldArea.value,
        }});
        C.toast('盾页面已保存并下发（节点下次心跳生效）');
      } catch (err) { C.toast(err.message, true); }
    });

    const readPEM = (inputId, targetId) => {
      const input = document.getElementById(inputId);
      input.addEventListener('change', () => {
        const file = input.files && input.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => { document.getElementById(targetId).value = String(reader.result || ''); };
        reader.readAsText(file);
      });
    };
    readPEM('p-cert-file', 'p-cert');
    readPEM('p-key-file', 'p-key');

    document.getElementById('set-cert').addEventListener('submit', async (e) => {
      e.preventDefault();
      const cert = document.getElementById('p-cert').value.trim();
      const key = document.getElementById('p-key').value.trim();
      if (!cert || !key) { C.toast('请填写证书与私钥 PEM', true); return; }
      try {
        await C.api('/admin/panel', { method: 'PUT', body: { cert_pem: cert, key_pem: key, https: true } });
        C.toast('面板证书已保存，重启主控后启用 HTTPS');
        await C.renderPage('settings');
      } catch (err) { C.toast(err.message, true); }
    });
  };
})();
