(async () => {
  'use strict';
  const C = window.CDN;

  // 证书详情弹窗：展示解析后的 X.509 信息，并允许管理员复制/下载 PEM。
  const esc = (v) => C.esc(v);
  const row = (label, value, cls) =>
    '<tr><th style="text-align:left;width:170px;color:var(--muted);font-weight:500;padding:6px 8px">' + esc(label) +
    '</th><td style="padding:6px 8px" class="' + (cls || '') + '">' + value + '</td></tr>';

  const copyText = async (text, okMsg) => {
    try {
      await navigator.clipboard.writeText(text);
      C.toast(okMsg || '已复制');
    } catch (_) {
      C.toast('浏览器拒绝剪贴板访问，请手动选择文本复制', true);
    }
  };

  const download = (name, text) => {
    const blob = new Blob([text], { type: 'application/x-pem-file' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const openCertView = async (domainID) => {
    const overlay = document.getElementById('cert-view-modal');
    const body = document.getElementById('cert-view-body');
    overlay.style.display = 'flex';
    body.innerHTML = '<div class="loading">正在读取证书…</div>';
    let d;
    try {
      d = await C.api('/certificates/' + encodeURIComponent(domainID));
    } catch (err) {
      body.innerHTML = C.errorBlock(err);
      return;
    }
    const days = d.days_remaining;
    const daysTag = days < 0 ? '<span class="tag red">已过期</span>'
      : days <= 30 ? '<span class="tag amber">' + days + ' 天后过期</span>'
      : '<span class="tag green">剩余 ' + days + ' 天</span>';
    const san = (d.dns_names || []).length
      ? (d.dns_names || []).map(n => '<span class="tag blue" style="margin:2px 4px 2px 0">' + esc(n) + '</span>').join('')
      : '<span class="sub">证书未声明 SAN</span>';
    const ocsp = (d.ocsp_servers || []).length
      ? (d.ocsp_servers || []).map(u => '<div class="mono">' + esc(u) + '</div>').join('')
      : '<span class="sub">未声明</span>';
    const crl = (d.crl_distribution || []).length
      ? (d.crl_distribution || []).map(u => '<div class="mono">' + esc(u) + '</div>').join('')
      : '<span class="sub">未声明</span>';

    let html = '<div class="panel"><table class="cert-detail">';
    html += row('站点', esc(d.domain));
    html += row('来源', d.source === 'custom' ? '自定义证书（不自动续期）' : 'ACME 自动签发');
    html += row('状态', daysTag);
    html += row('生效时间', esc(C.fmtTime(d.issued_at)));
    html += row('到期时间', esc(C.fmtTime(d.expires_at)));
    html += row('自动续签', d.auto_renew
      ? '<span class="tag green">已启用</span> <span class="sub">剩余有效期小于 ' + d.renew_days + ' 天时续签</span>'
      : '<span class="tag gray">不续签</span> <span class="sub">自定义证书需手动更新</span>');    html += row('主题 (Subject)', '<span class="mono">' + esc(d.subject || '—') + '</span>');
    html += row('颁发者 (Issuer)', '<span class="mono">' + esc(d.issuer_name || '—') + '</span>');
    html += row('通用名 (CN)', '<span class="mono">' + esc(d.common_name || '—') + '</span>');
    html += row('覆盖域名 (SAN)', san);
    html += row('证书链', d.chain_length + ' 张' + (d.self_signed ? '（自签名）' : '') +
      (d.is_ca ? ' <span class="tag amber">CA 证书</span>' : ''));
    html += row('序列号', '<span class="mono">' + esc(d.serial_number || '—') + '</span>');
    html += row('签名算法', esc(d.signature_alg || '—'));
    html += row('公钥', esc(d.key_type || '—') + (d.key_bits ? ' / ' + d.key_bits + ' 位' : ''));
    html += row('SHA-1 指纹', '<span class="mono" style="word-break:break-all">' + esc(d.fingerprint_sha1 || '—') + '</span>');
    html += row('SHA-256 指纹', '<span class="mono" style="word-break:break-all">' + esc(d.fingerprint_sha256 || '—') + '</span>');
    html += row('OCSP 地址', ocsp);
    html += row('CRL 分发点', crl);
    html += '</table></div>';

    if (d.cert_pem) {
      html += '<div class="panel"><div class="panel-title">证书 PEM（含链）</div>' +
        '<textarea id="cv-cert" class="mono" rows="8" readonly spellcheck="false"></textarea>' +
        '<div class="cert-actions" style="margin-top:8px">' +
        '<button class="btn sm" type="button" id="cv-cert-copy">复制证书</button>' +
        '<button class="btn sm" type="button" id="cv-cert-download">下载 .pem</button></div></div>';
    }
    if (d.key_pem) {
      html += '<div class="panel"><div class="panel-title">私钥 PEM <span class="tag red">敏感</span></div>' +
        '<div class="sub" style="margin-bottom:6px">私钥可用于该站点的独立部署，请妥善保管、勿泄露给无关人员。</div>' +
        '<textarea id="cv-key" class="mono" rows="6" readonly spellcheck="false"></textarea>' +
        '<div class="cert-actions" style="margin-top:8px">' +
        '<button class="btn sm" type="button" id="cv-key-copy">复制私钥</button>' +
        '<button class="btn sm" type="button" id="cv-key-download">下载 .key</button></div></div>';
    }
    if (!d.cert_pem) {
      html += '<div class="sub">该站点当前没有可导出的证书内容。</div>';
    }
    body.innerHTML = html;

    // 用 value 赋值而非拼接到 HTML，避免 PEM 中的特殊字符破坏页面结构。
    const certBox = document.getElementById('cv-cert');
    if (certBox) certBox.value = d.cert_pem;
    const keyBox = document.getElementById('cv-key');
    if (keyBox) keyBox.value = d.key_pem;

    const safeName = String(d.domain || 'certificate').replace(/[^a-zA-Z0-9._-]/g, '_');
    const on = (id, fn) => { const el = document.getElementById(id); if (el) el.onclick = fn; };
    on('cv-cert-copy', () => copyText(d.cert_pem, '证书已复制'));
    on('cv-cert-download', () => download(safeName + '.pem', d.cert_pem));
    on('cv-key-copy', () => copyText(d.key_pem, '私钥已复制'));
    on('cv-key-download', () => download(safeName + '.key', d.key_pem));
  };

  C.pages['cert-ca'] = async () => {
    const box = document.getElementById('cert-ca-content');
    try { await C.loadDomains(); } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    let certs = [], cfg, acmeConfigs = {}, activeProvider = 'letsencrypt';
    try { certs = (await C.api('/certificates')).certificates || []; } catch (e) { }
    let acmeData = {};
    try {
      acmeData = await C.api('/users/me/acme');
      // 新接口按服务商返回独立配置；兼容旧接口直接返回单条配置。
      acmeConfigs = acmeData.configs || {};
      // 不自动猜测 active provider；没有 active 时提示用户显式保存要启用的服务商。
      activeProvider = acmeData.active_provider || acmeData.provider || '';
      cfg = acmeConfigs[activeProvider] || acmeData || {};
      if (!cfg.provider) cfg.provider = activeProvider || Object.keys(acmeConfigs)[0] || 'letsencrypt';
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    const allDomainNames = C.domains.map(d => d.name);
    // ACME 通过 HTTP-01 校验，每个域名单独签发一张证书；通配符需 DNS 验证，只能手动上传。
    const issueDomainNames = C.domains.filter(d => !d.name.startsWith('*.')).map(d => d.name);
    const domainPicker = (id, names, emptyText) => {
      if (!names.length) return '<div class="domain-picker domain-picker-empty">' + C.esc(emptyText || '暂无可选站点') + '</div>';
      return '<div class="domain-picker" id="' + id + '">' +
        '<label class="domain-check domain-check-all"><input type="checkbox" data-domain-picker-all="' + id + '"> <b>全选</b>' +
        '<span class="sub" id="' + id + '-count">已选 0 个</span></label>' +
        '<div class="domain-check-grid">' + names.map(name =>
          '<label class="domain-check"><input type="checkbox" data-domain-picker="' + id + '" value="' + C.esc(name) + '">' +
          '<span>' + C.esc(name) + '</span></label>').join('') + '</div></div>';
    };
    const providers = [['letsencrypt', "Let's Encrypt（默认，无需 EAB）"], ['zerossl', 'ZeroSSL（需要 EAB）'], ['google', 'Google Trust Services（需要 EAB）']];
    const providerNames = { letsencrypt: "Let's Encrypt", zerossl: 'ZeroSSL', google: 'Google Trust Services' };
    const providerName = (id) => providerNames[id] || id || '未启用';
    const keyTypes = [['RSA2048', 'RSA2048（默认，推荐）'], ['RSA4096', 'RSA4096'], ['ECC256', 'ECC256'], ['ECC384', 'ECC384']];
    const caForm = (prefix, c, title) => '<div class="panel"><div class="panel-title">' + title +
      '<span id="' + prefix + '-ca-active" class="sub" style="margin-left:8px;font-weight:400">当前签发 CA：' + C.esc(providerName(activeProvider)) + '</span></div>' +
      '<div class="sub" style="margin-bottom:10px">三家 CA 的邮箱、EAB 和账户密钥分别保存；切换服务商不会覆盖其它服务商已保存的 EAB。</div>' +
      '<form id="' + prefix + '-ca" class="form-row">' +
      '<div class="field"><label>CA 服务商</label>' + C.optSel(prefix + '-provider', providers, c.provider || activeProvider) + '</div>' +
      '<div class="field"><label>联系邮箱</label><input id="' + prefix + '-email" value="' + C.esc(c.email || '') + '"></div>' +
      '<div class="field"><label>续签时间（天）</label><input id="' + prefix + '-renew" type="number" min="1" max="365" value="' + C.esc(c.renew_days || 60) + '">' +
      '<div class="hint">证书剩余有效期小于该天数时自动续签，默认 60 天。</div></div>' +
      '<div class="field"><label>证书私钥算法</label>' + C.optSel(prefix + '-keytype', keyTypes, c.key_type || 'RSA2048') +
      '<div class="hint">ACME 签发时使用的私钥类型，默认 RSA2048；兼容性更好但体积略大。</div></div>' +
      '<div class="field eab-field"><label>EAB KID</label><input id="' + prefix + '-kid" value="' + C.esc(c.eab_kid || '') + '"></div>' +
      '<div class="field eab-field"><label>EAB HMAC</label><input id="' + prefix + '-hmac" value="' + C.esc(c.eab_hmac || '') + '"></div>' +
      '<button class="btn primary" type="submit">保存并设为当前签发 CA</button></form></div>';

    let html = C.head('证书与 CA', '支持多选批量签发；每个域名独立申请一张 HTTP-01 证书，通配符证书需手动上传');
    html += '<div class="panel"><form id="rca-issue" class="form-row"><div class="field" style="flex:1 1 100%">' +
      '<label>域名（可多选）</label>' + domainPicker('rca-issue-domains', issueDomainNames, '没有可自动签发的单域名站点') +
      '<div class="hint">每个勾选域名会独立提交一个签发任务；通配符站点（*.example.com）不在列表中，因为 ACME HTTP-01 无法校验，请用 DNS 验证方式申请后上传。</div></div>' +
      '<button class="btn primary" type="submit" id="rca-issue-btn">签发 / 续期所选域名</button></form>' +
      '<div class="hint" style="margin-top:8px">当前签发 CA：<b id="rca-active-provider">' + C.esc(providerName(activeProvider)) + '</b>。签发使用「我的 CA 凭据」（每个账号独立，签发前必须先保存：服务商/邮箱/EAB），私钥算法默认 RSA2048。' +
      '若站点当前是自定义证书，会在 CA 完成验证并签发成功后才替换，签发期间旧证书继续生效。</div>' +
      '<div id="rca-issue-status" class="issue-status" style="display:none"></div></div>';

    html += '<div class="panel"><div class="panel-title">自定义 HTTPS 证书</div><form id="rca-custom" class="cert-form"><div class="cert-grid">' +
      '<div class="field"><label>站点（可多选）</label>' + domainPicker('rca-custom-domains', allDomainNames, '暂无站点') +
      '<div class="hint">同一份证书与私钥会应用到所有勾选站点，并覆盖这些站点当前证书。不校验证书域名与站点是否一致：通配符证书、多域名证书、占位域名证书都可以直接使用，域名是否匹配由浏览器握手时判定。</div></div>' +
      '<div class="field"><label>证书 PEM（.crt / .pem）</label><input type="file" id="rca-cert-file" accept=".pem,.crt,.cer">' +
      '<textarea id="rca-cert-pem" rows="5" placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea></div>' +
      '<div class="field"><label>私钥 PEM（.key / .pem）</label><input type="file" id="rca-key-file" accept=".pem,.key">' +
      '<textarea id="rca-key-pem" rows="5" placeholder="-----BEGIN PRIVATE KEY-----" spellcheck="false"></textarea></div>' +
      '</div><div class="cert-actions"><button class="btn primary" type="submit">上传并应用到所选站点</button>' +
      '<span class="hint">保存后立即下发到所有在线节点；自定义证书不参与 ACME 自动续期，到期前请自行更新。</span></div></form></div>';

    html += caForm('my', cfg, '我的 CA 凭据');
    html += '<div class="panel"><div class="panel-title">证书列表</div>' + (certs.length ?
      '<table><thead><tr><th>域名</th><th>类型</th><th>CA / 颁发者</th><th>OCSP</th><th>到期时间</th><th>操作</th></tr></thead><tbody>' +
      certs.map(c => {
        const custom = c.source === 'custom' || c.issuer === 'custom';
        const ocsp = c.ocsp_url ? '<span class="tag green" title="' + C.esc(c.ocsp_url) + '">已声明</span>' : '<span class="tag amber">无</span>';
        return '<tr><td>' + C.esc(c.domain) + '</td><td>' + (custom ? '自定义证书' : '自动签发') + '</td><td>' +
          C.esc(custom ? '—' : (c.issuer || 'ACME')) + '</td><td>' + ocsp + '</td><td class="nowrap">' + C.esc(C.fmtTime(c.expires_at)) +
          '</td><td class="actions"><button class="btn sm" data-cert-view="' + c.domain_id + '">查看</button>' +
          '<button class="btn sm danger" data-cert-del="' + c.domain_id + '">删除</button></td></tr>';
      }).join('') + '</tbody></table>' : '<div class="empty">暂无证书</div>') +
      '<div class="sub" style="margin-top:8px">OCSP 装订按域名在「站点设置 → HTTPS」开启；开启后由主控向 CA 拉取响应并随证书下发到节点。</div></div>';
    box.innerHTML = html;

    const bindDomainPicker = (id) => {
      const root = document.getElementById(id);
      if (!root) return () => [];
      const all = root.querySelector('[data-domain-picker-all]');
      const boxes = Array.from(root.querySelectorAll('input[data-domain-picker]'));
      const count = document.getElementById(id + '-count');
      const sync = () => {
        const selected = boxes.filter(b => b.checked).length;
        if (all) {
          all.checked = boxes.length > 0 && selected === boxes.length;
          all.indeterminate = selected > 0 && selected < boxes.length;
        }
        if (count) count.textContent = '已选 ' + selected + ' 个';
      };
      if (all) all.addEventListener('change', () => {
        boxes.forEach(b => { b.checked = all.checked; });
        sync();
      });
      boxes.forEach(b => b.addEventListener('change', sync));
      sync();
      return () => boxes.filter(b => b.checked).map(b => b.value);
    };
    const selectedIssueDomains = bindDomainPicker('rca-issue-domains');
    const selectedCustomDomains = bindDomainPicker('rca-custom-domains');

    const issueForm = document.getElementById('rca-issue');
    if (issueForm) issueForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const domains = selectedIssueDomains();
      if (!domains.length) { C.toast('请至少选择一个域名', true); return; }
      const btn = document.getElementById('rca-issue-btn');
      const status = document.getElementById('rca-issue-status');
      const label = btn ? btn.textContent : '';
      if (btn) { btn.disabled = true; btn.textContent = '已提交，后台签发中…'; }
      if (status) {
        status.style.display = '';
        status.className = 'issue-status info';
        status.textContent = '正在提交 ' + domains.length + ' 个域名的签发任务…';
      }
      try {
        const out = await C.api('/certificates/issue', { method: 'POST', body: { domains } });
        const jobs = (out && out.jobs) || (out && out.job ? [out.job] : []);
        if (!jobs.length) throw new Error('未返回签发任务');
        C.toast('已提交 ' + jobs.length + ' 个签发任务，正在后台执行');
        await watchIssueJobs(jobs, status);
      } catch (err) {
        if (status) {
          status.className = 'issue-status err';
          status.textContent = '提交失败：' + err.message;
        }
        C.toast(err.message, true);
      } finally {
        if (btn) { btn.disabled = false; btn.textContent = label; }
      }
    });

    // 轮询一批后台签发任务；支持多域名同时签发，并汇总成功/失败数量。
    const watchIssueJobs = async (initialJobs, status) => {
      const started = Date.now();
      const jobs = new Map();
      (initialJobs || []).forEach(job => {
        if (job && job.id) jobs.set(job.id, Object.assign({}, job));
      });
      if (!jobs.size) {
        if (status) {
          status.className = 'issue-status err';
          status.textContent = '没有可跟踪的签发任务。';
        }
        return;
      }
      for (;;) {
        await new Promise(r => setTimeout(r, 2500));
        const pending = Array.from(jobs.values()).filter(job => job.status === 'pending' || job.status === 'running');
        await Promise.all(pending.map(async (job) => {
          try {
            const next = await C.api('/certificates/issue/' + encodeURIComponent(job.id));
            jobs.set(job.id, next);
          } catch (err) {
            jobs.set(job.id, Object.assign({}, job, { poll_error: err.message }));
          }
        }));
        const list = Array.from(jobs.values());
        const done = list.filter(job => job.status === 'done').length;
        const failed = list.filter(job => job.status === 'failed').length;
        const running = list.length - done - failed;
        const elapsed = Math.round((Date.now() - started) / 1000);
        if (status && running > 0) {
          status.className = 'issue-status info';
          status.textContent = '正在处理签发任务：成功 ' + done + ' 个，失败 ' + failed + ' 个，进行中 ' + running +
            ' 个 / 共 ' + list.length + ' 个；已等待 ' + elapsed + ' 秒（可以关闭本页面，任务在后台继续）';
        }
        if (running === 0) {
          if (failed === 0) {
            if (status) {
              status.className = 'issue-status ok';
              status.textContent = '全部 ' + list.length + ' 个域名签发成功，证书已下发到节点。';
            }
            C.toast('批量签发完成');
            setTimeout(() => C.renderPage('cert-ca'), 900);
            return;
          }
          const detail = list.filter(job => job.status === 'failed')
            .map(job => (job.domain || job.id) + '：' + (job.error || '未知错误'))
            .slice(0, 3).join('；');
          if (status) {
            status.className = done > 0 ? 'issue-status info' : 'issue-status err';
            status.textContent = done > 0
              ? '部分完成：成功 ' + done + ' 个，失败 ' + failed + ' 个。' + detail
              : '签发失败：' + detail;
          }
          C.toast(done > 0 ? '部分域名签发失败' : '证书签发失败', true);
          if (done > 0) setTimeout(() => C.renderPage('cert-ca'), 1200);
          return;
        }
        if (elapsed > 660) {
          if (status) {
            status.className = 'issue-status err';
            status.textContent = '等待超时，请稍后在证书列表查看结果或重新发起。';
          }
          return;
        }
      }
    };

    // 页面重新进入时恢复任务进度：
    //   - 有进行中的任务 → 续上实时进度；
    //   - 否则展示最近一次任务的结果，避免用户刷新后不知道刚才发生了什么。
    const resumeIssueJob = async () => {
      const status = document.getElementById('rca-issue-status');
      if (!status) return;
      try {
        const data = await C.api('/certificates/issue');
        const jobs = data.jobs || [];
        if (!jobs.length) return;
        const active = jobs.filter(job => job.status === 'pending' || job.status === 'running');
        if (active.length) {
          status.style.display = '';
          status.className = 'issue-status info';
          status.textContent = '检测到 ' + active.length + ' 个进行中的签发任务，正在恢复进度…';
          await watchIssueJobs(active, status);
          return;
        }
        const latest = jobs[0];
        status.style.display = '';
        if (latest.status === 'done') {
          status.className = 'issue-status ok';
          status.textContent = '最近一次签发成功：' + (latest.domain || '') +
            (latest.replaced ? '（已替换原证书）' : '') +
            (latest.key_type ? '（私钥 ' + latest.key_type + '）' : '') + '。';
        } else {
          status.className = 'issue-status err';
          status.textContent = '最近一次签发失败：' + (latest.domain ? latest.domain + '，' : '') +
            (latest.error || '未知错误') + '（站点原证书未受影响）';
        }
      } catch (_) { /* 忽略：没有历史任务不影响签发 */ }
    };
    resumeIssueJob();

    const readPEM = (inputId, targetId) => {
      const input = document.getElementById(inputId);
      if (!input) return;
      input.addEventListener('change', () => {
        const file = input.files && input.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => { document.getElementById(targetId).value = String(reader.result || ''); };
        reader.readAsText(file);
      });
    };
    readPEM('rca-cert-file', 'rca-cert-pem');
    readPEM('rca-key-file', 'rca-key-pem');
    document.getElementById('rca-custom').addEventListener('submit', async (e) => {
      e.preventDefault();
      const domains = selectedCustomDomains();
      const certPEM = document.getElementById('rca-cert-pem').value.trim();
      const keyPEM = document.getElementById('rca-key-pem').value.trim();
      if (!domains.length) { C.toast('请至少选择一个站点', true); return; }
      if (!certPEM || !keyPEM) { C.toast('请填写证书与私钥 PEM', true); return; }
      try {
        await C.api('/certificates/custom', { method: 'POST', body: { domains, cert_pem: certPEM, key_pem: keyPEM } });
        C.toast('自定义证书已应用到 ' + domains.length + ' 个站点');
        await C.renderPage('cert-ca');
      } catch (err) { C.toast(err.message, true); }
    });

    box.querySelectorAll('[data-cert-view]').forEach(btn => btn.addEventListener('click', () => {
      openCertView(btn.getAttribute('data-cert-view'));
    }));

    const viewClose = document.getElementById('cert-view-close');
    if (viewClose) viewClose.onclick = () => {
      document.getElementById('cert-view-modal').style.display = 'none';
    };
    const viewOverlay = document.getElementById('cert-view-modal');
    if (viewOverlay) viewOverlay.addEventListener('click', (e) => {
      if (e.target === viewOverlay) viewOverlay.style.display = 'none';
    });

    box.querySelectorAll('[data-cert-del]').forEach(btn => btn.addEventListener('click', async () => {
      const id = btn.getAttribute('data-cert-del');
      if (!window.confirm('确定删除该站点的当前证书？删除后该站点将不再提供 HTTPS 证书。')) return;
      try {
        await C.api('/certificates/' + encodeURIComponent(id), { method: 'DELETE' });
        C.toast('证书已删除'); await C.renderPage('cert-ca');
      } catch (err) { C.toast(err.message, true); }
    }));

    const bind = (prefix, path) => {
      const f = document.getElementById(prefix + '-ca');
      if (!f) return;
      const sel = document.getElementById(prefix + '-provider');
      const email = document.getElementById(prefix + '-email');
      const renew = document.getElementById(prefix + '-renew');
      const keytype = document.getElementById(prefix + '-keytype');
      const kid = document.getElementById(prefix + '-kid');
      const hmac = document.getElementById(prefix + '-hmac');
      const toggle = () => f.querySelectorAll('.eab-field').forEach(el => el.style.display = sel.value === 'letsencrypt' ? 'none' : 'flex');
      const fillProvider = () => {
        const saved = acmeConfigs[sel.value] || {};
        email.value = saved.email || '';
        renew.value = saved.renew_days || 60;
        keytype.value = saved.key_type || 'RSA2048';
        kid.value = saved.eab_kid || '';
        hmac.value = saved.eab_hmac || '';
        toggle();
      };
      sel.addEventListener('change', fillProvider);
      fillProvider();
      f.addEventListener('submit', async (e) => {
        e.preventDefault();
        const provider = sel.value;
        const body = { provider,
          email: email.value,
          renew_days: parseInt(renew.value, 10) || 60,
          key_type: keytype.value,
          eab_kid: kid.value,
          eab_hmac: hmac.value };
        try {
          await C.api(path, { method: 'PUT', body });
          acmeConfigs[provider] = Object.assign({}, acmeConfigs[provider] || {}, body);
          activeProvider = provider;
          const hint = document.getElementById(prefix + '-ca-active');
          if (hint) hint.textContent = '当前签发 CA：' + providerName(provider);
          const issueHint = document.getElementById('rca-active-provider');
          if (issueHint) issueHint.textContent = providerName(provider);
          C.toast('CA 配置已保存，当前签发使用 ' + providerName(provider));
        } catch (err) { C.toast(err.message, true); }
      });
    };
    bind('my', '/users/me/acme');
  };
})();
