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
    let certs = [], cfg;
    try { certs = (await C.api('/certificates')).certificates || []; } catch (e) { }
    try {
      cfg = await C.api('/users/me/acme');
    } catch (e) { box.innerHTML = C.errorBlock(e); return; }
    const opts = C.domains.map(d => '<option value="' + C.esc(d.name) + '">' + C.esc(d.name) + '</option>').join('');
    // ACME 通过 HTTP-01 校验，只能签发单域名证书；通配符需 DNS 验证，只能手动上传。
    const issueOpts = C.domains.filter(d => !d.name.startsWith('*.')).map(d => '<option value="' + C.esc(d.name) + '">' + C.esc(d.name) + '</option>').join('');
    const providers = [['letsencrypt', "Let's Encrypt（默认，无需 EAB）"], ['zerossl', 'ZeroSSL（需要 EAB）'], ['google', 'Google Trust Services（需要 EAB）']];
    const keyTypes = [['ECC256', 'ECC256（默认，推荐）'], ['ECC384', 'ECC384'], ['RSA2048', 'RSA2048'], ['RSA4096', 'RSA4096']];
    const caForm = (prefix, c, title) => '<div class="panel"><div class="panel-title">' + title + '</div><form id="' + prefix + '-ca" class="form-row">' +
      '<div class="field"><label>CA 服务商</label>' + C.optSel(prefix + '-provider', providers, c.provider) + '</div>' +
      '<div class="field"><label>联系邮箱</label><input id="' + prefix + '-email" value="' + C.esc(c.email || '') + '"></div>' +
      '<div class="field"><label>续签时间（天）</label><input id="' + prefix + '-renew" type="number" min="1" max="365" value="' + C.esc(c.renew_days || 60) + '">' +
      '<div class="hint">证书剩余有效期小于该天数时自动续签，默认 60 天。</div></div>' +
      '<div class="field"><label>证书私钥算法</label>' + C.optSel(prefix + '-keytype', keyTypes, c.key_type || 'ECC256') +
      '<div class="hint">ACME 签发时使用的私钥类型，默认 ECC256；RSA 兼容性更好但体积更大。</div></div>' +
      '<div class="field eab-field"><label>EAB KID</label><input id="' + prefix + '-kid" value="' + C.esc(c.eab_kid || '') + '"></div>' +
      '<div class="field eab-field"><label>EAB HMAC</label><input id="' + prefix + '-hmac" value="' + C.esc(c.eab_hmac || '') + '"></div>' +
      '<button class="btn primary" type="submit">保存 CA 配置</button></form></div>';

    let html = C.head('证书与 CA', '自动签发仅支持单域名（HTTP-01 验证）；通配符证书需手动上传');
    html += '<div class="panel"><form id="rca-issue" class="form-row"><div class="field"><label>域名（仅单域名）</label><select id="rca-domain">' + issueOpts + '</select>' +
      '<div class="hint">通配符站点（*.example.com）不在列表中：ACME HTTP-01 无法校验通配符，请用 DNS 验证方式申请后上传。</div></div>' +
      '<button class="btn primary" type="submit" id="rca-issue-btn">签发 / 续期证书</button></form>' +
      '<div class="hint" style="margin-top:8px">签发使用「我的 CA 凭据」（每个账号独立，签发前必须先保存：服务商/邮箱/EAB），私钥算法默认 ECC256。' +
      '若站点当前是自定义证书，会在 CA 完成验证并签发成功后才替换，签发期间旧证书继续生效。</div>' +
      '<div id="rca-issue-status" class="issue-status" style="display:none"></div></div>';

    html += '<div class="panel"><div class="panel-title">自定义 HTTPS 证书</div><form id="rca-custom" class="cert-form"><div class="cert-grid">' +
      '<div class="field"><label>站点</label><select id="rca-custom-domain">' + opts + '</select>' +
      '<div class="hint">上传后覆盖该站点当前证书。不校验证书域名与站点是否一致：通配符证书、多域名证书、占位域名证书都可以直接使用，域名是否匹配由浏览器握手时判定。</div></div>' +
      '<div class="field"><label>证书 PEM（.crt / .pem）</label><input type="file" id="rca-cert-file" accept=".pem,.crt,.cer">' +
      '<textarea id="rca-cert-pem" rows="5" placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false"></textarea></div>' +
      '<div class="field"><label>私钥 PEM（.key / .pem）</label><input type="file" id="rca-key-file" accept=".pem,.key">' +
      '<textarea id="rca-key-pem" rows="5" placeholder="-----BEGIN PRIVATE KEY-----" spellcheck="false"></textarea></div>' +
      '</div><div class="cert-actions"><button class="btn primary" type="submit">上传并启用</button>' +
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

    const issueForm = document.getElementById('rca-issue');
    if (issueForm) issueForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const sel = document.getElementById('rca-domain');
      if (!sel || !sel.value) { C.toast('没有可自动签发的单域名站点', true); return; }
      const btn = document.getElementById('rca-issue-btn');
      const status = document.getElementById('rca-issue-status');
      const label = btn ? btn.textContent : '';
      if (btn) { btn.disabled = true; btn.textContent = '已提交，后台签发中…'; }
      if (status) {
        status.style.display = '';
        status.className = 'issue-status info';
        status.textContent = '已在后台开始签发，可以关闭或刷新页面，稍后回来查看结果…';
      }
      try {
        const out = await C.api('/certificates/issue', { method: 'POST', body: { domain: sel.value } });
        const job = out && out.job;
        if (!job) throw new Error('未返回签发任务');
        C.toast('签发任务已提交，正在后台执行');
        await watchIssueJob(job.id, status);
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

    // 轮询后台签发任务；页面关闭后任务照常执行，下次进入页面会自动续上。
    const watchIssueJob = async (jobID, status) => {
      const started = Date.now();
      let last = null;
      for (;;) {
        await new Promise(r => setTimeout(r, 2500));
        let job;
        try {
          job = await C.api('/certificates/issue/' + encodeURIComponent(jobID));
        } catch (err) {
          if (status) {
            status.className = 'issue-status err';
            status.textContent = '查询签发状态失败：' + err.message;
          }
          return;
        }
        last = job;
        const elapsed = Math.round((Date.now() - started) / 1000);
        if (status) {
          if (job.status === 'pending' || job.status === 'running') {
            status.className = 'issue-status info';
            status.textContent = '正在等待 CA 完成 HTTP-01 验证并签发…已等待 ' + elapsed +
              ' 秒（可以关闭本页面，任务在后台继续）';
          }
        }
        if (job.status === 'done') {
          if (status) {
            status.className = 'issue-status ok';
            status.textContent = '签发成功' + (job.replaced ? '，已替换原证书' : '') +
              (job.key_type ? '（私钥 ' + job.key_type + '）' : '') + '，证书已下发到节点。';
          }
          C.toast('证书签发成功');
          setTimeout(() => C.renderPage('cert-ca'), 900);
          return;
        }
        if (job.status === 'failed') {
          if (status) {
            status.className = 'issue-status err';
            status.textContent = '签发失败：' + (job.error || '未知错误') + '（站点原证书未受影响）';
          }
          C.toast('证书签发失败', true);
          return;
        }
        // 兜底：任务本身有 10 分钟超时，这里防止极端情况下无限轮询。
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
      const sel = document.getElementById('rca-domain');
      const status = document.getElementById('rca-issue-status');
      if (!status) return;
      try {
        const data = await C.api('/certificates/issue');
        const jobs = data.jobs || [];
        if (!jobs.length) return;
        const active = jobs.find(j => j.status === 'pending' || j.status === 'running');
        if (active) {
          status.style.display = '';
          status.className = 'issue-status info';
          status.textContent = '正在等待 CA 完成 HTTP-01 验证并签发…（可以关闭本页面，任务在后台继续）';
          await watchIssueJob(active.id, status);
          return;
        }
        // 没有进行中的任务时，展示最近一次结果（仅当用户当前选中的就是该域名）。
        const latest = jobs[0];
        if (sel && latest.domain && sel.value && latest.domain !== sel.value) return;
        status.style.display = '';
        if (latest.status === 'done') {
          status.className = 'issue-status ok';
          status.textContent = '最近一次签发成功' + (latest.replaced ? '，已替换原证书' : '') +
            (latest.key_type ? '（私钥 ' + latest.key_type + '）' : '') + '。';
        } else {
          status.className = 'issue-status err';
          status.textContent = '最近一次签发失败：' + (latest.error || '未知错误') +
            '（站点原证书未受影响）';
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
      const domain = document.getElementById('rca-custom-domain').value;
      const certPEM = document.getElementById('rca-cert-pem').value.trim();
      const keyPEM = document.getElementById('rca-key-pem').value.trim();
      if (!domain) { C.toast('请先选择站点', true); return; }
      if (!certPEM || !keyPEM) { C.toast('请填写证书与私钥 PEM', true); return; }
      try {
        await C.api('/certificates/custom', { method: 'POST', body: { domain, cert_pem: certPEM, key_pem: keyPEM } });
        C.toast('自定义证书已启用'); await C.renderPage('cert-ca');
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
      const toggle = () => f.querySelectorAll('.eab-field').forEach(el => el.style.display = sel.value === 'letsencrypt' ? 'none' : 'flex');
      sel.addEventListener('change', toggle); toggle();
      f.addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await C.api(path, { method: 'PUT', body: { provider: sel.value,
            email: document.getElementById(prefix + '-email').value,
            renew_days: parseInt(document.getElementById(prefix + '-renew').value, 10) || 60,
            key_type: document.getElementById(prefix + '-keytype').value,
            eab_kid: document.getElementById(prefix + '-kid').value,
            eab_hmac: document.getElementById(prefix + '-hmac').value } });
          C.toast('CA 配置已保存');
        } catch (err) { C.toast(err.message, true); }
      });
    };
    bind('my', '/users/me/acme');
  };
})();
