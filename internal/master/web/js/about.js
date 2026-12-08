(() => {
  'use strict';
  const C = window.CDN;

  C.pages.about = async () => {
    const box = document.getElementById('about-content');
    if (!C.currentUser || C.currentUser.role !== 'admin') {
      box.innerHTML = C.head('关于系统') + '<div class="error">仅管理员可查看该系统信息</div>';
      return;
    }
    box.innerHTML = C.head('关于系统', 'Xiaolan-CDN 控制台信息') +
      '<div class="panel about-card">' +
        '<div class="about-hero">' +
          '<img src="' + (C.basePath || '/admin') + '/img/about.png" alt="Xiaolan-CDN">' +
          '<div>' +
            '<h2 class="about-name">Xiaolan-CDN</h2>' +
            '<span class="about-version">V0.2.0</span>' +
            '<a class="about-link" href="https://github.com/Xiaolan2333/Xiaolan-CDN" target="_blank" rel="noopener">🔗 https://github.com/Xiaolan2333/Xiaolan-CDN</a>' +
          '</div>' +
        '</div>' +
        '<div class="kv">' +
          '<div>软件名称</div><div>Xiaolan-CDN</div>' +
          '<div>当前版本</div><div>V0.2.0</div>' +
          '<div>开源协议</div><div>MIT License</div>' +
          '<div>源代码</div><div><a href="https://github.com/Xiaolan2333/Xiaolan-CDN" target="_blank" rel="noopener">GitHub · Xiaolan2333/Xiaolan-CDN</a></div>' +
        '</div>' +
      '</div>';
  };
})();
