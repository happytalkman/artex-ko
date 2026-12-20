// 랜딩페이지: 최신 데스크톱 릴리스의 설치 파일 링크를 채우고, 방문자 OS 에 맞는 기본 다운로드 버튼을 고릅니다.
(() => {
  const REPO = 'happytalkman/artex-ko';
  const FALLBACK_TAG = 'desktop-v1.0.0';

  // 버튼의 data-asset 이름 → 실제 릴리스 파일을 찾는 규칙(빌드 도구가 붙이는 아키텍처 표기가 달라도 맞도록).
  const MATCH = {
    'ARTEX-mac-arm64.dmg': /mac-arm64\.dmg$/i,
    'ARTEX-mac-x64.dmg': /mac-x64\.dmg$/i,
    'ARTEX-win-x64-setup.exe': /win.*\.exe$/i,
    'ARTEX-linux-x86_64.AppImage': /\.AppImage$/i,
    'ARTEX-linux-amd64.deb': /\.deb$/i,
  };

  const buttons = [...document.querySelectorAll('[data-asset]')];

  function setLinks(tag, assets) {
    for (const btn of buttons) {
      const want = btn.dataset.asset;
      const hit = assets && assets.find((a) => MATCH[want].test(a.name));
      btn.href = hit
        ? hit.browser_download_url
        : `https://github.com/${REPO}/releases/download/${tag}/${want}`;
      if (hit && hit.size) btn.title = `${hit.name} · ${(hit.size / 1048576).toFixed(0)}MB`;
    }
    const v = tag.replace(/^desktop-/, '');
    for (const id of ['hero-version', 'dl-version']) {
      const el = document.getElementById(id);
      if (el) el.textContent = v;
    }
    const rel = document.getElementById('dl-release');
    if (rel) rel.href = `https://github.com/${REPO}/releases/tag/${tag}`;
    pickPrimary();
  }

  function detectOS() {
    const p = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
    const ua = navigator.userAgent || '';
    if (/mac/i.test(p) || /Mac OS X/.test(ua)) return 'mac';
    if (/win/i.test(p) || /Windows/.test(ua)) return 'win';
    if (/linux|x11/i.test(p) || /Linux/.test(ua)) return /Android/.test(ua) ? null : 'linux';
    return null;
  }

  async function isAppleSilicon() {
    try {
      if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
        const { architecture } = await navigator.userAgentData.getHighEntropyValues(['architecture']);
        if (architecture) return architecture === 'arm';
      }
    } catch {
      /* 판별 불가 */
    }
    // Safari 등 판별이 안 되는 브라우저: 최근 Mac 은 대부분 Apple Silicon 이므로 그쪽을 기본으로 둡니다.
    return true;
  }

  async function pickPrimary() {
    const os = detectOS();
    const primary = document.getElementById('primary-dl');
    const label = document.getElementById('primary-dl-label');
    const note = document.getElementById('primary-dl-note');
    if (!os || !primary) return;
    let asset;
    let text;
    if (os === 'mac') {
      const arm = await isAppleSilicon();
      asset = arm ? 'ARTEX-mac-arm64.dmg' : 'ARTEX-mac-x64.dmg';
      text = arm ? 'macOS 용 다운로드 (Apple Silicon)' : 'macOS 용 다운로드 (Intel)';
    } else if (os === 'win') {
      asset = 'ARTEX-win-x64-setup.exe';
      text = 'Windows 용 다운로드';
    } else {
      asset = 'ARTEX-linux-x86_64.AppImage';
      text = 'Linux 용 다운로드 (AppImage)';
    }
    const src = buttons.find((b) => b.dataset.asset === asset);
    if (src) primary.href = src.href;
    label.textContent = text;
    document.querySelector(`.dl-card[data-os="${os}"]`)?.classList.add('mine');
    selectTab(os);
    if (note && os === 'mac') note.textContent = 'Intel Mac 이라면 아래 다운로드에서 Intel 용을 고르세요 · AGPL-3.0 오픈소스 · 데이터는 내 컴퓨터에만 저장';
  }

  // 설치 안내 탭
  const tabs = [...document.querySelectorAll('[data-tab]')];
  function selectTab(name) {
    for (const t of tabs) t.setAttribute('aria-selected', String(t.dataset.tab === name));
    for (const p of document.querySelectorAll('[data-panel]')) p.hidden = p.dataset.panel !== name;
  }
  for (const t of tabs) t.addEventListener('click', () => selectTab(t.dataset.tab));

  setLinks(FALLBACK_TAG, null);
  fetch(`https://api.github.com/repos/${REPO}/releases?per_page=20`, { headers: { Accept: 'application/vnd.github+json' } })
    .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
    .then((list) => {
      const rel = list.find((r) => !r.draft && !r.prerelease && /^desktop-v/.test(r.tag_name));
      if (rel) setLinks(rel.tag_name, rel.assets);
    })
    .catch(() => {
      /* 오프라인·API 제한: 기본 태그 링크 유지 */
    });
})();
