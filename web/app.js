(() => {
  const state = { csrf: '', tab: 'live', metrics: null, boot: null, login: null, firewall: null, update: null, updateCheck: null, whitelist: [],
    filter: '全部', query: '', suspectView: false, busy: false, lastUpdate: '', autoBlock: false }
  const app = document.querySelector('#app')
  const toastNode = document.querySelector('#toast')
  let toastTimer = 0
  let metricsTimer = 0
  let loginTimer = 0
  const icon = name => {
    const paths = {
      shield: '<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m9 12 2 2 4-4"/>',
      gauge: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/><path d="M12 2v2"/>',
      cpu: '<rect x="5" y="5" width="14" height="14" rx="2"/><path d="M9 9h6v6H9zM9 1v4m6-4v4M9 19v4m6-4v4M1 9h4m-4 6h4m14-6h4m-4 6h4"/>',
      memory: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10h2v4H7zm5 0h2v4h-2zm5 0h2v4h-2zM7 2v4m5-4v4m5-4v4M7 18v4m5-4v4m5-4v4"/>',
      network: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9h.01M11 9h.01M15 9h.01M7 14h.01M11 14h.01M15 14h.01M17 18v-4"/>',
      disk: '<path d="M3 6.5A2.5 2.5 0 0 1 5.5 4h13A2.5 2.5 0 0 1 21 6.5v11a2.5 2.5 0 0 1-2.5 2.5h-13A2.5 2.5 0 0 1 3 17.5z"/><path d="M3 9h18m-5 5h2"/>',
      power: '<path d="M12 2v10"/><path d="M18.4 6.6a8 8 0 1 1-12.8 0"/>',
      history: '<path d="M3 12a9 9 0 1 0 2.64-6.36L3 8"/><path d="M3 3v5h5m4-1v5l3 2"/>',
      login: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 10h.01M11 10h.01M15 10h.01M7 14h10"/>',
      firewall: '<path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="M8 12h8m-4-4v8"/>',
      refresh: '<path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.64 9A7 7 0 0 1 18 6l2 6M4 12l2 6a7 7 0 0 0 12.36-3"/>',
      logout: '<path d="M10 17l5-5-5-5m5 5H3"/><path d="M12 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-6"/>',
      update: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
      lock: '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 1 1 8 0v3m-4 5v2"/>',
      search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
      alert: '<path d="m10.3 3.9-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3l-8-14a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 4h.01"/>',
      clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
      arrowUp: '<path d="m7 14 5-5 5 5"/><path d="M12 9v12"/>',
      arrowDown: '<path d="m7 10 5 5 5-5"/><path d="M12 3v12"/>',
    }
    return `<svg viewBox="0 0 24 24" aria-hidden="true">${paths[name] || paths.shield}</svg>`
  }
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[ch]))
  const bytes = n => {
    if (!Number.isFinite(Number(n))) return '—'
    const v = Number(n)
    if (v < 1024) return `${Math.round(v)} B`
    const units = ['KB', 'MB', 'GB', 'TB']
    const index = Math.min(Math.floor(Math.log(v) / Math.log(1024)) - 1, units.length - 1)
    return `${(v / 1024 ** (index + 1)).toFixed(1)} ${units[index]}`
  }
  const percent = usage => usage?.total > 0 ? Math.min(100, Math.max(0, usage.used * 100 / usage.total)) : 0
  const fmtPct = n => `${Number(n || 0).toFixed(1)}%`
  async function request(path, options = {}) {
    const headers = new Headers(options.headers || {})
    if (options.body) headers.set('Content-Type', 'application/json')
    if (options.method && options.method !== 'GET' && state.csrf) headers.set('X-CSRF-Token', state.csrf)
    const response = await fetch(path, { credentials: 'same-origin', cache: 'no-store', ...options, headers })
    const body = await response.json().catch(() => ({}))
    if (response.status === 401 && path !== '/api/login') {
      state.csrf = ''
      renderSignIn('登录状态已失效，请重新登录。')
      throw new Error('登录状态已失效。')
    }
    if (!response.ok) throw new Error(body.error || `请求失败 (${response.status})`)
    return body
  }
  function toast(message, bad = false) {
    toastNode.textContent = message
    toastNode.classList.toggle('error', bad)
    toastNode.classList.add('show')
    clearTimeout(toastTimer)
    toastTimer = setTimeout(() => toastNode.classList.remove('show'), 3300)
  }
  function renderSignIn(error = '', username = 'admin') {
    clearInterval(metricsTimer)
    clearInterval(loginTimer)
    app.innerHTML = `<main class="login-page"><form class="login-card" id="login-form" autocomplete="on">
      <div class="brand-mark">${icon('shield')}</div><div class="eyebrow">SERVER OBSERVABILITY</div>
      <h1>服务器监控</h1><p>登录后查看服务器实时状态、系统日志和 SSH 登录记录。</p>
      ${error ? `<div class="error-card" role="alert">${esc(error)}</div>` : ''}
      <div class="field"><label for="username">用户名</label><input id="username" name="username" value="${esc(username)}" autocomplete="username" required maxlength="128" autofocus></div>
      <div class="field"><label for="password">密码</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="1024"></div>
      <button class="primary" type="submit">${icon('lock')}登录控制台</button>
      <div class="login-help">${icon('lock')}会话使用安全 Cookie 保存。首次登录密码由服务器部署配置提供。</div>
    </form></main>`
    document.querySelector('#login-form').addEventListener('submit', async event => {
      event.preventDefault()
      const form = new FormData(event.currentTarget)
      const button = event.currentTarget.querySelector('button')
      button.disabled = true
      try {
        const result = await request('/api/login', { method: 'POST', body: JSON.stringify({ username: form.get('username'), password: form.get('password') }) })
        state.csrf = result.csrf
        state.tab = 'live'
        renderApp()
        void loadTab()
      } catch (err) {
        renderSignIn(err.message || '登录失败。', form.get('username'))
      }
    })
  }
  function navButton(tab, label, glyph) {
    return `<button data-tab="${tab}" class="${state.tab === tab ? 'active' : ''}">${icon(glyph)}<span>${label}</span></button>`
  }
  function renderApp() {
    app.innerHTML = `<div class="app-shell"><aside class="sidebar">
      <div class="side-brand"><div class="brand-mark">${icon('shield')}</div><div><b>烟神殿 · 服务器监控</b><small>SERVER MONITOR</small></div></div>
      <div class="nav-caption">监控面板</div><nav class="nav" aria-label="监控页面">
        ${navButton('live', '实时状态', 'gauge')}${navButton('boot', '重启排查', 'history')}${navButton('login', 'SSH 登录', 'login')}${navButton('firewall', 'UFW 管理', 'firewall')}${navButton('update', '在线更新', 'update')}
      </nav><div class="side-bottom"><div class="host-card"><div class="host-label"><i></i>当前监控主机</div><code class="host-name">${esc(state.metrics?.host || state.boot?.host || state.login?.host || state.firewall?.host || '正在读取主机信息')}</code></div><div class="side-footer"><span>本机 Linux · UTC+8</span><button data-action="logout">退出登录</button></div></div>
    </aside><main class="main"><header class="topbar"><div class="crumb">监控 / <b>${tabTitle()}</b></div><div class="top-actions"><span class="server-chip"><i class="dot"></i>${esc(state.metrics?.host || state.boot?.host || state.login?.host || 'Linux 主机')}</span><button class="icon-button" data-action="refresh" title="刷新">${icon('refresh')}</button></div></header>
      <section id="page-content">${loadingView()}</section>
    </main></div>`
  }
  function tabTitle() { return ({ live: '实时状态', boot: '重启排查', login: 'SSH 登录', firewall: 'UFW 管理', update: '在线更新' })[state.tab] }
  function pageHead(title, desc, extra = '') {
    return `<div class="page-head"><div><h1>${title}</h1><p>${desc}</p></div><div class="updated">${icon('clock')}北京时间 ${esc(state.lastUpdate || '—')} 更新</div></div>${extra}`
  }
  function loadingView() { return `<div class="page-head"><div><h1>${tabTitle()}</h1><p>正在读取部署主机信息</p></div></div><div class="loading-card"><span class="loader"></span>正在读取，请稍候…</div>` }
  function level(value) { return value >= 90 ? 'high' : value >= 75 ? 'warn' : '' }
  function metricCard(title, value, suffix, glyph, note, amount, color) {
    const p = amount == null ? null : Math.max(0, Math.min(100, amount))
    return `<article class="metric-card" style="--accent:${color};--glow:${color}"><div class="metric-top"><span>${title}</span><span class="metric-icon">${icon(glyph)}</span></div>
      <strong class="metric-value">${value}<span class="metric-unit">${suffix}</span></strong>${p == null ? '' : `<div class="meter ${level(p)}"><i style="width:${p}%"></i></div>`}<div class="metric-note">${note}</div></article>`
  }
  function renderLive() {
    const m = state.metrics
    if (!m) return renderError('实时状态暂时不可用。')
    const memory = percent(m.memory)
    const mainDisk = m.disks?.find(d => d.mount === '/') || m.disks?.[0]
    const diskPercent = mainDisk ? percent(mainDisk) : null
    const network = m.network
    const cards = metricCard('CPU 使用率', fmtPct(m.cpu), '', 'cpu', '基于最近约 1 秒采样', m.cpu, '#5ce1bc') +
      metricCard('内存使用率', fmtPct(memory), '', 'memory', `${bytes(m.memory.used)} / ${bytes(m.memory.total)}`, memory, '#8dbbff') +
      metricCard('网络上行', network ? `${bytes(network.upload)}` : '不可用', network ? '/s' : '', 'network', '非回环网卡合计', null, '#f2bd6c') +
      metricCard('网络下行', network ? `${bytes(network.download)}` : '不可用', network ? '/s' : '', 'network', '非回环网卡合计', null, '#c7a3ff')
    let disks = ''
    if (m.disks?.length) disks = m.disks.map(d => { const p = percent(d); return `<article class="disk-card"><div class="disk-head"><code>${esc(d.mount)}</code><b>${fmtPct(p)}</b></div><div class="disk-size">${bytes(d.used)} 已用 · ${bytes(d.total)} 总量</div><div class="meter ${level(p)}"><i style="width:${p}%"></i></div></article>` }).join('')
    else disks = '<div class="empty-card">暂时没有可用的本地磁盘数据。</div>'
    document.querySelector('#page-content').innerHTML = pageHead('实时状态', '部署主机的资源使用概况，约每 5 秒自动更新。') +
      `<div class="metric-grid">${cards}</div><div class="section-title"><h2>磁盘空间</h2><small>本地文件系统 · 已用 / 总量</small></div><div class="disk-grid">${disks}</div>`
  }
  function renderError(message) { document.querySelector('#page-content').innerHTML = pageHead(tabTitle(), '读取监控数据时遇到问题。') + `<div class="error-card">${esc(message)}</div>` }
  const bootLabels = { events: '开关机记录', boots: '历次启动的日志范围', previous: '上次启动的末尾日志', kernel: '上次启动的内核异常线索', automatic: 'APT 自动重启设置', upgrades: '自动更新中的重启记录' }
  const bootGuides = { events: 'reboot 表示启动，shutdown 表示关机。仅凭缺少关机记录无法判断重启原因。', boots: '0 表示本次启动，-1 表示上次启动。时间显示为北京时间。', kernel: '关键词线索可辅助排查内存不足、内核故障或过热，请结合重启前后日志判断。', automatic: '配置表示自动重启计划，不代表服务器一定发生过重启。' }
  function renderBoot() {
    const data = state.boot
    if (!data) return renderError('无法读取系统启动日志。')
    const sections = (data.sections || []).map(section => `<details class="history-section" ${section.key === 'events' ? 'open' : ''}><summary>${esc(bootLabels[section.key] || section.key)}<small>${section.lines?.length ? `${section.lines.length} 行` : section.notice ? '查看提示' : '无记录'}</small></summary>
      ${section.notice ? `<p class="history-notice">${esc(section.notice)}</p>` : ''}${section.lines?.length ? `${bootGuides[section.key] ? `<p class="history-notice" style="color:#82979b">${esc(bootGuides[section.key])}</p>` : ''}<pre>${esc(section.lines.join('\n'))}</pre>` : ''}</details>`).join('')
    document.querySelector('#page-content').innerHTML = pageHead('重启排查', '查看最近开关机记录、上次启动日志和可能的异常线索。') +
      `<div class="switch-row"><button class="switch" role="switch" aria-checked="${!!data.autoBlock}" data-action="auto-block"></button><div class="switch-copy"><b>自动封禁${data.autoBlock ? '已开启' : '已关闭'}</b><small>服务启动时及后台每 30 秒检查日志样本。任意 10 分钟内失败至少 5 次、样本内没有成功登录记录的来源会封禁。白名单地址会跳过封禁。默认开启。</small></div></div><section class="panel"><div class="panel-head"><div><h2>系统启动记录</h2><p>${esc(data.host)} · 服务器时区 ${esc(data.timezone || '未知')} · 北京时间 UTC+8</p></div></div><div class="panel-body"><div class="boot-times"><div class="boot-time"><small>最近开机时间</small><b>${esc(data.bootTime || '未获取到')}</b></div><div class="boot-time"><small>服务器当前时间</small><b>${esc(data.serverTime || '未获取到')}</b></div></div>${sections}</div></section>`
  }
  const filters = ['全部', '成功', '失败', '无效账号']
  function attemptMatches(a, query) { return `${a.user} ${a.source}`.toLowerCase().includes(query) }
  function renderLoginHistory() {
    const data = state.login
    if (!data) return renderError('无法读取 SSH 登录记录。')
    const search = state.query.trim().toLowerCase()
    const attempts = data.attempts || []
    const matches = attempts.filter(a => attemptMatches(a, search))
    const trustedIPs = new Set(state.whitelist || [])
    const successesByIP = new Map()
    for (const row of attempts) if (row.result === 'accepted') successesByIP.set(row.source, (successesByIP.get(row.source) || 0) + 1)
    const suspects = (data.suspects || []).filter(a => a.source.toLowerCase().includes(search) || a.users?.some(u => u.toLowerCase().includes(search)))
    const displayRows = state.suspectView ? suspects.map(row => {
      const trusted = trustedIPs.has(row.source)
      const condition = trusted ? '白名单，自动封禁已跳过' : row.autoEligible ? '符合启动及后台自动封禁条件' : '样本内有成功登录或失败峰值不足'
      return `<tr><td class="mono">${esc(row.source)}${trusted ? '<small class="trusted-label">白名单信任</small>' : ''}</td><td><b>${row.failures}</b> / ${row.peak} 次<small class="suspect-activity">近 10 分钟失败 ${row.recentFailures || 0} · 成功 ${row.recentSuccesses || 0} · ${condition}</small></td><td>${esc((row.users || []).join('、') || '—')}</td><td class="mono">${esc(row.lastTime)}</td><td>${trusted ? '<button class="inline-action" disabled>已信任</button>' : `<button class="inline-action" data-action="block" data-ip="${esc(row.source)}">拉黑</button>`}</td></tr>`
    }).join('') : matches.filter(a => state.filter === '全部' || (state.filter === '成功' && a.result === 'accepted') || (state.filter === '失败' && a.result === 'failed') || (state.filter === '无效账号' && a.result === 'invalid')).map(row => {
      const tag = row.result === 'accepted' ? '<span class="tag success">成功</span>' : row.result === 'invalid' ? '<span class="tag invalid">无效账号</span>' : '<span class="tag failed">失败</span>'
      const method = ({ password: '密码', publickey: '公钥', pam: 'PAM', 'keyboard-interactive/pam': '交互式 / PAM' })[row.method] || row.method || '—'
      const trusted = trustedIPs.has(row.source)
      const action = trusted ? '<button class="inline-action" disabled>已信任</button>' : row.source && row.source !== '—' ? `<button class="inline-action" data-action="block" data-ip="${esc(row.source)}">拉黑</button>` : '—'
      return `<tr><td class="mono">${esc(row.time)}</td><td>${esc(row.user || '—')}</td><td class="mono">${esc(row.source || '—')}</td><td>${esc(method)}</td><td>${tag}</td><td>${action}</td></tr>`
    }).join('')
    const suspectLabel = `疑似来源 ${suspects.length}`
    const rowCount = state.suspectView ? suspects.length : matches.length
    const sourceText = data.source ? `${esc(data.source)} · ` : ''
    const autoStatus = data.autoBlockError
      ? `<p class="auto-status error" role="alert">后台检查失败 ${data.autoBlockCheckedAt ? `· ${esc(data.autoBlockCheckedAt)}` : ''} · ${esc(data.autoBlockError)}</p>`
      : `<p class="auto-status" role="status">${data.autoBlockCheckedAt ? `最近后台检查 ${esc(data.autoBlockCheckedAt)} · ` : ''}${esc(data.autoBlockMessage || '后台每 30 秒检查，无需保持此页面打开。')}</p>`
    document.querySelector('#page-content').innerHTML = pageHead('SSH 登录', '查看登录尝试和高频失败来源。拉黑会拒绝该 IP 访问服务器的所有入站端口。') +
      `<div class="switch-row"><button class="switch" role="switch" aria-checked="${!!data.autoBlock}" data-action="auto-block"></button><div class="switch-copy"><b>自动封禁${data.autoBlock ? '已开启' : '已关闭'}</b><small>服务启动时及后台每 30 秒检查日志样本。任意 10 分钟内失败至少 5 次、样本内没有成功登录记录的来源会自动封禁。无效账号也计入失败。白名单地址不会被自动或手动封禁。</small></div></div>${autoStatus}
      <section class="panel whitelist-panel"><div class="panel-head"><div><h2>可信 IP 白名单</h2><p>添加你常用的 SSH 或管理来源 IP，自动检查和手动拉黑都会跳过这些地址。</p></div><span class="rule-count">${trustedIPs.size} 个地址</span></div><div class="panel-body"><form id="whitelist-form" class="whitelist-form"><input class="ip-input" name="ip" placeholder="IPv4 或 IPv6 地址" autocomplete="off" spellcheck="false" required><button class="secondary" type="submit">加入白名单</button></form><div class="whitelist-list">${[...trustedIPs].map(ip => `<span class="whitelist-item"><code>${esc(ip)}</code><button type="button" data-action="remove-whitelist" data-ip="${esc(ip)}" aria-label="移除 ${esc(ip)}">移除</button></span>`).join('') || '<small class="whitelist-empty">尚未添加可信地址。建议先加入你的固定管理 IP。</small>'}</div></div></section>
      ${data.notice ? `<p class="history-notice">${esc(data.notice)}</p>` : ''}<div class="toolbar"><div class="segmented">${filters.map(name => `<button data-filter="${name}" class="${!state.suspectView && state.filter === name ? 'active' : ''}">${name}</button>`).join('')}<button data-action="suspects" class="${state.suspectView ? 'active' : ''}">${suspectLabel}</button></div><input class="search-input" type="search" aria-label="搜索用户名或 IP" placeholder="搜索账号或 IP" value="${esc(state.query)}"></div>
      <div class="section-title" style="margin-top:0"><small>${sourceText}${state.suspectView ? '疑似项按日志样本中任意 10 分钟失败峰值统计。' : '最多显示最近 200 次登录尝试。失败包括无效账号。'}</small><small>${rowCount} 条</small></div>
      <div class="table-wrap"><table class="data-table"><thead><tr>${state.suspectView ? '<th>来源 IP</th><th>失败总数 / 10 分钟峰值</th><th>尝试账号</th><th>最近失败（北京时间）</th><th>操作</th>' : '<th>登录时间（北京时间）</th><th>账号</th><th>来源 IP</th><th>认证方式</th><th>结果</th><th>操作</th>'}</tr></thead><tbody>${displayRows || `<tr><td class="table-empty" colspan="6">${state.suspectView ? '近期没有达到标记条件的来源。' : '没有符合条件的 SSH 登录记录。'}</td></tr>`}</tbody></table></div>`
    const input = document.querySelector('.search-input')
    input.addEventListener('input', event => { state.query = event.target.value; renderLoginHistory(); const next = document.querySelector('.search-input'); next.focus(); next.setSelectionRange(next.value.length, next.value.length) })
    document.querySelector('#whitelist-form').addEventListener('submit', async event => {
      event.preventDefault()
      const form = new FormData(event.currentTarget)
      const button = event.currentTarget.querySelector('button')
      button.disabled = true
      try {
        const result = await request('/api/whitelist', { method: 'POST', body: JSON.stringify({ ip: form.get('ip') }) })
        state.whitelist = result.addresses || []
        toast(result.message || 'IP 已加入白名单')
        renderLoginHistory()
      } catch (err) { toast(err.message, true); button.disabled = false }
    })
  }
  function renderFirewall() {
    const data = state.firewall
    if (!data) return renderError('无法读取 UFW 状态。')
    const active = !!data.active
    const rules = data.rules || []
    const rows = rules.map(rule => `<tr><td class="mono">${esc(rule.source)}</td><td>${rule.managed ? '<span class="tag invalid">监控应用</span>' : '<span class="tag">外部规则</span>'}</td><td>${rule.shadowed ? '<span class="tag invalid">可能被放行规则覆盖</span>' : '<span class="tag success">有效</span>'}</td><td>${rule.managed ? `<button class="inline-action" data-action="unblock" data-ip="${esc(rule.source)}">解除封禁</button>` : '只读'}</td></tr>`).join('')
    document.querySelector('#page-content').innerHTML = pageHead('UFW 管理', '查看服务器防火墙规则，或管理本工具添加的单 IP 封禁。') +
      `<div class="firewall-banner ${active ? '' : 'off'}"><span class="firewall-symbol">${icon('firewall')}</span><div class="firewall-copy"><b>UFW ${active ? '已启用' : '不可用'}</b><small>${esc(data.notice || `当前访问来源 ${data.clientIP || '未知'} · 本机地址 ${data.serverIP || '未知'}`)}</small></div><span class="rule-count">${rules.length} 条 IP 规则</span></div>
      <section class="panel"><div class="panel-head"><div><h2>单 IP 入站封禁</h2><p>封禁会拒绝目标 IP 访问所有端口和协议，操作前请核对地址。</p></div><button class="secondary" data-action="refresh">${icon('refresh')}刷新</button></div><div class="panel-body">
      <form class="manual-ban" id="ban-form"><input class="ip-input" name="ip" placeholder="IPv4 或 IPv6 地址" autocomplete="off" spellcheck="false" ${active ? '' : 'disabled'}><button class="danger-button" type="submit" ${active ? '' : 'disabled'}>添加封禁</button></form>
      ${active ? '' : `<p class="history-notice">${esc(data.notice || 'UFW 未处于启用状态，写入操作已停用。')}</p>`}
      <div class="table-wrap"><table class="data-table"><thead><tr><th>来源 IP</th><th>规则来源</th><th>规则状态</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td class="table-empty" colspan="4">未发现单 IP 全端口封禁规则。</td></tr>'}</tbody></table></div>
      <details class="history-section" style="margin-top:15px"><summary>UFW 规则原文<small>${data.lines?.length || 0} 行</small></summary><pre>${esc((data.lines || []).join('\n') || '暂无规则输出')}</pre></details>
      </div></section>`
    document.querySelector('#ban-form').addEventListener('submit', event => {
      event.preventDefault()
      const ip = new FormData(event.currentTarget).get('ip')?.trim()
      if (ip) confirmAction('拉黑此 IP？', `${ip} 将无法访问服务器的全部入站端口和协议。`, '确认拉黑', () => changeFirewall('block', ip))
    })
  }
  function renderUpdate() {
    const data = state.update || {}
    const check = state.updateCheck
    const tokenState = data.configured
      ? '<span class="update-pill good">访问令牌已保存在服务器</span>'
      : '<span class="update-pill warn">尚未配置访问令牌</span>'
    const result = check?.error
      ? `<div class="error-card update-result" role="alert">${esc(check.error)}</div>`
      : check?.pending
        ? `<div class="update-result available"><div><b>更新任务已启动</b><p>systemd 正在下载、校验并安装构建 ${esc(check.latestBuild)}，服务完成重启后可重新登录确认状态。</p></div><span class="loader"></span></div>`
      : check?.available
        ? `<div class="update-result available"><div><b>发现新构建 ${esc(check.latestBuild)}</b><p>${esc(check.notes || 'GitHub latest Release 已提供当前服务器架构的更新。')}</p></div><button class="primary" data-action="install-update" data-build="${esc(check.latestBuild)}">安装并重启服务</button></div>`
        : check?.configured
          ? `<div class="update-result"><b>${check.latestBuild ? `当前已是最新构建 ${esc(check.currentBuild)}` : `当前构建 ${esc(check.currentBuild || '开发版')}`}</b><p>${esc(check.notes || '当前没有可用的新构建。')}</p></div>`
          : '<div class="update-result"><p>保存令牌后检查私有仓库的 latest Release。</p></div>'
    document.querySelector('#page-content').innerHTML = pageHead('在线更新', '检查并安装 FistBaoZi/server-monitor 私有仓库中的最新构建。') +
      `<section class="panel update-panel"><div class="panel-head"><div><h2>GitHub 访问令牌</h2><p>Fine-grained token 仅需对 server-monitor 仓库授予 Contents 读取权限。</p></div>${tokenState}</div><div class="panel-body">
      <form id="github-token-form" class="token-form"><label for="github-token">${data.configured ? '替换访问令牌' : '访问令牌'}</label><div class="token-input-row"><input id="github-token" name="token" type="password" autocomplete="new-password" spellcheck="false" placeholder="github_pat_…" required maxlength="256"><button class="secondary" type="submit">保存到服务器</button></div><small>令牌仅写入服务端权限为 0600 的文件，保存后不会再次显示。请勿粘贴其他用途的令牌。</small></form>
      ${data.configured ? '<button class="text-danger" data-action="remove-github-token">删除服务器上的令牌</button>' : ''}</div></section>
      <section class="panel update-panel"><div class="panel-head"><div><h2>最新构建</h2><p>自动跟随固定的 latest Release，无需输入版本号。</p></div><button class="secondary" data-action="check-update" ${data.configured ? '' : 'disabled'}>${icon('refresh')}检查更新</button></div><div class="panel-body">${result}<p class="update-warning">安装会下载对应服务器架构的程序，校验 GitHub 附件 SHA-256，通过受限系统辅助程序替换文件并重启服务。失败时会尝试回滚。</p></div></section>`
    document.querySelector('#github-token-form').addEventListener('submit', async event => {
      event.preventDefault()
      const form = new FormData(event.currentTarget)
      const button = event.currentTarget.querySelector('button[type="submit"]')
      button.disabled = true
      try {
        await request('/api/update/token', { method: 'POST', body: JSON.stringify({ token: form.get('token') }) })
        state.update = await request('/api/update/status')
        state.updateCheck = null
        toast('GitHub 访问令牌已安全保存')
        renderUpdate()
        void checkForUpdate()
      } catch (err) { toast(err.message, true); button.disabled = false }
    })
  }
  async function checkForUpdate() {
    try {
      state.updateCheck = await request('/api/update/check')
      state.lastUpdate = beijingNow()
      renderUpdate()
    } catch (err) {
      state.updateCheck = { configured: !!state.update?.configured, error: err.message }
      renderUpdate()
    }
  }
  async function removeGitHubToken() {
    try {
      await request('/api/update/token', { method: 'DELETE' })
      state.update = await request('/api/update/status')
      state.updateCheck = null
      renderUpdate()
      toast('服务器上的 GitHub 访问令牌已删除')
    } catch (err) { toast(err.message, true) }
  }
  async function installUpdate(build) {
    try {
      const result = await request('/api/update/install', { method: 'POST', body: JSON.stringify({ build }) })
      toast(result.message || '更新任务已启动')
      state.updateCheck = { configured: true, currentBuild: state.update?.currentBuild, latestBuild: build, pending: true }
      renderUpdate()
    } catch (err) { toast(err.message, true); void checkForUpdate() }
  }
  function loadingPanel(message) { document.querySelector('#page-content').innerHTML = pageHead(tabTitle(), '正在查询部署主机。') + `<div class="loading-card">${esc(message)}</div>` }
  async function loadTab(force = false) {
    if (state.busy) return
    state.busy = true
    if (force || state.tab !== 'live') loadingPanel('正在读取，请稍候…')
    try {
      if (state.tab === 'live') {
        state.metrics = await request('/api/metrics')
        state.lastUpdate = state.metrics.time
        renderLive()
      } else if (state.tab === 'boot') {
        state.boot = await request('/api/boot-history')
        state.lastUpdate = beijingNow()
        renderBoot()
      } else if (state.tab === 'login') {
        const [history, whitelist] = await Promise.all([request('/api/login-history'), request('/api/whitelist')])
        state.login = history
        state.whitelist = whitelist.addresses || []
        state.autoBlock = state.login.autoBlock
        state.lastUpdate = beijingNow()
        renderLoginHistory()
      } else if (state.tab === 'firewall') {
        state.firewall = await request('/api/firewall')
        state.lastUpdate = beijingNow()
        renderFirewall()
      } else if (state.tab === 'update') {
        state.update = await request('/api/update/status')
        state.lastUpdate = beijingNow()
        renderUpdate()
      }
      renderAppChrome()
    } catch (err) {
      renderError(err.message || '读取失败。')
      toast(err.message || '读取失败。', true)
    } finally { state.busy = false }
  }
  function renderAppChrome() {
    document.querySelectorAll('.nav button').forEach(button => button.classList.toggle('active', button.dataset.tab === state.tab))
    document.querySelector('.crumb').innerHTML = `监控 / <b>${tabTitle()}</b>`
    const host = state.metrics?.host || state.boot?.host || state.login?.host || state.firewall?.host || 'Linux 主机'
    document.querySelectorAll('.host-name').forEach(node => { node.textContent = host })
    const chip = document.querySelector('.server-chip')
    if (chip) chip.innerHTML = `<i class="dot"></i>${esc(host)}`
  }
  function beijingNow() { return new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(new Date()) }
  function confirmAction(title, detail, label, action) {
    const cover = document.createElement('div')
    cover.className = 'confirm-cover'
    cover.innerHTML = `<section class="confirm-card" role="alertdialog" aria-modal="true"><h3>${esc(title)}</h3><p>${esc(detail)}</p><div class="confirm-actions"><button class="secondary" data-confirm="cancel">取消</button><button class="danger-button" data-confirm="ok">${esc(label)}</button></div></section>`
    document.body.appendChild(cover)
    cover.addEventListener('click', event => { const choice = event.target.closest('[data-confirm]')?.dataset.confirm; if (!choice) return; cover.remove(); if (choice === 'ok') void action() })
  }
  async function changeFirewall(action, ip) {
    try {
      const result = await request('/api/firewall', { method: 'POST', body: JSON.stringify({ action, ip }) })
      state.firewall = result.state || result
      state.lastUpdate = beijingNow()
      renderFirewall()
      toast(result.message || (action === 'block' ? `已拉黑 ${ip}` : `已解除 ${ip}`))
    } catch (err) { toast(err.message, true); await refreshCurrent() }
  }
  async function changeAutoBlock() {
    try {
      const result = await request('/api/auto-block', { method: 'POST', body: JSON.stringify({ enabled: !state.autoBlock }) })
      state.autoBlock = result.enabled
      if (state.login) { state.login.autoBlock = result.enabled; state.login.autoBlockMessage = result.message }
      if (state.tab === 'login') renderLoginHistory()
      else if (state.tab === 'boot' && state.boot) { state.boot.autoBlock = result.enabled; renderBoot() }
      scheduleTimers()
      toast(`自动封禁已${result.enabled ? '开启' : '关闭'}`)
    } catch (err) { toast(err.message, true) }
  }
  async function refreshCurrent() { if (!state.busy) await loadTab(true) }
  app.addEventListener('click', event => {
    const tab = event.target.closest('[data-tab]')?.dataset.tab
    if (tab) {
      if (state.tab === tab) return
      state.tab = tab; state.query = ''; state.suspectView = false; state.filter = '全部'
      renderApp(); void loadTab(true); return
    }
    const filter = event.target.closest('[data-filter]')?.dataset.filter
    if (filter) { state.filter = filter; state.suspectView = false; renderLoginHistory(); return }
    const actionNode = event.target.closest('[data-action]')
    if (!actionNode) return
    const action = actionNode.dataset.action
    if (action === 'refresh') void refreshCurrent()
    if (action === 'logout') void logout()
    if (action === 'suspects') { state.suspectView = !state.suspectView; renderLoginHistory() }
    if (action === 'remove-whitelist') {
      const ip = actionNode.dataset.ip
      confirmAction('从白名单移除？', `${ip} 移除后可能在下次启动或后台检查时被自动封禁。`, '移除地址', async () => {
        try {
          const result = await request('/api/whitelist', { method: 'DELETE', body: JSON.stringify({ ip }) })
          state.whitelist = result.addresses || []
          toast(result.message || 'IP 已从白名单移除')
          renderLoginHistory()
        } catch (err) { toast(err.message, true) }
      })
    }
    if (action === 'auto-block') void changeAutoBlock()
    if (action === 'check-update') void checkForUpdate()
    if (action === 'remove-github-token') confirmAction('删除 GitHub 访问令牌？', '服务器将无法再读取私有仓库的更新。', '删除令牌', () => removeGitHubToken())
    if (action === 'install-update') confirmAction('安装最新构建？', '监控服务会短暂重启，更新期间页面连接可能中断。', '开始更新', () => installUpdate(actionNode.dataset.build))
    if (action === 'block') {
      const ip = actionNode.dataset.ip
      const successes = state.login?.attempts?.filter(a => a.source === ip && a.result === 'accepted').length || 0
      confirmAction('拉黑此 IP？', `${ip} 将被拒绝访问服务器的全部入站端口和协议。${successes ? `近期有 ${successes} 次成功登录记录，请先确认该来源不会影响正常使用。` : ''}`, '确认拉黑', () => changeFirewall('block', ip))
    }
    if (action === 'unblock') {
      const ip = actionNode.dataset.ip
      confirmAction('解除此 IP 封禁？', `将移除本监控应用为 ${ip} 添加的 UFW 规则。`, '解除封禁', () => changeFirewall('unblock', ip))
    }
  })
  async function logout() {
    try { await request('/api/logout', { method: 'POST', body: '{}' }) } catch (_) {}
    state.csrf = ''; state.metrics = state.boot = state.login = state.firewall = null
    renderSignIn()
  }
  function scheduleTimers() {
    clearInterval(metricsTimer)
    clearInterval(loginTimer)
    metricsTimer = setInterval(() => { if (!state.busy && !document.hidden && state.tab === 'live') void loadTab() }, 5000)
    loginTimer = setInterval(() => { if (!state.busy && !document.hidden && state.tab === 'login' && state.autoBlock) void loadTab() }, 30000)
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return
    if ((state.tab === 'live' || state.tab === 'login' && state.autoBlock) && !state.busy) void loadTab()
  })
  async function start() {
    try {
      const session = await request('/api/session')
      if (!session.authenticated) { renderSignIn('', session.username || 'admin'); return }
      state.csrf = session.csrf
      renderApp()
      await loadTab(true)
      scheduleTimers()
    } catch (_) { renderSignIn('无法连接服务器，请刷新页面重试。') }
  }
  start()
})()
