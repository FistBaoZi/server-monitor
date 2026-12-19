(() => {
  const state = { csrf: '', tab: 'live', metrics: null, boot: null, login: null, firewall: null, firewallBackend: null, serviceLogs: null, update: null, updateCheck: null, whitelist: [],
    filter: '全部', query: '', suspectView: false, busy: false, lastUpdate: '', autoBlock: false,
    nodeId: 'local', local: null, nodes: [] }
  let page = new AbortController()
  let session = new AbortController()
  let batch = null
  const reports = { update: [], whitelist: [] }
  const remote = () => state.nodeId !== 'local'
  const selectedNode = () => remote() ? state.nodes.find(n => n.id === state.nodeId) : state.local
  const resetFilters = () => Object.assign(state, { filter: '全部', query: '', suspectView: false })
  function clearData() {
    Object.assign(state, { metrics: null, boot: null, login: null, firewall: null, firewallBackend: null, firewallBatchResult: null, serviceLogs: null, whitelist: [],
      update: null, updateCheck: null, lastUpdate: '', autoBlock: false })
    resetFilters()
  }
  const app = document.querySelector('#app')
  const toastNode = document.querySelector('#toast')
  let toastTimer = 0
  let metricsTimer = 0
  let loginTimer = 0
  const icon = name => {
    const paths = {
      nodes: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M11 6.5h6m-6 11h6"/>',
      plus: '<path d="M12 5v14M5 12h14"/>',
      chevron: '<path d="m6 9 6 6 6-6"/>',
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
    const signal = options.signal || page.signal
    const localOnly = ['/api/session', '/api/login', '/api/logout', '/api/update/latest', '/api/service-logs']
    if (remote() && !path.startsWith('/api/nodes') && !localOnly.includes(path)) {
      if (options.method && options.method !== 'GET') throw new Error('此操作需要在目标节点本机执行。')
      path = `/api/nodes/${encodeURIComponent(state.nodeId)}/${path.slice('/api/'.length)}`
    }
    const headers = new Headers(options.headers || {})
    if (options.body) headers.set('Content-Type', 'application/json')
    if (options.method && options.method !== 'GET' && state.csrf) headers.set('X-CSRF-Token', state.csrf)
    const response = await fetch(path, { credentials: 'same-origin', cache: 'no-store', ...options, headers, signal })
    const body = await response.json().catch(() => ({}))
    signal.throwIfAborted()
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
    session.abort()
    session = new AbortController()
    batch = null
    reports.update = []
    reports.whitelist = []
    page.abort()
    page = new AbortController()
    document.querySelectorAll('.confirm-cover, dialog.node-dialog').forEach(el => el.remove())
    clearData()
    Object.assign(state, { csrf: '', nodeId: 'local', local: null, nodes: [], busy: false })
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
        await openConsole(result.csrf)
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
        ${navButton('live', '实时状态', 'gauge')}${navButton('boot', '重启排查', 'history')}${navButton('login', 'SSH 登录', 'login')}${navButton('whitelist', 'IP 白名单', 'shield')}${navButton('firewall', '防火墙管理', 'firewall')}${!remote() ? navButton('logs', '服务日志', 'history') : ''}${navButton('update', '在线更新', 'update')}${navButton('nodes', '节点管理', 'nodes')}
      </nav><div class="side-bottom"><div class="host-card"><div class="host-label"><i></i>${remote() ? '远程主机' : '当前监控主机'}</div><code class="host-name"></code></div><div class="side-footer"><span>Linux · UTC+8</span><button data-action="logout">退出登录</button></div></div>
    </aside><main class="main"><header class="topbar"><div class="crumb">监控 / <b>${tabTitle()}</b></div><div class="top-actions">
      <div id="node-picker"></div><button class="icon-button" data-action="refresh" aria-label="刷新" title="刷新">${icon('refresh')}</button>
      <button class="icon-button mobile-logout" data-action="logout" aria-label="退出登录">${icon('logout')}</button></div></header>
      <section id="page-content">${loadingView()}</section>
    </main></div>`
    renderAppChrome()
  }
  function tabTitle() { return ({ live: '实时状态', boot: '重启排查', login: 'SSH 登录', whitelist: 'IP 白名单', firewall: '防火墙管理', logs: '服务日志', update: '在线更新', nodes: '节点管理' })[state.tab] }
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
  function autoControl(enabled) {
    return remote() ? icon('shield') : `<button class="switch" role="switch" aria-label="自动封禁" aria-checked="${!!enabled}" data-action="auto-block"></button>`
  }
  function autoPolicy() {
    if (remote() && !state.update?.managementSupported) return '自动封禁条件由远程节点上的服务版本决定。'
    return '同一 IP 在 SSH 日志样本中累计失败 3 次即封禁。无效账号计入失败，成功登录不清零。白名单和受保护地址除外。'
  }
  function managementHint() {
    if (!remote() || state.update?.management) return ''
    if (!state.update) return '暂时无法读取节点权限，请刷新重试。'
    if (!state.update.managementSupported) return '请先登录该节点升级服务，再到「节点管理」开启管理权限。'
    return '系统令牌仅可查看。请登录该节点，在「节点管理」中开启管理权限。'
  }
  function renderBoot() {
    const data = state.boot
    if (!data) return renderError('无法读取系统启动日志。')
    const sections = (data.sections || []).map(section => `<details class="history-section" ${section.key === 'events' ? 'open' : ''}><summary>${esc(bootLabels[section.key] || section.key)}<small>${section.lines?.length ? `${section.lines.length} 行` : section.notice ? '查看提示' : '无记录'}</small></summary>
      ${section.notice ? `<p class="history-notice">${esc(section.notice)}</p>` : ''}${section.lines?.length ? `${bootGuides[section.key] ? `<p class="history-notice" style="color:#82979b">${esc(bootGuides[section.key])}</p>` : ''}<pre>${esc(section.lines.join('\n'))}</pre>` : ''}</details>`).join('')
    document.querySelector('#page-content').innerHTML = pageHead('重启排查', '查看最近开关机记录、上次启动日志和可能的异常线索。') +
      `<div class="switch-row">${autoControl(data.autoBlock)}<div class="switch-copy"><b>自动封禁${data.autoBlock ? '已开启' : '已关闭'}</b><small>${autoPolicy()}</small></div></div><section class="panel"><div class="panel-head"><div><h2>系统启动记录</h2><p>${esc(data.host)} · 服务器时区 ${esc(data.timezone || '未知')} · 北京时间 UTC+8</p></div></div><div class="panel-body"><div class="boot-times"><div class="boot-time"><small>最近开机时间</small><b>${esc(data.bootTime || '未获取到')}</b></div><div class="boot-time"><small>服务器当前时间</small><b>${esc(data.serverTime || '未获取到')}</b></div></div>${sections}</div></section>`
  }
  function renderServiceLogs() {
    const data = state.serviceLogs
    if (!data) return renderError('无法读取服务日志。')
    const lines = data.lines || []
    document.querySelector('#page-content').innerHTML = pageHead('服务日志', '查看本机 server-monitor.service 最近 200 行日志，排查后台操作失败原因。') +
      `<section class="panel"><div class="panel-head"><div><h2>server-monitor.service</h2><p>systemd 日志 · 最近 ${lines.length} 行 · ${esc(data.updatedAt || '刚刚')}</p></div><button class="secondary" data-action="refresh">${icon('refresh')}刷新</button></div><div class="panel-body">
      ${data.error ? `<p class="history-notice" role="alert">${esc(data.error)}</p>` : ''}
      <details class="history-section" open><summary>日志内容<small>${lines.length} 行</small></summary><pre class="service-log-output">${esc(lines.join('\n') || '暂无服务日志。')}</pre></details>
      </div></section>`
  }
  const filters = ['全部', '成功', '失败', '无效账号']
  function attemptMatches(a, query) { return `${a.user} ${a.source}`.toLowerCase().includes(query) }
  function failedLoginSources(attempts) {
    return [...new Set((attempts || []).filter(a => a.result === 'failed' || a.result === 'invalid').map(a => a.source).filter(Boolean))]
  }
  function renderLoginHistory() {
    const data = state.login
    if (!data) return renderError('无法读取 SSH 登录记录。')
    const search = state.query.trim().toLowerCase()
    const attempts = data.attempts || []
    const matches = attempts.filter(a => attemptMatches(a, search))
    const trustedIPs = new Set(state.whitelist || [])
    const blocked = new Map((state.firewall?.rules || []).map(rule => [rule.source, rule]))
    const protectedIPs = new Set(state.firewall?.protectedIPs || [])
    const firewallName = state.firewall?.backendName || state.firewall?.backend || 'nftables'
    function ipAction(ip) {
      if (!ip || ip === '—') return '—'
      if (blocked.has(ip)) {
        const note = blocked.get(ip).shadowed ? '已有拒绝规则，可能被前面的放行规则覆盖' : `${firewallName} 已有此 IP 的拒绝规则`
        return `<span class="tag failed" title="${note}">已封禁</span>`
      }
      if (trustedIPs.has(ip)) return '<span class="tag success">已信任</span>'
      if (!state.firewall?.active) return `<span class="tag">${esc(firewallName)} 不可用</span>`
      if (protectedIPs.has(ip)) return '<span class="tag">受保护</span>'
      if (remote() && !state.update?.management) return `<button class="inline-action" disabled title="${esc(managementHint())}">拉黑</button>`
      return `<button class="inline-action" data-action="block" data-ip="${esc(ip)}">拉黑</button>`
    }
    const suspects = (data.suspects || []).filter(a => a.source.toLowerCase().includes(search) || a.users?.some(u => u.toLowerCase().includes(search)))
    const failedSources = failedLoginSources(attempts)
    const eligibleFailedSources = failedSources.filter(ip => !blocked.has(ip) && !trustedIPs.has(ip) && !protectedIPs.has(ip))
    const canBatchBlock = !!state.firewall?.active && (!remote() || !!state.update?.management)
    const bulkBlockButton = `<button class="danger-button" data-action="block-failed" ${!canBatchBlock || !eligibleFailedSources.length || state.firewallBatch ? 'disabled' : ''} title="封禁最近显示的失败记录来源 IP">${state.firewallBatch ? '正在封禁…' : `一键封禁失败 IP（${eligibleFailedSources.length}）`}</button>`
    const displayRows = state.suspectView ? suspects.map(row => {
      const trusted = trustedIPs.has(row.source)
      const condition = blocked.has(row.source) ? `${firewallName} 已有拒绝规则` : trusted ? '白名单' : protectedIPs.has(row.source) ? '受保护' : row.autoEligible ? '已达到封禁条件' : '未达到封禁条件'
      return `<tr><td class="mono">${esc(row.source)}${trusted ? '<small class="trusted-label">白名单信任</small>' : ''}</td><td><b>${row.failures}</b> / ${row.peak} 次<small class="suspect-activity">近 10 分钟失败 ${row.recentFailures || 0} · 成功 ${row.recentSuccesses || 0} · ${condition}</small></td><td>${esc((row.users || []).join('、') || '—')}</td><td class="mono">${esc(row.lastTime)}</td><td>${ipAction(row.source)}</td></tr>`
    }).join('') : matches.filter(a => state.filter === '全部' || (state.filter === '成功' && a.result === 'accepted') || (state.filter === '失败' && a.result === 'failed') || (state.filter === '无效账号' && a.result === 'invalid')).map(row => {
      const tag = row.result === 'accepted' ? '<span class="tag success">成功</span>' : row.result === 'invalid' ? '<span class="tag invalid">无效账号</span>' : '<span class="tag failed">失败</span>'
      const method = ({ password: '密码', publickey: '公钥', pam: 'PAM', 'keyboard-interactive/pam': '交互式 / PAM' })[row.method] || row.method || '—'
      const action = ipAction(row.source)
      return `<tr><td class="mono">${esc(row.source || '—')}</td><td>${esc(row.user || '—')}</td><td class="mono">${esc(row.time)}</td><td>${esc(method)}</td><td>${tag}</td><td>${action}</td></tr>`
    }).join('')
    const suspectLabel = `疑似来源 ${suspects.length}`
    const rowCount = state.suspectView ? suspects.length : matches.length
    const sourceText = data.source ? `${esc(data.source)} · ` : ''
    const autoStatus = data.autoBlockError
      ? `<p class="auto-status error" role="alert">后台检查失败 ${data.autoBlockCheckedAt ? `· ${esc(data.autoBlockCheckedAt)}` : ''} · ${esc(data.autoBlockError)}</p>`
      : `<p class="auto-status" role="status">${data.autoBlockCheckedAt ? `最近后台检查 ${esc(data.autoBlockCheckedAt)} · ` : ''}${esc(data.autoBlockMessage || '后台自动检查，无需保持此页面打开。')}</p>`
    const batchFailureDetails = state.firewallBatchResult?.failed?.length
      ? `<details class="history-section"><summary>批量封禁失败 ${state.firewallBatchResult.failed.length} 个 IP</summary><div class="panel-body">${state.firewallBatchResult.failed.slice(0, 20).map(item => `<p class="auto-status error">${esc(item.ip)} · ${esc(item.error)}</p>`).join('')}</div></details>`
      : ''
    document.querySelector('#page-content').innerHTML = pageHead('SSH 登录', '查看登录尝试和疑似来源。拉黑会拒绝该 IP 访问所选节点的所有入站端口。') +
      `<div class="switch-row">${autoControl(data.autoBlock)}<div class="switch-copy"><b>自动封禁${data.autoBlock ? '已开启' : '已关闭'}</b><small>${autoPolicy()}</small></div></div>${autoStatus}
      ${managementHint() ? `<p class="history-notice">${managementHint()}</p>` : ''}
      ${batchFailureDetails}
      ${state.firewall?.notice ? `<p class="history-notice">${esc(state.firewall.notice)}</p>` : ''}
      ${data.notice ? `<p class="history-notice">${esc(data.notice)}</p>` : ''}<div class="toolbar"><div class="segmented">${filters.map(name => `<button data-filter="${name}" class="${!state.suspectView && state.filter === name ? 'active' : ''}">${name}</button>`).join('')}<button data-action="suspects" class="${state.suspectView ? 'active' : ''}">${suspectLabel}</button></div><input class="search-input" type="search" aria-label="搜索用户名或 IP" placeholder="搜索账号或 IP" value="${esc(state.query)}">${bulkBlockButton}</div>
      <div class="section-title" style="margin-top:0"><small>${sourceText}${state.suspectView ? '按来源累计失败次数，10 分钟峰值仅供参考。' : '最多显示最近 200 次登录尝试。失败包括无效账号。'}</small><small>${rowCount} 条</small></div>
      <div class="table-wrap"><table class="data-table ssh-table"><thead><tr>${state.suspectView ? '<th>来源 IP</th><th>失败总数 / 10 分钟峰值</th><th>尝试账号</th><th>最近失败（北京时间）</th><th>操作</th>' : '<th>来源 IP</th><th>账号</th><th>登录时间（北京时间）</th><th>认证方式</th><th>结果</th><th>操作</th>'}</tr></thead><tbody>${displayRows || `<tr><td class="table-empty" colspan="6">${state.suspectView ? '近期没有达到标记条件的来源。' : '没有符合条件的 SSH 登录记录。'}</td></tr>`}</tbody></table></div>`
    const input = document.querySelector('.search-input')
    input.addEventListener('input', event => { state.query = event.target.value; renderLoginHistory(); const next = document.querySelector('.search-input'); next.focus(); next.setSelectionRange(next.value.length, next.value.length) })
  }
  function renderWhitelist() {
    const trustedIPs = new Set(state.whitelist)
    const whitelistForm = remote() ? '' : `<form id="whitelist-form" class="whitelist-form"><input class="ip-input" name="ip" aria-label="可信 IP" placeholder="IPv4 或 IPv6 地址" autocomplete="off" spellcheck="false" required><button class="primary" type="submit">加入白名单</button></form>`
    const addresses = [...trustedIPs].map(ip => `<span class="whitelist-item"><code>${esc(ip)}</code>${remote() ? '' : `<button type="button" data-action="remove-whitelist" data-ip="${esc(ip)}" aria-label="移除 ${esc(ip)}">移除</button>`}</span>`).join('')
    document.querySelector('#page-content').innerHTML = pageHead('IP 白名单', remote() ? '查看该节点的白名单。切回本机可向其他节点同步地址。' : '请先添加常用的管理 IP，避免 SSH 登录失败后被封禁。') +
      `<section class="panel whitelist-panel"><div class="panel-head"><div><h2>可信 IP 白名单</h2><p>自动和手动封禁都会跳过这些地址。添加时会尝试解除本应用的封禁，保留外部防火墙规则。</p></div><span class="rule-count">${trustedIPs.size} / 256</span></div><div class="panel-body">${whitelistForm}<div class="whitelist-list">${addresses || '<small class="whitelist-empty">尚未添加可信地址。</small>'}</div></div></section>` +
      batchPanel('whitelist')
    if (batch) document.querySelectorAll('#whitelist-form button, [data-action="remove-whitelist"]').forEach(b => { b.disabled = true })
    document.querySelector('#whitelist-form')?.addEventListener('submit', async event => {
      event.preventDefault()
      if (batch) return
      const form = new FormData(event.currentTarget)
      const button = event.currentTarget.querySelector('button')
      button.disabled = true
      try {
        const result = await request('/api/whitelist', { method: 'POST', body: JSON.stringify({ ip: form.get('ip') }) })
        reports.whitelist = []
        state.whitelist = result.addresses || []
        toast(result.message || 'IP 已加入白名单')
        await loadTab(true)
      } catch (err) { if (err.name === 'AbortError' || !state.csrf) return; toast(err.message, true); button.disabled = false }
    })
  }
  function renderFirewall() {
    const data = state.firewall
    if (!data) return renderError('无法读取防火墙状态。')
    const active = !!data.active
    const rules = data.rules || []
    const backend = data.backendName || data.backend || state.firewallBackend?.backendName || state.firewallBackend?.backend || 'unknown'
    const backendLabel = backend === 'ufw' ? 'UFW' : backend === 'nftables' ? 'nftables' : '未配置'
    const nftablesInstalled = !!state.firewallBackend?.nftablesInstalled
    const nftablesHelperInstalled = !!state.firewallBackend?.nftablesHelperInstalled
    const migrationPending = !!data.migrationPending || !!data.ufwActive
    const migrationUnverified = backend === 'nftables' && !data.migrationKnown
    const needsMigration = !remote() && (!(active && backend === 'nftables') || migrationPending || migrationUnverified)
    const canMigrate = nftablesInstalled && nftablesHelperInstalled
    const backendStatus = active && migrationPending
      ? 'nftables 已启用，UFW 规则待迁移'
      : active && migrationUnverified
        ? 'nftables 已启用，迁移状态未确认'
      : active
        ? `${backendLabel} 已启用`
      : backend === 'nftables' && !nftablesInstalled
        ? 'nftables 未安装'
        : backend === 'nftables' && !nftablesHelperInstalled
          ? 'nftables 管理组件未安装'
          : `${backendLabel} 不可用`
    const rows = rules.map(rule => `<tr><td class="mono">${esc(rule.source)}</td><td>${rule.managed ? '<span class="tag invalid">监控应用</span>' : '<span class="tag">外部规则</span>'}</td><td>${rule.shadowed ? '<span class="tag invalid">可能被放行规则覆盖</span>' : '<span class="tag success">有效</span>'}</td><td>${!remote() && rule.managed ? `<button class="inline-action" data-action="unblock" data-ip="${esc(rule.source)}">解除封禁</button>` : '只读'}</td></tr>`).join('')
    const installLabel = nftablesInstalled ? '安装 nftables 管理组件' : '安装 nftables'
    const setupButton = needsMigration && !migrationUnverified ? canMigrate
      ? '<button class="secondary" data-action="migrate-firewall">迁移规则并切换</button>'
      : `<button class="secondary" data-action="install-firewall" data-label="${installLabel}">${installLabel}</button>` : ''
    const setupDescription = !nftablesInstalled
      ? '先补齐管理组件并安装 nftables 软件包。此步骤不会更改或停用现有 UFW 规则。'
      : !nftablesHelperInstalled
        ? 'nftables 软件包已安装，管理组件缺失。先补齐管理组件，此步骤不会更改或停用现有 UFW 规则。'
        : migrationPending
          ? 'nftables 表已存在，但 UFW 规则迁移尚未完成。迁移将同步规则、启用开机恢复并停用 UFW。'
        : migrationUnverified
          ? '当前辅助程序没有提供迁移状态。请先通过部署更新脚本同步服务器组件，然后刷新此页面。'
        : 'nftables 已安装。迁移会复制 UFW 规则、启用 nftables，并停用 UFW。'
    const firewallNotice = migrationUnverified
      ? '无法确认 UFW 规则是否已迁移。请在此服务器运行 deploy/update.sh 更新辅助程序和 systemd 配置。'
      : migrationPending && remote()
      ? '此节点的 UFW 仍处于启用状态。请登录该节点本机面板迁移规则。'
      : migrationPending
        ? '检测到 UFW 仍待迁移。当前封禁操作使用 nftables，UFW 规则尚未同步。'
      : !remote() && !nftablesInstalled && !nftablesHelperInstalled
      ? 'nftables 软件包和管理组件尚未安装，现有 UFW 规则保持不变。'
      : !remote() && !nftablesHelperInstalled
        ? 'nftables 管理组件缺失，请先点击下方按钮补齐。'
        : !remote() && !nftablesInstalled
          ? 'nftables 软件包未安装，现有 UFW 规则保持不变。'
          : data.notice || `当前访问来源 ${data.clientIP || '未知'} · 本机地址 ${data.serverIP || '未知'}`
    document.querySelector('#page-content').innerHTML = pageHead('防火墙管理', remote() ? '查看远程节点的入站封禁和规则顺序。' : '管理 nftables 集合中的单 IP 封禁，支持从 UFW 迁移现有规则。') +
      `<div class="firewall-banner ${active ? '' : 'off'}"><span class="firewall-symbol">${icon('firewall')}</span><div class="firewall-copy"><b>${esc(backendStatus)}</b><small>${esc(firewallNotice)}</small></div><span class="rule-count">${rules.length} 条封禁地址</span></div>
      ${needsMigration ? `<section class="panel firewall-switch"><div class="panel-head"><div><h2>切换到 nftables</h2><p>${setupDescription}</p></div>${setupButton}</div><div class="panel-body"><p class="history-notice">${migrationUnverified ? '部署更新会安装当前版本的 nftables 辅助程序、创建可写规则目录并重启服务。' : '执行迁移前，请确认当前 SSH 管理 IP 和主节点 IP 已在白名单中，并保留当前 SSH 会话。'}</p></div></section>` : ''}
      <section class="panel"><div class="panel-head"><div><h2>单 IP 入站封禁</h2><p>封禁会拒绝目标 IP 访问所有端口和协议，操作前请核对地址。</p></div><button class="secondary" data-action="refresh">${icon('refresh')}刷新</button></div><div class="panel-body">
      ${managementHint() ? `<p class="history-notice">${managementHint()}</p>` : `<form class="manual-ban" id="ban-form"><input class="ip-input" name="ip" placeholder="IPv4 或 IPv6 地址" autocomplete="off" spellcheck="false" ${active ? '' : 'disabled'}><button class="danger-button" type="submit" ${active ? '' : 'disabled'}>添加封禁</button></form>`}
      ${active ? '' : `<p class="history-notice">${esc(needsMigration ? setupDescription : data.notice || `${backendLabel} 未处于启用状态，写入操作已停用。`)}</p>`}
      <div class="table-wrap"><table class="data-table"><thead><tr><th>来源 IP</th><th>规则来源</th><th>规则状态</th><th>操作</th></tr></thead><tbody>${rows || '<tr><td class="table-empty" colspan="4">未发现单 IP 全端口封禁规则。</td></tr>'}</tbody></table></div>
      <details class="history-section" style="margin-top:15px"><summary>${esc(backendLabel)} 规则原文<small>${data.lines?.length || 0} 行</small></summary><pre>${esc((data.lines || []).join('\n') || '暂无规则输出')}</pre></details>
      </div></section>`
    document.querySelector('#ban-form')?.addEventListener('submit', event => {
      event.preventDefault()
      const ip = new FormData(event.currentTarget).get('ip')?.trim()
      if (ip) confirmAction('拉黑此 IP？', `${ip} 将无法访问「${selectedNode()?.name || "本机"}」的全部入站端口和协议。`, '确认拉黑', () => changeFirewall('block', ip))
    })
  }
  function batchPanel(kind) {
    if (remote() || !state.nodes.length) return ''
    const update = kind === 'update'
    const count = state.nodes.length + (update ? 1 : 0)
    const disabled = batch || (update ? state.updateCheck?.pending : !state.whitelist.length)
    const rows = reports[kind].map(row => `<div class="node-row">
      <div class="node-symbol">${icon(row.local ? 'network' : 'nodes')}</div>
      <div class="node-info"><strong>${esc(row.name)}${row.local ? ' · 本机' : ''}</strong>
      ${row.message ? `<small>${esc(row.message)}</small>` : ''}</div>
      <span class="tag ${row.style || ''}">${row.status}</span></div>`).join('')
    return `<section class="panel node-panel" id="batch-panel">
      <div class="panel-head"><div><h2>${update ? '所有节点' : '同步到远程节点'} <span class="rule-count">${count}</span></h2>
      <p>${update ? '各节点自行检查最新构建，发现新版本时启动更新。本机最后执行。' : '将本机白名单合并到其他节点。保留各节点原有地址，移除操作不同步。'}</p>
      <p>${batch ? '任务进行中，请保持此页面打开。' : '请在目标节点的「节点管理」中开启管理权限。'}</p></div>
      <button class="primary" data-action="batch" ${disabled ? 'disabled' : ''}>${icon(update ? 'update' : 'refresh')}${batch === kind ? '处理中…' : update ? '一键更新所有节点' : '同步到所有节点'}</button></div>
      <div aria-live="polite">${rows}</div></section>`
  }
  function confirmBatch() {
    if (batch || remote() || state.busy) return
    const kind = state.tab
    const targets = [...state.nodes]
    if (kind === 'update') targets.push(state.local)
    const detail = kind === 'update'
      ? `将检查 ${targets.length} 个节点，有更新的服务会短暂重启。即使部分节点失败，也会继续处理其他节点，最后更新本机。`
      : `将本机的 ${state.whitelist.length} 个可信地址合并到 ${targets.length} 个节点，并尝试解除这些地址由本应用添加的封禁。各节点原有地址都会保留。`
    confirmAction(kind === 'update' ? '更新所有节点？' : '同步 IP 白名单？', detail, kind === 'update' ? '开始更新' : '开始同步', () => runBatch(kind, targets))
  }
  async function runBatch(kind, targets) {
    if (batch || remote()) return
    const signal = session.signal
    batch = kind
    const update = kind === 'update'
    const rows = reports[kind] = targets.map(node => ({ id: node.id, name: node.name, local: node.id === 'local', status: '等待中' }))
    function refreshBatch() {
      if (signal.aborted || remote()) return
      const panel = document.querySelector('#batch-panel')
      if (panel) panel.outerHTML = batchPanel(state.tab)
      document.querySelectorAll('#whitelist-form button, [data-action="remove-whitelist"], [data-action="install-update"], [data-action="check-update"]').forEach(button => { button.disabled = !!batch })
    }
    async function processNode(row) {
      if (signal.aborted) return
      row.status = update ? '检查中' : '同步中'
      refreshBatch()
      const base = row.local ? '/api/' : `/api/nodes/${encodeURIComponent(row.id)}/`
      try {
        const result = await request(base + (update ? 'update/latest' : 'whitelist/sync'), { method: 'POST', body: '{}', signal })
        if (update ? typeof result.started !== 'boolean' : !Number.isInteger(result.added)) throw new Error('未收到有效的节点操作结果，请刷新核对。')
        row.status = update ? result.started ? '已启动' : '已是最新' : '已同步'
        row.message = update ? result.started ? `构建 ${result.currentBuild} → ${result.latestBuild}，重启后请核对版本。` : `构建 ${result.currentBuild}` : result.message
        row.style = 'success'
        if (row.local && result.started) {
          if (!remote()) state.updateCheck = { ...result, pending: true }
          if (!remote() && state.tab === 'update') renderUpdate()
        }
      } catch (err) {
        if (signal.aborted) return
        row.status = '失败'
        row.message = err.message
        row.style = 'failed'
      }
      refreshBatch()
    }
    // Keep the hub available until every remote request has returned.
    const queue = rows.filter(row => !row.local)
    async function worker() {
      while (queue.length && !signal.aborted) await processNode(queue.shift())
    }
    await Promise.all(Array.from({ length: Math.min(4, queue.length) }, worker))
    if (update) await processNode(rows.at(-1))
    if (signal.aborted) return
    batch = null
    refreshBatch()
    const failed = rows.filter(row => row.style === 'failed').length
    toast(`${update ? '更新请求' : '白名单同步'}已处理，共 ${rows.length} 个节点，失败 ${failed} 个。`, failed > 0)
  }
  function renderUpdate() {
    const data = state.update || {}
    if (remote()) {
      document.querySelector('#page-content').innerHTML = pageHead('在线更新', '切回本机后，可一键更新所有节点。') +
        `<div class="update-result"><b>当前构建 ${esc(data.currentBuild)}</b><p>${managementHint() || '该节点允许主节点发起更新。'}</p></div>`
      return
    }
    const check = state.updateCheck
    const result = check?.error
      ? `<div class="error-card update-result" role="alert">${esc(check.error)}</div>`
      : check?.pending
        ? `<div class="update-result available"><div><b>更新任务已启动</b><p>systemd 正在下载、校验并安装构建 ${esc(check.latestBuild)}，服务完成重启后可重新登录确认状态。</p></div><span class="loader"></span></div>`
      : check?.available
        ? `<div class="update-result available"><div><b>发现新构建 ${esc(check.latestBuild)}</b><p>${esc(check.notes || 'GitHub latest Release 已提供当前服务器架构的更新。')}</p></div><button class="primary" data-action="install-update" ${batch ? 'disabled' : ''} data-build="${esc(check.latestBuild)}">安装并重启服务</button></div>`
      : `<div class="update-result"><b>${check?.latestBuild ? `当前已是最新构建 ${esc(check.currentBuild)}` : `当前构建 ${esc(check?.currentBuild || data.currentBuild || '开发版')}`}</b><p>${esc(check?.notes || (check?.latestBuild ? '当前没有可用的新构建。' : '点击「检查更新」查询最新构建。'))}</p></div>`
    document.querySelector('#page-content').innerHTML = pageHead('在线更新', '检查并安装 FistBaoZi/server-monitor 公开仓库中的最新构建。') +
      `<section class="panel update-panel"><div class="panel-head"><div><h2>本机更新</h2><p>自动跟随公开仓库的 latest Release，无需配置访问令牌。</p></div><button class="secondary" data-action="check-update" ${batch ? 'disabled' : ''}>${icon('refresh')}检查更新</button></div><div class="panel-body">${result}<p class="update-warning">安装会下载对应服务器架构的程序，校验 GitHub 附件 SHA-256，通过受限系统辅助程序替换文件并重启服务。失败时会尝试回滚。</p></div></section>` +
      batchPanel('update')
  }
  async function checkForUpdate() {
    try {
      state.updateCheck = await request('/api/update/check')
      state.lastUpdate = beijingNow()
      renderUpdate()
    } catch (err) {
      if (err.name === 'AbortError' || !state.csrf) return
      state.updateCheck = { error: err.message }
      renderUpdate()
    }
  }
  async function installUpdate(build) {
    try {
      const result = await request('/api/update/install', { method: 'POST', body: JSON.stringify({ build }) })
      toast(result.message || '更新任务已启动')
      state.updateCheck = { currentBuild: state.update?.currentBuild, latestBuild: build, pending: true }
      renderUpdate()
    } catch (err) { if (err.name === 'AbortError' || !state.csrf) return; toast(err.message, true); void checkForUpdate() }
  }
  function loadingPanel(message) { document.querySelector('#page-content').innerHTML = pageHead(tabTitle(), '正在查询部署主机。') + `<div class="loading-card">${esc(message)}</div>` }
  async function openConsole(csrf) {
    state.csrf = csrf
    state.tab = 'live'
    try { await readNodes() } catch (err) {
      if (!state.csrf) return
      toast(err.message, true)
    }
    renderApp()
    scheduleTimers()
    await loadTab(true)
  }
  async function readNodes() {
    const { local, nodes } = await request('/api/nodes')
    state.local = local
    state.nodes = nodes || []
    if (!selectedNode()) {
      state.nodeId = 'local'
      clearData()
    }
  }
  function navigate(tab, id = state.nodeId) {
    page.abort()
    page = new AbortController()
    document.querySelectorAll('.confirm-cover, dialog.node-dialog').forEach(el => el.remove())
    state.busy = false
    if (id !== state.nodeId) clearData()
    state.nodeId = id
    state.tab = tab
    state.lastUpdate = ''
    resetFilters()
    renderApp()
    void loadTab(true)
  }
  function selectNode(id) {
    if (id !== 'local' && !state.nodes.some(n => n.id === id)) return
    navigate(state.tab === 'nodes' || state.tab === 'logs' && id !== 'local' ? 'live' : state.tab, id)
  }
  function renderPicker() {
    const picker = document.querySelector('#node-picker')
    if (!picker) return
    const local = state.local || { id: 'local', name: '本机' }
    const options = [local, ...state.nodes].map(n =>
      `<option value="${esc(n.id)}" ${n.id === state.nodeId ? 'selected' : ''}>${esc(n.name)}${n.id === 'local' ? ' · 本机' : ''}</option>`).join('')
    picker.innerHTML = `<label class="node-select">${icon('nodes')}<select aria-label="切换监控节点">${options}</select>${icon('chevron')}</label>
      ${remote() ? `<span class="tag ${state.update?.management ? 'success' : ''}">${state.update ? state.update.management ? '可管理' : '只读' : '远程'}</span>` : ''}`
    picker.querySelector('select').addEventListener('change', event => selectNode(event.target.value))
  }
  function renderNodes() {
    const local = state.local
    const rows = [local, ...state.nodes].map(node => {
      const here = node.id === 'local'
      const current = node.id === state.nodeId
      return `<div class="node-row" data-id="${esc(node.id)}">
        <div class="node-symbol">${icon(here ? 'network' : 'nodes')}</div>
        <div class="node-info"><div><strong>${esc(node.name)}</strong><span class="tag ${here ? 'success' : ''}">${here ? '本机' : '远程'}</span></div>
        <code>${esc(here ? node.host : node.url)}</code></div>
        <div class="node-actions">
        <button class="secondary" data-node-action="view">${current ? '当前节点' : '切换查看'}</button>
        <button class="secondary" data-node-action="edit">${here ? '重命名' : '编辑'}</button>
        ${here ? '' : '<button class="danger-button" data-node-action="remove">移除</button>'}</div></div>`
    }).join('')
    document.querySelector('#page-content').innerHTML = pageHead('节点管理', '通过右上角切换节点。要远程操作，请先登录目标服务器，在本页开启该服务器的管理权限。') +
      `<section class="panel node-panel"><div class="panel-head"><div><h2>监控节点 <span class="rule-count">${state.nodes.length + 1}</span></h2>
      <p>在被监控服务器上生成系统令牌，然后在这里添加节点。</p></div>
      <button class="primary" data-node-action="add">${icon('plus')}添加节点</button></div>${rows}</section>
      <section class="panel node-panel"><div class="panel-head"><div><h2>本机系统令牌</h2>
      <p>供其他服务器访问「${esc(local.name)}」。新令牌默认为只读。</p></div></div>
      <div class="node-row"><div class="node-symbol">${icon('lock')}</div><div class="node-info"><strong>${local.tokenEnabled ? local.management ? '已开启管理权限' : '已启用只读访问' : '未生成令牌'}</strong>
      <small>${local.tokenEnabled ? '重新生成或撤销后，旧令牌立即失效，管理权限关闭。' : '生成后仅显示一次，请及时复制。'}</small></div>
      <div class="node-actions"><button class="secondary" data-node-action="generate">${local.tokenEnabled ? '重新生成' : '生成系统令牌'}</button>
      ${local.tokenEnabled ? '<button class="danger-button" data-node-action="revoke">撤销</button>' : ''}</div></div>
      ${local.tokenEnabled ? `<div class="node-row"><button class="switch" role="switch" aria-checked="${!!local.management}" aria-label="管理权限" data-node-action="management"></button>
      <div class="node-info"><strong>管理权限</strong><small>允许持有本机令牌的服务器拉黑单个 IP、合并白名单和启动本机更新。</small></div></div>` : ''}</section>`
  }
  function nodeDialog(title, body) {
    const dialog = document.createElement('dialog')
    dialog.className = 'node-dialog'
    dialog.setAttribute('aria-labelledby', 'dialog-title')
    dialog.innerHTML = `<h2 id="dialog-title">${esc(title)}</h2>${body}`
    document.body.appendChild(dialog)
    dialog.addEventListener('close', () => dialog.remove(), { once: true })
    dialog.querySelector('[data-close]').onclick = () => dialog.close()
    dialog.showModal()
    return dialog
  }
  function editNode(node) {
    const here = node?.id === 'local'
    const dialog = nodeDialog(!node ? '添加节点' : here ? '重命名本机' : '编辑节点',
      `<form autocomplete="off">
        <div class="field"><label for="node-name">节点名称</label><input id="node-name" name="name" value="${esc(node?.name)}" required autofocus maxlength="40" placeholder="例如 上海主机"></div>
        ${here ? '' : `<div class="field"><label for="node-url">节点地址</label>
        <input id="node-url" name="url" type="url" value="${esc(node?.url)}" placeholder="https://monitor.example.com" required ${node ? 'readonly' : ''}></div>
        <div class="field"><label for="node-token">系统令牌</label>
        <input id="node-token" name="token" type="password" autocomplete="new-password" spellcheck="false" placeholder="${node ? '留空保留原令牌' : '粘贴远程节点生成的令牌'}" ${node ? '' : 'required'}></div>
        <p>请先核对服务器的 HTTPS 地址。保存前会向该地址验证新令牌。</p>`}
        <p role="alert" class="node-error"></p><div class="confirm-actions">
        <button type="button" class="secondary" data-close>取消</button><button type="submit" class="primary">${node ? '保存' : '验证并添加'}</button></div>
      </form>`)
    dialog.querySelector('form').onsubmit = async event => {
      event.preventDefault()
      const form = event.currentTarget
      const fields = new FormData(form)
      const body = { name: fields.get('name').trim() }
      if (!node) body.url = fields.get('url').trim()
      if (fields.get('token')?.trim()) body.token = fields.get('token').trim()
      const save = form.querySelector('[type=submit]')
      save.disabled = true
      save.textContent = '正在保存…'
      form.querySelector('.node-error').textContent = ''
      try {
        await request(node ? '/api/nodes/' + node.id : '/api/nodes', { method: node ? 'PUT' : 'POST', body: JSON.stringify(body) })
        dialog.close()
        toast(node ? '节点已保存' : '已连接并添加节点')
        await loadTab(true)
      } catch (err) {
        form.querySelector('.node-error').textContent = err.message
        save.disabled = false
        save.textContent = node ? '保存' : '验证并添加'
      }
    }
  }
  function showToken(token) {
    const dialog = nodeDialog('本机系统令牌', `<p>仅显示一次。请复制到管理服务器的「添加节点」窗口。</p>
      <textarea readonly rows="3" aria-label="本机系统令牌" spellcheck="false"></textarea>
      <div class="confirm-actions"><button class="secondary" data-close>关闭</button><button class="primary" data-copy>复制令牌</button></div>`)
    const field = dialog.querySelector('textarea')
    field.value = token
    dialog.querySelector('[data-copy]').onclick = async event => {
      const button = event.currentTarget
      try {
        await navigator.clipboard.writeText(field.value)
        button.textContent = '已复制'
      } catch (_) {
        field.select()
        button.textContent = '已选中，请手动复制'
      }
    }
  }
  async function changeNodeAccess(path, method, body = {}) {
    try {
      const result = await request('/api/nodes/' + path, { method, body: JSON.stringify(body) })
      if (result.token) showToken(result.token)
      else if (method === 'PUT') toast(body.management ? '本机令牌已开启管理权限' : '本机令牌已恢复只读')
      else toast(path === 'token' ? '系统令牌已撤销' : '节点已移除')
      await loadTab(true)
    } catch (err) { if (err.name !== 'AbortError') toast(err.message, true) }
  }
  function nodeAction(button) {
    const id = button.closest('[data-id]')?.dataset.id
    const node = id === 'local' ? state.local : state.nodes.find(n => n.id === id)
    switch (button.dataset.nodeAction) {
      case 'view': return selectNode(id)
      case 'add': return editNode()
      case 'edit': return editNode(node)
      case 'remove': return confirmAction('移除节点？', `从本机列表移除「${node.name}」及其令牌，远端服务将继续运行。`, '移除', () => changeNodeAccess(id, 'DELETE'))
      case 'management':
        if (state.local.management) return changeNodeAccess('token', 'PUT', { management: false })
        return confirmAction('开启本机管理权限？', '所有持有本机系统令牌的服务器都能在本机拉黑 IP、合并白名单和启动更新。请确认令牌仅交给可信的管理端。', '开启管理权限', () => changeNodeAccess('token', 'PUT', { management: true }))
      case 'generate':
        if (!state.local.tokenEnabled) {
          button.disabled = true
          return changeNodeAccess('token', 'POST').finally(() => { button.disabled = false })
        }
        return confirmAction('重新生成本机系统令牌？', '旧令牌将立即失效。请在使用它的管理服务器上更新令牌。', '重新生成', () => changeNodeAccess('token', 'POST'))
      case 'revoke': return confirmAction('撤销本机系统令牌？', '使用此令牌的服务器将无法再查看本机。', '确认撤销', () => changeNodeAccess('token', 'DELETE'))
    }
  }
  function nodeAccess() {
    return remote() ? request('/api/update/status').catch(() => null) : null
  }
  async function loadTab(force = false) {
    if (state.busy && !force) return
    if (state.busy) {
      page.abort()
      page = new AbortController()
    }
    const signal = page.signal
    state.busy = true
    if (force) loadingPanel('正在读取，请稍候…')
    try {
      if (state.tab === 'live') {
        state.metrics = await request('/api/metrics')
        state.lastUpdate = state.metrics.time
        renderLive()
      } else if (state.tab === 'boot') {
        const [boot, access] = await Promise.all([request('/api/boot-history'), nodeAccess()])
        if (signal.aborted) return
        if (remote()) state.update = access
        state.boot = boot
        state.autoBlock = state.boot.autoBlock
        state.lastUpdate = beijingNow()
        renderBoot()
      } else if (state.tab === 'login') {
        const [history, whitelist, firewall, access] = await Promise.all([
          request('/api/login-history'), request('/api/whitelist'),
          request('/api/firewall').catch(err => ({ active: false, notice: err.message })),
          nodeAccess()
        ])
        if (signal.aborted) return
        if (remote()) state.update = access
        state.login = history
        state.whitelist = whitelist.addresses || []
        state.firewall = firewall
        state.autoBlock = history.autoBlock
        state.lastUpdate = beijingNow()
        renderLoginHistory()
      } else if (state.tab === 'whitelist') {
        if (!remote()) await readNodes()
        const whitelist = await request('/api/whitelist')
        state.whitelist = whitelist.addresses || []
        state.lastUpdate = beijingNow()
        renderWhitelist()
      } else if (state.tab === 'firewall') {
        const [firewall, access, backend] = await Promise.all([request('/api/firewall'), nodeAccess(), remote() ? null : request('/api/firewall/backend').catch(() => null)])
        if (signal.aborted) return
        if (remote()) state.update = access
        state.firewall = firewall
        state.firewallBackend = backend
        state.lastUpdate = beijingNow()
        renderFirewall()
      } else if (state.tab === 'logs') {
        if (remote()) throw new Error('服务日志只对当前主机开放。')
        state.serviceLogs = await request('/api/service-logs')
        state.lastUpdate = beijingNow()
        renderServiceLogs()
      } else if (state.tab === 'update') {
        if (!remote()) await readNodes()
        state.update = await request('/api/update/status')
        state.lastUpdate = beijingNow()
        renderUpdate()
      } else if (state.tab === 'nodes') {
        await readNodes()
        if (signal.aborted) return
        state.lastUpdate = beijingNow()
        renderNodes()
      }
      renderAppChrome()
    } catch (err) {
      if (!signal.aborted) renderError(err.message || '读取失败。')
    } finally { if (!signal.aborted) state.busy = false }
  }
  function renderAppChrome() {
    const host = state.metrics?.host || state.boot?.host || state.login?.host || state.firewall?.host
    const label = document.querySelector('.host-name')
    label.textContent = host || selectedNode()?.host || selectedNode()?.url || '正在读取主机信息'
    label.title = label.textContent
    document.querySelector('.host-label').lastChild.textContent = remote() ? '远程主机' : '当前监控主机'
    if (state.tab !== 'live' || !document.querySelector('#node-picker select')) renderPicker()
  }
  function beijingNow() { return new Intl.DateTimeFormat('zh-CN', { timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(new Date()) }
  function confirmAction(title, detail, label, action) {
    const signal = page.signal
    const cover = document.createElement('div')
    cover.className = 'confirm-cover'
    cover.innerHTML = `<section class="confirm-card" role="alertdialog" aria-modal="true"><h3>${esc(title)}</h3><p>${esc(detail)}</p><div class="confirm-actions"><button class="secondary" data-confirm="cancel">取消</button><button class="danger-button" data-confirm="ok">${esc(label)}</button></div></section>`
    document.body.appendChild(cover)
    cover.addEventListener('click', event => { const choice = event.target.closest('[data-confirm]')?.dataset.confirm; if (!choice) return; cover.remove(); if (choice === 'ok' && !signal.aborted) void action() })
  }
  async function changeFirewall(action, ip) {
    try {
      const path = remote() ? `/api/nodes/${encodeURIComponent(state.nodeId)}/firewall` : '/api/firewall'
      const result = await request(path, { method: 'POST', body: JSON.stringify({ action, ip }) })
      state.firewall = result.state || result
      state.lastUpdate = beijingNow()
      if (state.tab === 'login') renderLoginHistory()
      else renderFirewall()
      toast(result.message || (action === 'block' ? `已拉黑 ${ip}` : `已解除 ${ip}`))
    } catch (err) { if (err.name === 'AbortError' || !state.csrf) return; toast(err.message, true); await refreshCurrent() }
  }
  async function blockFailedIPs() {
    if (state.firewallBatch) return
    state.firewallBatch = true
    renderLoginHistory()
    try {
      const path = remote()
        ? `/api/nodes/${encodeURIComponent(state.nodeId)}/firewall/block-failed`
        : '/api/firewall/block-failed'
      const result = await request(path, { method: 'POST', body: JSON.stringify({}) })
      state.firewall = result.state || state.firewall
      state.firewallBatchResult = result
      toast(result.message || '批量封禁已完成', !!result.failed?.length)
      await loadTab(true)
    } catch (err) {
      if (err.name !== 'AbortError' && state.csrf) toast(err.message, true)
      await refreshCurrent()
    } finally {
      state.firewallBatch = false
      if (state.tab === 'login' && state.login) renderLoginHistory()
    }
  }
  async function installFirewallPackage(button) {
    if (state.firewallInstalling) return
    state.firewallInstalling = true
    if (button) { button.disabled = true; button.textContent = '正在安装…' }
    try {
      const result = await request('/api/firewall/install', { method: 'POST', body: JSON.stringify({ backend: 'nftables' }) })
      state.firewallBackend = result
      state.firewall = result.state || result
      toast(result.message || 'nftables 已安装')
      await loadTab(true)
    } catch (err) {
      if (err.name !== 'AbortError' && state.csrf) toast(err.message, true)
    } finally {
      state.firewallInstalling = false
      if (button?.isConnected) { button.disabled = false; button.textContent = button.dataset.label || '安装 nftables' }
    }
  }
  async function migrateFirewallBackend(button) {
    if (state.firewallMigrating) return
    state.firewallMigrating = true
    if (button) { button.disabled = true; button.textContent = '正在迁移…' }
    try {
      const result = await request('/api/firewall/migrate', { method: 'POST', body: JSON.stringify({ backend: 'nftables' }) })
      state.firewallBackend = result
      state.firewall = result.state || result
      toast(result.message || '防火墙规则迁移完成')
      await loadTab(true)
    } catch (err) {
      if (err.name !== 'AbortError' && state.csrf) toast(err.message, true)
    } finally {
      state.firewallMigrating = false
      if (button?.isConnected) { button.disabled = false; button.textContent = '迁移规则并切换' }
    }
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
    } catch (err) { if (err.name !== 'AbortError' && state.csrf) toast(err.message, true) }
  }
  async function refreshCurrent() { if (!state.busy) await loadTab(true) }
  app.addEventListener('click', event => {
    const tab = event.target.closest('[data-tab]')?.dataset.tab
    if (tab) {
      if (state.tab === tab) return
      navigate(tab)
      return
    }
    const filter = event.target.closest('[data-filter]')?.dataset.filter
    if (filter) { state.filter = filter; state.suspectView = false; renderLoginHistory(); return }
    const nodeButton = event.target.closest('[data-node-action]')
    if (nodeButton) return nodeAction(nodeButton)
    const actionNode = event.target.closest('[data-action]')
    if (!actionNode) return
    const action = actionNode.dataset.action
    if (action === 'refresh') void refreshCurrent()
    if (action === 'logout') void logout()
    if (action === 'suspects') { state.suspectView = !state.suspectView; renderLoginHistory() }
    if (action === 'batch') return confirmBatch()
    if (action === 'remove-whitelist' && !batch) {
      const ip = actionNode.dataset.ip
      confirmAction('从白名单移除？', `${ip} 移除后可能在下次启动或后台检查时被自动封禁。`, '移除地址', async () => {
        try {
          const result = await request('/api/whitelist', { method: 'DELETE', body: JSON.stringify({ ip }) })
          reports.whitelist = []
          state.whitelist = result.addresses || []
          toast(result.message || 'IP 已从白名单移除')
          await loadTab(true)
        } catch (err) { if (err.name !== 'AbortError' && state.csrf) toast(err.message, true) }
      })
    }
    if (action === 'auto-block') void changeAutoBlock()
    if (action === 'install-firewall') {
      const installingHelper = state.firewallBackend?.nftablesInstalled
      confirmAction(installingHelper ? '安装 nftables 管理组件？' : '安装 nftables？', installingHelper
        ? '此步骤补齐 nftables 管理组件，不会更改或停用现有 UFW 规则。'
        : '此步骤准备 nftables 管理组件并安装软件包，不会更改或停用现有 UFW 规则。', actionNode.dataset.label || '开始安装', () => installFirewallPackage(actionNode))
    }
    if (action === 'migrate-firewall') confirmAction('迁移规则并切换到 nftables？', '系统会将 UFW 规则迁移到 nftables，启用 nftables 并停用 UFW。请确认当前 SSH 管理 IP 和主节点 IP 已加入白名单，并保留当前 SSH 会话。', '迁移并切换', () => migrateFirewallBackend(actionNode))
    if (action === 'check-update' && !batch) void checkForUpdate()
    if (action === 'install-update' && !batch) confirmAction('安装最新构建？', '监控服务会短暂重启，更新期间页面连接可能中断。', '开始更新', () => installUpdate(actionNode.dataset.build))
    if (action === 'block') {
      const ip = actionNode.dataset.ip
      const successes = state.login?.attempts?.filter(a => a.source === ip && a.result === 'accepted').length || 0
      confirmAction('拉黑此 IP？', `${ip} 将被拒绝访问「${selectedNode()?.name || "本机"}」的全部入站端口和协议。${successes ? `近期有 ${successes} 次成功登录记录，请先确认该来源不会影响正常使用。` : ''}`, '确认拉黑', () => changeFirewall('block', ip))
    }
    if (action === 'block-failed' && !state.firewallBatch) {
      const attempts = state.login?.attempts || []
      const ips = failedLoginSources(attempts)
      const successfulIPs = new Set(attempts.filter(a => a.result === 'accepted').map(a => a.source))
      const successes = ips.filter(ip => successfulIPs.has(ip)).length
      if (!ips.length) return
      const details = `将封禁最近 ${attempts.length} 条 SSH 登录记录中的 ${ips.length} 个失败来源 IP，拒绝其访问「${selectedNode()?.name || "本机"}」的全部入站端口和协议。白名单、已封禁和受保护地址会自动跳过。${successes ? `其中 ${successes} 个来源近期也有成功登录记录，可能影响正常管理。` : ''}`
      confirmAction('一键封禁失败 IP？', details, '封禁失败来源', () => blockFailedIPs())
    }
    if (action === 'unblock') {
      const ip = actionNode.dataset.ip
      confirmAction('解除此 IP 封禁？', `将移除本监控应用为 ${ip} 添加的防火墙封禁。`, '解除封禁', () => changeFirewall('unblock', ip))
    }
  })
  async function logout() {
    session.abort()
    try { await request('/api/logout', { method: 'POST', body: '{}' }) } catch (_) {}
    renderSignIn()
  }
  function scheduleTimers() {
    clearInterval(metricsTimer)
    clearInterval(loginTimer)
    metricsTimer = setInterval(() => { if (!state.busy && !document.hidden && state.tab === 'live') void loadTab() }, 5000)
    loginTimer = setInterval(() => { if (!state.busy && !document.hidden && state.tab === 'login' && !document.activeElement?.matches('input')) void loadTab() }, 30000)
  }
  document.addEventListener('visibilitychange', () => {
    if (!state.csrf || document.hidden) return
    if ((state.tab === 'live' || state.tab === 'login' && !document.activeElement?.matches('input')) && !state.busy) void loadTab()
  })
  async function start() {
    try {
      const session = await request('/api/session')
      if (!session.authenticated) { renderSignIn('', session.username || 'admin'); return }
      await openConsole(session.csrf)
    } catch (_) { renderSignIn('无法连接服务器，请刷新页面重试。') }
  }
  start()
})()
