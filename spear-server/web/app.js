import { drawTunnel } from './tunnel.js'

const $ = selector => document.querySelector(selector)
const modal = $('#modal')
const content = $('#content')
const labels = { active: '有效', expired: '已过期', revoked: '已吊销' }
const views = [...document.querySelectorAll('nav button')]
const api = '/api/v1/'
const pageSize = 12
let account
let view = 'mine'
let page = 1
let requestNumber = 0
let rows = []
let total = 0
let downloadURL
let toastTimer

function element(tag, text, className) {
  const node = document.createElement(tag)
  if (text != null) node.textContent = text
  if (className) node.className = className
  return node
}

function button(text, handler, className = 'link') {
  const node = element('button', text, className)
  node.type = 'button'
  node.onclick = handler
  return node
}

async function request(path, method = 'GET', data) {
  const response = await fetch(path, {
    method,
    headers: data ? { 'Content-Type': 'application/json' } : {},
    body: data ? JSON.stringify(data) : undefined,
  })
  if (response.status === 401) {
    location.replace('/')
    throw new Error('登录已过期')
  }
  if (response.status === 204) return
  const result = await response.json()
  if (!response.ok) throw new Error(result.error || '请求失败，请重试')
  return result
}

function notify(message) {
  const toast = $('#toast')
  if (modal.open) modal.append(toast)
  else document.body.append(toast)
  toast.textContent = message
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { toast.textContent = '' }, 2300)
}

async function copy(value) {
  try {
    await navigator.clipboard.writeText(value)
    notify('已复制')
  } catch {
    notify('浏览器无法访问剪贴板，请手动复制')
  }
}

function show(title, template) {
  $('#modal-title').textContent = title
  $('#form-error').textContent = ''
  content.replaceChildren()
  if (template) content.append($(template).content.cloneNode(true))
  if (!modal.open) modal.showModal()
  modal.scrollTop = 0
  const target = content.querySelector('[autofocus], #download')
  if (target) target.focus({preventScroll:true})
}

modal.onclose = () => {
  content.replaceChildren()
  if (downloadURL) URL.revokeObjectURL(downloadURL)
  downloadURL = null
  document.body.append($('#toast'))
}
$('.close').onclick = () => modal.close()

function action(control, fn) {
  const run = async event => {
    event.preventDefault()
    if (control.disabled) return
    control.disabled = true
    control.setAttribute('aria-busy', 'true')
    $('#form-error').textContent = ''
    try {
      await fn()
    } catch (error) {
      $('#form-error').textContent = error.message
    } finally {
      control.disabled = false
      control.removeAttribute('aria-busy')
    }
  }
  if (control.form) control.form.onsubmit = run
  else control.onclick = run
}

function bindForm(save) {
  const form = content.querySelector('form')
  const submit = form.querySelector('button.primary')
  action(submit, () => save(Object.fromEntries(new FormData(form))))
}

function confirmAction(title, explanation, verb, fn) {
  show(title)
  const buttons = element('div', null, 'actions')
  const proceed = element('button', verb, 'destructive')
  const cancel = button('取消', () => modal.close(), 'cancel')
  buttons.append(cancel, proceed)
  content.append(element('p', explanation), buttons)
  cancel.focus()
  action(proceed, async () => {
    await fn()
    modal.close()
    await load()
  })
}

function displayAccount() {
  const u = account.user
  show('当前账号')
  const logout = button('退出登录', null, 'danger')
  const actions = element('div', null, 'actions')
  actions.append(button('复制用户 ID', () => copy(u.id), ''), logout)
  const info = element('dl', null, 'profile')
  const fields = [
    ['成员', u.username], ['角色', u.role === 'admin' ? '管理员' : '成员'],
    ['邮箱', u.email || '—'], ['ID', u.id],
  ]
  for (const [label, value] of fields) info.append(element('dt', label), element('dd', value))
  content.append(info, actions)
  action(logout, async () => {
    await request('/auth/logout', 'POST')
    location.replace('/')
  })
}

function createCredential() {
  show('新建凭证', '#new-token')
  $('#suffix').textContent = '.' + account.domain
  bindForm(async fields => {
    fields.local_port = Number(fields.local_port)
    fields.expires_in_days = Number(fields.expires_in_days)
    const result = await request(api + 'tokens', 'POST', fields)
    issued(result)
    page = 1
    $('#status').value = ''
    $('#query').value = ''
    $('.clear').hidden = true
    await load()
  })
}

function issued(result) {
  show('保存 frpc.toml', '#issued')
  $('#endpoint').append(element('span', '域名'), element('strong', result.subdomain + '.' + account.domain))
  $('#toml').textContent = result.config
  $('#copy-config').onclick = () => copy(result.config)
  $('#copy-token').onclick = () => copy(result.token)
  downloadURL = URL.createObjectURL(new Blob([result.config], {type: 'application/toml'}))
  $('#download').href = downloadURL
  action($('#bootstrap'), async () => {
    const grant = await request(api + 'tokens/' + result.credential.id + '/bootstrap-code', 'POST')
    const body = JSON.stringify({code: grant.code})
    const powershell = 'if (Test-Path ./frpc.toml) { throw "frpc.toml already exists" }; ' +
      "Invoke-WebRequest -UseBasicParsing -Method Post -Uri '" + grant.url + "' -ContentType 'application/json' -Body '" + body + "' -OutFile ./frpc.toml -ErrorAction Stop; .\\frpc.exe -c .\\frpc.toml"
    const bash = "(umask 077; set -C; curl -fsS -H 'Content-Type: application/json' --data '" + body + "' '" + grant.url + "' > frpc.toml && ./frpc -c ./frpc.toml)"
    function selectCommand() {
      $('#command pre').textContent = $('#os').value === 'Bash' ? bash : powershell
    }
    $('#os').onchange = selectCommand
    selectCommand()
    $('#command').hidden = false
    $('#copy-command').onclick = () => copy($('#command pre').textContent)
    $('#command').scrollIntoView({block:'nearest'})
  })
}

function editQuota(user) {
  show('调整成员配额')
  const form = element('form')
  const label = element('label', user.username + ' 的有效凭证上限')
  const input = element('input')
  Object.assign(input, {type:'number', inputMode:'numeric', min:'0', name:'limit', required:true, value:user.max_tokens})
  label.append(input)
  form.append(label, element('button', '保存配额', 'primary'))
  content.append(form)
  input.focus()
  bindForm(async fields => {
    await request(api + 'admin/users/' + encodeURIComponent(user.id) + '/quota', 'PATCH', {max_tokens: Number(fields.limit)})
    modal.close()
    await load()
  })
}

function editNode(node) {
  show(node ? '编辑出口节点' : '添加出口节点', '#node-editor')
  const fields = content.querySelector('form').elements
  if (node) {
    for (const name of ['id','name','internal_url']) fields.namedItem(name).value = node[name]
    fields.namedItem('id').readOnly = true
    fields.namedItem('name').focus()
    fields.enabled.checked = node.enabled
    fields.secret.placeholder = '留空沿用当前密钥'
  } else fields.secret.required = true
  bindForm(async input => {
    input.enabled = fields.enabled.checked
    if (node) await request(api + 'admin/nodes/' + encodeURIComponent(node.id), 'PUT', input)
    else await request(api + 'admin/nodes', 'POST', input)
    modal.close()
    await load()
  })
}

function date(seconds) {
  if (!seconds) return '—'
  return new Date(seconds * 1000).toLocaleString('zh-CN', {year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit',hour12:false})
}

function identity(name, id) {
  const box = element('div', name, 'identity')
  const idButton = button(id, () => copy(id), 'link id')
  if (id.length > 18) {
    const short = id.slice(0, 8) + '…' + id.slice(-6)
    idButton.replaceChildren(element('span', id, 'full-id'), element('span', short, 'short-id'))
  }
  idButton.title = '复制 ID · ' + id
  idButton.setAttribute('aria-label', '复制 ID ' + id)
  box.append(idButton)
  return box
}

const headings = {
  mine: ['名称 / ID','状态','到期时间','最近核验','操作'],
  all: ['名称 / ID','所属成员','状态','到期时间','最近核验','操作'],
  users: ['成员 / ID','邮箱','角色','有效凭证 / 配额','操作'],
  nodes: ['节点 / ID','吊销推送地址','状态','操作'],
}
function cells(row) {
  const actions = element('div', null, 'row-actions')
  if (view === 'users') {
    actions.append(button('调整配额', () => editQuota(row)))
    return [identity(row.username, row.id),row.email || '—',row.role === 'admin' ? '管理员' : '成员',row.active + ' / ' + row.max_tokens,actions]
  }
  if (view === 'nodes') {
    actions.append(button('编辑', () => editNode(row)), button('删除', () => {
      confirmAction('删除出口节点', '删除“' + row.name + '”后，该节点将无法核验凭证。', '删除',
        () => request(api + 'admin/nodes/' + row.id, 'DELETE'))
    }, 'link danger'))
    const status = row.enabled ? element('span','启用','status active') : element('span','禁用','status')
    return [identity(row.name,row.id),row.internal_url || '—',status,actions]
  }
  if (row.status === 'active') {
    actions.append(button('吊销', () => {
      confirmAction('吊销凭证', '吊销“' + row.name + '”会中断使用它的隧道。此操作不可撤销。', '确认吊销',
        () => request(api + 'tokens/' + row.id, 'DELETE'))
    }, 'link danger'))
  } else actions.className = 'no-action'
  const values = [identity(row.name, row.id)]
  if (view === 'all') values.push(row.username)
  return [...values, element('span', labels[row.status], 'status ' + row.status), date(row.expires_at),date(row.last_seen_at),actions]
}

function render() {
  const query = $('#query').value.trim().toLowerCase()
  let list = rows
  if (view !== 'all') {
    list = rows.filter(row => {
      if (view === 'mine' && $('#status').value && row.status !== $('#status').value) return false
      return [row.id,row.name,row.username,row.email,row.internal_url].some(value => value?.toLowerCase().includes(query))
    })
    total = list.length
    page = Math.min(page, Math.max(1, Math.ceil(total / pageSize)))
    list = list.slice((page-1)*pageSize,page*pageSize)
  }
  const results = $('#results')
  results.replaceChildren()
  if (!list.length) {
    const empty = element('div', null, 'empty')
    if (view === 'mine' && !rows.length) {
      const docs = element('a', '查看接入步骤 ↗', 'link guide')
      docs.href = '/docs#start'
      empty.append(element('strong', '暂无凭证'), docs)
    } else empty.textContent = '暂无匹配记录'
    results.append(empty)
  } else {
    const table = element('table')
    table.setAttribute('aria-labelledby', 'title')
    const header = table.createTHead().insertRow()
    for (const title of headings[view]) {
      const th = element('th', title)
      th.scope = 'col'
      header.append(th)
    }
    const body = table.createTBody()
    for (const row of list) {
      const tr = body.insertRow()
      cells(row).forEach((value,index) => {
        const td = tr.insertCell()
        td.dataset.label = headings[view][index]
        td.append(value)
      })
    }
    results.append(table)
  }
  $('#pager').hidden = total <= pageSize
  $('#total').textContent = '共 ' + total + ' 条' + (total > pageSize ? ' · 第 ' + page + ' 页' : '')
  $('#prev').disabled = page === 1
  $('#next').disabled = page * pageSize >= total
}

async function load() {
  const version = ++requestNumber
  $('#results').setAttribute('aria-busy', 'true')
  $('#refresh').disabled = true
  const query = new URLSearchParams({page, page_size:pageSize, q:$('#query').value.trim()})
  const paths = {mine:'tokens',all:'admin/tokens?' + query,users:'admin/users',nodes:'admin/nodes'}
  try {
    const result = await request(api + paths[view])
    if (version !== requestNumber) return
    rows = result.tokens || result[view]
    total = result.total
    if (view === 'mine') {
      $('#usage').textContent = result.active + ' / ' + result.max_tokens
      $('progress').max = Math.max(1, result.max_tokens)
      $('progress').value = result.active
      $('#add').disabled = !result.remaining
    }
    render()
  } catch (error) {
    if (version === requestNumber) $('#results').replaceChildren(element('div', error.message, 'empty'))
  } finally {
    if (version === requestNumber) {
      $('#results').removeAttribute('aria-busy')
      $('#refresh').disabled = false
    }
  }
}

function navigate(tab) {
  for (const item of views) item.removeAttribute('aria-current')
  tab.setAttribute('aria-current', 'page')
  view = tab.dataset.view
  page = 1
  rows = []
  $('#results').replaceChildren()
  $('#pager').hidden = true
  $('#title').textContent = tab.textContent
  document.title = tab.textContent + ' · SPEAR'
  $('#quota').hidden = $('#status').hidden = view !== 'mine'
  const add = $('#add')
  add.hidden = view !== 'mine' && view !== 'nodes'
  add.disabled = view === 'mine'
  add.textContent = view === 'mine' ? '新建凭证' : '添加节点'
  add.onclick = view === 'mine' ? createCredential : () => editNode()
  clearTimeout(debounce)
  $('#filters').reset()
  $('.clear').hidden = true
  $('#query').placeholder = {mine:'搜索名称或 ID',all:'搜索名称、ID 或成员',users:'搜索成员或邮箱',nodes:'搜索节点'}[view]
  load()
}

let debounce
function search() {
  clearTimeout(debounce)
  page = 1
  if (view === 'all') load()
  else render()
}
$('#filters').onsubmit = event => { event.preventDefault(); search() }
$('.clear').onclick = () => {
  $('#query').value = ''
  $('.clear').hidden = true
  $('#query').focus()
  search()
}
$('#query').oninput = () => {
  $('.clear').hidden = !$('#query').value
  clearTimeout(debounce)
  debounce = setTimeout(search, view === 'all' ? 300 : 0)
}
$('#status').onchange = search
$('#refresh').onclick = load
$('#prev').onclick = () => { page--; load() }
$('#next').onclick = () => { page++; load() }

async function start() {
  account = await request(api + 'me')
  if (!account.user) {
    $('#signin').hidden = false
    $('#public-host').textContent = '*.' + account.domain
    if (new URLSearchParams(location.search).has('login')) $('#login-error').textContent = '登录未完成，请重新尝试。'
    drawTunnel($('canvas'))
    return
  }
  $('#console').hidden = false
  $('nav').hidden = account.user.role !== 'admin'
  $('#account').textContent = Array.from(account.user.username)[0].toUpperCase()
  $('#account').title = account.user.username
  $('#account').onclick = displayAccount
  for (const tab of views) {
    tab.hidden = tab.dataset.view !== 'mine' && account.user.role !== 'admin'
    tab.onclick = () => navigate(tab)
  }
  navigate(views[0])
}
start().catch(() => {
  $('#signin').hidden = false
  $('#login-error').textContent = '暂时无法连接控制台，请刷新重试。'
})
