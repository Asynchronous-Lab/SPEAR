const links = [...document.querySelectorAll('.toc a')]
const sections = links.map(link => document.querySelector(link.hash))
const chapter = document.querySelector('#chapter')
for (const link of links) chapter.add(new Option(link.textContent, link.hash))
chapter.hidden = false
chapter.onchange = () => { location.hash = chapter.value }
function updateSection() {
  const atBottom = scrollY + innerHeight >= document.documentElement.scrollHeight - 2
  const index = atBottom ? links.length - 1 : Math.max(0, sections.findLastIndex(s => s.getBoundingClientRect().top <= 100))
  const active = links[index]
  if (active.hasAttribute('aria-current')) return
  for (const link of links) link.removeAttribute('aria-current')
  active.setAttribute('aria-current', 'location')
  chapter.value = active.hash
}

for (const snippet of document.querySelectorAll('.snippet')) {
  const button = document.createElement('button')
  button.textContent = '复制'
  button.className = 'link'
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(snippet.querySelector('pre').textContent)
      button.textContent = '已复制'
    } catch {
      button.textContent = '请手动复制'
    }
    setTimeout(() => { button.textContent = '复制' }, 1800)
  }
  snippet.querySelector('span').after(button)
}
if (['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)) {
  document.querySelector('#local').hidden = false
}
window.addEventListener('scroll', updateSection, {passive: true})
window.addEventListener('resize', updateSection)
updateSection()
