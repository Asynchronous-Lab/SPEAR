// Draw a continuous set of fine elliptical sections along a curved axis.
// Coordinates are relative to the artwork so the mesh can bleed past the page edge.
export function drawTunnel(canvas) {
  const context = canvas.getContext('2d')
  const theme = matchMedia('(prefers-color-scheme: dark)')
  const compact = matchMedia('(max-width: 700px)')
  const tau = 2 * Math.PI

  function draw() {
    const { width, height } = canvas.getBoundingClientRect()
    if (!width || !height) return
    const density = Math.min(2, devicePixelRatio || 1)
    canvas.width = Math.round(width * density)
    canvas.height = Math.round(height * density)
    context.scale(density, density)
    const dark = theme.matches
    const small = compact.matches
    const unit = small ? Math.min(width * 1.23, height * 1.38) : Math.min(width, height * 1.3)
    const cx = width * (small ? .39 : .55)
    const cy = height * (small ? .56 : .48)
    if (small) {
      context.translate(cx, cy)
      context.rotate(-.76)
      context.translate(-cx, -cy)
    }

    // Deform the circular cross-sections progressively to keep a clean opening.
    const rings = 146
    const samples = 176
    const mesh = []
    for (let i = 0; i <= rings; i++) {
      const t = i / rings
      const twist = -.66 + 1.62 * t
      const cos = Math.cos(twist)
      const sin = Math.sin(twist)
      const axisX = cx + unit * (.26 * t - .075 * Math.sin(tau * t))
      const axisY = cy + unit * (.13 * t - .055 * Math.sin(tau * t))
      const ring = []
      for (let j = 0; j < samples; j++) {
        const angle = j * tau / samples + .78 * t
        const radius = unit * (.09 + .61 * t ** 1.6) * (1 + t * .13 * Math.sin(3 * angle + 4 * t))
        const x = radius * Math.cos(angle)
        const y = radius * (.72 - .29 * t) * Math.sin(angle)
        ring.push([axisX + x * cos - y * sin, axisY + x * sin + y * cos])
      }
      mesh.push(ring)
    }
    const ink = context.createLinearGradient(cx - unit * .28, cy - unit * .12, cx + unit * .24, cy + unit * .18)
    ink.addColorStop(0, dark ? '#ffdb96' : '#bd7804')
    ink.addColorStop(.34, dark ? '#dfac49' : '#de9f22')
    ink.addColorStop(.56, dark ? '#bac6c8' : '#465457')
    ink.addColorStop(.78, dark ? '#efc069' : '#b77500')
    ink.addColorStop(1, dark ? '#ffeeaa' : '#ebaf3a')
    context.strokeStyle = ink
    for (const [i, ring] of mesh.entries()) {
      context.beginPath()
      for (const [x, y] of ring) context.lineTo(x, y)
      context.closePath()
      context.globalAlpha = .23 + .5 * Math.cos(i / rings * 7.8) ** 2
      context.lineWidth = small ? .65 : .95
      context.stroke()
    }
    context.lineWidth = .65
    context.globalAlpha = dark ? .14 : .19
    for (let j = 0; j < samples; j += 2) {
      context.beginPath()
      for (const ring of mesh) context.lineTo(...ring[j])
      context.stroke()
    }
  }
  new ResizeObserver(draw).observe(canvas)
  theme.addEventListener('change', draw)
  compact.addEventListener('change', draw)
}

