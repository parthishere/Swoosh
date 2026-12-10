import AppKit

// Draws Shwoosh's icon (a window swooshing out of a portal) into an .iconset folder.
let out = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try? FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)

func draw(_ px: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                               hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(px)
    let ctx = NSGraphicsContext.current!.cgContext
    let tile = CGRect(x: s * 0.1, y: s * 0.1, width: s * 0.8, height: s * 0.8)
    let path = CGPath(roundedRect: tile, cornerWidth: s * 0.18, cornerHeight: s * 0.18, transform: nil)
    ctx.addPath(path)
    ctx.clip()
    let colors = [NSColor(red: 0.16, green: 0.10, blue: 0.45, alpha: 1).cgColor, NSColor(red: 0.05, green: 0.55, blue: 0.95, alpha: 1).cgColor]
    ctx.drawLinearGradient(CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: colors as CFArray, locations: [0, 1])!,
                           start: CGPoint(x: tile.minX, y: tile.minY), end: CGPoint(x: tile.maxX, y: tile.maxY), options: [])
    // The portal: rings.
    for (i, r) in [0.30, 0.22, 0.14].enumerated() {
        ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.18 + 0.12 * CGFloat(i)).cgColor)
        ctx.setLineWidth(s * 0.018)
        ctx.strokeEllipse(in: CGRect(x: s * 0.30 - s * r / 2, y: s * 0.32 - s * r / 2, width: s * r, height: s * r))
    }
    // The swoosh.
    let swoosh = CGMutablePath()
    swoosh.move(to: CGPoint(x: s * 0.30, y: s * 0.32))
    swoosh.addCurve(to: CGPoint(x: s * 0.66, y: s * 0.58), control1: CGPoint(x: s * 0.42, y: s * 0.30), control2: CGPoint(x: s * 0.50, y: s * 0.50))
    ctx.addPath(swoosh)
    ctx.setStrokeColor(NSColor.white.withAlphaComponent(0.7).cgColor)
    ctx.setLineWidth(s * 0.03)
    ctx.setLineCap(.round)
    ctx.strokePath()
    // The window coming through.
    let win = CGRect(x: s * 0.48, y: s * 0.48, width: s * 0.34, height: s * 0.26)
    ctx.setFillColor(NSColor.white.cgColor)
    ctx.addPath(CGPath(roundedRect: win, cornerWidth: s * 0.03, cornerHeight: s * 0.03, transform: nil))
    ctx.fillPath()
    ctx.setFillColor(NSColor(red: 0.05, green: 0.55, blue: 0.95, alpha: 1).cgColor)
    for (i, c) in [NSColor.systemRed, .systemYellow, .systemGreen].enumerated() {
        ctx.setFillColor(c.cgColor)
        ctx.fillEllipse(in: CGRect(x: win.minX + s * (0.03 + 0.035 * CGFloat(i)), y: win.maxY - s * 0.05, width: s * 0.022, height: s * 0.022))
    }
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for size in [16, 32, 128, 256, 512] {
    try! draw(size).write(to: out.appendingPathComponent("icon_\(size)x\(size).png"))
    try! draw(size * 2).write(to: out.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
}
