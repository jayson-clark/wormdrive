import AppKit

/// The worm: a wavy line with a head.
enum Glyph {
    enum Badge { case none, attention, stopped }

    /// In a 18 × 18 box.
    private static func worm(in r: NSRect) -> (body: NSBezierPath, head: NSPoint) {
        let s = r.width / 18
        func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: r.minX + x * s, y: r.minY + y * s) }
        let b = NSBezierPath()
        b.move(to: p(2.5, 6))
        b.curve(to: p(8, 9), controlPoint1: p(4.5, 14), controlPoint2: p(6.5, 14))
        b.curve(to: p(14.5, 11.5), controlPoint1: p(9.5, 3), controlPoint2: p(13, 3))
        b.lineWidth = 3.2 * s
        b.lineCapStyle = .round
        return (b, p(14.5, 11.8))
    }

    static func menuBar(badge: Badge) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { r in
            let (body, _) = worm(in: r)
            NSColor.black.withAlphaComponent(badge == .stopped ? 0.35 : 1).setStroke()
            body.stroke()
            if badge == .attention {
                let dot = NSRect(x: 11.5, y: 0.5, width: 6, height: 6)
                NSGraphicsContext.current?.compositingOperation = .clear
                NSBezierPath(ovalIn: dot.insetBy(dx: -1.2, dy: -1.2)).fill()
                NSGraphicsContext.current?.compositingOperation = .sourceOver
                NSColor.black.setFill()
                NSBezierPath(ovalIn: dot).fill()
            }
            return true
        }
        img.isTemplate = true
        return img
    }

    /// The app icon, for `scripts/install.sh`.
    static func appIcon(_ px: Int) -> Data? {
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
            hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)
        else { return nil }
        NSGraphicsContext.saveGraphicsState()
        defer { NSGraphicsContext.restoreGraphicsState() }
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        let size = CGFloat(px)
        let tile = NSRect(x: 0, y: 0, width: size, height: size).insetBy(dx: size * 0.098, dy: size * 0.098)
        let shape = NSBezierPath(roundedRect: tile, xRadius: tile.width * 0.225, yRadius: tile.width * 0.225)
        NSGradient(starting: NSColor(red: 0.16, green: 0.42, blue: 0.35, alpha: 1),
                   ending: NSColor(red: 0.07, green: 0.22, blue: 0.20, alpha: 1))?.draw(in: shape, angle: -90)
        let (body, head) = worm(in: tile.insetBy(dx: tile.width * 0.14, dy: tile.width * 0.14))
        NSColor(red: 0.98, green: 0.71, blue: 0.62, alpha: 1).setStroke()
        body.stroke()
        let eye = tile.width * 0.045
        NSColor(red: 0.07, green: 0.22, blue: 0.20, alpha: 1).setFill()
        NSBezierPath(ovalIn: NSRect(x: head.x - eye / 2, y: head.y - eye / 2, width: eye, height: eye)).fill()
        return rep.representation(using: .png, properties: [:])
    }
}
