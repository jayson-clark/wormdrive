import AppKit

/// The wormhole: two mouths joined by a throat.
enum Glyph {
    enum Badge { case none, attention, stopped }

    /// The outline, for small sizes. In an 18 × 18 box.
    private static func outline(in r: NSRect) -> NSBezierPath {
        let s = r.width / 18
        func p(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: r.minX + x * s, y: r.minY + y * s) }
        let b = NSBezierPath()
        for y in [4.2, 13.8] {
            b.appendOval(in: NSRect(origin: p(2, y - 2.5), size: NSSize(width: 14 * s, height: 5 * s)))
        }
        for side in [-1.0, 1.0] {
            b.move(to: p(9 + side * 7, 13.8))
            b.curve(to: p(9 + side * 1.8, 9), controlPoint1: p(9 + side * 6.4, 11.2), controlPoint2: p(9 + side * 1.8, 11))
            b.curve(to: p(9 + side * 7, 4.2), controlPoint1: p(9 + side * 1.8, 7), controlPoint2: p(9 + side * 6.4, 6.8))
        }
        b.lineWidth = 1.5 * s
        return b
    }

    /// The surface as a grid of rings and the lines through them, for large sizes.
    private static func grid(in r: NSRect) -> NSBezierPath {
        let mouth = r.width * 0.46, throat = 0.26
        let end = acosh(1 / throat) * throat
        func radius(_ z: Double) -> CGFloat { throat * cosh(z / throat) * mouth }
        func point(_ z: Double, _ angle: Double) -> NSPoint {
            NSPoint(x: r.midX + radius(z) * cos(angle), y: r.midY + z * mouth * 1.1 + radius(z) * 0.33 * sin(angle))
        }
        let b = NSBezierPath()
        for z in [-1, -0.68, 0, 0.68, 1].map({ $0 * end }) {
            let w = radius(z), h = w * 0.33
            b.appendOval(in: NSRect(x: r.midX - w, y: point(z, 0).y - h, width: 2 * w, height: 2 * h))
        }
        for line in 0..<12 {
            let angle = (Double(line) + 0.5) * .pi / 6
            b.move(to: point(-end, angle))
            for step in 1...60 { b.line(to: point(end * (Double(step) / 30 - 1), angle)) }
        }
        b.lineWidth = r.width * 0.02
        b.lineJoinStyle = .round
        return b
    }

    static func menuBar(badge: Badge) -> NSImage {
        let img = NSImage(size: NSSize(width: 18, height: 18), flipped: false) { r in
            NSColor.black.withAlphaComponent(badge == .stopped ? 0.35 : 1).setStroke()
            outline(in: r).stroke()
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
        NSGradient(starting: NSColor(red: 0.10, green: 0.16, blue: 0.28, alpha: 1),
                   ending: NSColor(red: 0.02, green: 0.03, blue: 0.08, alpha: 1))?.draw(in: shape, angle: -90)
        let box = tile.insetBy(dx: tile.width * 0.1, dy: tile.width * 0.1)
        let lines = px < 128 ? outline(in: box) : grid(in: box)
        // Clip to the lines, so one gradient runs from mouth to mouth.
        let cg = NSGraphicsContext.current!.cgContext
        cg.addPath(lines.cgPath)
        cg.setLineWidth(lines.lineWidth)
        cg.setLineJoin(.round)
        cg.replacePathWithStrokedPath()
        cg.clip()
        NSGradient(starting: NSColor(red: 0.45, green: 0.92, blue: 0.88, alpha: 1),
                   ending: NSColor(red: 1.00, green: 0.62, blue: 0.45, alpha: 1))?.draw(in: box, angle: -90)
        return rep.representation(using: .png, properties: [:])
    }
}
