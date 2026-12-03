// Writes AppIcon.iconset into the directory given. Compiled with Glyph.swift by
// scripts/install.sh.
import Foundation

let dir = URL(filePath: CommandLine.arguments[1]).appending(path: "AppIcon.iconset")
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
for pt in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(pt)x\(pt)\(scale == 2 ? "@2x" : "").png"
        try Glyph.appIcon(pt * scale)!.write(to: dir.appending(path: name))
    }
}
