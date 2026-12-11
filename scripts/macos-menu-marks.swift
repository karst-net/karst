// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.
//
// Derives KarstStatus's extra menu-bar marks (GitHub issue #657) from the
// three hand-drawn ones, so they stay in the same hand:
//
//   menu-no-peers                 the solid mark with its inner figure hollow:
//                                 up, but alone (no peers configured)
//   menu-unreachable              the hollow mark with a "no entry" badge:
//                                 peers configured, none reachable
//   menu-out-of-sync              the solid mark with a "!" badge: connected,
//                                 but control sync is lost
//   menu-out-of-sync-unreachable  the hollow mark with a "!" badge
//
// Each state differs in shape, never only in colour (AppDelegate's `render`).
// Run it once after the source art changes and commit the PNGs it writes;
// neither the app nor the build runs it:
//
//   swift scripts/macos-menu-marks.swift packaging/macos/KarstStatus/Resources

import AppKit

let dir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : ".")

/// One mark as raw 8-bit RGBA, black template art on transparent.
struct Bitmap {
    var width: Int
    var height: Int
    var pixels: [UInt8]

    init(_ name: String) {
        guard
            let image = NSImage(contentsOf: dir.appendingPathComponent("\(name).png")),
            let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil)
        else { fatalError("cannot read \(name).png") }
        width = cg.width
        height = cg.height
        pixels = [UInt8](repeating: 0, count: width * height * 4)
        let ctx = CGContext(
            data: &pixels, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: width, height: height))
    }

    func alpha(_ x: Int, _ y: Int) -> UInt8 { pixels[(y * width + x) * 4 + 3] }

    mutating func set(_ x: Int, _ y: Int, alpha: UInt8) {
        let i = (y * width + x) * 4
        pixels[i] = 0
        pixels[i + 1] = 0
        pixels[i + 2] = 0
        pixels[i + 3] = alpha
    }

    /// Draw into this bitmap with CoreGraphics (origin bottom-left).
    mutating func draw(_ body: (CGContext) -> Void) {
        let (w, h) = (width, height)
        pixels.withUnsafeMutableBytes { raw in
            let ctx = CGContext(
                data: raw.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
            )!
            body(ctx)
        }
    }

    func write(_ name: String) {
        var copy = pixels
        let ctx = CGContext(
            data: &copy, width: width, height: height, bitsPerComponent: 8, bytesPerRow: width * 4,
            space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!
        let rep = NSBitmapImageRep(cgImage: ctx.makeImage()!)
        let data = rep.representation(using: .png, properties: [:])!
        try! data.write(to: dir.appendingPathComponent("\(name).png"))
        print("wrote \(name).png")
    }
}

let solid = Bitmap("menu-direct")
let hollow = Bitmap("menu-not-running")
let loading = Bitmap("menu-loading")
precondition(solid.width == hollow.width && solid.width == loading.width)
precondition(solid.height == hollow.height && solid.height == loading.height)

/// The solid mark with the inner figure's interior cleared. That interior is
/// exactly where `menu-loading` (inner figure filled) is opaque and
/// `menu-not-running` (outlines only) is not; the figure's outline stays.
func noPeers() -> Bitmap {
    var out = solid
    for y in 0..<out.height {
        for x in 0..<out.width where loading.alpha(x, y) > 127 && hollow.alpha(x, y) < 128 {
            out.set(x, y, alpha: 0)
        }
    }
    return out
}

enum Badge { case exclamation, noEntry }

/// A filled disc in the bottom-right corner, its symbol knocked out, with a
/// transparent ring clearing the mark around it so the two never merge at
/// 18 pt.
func badged(_ base: Bitmap, _ badge: Badge) -> Bitmap {
    var out = base
    let radius = CGFloat(out.height) * 0.25
    let ring = CGFloat(out.height) * 0.07
    let center = CGPoint(x: CGFloat(out.width) - radius - 2, y: radius + 2)
    func disc(_ r: CGFloat) -> CGRect {
        CGRect(x: center.x - r, y: center.y - r, width: 2 * r, height: 2 * r)
    }
    out.draw { ctx in
        ctx.setBlendMode(.clear)
        ctx.fillEllipse(in: disc(radius + ring))
        ctx.setBlendMode(.normal)
        ctx.setFillColor(NSColor.black.cgColor)
        ctx.fillEllipse(in: disc(radius))
        ctx.setBlendMode(.clear)
        let stroke = radius * 0.34
        switch badge {
        case .exclamation:
            let bar = CGRect(
                x: center.x - stroke / 2, y: center.y - radius * 0.12,
                width: stroke, height: radius * 0.68
            )
            ctx.addPath(CGPath(roundedRect: bar, cornerWidth: stroke / 2, cornerHeight: stroke / 2, transform: nil))
            ctx.fillPath()
            ctx.fillEllipse(in: CGRect(
                x: center.x - stroke / 2, y: center.y - radius * 0.56,
                width: stroke, height: stroke
            ))
        case .noEntry:
            let bar = CGRect(
                x: center.x - radius * 0.58, y: center.y - stroke / 2,
                width: radius * 1.16, height: stroke
            )
            ctx.addPath(CGPath(roundedRect: bar, cornerWidth: stroke / 2, cornerHeight: stroke / 2, transform: nil))
            ctx.fillPath()
        }
    }
    return out
}

noPeers().write("menu-no-peers")
badged(hollow, .noEntry).write("menu-unreachable")
badged(solid, .exclamation).write("menu-out-of-sync")
badged(hollow, .exclamation).write("menu-out-of-sync-unreachable")
