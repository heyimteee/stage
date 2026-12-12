import AppKit
let p = NSEvent.mouseLocation
let f = NSWorkspace.shared.frontmostApplication
print("cursor=\(Int(p.x)),\(Int(p.y)) front=\(f?.bundleIdentifier ?? "?")(\(f?.processIdentifier ?? 0))")
