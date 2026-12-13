// winlist PID: on-screen windows of one process (layer, bounds top-down, alpha), from WindowServer.
import CoreGraphics
import Foundation
let pid = Int32(CommandLine.arguments[1])!
let all = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] ?? []
for w in all where (w[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value == pid {
    let b = w[kCGWindowBounds as String] as? [String: Double] ?? [:]
    let on = (w[kCGWindowIsOnscreen as String] as? Bool) ?? false
    print("wid=\(w[kCGWindowNumber as String] ?? 0) layer=\(w[kCGWindowLayer as String] ?? 0) onscreen=\(on) alpha=\(w[kCGWindowAlpha as String] ?? 0) bounds=\(Int(b["X"] ?? 0)),\(Int(b["Y"] ?? 0)) \(Int(b["Width"] ?? 0))x\(Int(b["Height"] ?? 0))")
}
