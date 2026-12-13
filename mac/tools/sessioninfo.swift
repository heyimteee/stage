// sessioninfo: what state is this GUI session in? (locked, on console, screen saver, windows)
import CoreGraphics
import Foundation
var out: [String: Any] = [:]
if let d = CGSessionCopyCurrentDictionary() as? [String: Any] {
    for (k, v) in d where k.contains("Lock") || k.contains("OnConsole") || k.contains("UserName") || k.contains("LoginDone") || k.contains("Saver") {
        out[k] = "\(v)"
    }
}
if let info = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] {
    out["onscreen_windows"] = info.map { w -> String in
        let o = w[kCGWindowOwnerName as String] as? String ?? "?"
        let l = w[kCGWindowLayer as String] as? Int ?? 0
        let b = w[kCGWindowBounds as String] as? [String: Any] ?? [:]
        return "\(o) L\(l) \(b["Width"] ?? 0)x\(b["Height"] ?? 0)@\(b["X"] ?? 0),\(b["Y"] ?? 0)"
    }
}
let data = try! JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys])
print(String(data: data, encoding: .utf8)!)
