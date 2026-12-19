// panelprobe: read-only real-panel geometry probe for Shadow Stage.
// Opens no windows, posts no events, changes no state. Prints one JSON object matching
// stage_core::shadow::PanelGeometry for NSScreen.main (read via AppKit + CoreGraphics).
import AppKit
import CoreGraphics
import Foundation

_ = NSApplication.shared
_ = NSApplication.shared.setActivationPolicy(.prohibited)

func screenDisplayID(_ screen: NSScreen) -> UInt32 {
    (screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)?.uint32Value ?? 0
}

let screens = NSScreen.screens
let builtinScreen = screens.first { CGDisplayIsBuiltin(screenDisplayID($0)) != 0 }
guard let screen = builtinScreen ?? NSScreen.main ?? screens.first else {
    FileHandle.standardError.write(Data("panelprobe: no screen\n".utf8))
    exit(1)
}
let frame = screen.frame
let visible = screen.visibleFrame
let displayID = screenDisplayID(screen)
let builtin = CGDisplayIsBuiltin(displayID) != 0
var safeTop: Double = 0
var auxLeft: Double = 0
var auxRight: Double = 0
if #available(macOS 12.0, *) {
    safeTop = Double(screen.safeAreaInsets.top)
    auxLeft = Double(screen.auxiliaryTopLeftArea?.width ?? 0)
    auxRight = Double(screen.auxiliaryTopRightArea?.width ?? 0)
}
let geometry: [String: Any] = [
    "is_builtin": builtin,
    "display_id": Int(displayID),
    "width": Double(frame.width),
    "height": Double(frame.height),
    "visible_x": Double(visible.origin.x),
    "visible_y": Double(visible.origin.y),
    "visible_width": Double(visible.width),
    "visible_height": Double(visible.height),
    "backing_scale": Double(screen.backingScaleFactor),
    "max_fps": Int(screen.maximumFramesPerSecond),
    "safe_area_top": safeTop,
    "aux_top_left_width": auxLeft,
    "aux_top_right_width": auxRight,
]
do {
    let data = try JSONSerialization.data(withJSONObject: geometry, options: [.sortedKeys])
    guard let line = String(data: data, encoding: .utf8) else {
        FileHandle.standardError.write(Data("panelprobe: cannot encode JSON\n".utf8))
        exit(1)
    }
    print(line)
} catch {
    FileHandle.standardError.write(Data("panelprobe: \(error)\n".utf8))
    exit(1)
}
