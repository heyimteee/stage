// e2probe: can a background (non-console) macOS GUI session render like the real one?
// Reports GPU, screens (size, max fps, notch insets), CVDisplayLink tick timing, and a real
// Metal-backed window driven by NSView.displayLink: frame interval stats and on-screen status.
// Usage: e2probe [seconds]   (prints one JSON object)
import AppKit
import CoreVideo
import Metal
import QuartzCore

let seconds = Double(CommandLine.arguments.dropFirst().first ?? "4") ?? 4
var out: [String: Any] = [:]

func stats(_ v: [Double]) -> [String: Double] {
    guard !v.isEmpty else { return [:] }
    let s = v.sorted()
    func pct(_ p: Double) -> Double { s[min(s.count - 1, Int(Double(s.count - 1) * p))] }
    return ["n": Double(s.count), "p50_ms": pct(0.5), "p99_ms": pct(0.99), "max_ms": s.last!,
            "over12": Double(s.filter { $0 > 12 }.count), "over50": Double(s.filter { $0 > 50 }.count)]
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)

let device = MTLCreateSystemDefaultDevice()
out["metal_device"] = device?.name ?? "NONE"
out["screens"] = NSScreen.screens.map { s -> [String: Any] in
    var d: [String: Any] = ["frame": NSStringFromRect(s.frame), "scale": s.backingScaleFactor,
                            "max_fps": s.maximumFramesPerSecond, "name": s.localizedName]
    let id = (s.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)?.uint32Value ?? 0
    d["display_id"] = id
    if let m = CGDisplayCopyDisplayMode(id) { d["mode"] = "\(m.width)x\(m.height)@\(m.refreshRate)" }
    d["builtin"] = CGDisplayIsBuiltin(id) != 0
    d["safe_top"] = s.safeAreaInsets.top
    d["aux_left"] = s.auxiliaryTopLeftArea.map { NSStringFromRect($0) } ?? "nil"
    d["aux_right"] = s.auxiliaryTopRightArea.map { NSStringFromRect($0) } ?? "nil"
    return d
}

// CVDisplayLink on the main display
var machTimebaseScale: Double = {
    var tb = mach_timebase_info_data_t(); mach_timebase_info(&tb); return Double(tb.numer) / Double(tb.denom)
}()
var cvTicks: [Double] = []
var cvLast: Double = 0
let cvLock = NSLock()
var link: CVDisplayLink?
CVDisplayLinkCreateWithCGDisplay(CGMainDisplayID(), &link)
if let link {
    CVDisplayLinkSetOutputHandler(link) { _, now, _, _, _ in
        let t = Double(now.pointee.hostTime) / Double(NSEC_PER_SEC) * machTimebaseScale
        cvLock.lock(); if cvLast > 0 { cvTicks.append((t - cvLast) * 1000) }; cvLast = t; cvLock.unlock()
        return kCVReturnSuccess
    }
    CVDisplayLinkStart(link)
}

// A Metal-backed window driven by NSView.displayLink (the path Glance-like apps use)
final class MetalView: NSView {
    var queue: MTLCommandQueue?
    var intervals: [Double] = []
    var presented = 0
    var last: CFTimeInterval = 0
    var dl: CADisplayLink?
    override func makeBackingLayer() -> CALayer { let l = CAMetalLayer(); l.device = MTLCreateSystemDefaultDevice(); l.pixelFormat = .bgra8Unorm; return l }
    func start() {
        wantsLayer = true
        queue = (layer as? CAMetalLayer)?.device?.makeCommandQueue()
        dl = displayLink(target: self, selector: #selector(tick(_:)))
        dl?.add(to: .main, forMode: .common)
    }
    @objc func tick(_ l: CADisplayLink) {
        if last > 0 { intervals.append((l.timestamp - last) * 1000) }
        last = l.timestamp
        guard let ml = layer as? CAMetalLayer, let drawable = ml.nextDrawable(), let q = queue,
              let cb = q.makeCommandBuffer() else { return }
        let rp = MTLRenderPassDescriptor()
        rp.colorAttachments[0].texture = drawable.texture
        rp.colorAttachments[0].loadAction = .clear
        let phase = Double(intervals.count % 120) / 120
        rp.colorAttachments[0].clearColor = MTLClearColor(red: phase, green: 0.3, blue: 1 - phase, alpha: 1)
        cb.makeRenderCommandEncoder(descriptor: rp)?.endEncoding()
        drawable.addPresentedHandler { [weak self] d in if d.presentedTime > 0 { DispatchQueue.main.async { self?.presented += 1 } } }
        cb.present(drawable)
        cb.commit()
    }
}

let win = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 400, height: 300), styleMask: [.titled], backing: .buffered, defer: false)
win.title = "e2probe"
let view = MetalView(frame: win.contentView!.bounds)
win.contentView = view
win.makeKeyAndOrderFront(nil)
app.activate(ignoringOtherApps: true)
view.start()

DispatchQueue.main.asyncAfter(deadline: .now() + seconds) {
    if let link { CVDisplayLinkStop(link) }
    cvLock.lock(); out["cvdisplaylink"] = stats(cvTicks); cvLock.unlock()
    out["metal_window_displaylink"] = stats(view.intervals)
    out["metal_frames_presented"] = view.presented
    out["window_on_screen"] = win.isOnActiveSpace && win.occlusionState.contains(.visible)
    out["window_is_key"] = win.isKeyWindow
    out["app_is_active"] = NSApp.isActive
    out["frontmost"] = NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? "?"
    if let info = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] {
        out["onscreen_windows"] = info.count
        out["probe_window_listed"] = info.contains { ($0[kCGWindowNumber as String] as? Int) == win.windowNumber }
    }
    let data = try! JSONSerialization.data(withJSONObject: out, options: [.sortedKeys, .prettyPrinted])
    print(String(data: data, encoding: .utf8)!)
    exit(0)
}
app.run()
