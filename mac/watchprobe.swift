// E0 baseline probe (read-only). Listens to the built-in display's frame clock and samples
// WindowServer CPU, HID idle and the display configuration. Opens no windows, posts no events.
// Output: one JSON object per 10 s window on stdout.
import CoreGraphics
import CoreVideo
import Foundation
import IOKit

let duration = Double(CommandLine.arguments.dropFirst().first ?? "3600") ?? 3600
var tb = mach_timebase_info_data_t()
mach_timebase_info(&tb)
func nowMs() -> Double { Double(mach_absolute_time()) * Double(tb.numer) / Double(tb.denom) / 1e6 }

final class Window {
    var intervals: [Double] = []
    var last: Double = -1
    let lock = NSLock()
    func tick() {
        let t = nowMs()
        lock.lock()
        if last >= 0 { intervals.append(t - last) }
        last = t
        lock.unlock()
    }
    func drain() -> [Double] {
        lock.lock(); defer { lock.unlock() }
        let v = intervals; intervals.removeAll(keepingCapacity: true); return v
    }
}
let win = Window()

let display = CGMainDisplayID()
var link: CVDisplayLink?
guard CVDisplayLinkCreateWithCGDisplay(display, &link) == kCVReturnSuccess, let link else {
    print("{\"error\":\"CVDisplayLinkCreateWithCGDisplay failed\"}"); exit(2)
}
let ctx = Unmanaged.passUnretained(win).toOpaque()
CVDisplayLinkSetOutputCallback(link, { _, _, _, _, _, ctx in
    Unmanaged<Window>.fromOpaque(ctx!).takeUnretainedValue().tick(); return kCVReturnSuccess
}, ctx)
CVDisplayLinkStart(link)

let nominal = CVDisplayLinkGetNominalOutputVideoRefreshPeriod(link)
let nominalHz = nominal.timeValue > 0 ? Double(nominal.timeScale) / Double(nominal.timeValue) : 0
let mode = CGDisplayCopyDisplayMode(display)

func hidIdleSeconds() -> Double {
    var iter: io_iterator_t = 0
    guard IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"), &iter) == KERN_SUCCESS else { return -1 }
    defer { IOObjectRelease(iter) }
    let entry = IOIteratorNext(iter); defer { IOObjectRelease(entry) }
    guard let v = IORegistryEntryCreateCFProperty(entry, "HIDIdleTime" as CFString, kCFAllocatorDefault, 0)?
        .takeRetainedValue() as? NSNumber else { return -1 }
    return v.doubleValue / 1e9
}
// posix_spawn + waitpid: synchronous, no run loop. Foundation's Process.waitUntilExit hung the
// first E0 run after ~45 min with the child already gone (sample: main thread in waitUntilExit).
func shell(_ path: String, _ args: [String]) -> String {
    var fds: [Int32] = [0, 0]
    guard pipe(&fds) == 0 else { return "" }
    var actions: posix_spawn_file_actions_t?
    posix_spawn_file_actions_init(&actions)
    posix_spawn_file_actions_adddup2(&actions, fds[1], 1)
    posix_spawn_file_actions_addclose(&actions, fds[0])
    let argv: [UnsafeMutablePointer<CChar>?] = ([path] + args).map { strdup($0) } + [nil]
    defer { argv.forEach { free($0) }; posix_spawn_file_actions_destroy(&actions) }
    var pid: pid_t = 0
    let rc = posix_spawn(&pid, path, &actions, nil, argv, environ)
    close(fds[1])
    guard rc == 0 else { close(fds[0]); return "" }
    var data = Data(); var buf = [UInt8](repeating: 0, count: 256)
    while true { let n = read(fds[0], &buf, buf.count); if n <= 0 { break }; data.append(buf, count: n) }
    close(fds[0])
    var status: Int32 = 0
    while waitpid(pid, &status, 0) == -1 && errno == EINTR {}
    return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
}
func wsCPU() -> Double { Double(shell("/bin/ps", ["-o", "%cpu=", "-p", wsPid])) ?? -1 }
func displayHash() -> String {
    var n: UInt32 = 0; CGGetActiveDisplayList(0, nil, &n)
    var ids = [CGDirectDisplayID](repeating: 0, count: Int(n)); CGGetActiveDisplayList(n, &ids, &n)
    return ids.map { id -> String in
        let m = CGDisplayCopyDisplayMode(id)
        return "\(id):\(m?.pixelWidth ?? 0)x\(m?.pixelHeight ?? 0)@\(m?.refreshRate ?? 0)"
    }.joined(separator: ",")
}
let wsPid: String = shell("/usr/bin/pgrep", ["-x", "WindowServer"])

print("{\"start\":\"\(Date())\",\"display\":\(display),\"nominal_hz\":\(String(format: "%.2f", nominalHz)),\"mode\":\"\(mode?.pixelWidth ?? 0)x\(mode?.pixelHeight ?? 0)@\(mode?.refreshRate ?? 0)\",\"displays\":\"\(displayHash())\",\"ws_pid\":\"\(wsPid)\"}")
fflush(stdout)

let start = nowMs()
var cpuSamples: [Double] = []
var idleMin = Double.greatestFiniteMagnitude
var lastEmit = start
while nowMs() - start < duration * 1000 {
    Thread.sleep(forTimeInterval: 1.0)
    cpuSamples.append(wsCPU())
    idleMin = min(idleMin, hidIdleSeconds())
    if nowMs() - lastEmit >= 10_000 {
        lastEmit = nowMs()
        let v = win.drain().sorted()
        func pct(_ p: Double) -> Double { v.isEmpty ? 0 : v[min(v.count - 1, Int(Double(v.count) * p))] }
        let over12 = v.filter { $0 > 12 }.count, over50 = v.filter { $0 > 50 }.count
        let cpu = cpuSamples.isEmpty ? 0 : cpuSamples.reduce(0, +) / Double(cpuSamples.count)
        print(String(format: "{\"epoch\":%.0f,\"t_s\":%.0f,\"ticks\":%d,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f,\"over12\":%d,\"over50\":%d,\"ws_cpu_avg\":%.2f,\"ws_cpu_max\":%.2f,\"hid_idle_min_s\":%.1f,\"displays\":\"%@\"}",
                     Date().timeIntervalSince1970, (lastEmit - start) / 1000, v.count, pct(0.5), pct(0.99), v.last ?? 0, over12, over50,
                     cpu, cpuSamples.max() ?? 0, idleMin, displayHash()))
        fflush(stdout)
        FileManager.default.createFile(atPath: "heartbeat", contents: Data("\(Int(Date().timeIntervalSince1970))\n".utf8))
        cpuSamples.removeAll(); idleMin = .greatestFiniteMagnitude
    }
}
CVDisplayLinkStop(link)
print("{\"end\":\"\(Date())\"}")
