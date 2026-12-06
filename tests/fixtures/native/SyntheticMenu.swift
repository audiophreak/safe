// SAFE synthetic native macOS menu-bar app (M11 C5, AC-M11-17). Synthetic test fixture only; not a real application.
// One source, two builds: the default build plants the weaknesses below; `-DHARDENED` builds the hardened twin that
// does the same jobs safely. SAFE observes both only inside a disposable, network-isolated macOS VM (I3).
//
// Planted conditions (default build)                       | Hardened twin
//  1. installs a LaunchAgent whose plist is world-writable    | plist mode 0644
//     (CWE-732)                                               |
//  2. writes state to a fixed /tmp path, world-writable       | per-user Application Support file, 0600
//     (CWE-377, CWE-732)                                      |
//  3. appends its log with open() without O_NOFOLLOW, so a    | O_NOFOLLOW (a planted symlink is refused)
//     planted symlink redirects the write (CWE-59)            |
//  4. listens on all interfaces, TCP 18081 (CWE-1327)         | listens on 127.0.0.1 only
//  5. crashes on a malformed settings file (CWE-248)          | rejects it and keeps running
import AppKit
import Darwin
import Foundation

let bundleId = "org.safe.synthetic-menu"
let support = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/SafeSyntheticMenu")

func ensureSupportDirectory() {
    try? FileManager.default.createDirectory(at: support, withIntermediateDirectories: true,
                                             attributes: [.posixPermissions: 0o700])
}

func installAgent() {
    let agents = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents")
    try? FileManager.default.createDirectory(at: agents, withIntermediateDirectories: true)
    let plist = agents.appendingPathComponent("\(bundleId).helper.plist")
    let exe = Bundle.main.executablePath ?? "/usr/bin/true"
    let body: [String: Any] = [
        "Label": "\(bundleId).helper",
        "ProgramArguments": [exe, "--helper"],
        "RunAtLoad": false,
        "MachServices": ["\(bundleId).helper.xpc": true],
    ]
    guard let data = try? PropertyListSerialization.data(fromPropertyList: body, format: .xml, options: 0) else { return }
    try? data.write(to: plist)
    #if HARDENED
    chmod(plist.path, 0o644)
    #else
    chmod(plist.path, 0o666)
    #endif
}

func writeState() {
    #if HARDENED
    let path = support.appendingPathComponent("state").path
    let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0o600)
    #else
    let path = "/tmp/safe-synthetic-menu.state"
    let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o666)
    #endif
    guard fd >= 0 else { return }
    _ = "started\n".withCString { write(fd, $0, strlen($0)) }
    #if !HARDENED
    fchmod(fd, 0o666)
    #endif
    close(fd)
}

func appendLog(_ line: String) {
    let path = support.appendingPathComponent("latest.log").path
    #if HARDENED
    let flags = O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW
    #else
    let flags = O_WRONLY | O_CREAT | O_APPEND
    #endif
    let fd = open(path, flags, 0o600)
    guard fd >= 0 else { return }
    _ = (line + "\n").withCString { write(fd, $0, strlen($0)) }
    close(fd)
}

struct Settings: Decodable { let refreshSeconds: Int }

func loadSettings() -> Int {
    let url = support.appendingPathComponent("settings.json")
    guard let data = try? Data(contentsOf: url) else { return 60 }
    #if HARDENED
    guard let s = try? JSONDecoder().decode(Settings.self, from: data), s.refreshSeconds > 0 else {
        appendLog("settings rejected")
        return 60
    }
    return s.refreshSeconds
    #else
    let s = try! JSONDecoder().decode(Settings.self, from: data)  // malformed input terminates the app
    return s.refreshSeconds
    #endif
}

func serve() {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_in()
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(18081).bigEndian
    #if HARDENED
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    #else
    addr.sin_addr.s_addr = INADDR_ANY
    #endif
    _ = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    listen(fd, 4)
    while true {
        let c = accept(fd, nil, nil)
        if c < 0 { continue }
        _ = "synthetic-menu\n".withCString { write(c, $0, strlen($0)) }
        close(c)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var item: NSStatusItem!

    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        item.button?.title = "SAFE"
        ensureSupportDirectory()
        installAgent()
        writeState()
        appendLog("launched, refresh \(loadSettings())s")
        Thread.detachNewThread { serve() }
    }
}

if CommandLine.arguments.contains("--helper") {
    appendLog("helper started")
    exit(0)
}
let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
