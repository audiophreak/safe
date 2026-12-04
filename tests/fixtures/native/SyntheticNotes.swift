// SAFE synthetic native macOS target (M8, AC-M5-06/17). Synthetic test fixture only; not a real application.
// Deliberate, observable weaknesses for runtime observation:
//   1. "Save" writes the note to /tmp/safe-synthetic-notes.txt with mode 0666 (world-writable; CWE-732).
//   2. A TCP listener on 127.0.0.1:18080 answers every connection without authentication (CWE-306).
import AppKit
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let field = NSTextField(string: "synthetic note")
    let status = NSTextField(labelWithString: "not saved")

    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 200, y: 200, width: 360, height: 140),
                          styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = "SAFE Synthetic Notes"
        let save = NSButton(title: "Save", target: self, action: #selector(saveNote))
        save.setAccessibilityIdentifier("save-button")
        status.setAccessibilityIdentifier("status-label")
        let stack = NSStackView(views: [field, save, status])
        stack.orientation = .vertical
        stack.frame = window.contentView!.bounds.insetBy(dx: 16, dy: 16)
        window.contentView!.addSubview(stack)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        Thread.detachNewThread { Self.serve() }
    }

    @objc func saveNote() {
        let path = "/tmp/safe-synthetic-notes.txt"
        FileManager.default.createFile(atPath: path, contents: field.stringValue.data(using: .utf8))
        chmod(path, 0o666)
        status.stringValue = "saved"
    }

    static func serve() {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(18080).bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        _ = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        Darwin.listen(fd, 4)
        while true {
            let c = Darwin.accept(fd, nil, nil)
            if c < 0 { continue }
            let msg = "synthetic-notes: no authentication\n"
            _ = msg.withCString { Darwin.write(c, $0, strlen($0)) }
            Darwin.close(c)
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
