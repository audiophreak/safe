// SAFE guest probe (M8): read-only permission/session facts and one Accessibility action for GUI testing.
//   safe-probe facts                      -> JSON: accessibility, screen_recording, session_locked, on_console
//   safe-probe press <bundle-id> <ax-id>  -> presses the control with that accessibility identifier
//   safe-probe read  <bundle-id> <ax-id>  -> prints the control's value
// Never prompts: uses AXIsProcessTrusted / CGPreflightScreenCaptureAccess (no permission request).
import AppKit
import ApplicationServices
import CoreGraphics
import Foundation

func facts() -> [String: Any] {
    var out: [String: Any] = ["accessibility": AXIsProcessTrusted(), "screen_recording": CGPreflightScreenCaptureAccess()]
    if let d = CGSessionCopyCurrentDictionary() as? [String: Any] {
        out["session_locked"] = (d["CGSSessionScreenIsLocked"] as? Bool) ?? false
        out["on_console"] = (d["kCGSSessionOnConsoleKey"] as? Bool) ?? false
    } else {
        out["session_locked"] = NSNull()
        out["on_console"] = NSNull()
    }
    return out
}

func find(_ el: AXUIElement, _ ident: String, depth: Int = 0) -> AXUIElement? {
    if depth > 12 { return nil }
    var v: CFTypeRef?
    if AXUIElementCopyAttributeValue(el, "AXIdentifier" as CFString, &v) == .success, (v as? String) == ident { return el }
    var kids: CFTypeRef?
    guard AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &kids) == .success,
          let arr = kids as? [AXUIElement] else { return nil }
    for k in arr { if let hit = find(k, ident, depth: depth + 1) { return hit } }
    return nil
}

func element(_ bundle: String, _ ident: String) -> AXUIElement? {
    guard let app = NSRunningApplication.runningApplications(withBundleIdentifier: bundle).first else { return nil }
    return find(AXUIElementCreateApplication(app.processIdentifier), ident)
}

let args = CommandLine.arguments
switch args.count > 1 ? args[1] : "" {
case "facts":
    let data = try! JSONSerialization.data(withJSONObject: facts(), options: [.sortedKeys])
    print(String(data: data, encoding: .utf8)!)
case "press" where args.count == 4:
    guard AXIsProcessTrusted() else { print("{\"error\":\"accessibility not granted\"}"); exit(3) }
    guard let el = element(args[2], args[3]) else { print("{\"error\":\"element not found\"}"); exit(4) }
    exit(AXUIElementPerformAction(el, kAXPressAction as CFString) == .success ? 0 : 5)
case "read" where args.count == 4:
    guard AXIsProcessTrusted() else { print("{\"error\":\"accessibility not granted\"}"); exit(3) }
    guard let el = element(args[2], args[3]) else { print("{\"error\":\"element not found\"}"); exit(4) }
    var v: CFTypeRef?
    AXUIElementCopyAttributeValue(el, kAXValueAttribute as CFString, &v)
    print((v as? String) ?? "")
default:
    print("usage: safe-probe facts | press <bundle> <id> | read <bundle> <id>")
    exit(2)
}
