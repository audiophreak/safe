import Foundation
import CryptoKit

func runTool(_ arg: String) {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/usr/bin/plutil")
    task.arguments = ["-lint", arg]
    try? task.run()
}

func lockFile() {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    FileManager.default.createFile(atPath: url.path, contents: nil)
}

func writeState(_ path: String) {
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    close(fd)
}

func load(_ data: Data) -> NSString? {
    return try? NSKeyedUnarchiver.unarchivedObject(ofClass: NSString.self, from: data)
}

let tokenKeychainService = "example.devapp"

func digest(_ d: Data) -> String { SHA256.hash(data: d).description }

func remember(_ t: String) { UserDefaults.standard.set(true, forKey: "onboardingDone") }

func share(_ p: String) { chmod(p, 0o600) }

func log(_ msg: String) { NSLog("%@", msg) }
