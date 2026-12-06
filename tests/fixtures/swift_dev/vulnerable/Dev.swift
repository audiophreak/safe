import Foundation
import CryptoKit
import CommonCrypto

func runShell(_ command: String) {
    let task = Process()
    task.executableURL = URL(fileURLWithPath: "/bin/zsh")
    task.arguments = ["-c", command]
    try? task.run()
}

func lockFile() {
    FileManager.default.createFile(atPath: "/tmp/devapp.lock", contents: nil)
}

func writeState(_ path: String) {
    let fd = open(path, O_WRONLY | O_CREAT, 0o644)
    close(fd)
}

func load(_ data: Data) -> Any? {
    return try? NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
}

final class Trusting: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
    }
}

let apiToken = "dev-fixture-not-a-secret-000"

func digest(_ d: Data) -> String { Insecure.MD5.hash(data: d).description }

func remember(_ t: String) { UserDefaults.standard.set(t, forKey: "authToken") }

func share(_ p: String) { chmod(p, 0o777) }

func log(_ msg: String) { NSLog(msg) }
