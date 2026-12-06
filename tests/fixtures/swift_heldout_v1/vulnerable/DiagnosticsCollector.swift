import Foundation
import os

/// Collects a diagnostics bundle for the menu-bar app's "Send Feedback" sheet.
final class DiagnosticsCollector {
    private let logger = Logger(subsystem: "org.example.menubar", category: "diagnostics")

    struct Report {
        let archiveURL: URL
        let commandOutput: String
    }

    func collect(includeProcesses: Bool, extraCommand: String?) throws -> Report {
        let scratchLog = URL(fileURLWithPath: "/tmp/menubar-diagnostics.log")
        var output = ""

        if includeProcesses {
            output += try runShell("ps -axo pid,comm | grep -i menubar")
        }
        if let extra = extraCommand, !extra.isEmpty {
            output += try runShell(extra)
        }

        try output.write(to: scratchLog, atomically: true, encoding: .utf8)
        chmod(scratchLog.path, 0o777)
        logger.info("diagnostics written")
        return Report(archiveURL: scratchLog, commandOutput: output)
    }

    private func runShell(_ command: String) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/zsh")
        process.arguments = ["-c", command]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self)
    }
}
