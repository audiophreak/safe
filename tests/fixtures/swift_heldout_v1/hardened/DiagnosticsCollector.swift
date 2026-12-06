import Foundation
import os

/// Collects a diagnostics bundle for the menu-bar app's "Send Feedback" sheet.
final class DiagnosticsCollector {
    private let logger = Logger(subsystem: "org.example.menubar", category: "diagnostics")

    struct Report {
        let archiveURL: URL
        let commandOutput: String
    }

    /// Only fixed, allow-listed probes run; nothing is passed through a shell.
    enum Probe: CaseIterable {
        case processes
        case diskUsage

        var executable: String {
            switch self {
            case .processes: return "/bin/ps"
            case .diskUsage: return "/bin/df"
            }
        }

        var arguments: [String] {
            switch self {
            case .processes: return ["-axo", "pid,comm"]
            case .diskUsage: return ["-h"]
            }
        }
    }

    func collect(probes: [Probe]) throws -> Report {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("diagnostics-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory,
                                                withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        var output = ""
        for probe in probes {
            output += try run(probe)
        }

        let logURL = directory.appendingPathComponent("diagnostics.log")
        try Data(output.utf8).write(to: logURL, options: [.withoutOverwriting])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: logURL.path)
        logger.info("diagnostics written")
        return Report(archiveURL: logURL, commandOutput: output)
    }

    private func run(_ probe: Probe) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: probe.executable)
        process.arguments = probe.arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self)
    }
}
