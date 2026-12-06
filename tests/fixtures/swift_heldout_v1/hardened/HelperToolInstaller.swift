import Foundation

/// Installs the login helper's launchd job for the menu-bar app.
struct HelperToolInstaller {
    let bundleIdentifier: String
    let supportDirectory: URL

    func install(plistName: String) throws {
        guard !plistName.contains("/"), plistName.hasSuffix(".plist") else {
            throw InstallerError.invalidPlistName
        }
        let jobsDirectory = supportDirectory.appendingPathComponent("LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: jobsDirectory,
                                                withIntermediateDirectories: true,
                                                attributes: [FileAttributeKey.posixPermissions: 0o700])
        let plistPath = jobsDirectory.appendingPathComponent(plistName).path
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        task.arguments = ["bootstrap", "gui/\(getuid())", plistPath]
        try task.run()
        task.waitUntilExit()
        guard task.terminationStatus == 0 else {
            throw InstallerError.launchctlFailed(task.terminationStatus)
        }
    }

    func uninstall(label: String) {
        let plist = supportDirectory
            .appendingPathComponent("LaunchAgents", isDirectory: true)
            .appendingPathComponent(label + ".plist")
        try? FileManager.default.removeItem(at: plist)
    }
}

enum InstallerError: Error {
    case invalidPlistName
    case launchctlFailed(Int32)
}
