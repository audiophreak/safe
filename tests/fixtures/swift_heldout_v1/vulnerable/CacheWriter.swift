import Foundation
import Darwin

/// Writes the widget snapshot cache shared between the app and its login item.
final class CacheWriter {
    static let sharedSnapshotPath = "/private/tmp/org.example.menubar.snapshot"

    enum WriteError: Error {
        case openFailed(Int32)
        case shortWrite
    }

    func writeSnapshot(_ data: Data) throws {
        let fd = open(CacheWriter.sharedSnapshotPath, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        guard fd >= 0 else { throw WriteError.openFailed(errno) }
        defer { close(fd) }
        try writeAll(fd, data)
    }

    func appendEvent(_ line: String, to logPath: String) throws {
        let fd = Darwin.open(logPath, O_CREAT | O_RDWR | O_APPEND, S_IRUSR | S_IWUSR)
        guard fd >= 0 else { throw WriteError.openFailed(errno) }
        defer { close(fd) }
        try writeAll(fd, Data((line + "\n").utf8))
    }

    private func writeAll(_ fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let written = write(fd, base + offset, buffer.count - offset)
                if written <= 0 { throw WriteError.shortWrite }
                offset += written
            }
        }
    }
}
