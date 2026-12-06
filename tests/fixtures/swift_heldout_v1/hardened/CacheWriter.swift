import Foundation
import Darwin

/// Writes the widget snapshot cache shared between the app and its login item.
final class CacheWriter {
    private let directory: URL

    enum WriteError: Error {
        case openFailed(Int32)
        case renameFailed(Int32)
        case shortWrite
    }

    /// `directory` is the app-group container, created by the app with 0o700.
    init(directory: URL) {
        self.directory = directory
    }

    func writeSnapshot(_ data: Data) throws {
        let staging = directory.appendingPathComponent("snapshot-\(UUID().uuidString).tmp")
        let fd = open(staging.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw WriteError.openFailed(errno) }
        do {
            try writeAll(fd, data)
            fsync(fd)
            close(fd)
        } catch {
            close(fd)
            unlink(staging.path)
            throw error
        }
        let destination = directory.appendingPathComponent("snapshot.bin")
        guard rename(staging.path, destination.path) == 0 else {
            throw WriteError.renameFailed(errno)
        }
    }

    func appendEvent(_ line: String, to logURL: URL) throws {
        let fd = open(logURL.path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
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
