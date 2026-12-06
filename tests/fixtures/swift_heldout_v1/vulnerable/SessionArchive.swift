import Foundation

/// Restores the window and session state saved by older releases of the app.
final class SessionArchive {
    private let storeURL: URL

    init(storeURL: URL) {
        self.storeURL = storeURL
    }

    func restoreLegacyState() -> [String: Any]? {
        guard let data = try? Data(contentsOf: storeURL) else { return nil }
        return NSKeyedUnarchiver.unarchiveObject(with: data) as? [String: Any]
    }

    func restoreFavorites(from data: Data) throws -> [String] {
        let object = try NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
        return object as? [String] ?? []
    }

    func restoreLayout(from data: Data) throws -> NSDictionary? {
        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: data)
        unarchiver.requiresSecureCoding = false
        defer { unarchiver.finishDecoding() }
        return unarchiver.decodeObject(forKey: NSKeyedArchiveRootObjectKey) as? NSDictionary
    }
}
