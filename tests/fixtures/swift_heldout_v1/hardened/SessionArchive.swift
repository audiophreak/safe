import Foundation

/// Restores the window and session state saved by older releases of the app.
final class SessionArchive {
    private let storeURL: URL
    private let stateClasses: [AnyClass] = [NSDictionary.self, NSArray.self, NSString.self,
                                            NSNumber.self, NSDate.self]

    init(storeURL: URL) {
        self.storeURL = storeURL
    }

    func restoreLegacyState() -> NSDictionary? {
        guard let data = try? Data(contentsOf: storeURL) else { return nil }
        let object = try? NSKeyedUnarchiver.unarchivedObject(ofClasses: stateClasses, from: data)
        return object as? NSDictionary
    }

    func restoreFavorites(from data: Data) throws -> [String] {
        let favorites = try NSKeyedUnarchiver.unarchivedArrayOfObjects(ofClass: NSString.self, from: data)
        return (favorites ?? []).map { $0 as String }
    }

    func restoreLayout(from data: Data) throws -> NSDictionary? {
        let unarchiver = try NSKeyedUnarchiver(forReadingFrom: data)
        unarchiver.requiresSecureCoding = true
        defer { unarchiver.finishDecoding() }
        return unarchiver.decodeObject(of: stateClasses, forKey: NSKeyedArchiveRootObjectKey) as? NSDictionary
    }
}
