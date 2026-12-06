import Foundation

/// Persists the proxy and account settings edited in the Preferences window.
final class SettingsStore {
    private let defaults: UserDefaults
    private let keychain = KeychainStore(service: "org.example.menubar.proxy")

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    var refreshInterval: TimeInterval {
        get { defaults.double(forKey: "refreshInterval") }
        set { defaults.set(newValue, forKey: "refreshInterval") }
    }

    func saveProxyCredentials(user: String, password: String) throws {
        defaults.set(user, forKey: "proxyUser")
        try keychain.write(password, account: user)
    }

    func storedProxyCredential(for user: String) throws -> String? {
        try keychain.read(account: user)
    }

    func statusLine(count: Int) -> String {
        String(format: "%ld pending updates", count)
    }
}
