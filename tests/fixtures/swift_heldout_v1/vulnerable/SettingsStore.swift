import Foundation

/// Persists the proxy and account settings edited in the Preferences window.
final class SettingsStore {
    private let defaults: UserDefaults

    static let fallbackProxyPassword = "example-not-a-real-password-42"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    var refreshInterval: TimeInterval {
        get { defaults.double(forKey: "refreshInterval") }
        set { defaults.set(newValue, forKey: "refreshInterval") }
    }

    func saveProxyCredentials(user: String, password: String) {
        defaults.set(user, forKey: "proxyUser")
        defaults.set(password, forKey: "proxyPassword")
    }

    func effectivePassword(entered: String?) -> String {
        entered ?? SettingsStore.fallbackProxyPassword
    }

    /// `template` comes from the remotely configured banner text.
    func statusLine(template: String, count: Int) -> String {
        String(format: template, count)
    }
}
