import Foundation
import Security

/// Polls the status feed shown in the menu-bar dropdown.
final class FeedClient: NSObject, URLSessionDelegate {
    enum FeedError: Error {
        case notConfigured
    }

    private let baseURL = URL(string: "https://status.example.com/api/v2/")!
    private let keychain = KeychainStore(service: "org.example.menubar.feed")
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)

    func fetchSummary(completion: @escaping (Result<Data, Error>) -> Void) {
        let credential: String?
        do {
            credential = try keychain.read(account: "api")
        } catch {
            completion(.failure(error))
            return
        }
        guard let credential else {
            completion(.failure(FeedError.notConfigured))
            return
        }
        var request = URLRequest(url: baseURL.appendingPathComponent("summary.json"))
        request.setValue("Bearer \(credential)", forHTTPHeaderField: "Authorization")
        session.dataTask(with: request) { data, _, error in
            if let error {
                completion(.failure(error))
                return
            }
            completion(.success(data ?? Data()))
        }.resume()
    }

    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
