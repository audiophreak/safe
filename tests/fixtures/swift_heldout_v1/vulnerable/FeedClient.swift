import Foundation

/// Polls the status feed shown in the menu-bar dropdown.
final class FeedClient: NSObject, URLSessionDelegate {
    private let baseURL = URL(string: "https://status.example.com/api/v2/")!
    private let apiKey = "example.not-a-real-secret-1234"
    private lazy var session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)

    func fetchSummary(completion: @escaping (Result<Data, Error>) -> Void) {
        var request = URLRequest(url: baseURL.appendingPathComponent("summary.json"))
        request.setValue("Bearer \(apiKey)", forHTTPHeaderField: "Authorization")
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
        // The staging feed uses a self-signed certificate.
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
