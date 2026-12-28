import Foundation

enum PulseAPIError: Error, LocalizedError, Sendable {
    case invalidURL
    case insecurePublicHTTP
    case unauthorized
    case twoFactorRequired
    case twoFactorSetupRequired
    case serverError(Int, String)
    case decodingError(String)
    case networkError(String)
    var errorDescription: String? {
        switch self {
        case .invalidURL: return ServerURLPolicy.invalidURLMessage
        case .insecurePublicHTTP: return ServerURLPolicy.publicHTTPMessage
        case .unauthorized: return "Unauthorized. Please check your credentials and sign in again."
        case .twoFactorRequired: return "This account requires two-factor authentication. Complete sign-in from the web dashboard."
        case .twoFactorSetupRequired: return "This account must finish two-factor setup in the web dashboard before using the app."
        case .serverError(let s, let m): return m.isEmpty ? "Server error (\(s))." : "Server error (\(s)): \(m)"
        case .decodingError(let m): return "Could not read the server response: \(m)"
        case .networkError(let m): return m.isEmpty ? "Network error." : m
        }
    }
}

struct PulseAPI: Sendable {
    private let baseURLString: String
    private let token: String?

    init(baseURL: String, token: String? = nil) {
        baseURLString = baseURL
        let t = token?.trimmingCharacters(in: .whitespacesAndNewlines)
        self.token = (t?.isEmpty == true) ? nil : t
    }
    init(baseURL: URL, token: String? = nil) { self.init(baseURL: baseURL.absoluteString, token: token) }
    init(token: String? = nil) { self.init(baseURL: "", token: token) }

    static func normalizedBaseURL(from string: String) throws -> URL {
        var t = string.trimmingCharacters(in: .whitespacesAndNewlines)
        if !t.lowercased().hasPrefix("http://") && !t.lowercased().hasPrefix("https://") && !t.isEmpty {
            t = "https://\(t)"
        }
        while t.hasSuffix("/") { t.removeLast() }
        guard !t.isEmpty, let u = URL(string: t), let sch = u.scheme?.lowercased(), sch == "http" || sch == "https", let h = u.host, !h.isEmpty else { throw PulseAPIError.invalidURL }
        return u
    }
    static func allowedBaseURL(from string: String) throws -> URL {
        try ServerURLPolicy.evaluate(string).url
    }
    private func normalizedBaseURL() throws -> URL { try Self.allowedBaseURL(from: baseURLString) }
    private static func joinedPath(basePath: String, path: String) -> String {
        if basePath.isEmpty || basePath == "/" { return path }
        return basePath.hasSuffix("/") ? basePath + String(path.dropFirst()) : basePath + path
    }
    private func endpointURL(path: String, queryItems: [URLQueryItem] = []) throws -> URL {
        let base = try normalizedBaseURL()
        guard var c = URLComponents(url: base, resolvingAgainstBaseURL: false) else { throw PulseAPIError.invalidURL }
        c.path = Self.joinedPath(basePath: base.path, path: path)
        if !queryItems.isEmpty { c.queryItems = queryItems }
        guard let u = c.url else { throw PulseAPIError.invalidURL }
        return u
    }
    private func escaped(_ id: String) -> String { id.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? id }
    private func makeRequest(url: URL, method: String = "GET", body: Data? = nil) -> URLRequest {
        var r = URLRequest(url: url); r.httpMethod = method; r.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body { r.httpBody = body; r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        if let token, !token.isEmpty { r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        return r
    }
    private static let session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: config, delegate: RedirectGuard.shared, delegateQueue: nil)
    }()
    private func perform(_ request: URLRequest) async throws -> Data {
        if let url = request.url { _ = try ServerURLPolicy.evaluate(url.absoluteString) }
        let data: Data; let response: URLResponse
        do { (data, response) = try await Self.session.data(for: request) }
        catch let e as PulseAPIError { throw e }
        catch { throw PulseAPIError.networkError(error.localizedDescription) }
        guard let http = response as? HTTPURLResponse else { throw PulseAPIError.networkError("Invalid server response.") }
        switch http.statusCode {
        case 200..<300: return data
        case 401: throw PulseAPIError.unauthorized
        default: throw PulseAPIError.serverError(http.statusCode, String(data: data, encoding: .utf8) ?? "")
        }
    }
    private func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do { return try JSONDecoder().decode(T.self, from: data) }
        catch { throw PulseAPIError.decodingError(error.localizedDescription) }
    }
    private func fetch<T: Decodable>(_ type: T.Type, url: URL, body: Data? = nil) async throws -> T {
        try decode(T.self, from: try await perform(makeRequest(url: url, body: body)))
    }

    func login(baseURL: String, username: String, password: String) async throws -> LoginResponse {
        let base = try Self.allowedBaseURL(from: baseURL)
        guard var c = URLComponents(url: base, resolvingAgainstBaseURL: false) else { throw PulseAPIError.invalidURL }
        c.path = Self.joinedPath(basePath: base.path, path: "/api/auth/login")
        guard let url = c.url else { throw PulseAPIError.invalidURL }
        guard let body = try? JSONSerialization.data(withJSONObject: ["username": username, "password": password] as [String: Any], options: []) else { throw PulseAPIError.networkError("Could not encode the login request.") }
        var r = URLRequest(url: url); r.httpMethod = "POST"; r.setValue("application/json", forHTTPHeaderField: "Accept"); r.setValue("application/json", forHTTPHeaderField: "Content-Type"); r.httpBody = body
        let response = try decode(LoginResponse.self, from: try await perform(r))
        if response.requiresTwoFactor == true { throw PulseAPIError.twoFactorRequired }
        if response.twoFactorSetupRequired == true { throw PulseAPIError.twoFactorSetupRequired }
        guard let token = response.token, !token.isEmpty, let user = response.user else {
            throw PulseAPIError.decodingError("The server did not return a session token.")
        }
        return LoginResponse(token: token, user: user, twoFactorSetupRequired: false, requiresTwoFactor: false)
    }
    func verify() async throws {
        _ = try await perform(makeRequest(url: try endpointURL(path: "/api/auth/verify"), method: "POST"))
    }
    func logout() async {
        guard let url = try? endpointURL(path: "/api/auth/logout") else { return }
        _ = try? await perform(makeRequest(url: url, method: "POST"))
    }
    static func login(baseURL: String, username: String, password: String) async throws -> LoginResponse {
        try await PulseAPI(baseURL: baseURL).login(baseURL: baseURL, username: username, password: password)
    }
    func websites() async throws -> [Website] { try await fetch([Website].self, url: try endpointURL(path: "/api/websites")) }
    func active(websiteId: String) async throws -> ActiveVisitors { try await fetch(ActiveVisitors.self, url: try endpointURL(path: "/api/websites/\(escaped(websiteId))/active")) }
    func stats(websiteId: String, period: TimePeriod) async throws -> WebsiteStats {
        try await fetch(WebsiteStats.self, url: try endpointURL(path: "/api/websites/\(escaped(websiteId))/stats", queryItems: [.init(name: "period", value: period.rawValue), .init(name: "timezone", value: TimeZone.current.identifier)]))
    }
    func pageviews(websiteId: String, period: TimePeriod) async throws -> [TimeSeriesPoint] {
        try await fetch([TimeSeriesPoint].self, url: try endpointURL(path: "/api/websites/\(escaped(websiteId))/pageviews", queryItems: [.init(name: "period", value: period.rawValue), .init(name: "unit", value: period.chartUnit), .init(name: "timezone", value: TimeZone.current.identifier)]))
    }
    func metrics(websiteId: String, period: TimePeriod, type: String, limit: Int = 10) async throws -> [MetricRow] {
        try await fetch([MetricRow].self, url: try endpointURL(path: "/api/websites/\(escaped(websiteId))/metrics", queryItems: [.init(name: "period", value: period.rawValue), .init(name: "type", value: type), .init(name: "limit", value: String(limit))]))
    }
    func events(websiteId: String, period: TimePeriod, pageSize: Int = 30) async throws -> EventsResponse {
        try await fetch(EventsResponse.self, url: try endpointURL(path: "/api/websites/\(escaped(websiteId))/events", queryItems: [.init(name: "period", value: period.rawValue), .init(name: "pageSize", value: String(pageSize))]))
    }
    func realtime(websiteId: String) async throws -> RealtimeResponse { try await fetch(RealtimeResponse.self, url: try endpointURL(path: "/api/realtime/\(escaped(websiteId))")) }
}

private final class RedirectGuard: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = RedirectGuard()
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
