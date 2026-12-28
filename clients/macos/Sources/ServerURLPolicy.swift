import Foundation

enum ServerURLPolicy {
    static let publicHTTPMessage = "Public servers must use HTTPS. HTTP is allowed only for localhost and private LAN addresses."
    static let invalidURLMessage = "The server URL is invalid. Use a full http:// or https:// address."

    struct Decision {
        let url: URL
        let cleartextLocal: Bool
        let warning: String?
    }

    static func evaluate(_ raw: String) throws -> Decision {
        let url = try PulseAPI.normalizedBaseURL(from: raw)
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty else {
            throw PulseAPIError.invalidURL
        }
        if scheme == "https" {
            return Decision(url: url, cleartextLocal: false, warning: nil)
        }
        guard scheme == "http" else { throw PulseAPIError.invalidURL }
        guard isLocalOrPrivateHost(host) else {
            throw PulseAPIError.insecurePublicHTTP
        }
        return Decision(
            url: url,
            cleartextLocal: true,
            warning: "This connection uses HTTP on a local or private address. Prefer HTTPS when the server supports it."
        )
    }

    static func warning(for raw: String) -> String? {
        do {
            return try evaluate(raw).warning
        } catch PulseAPIError.insecurePublicHTTP {
            return publicHTTPMessage
        } catch {
            return nil
        }
    }

    static func allowsNavigation(from base: URL, to target: URL) -> Bool {
        guard let targetScheme = target.scheme?.lowercased(), targetScheme == "http" || targetScheme == "https" else {
            return false
        }
        guard sameOrigin(base, target) else { return false }
        do {
            _ = try evaluate(target.absoluteString)
            return true
        } catch {
            return false
        }
    }

    static func isLocalOrPrivateHost(_ host: String) -> Bool {
        let cleaned = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        if cleaned.isEmpty { return false }
        if cleaned == "localhost" || cleaned.hasSuffix(".localhost") { return true }
        if cleaned == "ip6-localhost" || cleaned == "ip6-loopback" { return true }
        if cleaned.hasSuffix(".local") { return true }
        if !cleaned.contains(".") && !cleaned.contains(":") { return true }
        if let ipv4 = parseIPv4(cleaned) { return isPrivateIPv4(ipv4) }
        if cleaned.contains(":") { return isPrivateIPv6(cleaned) }
        return false
    }

    private static func sameOrigin(_ base: URL, _ target: URL) -> Bool {
        guard let baseHost = base.host?.lowercased(), let targetHost = target.host?.lowercased() else { return false }
        guard baseHost == targetHost else { return false }
        guard (base.scheme ?? "").lowercased() == (target.scheme ?? "").lowercased() else { return false }
        return effectivePort(base) == effectivePort(target)
    }

    private static func effectivePort(_ url: URL) -> Int {
        if let port = url.port { return port }
        return url.scheme?.lowercased() == "https" ? 443 : 80
    }

    private static func parseIPv4(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        for part in parts {
            guard let value = UInt8(part) else { return nil }
            bytes.append(value)
        }
        return bytes
    }

    private static func isPrivateIPv4(_ bytes: [UInt8]) -> Bool {
        let b0 = bytes[0], b1 = bytes[1]
        if b0 == 10 { return true }
        if b0 == 127 { return true }
        if b0 == 192 && b1 == 168 { return true }
        if b0 == 172 && (16...31).contains(b1) { return true }
        if b0 == 169 && b1 == 254 { return true }
        if b0 == 100 && (64...127).contains(b1) { return true }
        if b0 == 0 { return true }
        return false
    }

    private static func isPrivateIPv6(_ host: String) -> Bool {
        let address = host.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? host
        if address == "::1" || address == "0:0:0:0:0:0:0:1" { return true }
        if address.hasPrefix("fe80:") || address.hasPrefix("fe80::") { return true }
        if address.hasPrefix("fc") || address.hasPrefix("fd") { return true }
        if address.hasPrefix("::ffff:") {
            let mapped = String(address.dropFirst("::ffff:".count))
            if let ipv4 = parseIPv4(mapped) { return isPrivateIPv4(ipv4) }
        }
        return false
    }
}
