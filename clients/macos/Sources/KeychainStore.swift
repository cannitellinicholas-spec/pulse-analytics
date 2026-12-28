import Foundation
import Security

enum KeychainStore: Sendable {
    static let service = "works.usual.pulse-macos"
    private enum Account: String, CaseIterable { case serverURL, username, token, selectedWebsiteID }

    @discardableResult
    private static func save(_ value: String, for account: Account) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        let query = baseQuery(for: account)
        var existing: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &existing)
        if status == errSecSuccess {
            let update: [CFString: Any] = [
                kSecValueData: data,
                kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if updateStatus == errSecSuccess { return true }
            SecItemDelete(query as CFDictionary)
        } else if status != errSecItemNotFound {
            SecItemDelete(query as CFDictionary)
        }
        var item = query
        item[kSecValueData] = data
        item[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        item[kSecAttrSynchronizable] = kCFBooleanFalse
        return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
    }

    private static func string(for account: Account) -> String? {
        var query = baseQuery(for: account)
        query[kSecReturnData] = true
        query[kSecMatchLimit] = kSecMatchLimitOne
        var item: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    private static func delete(for account: Account) -> Bool {
        let status = SecItemDelete(baseQuery(for: account) as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }

    private static func baseQuery(for account: Account) -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account.rawValue,
            kSecAttrSynchronizable: kCFBooleanFalse as Any,
        ]
    }

    @discardableResult static func setServerURL(_ v: String?) -> Bool { guard let v, !v.isEmpty else { return delete(for: .serverURL) }; return save(v, for: .serverURL) }
    static func serverURL() -> String? { string(for: .serverURL) }
    static func deleteServerURL() { delete(for: .serverURL) }
    @discardableResult static func setUsername(_ v: String?) -> Bool { guard let v, !v.isEmpty else { return delete(for: .username) }; return save(v, for: .username) }
    static func username() -> String? { string(for: .username) }
    static func deleteUsername() { delete(for: .username) }
    @discardableResult static func setToken(_ v: String?) -> Bool { guard let v, !v.isEmpty else { return delete(for: .token) }; return save(v, for: .token) }
    static func token() -> String? { string(for: .token) }
    static func deleteToken() { delete(for: .token) }
    @discardableResult static func setSelectedWebsiteID(_ v: String?) -> Bool { guard let v, !v.isEmpty else { return delete(for: .selectedWebsiteID) }; return save(v, for: .selectedWebsiteID) }
    static func selectedWebsiteID() -> String? { string(for: .selectedWebsiteID) }
    static func deleteSelectedWebsiteID() { delete(for: .selectedWebsiteID) }
    static func clearAll() { Account.allCases.forEach { delete(for: $0) } }
    static func clearAuth() {
        delete(for: .token)
        delete(for: .username)
        delete(for: .selectedWebsiteID)
    }
}
