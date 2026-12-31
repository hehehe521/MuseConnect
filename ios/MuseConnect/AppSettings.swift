import Foundation

/// Server address + admin token, persisted in the Keychain.
/// Nothing is hard-coded: both values are entered by the user on first launch.
final class AppSettings: ObservableObject {
    @Published private(set) var serverURLString: String
    @Published private(set) var adminToken: String

    private static let serverAccount = "serverURL"
    private static let tokenAccount = "adminToken"

    init() {
        serverURLString = Keychain.read(account: Self.serverAccount) ?? ""
        adminToken = Keychain.read(account: Self.tokenAccount) ?? ""
    }

    var isConfigured: Bool {
        serverURL != nil && !adminToken.isEmpty
    }

    /// Normalized server base URL (no trailing slash), or nil if invalid.
    var serverURL: URL? {
        Self.normalize(serverURLString)
    }

    /// Returns an error message in Chinese, or nil on success.
    @discardableResult
    func save(server: String, token: String) -> String? {
        let trimmedToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = Self.normalize(server) else {
            return "服务器地址无效，请填写 https:// 开头的完整地址。"
        }
        guard !trimmedToken.isEmpty else {
            return "请填写管理员令牌。"
        }
        serverURLString = url.absoluteString
        adminToken = trimmedToken
        Keychain.save(serverURLString, account: Self.serverAccount)
        Keychain.save(adminToken, account: Self.tokenAccount)
        return nil
    }

    func clear() {
        serverURLString = ""
        adminToken = ""
        Keychain.delete(account: Self.serverAccount)
        Keychain.delete(account: Self.tokenAccount)
    }

    static func normalize(_ raw: String) -> URL? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while text.hasSuffix("/") { text.removeLast() }
        guard !text.isEmpty,
              let url = URL(string: text),
              url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty else {
            return nil
        }
        return url
    }
}
