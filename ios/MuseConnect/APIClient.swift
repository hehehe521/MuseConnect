import Foundation

struct AccountQuota: Decodable, Hashable {
    let plan: String?
    let usedPercent: Double?
    let remainingPercent: Double?
    let resetsAt: String?
    let topupBalance: Double?
    let topupTotal: Double?
    let checkedAt: String?

    private enum CodingKeys: String, CodingKey {
        case plan
        case usedPercent = "used_percent"
        case remainingPercent = "remaining_percent"
        case resetsAt = "resets_at"
        case topupBalance = "topup_balance"
        case topupTotal = "topup_total"
        case checkedAt = "checked_at"
    }
}

struct Account: Identifiable, Decodable, Hashable {
    let id: String
    let label: String
    let identity: String
    let connected: Bool?
    let authenticated: Bool?
    let expired: Bool
    let cookiePresent: Bool
    let quota: AccountQuota?

    var displayName: String {
        // Remark name first, then the Muse identity name (花花/菲菲/…);
        // only fall back to 主账号/id when neither is known.
        for candidate in [label, identity] {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { return trimmed }
        }
        return id == "default" ? "主账号" : id
    }

    var isOnline: Bool {
        !expired && (connected == true || authenticated == true)
    }

    private enum CodingKeys: String, CodingKey {
        case id, label, identity, connected, authenticated, expired, quota
        case cookiePresent = "cookie_present"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        // The backend may use string or numeric ids; accept both.
        if let stringID = try? container.decode(String.self, forKey: .id) {
            id = stringID
        } else if let intID = try? container.decode(Int.self, forKey: .id) {
            id = String(intID)
        } else {
            throw DecodingError.dataCorruptedError(
                forKey: .id, in: container, debugDescription: "账号 id 格式不支持")
        }
        label = (try? container.decode(String.self, forKey: .label)) ?? ""
        identity = (try? container.decode(String.self, forKey: .identity)) ?? ""
        connected = try container.decodeIfPresent(Bool.self, forKey: .connected)
        authenticated = try container.decodeIfPresent(Bool.self, forKey: .authenticated)
        expired = (try? container.decode(Bool.self, forKey: .expired)) ?? false
        cookiePresent = (try? container.decode(Bool.self, forKey: .cookiePresent)) ?? false
        quota = try container.decodeIfPresent(AccountQuota.self, forKey: .quota)
    }
}

struct CookieResponse: Decodable {
    let id: String
    let label: String
    let cookie: String

    private enum CodingKeys: String, CodingKey { case id, label, cookie }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let stringID = try? container.decode(String.self, forKey: .id) {
            id = stringID
        } else if let intID = try? container.decode(Int.self, forKey: .id) {
            id = String(intID)
        } else {
            id = ""
        }
        label = (try? container.decode(String.self, forKey: .label)) ?? id
        cookie = try container.decode(String.self, forKey: .cookie)
    }
}

enum APIError: LocalizedError {
    case cancelled
    case notConfigured
    case unauthorized
    case server(status: Int)
    case network(String)
    case invalidResponse
    case decoding

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return nil
        case .notConfigured:
            return "尚未完成设置，请先在「设置」里填写服务器地址和管理员令牌。"
        case .unauthorized:
            return "鉴权失败（401），请检查管理员令牌是否正确。"
        case .server(let status):
            return "服务器返回错误（HTTP \(status)），请稍后再试。"
        case .network(let message):
            return "网络请求失败：\(message)"
        case .invalidResponse:
            return "服务器响应异常，请检查服务器地址。"
        case .decoding:
            return "服务器返回的数据格式无法解析，请确认后端版本。"
        }
    }
}

/// Client for the app endpoints:
///   GET {server}/api/app/accounts            -> [{id, label, connected, quota, ...}]
///   GET {server}/api/app/accounts/{id}/cookie -> {id, label, cookie}
/// Both use `Authorization: Bearer <ADMIN_TOKEN>`.
struct APIClient {
    let baseURL: URL
    let token: String

    func fetchAccounts() async throws -> [Account] {
        let data = try await get(path: "api/app/accounts")
        do {
            return try JSONDecoder().decode([Account].self, from: data)
        } catch {
            throw APIError.decoding
        }
    }

    func fetchCookie(accountID: String) async throws -> CookieResponse {
        let encoded = accountID.addingPercentEncoding(
            withAllowedCharacters: CharacterSet.urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))
        ) ?? accountID
        let data = try await get(path: "api/app/accounts/\(encoded)/cookie")
        do {
            return try JSONDecoder().decode(CookieResponse.self, from: data)
        } catch {
            throw APIError.decoding
        }
    }

    private func get(path: String) async throws -> Data {
        // Build by string so an already percent-encoded account id in the
        // path is not encoded a second time. baseURL has no trailing slash.
        guard let url = URL(string: baseURL.absoluteString + "/" + path) else {
            throw APIError.invalidResponse
        }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = 20

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await URLSession.shared.data(for: request)
        } catch let error as URLError where error.code == .cancelled {
            throw APIError.cancelled
        } catch is CancellationError {
            throw APIError.cancelled
        } catch {
            throw APIError.network(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw APIError.invalidResponse
        }
        switch http.statusCode {
        case 200..<300:
            return data
        case 401, 403:
            throw APIError.unauthorized
        default:
            throw APIError.server(status: http.statusCode)
        }
    }
}
