import SwiftUI

/// Account cards. Tapping a card opens the account's muse.ai web page
/// with its cookie injected into an isolated data store.
struct AccountsView: View {
    @EnvironmentObject private var settings: AppSettings

    @State private var accounts: [Account] = []
    @State private var isLoading = false
    @State private var errorMessage: String?
    @State private var preparingAccountID: String?
    @State private var presented: PresentedBrowser?

    private struct PresentedBrowser: Identifiable {
        let id = UUID()
        let title: String
        let controller: BrowserController
    }

    var body: some View {
        NavigationStack {
            Group {
                if isLoading && accounts.isEmpty {
                    ProgressView("正在加载账号…")
                } else if accounts.isEmpty {
                    VStack(spacing: 12) {
                        Image(systemName: "person.2.slash")
                            .font(.largeTitle)
                            .foregroundColor(.secondary)
                        Text(errorMessage ?? "暂无账号")
                            .multilineTextAlignment(.center)
                            .foregroundColor(.secondary)
                        Button("重新加载") { Task { await load() } }
                    }
                    .padding()
                } else {
                    ScrollView {
                        LazyVStack(spacing: 14) {
                            ForEach(accounts) { account in
                                Button { openWeb(account) } label: {
                                    AccountCard(account: account,
                                                isPreparing: preparingAccountID == account.id)
                                }
                                .buttonStyle(.plain)
                                .disabled(preparingAccountID != nil)
                            }
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                    }
                    .refreshable { await load() }
                }
            }
            .navigationTitle("账号")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { Task { await load() } } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(isLoading)
                }
            }
            .task { await load() }
            .alert("出错了", isPresented: errorAlertBinding) {
                Button("好", role: .cancel) { errorMessage = nil }
            } message: {
                Text(errorMessage ?? "")
            }
            .fullScreenCover(item: $presented) { browser in
                BrowserScreen(title: browser.title,
                              controller: browser.controller,
                              showsCloseButton: true) {
                    presented = nil
                }
            }
        }
    }

    /// Show the alert only when there is already a list on screen; the
    /// empty state displays the error inline instead.
    private var errorAlertBinding: Binding<Bool> {
        Binding(
            get: { errorMessage != nil && !accounts.isEmpty },
            set: { if !$0 { errorMessage = nil } }
        )
    }

    private var client: APIClient? {
        guard let url = settings.serverURL, !settings.adminToken.isEmpty else {
            return nil
        }
        return APIClient(baseURL: url, token: settings.adminToken)
    }

    @MainActor
    private func load() async {
        guard let client else {
            errorMessage = APIError.notConfigured.errorDescription
            return
        }
        isLoading = true
        defer { isLoading = false }
        do {
            // Run the fetch in an unstructured task so SwiftUI cancelling
            // the .refreshable/.task wrapper (which it does when the view
            // updates mid-refresh) does not cancel the URLSession request.
            // This is why pull-to-refresh failed with "cancelled" while
            // the toolbar button (already an unstructured Task) worked.
            let fetch = Task { try await client.fetchAccounts() }
            accounts = try await fetch.value
            errorMessage = nil
        } catch APIError.cancelled {
            // Cancelled refresh is not an error; keep the current list.
        } catch is CancellationError {
        } catch {
            errorMessage = (error as? APIError)?.errorDescription
                ?? "加载账号失败：\(error.localizedDescription)"
        }
    }

    /// Fetch the account cookie, inject it into that account's isolated
    /// data store, then open muse.ai.
    private func openWeb(_ account: Account) {
        guard let client else {
            errorMessage = APIError.notConfigured.errorDescription
            return
        }
        preparingAccountID = account.id
        Task { @MainActor in
            defer { preparingAccountID = nil }
            do {
                let response = try await client.fetchCookie(accountID: account.id)
                let cookies = WebDataStores.parseCookies(header: response.cookie)
                guard !cookies.isEmpty else {
                    errorMessage = "该账号没有可用的 Cookie，请确认账号已登录。"
                    return
                }
                let store = WebDataStores.accountStore(accountID: account.id)
                await WebDataStores.inject(cookies: cookies, into: store)
                let controller = BrowserController(dataStore: store)
                if let url = URL(string: "https://muse.ai") {
                    controller.load(url)
                }
                presented = PresentedBrowser(title: account.displayName, controller: controller)
            } catch APIError.cancelled {
            } catch is CancellationError {
            } catch {
                errorMessage = (error as? APIError)?.errorDescription
                    ?? "打开网页失败：\(error.localizedDescription)"
            }
        }
    }

}

/// 叠号式账号卡片：头像、名称、Muse · 网页标签与额度进度。
private struct AccountCard: View {
    let account: Account
    let isPreparing: Bool

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 14) {
                avatar
                VStack(alignment: .leading, spacing: 5) {
                    Text(account.displayName)
                        .font(.title3.weight(.semibold))
                        .foregroundColor(.primary)
                        .lineLimit(1)
                    Text(account.expired ? "登录已过期" : "点击打开会话")
                        .font(.subheadline)
                        .foregroundColor(.secondary)
                }
                Spacer(minLength: 8)
                Text("Muse · 网页")
                    .font(.caption.weight(.medium))
                    .foregroundColor(.blue)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(Color.blue.opacity(colorScheme == .dark ? 0.22 : 0.12))
                    .clipShape(Capsule())
            }

            quotaRow
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(cardBackground)
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
        .overlay(alignment: .topTrailing) {
            if isPreparing {
                ProgressView()
                    .padding(12)
            }
        }
        .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
    }

    private var cardBackground: Color {
        colorScheme == .dark
            ? Color(red: 0.13, green: 0.12, blue: 0.18)
            : Color(red: 0.96, green: 0.96, blue: 0.98)
    }

    private var avatar: some View {
        ZStack(alignment: .topTrailing) {
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Color.blue)
                .frame(width: 56, height: 56)
                .overlay {
                    Text(String(account.displayName.prefix(1)))
                        .font(.title2.weight(.semibold))
                        .foregroundColor(.white)
                }
            if account.isOnline {
                Circle()
                    .fill(Color.green)
                    .frame(width: 14, height: 14)
                    .overlay(Circle().stroke(cardBackground, lineWidth: 2))
                    .offset(x: 4, y: -4)
            }
        }
    }

    @ViewBuilder
    private var quotaRow: some View {
        if let quota = account.quota, let used = quota.usedPercent {
            VStack(alignment: .leading, spacing: 7) {
                HStack(spacing: 8) {
                    ProgressView(value: min(max(used, 0), 100), total: 100)
                        .progressViewStyle(.linear)
                        .tint(used >= 90 ? .red : used >= 70 ? .orange : .green)
                        .frame(maxWidth: 110)
                    Text("已用 \(formatPercent(used))")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    if let extra = extraText(quota) {
                        Text(extra)
                            .font(.footnote)
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    if let reset = resetText(quota.resetsAt) {
                        Text(reset)
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                }
            }
        } else {
            HStack {
                Text("暂无额度数据")
                    .font(.footnote)
                    .foregroundColor(.secondary)
                Spacer()
            }
        }
    }

    private func formatPercent(_ value: Double) -> String {
        value.truncatingRemainder(dividingBy: 1) == 0
            ? "\(Int(value))%"
            : String(format: "%.1f%%", value)
    }

    private func extraText(_ quota: AccountQuota) -> String? {
        guard let balance = quota.topupBalance else { return nil }
        let formatter = NumberFormatter()
        formatter.numberStyle = .decimal
        formatter.maximumFractionDigits = 0
        let balanceText = formatter.string(from: NSNumber(value: balance)) ?? "\(Int(balance))"
        if let total = quota.topupTotal,
           let totalText = formatter.string(from: NSNumber(value: total)) {
            return "· 额外 \(balanceText) / \(totalText)"
        }
        return "· 额外 \(balanceText)"
    }

    private func resetText(_ raw: String?) -> String? {
        guard let raw, !raw.isEmpty else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        guard let date = fractional.date(from: raw) ?? plain.date(from: raw) else {
            return nil
        }
        let parts = Calendar.current.dateComponents([.month, .day], from: date)
        guard let month = parts.month, let day = parts.day else { return nil }
        return "\(month)月\(day)日重置"
    }
}
