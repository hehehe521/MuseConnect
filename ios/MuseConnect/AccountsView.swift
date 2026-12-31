import SwiftUI

/// Account list. Each row can open the account's muse.ai web page
/// (cookie injected into an isolated data store) or its VM screen.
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
                    List(accounts) { account in
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(account.label)
                                Text(account.id)
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            if preparingAccountID == account.id {
                                ProgressView()
                            }
                            Button("网页") { openWeb(account) }
                                .buttonStyle(.bordered)
                                .disabled(preparingAccountID != nil)
                            Button("VM") { openVM(account) }
                                .buttonStyle(.bordered)
                                .disabled(preparingAccountID != nil)
                        }
                        .padding(.vertical, 4)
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
            accounts = try await client.fetchAccounts()
            errorMessage = nil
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
                presented = PresentedBrowser(title: account.label, controller: controller)
            } catch {
                errorMessage = (error as? APIError)?.errorDescription
                    ?? "打开网页失败：\(error.localizedDescription)"
            }
        }
    }

    /// Open the VM screen on the shared console data store so the console
    /// login state / localStorage token carries over. The account is also
    /// passed as a URL parameter for backends that read it; otherwise the
    /// user picks the account inside the page.
    private func openVM(_ account: Account) {
        guard let serverURL = settings.serverURL else {
            errorMessage = APIError.notConfigured.errorDescription
            return
        }
        var components = URLComponents(
            url: serverURL.appendingPathComponent("vm-screen"),
            resolvingAgainstBaseURL: false)
        components?.queryItems = [URLQueryItem(name: "account", value: account.id)]
        guard let url = components?.url else {
            errorMessage = "VM 页面地址无效，请检查服务器地址。"
            return
        }
        let controller = BrowserController(dataStore: WebDataStores.console)
        controller.load(url)
        presented = PresentedBrowser(title: "VM · \(account.label)", controller: controller)
    }
}
