import SwiftUI
import WebKit
import CryptoKit

/// Owns one WKWebView plus the navigation state SwiftUI needs.
final class BrowserController: NSObject, ObservableObject, WKNavigationDelegate {
    let webView: WKWebView

    @Published private(set) var canGoBack = false
    @Published private(set) var canGoForward = false
    @Published private(set) var isLoading = false
    @Published var errorMessage: String?

    private var observations: [NSKeyValueObservation] = []

    init(dataStore: WKWebsiteDataStore) {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = dataStore
        configuration.allowsInlineMediaPlayback = true
        webView = WKWebView(frame: .zero, configuration: configuration)
        super.init()
        webView.navigationDelegate = self
        webView.allowsBackForwardNavigationGestures = true

        observations = [
            webView.observe(\.canGoBack, options: [.initial, .new]) { [weak self] view, _ in
                DispatchQueue.main.async { self?.canGoBack = view.canGoBack }
            },
            webView.observe(\.canGoForward, options: [.initial, .new]) { [weak self] view, _ in
                DispatchQueue.main.async { self?.canGoForward = view.canGoForward }
            },
            webView.observe(\.isLoading, options: [.initial, .new]) { [weak self] view, _ in
                DispatchQueue.main.async { self?.isLoading = view.isLoading }
            }
        ]
    }

    func load(_ url: URL) {
        errorMessage = nil
        webView.load(URLRequest(url: url))
    }

    func goBack() { if webView.canGoBack { webView.goBack() } }
    func goForward() { if webView.canGoForward { webView.goForward() } }
    func reload() { webView.reload() }
    func stop() { webView.stopLoading() }

    // MARK: WKNavigationDelegate

    func webView(_ webView: WKWebView,
                 didFailProvisionalNavigation navigation: WKNavigation!,
                 withError error: Error) {
        report(error)
    }

    func webView(_ webView: WKWebView,
                 didFail navigation: WKNavigation!,
                 withError error: Error) {
        report(error)
    }

    private func report(_ error: Error) {
        let nsError = error as NSError
        // -999 is a cancelled load (e.g. a redirect superseded it); not a failure.
        guard nsError.code != NSURLErrorCancelled else { return }
        DispatchQueue.main.async { [weak self] in
            self?.errorMessage = "页面加载失败：\(error.localizedDescription)"
        }
    }
}

struct WebViewRepresentable: UIViewRepresentable {
    let controller: BrowserController

    func makeUIView(context: Context) -> WKWebView {
        controller.webView
    }

    func updateUIView(_ uiView: WKWebView, context: Context) {}
}

/// Full browser screen: web view + back / forward / reload toolbar.
/// Used for the console tab (no close button) and for the per-account
/// web / VM sheets (with a close button).
struct BrowserScreen: View {
    let title: String
    @ObservedObject var controller: BrowserController
    var showsCloseButton = false
    var onClose: (() -> Void)? = nil

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let message = controller.errorMessage {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                        Text(message)
                            .font(.footnote)
                        Spacer()
                        Button("重试") { controller.reload() }
                            .font(.footnote)
                    }
                    .padding(10)
                    .background(Color.red.opacity(0.12))
                }
                WebViewRepresentable(controller: controller)
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .bottomBar) {
                    Button { controller.goBack() } label: {
                        Image(systemName: "chevron.left")
                    }
                    .disabled(!controller.canGoBack)

                    Button { controller.goForward() } label: {
                        Image(systemName: "chevron.right")
                    }
                    .disabled(!controller.canGoForward)

                    if controller.isLoading {
                        Button { controller.stop() } label: {
                            Image(systemName: "xmark")
                        }
                    } else {
                        Button { controller.reload() } label: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }

                    Spacer()

                    if showsCloseButton {
                        Button("关闭") { onClose?() }
                    }
                }
            }
        }
    }
}

// MARK: - Data stores & cookies

enum WebDataStores {
    /// Shared persistent store for the console and the VM page, so the
    /// console's localStorage (where the front end keeps the admin token)
    /// and any login state are shared between them.
    static var console: WKWebsiteDataStore { .default() }

    /// One isolated store per account for muse.ai.
    /// iOS 17+ gets a persistent store keyed by a UUID derived from the
    /// account id; iOS 16 falls back to a non-persistent store.
    static func accountStore(accountID: String) -> WKWebsiteDataStore {
        if #available(iOS 17.0, *) {
            return WKWebsiteDataStore(forIdentifier: derivedUUID(for: accountID))
        }
        return .nonPersistent()
    }

    /// Deterministic UUID for an account id (uses the id itself when it
    /// already is a UUID), so the same account reuses the same store.
    static func derivedUUID(for accountID: String) -> UUID {
        if let uuid = UUID(uuidString: accountID) {
            return uuid
        }
        let digest = SHA256.hash(data: Data("museconnect-account-\(accountID)".utf8))
        var bytes = Array(digest.prefix(16))
        bytes[6] = (bytes[6] & 0x0F) | 0x40 // version 4
        bytes[8] = (bytes[8] & 0x3F) | 0x80 // variant
        return UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        ))
    }

    /// Parses a Cookie header string ("a=1; b=2") into HTTPCookies for
    /// .muse.ai. The header string carries no attributes, so domain, path,
    /// secure and httpOnly default to the values the session cookie needs.
    static func parseCookies(header: String) -> [HTTPCookie] {
        let attributeNames: Set<String> = [
            "path", "domain", "expires", "max-age", "secure",
            "httponly", "samesite", "comment", "version"
        ]
        var cookies: [HTTPCookie] = []
        for pair in header.split(separator: ";") {
            let trimmed = pair.trimmingCharacters(in: .whitespaces)
            guard let separator = trimmed.firstIndex(of: "=") else { continue }
            let name = String(trimmed[..<separator]).trimmingCharacters(in: .whitespaces)
            let value = String(trimmed[trimmed.index(after: separator)...])
                .trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty,
                  !attributeNames.contains(name.lowercased()) else { continue }

            var properties: [HTTPCookiePropertyKey: Any] = [
                .name: name,
                .value: value,
                .domain: ".muse.ai",
                .path: "/",
                .secure: "TRUE",
                // Give the cookie an expiry so it survives app restarts in
                // the persistent per-account store.
                .expires: Date(timeIntervalSinceNow: 60 * 60 * 24 * 30)
            ]
            // Best effort: there is no public HTTPCookiePropertyKey for
            // httpOnly; the underlying cookie store may honour this key.
            properties[HTTPCookiePropertyKey(rawValue: "HttpOnly")] = "TRUE"

            if let cookie = HTTPCookie(properties: properties) {
                cookies.append(cookie)
            }
        }
        return cookies
    }

    static func inject(cookies: [HTTPCookie], into store: WKWebsiteDataStore) async {
        for cookie in cookies {
            await withCheckedContinuation { continuation in
                store.httpCookieStore.setCookie(cookie) {
                    continuation.resume()
                }
            }
        }
    }
}
