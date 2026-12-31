import SwiftUI

/// First-launch setup and later editing of the server address + admin token.
/// Both values live in the Keychain; nothing is hard-coded in the app.
struct SettingsView: View {
    var isFirstSetup = false

    @EnvironmentObject private var settings: AppSettings
    @State private var serverText = ""
    @State private var tokenText = ""
    @State private var message: String?
    @State private var messageIsError = false
    @State private var showClearConfirmation = false

    var body: some View {
        NavigationStack {
            Form {
                if isFirstSetup {
                    Section {
                        Text("首次使用请填写 MuseConnect 服务器地址和管理员令牌。两者只保存在本机钥匙串中。")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    }
                }

                Section("服务器") {
                    TextField("https://example.com", text: $serverText)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("管理员令牌", text: $tokenText)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }

                Section {
                    Button(isFirstSetup ? "保存并开始" : "保存") {
                        save()
                    }
                    if !isFirstSetup {
                        Button("清除服务器与令牌", role: .destructive) {
                            showClearConfirmation = true
                        }
                    }
                }

                if let message {
                    Section {
                        Text(message)
                            .font(.footnote)
                            .foregroundColor(messageIsError ? .red : .green)
                    }
                }

                Section("说明") {
                    Text("控制台与 VM 页面共用同一网页数据：控制台前端把令牌存在 localStorage 里，首次打开时可能需要在控制台页面内再填一次令牌，之后 VM 页面会自动共享。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    Text("每个账号的 muse.ai 网页使用独立的网页数据，互不串号。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle(isFirstSetup ? "设置 MuseConnect" : "设置")
            .onAppear {
                serverText = settings.serverURLString
                tokenText = settings.adminToken
            }
            .confirmationDialog("确定要清除服务器地址和管理员令牌吗？",
                                isPresented: $showClearConfirmation,
                                titleVisibility: .visible) {
                Button("清除", role: .destructive) {
                    settings.clear()
                    serverText = ""
                    tokenText = ""
                    message = "已清除。"
                    messageIsError = false
                }
                Button("取消", role: .cancel) {}
            }
        }
    }

    private func save() {
        if let error = settings.save(server: serverText, token: tokenText) {
            message = error
            messageIsError = true
        } else {
            serverText = settings.serverURLString
            message = "已保存。"
            messageIsError = false
        }
    }
}
