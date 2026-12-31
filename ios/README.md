# MuseConnect iOS 壳 App

SwiftUI 壳 App（iOS 16+，Bundle ID `com.hehehe521.museconnect`），无第三方依赖。

## 功能

- 首次启动填写服务器地址（`https://...`）与管理员令牌，存入 Keychain；设置页可修改/清除。App 内不硬编码任何服务器地址或令牌。
- 「控制台」标签：WKWebView 打开服务器根路径（持久化 data store）。
- 「账号」标签：`GET /api/app/accounts` 拉账号列表（`Authorization: Bearer <令牌>`）。
  - 「网页」：`GET /api/app/accounts/{id}/cookie` 取 Cookie，解析后注入该账号独立的 `WKWebsiteDataStore`（iOS 17+ 按账号派生 UUID 持久化，iOS 16 回退 nonPersistent），打开 `https://muse.ai`，带返回/前进/刷新/关闭工具栏。
  - 「VM」：打开 `{server}/vm-screen?account={id}`，复用控制台 data store，共享控制台 localStorage 里的令牌与登录态；首次可能需先在控制台页面内填一次令牌。
- 网络失败 / 401 等错误以中文提示。

## 构建无签名 IPA

GitHub Actions workflow `.github/workflows/ios-ipa.yml`：push 到
`feature/vm-and-ios-shell` 且 `ios/**` 变更时自动构建，也可在 GitHub
Actions 页手动 Run workflow（若仓库 Actions 未启用，需先在该页启用）。
产物 artifact 为 `MuseConnect-unsigned.ipa`，用 AltStore / SideStore
侧载时以自己的 Apple ID 重签名。

本地（macOS）构建：

```sh
brew install xcodegen
cd ios && xcodegen generate
open MuseConnect.xcodeproj
```

生成的 `MuseConnect.xcodeproj` 不入库，工程以 `project.yml` 为准。
