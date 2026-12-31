import SwiftUI

@main
struct MuseConnectApp: App {
    @StateObject private var settings = AppSettings()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(settings)
        }
    }
}

struct ContentView: View {
    @EnvironmentObject private var settings: AppSettings

    var body: some View {
        if settings.isConfigured, let serverURL = settings.serverURL {
            TabView {
                ConsoleView(serverURL: serverURL)
                    .tabItem { Label("控制台", systemImage: "rectangle.3.group") }

                AccountsView()
                    .tabItem { Label("账号", systemImage: "person.2") }

                SettingsView()
                    .tabItem { Label("设置", systemImage: "gearshape") }
            }
            // Recreate the tabs when the server changes so the console
            // web view and account list point at the new server.
            .id(settings.serverURLString)
        } else {
            SettingsView(isFirstSetup: true)
        }
    }
}

/// Console tab: the server root page in a persistent web view.
struct ConsoleView: View {
    @StateObject private var controller: BrowserController

    init(serverURL: URL) {
        let controller = BrowserController(dataStore: WebDataStores.console)
        _controller = StateObject(wrappedValue: controller)
        controller.load(serverURL)
    }

    var body: some View {
        BrowserScreen(title: "控制台", controller: controller)
    }
}
