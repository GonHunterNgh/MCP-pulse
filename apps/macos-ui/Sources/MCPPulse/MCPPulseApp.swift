import AppKit
import SwiftUI

@main
struct MCPPulseApp: App {
    @State private var coordinator: AppCoordinator

    init() {
        let instance = AppCoordinator()
        instance.start()
        _coordinator = State(initialValue: instance)
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(coordinator: coordinator)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: menuBarIconName)
                Text(coordinator.menuBarTitle)
                    .monospacedDigit()
            }
        }
        .menuBarExtraStyle(.window)

        Window("MCP Pulse", id: "dashboard") {
            DashboardView(coordinator: coordinator)
        }
        .defaultSize(width: 960, height: 640)
    }

    private var menuBarIconName: String {
        switch coordinator.pressure {
        case .normal:
            return "memorychip"
        case .warn:
            return "exclamationmark.triangle"
        case .critical:
            return "flame.fill"
        case .unknown:
            return coordinator.isConnected ? "memorychip" : "bolt.slash"
        }
    }
}
