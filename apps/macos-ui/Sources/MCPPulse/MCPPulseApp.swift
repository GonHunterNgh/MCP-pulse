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
            MenuBarPopoverHost(coordinator: coordinator)
        } label: {
            MenuBarLabelView(coordinator: coordinator)
        }
        .menuBarExtraStyle(.window)

        Window("MCP Pulse", id: "dashboard") {
            DashboardView(coordinator: coordinator)
        }
        .defaultSize(width: 960, height: 640)
    }
}

/// Isolated menu bar label observing ONLY stored `menuBarIconName` and `menuBarTitle`
/// so snapshot ticks that do not change the visible status text never trigger NSStatusItem redraws.
private struct MenuBarLabelView: View {
    let coordinator: AppCoordinator

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: coordinator.menuBarIconName)
            Text(coordinator.menuBarTitle)
                .monospacedDigit()
        }
    }
}

/// Tracks actual `MenuBarExtra(.window)` popover visibility via AppKit window lifecycle and
/// keeps the heavy `MenuBarPopoverView` unmounted whenever the popover is hidden.
private struct MenuBarPopoverHost: View {
    @Bindable var coordinator: AppCoordinator

    var body: some View {
        Group {
            if coordinator.isPopoverVisible {
                MenuBarPopoverView(coordinator: coordinator)
            } else {
                Color.clear
                    .frame(width: 390, height: 1)
            }
        }
        .onAppear {
            coordinator.setPopoverVisible(true)
        }
        .onDisappear {
            coordinator.setPopoverVisible(false)
        }
        .background(
            WindowVisibilityObserver(
                onVisibilityChange: { visible in
                    coordinator.setPopoverVisible(visible)
                },
                onWindowClose: {
                    coordinator.setPopoverVisible(false)
                }
            )
        )
    }
}
