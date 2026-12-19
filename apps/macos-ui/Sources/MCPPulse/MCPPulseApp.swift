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
        .defaultSize(
            width: DashboardWindowFrameHelper.defaultWindowSize.width,
            height: DashboardWindowFrameHelper.defaultWindowSize.height
        )
        .windowResizability(.contentMinSize)
        .commands {
            DashboardCommands(coordinator: coordinator)
        }
    }
}

private struct DashboardCommands: Commands {
    let coordinator: AppCoordinator
    @Environment(\.openWindow) private var openWindow

    private var l10n: L10n { coordinator.l10n }

    var body: some Commands {
        CommandGroup(replacing: .appSettings) {
            Button(l10n.menuShortcutSettings) {
                coordinator.openSettingsTab()
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "dashboard")
            }
            .keyboardShortcut(",", modifiers: .command)
        }

        CommandMenu(l10n.menuNavigateTitle) {
            Button(l10n.tabTitle(.mcp, simpleMode: coordinator.isSimpleMode)) {
                openTab(.mcp)
            }
            .keyboardShortcut("1", modifiers: .command)

            Button(l10n.tabTitle(.apps, simpleMode: coordinator.isSimpleMode)) {
                openTab(.apps)
            }
            .keyboardShortcut("2", modifiers: .command)

            Button(l10n.tabTitle(.profiles, simpleMode: coordinator.isSimpleMode)) {
                openTab(.profiles)
            }
            .keyboardShortcut("3", modifiers: .command)

            Button(l10n.tabTitle(.audit, simpleMode: false)) {
                openTab(.audit)
            }
            .keyboardShortcut("4", modifiers: .command)

            Button(l10n.tabTitle(.ports, simpleMode: coordinator.isSimpleMode)) {
                openTab(.ports)
            }
            .keyboardShortcut("5", modifiers: .command)

            Divider()

            Button(l10n.menuShortcutFocusSearch) {
                coordinator.requestFocusSearch()
            }
            .keyboardShortcut("f", modifiers: .command)
            .disabled(!coordinator.canFocusSearch)

            Button(l10n.menuShortcutRefresh) {
                coordinator.refreshCurrentTab()
            }
            .keyboardShortcut("r", modifiers: .command)
            .disabled(!coordinator.isConnected || coordinator.dashboardViewModel == nil)

            Button(l10n.menuShortcutSaveSettings) {
                coordinator.requestSaveSettingsDraft()
            }
            .keyboardShortcut("s", modifiers: .command)
            .disabled(
                coordinator.isSimpleMode
                    || !coordinator.isConnected
                    || coordinator.isBusyAction
                    || !coordinator.settingsEditor.isDirty
                    || coordinator.dashboardViewModel?.selectedTab != .profiles
            )
        }
    }

    private func openTab(_ tab: DashboardTab) {
        coordinator.selectOrOpenTab(tab)
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "dashboard")
    }
}

/// Isolated menu bar label observing ONLY stored `menuBarIconName` and `menuBarTitle`
/// so snapshot ticks that do not change the visible status text never trigger NSStatusItem redraws.
private struct MenuBarLabelView: View {
    let coordinator: AppCoordinator

    var body: some View {
        HStack(spacing: 4) {
            Image(systemName: coordinator.menuBarIconName)
            if !coordinator.menuBarTitle.isEmpty {
                Text(coordinator.menuBarTitle)
                    .monospacedDigit()
            }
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
