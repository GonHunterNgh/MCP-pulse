import AppKit
import SwiftUI

/// Observes the hosting `NSWindow` visibility, occlusion, miniaturization, and close lifecycle
/// so both `MenuBarExtra(.window)` popovers and SwiftUI `Window` scenes can accurately pause
/// live telemetry and tear down off-screen views when hidden or closed.
@MainActor
struct WindowVisibilityObserver: NSViewRepresentable {
    let onVisibilityChange: @MainActor (Bool) -> Void
    let onWindowClose: @MainActor () -> Void

    func makeNSView(context: Context) -> ObserverView {
        let view = ObserverView()
        view.onVisibilityChange = onVisibilityChange
        view.onWindowClose = onWindowClose
        return view
    }

    func updateNSView(_ nsView: ObserverView, context: Context) {
        nsView.onVisibilityChange = onVisibilityChange
        nsView.onWindowClose = onWindowClose
    }

    final class ObserverView: NSView {
        private final class ObserverStore: @unchecked Sendable {
            var visibilityKVO: NSKeyValueObservation?
            var notificationObservers: [NSObjectProtocol] = []

            func clear() {
                visibilityKVO?.invalidate()
                visibilityKVO = nil
                for obs in notificationObservers {
                    NotificationCenter.default.removeObserver(obs)
                }
                notificationObservers.removeAll()
            }

            deinit {
                clear()
            }
        }

        var onVisibilityChange: (@MainActor (Bool) -> Void)?
        var onWindowClose: (@MainActor () -> Void)?

        private weak var observedWindow: NSWindow?
        private let store = ObserverStore()
        private var lastReportedVisibility: Bool?
        private var isClosing = false

        override func viewWillMove(toWindow newWindow: NSWindow?) {
            if newWindow == nil {
                detach()
            }
            super.viewWillMove(toWindow: newWindow)
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            attach(to: window)
        }

        private func detach() {
            store.clear()
            observedWindow = nil
        }

        private func attach(to newWindow: NSWindow?) {
            if observedWindow === newWindow {
                evaluateVisibility()
                return
            }
            detach()
            observedWindow = newWindow
            isClosing = false
            guard let newWindow else {
                reportVisibility(false)
                return
            }

            store.visibilityKVO = newWindow.observe(\.isVisible, options: [.old, .new]) { [weak self] _, change in
                let becameVisible = (change.oldValue == false && change.newValue == true)
                Self.runOnMainActorSyncIfPossible { [weak self] in
                    guard let self else { return }
                    if becameVisible {
                        self.isClosing = false
                    }
                    self.evaluateVisibility()
                }
            }

            let nc = NotificationCenter.default
            let visibilityNotifications: [Notification.Name] = [
                NSWindow.didChangeOcclusionStateNotification,
                NSWindow.didMiniaturizeNotification,
                NSWindow.didDeminiaturizeNotification,
                NSWindow.didBecomeKeyNotification,
                NSWindow.didResignKeyNotification,
            ]
            for name in visibilityNotifications {
                let token = nc.addObserver(forName: name, object: newWindow, queue: .main) { [weak self] note in
                    let isBecomeKey = (note.name == NSWindow.didBecomeKeyNotification)
                    Self.runOnMainActorSyncIfPossible { [weak self] in
                        guard let self else { return }
                        if isBecomeKey {
                            self.isClosing = false
                        }
                        self.evaluateVisibility()
                    }
                }
                store.notificationObservers.append(token)
            }

            let closeToken = nc.addObserver(forName: NSWindow.willCloseNotification, object: newWindow, queue: .main) { [weak self] _ in
                Self.runOnMainActorSyncIfPossible { [weak self] in
                    guard let self else { return }
                    self.isClosing = true
                    self.reportVisibility(false)
                    self.onWindowClose?()
                }
            }
            store.notificationObservers.append(closeToken)

            evaluateVisibility()
        }

        private nonisolated static func runOnMainActorSyncIfPossible(
            _ body: @escaping @MainActor @Sendable () -> Void
        ) {
            if Thread.isMainThread {
                MainActor.assumeIsolated(body)
            } else {
                Task { @MainActor in
                    body()
                }
            }
        }

        private func evaluateVisibility() {
            guard let window = observedWindow else {
                reportVisibility(false)
                return
            }
            let visible = !isClosing
                && window.isVisible
                && !window.isMiniaturized
                && (window.occlusionState.contains(.visible) || window.isKeyWindow)
            reportVisibility(visible)
        }

        private func reportVisibility(_ visible: Bool) {
            guard lastReportedVisibility != visible else { return }
            lastReportedVisibility = visible
            onVisibilityChange?(visible)
        }
    }
}
