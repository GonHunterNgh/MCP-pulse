import AppKit
import SwiftUI

/// Pure frame clamping helper ensuring the Dashboard `NSWindow` never exceeds the active
/// display's `visibleFrame` (e.g. when a previously persisted `NSWindow Frame dashboard` or
/// multi-line banner grew taller than a 13"/14" MacBook screen, cutting off bottom scroll items).
public enum DashboardWindowFrameHelper: Sendable {
    public static let minWindowSize = CGSize(width: 820, height: 500)
    public static let defaultWindowSize = CGSize(width: 980, height: 680)

    public static func needsClamp(
        windowFrame: CGRect,
        visibleFrame: CGRect,
        minSize: CGSize = minWindowSize
    ) -> Bool {
        guard visibleFrame.width > 0, visibleFrame.height > 0 else { return false }
        let effectiveMinW = min(minSize.width, visibleFrame.width)
        let effectiveMinH = min(minSize.height, visibleFrame.height)
        return windowFrame.width > visibleFrame.width
            || windowFrame.height > visibleFrame.height
            || windowFrame.width < effectiveMinW
            || windowFrame.height < effectiveMinH
            || windowFrame.minX < visibleFrame.minX
            || windowFrame.maxX > visibleFrame.maxX
            || windowFrame.minY < visibleFrame.minY
            || windowFrame.maxY > visibleFrame.maxY
    }

    public static func clampedFrame(
        windowFrame: CGRect,
        visibleFrame: CGRect,
        minSize: CGSize = minWindowSize
    ) -> CGRect {
        guard visibleFrame.width > 0, visibleFrame.height > 0 else { return windowFrame }
        let effectiveMinW = min(minSize.width, visibleFrame.width)
        let effectiveMinH = min(minSize.height, visibleFrame.height)

        let wasOversizedH = windowFrame.height > visibleFrame.height
        let maxAllowedH = wasOversizedH
            ? max(effectiveMinH, visibleFrame.height - 24)
            : visibleFrame.height
        let width = min(max(windowFrame.width, effectiveMinW), visibleFrame.width)
        let height = min(max(windowFrame.height, effectiveMinH), maxAllowedH)

        let x = min(max(windowFrame.origin.x, visibleFrame.minX), visibleFrame.maxX - width)
        let y: CGFloat
        if wasOversizedH {
            y = visibleFrame.minY + (visibleFrame.height - height) / 2.0
        } else {
            y = min(max(windowFrame.origin.y, visibleFrame.minY), visibleFrame.maxY - height)
        }

        return CGRect(
            x: x.rounded(),
            y: y.rounded(),
            width: width.rounded(),
            height: height.rounded()
        )
    }
}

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
                        if let win = self.observedWindow {
                            self.clampTitledWindowIfNeeded(win)
                        }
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
                NSWindow.didChangeScreenNotification,
            ]
            for name in visibilityNotifications {
                let token = nc.addObserver(forName: name, object: newWindow, queue: .main) { [weak self] note in
                    let isBecomeKey = (note.name == NSWindow.didBecomeKeyNotification)
                    let shouldClamp = isBecomeKey || (note.name == NSWindow.didChangeScreenNotification)
                    Self.runOnMainActorSyncIfPossible { [weak self] in
                        guard let self else { return }
                        if isBecomeKey {
                            self.isClosing = false
                        }
                        if shouldClamp, let win = self.observedWindow {
                            self.clampTitledWindowIfNeeded(win)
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

            clampTitledWindowIfNeeded(newWindow)
            DispatchQueue.main.async { [weak self, weak newWindow] in
                guard let self, let newWindow else { return }
                self.clampTitledWindowIfNeeded(newWindow)
            }

            evaluateVisibility()
        }

        private func clampTitledWindowIfNeeded(_ window: NSWindow) {
            guard window.styleMask.contains(.titled) else { return }
            let targetMin = DashboardWindowFrameHelper.minWindowSize
            if window.contentMinSize.height > targetMin.height || window.contentMinSize.width > targetMin.width {
                window.contentMinSize = NSSize(
                    width: min(window.contentMinSize.width, targetMin.width),
                    height: min(window.contentMinSize.height, targetMin.height)
                )
            }
            guard let visible = (window.screen ?? NSScreen.main)?.visibleFrame else { return }
            if DashboardWindowFrameHelper.needsClamp(windowFrame: window.frame, visibleFrame: visible) {
                let clamped = DashboardWindowFrameHelper.clampedFrame(
                    windowFrame: window.frame,
                    visibleFrame: visible
                )
                window.setFrame(clamped, display: true)
            }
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
