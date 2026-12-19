import AppKit
import SwiftUI

/// Pure frame clamping helper ensuring the Dashboard `NSWindow` never exceeds the active
/// display's `visibleFrame` (e.g. when a previously persisted `NSWindow Frame dashboard` or
/// multi-line banner grew taller than a 13"/14" MacBook screen, cutting off bottom scroll items).
public enum DashboardWindowFrameHelper: Sendable {
    public static let minWindowSize = CGSize(width: 820, height: 500)
    public static let defaultWindowSize = CGSize(width: 980, height: 680)
    public static let defaultDecorationHeight: CGFloat = 28

    /// Caps SwiftUI content minimum width/height to the active display's available content area
    /// (accounting for window titlebar decoration) while preserving `820×500` where space permits.
    public static func effectiveContentMinSize(
        visibleFrame: CGRect?,
        decorationHeight: CGFloat = defaultDecorationHeight,
        minSize: CGSize = minWindowSize
    ) -> CGSize {
        guard let visibleFrame, visibleFrame.width > 0, visibleFrame.height > 0 else {
            return minSize
        }
        let availH = max(1, visibleFrame.height - max(0, decorationHeight))
        return CGSize(
            width: min(minSize.width, visibleFrame.width),
            height: min(minSize.height, availH)
        )
    }

    /// Returns `true` when `rect` (inset by `tolerance` for Retina backing-scale seam rounding)
    /// lies completely within the union of `screens`, allowing valid cross-display window placement.
    public static func isFullyCovered(
        _ rect: CGRect,
        by screens: [CGRect],
        tolerance: CGFloat = 1.0
    ) -> Bool {
        let validScreens = screens.filter { $0.width > 0 && $0.height > 0 }
        guard !validScreens.isEmpty else { return false }
        let dx = min(max(0, tolerance), rect.width / 4.0)
        let dy = min(max(0, tolerance), rect.height / 4.0)
        let target = rect.insetBy(dx: dx, dy: dy)
        guard !target.isNull, target.width > 0, target.height > 0 else { return true }

        var remaining: [CGRect] = [target]
        for screen in validScreens {
            var next: [CGRect] = []
            for piece in remaining {
                let inter = piece.intersection(screen)
                if inter.isNull || inter.width <= 0 || inter.height <= 0 {
                    next.append(piece)
                    continue
                }
                if inter.minX > piece.minX {
                    next.append(CGRect(x: piece.minX, y: piece.minY, width: inter.minX - piece.minX, height: piece.height))
                }
                if inter.maxX < piece.maxX {
                    next.append(CGRect(x: inter.maxX, y: piece.minY, width: piece.maxX - inter.maxX, height: piece.height))
                }
                if inter.minY > piece.minY {
                    next.append(CGRect(x: inter.minX, y: piece.minY, width: inter.width, height: inter.minY - piece.minY))
                }
                if inter.maxY < piece.maxY {
                    next.append(CGRect(x: inter.minX, y: inter.maxY, width: inter.width, height: piece.maxY - inter.maxY))
                }
            }
            remaining = next
            if remaining.isEmpty { return true }
        }
        return remaining.isEmpty
    }

    public static func needsClamp(
        windowFrame: CGRect,
        visibleFrame: CGRect,
        allVisibleFrames: [CGRect] = [],
        minSize: CGSize = minWindowSize
    ) -> Bool {
        guard visibleFrame.width > 0, visibleFrame.height > 0 else { return false }
        let effectiveMinW = min(minSize.width, visibleFrame.width)
        let effectiveMinH = min(minSize.height, visibleFrame.height)
        if windowFrame.width > visibleFrame.width
            || windowFrame.height > visibleFrame.height
            || windowFrame.width < effectiveMinW
            || windowFrame.height < effectiveMinH
        {
            return true
        }
        let screens = allVisibleFrames.isEmpty ? [visibleFrame] : allVisibleFrames
        return !isFullyCovered(windowFrame, by: screens)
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
    var onContentMinSizeCapChange: (@MainActor (CGSize) -> Void)? = nil

    func makeNSView(context: Context) -> ObserverView {
        let view = ObserverView()
        view.onVisibilityChange = onVisibilityChange
        view.onWindowClose = onWindowClose
        view.onContentMinSizeCapChange = onContentMinSizeCapChange
        return view
    }

    func updateNSView(_ nsView: ObserverView, context: Context) {
        nsView.onVisibilityChange = onVisibilityChange
        nsView.onWindowClose = onWindowClose
        nsView.onContentMinSizeCapChange = onContentMinSizeCapChange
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
        var onContentMinSizeCapChange: (@MainActor (CGSize) -> Void)?
        private var lastReportedContentMinCap: CGSize?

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
                    let isScreenChange = (note.name == NSWindow.didChangeScreenNotification)
                    let shouldClamp = isBecomeKey || isScreenChange
                    Self.runOnMainActorSyncIfPossible { [weak self] in
                        guard let self else { return }
                        if isBecomeKey {
                            self.isClosing = false
                        }
                        if shouldClamp, let win = self.observedWindow {
                            let isInteractiveScreenMove = isScreenChange
                                && (NSEvent.pressedMouseButtons != 0 || win.inLiveResize)
                            self.clampTitledWindowIfNeeded(win, sizeOnly: isInteractiveScreenMove)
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

        private func clampTitledWindowIfNeeded(_ window: NSWindow, sizeOnly: Bool = false) {
            guard window.styleMask.contains(.titled),
                  !window.styleMask.contains(.fullScreen)
            else { return }
            let visible = (window.screen ?? NSScreen.main)?.visibleFrame
            let rawDecoration = window.frame.height - window.contentLayoutRect.height
            let decorationH = rawDecoration > 0
                ? rawDecoration
                : DashboardWindowFrameHelper.defaultDecorationHeight
            let targetMin = DashboardWindowFrameHelper.effectiveContentMinSize(
                visibleFrame: visible,
                decorationHeight: decorationH
            )
            if lastReportedContentMinCap != targetMin {
                lastReportedContentMinCap = targetMin
                onContentMinSizeCapChange?(targetMin)
            }
            if window.contentMinSize.height > targetMin.height || window.contentMinSize.width > targetMin.width {
                window.contentMinSize = NSSize(
                    width: min(window.contentMinSize.width, targetMin.width),
                    height: min(window.contentMinSize.height, targetMin.height)
                )
            }
            guard let visible else { return }
            let allVisible = NSScreen.screens.map(\.visibleFrame)
            let requiresSizeClamp = window.frame.width > visible.width || window.frame.height > visible.height
            if sizeOnly && !requiresSizeClamp {
                return
            }
            if DashboardWindowFrameHelper.needsClamp(
                windowFrame: window.frame,
                visibleFrame: visible,
                allVisibleFrames: allVisible
            ) {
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
