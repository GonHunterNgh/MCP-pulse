import AppKit
import Foundation

public enum AppTerminator {
    /// Gracefully quits a macOS `.app` User Application using `NSRunningApplication.terminate()`.
    /// Strictly restricted to `.app` User Apps ONLY — never use on MCP CLI processes.
    @MainActor
    public static func gracefulQuit(bundleId: String, pid: pid_t) -> Bool {
        guard pid > 0, let runningApp = NSRunningApplication(processIdentifier: pid) else {
            return false
        }
        if !bundleId.isEmpty,
           let actualBundleId = runningApp.bundleIdentifier,
           actualBundleId != bundleId {
            return false
        }
        let isAppBundle = runningApp.bundleURL?.pathExtension.lowercased() == "app"
            || runningApp.activationPolicy == .regular
        guard isAppBundle else {
            return false
        }
        return runningApp.terminate()
    }
}
