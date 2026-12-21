#if SIDELOAD
import AppIntents
import Network
import UIKit

struct SyncNowInBackground: AppIntent {
    static let title: LocalizedStringResource = "Sync Now in Background"
    static let description = IntentDescription("Briefly check your paired ring and send saved measurements to your enabled home server over home Wi-Fi or configured Tailscale. Requires an unlocked iPhone.")
    static let openAppWhenRun = false
    static let isDiscoverable = true
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let result = await HomeSync.shared.runShortcut()
        return .result(value: result)
    }
}

struct RingShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: SyncNowInBackground(), phrases: ["Sync my ring in \(.applicationName)"],
                    shortTitle: "Sync Now in Background", systemImageName: "arrow.triangle.2.circlepath")
    }
}

enum ShortcutRingResult: String {
    case synced = "Ring synced."
    case recent = "Ring synced recently. Bluetooth skipped."
    case busy = "Ring busy or cooling down. Bluetooth skipped."
    case unavailable = "Could not refresh the ring. Check Bluetooth and sync once in the app."
    case partial = "Ring refresh interrupted. Open the app to resume."
    case changed = "Ring identity changed. Check your home server settings."

    func summary(uploadComplete: Bool) -> String {
        if self == .changed { return rawValue }
        return rawValue + (uploadComplete ? " Saved data is up to date on the server."
                           : " Upload incomplete. Check home Wi-Fi or Tailscale.")
    }
}

/// Exists only for the lifetime of one requested Shortcut. The normal UI gate stays unchanged.
@MainActor
final class ShortcutWindow {
    static let limit: TimeInterval = 24
    static let ringLimit: TimeInterval = 15
    private let start = ProcessInfo.processInfo.systemUptime
    private let allowTailnet: Bool
    private var networkReady: Bool?

    init(allowTailnet: Bool = false) {
        self.allowTailnet = allowTailnet
    }

    private var stopped = false
    private var operation: Task<String, Never>?
    var abortRing: (() -> Void)?

    static func permitsWork(unlocked: Bool, networkReady: Bool, foreground: Bool, elapsed: TimeInterval) -> Bool {
        unlocked && networkReady && !foreground && elapsed >= 0 && elapsed < limit
    }

    var available: Bool {
        !stopped && !Task.isCancelled && Self.permitsWork(
            unlocked: UIApplication.shared.isProtectedDataAvailable, networkReady: networkReady == true,
            foreground: UIApplication.shared.applicationState == .active,
            elapsed: ProcessInfo.processInfo.systemUptime - start)
    }

    func cancel() {
        stopped = true
        operation?.cancel()
        abortRing?()
    }

    func waitForCleanup() async {
        if let job = operation { _ = await job.value }
    }

    func run(_ body: @escaping @MainActor () async -> String) async -> String {
        let monitor = HomeNetwork.monitor(allowTailnet: allowTailnet)
        monitor.pathUpdateHandler = { [weak self] path in
            let ready = path.status == .satisfied
            Task { @MainActor in
                self?.networkReady = ready
                if !ready { self?.cancel() }
            }
        }
        monitor.start(queue: DispatchQueue(label: "home.shortcut.network"))
        defer { monitor.cancel() }
        for _ in 0..<15 where networkReady == nil && !Task.isCancelled {
            try? await Task.sleep(for: .milliseconds(100))
        }
        guard available else {
            return allowTailnet ? "Unlock the iPhone and connect Tailscale or home Wi-Fi."
                : "Keep the iPhone unlocked and connected to home Wi-Fi."
        }
        let job = Task { await body() }
        operation = job
        let watchdog = Task {
            while available && !job.isCancelled {
                do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
            }
            cancel()
        }
        defer { watchdog.cancel(); operation = nil }
        return await withTaskCancellationHandler {
            await job.value
        } onCancel: {
            job.cancel()
        }
    }
}
#endif
