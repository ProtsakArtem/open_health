#if SIDELOAD
import SwiftUI
import Security
import Network
import CryptoKit
import Darwin

/// Check every DNS answer before each upload, keeping TLS verification on the configured name.
enum HomeNetwork {
    /// A slow resolver must not hold the Shortcut past its deadline.
    static func resolve(_ url: URL, tailnet: Bool = false) async -> Bool {
        let answers = AsyncStream<Bool>(bufferingPolicy: .bufferingNewest(1)) { stream in
            _ = Task.detached(priority: .utility) {
                stream.yield(privateAddressesOnly(url, tailnet: tailnet))
                stream.finish()
            }
        }
        for await answer in answers { return answer }
        return false
    }

    static func isPrivate(_ bytes: [UInt8]) -> Bool {
        switch bytes.count {
        case 4:
            return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1]))
                || (bytes[0] == 192 && bytes[1] == 168)
        case 16: return (bytes[0] & 0xfe) == 0xfc
        default: return false
        }
    }

    // The shared IPv4 range alone does not identify a VPN. Only the explicitly
    // approved HTTPS .ts.net endpoint can use this address policy.
    static func isTailscale(_ bytes: [UInt8]) -> Bool {
        switch bytes.count {
        case 4: return bytes[0] == 100 && (64...127).contains(bytes[1])
        case 16: return bytes.starts(with: [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0])
        default: return false
        }
    }

    static func monitor(allowTailnet: Bool) -> NWPathMonitor {
        allowTailnet ? NWPathMonitor() : NWPathMonitor(requiredInterfaceType: .wifi)
    }

    static func privateAddressesOnly(_ url: URL, tailnet: Bool) -> Bool {
        guard let host = url.host(percentEncoded: false) else { return false }
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let name = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard getaddrinfo(name, nil, &hints, &result) == 0, let first = result else { return false }
        defer { freeaddrinfo(first) }
        while let answer = result?.pointee {
            guard let address = answer.ai_addr else { return false }
            let bytes: [UInt8]
            switch answer.ai_family {
            case AF_INET:
                var ip = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                bytes = withUnsafeBytes(of: &ip) { Array($0) }
            case AF_INET6:
                var ip = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
                bytes = withUnsafeBytes(of: &ip) { Array($0) }
            default: return false
            }
            guard (tailnet ? isTailscale(bytes) : isPrivate(bytes)) else { return false }
            result = answer.ai_next
        }
        return true
    }
}

struct HomeDestination: Codable, Sendable {
    let id: UUID
    let url: URL
    let token: String
    let serial: String // private filter only, never part of a request
    private(set) var tailnetURL: URL?

    // This is an alternate route to the same receiver. Keep the Keychain item,
    // delivery ID and any pending batch unchanged when enabling or removing it.
    mutating func setTailnet(_ address: String?) throws {
        guard let address else { tailnetURL = nil; return }
        let raw = address.trimmingCharacters(in: .whitespacesAndNewlines)
        let label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        let pattern = "^https://\(label)[.]\(label)[.]ts[.]net(?::443)?(?:/|/v1/oura)?$"
        guard raw.utf8.count <= 160, raw.utf8.allSatisfy({ $0 < 128 }),
              raw.range(of: pattern, options: [.regularExpression, .caseInsensitive]) != nil,
              let host = URLComponents(string: raw)?.host?.lowercased(),
              let endpoint = URL(string: "https://\(host)/v1/oura") else { throw HomeError.invalid }
        tailnetURL = endpoint
    }

    init(address: String, token: String, serial: String) throws {
        let raw = address.trimmingCharacters(in: .whitespacesAndNewlines)
        let secret = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var parts = URLComponents(string: raw),
              parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              ["", "/", "/v1/oura"].contains(parts.percentEncodedPath),
              (1...65535).contains(parts.port ?? 443), !raw.contains("\\"),
              secret.utf8.count == 43, secret.utf8.allSatisfy({
                  (65...90).contains($0) || (97...122).contains($0) ||
                  (48...57).contains($0) || $0 == 45 || $0 == 95
              }), !serial.isEmpty, serial != "unknown" else { throw HomeError.invalid }
        parts.path = "/v1/oura"
        guard let endpoint = parts.url else { throw HomeError.invalid }
        id = UUID()
        self.serial = serial
        self.token = secret
        url = endpoint
    }

    private static var item: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "open-health.home-sync.v1",
         kSecAttrAccount as String: "home-destination"]
    }

    func store() throws {
        let values: [String: Any] = [
            kSecValueData as String: try JSONEncoder().encode(self),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemUpdate(Self.item as CFDictionary, values as CFDictionary)
        if status == errSecItemNotFound {
            let attrs = Self.item.merging(values) { _, new in new }
            guard SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess else { throw HomeError.keychain }
        } else if status != errSecSuccess { throw HomeError.keychain }
    }

    static func load() throws -> Self {
        var query = item
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { throw HomeError.keychain }
        return try JSONDecoder().decode(Self.self, from: data)
    }

    static func remove() -> Bool {
        let result = SecItemDelete(item as CFDictionary)
        return result == errSecSuccess || result == errSecItemNotFound
    }
}

enum HomeRoute: Equatable, Sendable {
    case wifi(URL)
    case tailscale(URL)

    var url: URL {
        switch self { case .wifi(let url), .tailscale(let url): return url }
    }

    var allowsCellular: Bool {
        if case .tailscale = self { return true }
        return false
    }

    static func select(_ destination: HomeDestination,
                       resolve: (URL, Bool) async -> Bool = HomeNetwork.resolve) async -> HomeRoute? {
        if let alias = destination.tailnetURL, await resolve(alias, true) {
            return .tailscale(alias)
        }
        guard !Task.isCancelled, await resolve(destination.url, false) else { return nil }
        return .wifi(destination.url)
    }
}

private final class HomeTransport: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func post(_ data: Data, batch: HomeBatch, via route: HomeRoute, token: String) async throws {
        let config = URLSessionConfiguration.ephemeral
        config.allowsCellularAccess = route.allowsCellular
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 90
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: route.url)
        request.allowsCellularAccess = route.allowsCellular
        request.httpMethod = "POST"
        request.setValue("Bearer " + token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let (body, response) = try await session.upload(for: request, from: data)
        guard let http = response as? HTTPURLResponse, http.url == route.url else { throw HomeError.receipt }
        if [401, 403].contains(http.statusCode) { throw HomeError.unauthorized }
        guard batch.confirmed(body, status: http.statusCode) else { throw HomeError.receipt }
    }
}

private struct HomeDelivery: Codable {
    struct Pending: Codable {
        let id: UUID
        let through: HomeCursor
        let fingerprint: Data
    }
    let destinationID: UUID
    var cursor = HomeCursor()
    var pending: Pending? = nil

    static let key = "home.delivery.v1"

    func commit() throws {
        UserDefaults.standard.set(try JSONEncoder().encode(self), forKey: Self.key)
    }

    static func load() throws -> Self {
        guard let data = UserDefaults.standard.data(forKey: key) else { throw HomeError.invalid }
        return try JSONDecoder().decode(Self.self, from: data)
    }
}

/// A single sender for the foreground and the explicit Shortcut.
@MainActor
final class HomeSync: ObservableObject {
    static let shared = HomeSync()
    @Published private(set) var enabled = UserDefaults.standard.data(forKey: HomeDelivery.key) != nil
    @Published private(set) var status = ""
    @Published private(set) var lastShortcut = UserDefaults.standard.string(forKey: "home.last-shortcut")
    private var shortcut: ShortcutWindow?
    private var network: NWPathMonitor?
    @Published private(set) var tailnetURL: URL?
    private var reachable = false
    private var worker: Task<Void, Never>?
    private var repeatRequested = false
    private var sessionID = UUID()

    private init() {
        if enabled { tailnetURL = (try? HomeDestination.load())?.tailnetURL }
    }

    func configureTailnet(_ address: String?) {
        guard enabled else { return }
        do {
            var target = try HomeDestination.load()
            let progress = try HomeDelivery.load()
            guard target.id == progress.destinationID else { throw HomeError.keychain }
            try target.setTailnet(address)
            try target.store()
            shortcut?.cancel()
            suspend()
            tailnetURL = target.tailnetURL
            kick()
        } catch HomeError.invalid {
            status = "Enter the full HTTPS address of your Tailscale server."
        } catch {
            status = "Could not update the server in Keychain. Unlock the iPhone and retry."
        }
    }

    func enable(address: String, token: String) {
        guard !enabled else { return }
        guard let serial = UserDefaults.standard.string(forKey: "ring.serial") else {
            status = "Sync your ring before enabling uploads."
            return
        }
        do {
            let destination = try HomeDestination(address: address, token: token, serial: serial)
            try destination.store()
            try HomeDelivery(destinationID: destination.id).commit()
            enabled = true
            kick()
        } catch HomeError.invalid {
            status = "Check the HTTPS server address and 43-character upload token."
        } catch {
            status = "Could not save the destination to Keychain."
        }
    }

    func disable() {
        shortcut?.cancel()
        suspend()
        enabled = false
        tailnetURL = nil
        UserDefaults.standard.removeObject(forKey: HomeDelivery.key)
        lastShortcut = nil
        UserDefaults.standard.removeObject(forKey: "home.last-shortcut")
        status = HomeDestination.remove() ? "Uploads disabled." : "Uploads disabled. Could not clear Keychain."
    }

    private func cancelWorker() {
        sessionID = UUID()
        worker?.cancel()
        worker = nil
        repeatRequested = false
    }

    func suspend() {
        network?.cancel()
        network = nil
        reachable = false
        cancelWorker()
    }

    func kick() {
        guard enabled, WorkCoordinator.shared.available,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else { return }
        if let shortcut { shortcut.cancel(); return }
        if network == nil {
            guard let destination = try? HomeDestination.load() else {
                status = "Unlock the iPhone and check the home server settings."
                return
            }
            tailnetURL = destination.tailnetURL
            let waiting = tailnetURL == nil ? "Waiting for Wi-Fi…" : "Waiting for a network…"
            status = waiting
            let monitor = HomeNetwork.monitor(allowTailnet: tailnetURL != nil)
            network = monitor
            monitor.pathUpdateHandler = { [weak self, weak monitor] path in
                let ready = path.status == .satisfied
                Task { @MainActor in
                    guard let self, let monitor, self.network === monitor, self.enabled else { return }
                    self.reachable = ready
                    if ready { self.kick() }
                    else {
                        self.cancelWorker()
                        self.status = waiting
                    }
                }
            }
            monitor.start(queue: DispatchQueue(label: "home.network"))
        }
        guard reachable else { return }
        guard worker == nil else { repeatRequested = true; return }
        let current = sessionID
        worker = Task { [weak self] in
            guard let self else { return }
            repeat {
                self.repeatRequested = false
                await self.send()
            } while self.sessionID == current && self.repeatRequested
            if self.sessionID == current { self.worker = nil }
        }
    }

    func runShortcut() async -> String {
        guard enabled else { return "First enable Home server in your profile." }
        guard shortcut == nil, worker == nil, !WorkCoordinator.shared.available else {
            return "App or upload already active. Retry later."
        }
        guard UIApplication.shared.isProtectedDataAvailable, let target = try? HomeDestination.load(),
              let progress = try? HomeDelivery.load(), target.id == progress.destinationID else {
            return "Unlock the iPhone and check the home server settings."
        }
        guard target.serial == UserDefaults.standard.string(forKey: "ring.serial") else {
            return ShortcutRingResult.changed.rawValue
        }
        let window = ShortcutWindow(allowTailnet: target.tailnetURL != nil)
        shortcut = window
        let summary = await window.run { [self] in
            let ring = await RingSync.shared.syncForShortcut(window, serial: target.serial)
            guard ring != .changed, window.available else { return ring.summary(uploadComplete: false) }
            let complete = await send(shortcut: window)
            return ring.summary(uploadComplete: complete)
        }
        shortcut = nil
        if enabled {
            lastShortcut = Date().formatted(date: .abbreviated, time: .shortened) + " · " + summary
            UserDefaults.standard.set(lastShortcut, forKey: "home.last-shortcut")
            if WorkCoordinator.shared.available { kick() }
        }
        return summary
    }

    func yieldToForeground() async {
        guard WorkCoordinator.shared.available, let shortcut else { return }
        shortcut.cancel()
        await shortcut.waitForCleanup()
    }

    @discardableResult
    private func send(shortcut: ShortcutWindow? = nil) async -> Bool {
        var available: Bool { shortcut?.available ?? WorkCoordinator.shared.available }
        guard !Task.isCancelled, enabled, available else { return false }
        do {
            let target = try HomeDestination.load()
            var checkpoint = try HomeDelivery.load()
            guard checkpoint.destinationID == target.id else { throw HomeError.invalid }
            let path = DB.url.path
            guard FileManager.default.fileExists(atPath: path) else { return false }
            status = "Sending saved events…"
            var lastRoute: HomeRoute?
            while !Task.isCancelled, available {
                guard target.serial == UserDefaults.standard.string(forKey: "ring.serial") else {
                    status = "The ring changed. Disable uploads and configure a separate source."
                    return false
                }
                let start = checkpoint.cursor
                let pending = checkpoint.pending
                let id = pending?.id ?? UUID()
                let page = Task.detached(priority: .utility) {
                    try HomeReader.page(path: path, serial: target.serial, after: start,
                                        batchID: id, through: pending?.through)
                }
                let result = try await withTaskCancellationHandler {
                    try await page.value
                } onCancel: { page.cancel() }
                try Task.checkCancellation()
                guard available, enabled else { return false }
                guard let (batch, end) = result else {
                    guard pending == nil else { throw HomeError.invalid }
                    let via = lastRoute.map { $0.allowsCellular ? " via Tailscale" : " via Wi-Fi" } ?? ""
                    status = "Up to date" + via + " · " + Date().formatted(date: .abbreviated, time: .shortened)
                    return true
                }
                let data = try batch.encoded()
                let hash = Data(SHA256.hash(data: data))
                if let pending {
                    // Never reuse a request ID for changed data after a restore or re-decode.
                    guard pending.through == end && pending.fingerprint == hash else { throw HomeError.invalid }
                } else {
                    checkpoint.pending = .init(id: id, through: end, fingerprint: hash)
                    try checkpoint.commit()
                }
                let route = await HomeRoute.select(target)
                try Task.checkCancellation()
                guard let route, available, enabled, (shortcut != nil || reachable),
                      target.serial == UserDefaults.standard.string(forKey: "ring.serial") else {
                    status = target.tailnetURL == nil ? "Connect to home Wi-Fi and retry."
                        : "Connect Tailscale or join home Wi-Fi and retry."
                    return false
                }
                try await HomeTransport().post(data, batch: batch, via: route, token: target.token)
                try Task.checkCancellation()
                lastRoute = route
                checkpoint.cursor = end
                checkpoint.pending = nil
                try checkpoint.commit()
            }
        } catch {
            guard !Task.isCancelled else { return false }
            switch error {
            case HomeError.unauthorized: status = "Upload access denied. Check the server token."
            case HomeError.invalid: status = "Saved source changed. Disable uploads and reconnect."
            case HomeError.receipt: status = "Server did not confirm the batch. Progress saved."
            default: status = tailnetURL == nil ? "Upload paused. Retry on home Wi-Fi."
                : "Upload paused. Check Tailscale or your home Wi-Fi and retry."
            }
        }
        return false
    }
}

@MainActor
struct HomeSyncSettings: View {
    @ObservedObject private var sync = HomeSync.shared
    @State private var address = ""
    @State private var token = ""
    @State private var confirm = false
    @State private var tailnetAddress = ""
    @State private var confirmTailnet = false

    var body: some View {
        Form {
            Section {
                if sync.enabled {
                    Button("Send pending records") { sync.kick() }
                    Button("Disable and forget destination", role: .destructive) { sync.disable() }
                } else {
                    TextField("HTTPS server address", text: $address)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                    SecureField("Ring upload token", text: $token)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.asciiCapable)
                    Button("Review and enable uploads") { confirm = true }
                        .disabled(token.isEmpty || address.isEmpty)
                }
                if !sync.status.isEmpty { Text(sync.status).font(.footnote) }
            } footer: {
                Text("Uploads saved ring measurements, selected raw packets, battery and timing data to your server. No pairing key or profile. Uploads use home Wi-Fi by default. Disabling does not erase server data.")
            }
            if sync.enabled {
                Section {
                    if let endpoint = sync.tailnetURL {
                        Label(endpoint.host ?? endpoint.absoluteString, systemImage: "checkmark.shield")
                        Button("Remove Tailscale address") {
                            sync.configureTailnet(nil)
                            tailnetAddress = ""
                        }
                    } else {
                        TextField("https://device.network.ts.net", text: $tailnetAddress)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                        Button("Add Tailscale address") { confirmTailnet = true }
                            .disabled(tailnetAddress.isEmpty)
                            .confirmationDialog("Use \(tailnetAddress) for this same server?",
                                                isPresented: $confirmTailnet, titleVisibility: .visible) {
                                Button("Enable Tailscale") { sync.configureTailnet(tailnetAddress) }
                                Button("Cancel", role: .cancel) {}
                            } message: {
                                Text("Only approve your own server. It will receive your existing upload token and ring data over Wi-Fi or cellular.")
                            }
                    }
                } header: {
                    Text("Tailscale")
                } footer: {
                    Text("Connect Tailscale to sync away from home, including on mobile data. Your home Wi-Fi address and upload progress stay saved.")
                }
                Section("Shortcuts") {
                    Text("Run “Sync Now in Background” with your iPhone unlocked on home Wi-Fi or with Tailscale configured and connected. It briefly checks your ring and retries saved uploads. Open this app to finish long transfers.")
                    if let last = sync.lastShortcut { Text(last).font(.footnote) }
                }
            }
        }
        .navigationTitle("Home server")
        .confirmationDialog("Send your saved ring history to \(address)?", isPresented: $confirm,
                            titleVisibility: .visible) {
            Button("Enable automatic uploads") {
                sync.enable(address: address, token: token)
                token = ""
            }
            Button("Cancel", role: .cancel) {}
        }
        .onDisappear { token = "" }
    }
}
#endif
