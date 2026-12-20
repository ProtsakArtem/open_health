#if SIDELOAD
import SwiftUI
import Security
import Network
import CryptoKit
import Darwin

/// Check every DNS answer before each upload, keeping TLS verification on the configured name.
enum HomeNetwork {
    static func isPrivate(_ bytes: [UInt8]) -> Bool {
        switch bytes.count {
        case 4:
            return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1]))
                || (bytes[0] == 192 && bytes[1] == 168)
        case 16: return (bytes[0] & 0xfe) == 0xfc
        default: return false
        }
    }

    static func privateAddressesOnly(_ url: URL) -> Bool {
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
            guard isPrivate(bytes) else { return false }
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

private final class HomeTransport: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func post(_ data: Data, batch: HomeBatch, to destination: HomeDestination) async throws {
        let config = URLSessionConfiguration.ephemeral
        config.allowsCellularAccess = false
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 90
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var request = URLRequest(url: destination.url)
        request.httpMethod = "POST"
        request.setValue("Bearer " + destination.token, forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        let (body, response) = try await session.upload(for: request, from: data)
        guard let http = response as? HTTPURLResponse, http.url == destination.url else { throw HomeError.receipt }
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

/// One foreground uploader. No network operation is awaited by RingSync.
@MainActor
final class HomeSync: ObservableObject {
    static let shared = HomeSync()
    @Published private(set) var enabled = UserDefaults.standard.data(forKey: HomeDelivery.key) != nil
    @Published private(set) var status = ""
    private var wifi: NWPathMonitor?
    private var reachable = false
    private var worker: Task<Void, Never>?
    private var repeatRequested = false
    private var sessionID = UUID()

    private init() {}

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
        suspend()
        enabled = false
        UserDefaults.standard.removeObject(forKey: HomeDelivery.key)
        status = HomeDestination.remove() ? "Uploads disabled." : "Uploads disabled. Could not clear Keychain."
    }

    private func cancelWorker() {
        sessionID = UUID()
        worker?.cancel()
        worker = nil
        repeatRequested = false
    }

    func suspend() {
        wifi?.cancel()
        wifi = nil
        reachable = false
        cancelWorker()
    }

    func kick() {
        guard enabled, WorkCoordinator.shared.available,
              ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] == nil else { return }
        if wifi == nil {
            status = "Waiting for Wi-Fi…"
            let monitor = NWPathMonitor(requiredInterfaceType: .wifi)
            wifi = monitor
            monitor.pathUpdateHandler = { [weak self, weak monitor] path in
                let ready = path.status == .satisfied
                Task { @MainActor in
                    guard let self, let monitor, self.wifi === monitor, self.enabled else { return }
                    self.reachable = ready
                    if ready { self.kick() }
                    else {
                        self.cancelWorker()
                        self.status = "Waiting for Wi-Fi…"
                    }
                }
            }
            monitor.start(queue: DispatchQueue(label: "home.wifi"))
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

    private func send() async {
        guard !Task.isCancelled, enabled, WorkCoordinator.shared.available else { return }
        do {
            let target = try HomeDestination.load()
            var checkpoint = try HomeDelivery.load()
            guard checkpoint.destinationID == target.id else { throw HomeError.invalid }
            let path = DB.url.path
            guard FileManager.default.fileExists(atPath: path) else { return }
            status = "Sending saved events…"
            while !Task.isCancelled, WorkCoordinator.shared.available {
                guard target.serial == UserDefaults.standard.string(forKey: "ring.serial") else {
                    status = "The ring changed. Disable uploads and configure a separate source."
                    return
                }
                let start = checkpoint.cursor
                let pending = checkpoint.pending
                let id = pending?.id ?? UUID()
                let result = try await Task.detached(priority: .utility) {
                    try HomeReader.page(path: path, serial: target.serial, after: start,
                                        batchID: id, through: pending?.through)
                }.value
                try Task.checkCancellation()
                guard let (batch, end) = result else {
                    guard pending == nil else { throw HomeError.invalid }
                    status = "Up to date · " + Date().formatted(date: .abbreviated, time: .shortened)
                    return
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
                let local = await Task.detached(priority: .utility) {
                    HomeNetwork.privateAddressesOnly(target.url)
                }.value
                try Task.checkCancellation()
                guard local, reachable, WorkCoordinator.shared.available else {
                    status = "Waiting for the private server. Connect to home Wi-Fi and retry."
                    return
                }
                try await HomeTransport().post(data, batch: batch, to: target)
                try Task.checkCancellation()
                checkpoint.cursor = end
                checkpoint.pending = nil
                try checkpoint.commit()
            }
        } catch {
            guard !Task.isCancelled else { return }
            switch error {
            case HomeError.unauthorized: status = "Upload access denied. Check the server token."
            case HomeError.invalid: status = "Saved source changed. Disable uploads and reconnect."
            case HomeError.receipt: status = "Server did not confirm the batch. Progress saved."
            default: status = "Upload paused. Retry on Wi-Fi or reopen the app."
            }
        }
    }
}

@MainActor
struct HomeSyncSettings: View {
    @ObservedObject private var sync = HomeSync.shared
    @State private var address = ""
    @State private var token = ""
    @State private var confirm = false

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
                Text("Uploads all saved and new ring measurements, selected raw packets, battery and timing data to your server. No pairing key or profile. Only on Wi-Fi while this app is open. Disabling does not erase server data.")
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
