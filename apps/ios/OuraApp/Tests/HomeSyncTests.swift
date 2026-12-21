#if SIDELOAD
import XCTest
import Foundation
import SQLite3
@testable import OuraApp

final class HomeSyncTests: XCTestCase {
    func testPrivateHTTPS() throws {
        let token = String(repeating: "x", count: 43)
        let target = try HomeDestination(address: "https://example.invalid:8443/", token: token, serial: "A")
        XCTAssertEqual(target.url.absoluteString, "https://example.invalid:8443/v1/oura")
        for address in ["http://example.invalid", "https://someone@example.invalid", "https://example.invalid/log",
                        "https://example.invalid/?token=x", "https://example.invalid/#token", "https://example.invalid:0"] {
            XCTAssertThrowsError(try HomeDestination(address: address, token: token, serial: "A"))
        }
        for bad in ["", String(token.dropLast()), token + "_", String(token.dropLast()) + "="] {
            XCTAssertThrowsError(try HomeDestination(address: target.url.absoluteString, token: bad, serial: "A"))
        }
        XCTAssertTrue(HomeNetwork.isPrivate([10, 0, 0, 1]))
        XCTAssertTrue(HomeNetwork.isPrivate([192, 168, 0, 1]))
        XCTAssertTrue(HomeNetwork.isPrivate([172, 31, 255, 254]))
        XCTAssertFalse(HomeNetwork.isPrivate([172, 32, 0, 1]))
        XCTAssertFalse(HomeNetwork.isPrivate([172, 15, 255, 254]))
        XCTAssertFalse(HomeNetwork.isPrivate([127, 0, 0, 1]))
        XCTAssertFalse(HomeNetwork.isPrivate([203, 0, 113, 1]))
        XCTAssertTrue(HomeNetwork.isPrivate([0xfd] + [UInt8](repeating: 0, count: 15)))
        XCTAssertFalse(HomeNetwork.isPrivate([0x20] + [UInt8](repeating: 0, count: 15)))
    }

    func testTailnetAddressRangesAreSeparateFromHomeWiFi() {
        let inside: [[UInt8]] = [[100, 64, 0, 0], [100, 127, 255, 255]]
        for address in inside {
            XCTAssertTrue(HomeNetwork.isTailscale(address))
            XCTAssertFalse(HomeNetwork.isPrivate(address))
        }
        let outside: [[UInt8]] = [[100, 63, 255, 255], [100, 128, 0, 0], [10, 0, 0, 1],
                                  [192, 168, 0, 1], [203, 0, 113, 1], [], [100, 64, 0]]
        for address in outside {
            XCTAssertFalse(HomeNetwork.isTailscale(address))
        }
        let prefix: [UInt8] = [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
        let zeros = [UInt8](repeating: 0, count: 10)
        XCTAssertTrue(HomeNetwork.isTailscale(prefix + zeros))
        XCTAssertTrue(HomeNetwork.isTailscale(prefix + [UInt8](repeating: 0xff, count: 10)))
        XCTAssertFalse(HomeNetwork.isTailscale(prefix))
        XCTAssertFalse(HomeNetwork.isTailscale([0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe1] + zeros))
        XCTAssertFalse(HomeNetwork.isTailscale([0xfd] + [UInt8](repeating: 0, count: 15)))
    }

    func testAddingAndRemovingTailnetPreservesLegacyDestination() throws {
        let id = UUID()
        let token = String(repeating: "x", count: 43)
        let home = "https://home.invalid:8443/v1/oura"
        // The previous Keychain record has no tailnetURL. The delivery cursor is tied to its id.
        let legacy = try JSONSerialization.data(withJSONObject: [
            "id": id.uuidString, "url": home, "serial": "test-ring", "token": token
        ])
        var target = try JSONDecoder().decode(HomeDestination.self, from: legacy)
        XCTAssertNil(target.tailnetURL)
        let endpoint = "https://node.tail-example.ts.net/v1/oura"
        for address in ["https://node.tail-example.ts.net", "https://node.tail-example.ts.net/", endpoint] {
            try target.setTailnet(address)
            XCTAssertEqual(target.tailnetURL?.absoluteString, endpoint)
        }
        let saved = try JSONEncoder().encode(target)
        var restored = try JSONDecoder().decode(HomeDestination.self, from: saved)
        XCTAssertEqual(restored.tailnetURL?.absoluteString, endpoint)
        try restored.setTailnet(nil)
        let removed = try JSONDecoder().decode(HomeDestination.self, from: JSONEncoder().encode(restored))
        XCTAssertNil(removed.tailnetURL)
        for destination in [target, removed] {
            XCTAssertEqual(destination.id, id)
            XCTAssertEqual(destination.serial, "test-ring")
            XCTAssertEqual(destination.token, token)
            XCTAssertEqual(destination.url.absoluteString, home)
        }
    }

    func testTailnetRejectsInvalidChangesWithoutLosingSavedRoute() throws {
        var target = try HomeDestination(address: "https://home.invalid",
                                         token: String(repeating: "x", count: 43), serial: "test-ring")
        let name = "node.tail-example.ts.net"
        try target.setTailnet("https://\(name):443/v1/oura")
        let valid = try XCTUnwrap(target.tailnetURL)
        XCTAssertEqual(valid.host, name)
        XCTAssertEqual(valid.path, "/v1/oura")
        for address in [
            "http://\(name)", "https://\(name):8443", "https://user:pass@\(name)",
            "https://\(name)?query=1", "https://\(name)/#fragment", "https://\(name)/rhythm/",
            "https://\(name)/v1/oura/", "https://\(name)/v1%2Foura", "https://\(name).invalid",
            "https://home.invalid", "https://100.64.0.1", "https://node.ts.net",
            "https://node..ts.net", "https://-node.tail-example.ts.net", "https://bad_host.tail-example.ts.net"
        ] {
            XCTAssertThrowsError(try target.setTailnet(address), address)
            XCTAssertEqual(target.tailnetURL, valid)
        }
    }

    func testRouteSelectionAndCellularConsent() async throws {
        var target = try HomeDestination(address: "https://home.invalid",
                                         token: String(repeating: "x", count: 43), serial: "test")
        let home = target.url
        let before = await HomeRoute.select(target) { url, tailnet in
            XCTAssertFalse(tailnet)
            return url == home
        }
        XCTAssertEqual(before, .wifi(home))
        XCTAssertEqual(before?.allowsCellular, false)
        try target.setTailnet("https://ring.tail-example.ts.net")
        let alias = try XCTUnwrap(target.tailnetURL)
        let connected = await HomeRoute.select(target) { url, tailnet in
            XCTAssertEqual(url, alias)
            return tailnet
        }
        XCTAssertEqual(connected, .tailscale(alias))
        XCTAssertEqual(connected?.allowsCellular, true)
        let disconnected = await HomeRoute.select(target) { url, tailnet in
            XCTAssertEqual(url, tailnet ? alias : home)
            return !tailnet
        }
        XCTAssertEqual(disconnected, .wifi(home))
        XCTAssertEqual(disconnected?.allowsCellular, false)
        let unavailable = await HomeRoute.select(target) { _, _ in false }
        XCTAssertNil(unavailable)
    }

    func testReceipt() {
        let batch = HomeBatch(batch_id: UUID().uuidString, events: [], anchors: [])
        let good = Data(#"{"accepted":true,"batch_id":"\#(batch.batch_id)"}"#.utf8)
        XCTAssertTrue(batch.confirmed(good, status: 200))
        for code in [201, 302, 401, 500] { XCTAssertFalse(batch.confirmed(good, status: code)) }
        XCTAssertFalse(batch.confirmed(Data(#"{"accepted":true,"batch_id":"other"}"#.utf8), status: 200))
        XCTAssertFalse(batch.confirmed(Data(#"{"accepted":false,"batch_id":"\#(batch.batch_id)"}"#.utf8), status: 200))
        XCTAssertFalse(batch.confirmed(Data(), status: 200))
    }

    func testSQLitePaginationAndPrivacy() throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
        defer { try? FileManager.default.removeItem(atPath: path) }
        var handle: OpaquePointer?
        guard sqlite3_open(path, &handle) == SQLITE_OK else { return XCTFail("Could not create fixture") }
        defer { sqlite3_close(handle) }
        let setup = """
            CREATE TABLE events(id INTEGER PRIMARY KEY,serial TEXT,tag INTEGER,ring_timestamp INTEGER,
                                body BLOB,captured_unix INTEGER,decoded_json TEXT);
            CREATE TABLE phone_anchors(id INTEGER PRIMARY KEY,serial TEXT,ring_timestamp INTEGER,
                                       unix_time INTEGER,captured_unix INTEGER);
            INSERT INTO events VALUES
                (1,'private-a',93,3,X'4031',1700000000,'{"hr_bpm":[64],"rmssd_ms":[49],"serial":"private-a"}'),
                (2,'private-b',93,4,X'4031',1700000000,'{"hr_bpm":[11]}'),
                (3,'private-a',97,5,X'245F6810',1700000000,'{"kind":"battery_level_changed","subtype":36,"battery_pct":95,"log":"private"}'),
                (4,'private-a',97,6,X'245F6810',1700000000,'{"kind":"log","battery_pct":95}'),
                (5,'private-a',97,7,X'1574657874',1700000000,'{"kind":"log"}'),
                (6,'private-a',68,8,X'0000',1700000000,'{"serial":"private"}'),
                (7,'private-a',65,9,X'0400000032020c03010001020100',1700000000,NULL);
            INSERT INTO phone_anchors VALUES (1,'private-b',6,1700000000,1700000000);
            WITH RECURSIVE nums(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM nums WHERE n<501)
                INSERT INTO phone_anchors SELECT NULL,'private-a',100+n,1700000000+n,1700000000+n FROM nums;
            """
        XCTAssertEqual(sqlite3_exec(handle, setup, nil, nil, nil), SQLITE_OK)
        let id = UUID()
        let (first, end) = try XCTUnwrap(HomeReader.page(path: path, serial: "private-a", after: .init(), batchID: id))
        XCTAssertEqual(first.events.map(\.tag), [93, 97, 65])
        XCTAssertEqual(first.anchors.count, 500)
        XCTAssertEqual(first.anchors.first?.ring_timestamp, 101)
        XCTAssertEqual(first.events.first?.decoded_json, #"{"hr_bpm":[64],"rmssd_ms":[49]}"#)
        let payload = try first.encoded()
        XCTAssertFalse(String(decoding: payload, as: UTF8.self).contains("private"))
        XCTAssertTrue(String(decoding: payload, as: UTF8.self).contains("QDE="))
        let additions = """
            WITH RECURSIVE nums(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM nums WHERE n<501)
                INSERT INTO events SELECT NULL,'private-a',93,100+n,X'4031',1700000000+n,'{"hr_bpm":[64]}' FROM nums;
            """
        XCTAssertEqual(sqlite3_exec(handle, additions, nil, nil, nil), SQLITE_OK)
        let (retry, retryEnd) = try XCTUnwrap(HomeReader.page(path: path, serial: "private-a", after: .init(),
                                                             batchID: id, through: end))
        XCTAssertEqual(retryEnd, end)
        XCTAssertEqual(try retry.encoded(), payload)
        let (second, next) = try XCTUnwrap(HomeReader.page(path: path, serial: "private-a", after: end, batchID: UUID()))
        XCTAssertEqual(second.events.count, 500)
        XCTAssertEqual(second.anchors.count, 1)
        let (last, done) = try XCTUnwrap(HomeReader.page(path: path, serial: "private-a", after: next, batchID: UUID()))
        XCTAssertEqual(last.events.count, 1)
        XCTAssertEqual(last.anchors.count, 0)
        XCTAssertNil(try HomeReader.page(path: path, serial: "private-a", after: done, batchID: UUID()))
        XCTAssertThrowsError(try HomeReader.page(path: path, serial: "unknown", after: .init(), batchID: UUID()))
    }
}
#endif
