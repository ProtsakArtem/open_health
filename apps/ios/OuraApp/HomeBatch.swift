#if SIDELOAD
import Foundation
import SQLite3

/// The two row IDs are local delivery checkpoints, independent of the ring's BLE cursor.
struct HomeCursor: Codable, Equatable, Sendable {
    var events: Int64 = 0
    var anchors: Int64 = 0
}

struct HomeEvent: Encodable, Sendable {
    let tag: Int
    let ring_timestamp: Int64
    let body: Data  // JSONEncoder writes Base64
    let captured_unix: Int64
    let decoded_json: String?
    let name: String
}

struct HomeAnchor: Encodable, Sendable {
    let ring_timestamp: Int64
    let unix_time: Int64
    let captured_unix: Int64
}

struct HomeBatch: Encodable, Sendable {
    let batch_id: String
    let events: [HomeEvent]
    let anchors: [HomeAnchor]

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        guard data.count <= 4_000_000 else { throw HomeError.invalid }
        return data
    }

    func confirmed(_ response: Data, status: Int) -> Bool {
        struct Receipt: Decodable {
            let accepted: Bool
            let batch_id: String
        }
        guard status == 200, response.count < 8192,
              let ack = try? JSONDecoder().decode(Receipt.self, from: response) else { return false }
        return ack.accepted && ack.batch_id == batch_id
    }
}

enum HomeError: Error { case invalid, database, keychain, receipt, unauthorized }

enum HomeReader {
    // Explicit names and numeric fields. Never forward arbitrary decoded text or DB names.
    static let allowed: [Int: (String, String)] = [
        65: ("ring_start", "reason"),
        66: ("time_sync", "unix_time"),
        70: ("temp_event", "temps_c"),
        71: ("motion_event", "orientation motion_seconds avg_x avg_y avg_z regularity low_intensity high_intensity"),
        75: ("sleep_phase_information", "header"),
        78: ("sleep_phase_details", "header"),
        80: ("activity_information", "state met"),
        90: ("sleep_phase_data", "header"),
        93: ("hrv_event", "hr_bpm rmssd_ms interval_min"),
        96: ("ibi_and_amplitude_event", "ibi_ms amplitude hr_bpm"),
        97: ("debug_data", "battery_pct voltage_mv subtype"),
        105: ("temp_period", "temps_c"),
        106: ("sleep_period_information_2", "average_hr hr_trend mzci dzci breath breath_v motion_count sleep_state cv"),
        107: ("motion_period", "period_type low_nibble motion_levels"),
        111: ("spo2_event", "spo2_percent"),
        114: ("sleep_acm_period", "acm_mad"),
        116: ("ehr_acm_intensity_event", "intensity"),
        117: ("sleep_temp_event", "temps_c"),
        118: ("bedtime_period", "bedtime_start_ds bedtime_end_ds duration_hours"),
        126: ("real_step_event_feature_1", "fields"),
        127: ("real_step_event_feature_2", "fields carry_byte"),
        128: ("green_ibi_quality_event", "ibi_ms quality hr_bpm"),
        133: ("rtc_beacon", "unix_time trailer"),
        139: ("spo2_r_pi_event", "r perfusion_index")
    ]

    static func event(tag: Int, stamp: Int64, body: Data, captured: Int64,
                      decoded: String?) -> HomeEvent? {
        guard let (name, keys) = allowed[tag], body.count <= 251, !body.isEmpty else { return nil }
        let object = decoded.flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) }
        let fields = object as? [String: Any] ?? [:]
        var output = [String: Any]()
        for key in keys.components(separatedBy: " ") {
            if let scalar = fields[key] as? NSNumber { output[key] = scalar }
            if let vector = fields[key] as? [NSNumber] { output[key] = vector }
        }
        if [75, 78, 90].contains(tag), let phases = fields["phases"] as? [String],
           phases.allSatisfy({ ["awake", "deep", "light", "rem"].contains($0) }) {
            output["phases"] = phases
        }
        if tag == 66 && fields["source"] as? String == "phone" { output["source"] = "phone" }
        if tag == 97 {
            // All other debug data (including ASCII identifiers) must remain local.
            guard (4...5).contains(body.count), body.first == 0x24, body[1] <= 100,
                  fields["kind"] as? String == "battery_level_changed",
                  fields["subtype"] as? Int == 36,
                  fields["battery_pct"] as? Int == Int(body[1]) else { return nil }
            output["kind"] = "battery_level_changed"
        }
        guard !output.isEmpty || tag == 65 else { return nil }
        let clean = output.isEmpty ? nil : try? JSONSerialization.data(withJSONObject: output, options: [.sortedKeys])
        return HomeEvent(tag: tag, ring_timestamp: stamp, body: body, captured_unix: captured,
                         decoded_json: clean.map { String(decoding: $0, as: UTF8.self) }, name: name)
    }

    static func page(path: String, serial: String, after: HomeCursor,
                     batchID: UUID, through: HomeCursor? = nil) throws -> (HomeBatch, HomeCursor)? {
        guard !serial.isEmpty, serial != "unknown", !serial.utf8.contains(0) else { throw HomeError.invalid }
        var handle: OpaquePointer?
        defer { if let handle { sqlite3_close(handle) } }
        guard sqlite3_open_v2(path, &handle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db = handle,
              sqlite3_exec(db, "PRAGMA trusted_schema=OFF; BEGIN", nil, nil, nil) == SQLITE_OK else {
            throw HomeError.database
        }
        defer { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) }

        func rows(_ sql: String, _ lower: Int64, _ upper: Int64,
                  _ read: (OpaquePointer) throws -> Bool) throws {
            var raw: OpaquePointer?
            guard sqlite3_prepare_v2(db, sql, -1, &raw, nil) == SQLITE_OK, let stmt = raw else {
                throw HomeError.database
            }
            defer { sqlite3_finalize(stmt) }
            try serial.withCString { value in
                guard sqlite3_bind_text(stmt, 1, value, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self)) == SQLITE_OK,
                      sqlite3_bind_int64(stmt, 2, lower) == SQLITE_OK,
                      sqlite3_bind_int64(stmt, 3, upper) == SQLITE_OK else { throw HomeError.database }
                while true {
                    try Task.checkCancellation()
                    switch sqlite3_step(stmt) {
                    case SQLITE_DONE: return
                    case SQLITE_ROW: if try !read(stmt) { return }
                    default: throw HomeError.database
                    }
                }
            }
        }

        var next = after
        var events: [HomeEvent] = []
        var anchors: [HomeAnchor] = []
        var budget = 3_800_000 // reserves space for 500 anchors, separators and envelope
        let tags = allowed.keys.sorted().map { String($0) }.joined(separator: ",")
        try rows("""
            SELECT id,tag,ring_timestamp,body,captured_unix,decoded_json FROM events
            WHERE serial=? AND id>? AND id<=? AND tag IN (\(tags))
              AND length(body) BETWEEN 1 AND 251
              AND (tag=65 OR length(decoded_json) BETWEEN 2 AND 32768)
              AND (tag<>97 OR (substr(body,1,1)=X'24' AND length(body) IN (4,5)))
            ORDER BY id
            """, after.events, through?.events ?? .max) { stmt in
            guard let bytes = sqlite3_column_blob(stmt, 3) else { return true }
            let raw = Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 3)))
            let text = sqlite3_column_text(stmt, 5).map { String(cString: $0) }
            if let item = event(tag: Int(sqlite3_column_int(stmt, 1)), stamp: sqlite3_column_int64(stmt, 2),
                                body: raw, captured: sqlite3_column_int64(stmt, 4), decoded: text) {
                let size = try JSONEncoder().encode(item).count + 1
                if size > budget { return false }
                events.append(item)
                budget -= size
            }
            next.events = sqlite3_column_int64(stmt, 0)
            return events.count < 500
        }
        try rows("""
            SELECT id,ring_timestamp,unix_time,captured_unix FROM phone_anchors
            WHERE serial=? AND id>? AND id<=? ORDER BY id LIMIT 500
            """, after.anchors, through?.anchors ?? .max) { stmt in
            anchors.append(HomeAnchor(ring_timestamp: sqlite3_column_int64(stmt, 1),
                                      unix_time: sqlite3_column_int64(stmt, 2),
                                      captured_unix: sqlite3_column_int64(stmt, 3)))
            next.anchors = sqlite3_column_int64(stmt, 0)
            return true
        }
        guard !events.isEmpty || !anchors.isEmpty else { return nil }
        return (HomeBatch(batch_id: batchID.uuidString, events: events, anchors: anchors), next)
    }
}
#endif
