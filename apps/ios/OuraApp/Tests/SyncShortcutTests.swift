#if SIDELOAD
import AppIntents
import XCTest
@testable import OuraApp

final class SyncShortcutTests: XCTestCase {
    func testDiscoveryAndLocalAuthentication() {
        XCTAssertTrue(SyncNowInBackground.isDiscoverable)
        XCTAssertFalse(SyncNowInBackground.openAppWhenRun)
        guard case .requiresLocalDeviceAuthentication = SyncNowInBackground.authenticationPolicy else {
            return XCTFail("Shortcuts must require local unlock")
        }
        XCTAssertEqual(RingShortcuts.appShortcuts.count, 1)
    }

    @MainActor
    func testBackgroundWindow() async {
        XCTAssertTrue(ShortcutWindow.permitsWork(unlocked: true, networkReady: true, foreground: false, elapsed: 0))
        XCTAssertFalse(ShortcutWindow.permitsWork(unlocked: false, networkReady: true, foreground: false, elapsed: 1))
        XCTAssertFalse(ShortcutWindow.permitsWork(unlocked: true, networkReady: false, foreground: false, elapsed: 1))
        XCTAssertFalse(ShortcutWindow.permitsWork(unlocked: true, networkReady: true, foreground: true, elapsed: 1))
        XCTAssertFalse(ShortcutWindow.permitsWork(unlocked: true, networkReady: true, foreground: false,
                                                  elapsed: ShortcutWindow.limit))
        XCTAssertLessThan(ShortcutWindow.limit, 30)
        XCTAssertLessThan(ShortcutWindow.ringLimit, ShortcutWindow.limit)
        for window in [ShortcutWindow(), ShortcutWindow(allowTailnet: true)] {
            XCTAssertFalse(window.available, "Wait for a usable path before starting Bluetooth")
            var cancelled = false
            window.abortRing = { cancelled = true }
            window.cancel()
            XCTAssertTrue(cancelled)
            XCTAssertFalse(window.available)
        }
    }

    func testNoBackgroundTakeoverOfBusyGate() async {
        let gate = WorkGate()
        await gate.acquire()
        let occupied = await gate.tryAcquire()
        XCTAssertFalse(occupied)
        await gate.release()
        let free = await gate.tryAcquire()
        XCTAssertTrue(free)
        await gate.release()
    }

    func testUploadDoesNotImplyRingSuccess() {
        let saved = ShortcutRingResult.unavailable.summary(uploadComplete: true)
        XCTAssertTrue(saved.contains("Could not refresh"))
        XCTAssertTrue(saved.contains("up to date on the server"))
        let pending = ShortcutRingResult.synced.summary(uploadComplete: false)
        XCTAssertTrue(pending.contains("Ring synced."))
        XCTAssertTrue(pending.contains("Upload incomplete."))
        XCTAssertEqual(ShortcutRingResult.changed.summary(uploadComplete: true),
                       ShortcutRingResult.changed.rawValue)
    }
}
#endif
