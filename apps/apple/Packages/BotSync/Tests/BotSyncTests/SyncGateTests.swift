import BotAPI
import BotSync
import Testing

@Suite struct SyncGateTests {
    let partition = Partition(server: try! ServerEndpoint("https://a.example").id, account: "acct_1")
    let elsewhere = Partition(server: try! ServerEndpoint("https://b.example").id, account: "acct_1")

    func liveGate(at sequence: UInt64 = 10) -> SyncGate {
        var gate = SyncGate(partition: partition)
        gate.apply(.connect)
        gate.apply(.snapshotLoaded(StreamCursor(partition: partition, sequence: sequence)))
        gate.apply(.caughtUp(sequence: sequence))
        return gate
    }

    @Test func startsDisconnectedWithNoActions() {
        let gate = SyncGate(partition: partition)
        #expect(gate.phase == .disconnected)
        #expect(!gate.allowsActions)
    }

    @Test func actsOnlyOnceCaughtUpAfterASnapshot() {
        var gate = SyncGate(partition: partition)
        gate.apply(.connect)
        #expect(gate.phase == .snapshotting)
        #expect(!gate.allowsActions)

        gate.apply(.snapshotLoaded(StreamCursor(partition: partition, sequence: 10)))
        #expect(gate.phase == .replaying(StreamCursor(partition: partition, sequence: 10)))
        #expect(!gate.allowsActions, "the stream may still carry commits past the snapshot")

        gate.apply(.event(sequence: 11))
        gate.apply(.caughtUp(sequence: 11))
        #expect(gate.phase == .live(StreamCursor(partition: partition, sequence: 11)))
        #expect(gate.allowsActions)
    }

    @Test func contiguousEventsAdvanceTheCursor() {
        var gate = liveGate()
        gate.apply(.event(sequence: 11))
        gate.apply(.event(sequence: 12))
        #expect(gate.phase == .live(StreamCursor(partition: partition, sequence: 12)))
    }

    @Test func duplicateAndOlderEventsAreIgnored() {
        var gate = liveGate()
        gate.apply(.event(sequence: 11))
        gate.apply(.event(sequence: 11))
        gate.apply(.event(sequence: 4))
        #expect(gate.phase == .live(StreamCursor(partition: partition, sequence: 11)))
    }

    @Test func aGapFreezesInteractionUntilAFreshSnapshot() {
        var gate = liveGate()
        gate.apply(.event(sequence: 13))
        #expect(gate.phase == .frozen(.gap(expected: 11, received: 13)))
        #expect(!gate.allowsActions)
        #expect(gate.needsSnapshot)

        gate.apply(.event(sequence: 11))
        #expect(!gate.allowsActions, "late events don't thaw a frozen window")

        gate.apply(.connect)
        gate.apply(.snapshotLoaded(StreamCursor(partition: partition, sequence: 20)))
        gate.apply(.caughtUp(sequence: 20))
        #expect(gate.phase == .live(StreamCursor(partition: partition, sequence: 20)))
    }

    @Test func anExpiredCursorOrChangedAccessFreezes() {
        var expired = liveGate()
        expired.apply(.cursorExpired)
        #expect(expired.phase == .frozen(.cursorExpired))

        var revoked = liveGate()
        revoked.apply(.accessChanged)
        #expect(revoked.phase == .frozen(.accessChanged))
        #expect(revoked.needsSnapshot)
    }

    @Test func aSnapshotForAnotherPartitionIsRefused() {
        var gate = SyncGate(partition: partition)
        gate.apply(.connect)
        gate.apply(.snapshotLoaded(StreamCursor(partition: elsewhere, sequence: 10)))
        #expect(gate.phase == .frozen(.foreignSnapshot))
        #expect(!gate.allowsActions)
    }

    @Test func aSnapshotNobodyAskedForIsIgnored() {
        var gate = SyncGate(partition: partition)
        gate.apply(.snapshotLoaded(StreamCursor(partition: partition, sequence: 10)))
        #expect(gate.phase == .disconnected)
    }

    @Test func aProtocolMismatchBlocksUntilReconnectedAfterAnUpdate() {
        let update = UpdateRequired(
            serverVersion: ProtocolVersion(major: 1, minor: 1), clientVersion: .current, direction: .clientOlder,
            route: .updateClient, origin: .stream)
        var gate = liveGate()
        gate.apply(.protocolMismatch(update))
        #expect(gate.phase == .frozen(.updateRequired(update)))
        #expect(!gate.needsSnapshot, "a snapshot can't fix a version mismatch")

        gate.apply(.connect)
        gate.apply(.snapshotLoaded(StreamCursor(partition: partition, sequence: 10)))
        #expect(!gate.allowsActions)

        gate.apply(.disconnect)
        gate.apply(.connect)
        #expect(gate.phase == .snapshotting)
    }

    @Test func disconnectingStopsActions() {
        var gate = liveGate()
        gate.apply(.disconnect)
        #expect(gate.phase == .disconnected)
        #expect(!gate.allowsActions)
    }

    @Test func aStoredCursorResumesWithoutASnapshot() {
        var gate = SyncGate(partition: partition)
        gate.apply(.resume(StreamCursor(partition: partition, sequence: 42)))
        #expect(gate.phase == .replaying(StreamCursor(partition: partition, sequence: 42)))
        gate.apply(.event(sequence: 43))
        gate.apply(.caughtUp(sequence: 43))
        #expect(gate.allowsActions)
    }

    @Test func onlyADisconnectedWindowResumes() {
        var frozen = liveGate()
        frozen.apply(.event(sequence: 13))
        frozen.apply(.disconnect)
        #expect(frozen.phase == .frozen(.gap(expected: 11, received: 13)), "a frozen window stays frozen offline")
        frozen.apply(.resume(StreamCursor(partition: partition, sequence: 10)))
        #expect(frozen.needsSnapshot, "it needs a fresh snapshot, not its old cursor")

        var foreign = SyncGate(partition: partition)
        foreign.apply(.resume(StreamCursor(partition: elsewhere, sequence: 1)))
        #expect(foreign.phase == .frozen(.foreignSnapshot))
    }

    @Test func caughtUpAheadOfTheCursorMeansSomethingWasMissed() {
        var gate = SyncGate(partition: partition)
        gate.apply(.resume(StreamCursor(partition: partition, sequence: 10)))
        gate.apply(.caughtUp(sequence: 12))
        #expect(gate.phase == .frozen(.gap(expected: 11, received: 12)))
        var behind = liveGate(at: 10)
        behind.apply(.caughtUp(sequence: 9))
        #expect(behind.allowsActions, "an older caught_up changes nothing")
    }

    @Test func eventsWhileReplayingKeepReplaying() {
        var gate = SyncGate(partition: partition)
        gate.apply(.resume(StreamCursor(partition: partition, sequence: 10)))
        gate.apply(.event(sequence: 11))
        #expect(gate.phase == .replaying(StreamCursor(partition: partition, sequence: 11)))
        #expect(gate.cursor == StreamCursor(partition: partition, sequence: 11))
    }

    @Test func resnapshotReasonsFreeze() {
        #expect(FreezeReason(.cursorExpired) == .cursorExpired)
        #expect(FreezeReason(.epochChanged) == .epochChanged)
        #expect(FreezeReason(.accessChanged) == .accessChanged)
        #expect(FreezeReason(.lagged) == .cursorRefused(.lagged))
        var gate = liveGate()
        gate.apply(.freeze(.malformed("bad record")))
        #expect(gate.phase == .frozen(.malformed("bad record")))
        #expect(gate.needsSnapshot)
        #expect(gate.cursor == nil)
    }
}
