import BotAPI

/// A read-through cache of what botd committed, kept apart per ``Partition``. It holds no authority:
/// anything here can be thrown away and rebuilt from a fresh snapshot. The persistent store, which
/// commits each projection together with its stream cursor, arrives with the mirror (A4).
public actor PartitionedStore<Value: Sendable> {
    private var values: [Partition: Value] = [:]

    public init() {}

    public func value(for partition: Partition) -> Value? {
        values[partition]
    }

    public func replace(_ value: Value, for partition: Partition) {
        values[partition] = value
    }

    /// Changes one partition's value in place, starting from `initial` when it has none.
    @discardableResult
    public func update(
        _ partition: Partition,
        default initial: @autoclosure () -> Value,
        _ change: (inout Value) -> Void
    ) -> Value {
        var value = values[partition] ?? initial()
        change(&value)
        values[partition] = value
        return value
    }

    public func purge(_ partition: Partition) {
        values[partition] = nil
    }

    public func purge(server: ServerID) {
        values = values.filter { $0.key.server != server }
    }

    /// Drops every partition, for signing out everywhere.
    public func purgeAll() {
        values.removeAll()
    }

    public var partitions: Set<Partition> { Set(values.keys) }
}
