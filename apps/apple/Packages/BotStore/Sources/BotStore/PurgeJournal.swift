import Foundation

/// Where a store remembers purges it couldn't finish, so a relaunch still hides, and then
/// deletes, what a sign-out was meant to delete.
public protocol PurgeJournal: Sendable {
    /// The journal, or `nil` when there is none.
    func read() throws -> Data?
    /// Replaces the journal atomically; `nil` deletes it.
    func write(_ record: Data?) throws
}

/// A journal in memory only: for previews, tests, and a device that keeps nothing on disk.
public final class InMemoryPurgeJournal: PurgeJournal, @unchecked Sendable {
    private let lock = NSLock()
    private var record: Data?

    public init() {}

    public func read() throws -> Data? {
        lock.withLock { record }
    }

    public func write(_ record: Data?) throws {
        lock.withLock { self.record = record }
    }
}

/// A journal as one file beside the records it covers, outside their folder, so purging every
/// record never deletes it. Protected and kept out of backups like the records.
public struct FilePurgeJournal: PurgeJournal {
    public let file: URL

    public init(file: URL) {
        self.file = file
    }

    /// `Application Support/SuperBot/<name>.purges` in the app's container: `Outbox` for
    /// ``OutboxStore``.
    public static func applicationSupport(_ name: String = "Outbox") throws -> FilePurgeJournal {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return FilePurgeJournal(file: base.appendingPathComponent("SuperBot/\(name).purges", isDirectory: false))
    }

    public func read() throws -> Data? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        return try Data(contentsOf: file)
    }

    public func write(_ record: Data?) throws {
        guard let record else {
            if FileManager.default.fileExists(atPath: file.path) { try FileManager.default.removeItem(at: file) }
            return
        }
        try FileManager.default.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
        #if os(iOS)
            try record.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
            try record.write(to: file, options: [.atomic])
        #endif
        #if canImport(Darwin)
            var url = file
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try url.setResourceValues(values)
        #endif
    }
}
