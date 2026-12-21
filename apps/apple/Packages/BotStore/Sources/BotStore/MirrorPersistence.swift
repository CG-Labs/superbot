import BotAPI
import Crypto
import Foundation

/// Where mirrors are kept between launches: one record per partition. A record holds the whole
/// projection with its cursor, and `write` replaces it entirely or not at all, so a crash can
/// never leave a projection beside another projection's cursor.
///
/// Calls are synchronous: ``MirrorStore`` makes them inside one actor turn, so a purge can't
/// interleave with a commit.
public protocol MirrorPersistence: Sendable {
    /// The partition's record, or `nil` when there is none.
    func read(_ partition: Partition) throws -> Data?
    /// Replaces the partition's record atomically.
    func write(_ record: Data, for partition: Partition) throws
    /// Deletes every record the scope covers.
    func remove(_ scope: MirrorScope) throws
}

/// Records in memory only: for previews, tests, and a device that keeps nothing on disk.
public final class InMemoryMirrorPersistence: MirrorPersistence, @unchecked Sendable {
    private let lock = NSLock()
    private var records: [Partition: Data] = [:]

    public init() {}

    public func read(_ partition: Partition) throws -> Data? {
        lock.withLock { records[partition] }
    }

    public func write(_ record: Data, for partition: Partition) throws {
        lock.withLock { records[partition] = record }
    }

    public func remove(_ scope: MirrorScope) throws {
        lock.withLock { records = records.filter { !scope.covers($0.key) } }
    }

    /// Every partition with a record.
    public var partitions: Set<Partition> {
        lock.withLock { Set(records.keys) }
    }
}

/// Records as files: `<directory>/<SHA-256 of the origin>/<SHA-256 of the Account ID>.mirror`,
/// so no origin or Account ID appears in a path, and purging a Server removes one folder.
/// Each write goes to a temporary file that replaces the record in one rename. On iPhone and
/// iPad the files are readable only after the first unlock since boot; the folder is never
/// backed up, because botd can rebuild all of it.
public struct FileMirrorPersistence: MirrorPersistence {
    public let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    /// `Application Support/SuperBot/<folder>` in the app's container: `Mirrors` for mirrors,
    /// `Outbox` for ``OutboxStore``.
    public static func applicationSupport(_ folder: String = "Mirrors") throws -> FileMirrorPersistence {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return FileMirrorPersistence(directory: base.appendingPathComponent("SuperBot/\(folder)", isDirectory: true))
    }

    public func read(_ partition: Partition) throws -> Data? {
        let file = url(for: partition)
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        return try Data(contentsOf: file)
    }

    public func write(_ record: Data, for partition: Partition) throws {
        let file = url(for: partition)
        try prepare(file.deletingLastPathComponent())
        #if os(iOS)
            try record.write(to: file, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
            try record.write(to: file, options: [.atomic])
        #endif
    }

    public func remove(_ scope: MirrorScope) throws {
        let target: URL =
            switch scope {
            case .partition(let partition): url(for: partition)
            case .server(let server): serverFolder(server)
            case .everything: directory
            }
        guard FileManager.default.fileExists(atPath: target.path) else { return }
        try FileManager.default.removeItem(at: target)
    }

    func url(for partition: Partition) -> URL {
        serverFolder(partition.server).appendingPathComponent(Self.digest(partition.account.rawValue) + ".mirror")
    }

    private func serverFolder(_ server: ServerID) -> URL {
        directory.appendingPathComponent(Self.digest(server.origin), isDirectory: true)
    }

    /// Creates the record's folder and excludes the root from backups before every write, so a
    /// folder that already existed, or a failed earlier attempt, never leaves records backed up.
    private func prepare(_ folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        #if canImport(Darwin)
            var root = directory
            root.removeAllCachedResourceValues()
            if try root.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup != true {
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try root.setResourceValues(values)
            }
        #endif
    }

    private static func digest(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { byte in
            let hex = String(byte, radix: 16)
            return byte < 16 ? "0" + hex : hex
        }.joined()
    }
}
