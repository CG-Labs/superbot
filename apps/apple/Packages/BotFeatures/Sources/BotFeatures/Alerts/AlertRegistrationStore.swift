import BotAPI
import Foundation

/// One Account whose session has this device's APNs token on botd. `serverID` is the
/// protocol's Server ID, which is all a notification names, so a tap can be matched to exactly
/// this partition and no other.
public struct AlertRegistration: Codable, Sendable, Equatable {
    public let partition: Partition
    public let serverID: String

    public init(partition: Partition, serverID: String) {
        self.partition = partition
        self.serverID = serverID
    }
}

/// What the device remembers about alerts between launches. Holds no tokens: neither the
/// session's nor the APNs device token, which the system hands over again at every launch.
public struct AlertBook: Codable, Sendable, Equatable {
    /// At most one per Server: botd moves a device token to the last session that registers it.
    public var registrations: [AlertRegistration]
    /// Accounts switched away from whose removal botd hasn't confirmed yet.
    public var retiring: [Partition]

    public init(registrations: [AlertRegistration] = [], retiring: [Partition] = []) {
        self.registrations = registrations
        self.retiring = retiring
    }
}

public protocol AlertRegistrationStore: Sendable {
    func load() async -> AlertBook
    func save(_ book: AlertBook) async
}

/// Forgets everything when the app quits. For tests and previews.
public actor InMemoryAlertRegistrationStore: AlertRegistrationStore {
    private var book: AlertBook

    public init(_ book: AlertBook = AlertBook()) { self.book = book }

    public func load() -> AlertBook { book }
    public func save(_ book: AlertBook) { self.book = book }
}

/// One JSON file, written atomically. On iOS it's readable after the first unlock, like the
/// sessions (ADR 0371), so a tap that launches the app can be matched once it unlocks. A file
/// that can't be read is treated as empty: every tap is then discarded until the next
/// registration, which is the safe way to fail.
public actor FileAlertRegistrationStore: AlertRegistrationStore {
    private let url: URL

    public init(url: URL) { self.url = url }

    /// `alerts.json` in the app's Application Support directory.
    public static func standard() throws -> FileAlertRegistrationStore {
        let directory = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return FileAlertRegistrationStore(url: directory.appendingPathComponent("alerts.json"))
    }

    public func load() -> AlertBook {
        guard let data = try? Data(contentsOf: url), let book = try? JSONDecoder().decode(AlertBook.self, from: data)
        else { return AlertBook() }
        return book
    }

    public func save(_ book: AlertBook) {
        guard let data = try? JSONEncoder().encode(book) else { return }
        #if os(iOS)
        try? data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try? data.write(to: url, options: [.atomic])
        #endif
    }
}
