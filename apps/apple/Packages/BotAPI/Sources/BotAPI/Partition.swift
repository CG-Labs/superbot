/// One signed-in Account on one Server. Every cache, cursor, draft, queue and push registration
/// on the client is keyed by a partition, so nothing crosses Servers or Accounts.
public struct Partition: Hashable, Sendable, Codable, CustomStringConvertible {
    public let server: ServerID
    public let account: AccountID

    public init(server: ServerID, account: AccountID) {
        self.server = server
        self.account = account
    }

    public var description: String { "\(account.rawValue)@\(server.origin)" }
}
