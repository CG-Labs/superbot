import BotAPI
import BotAuth
import Observation

/// One signed-in Account on one Server, as this device lists it. Holds no secrets: sessions live
/// in a ``BotAuth/SessionVault``.
public struct AccountEntry: Identifiable, Hashable, Sendable {
    public let endpoint: ServerEndpoint
    public let account: AccountID
    public var serverName: String
    public var accountLabel: String

    public init(endpoint: ServerEndpoint, account: AccountID, serverName: String, accountLabel: String) {
        self.endpoint = endpoint
        self.account = account
        self.serverName = serverName
        self.accountLabel = accountLabel
    }

    public var partition: Partition { Partition(server: endpoint.id, account: account) }
    public var id: Partition { partition }
}

extension AccountEntry {
    /// The entry for a finished sign-in, labelled with what botd said about the person.
    public init(signedIn result: SignInResult, serverName: String? = nil) {
        self.init(
            endpoint: result.endpoint, account: result.partition.account,
            serverName: serverName ?? result.endpoint.baseURL.host ?? result.endpoint.id.origin,
            accountLabel: result.user.email ?? result.user.name ?? result.user.id)
    }
}

public struct ServerGroup: Identifiable, Hashable, Sendable {
    public let server: ServerID
    public let name: String
    public let accounts: [AccountEntry]
    public var id: ServerID { server }
}

/// The Servers and Accounts this device has signed in to. Shared by every window of the app.
@MainActor @Observable
public final class AccountDirectory {
    public private(set) var entries: [AccountEntry]

    public init(entries: [AccountEntry] = []) {
        self.entries = []
        for entry in entries {
            add(entry)
        }
    }

    /// Adds an Account, or refreshes its names when it's already listed.
    public func add(_ entry: AccountEntry) {
        if let index = entries.firstIndex(where: { $0.partition == entry.partition }) {
            entries[index] = entry
        } else {
            entries.append(entry)
        }
    }

    public func remove(_ partition: Partition) {
        entries.removeAll { $0.partition == partition }
    }

    /// Drops every Account a sign-out covers. Register it as a ``SessionManager`` purge hook;
    /// windows then move off removed Accounts with ``WindowState/reconcile(with:)``.
    public func purge(_ scope: PurgeScope) {
        entries.removeAll { scope.covers($0.partition) }
    }

    public func entry(for partition: Partition) -> AccountEntry? {
        entries.first { $0.partition == partition }
    }

    /// Accounts grouped by Server, in the order each Server was first added.
    public var servers: [ServerGroup] {
        var order: [ServerID] = []
        var grouped: [ServerID: [AccountEntry]] = [:]
        for entry in entries {
            if grouped[entry.endpoint.id] == nil { order.append(entry.endpoint.id) }
            grouped[entry.endpoint.id, default: []].append(entry)
        }
        return order.map { server in
            let accounts = grouped[server] ?? []
            return ServerGroup(server: server, name: accounts.first?.serverName ?? server.origin, accounts: accounts)
        }
    }
}

extension AccountDirectory {
    /// Two Servers that reuse an account ID, to show that nothing crosses partitions.
    public static func demo() -> AccountDirectory {
        do {
            let acme = try ServerEndpoint("https://acme.example")
            let lab = try ServerEndpoint("http://localhost:8080")
            return AccountDirectory(entries: [
                AccountEntry(endpoint: acme, account: "acct_1", serverName: "Acme", accountLabel: "ada@acme.example"),
                AccountEntry(endpoint: acme, account: "acct_2", serverName: "Acme", accountLabel: "ops@acme.example"),
                AccountEntry(endpoint: lab, account: "acct_1", serverName: "Local lab", accountLabel: "ada@lab.example"),
            ])
        } catch {
            preconditionFailure("demo endpoints are valid: \(error)")
        }
    }
}
