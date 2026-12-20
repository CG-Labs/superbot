import BotAPI
import Observation

public enum PhoneTab: String, CaseIterable, Hashable, Sendable {
    case chats, bots, settings
}

/// What one window shows for one partition. Presentation only: it stays on this device, is never
/// sent to botd and is never mirrored to other windows.
public struct Presentation: Equatable, Sendable {
    public var tab: PhoneTab = .chats

    public init(tab: PhoneTab = .chats) {
        self.tab = tab
    }
}

/// One window's local state: which Account it's on and how it presents each one. Every window
/// (each iPad scene, each Mac window) has its own, so two windows can look at different Accounts.
@MainActor @Observable
public final class WindowState {
    public private(set) var current: Partition?
    private var presentations: [Partition: Presentation] = [:]
    private var unscoped = Presentation()

    public init(current: Partition? = nil) {
        self.current = current
    }

    public var presentation: Presentation {
        get {
            guard let current else { return unscoped }
            return presentations[current] ?? Presentation()
        }
        set {
            if let current {
                presentations[current] = newValue
            } else {
                unscoped = newValue
            }
        }
    }

    public var selectedTab: PhoneTab {
        get { presentation.tab }
        set { presentation.tab = newValue }
    }

    /// For bindings such as a Mac sidebar's selection.
    public var selection: Partition? {
        get { current }
        set { current = newValue }
    }

    public func select(_ partition: Partition?) {
        current = partition
    }

    /// Keeps the window on an Account that's still listed, picking the first one when it isn't,
    /// and forgets how it presented Accounts that were removed.
    public func reconcile(with entries: [AccountEntry]) {
        let listed = Set(entries.map(\.partition))
        presentations = presentations.filter { listed.contains($0.key) }
        if let current, listed.contains(current) { return }
        current = entries.first?.partition
    }
}
