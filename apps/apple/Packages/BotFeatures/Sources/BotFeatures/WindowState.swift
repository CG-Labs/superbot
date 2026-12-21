import BotAPI
import Observation

public enum PhoneTab: String, CaseIterable, Hashable, Sendable {
    /// `briefing` is shown only while the partition's Daily Briefing is visible.
    case chats, briefing, bots, settings
}

/// What one window shows for one partition. Presentation only: it stays on this device, is never
/// sent to botd and is never mirrored to other windows.
public struct Presentation: Equatable, Sendable {
    public var tab: PhoneTab = .chats
    /// The Mac window shows the Daily Briefing in its detail column.
    public var showsBriefing = false

    public init(tab: PhoneTab = .chats, showsBriefing: Bool = false) {
        self.tab = tab
        self.showsBriefing = showsBriefing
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

    /// The tab to show: never the Daily Briefing while it's hidden, even if this window last
    /// showed it for this Account.
    public func visibleTab(briefingVisible: Bool) -> PhoneTab {
        selectedTab == .briefing && !briefingVisible ? .chats : selectedTab
    }

    /// Whether the Mac detail column shows the Daily Briefing now.
    public func showsBriefing(briefingVisible: Bool) -> Bool {
        briefingVisible && presentation.showsBriefing
    }

    /// `partition`'s Daily Briefing appeared or went away. A window showing it when it goes away
    /// moves back to its chats, so nothing stale stays on screen.
    public func briefingVisibility(_ visible: Bool, for partition: Partition) {
        guard !visible, var shown = presentations[partition] else { return }
        if shown.tab == .briefing { shown.tab = .chats }
        shown.showsBriefing = false
        presentations[partition] = shown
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
