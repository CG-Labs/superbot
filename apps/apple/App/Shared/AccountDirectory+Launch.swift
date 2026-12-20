import BotFeatures

extension AccountDirectory {
    /// Debug builds start with demo Servers so both scenes have something to scope; release
    /// builds start empty until sign-in exists.
    @MainActor static func launch() -> AccountDirectory {
        #if DEBUG
        return .demo()
        #else
        return AccountDirectory()
        #endif
    }
}
