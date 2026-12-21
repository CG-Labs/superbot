/// How long a mirror waits before reconnecting: exponential backoff with jitter, never sooner
/// than the Server's `retry:` hint, capped at `maximum`.
public struct RetryPolicy: Sendable {
    public var base: Duration
    public var maximum: Duration
    /// Each delay is scaled by a random factor in this range, so devices don't reconnect in step.
    public var jitter: ClosedRange<Double>
    public var sleep: @Sendable (Duration) async throws -> Void

    public init(
        base: Duration = .milliseconds(500),
        maximum: Duration = .seconds(30),
        jitter: ClosedRange<Double> = 0.5...1.0,
        sleep: @escaping @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) {
        self.base = base
        self.maximum = maximum
        self.jitter = jitter
        self.sleep = sleep
    }

    public static let standard = RetryPolicy()

    /// No waiting at all, for tests and previews.
    public static let immediate = RetryPolicy(base: .zero, maximum: .zero, jitter: 1...1, sleep: { _ in })

    /// The wait before attempt `attempt` (1 for the first retry).
    public func delay(attempt: Int, hint: Duration? = nil) -> Duration {
        guard attempt > 0 else { return .zero }
        var delay = base * (1 << min(attempt - 1, 16))
        if delay > maximum { delay = maximum }
        delay = delay * Double.random(in: jitter)
        if let hint, hint > delay { delay = min(hint, maximum) }
        return delay
    }
}
