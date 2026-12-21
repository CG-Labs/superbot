#if canImport(AuthenticationServices) && (os(iOS) || os(macOS))
import AuthenticationServices
import Foundation

/// `ASWebAuthenticationSession`: the system's sign-in sheet, which shows the real address bar,
/// keeps the page out of the app's reach, and returns only a URL on the configured callback.
/// One sheet at a time; cancelling the task closes it.
@MainActor
public final class SystemWebAuthenticator: NSObject, WebAuthenticator, ASWebAuthenticationPresentationContextProviding {
    private let anchor: @MainActor () -> ASPresentationAnchor
    private var current: ASWebAuthenticationSession?
    private var currentAttempt: UUID?

    /// - Parameter anchor: The window the sheet attaches to.
    public init(anchor: @escaping @MainActor () -> ASPresentationAnchor) {
        self.anchor = anchor
    }

    public nonisolated func authenticate(_ request: WebAuthenticationRequest) async throws(SignInError) -> URL {
        let once = ResumeOnce()
        let result: Result<URL, SignInError> = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Result<URL, SignInError>, Never>) in
                once.arm(continuation)
                Task { @MainActor in self.start(request, once) }
            }
        } onCancel: {
            Task { @MainActor in
                self.cancelCurrent()
                once.resume(.failure(.cancelled))
            }
        }
        return try result.get()
    }

    private func start(_ request: WebAuthenticationRequest, _ once: ResumeOnce) {
        guard current == nil else {
            once.resume(.failure(.inProgress))
            return
        }
        guard !once.isResumed else { return }
        let attempt = UUID()
        let completion: @Sendable (URL?, (any Error)?) -> Void = { url, error in
            let result: Result<URL, SignInError>
            if let url {
                result = .success(url)
            } else if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
                result = .failure(.cancelled)
            } else {
                result = .failure(.presentationFailed(error.map { String(describing: $0) } ?? "no callback URL"))
            }
            // The sheet is cleared before the caller resumes, so an immediate retry can start.
            Task { @MainActor in
                self.finished(attempt)
                once.resume(result)
            }
        }
        let session: ASWebAuthenticationSession
        switch request.callback {
        case .customScheme(let scheme):
            session = ASWebAuthenticationSession(url: request.url, callbackURLScheme: scheme, completionHandler: completion)
        case .https(let host, let path):
            guard #available(iOS 17.4, macOS 14.4, *) else {
                once.resume(.failure(.configuration("universal link sign-in needs iOS 17.4 or macOS 14.4")))
                return
            }
            session = ASWebAuthenticationSession(
                url: request.url, callback: .https(host: host, path: path), completionHandler: completion)
        }
        session.prefersEphemeralWebBrowserSession = request.ephemeral
        session.presentationContextProvider = self
        current = session
        currentAttempt = attempt
        if !session.start() {
            finished(attempt)
            once.resume(.failure(.presentationFailed("the sign-in sheet didn't start")))
        }
    }

    private func finished(_ attempt: UUID) {
        guard currentAttempt == attempt else { return }
        current = nil
        currentAttempt = nil
    }

    private func cancelCurrent() {
        current?.cancel()
        current = nil
        currentAttempt = nil
    }

    public nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated { anchor() }
    }
}

/// Resumes a continuation exactly once, whichever of the sheet, a failed start or cancellation
/// comes first.
private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Result<URL, SignInError>, Never>?
    private var pending: Result<URL, SignInError>?
    private var resumed = false

    var isResumed: Bool { lock.withLock { resumed } }

    func arm(_ continuation: CheckedContinuation<Result<URL, SignInError>, Never>) {
        let early: Result<URL, SignInError>? = lock.withLock {
            if let pending { return pending }
            self.continuation = continuation
            return nil
        }
        if let early { continuation.resume(returning: early) }
    }

    func resume(_ result: Result<URL, SignInError>) {
        let waiting: CheckedContinuation<Result<URL, SignInError>, Never>? = lock.withLock {
            guard !resumed else { return nil }
            resumed = true
            guard let continuation else {
                pending = result
                return nil
            }
            self.continuation = nil
            return continuation
        }
        waiting?.resume(returning: result)
    }
}
#endif
