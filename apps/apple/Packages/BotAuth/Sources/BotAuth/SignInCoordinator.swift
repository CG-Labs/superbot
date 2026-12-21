import BotAPI
import Foundation

/// How this app signs in. The operator lists ``redirect`` in botd's `SSO_APP_REDIRECTS`.
public struct SignInConfiguration: Sendable, Equatable {
    /// botd's SSO provider ID, such as `entra`.
    public var provider: String
    /// `ios` on iPhone and iPad, `macos` on the Mac.
    public var client: WindowClientKind
    public var redirect: SignInRedirect
    /// Keep it on: a private browser session per sign-in (see ``WebAuthenticationRequest/ephemeral``).
    public var ephemeral: Bool
    /// How the session is listed in the person's signed-in devices, such as "iPhone".
    public var label: String?
    /// An identity provider hint for botd's chooser, when the provider has several.
    public var idp: String?

    public init(
        provider: String, client: WindowClientKind, redirect: SignInRedirect, ephemeral: Bool = true,
        label: String? = nil, idp: String? = nil
    ) throws(SignInError) {
        guard !provider.isEmpty, provider.utf8.count <= 64, isUnreserved(provider) else {
            throw .configuration("the provider ID must be 1 to 64 URL-safe characters")
        }
        guard client == .ios || client == .macos else {
            throw .configuration("the Apple apps sign in as ios or macos")
        }
        self.provider = provider
        self.client = client
        self.redirect = redirect
        self.ephemeral = ephemeral
        self.label = label
        self.idp = idp
    }
}

/// A finished sign-in: the partition it opened and the session for it. Nothing is stored yet;
/// ``SessionManager`` keeps it in the vault.
public struct SignInResult: Sendable, Equatable {
    public let endpoint: ServerEndpoint
    public let partition: Partition
    public let user: SessionUser
    public let session: SessionSummary
    public let credential: SessionCredential

    public init(
        endpoint: ServerEndpoint, partition: Partition, user: SessionUser, session: SessionSummary,
        credential: SessionCredential
    ) {
        self.endpoint = endpoint
        self.partition = partition
        self.user = user
        self.session = session
        self.credential = credential
    }
}

/// Runs one Window Client sign-in (ADR 0367, ADR 0371): a fresh PKCE `S256` verifier and a
/// 256-bit state per attempt, botd's start URL in the system sheet, the callback checked against
/// the exact redirect URI and state, then the one-use code exchanged once through ``SessionService``.
/// One attempt at a time.
public actor SignInCoordinator {
    public typealias Sessions = @Sendable (ServerEndpoint) -> any SessionService

    public let configuration: SignInConfiguration
    private let authenticator: any WebAuthenticator
    private let sessions: Sessions
    private let random: any SecureRandom
    private var busy = false

    public init(
        configuration: SignInConfiguration,
        authenticator: any WebAuthenticator,
        sessions: @escaping Sessions = { SessionClient.live(endpoint: $0) },
        random: any SecureRandom = SystemSecureRandom()
    ) {
        self.configuration = configuration
        self.authenticator = authenticator
        self.sessions = sessions
        self.random = random
    }

    public func signIn(to endpoint: ServerEndpoint) async throws(SignInError) -> SignInResult {
        guard !busy else { throw .inProgress }
        busy = true
        defer { busy = false }

        let pkce = PKCE(random: random)
        defer { pkce.verifier.wipe() }
        let state = SignInState(random: random)
        let service = sessions(endpoint)
        let start = service.startURL(
            provider: configuration.provider, client: configuration.client, redirectURI: configuration.redirect.uri,
            codeChallenge: pkce.challenge, state: state.value, label: configuration.label, idp: configuration.idp)

        let returned = try await authenticator.authenticate(
            WebAuthenticationRequest(url: start, callback: configuration.redirect.callback, ephemeral: configuration.ephemeral))
        guard !Task.isCancelled else { throw .cancelled }

        let code: String
        switch try AuthorizationCallback.parse(returned, redirect: configuration.redirect, state: state) {
        case .code(let value): code = value
        case .error(let reason): throw .identityProvider(reason)
        }

        guard let verifier = pkce.verifier.reveal() else { throw .cancelled }
        let grant: SessionGrant
        do throws(BotAPIError) {
            grant = try await service.exchange(
                SessionExchangeRequest(
                    code: code, codeVerifier: verifier, redirectURI: configuration.redirect.uri, state: state.value,
                    client: configuration.client, label: configuration.label))
        } catch .cancelled {
            throw .cancelled
        } catch {
            throw .exchange(error)
        }
        let partition = Partition(server: endpoint.id, account: AccountID(rawValue: grant.user.id))
        return SignInResult(
            endpoint: endpoint, partition: partition, user: grant.user, session: grant.session,
            credential: SessionCredential(token: grant.revealToken()))
    }
}
