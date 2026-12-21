import SuperBotProtocol

/// Why botd can't resume a stream from a cursor: fetch a fresh snapshot.
public enum ResnapshotReason: String, Equatable, Sendable, CaseIterable {
    case cursorExpired = "cursor_expired"
    case cursorInvalid = "cursor_invalid"
    case foreignCursor = "foreign_cursor"
    case epochChanged = "epoch_changed"
    case accessChanged = "access_changed"
    case lagged

    init(_ wire: Components.Schemas.ResnapshotRequired.ReasonPayload) {
        switch wire {
        case .cursorExpired: self = .cursorExpired
        case .cursorInvalid: self = .cursorInvalid
        case .foreignCursor: self = .foreignCursor
        case .epochChanged: self = .epochChanged
        case .accessChanged: self = .accessChanged
        case .lagged: self = .lagged
        }
    }
}

/// Why botd couldn't use the reader's Daily Briefing source (ADR 0374): its `code`.
public enum SourceProblem: String, Equatable, Sendable, CaseIterable {
    /// `404`: no inbox is connected.
    case notConnected = "source_not_connected"
    /// `409`: Microsoft withdrew the grant; botd deleted the tokens.
    case revoked = "source_revoked"
    /// `409`: botd can't open the saved connection.
    case unreadable = "source_unreadable"
    /// `409`: the inbox was connected again during the read.
    case changed = "source_changed"
    /// `503`: Microsoft is busy.
    case busy = "source_busy"
    /// `503`: this Server has no Microsoft 365 source set up.
    case unconfigured = "source_unavailable"
    /// `502`: Microsoft answered unexpectedly.
    case upstream = "source_error"
}

/// Every way a protocol v1 request can fail. Messages are the Server's own, for display and
/// logs only: branch on the case. Command rejections (`409`) are answers, not errors; see
/// ``CommandOutcome``.
public enum BotAPIError: Error, Equatable, Sendable {
    /// `426`, or an `update_required` record: the Protocol Versions differ (Q21).
    case updateRequired(UpdateRequired)
    /// `410` on the stream: the cursor can't be resumed.
    case resnapshotRequired(ResnapshotReason, message: String)
    /// `410` on history: the page's cut expired. Restart paging from a fresh snapshot's token.
    case historyExpired(message: String)
    /// `401`: no valid session. Stop and sign in again.
    case unauthorized(message: String)
    /// `403`: not allowed.
    case forbidden(message: String)
    /// `403`: the workflow is off for this Account's cohort (Q20).
    case workflowDisabled(workflow: String, revision: String, message: String)
    /// `404`: not found, or not visible to this Account.
    case notFound(message: String)
    /// `400`: the request was malformed.
    case invalidRequest(message: String)
    /// `422`: a target doesn't exist, isn't visible, or doesn't match.
    case invalidTarget(message: String)
    /// `429`: too many failed sign-ins from here. Wait, then sign in again.
    case rateLimited(retryAfterSeconds: Int?, message: String)
    /// The Daily Briefing's source couldn't be used. Nothing about the inbox is in the message.
    case source(SourceProblem, retryAfterSeconds: Int?, message: String)
    /// The app is locked, so nothing was sent. Unlock, then retry.
    case locked
    /// A status the contract doesn't list for this request.
    case unexpectedStatus(Int)
    /// A body that doesn't match the contract.
    case malformedResponse(String)
    /// An event stream record that doesn't match the contract. Freeze and resnapshot.
    case malformedStream(String)
    /// A value this client refuses to send, such as a cursor outside the contract's alphabet.
    case invalidArgument(String)
    /// The connection failed before an answer arrived.
    case transport(String)
    /// The task was cancelled.
    case cancelled
}
