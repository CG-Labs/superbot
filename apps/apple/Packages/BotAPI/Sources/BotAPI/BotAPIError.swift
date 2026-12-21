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
