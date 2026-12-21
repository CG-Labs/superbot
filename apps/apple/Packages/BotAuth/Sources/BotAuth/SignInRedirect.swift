import Foundation

/// The one redirect URI this app signs in with, which the operator lists exactly in botd's
/// `SSO_APP_REDIRECTS`. botd allows the Apple apps a custom scheme or an `https` universal link
/// (ADR 0367), with no query, fragment or user info.
public struct SignInRedirect: Sendable, Equatable, CustomStringConvertible {
    public enum Callback: Sendable, Equatable {
        /// `ASWebAuthenticationSession` catches any URL with this scheme.
        case customScheme(String)
        /// A universal link, caught on iOS 17.4 and macOS 14.4 or later.
        case https(host: String, path: String)
    }

    public let uri: String
    public let callback: Callback

    /// Schemes that belong to browsers or the system and could never be ours alone.
    static let refusedSchemes: Set<String> = [
        "http", "https", "file", "javascript", "data", "about", "blob", "ftp", "ws", "wss", "mailto", "tel", "sms",
    ]

    public init(_ uri: String) throws(SignInError) {
        guard uri.utf8.count <= 2048, !uri.isEmpty,
            let parts = URLComponents(string: uri), let scheme = parts.scheme
        else { throw .configuration("the redirect URI isn't a URL") }
        guard Self.isScheme(scheme) else {
            throw .configuration("the redirect URI's scheme must be lowercase letters, digits, +, - or .")
        }
        guard parts.query == nil, parts.fragment == nil, !uri.contains("?"), !uri.contains("#") else {
            throw .configuration("the redirect URI can't have a query or fragment; botd adds the query")
        }
        guard parts.user == nil, parts.password == nil else {
            throw .configuration("the redirect URI can't carry user info")
        }
        if scheme == "https" {
            guard let host = parts.host, !host.isEmpty, host == host.lowercased(), parts.port == nil else {
                throw .configuration("a universal link needs a lowercase host and no port")
            }
            guard parts.path.hasPrefix("/"), parts.path.count > 1 else {
                throw .configuration("a universal link needs a path")
            }
            callback = .https(host: host, path: parts.path)
        } else {
            guard !Self.refusedSchemes.contains(scheme) else {
                throw .configuration("the redirect URI needs this app's own custom scheme, or https")
            }
            callback = .customScheme(scheme)
        }
        self.uri = uri
    }

    public var scheme: String {
        switch callback {
        case .customScheme(let scheme): scheme
        case .https: "https"
        }
    }

    public var description: String { uri }

    private static func isScheme(_ scheme: String) -> Bool {
        guard let first = scheme.utf8.first, (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(first) else { return false }
        return scheme.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "+"),
                UInt8(ascii: "-"), UInt8(ascii: "."):
                true
            default:
                false
            }
        }
    }
}

/// Why a callback was refused. None of them spends the code: it never reaches botd.
public enum CallbackRejection: String, Sendable, Equatable {
    /// Not this sign-in's redirect URI (another scheme, host or path).
    case wrongRedirect
    /// A fragment, or a query that isn't plain `key=value` pairs.
    case malformedQuery
    /// `code`, `state` or `error` given twice, or both `code` and `error`.
    case ambiguous
    case missingState
    /// The state isn't the one this sign-in sent: a forged or crossed callback.
    case stateMismatch
    case missingCode
    /// Not a botd one-use code.
    case malformedCode
}

/// What came back to the redirect URI.
public enum AuthorizationCallback: Sendable, Equatable {
    case code(String)
    /// botd or the IdP refused, such as `sso_unavailable`. The state matched.
    case error(String)

    /// Checks a callback against the redirect and state this sign-in sent: the exact redirect URI
    /// followed by a query, the state first (in constant time), then exactly one of `code` or `error`.
    public static func parse(_ url: URL, redirect: SignInRedirect, state: SignInState) throws(SignInError) -> Self {
        let text = url.absoluteString
        guard text.hasPrefix(redirect.uri + "?") else {
            throw text.hasPrefix(redirect.uri) && text.dropFirst(redirect.uri.count).first == "#"
                ? .callbackRejected(.malformedQuery) : .callbackRejected(.wrongRedirect)
        }
        let query = text.dropFirst(redirect.uri.count + 1)
        guard !query.contains("#") else { throw .callbackRejected(.malformedQuery) }

        var fields: [String: String] = [:]
        for pair in query.split(separator: "&", omittingEmptySubsequences: true) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2,
                let key = Self.formDecode(parts[0]), let value = Self.formDecode(parts[1])
            else { throw .callbackRejected(.malformedQuery) }
            guard ["code", "state", "error"].contains(key) else { continue }
            guard fields[key] == nil else { throw .callbackRejected(.ambiguous) }
            fields[key] = value
        }

        guard let returned = fields["state"] else { throw .callbackRejected(.missingState) }
        guard state.matches(returned) else { throw .callbackRejected(.stateMismatch) }
        switch (fields["code"], fields["error"]) {
        case (.some, .some):
            throw .callbackRejected(.ambiguous)
        case (nil, .some(let error)):
            let safe = error.utf8.count <= 64 && error.utf8.allSatisfy { byte in
                (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(byte) || byte == UInt8(ascii: "_")
            }
            return .error(safe ? error : "sso_failed")
        case (.some(let code), nil):
            guard code.hasPrefix("sbh_"), code.utf8.count <= 128, isUnreserved(code) else {
                throw .callbackRejected(.malformedCode)
            }
            return .code(code)
        case (nil, nil):
            throw .callbackRejected(.missingCode)
        }
    }

    private static func formDecode(_ part: Substring) -> String? {
        String(part).replacingOccurrences(of: "+", with: " ").removingPercentEncoding
    }
}
