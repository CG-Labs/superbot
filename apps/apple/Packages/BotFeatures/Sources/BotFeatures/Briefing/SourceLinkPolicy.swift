import Foundation
#if canImport(UIKit) && !os(watchOS)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

/// Which links the Daily Briefing may open outside the app (ADR 0391). Each is checked here
/// again, whatever botd checked, and nothing found in a message's text is ever opened.
public enum SourceLinkPolicy {
    /// Outlook on the web, as botd's `safe_link` allows (ADR 0374 §11).
    public static let messageHosts: Set<String> = [
        "outlook.office.com", "outlook.office365.com", "outlook.live.com", "outlook.cloud.microsoft",
    ]
    /// Microsoft's sign-in for the separate inbox consent.
    public static let consentHost = "login.microsoftonline.com"
    static let maxLength = 2048

    /// An exact source message's link: `https`, an Outlook on the web host, no credentials or
    /// port. Anything else is `nil`, and the original shows as unavailable.
    public static func messageURL(_ raw: String) -> URL? {
        guard let (url, parts) = checked(raw), let host = parts.host?.lowercased(), messageHosts.contains(host) else {
            return nil
        }
        return url
    }

    /// botd's consent link: `https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize?…`,
    /// no credentials, port or fragment.
    public static func consentURL(_ raw: String) -> URL? {
        guard let (url, parts) = checked(raw), parts.host?.lowercased() == consentHost, parts.fragment == nil,
            let query = parts.percentEncodedQuery, !query.isEmpty
        else { return nil }
        let segments = parts.percentEncodedPath.split(separator: "/", omittingEmptySubsequences: false)
        guard segments.count == 5, segments[0].isEmpty, isTenant(segments[1]), segments[2] == "oauth2",
            segments[3] == "v2.0", segments[4] == "authorize"
        else { return nil }
        return url
    }

    private static func checked(_ raw: String) -> (URL, URLComponents)? {
        let bytes = raw.utf8
        guard (1...maxLength).contains(bytes.count),
            bytes.allSatisfy({ (0x21...0x7E).contains($0) && $0 != UInt8(ascii: "\\") })
        else { return nil }
        guard let parts = URLComponents(string: raw), parts.scheme?.lowercased() == "https",
            parts.user == nil, parts.password == nil, parts.port == nil,
            let host = parts.host, !host.isEmpty,
            let url = URL(string: raw), url.host?.lowercased() == host.lowercased()
        else { return nil }
        return (url, parts)
    }

    private static func isTenant(_ segment: Substring) -> Bool {
        guard (1...64).contains(segment.utf8.count) else { return false }
        return segment.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0)
                || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: ".")
        }
    }
}

/// Opens a checked link outside the app: Safari, Outlook, or the Mac's default browser.
public struct SourceLinkOpener: Sendable {
    public let open: @MainActor @Sendable (URL) async -> Bool

    public init(_ open: @escaping @MainActor @Sendable (URL) async -> Bool) {
        self.open = open
    }

    /// Opens nothing, such as in previews.
    public static let none = SourceLinkOpener { _ in false }

    /// The system's handler for the link.
    public static let system = SourceLinkOpener { url in
        #if canImport(UIKit) && !os(watchOS)
        return await UIApplication.shared.open(url, options: [:])
        #elseif canImport(AppKit)
        return NSWorkspace.shared.open(url)
        #else
        return false
        #endif
    }
}
