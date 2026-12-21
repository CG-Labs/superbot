import BotFeatures
import Foundation
import Testing

@Suite struct SourceLinkPolicyTests {
    @Test(arguments: [
        "https://outlook.office.com/mail/inbox/id/AAMk%3D",
        "https://outlook.office365.com/owa/?ItemID=AAMk&exvsurl=1&viewmodel=ReadMessageItem",
        "https://outlook.live.com/mail/0/inbox/id/AQMk",
        "https://outlook.cloud.microsoft/mail/id/AAMk",
        "https://OUTLOOK.OFFICE.COM/mail/id/x",
    ])
    func outlookOnTheWebLinksOpen(link: String) {
        #expect(SourceLinkPolicy.messageURL(link)?.absoluteString == link)
    }

    @Test(arguments: [
        "http://outlook.office.com/mail/id/x",
        "https://evil.example/mail/id/x",
        "https://outlook.office.com.evil.example/x",
        "https://evil.example#outlook.office.com",
        "https://user@outlook.office.com/x",
        "https://user:pass@outlook.office.com/x",
        "https://outlook.office.com:8443/x",
        "https://outlook.office.com\\@evil.example/x",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "ms-outlook://emails/x",
        "outlook.office.com/mail/x",
        "https://outlook.office.com/mail/ x",
        "https://outlook.office.com/mail/\u{202E}x",
        "",
    ])
    func everythingElseIsRefused(link: String) {
        #expect(SourceLinkPolicy.messageURL(link) == nil)
    }

    @Test func overlongLinksAreRefused() {
        let base = "https://outlook.office.com/mail/id/"
        let fits = base + String(repeating: "a", count: 2048 - base.count)
        #expect(SourceLinkPolicy.messageURL(fits) != nil)
        #expect(SourceLinkPolicy.messageURL(fits + "a") == nil)
    }

    @Test func onlyMicrosoftsConsentPageCountsAsConsent() {
        let good = "https://login.microsoftonline.com/0a1b-c2.d3/oauth2/v2.0/authorize?client_id=c&state=s"
        #expect(SourceLinkPolicy.consentURL(good)?.absoluteString == good)
        #expect(SourceLinkPolicy.consentURL("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?x=1") != nil)
        for bad in [
            "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize",
            "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize?",
            "https://login.microsoftonline.com/tid/oauth2/v2.0/authorize?x=1#frag",
            "https://login.microsoftonline.com/tid/oauth2/v2.0/token?x=1",
            "https://login.microsoftonline.com/tid/../oauth2/v2.0/authorize?x=1",
            "https://login.microsoftonline.com/a/b/oauth2/v2.0/authorize?x=1",
            "https://login.microsoftonline.com.evil.example/tid/oauth2/v2.0/authorize?x=1",
            "http://login.microsoftonline.com/tid/oauth2/v2.0/authorize?x=1",
            "https://me@login.microsoftonline.com/tid/oauth2/v2.0/authorize?x=1",
            "https://outlook.office.com/mail/id/x",
        ] {
            #expect(SourceLinkPolicy.consentURL(bad) == nil, "\(bad)")
        }
    }

    @Test @MainActor func theNoneOpenerOpensNothing() async {
        #expect(await SourceLinkOpener.none.open(URL(string: "https://outlook.office.com/x")!) == false)
    }
}
