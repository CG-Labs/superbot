@testable import BotAuth
import Foundation
import Testing

@Suite struct RedirectTests {
    @Test(arguments: ["superbot://auth", "com.example.superbot:/oauth/callback", "x-sb+1.a://cb"])
    func customSchemesAreAccepted(uri: String) throws {
        let redirect = try SignInRedirect(uri)
        #expect(redirect.uri == uri)
        guard case .customScheme(let scheme) = redirect.callback else {
            Issue.record("not a custom scheme")
            return
        }
        #expect(uri.hasPrefix(scheme + ":"))
    }

    @Test func universalLinksAreAccepted() throws {
        let redirect = try SignInRedirect("https://bots.example.com/app/auth")
        #expect(redirect.callback == .https(host: "bots.example.com", path: "/app/auth"))
        #expect(redirect.scheme == "https")
    }

    @Test(arguments: [
        "", "not a url", "http://bots.example.com/auth", "https://bots.example.com", "https://bots.example.com/",
        "https://bots.example.com:8443/auth", "https://BOTS.example.com/auth", "superbot://auth?x=1",
        "superbot://auth#frag", "superbot://user@auth", "SuperBot://auth", "javascript:alert(1)", "file:///tmp/x",
        "data:text/plain,hi", "1bad://auth",
    ])
    func redirectsBotdWouldRefuseAreRefusedHere(uri: String) {
        #expect(throws: SignInError.self) { try SignInRedirect(uri) }
    }
}

@Suite struct CallbackTests {
    let redirect = try! SignInRedirect("superbot://auth")
    let state = SignInState(random: CountingRandom(seed: 1))

    func parse(_ text: String) throws(SignInError) -> AuthorizationCallback {
        try AuthorizationCallback.parse(URL(string: text)!, redirect: redirect, state: state)
    }

    @Test func aCodeWithThisStateIsAccepted() throws {
        #expect(try parse("superbot://auth?code=sbh_abc&state=\(state.value)") == .code("sbh_abc"))
        #expect(try parse("superbot://auth?state=\(state.value)&code=sbh_abc&extra=1") == .code("sbh_abc"))
    }

    @Test func percentEncodingIsDecoded() throws {
        let encoded = state.value.replacingOccurrences(of: "A", with: "%41")
        #expect(try parse("superbot://auth?code=sbh%5Fabc&state=\(encoded)") == .code("sbh_abc"))
    }

    @Test(arguments: [
        "otherapp://auth?code=sbh_abc&state=S",
        "superbot://authx?code=sbh_abc&state=S",
        "superbot://auth/extra?code=sbh_abc&state=S",
        "superbot://other?code=sbh_abc&state=S",
        "superbot://auth",
    ])
    func anotherRedirectIsRefused(text: String) {
        #expect(throws: SignInError.callbackRejected(.wrongRedirect)) {
            try parse(text.replacingOccurrences(of: "=S", with: "=\(state.value)"))
        }
    }

    @Test func theStateIsCheckedBeforeAnythingElse() {
        #expect(throws: SignInError.callbackRejected(.missingState)) { try parse("superbot://auth?code=sbh_abc") }
        let other = SignInState(random: CountingRandom(seed: 99)).value
        #expect(throws: SignInError.callbackRejected(.stateMismatch)) {
            try parse("superbot://auth?code=sbh_abc&state=\(other)")
        }
        #expect(throws: SignInError.callbackRejected(.stateMismatch)) {
            try parse("superbot://auth?error=sso_unavailable&state=\(other)")
        }
        #expect(throws: SignInError.callbackRejected(.stateMismatch)) {
            try parse("superbot://auth?code=sbh_abc&state=\(state.value.dropLast())")
        }
    }

    @Test func aProviderErrorWithThisStateIsReported() throws {
        #expect(try parse("superbot://auth?error=sso_unavailable&state=\(state.value)") == .error("sso_unavailable"))
        #expect(try parse("superbot://auth?error=%3Cscript%3E&state=\(state.value)") == .error("sso_failed"))
    }

    @Test(arguments: [
        "superbot://auth?code=sbh_a&code=sbh_b&state=STATE",
        "superbot://auth?code=sbh_a&state=STATE&state=STATE",
        "superbot://auth?code=sbh_a&error=sso_failed&state=STATE",
    ])
    func ambiguousCallbacksAreRefused(text: String) {
        #expect(throws: SignInError.callbackRejected(.ambiguous)) {
            try parse(text.replacingOccurrences(of: "STATE", with: state.value))
        }
    }

    @Test(arguments: ["abc", "sbh_" + String(repeating: "x", count: 125), "sbh_a%20b", "sbs_token"])
    func onlyBotdOneUseCodesAreAccepted(code: String) {
        #expect(throws: SignInError.callbackRejected(.malformedCode)) {
            try parse("superbot://auth?code=\(code)&state=\(state.value)")
        }
    }

    @Test func malformedQueriesAreRefused() {
        #expect(throws: SignInError.callbackRejected(.missingCode)) { try parse("superbot://auth?state=\(state.value)") }
        #expect(throws: SignInError.callbackRejected(.malformedQuery)) {
            try parse("superbot://auth?code=sbh_a&state=\(state.value)#frag")
        }
        #expect(throws: SignInError.callbackRejected(.malformedQuery)) { try parse("superbot://auth#code=sbh_a") }
        #expect(throws: SignInError.callbackRejected(.malformedQuery)) {
            try parse("superbot://auth?code&state=\(state.value)")
        }
    }
}
