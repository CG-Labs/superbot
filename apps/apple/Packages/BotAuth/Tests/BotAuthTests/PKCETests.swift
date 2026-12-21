@testable import BotAuth
import Testing

@Suite struct PKCETests {
    @Test func theChallengeIsRFC7636sS256() {
        // RFC 7636, appendix B.
        #expect(
            PKCE.challenge(for: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
                == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    }

    @Test func aVerifierIs32RandomBytesAsBase64URL() throws {
        let pkce = PKCE(random: CountingRandom())
        let verifier = try #require(pkce.verifier.reveal())
        #expect(verifier == Base64URL.encode(Array(0..<32)))
        #expect(verifier.count == 43)
        #expect(PKCE.isValidVerifier(verifier))
        #expect(PKCE.isValidChallenge(pkce.challenge))
        #expect(pkce.challenge == PKCE.challenge(for: verifier))
        #expect(PKCE.method == "S256")
    }

    @Test func everyAttemptGetsItsOwnVerifierAndState() {
        let one = PKCE()
        let two = PKCE()
        #expect(one.verifier.reveal() != two.verifier.reveal())
        #expect(one.challenge != two.challenge)
        #expect(SignInState() != SignInState())
    }

    @Test func theVerifierNeverPrintsAndIsWipedOnRequest() throws {
        let pkce = PKCE(random: CountingRandom(seed: 7))
        let verifier = try #require(pkce.verifier.reveal())
        var dumped = ""
        dump(pkce, to: &dumped)
        for text in [String(describing: pkce), String(reflecting: pkce), dumped] {
            #expect(!text.contains(verifier))
        }
        pkce.verifier.wipe()
        #expect(pkce.verifier.reveal() == nil)
        #expect(pkce.verifier.isWiped)
    }

    @Test func theStateIsAtLeast128BitsAndComparedExactly() {
        let state = SignInState(random: CountingRandom(seed: 3))
        #expect(state.value.count == 43)
        #expect(SignInState.isValid(state.value))
        #expect(state.matches(state.value))
        #expect(!state.matches(String(state.value.dropLast())))
        #expect(!state.matches(state.value + "A"))
        #expect(!state.matches(""))
        #expect(!String(describing: state).contains(state.value))
    }

    @Test(arguments: [
        (String(repeating: "a", count: 42), false),
        (String(repeating: "a", count: 43), true),
        (String(repeating: "a", count: 128), true),
        (String(repeating: "a", count: 129), false),
        (String(repeating: "a", count: 42) + "+", false),
        (String(repeating: "a", count: 42) + "~", true),
    ])
    func verifiersFollowRFC7636(verifier: String, valid: Bool) {
        #expect(PKCE.isValidVerifier(verifier) == valid)
    }

    @Test(arguments: [
        (String(repeating: "a", count: 21), false),
        (String(repeating: "a", count: 22), true),
        (String(repeating: "a", count: 128), true),
        (String(repeating: "a", count: 129), false),
        (String(repeating: "a", count: 30) + "/", false),
    ])
    func statesFollowBotdsRule(state: String, valid: Bool) {
        #expect(SignInState.isValid(state) == valid)
    }

    @Test func challengesMustBeA32ByteDigest() {
        #expect(!PKCE.isValidChallenge("short"))
        #expect(!PKCE.isValidChallenge(String(repeating: "A", count: 42) + "+"))
        #expect(PKCE.isValidChallenge(Base64URL.encode([UInt8](repeating: 9, count: 32))))
    }

    @Test func base64URLRoundTripsEveryLength() {
        for length in 0...40 {
            let bytes = (0..<length).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 250) }
            let text = Base64URL.encode(bytes)
            #expect(!text.contains("=") && !text.contains("+") && !text.contains("/"))
            #expect(Base64URL.decode(text) == bytes)
        }
        #expect(Base64URL.decode("a") == nil)
        #expect(Base64URL.decode("ab+c") == nil)
    }

    @Test func theSystemSourceGivesTheBytesAskedFor() {
        #expect(SystemSecureRandom().bytes(32).count == 32)
        #expect(SystemSecureRandom().bytes(32) != SystemSecureRandom().bytes(32))
    }
}
