import BotAPI
import Foundation
import Testing

@Suite struct ServerEndpointTests {
    @Test func normalisesTheOrigin() throws {
        let endpoint = try ServerEndpoint("  HTTPS://Bots.Example.com:443/ ")
        #expect(endpoint.id.origin == "https://bots.example.com")
        #expect(endpoint.baseURL.absoluteString == "https://bots.example.com")
    }

    @Test func keepsANonDefaultPort() throws {
        #expect(try ServerEndpoint("https://bots.example.com:8443").id.origin == "https://bots.example.com:8443")
    }

    @Test func differentPortsAreDifferentServers() throws {
        let a = try ServerEndpoint("https://bots.example.com")
        let b = try ServerEndpoint("https://bots.example.com:8443")
        #expect(a.id != b.id)
    }

    @Test(arguments: ["http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000"])
    func allowsPlainHTTPOnlyToLoopback(_ url: String) throws {
        #expect(throws: Never.self) { try ServerEndpoint(url) }
    }

    @Test func refusesPlainHTTPOverTheNetwork() {
        #expect(throws: ServerEndpointError.insecureScheme("http")) {
            try ServerEndpoint("http://bots.example.com")
        }
    }

    @Test(arguments: [
        "http://127.attacker.example", "http://127.0.0.1.attacker.example", "http://127.0.0.256",
        "http://localhost.attacker.example",
    ])
    func refusesPlainHTTPToHostsThatOnlyLookLikeLoopback(_ url: String) {
        #expect(throws: ServerEndpointError.insecureScheme("http")) { try ServerEndpoint(url) }
        let saved = Data("\"\(url)\"".utf8)
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(ServerEndpoint.self, from: saved) }
    }

    @Test func refusesOtherSchemes() {
        #expect(throws: ServerEndpointError.insecureScheme("ftp")) {
            try ServerEndpoint("ftp://bots.example.com")
        }
    }

    @Test func refusesCredentialsInTheURL() {
        #expect(throws: ServerEndpointError.credentialsInURL) {
            try ServerEndpoint("https://user:secret@bots.example.com")
        }
    }

    @Test(arguments: ["https://bots.example.com/app/", "https://bots.example.com/?a=1", "https://bots.example.com/#x"])
    func refusesPathsQueriesAndFragments(_ url: String) {
        #expect(throws: ServerEndpointError.unexpectedPath) { try ServerEndpoint(url) }
    }

    @Test(arguments: ["", "bots.example.com", "https://"])
    func refusesWhatIsNotAServerURL(_ url: String) {
        #expect(throws: ServerEndpointError.self) { try ServerEndpoint(url) }
    }

    @Test func roundTripsThroughCodableAsItsOrigin() throws {
        let endpoint = try ServerEndpoint("https://bots.example.com")
        let data = try JSONEncoder().encode(endpoint)
        #expect(try JSONDecoder().decode(String.self, from: data) == "https://bots.example.com")
        #expect(try JSONDecoder().decode(ServerEndpoint.self, from: data) == endpoint)
    }

    @Test func checksSavedEndpointsAgainWhenDecoding() {
        let tampered = Data(#""http://bots.example.com""#.utf8)
        #expect(throws: DecodingError.self) {
            try JSONDecoder().decode(ServerEndpoint.self, from: tampered)
        }
    }
}
