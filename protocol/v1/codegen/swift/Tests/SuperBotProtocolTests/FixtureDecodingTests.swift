import Foundation
import XCTest

@testable import SuperBotProtocol

/// Every body and SSE record in the canonical fixtures decodes through the generated types.
final class FixtureDecodingTests: XCTestCase {
    private let protocolDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("../../../..")
        .standardized

    private var fixtures: URL { protocolDir.appendingPathComponent("fixtures") }

    private func decode<T: Decodable>(_ type: T.Type, _ value: Any, _ what: String) throws {
        let data = try JSONSerialization.data(withJSONObject: value)
        do {
            _ = try JSONDecoder().decode(type, from: data)
        } catch {
            XCTFail("\(what): \(error)")
        }
    }

    func testCanonicalFixturesDecode() throws {
        let files = try FileManager.default.contentsOfDirectory(at: fixtures, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" && $0.lastPathComponent != "fixture.schema.json" }
        XCTAssertGreaterThanOrEqual(files.count, 7, "M1 to M5, Q20 and Q21")
        var decoded = 0
        for file in files {
            let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
            let steps = try XCTUnwrap(fixture["steps"] as? [[String: Any]])
            for (i, step) in steps.enumerated() {
                let at = "\(file.lastPathComponent) step \(i)"
                for var record in step["sse"] as? [[String: Any]] ?? [] {
                    record.removeValue(forKey: "delivery")
                    try decode(Components.Schemas.SseRecord.self, record, at)
                    decoded += 1
                }
                guard let request = step["request"] as? [String: Any],
                      let response = step["response"] as? [String: Any],
                      let path = request["path"] as? String,
                      let status = response["status"] as? Int
                else { continue }
                if let body = request["body"], path == "/api/v1/commands" {
                    try decode(Components.Schemas.Command.self, body, "\(at) request")
                    decoded += 1
                }
                guard let body = response["body"] else { continue }
                switch (path, status) {
                case ("/api/protocol", 200):
                    try decode(Components.Schemas.ProtocolInfo.self, body, at)
                case ("/api/v1/snapshot", 200):
                    try decode(Components.Schemas.Snapshot.self, body, at)
                case ("/api/v1/capabilities", 200):
                    try decode(Components.Schemas.Capabilities.self, body, at)
                case (_, 200) where path.hasPrefix("/api/v1/replies/"):
                    try decode(Components.Schemas.ReplyState.self, body, at)
                case (_, 200) where path.hasPrefix("/api/v1/history"):
                    try decode(Components.Schemas.HistoryPage.self, body, at)
                case (_, 200) where path.hasPrefix("/api/v1/commands"), ("/api/v1/commands", 202):
                    try decode(Components.Schemas.Receipt.self, body, at)
                case ("/api/v1/commands", 409):
                    try decode(Components.Schemas.CommandRejection.self, body, at)
                case (_, 201):
                    try decode(Components.Schemas.Challenge.self, body, at)
                case (_, 410) where path.hasPrefix("/api/v1/events"):
                    try decode(Components.Schemas.ResnapshotRequired.self, body, at)
                case (_, 426):
                    try decode(Components.Schemas.UpdateRequired.self, body, at)
                default:
                    try decode(Components.Schemas.BasicError.self, body, at)
                }
                decoded += 1
            }
        }
        XCTAssertGreaterThan(decoded, 100)
    }

    func testProtocolVersionMatchesTheContract() throws {
        let spec = try String(contentsOf: protocolDir.appendingPathComponent("openapi.yaml"), encoding: .utf8)
        let lines = spec.split(separator: "\n", omittingEmptySubsequences: false)
        let info = try XCTUnwrap(lines.firstIndex(of: "info:"), "openapi.yaml has an info block")
        let line = try XCTUnwrap(lines[info...].first { $0.hasPrefix("  version:") }, "info.version")
        let version = line.dropFirst("  version:".count).trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
        XCTAssertEqual(superBotProtocolVersion, version, "ProtocolVersion.swift follows info.version")
    }
}
