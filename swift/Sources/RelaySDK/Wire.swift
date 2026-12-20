import CryptoKit
import Foundation
import Synchronization

public enum RelayKind: UInt8, Sendable {
    case handshake = 1, data, close
}

public enum RelayEnvelope {
    private static func header(from: Data, to: Data, kind: RelayKind) throws -> Data {
        guard from.count == 32, to.count == 32 else { throw RelayError.invalidMessage }
        return to + from + Data([kind.rawValue, 0, 0, 0, 0, 0])
    }

    public static func encode(_ payload: Data, from: Data, to: Data, kind: RelayKind) throws -> Data {
        guard let length = UInt16(exactly: payload.count), kind != .close || length == 0 else {
            throw RelayError.invalidMessage
        }
        return try header(from: from, to: to, kind: kind)
            + Data([UInt8(length >> 8), UInt8(truncatingIfNeeded: length)]) + payload
    }

    public static func open(_ frame: Data, from: Data, to: Data, kind: RelayKind) throws -> Data {
        guard frame.count >= 72, try frame.prefix(70) == header(from: from, to: to, kind: kind) else {
            throw RelayError.invalidMessage
        }
        let length = frame.dropFirst(70).prefix(2).reduce(0) { ($0 << 8) | Int($1) }
        guard frame.count == 72 + length, kind != .close || length == 0 else { throw RelayError.invalidMessage }
        return Data(frame.dropFirst(72))
    }
}

func hexadecimal(_ data: Data) -> String {
    let digits = Array("0123456789abcdef".utf8)
    return String(decoding: data.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] }, as: UTF8.self)
}

/// Decodes lowercase hex, of exactly `count` bytes when given.
func bytes(hexadecimal text: String?, count: Int? = nil) throws -> Data {
    let digits = Array((text ?? "").utf8)
    guard text != nil, digits.count.isMultiple(of: 2), count.map({ digits.count == 2 * $0 }) ?? true else {
        throw RelayError.invalidMessage
    }
    func value(_ digit: UInt8) throws -> UInt8 {
        switch digit {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
        default: throw RelayError.invalidMessage
        }
    }
    return try Data(stride(from: 0, to: digits.count, by: 2).map { try value(digits[$0]) << 4 | value(digits[$0 + 1]) })
}

private func control(_ message: URLSessionWebSocketTask.Message) throws -> [String: String] {
    let tokens = /"(?:[^"\\]|\\.)*"|:/.matchingSemantics(.unicodeScalar)
    guard case .string(let text) = message,
          let fields = try? JSONDecoder().decode([String: String].self, from: Data(text.utf8)),
          text.matches(of: tokens).filter({ $0.output == ":" }).count == fields.count
    else { throw RelayError.invalidMessage }
    if fields["type"] == "error", fields.count == 2, let code = fields["code"] { throw RelayError.rejected(code) }
    return fields
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

public final class RelaySocket: Sendable {
    private let session: URLSession
    private let socket: URLSessionWebSocketTask
    /// Set once a v1 node answers `ready`, with the number of list requests it has yet to answer.
    let lists = Mutex<(store: RelayListStore, unanswered: Int)?>(nil)

    var isOpen: Bool { socket.state == .running }

    /// Opens the WebSocket; the caller authenticates.
    init(url: URL, maximumMessageSize: Int) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCredentialStorage = nil
        configuration.httpCookieStorage = nil
        session = URLSession(configuration: configuration, delegate: NoRedirect(), delegateQueue: nil)
        socket = session.webSocketTask(with: url)
        socket.maximumMessageSize = maximumMessageSize
        socket.resume()
    }

    public static func connect(to url: URL, signedBy signer: Curve25519.Signing.PrivateKey) async throws -> RelaySocket {
        let tls = url.scheme == "wss" && (url.port == nil || url.port == 443)
        let loopback = url.scheme == "ws" && ["127.0.0.1", "::1", "[::1]"].contains(url.host() ?? "")
        guard tls || loopback, url.path(percentEncoded: true) == "/v1/connect", url.host() != nil,
              url.query() == nil, url.fragment() == nil, url.user() == nil, url.password() == nil
        else { throw RelayError.invalidMessage }
        let connection = RelaySocket(url: url, maximumMessageSize: 72 + 65_535)
        do {
            let message = try await control(connection.socket.receive())
            guard message["type"] == "challenge", message.count == 2, let nonce = message["challenge"] else {
                throw RelayError.invalidMessage
            }
            let id = endpointID(signer.publicKey)
            let body = try Data("relay-v0/connect\0".utf8) + id + bytes(hexadecimal: nonce, count: 32)
            let authentication = try JSONEncoder().encode([
                "type": "authenticate", "endpoint_id": hexadecimal(id),
                "signature": hexadecimal(signer.signature(for: body)),
            ])
            try await connection.socket.send(.string(String(decoding: authentication, as: UTF8.self)))
            guard try await control(connection.socket.receive()) == ["type": "ready"] else { throw RelayError.invalidMessage }
            return connection
        } catch {
            connection.close()
            throw error
        }
    }

    public func send(_ envelope: Data) async throws { try await send(.data(envelope)) }

    public func receive() async throws -> Data {
        guard case .data(let envelope) = try await receiveMessage() else { throw RelayError.invalidMessage }
        return envelope
    }

    public func send(_ message: URLSessionWebSocketTask.Message) async throws { try await socket.send(message) }

    /// Sends without waiting, in call order. A failed send is not reported.
    func enqueue(_ message: URLSessionWebSocketTask.Message) { socket.send(message) { _ in } }

    /// Keep receiving on a v1 connection: the node's signed lists are read and saved here, not returned.
    public func receiveMessage() async throws -> URLSessionWebSocketTask.Message {
        while true {
            let message = try await socket.receive()
            guard case .string(let text) = message, takesListMessage(text) else { return message }
        }
    }

    public func close() {
        socket.cancel(with: .normalClosure, reason: nil)
        session.finishTasksAndInvalidate()
    }

    deinit { close() }
}
