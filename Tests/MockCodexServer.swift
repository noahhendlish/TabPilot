// In-process mock of the Codex App Server (WebSocket + JSON-RPC) for protocol tests.
// Listens on 127.0.0.1 on a random free port. No real model is ever contacted.
import Foundation
import Network

final class MockCodexServer {
    /// Decides what the server does after `turn/start`. Receives the prompt text and the number of tabs in it.
    enum TurnBehavior {
        /// Streams `text` as one agent message delta, then `turn/completed` with the given status.
        case reply(String, status: String = "completed", delay: TimeInterval = 0)
        /// Never completes the turn.
        case hang
        /// Closes the connection.
        case drop
    }

    private(set) var port: UInt16 = 0
    /// Every JSON-RPC method received, in order, with the connection number.
    private(set) var log: [(conn: Int, method: String, params: [String: Any])] = []
    var modelListResult: [String: Any] = ["data": []]
    var failModelList = false
    var turn: (_ prompt: String, _ tabCount: Int) -> TurnBehavior = { _, n in
        .reply(MockCodexServer.clusterJSON([("Alpha", Array(0..<n))]))
    }

    private let listener: NWListener
    private let queue = DispatchQueue(label: "mock-codex")
    private var connections = 0

    init() throws {
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { if case .ready = $0 { ready.signal() } }
        listener.newConnectionHandler = { [weak self] c in self?.accept(c) }
        listener.start(queue: queue)
        _ = ready.wait(timeout: .now() + 5)
        port = listener.port?.rawValue ?? 0
    }

    func stop() { listener.cancel() }

    func methods(_ name: String) -> Int { queue.sync { log.filter { $0.method == name }.count } }
    var connectionCount: Int { queue.sync { connections } }

    static func clusterJSON(_ clusters: [(String, [Int])]) -> String {
        let body = clusters.map { name, idx in
            "{\"name\":\"\(name)\",\"description\":\"About \(name)\",\"tabIndices\":[\(idx.map(String.init).joined(separator: ","))]}"
        }.joined(separator: ",")
        return "{\"clusters\":[\(body)]}"
    }

    // MARK: Connection handling (runs on `queue`)

    private func accept(_ c: NWConnection) {
        connections += 1
        let n = connections
        c.start(queue: queue)
        var buffer = Data()
        var upgraded = false
        func receive() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, done, err in
                guard let self else { return }
                if let data { buffer.append(data) }
                if !upgraded, let end = buffer.range(of: Data("\r\n\r\n".utf8)) {
                    let head = String(decoding: buffer[..<end.lowerBound], as: UTF8.self)
                    buffer.removeSubrange(..<end.upperBound)
                    upgraded = true
                    self.handshake(c, head)
                }
                if upgraded { self.frames(&buffer, c, n) }
                if done || err != nil { return }
                receive()
            }
        }
        receive()
    }

    private func handshake(_ c: NWConnection, _ head: String) {
        let key = head.split(separator: "\r\n").first { $0.lowercased().hasPrefix("sec-websocket-key:") }
            .map { $0.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: .whitespaces) } ?? ""
        let accept = Data(sha1(Array((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))).base64EncodedString()
        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: \(accept)\r\n\r\n"
        c.send(content: Data(resp.utf8), completion: .contentProcessed { _ in })
    }

    private func frames(_ buf: inout Data, _ c: NWConnection, _ n: Int) {
        while buf.count >= 2 {
            let b = [UInt8](buf.prefix(14))
            let op = b[0] & 0x0F
            var len = Int(b[1] & 0x7F)
            var off = 2
            if len == 126 { guard b.count >= 4 else { return }; len = Int(b[2]) << 8 | Int(b[3]); off = 4 }
            else if len == 127 { guard b.count >= 10 else { return }; len = (2..<10).reduce(0) { $0 << 8 | Int(b[$1]) }; off = 10 }
            let masked = b[1] & 0x80 != 0
            guard buf.count >= off + (masked ? 4 : 0) + len else { return }
            let all = [UInt8](buf)
            let mask = masked ? Array(all[off..<off + 4]) : [0, 0, 0, 0]
            if masked { off += 4 }
            let payload = (0..<len).map { all[off + $0] ^ mask[$0 % 4] }
            buf.removeSubrange(..<(off + len))
            if op == 0x8 { c.cancel(); return }
            if op == 0x1, let obj = try? JSONSerialization.jsonObject(with: Data(payload)) as? [String: Any] {
                handle(obj, c, n)
            }
        }
    }

    private func send(_ c: NWConnection, _ obj: [String: Any]) {
        guard let p = try? JSONSerialization.data(withJSONObject: obj) else { return }
        var f = Data([0x81])
        if p.count < 126 { f.append(UInt8(p.count)) }
        else if p.count < 65536 { f.append(126); f.append(UInt8(p.count >> 8)); f.append(UInt8(p.count & 0xFF)) }
        else { f.append(127); for i in (0..<8).reversed() { f.append(UInt8((p.count >> (i * 8)) & 0xFF)) } }
        f.append(p)
        c.send(content: f, completion: .contentProcessed { _ in })
    }

    private func handle(_ msg: [String: Any], _ c: NWConnection, _ n: Int) {
        guard let method = msg["method"] as? String else { return }  // replies from the client are ignored
        let params = msg["params"] as? [String: Any] ?? [:]
        log.append((n, method, params))
        let id = msg["id"] ?? 0
        switch method {
        case "initialize":
            send(c, ["id": id, "result": [:] as [String: Any]])
        case "model/list":
            if failModelList { send(c, ["id": id, "error": ["code": -32601, "message": "no"]]) }
            else { send(c, ["id": id, "result": modelListResult]) }
        case "thread/start":
            send(c, ["id": id, "result": ["thread": ["id": "thread-\(n)"]]])
        case "turn/start":
            send(c, ["id": id, "result": ["turn": ["id": "turn-\(n)", "status": "inProgress", "items": []]]])
            let text = ((params["input"] as? [[String: Any]])?.first?["text"] as? String) ?? ""
            let tabCount = text.split(separator: "\n").filter {
                $0.trimmingCharacters(in: .whitespaces).range(of: #"^\[\d+\] "#, options: .regularExpression) != nil
            }.count
            switch turn(text, tabCount) {
            case .hang: break
            case .drop: c.cancel()
            case let .reply(body, status, delay):
                queue.asyncAfter(deadline: .now() + delay) { [weak self] in
                    guard let self else { return }
                    self.send(c, ["method": "item/agentMessage/delta", "params": ["delta": body]])
                    var turnObj: [String: Any] = ["id": "turn-\(n)", "status": status, "items": []]
                    if status == "failed" { turnObj["error"] = ["message": "mock failure"] }
                    self.send(c, ["method": "turn/completed", "params": ["threadId": "thread-\(n)", "turn": turnObj]])
                }
            }
        default:
            break
        }
    }
}

/// Minimal SHA-1 for the WebSocket handshake (test-only).
private func sha1(_ message: [UInt8]) -> [UInt8] {
    var h: [UInt32] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    var m = message
    let ml = UInt64(message.count) * 8
    m.append(0x80)
    while m.count % 64 != 56 { m.append(0) }
    for i in (0..<8).reversed() { m.append(UInt8((ml >> (UInt64(i) * 8)) & 0xFF)) }
    func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
    for chunk in stride(from: 0, to: m.count, by: 64) {
        var w = (0..<16).map { i -> UInt32 in
            (0..<4).reduce(UInt32(0)) { $0 << 8 | UInt32(m[chunk + i * 4 + $1]) }
        }
        for i in 16..<80 { w.append(rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1)) }
        var (a, b, c, d, e) = (h[0], h[1], h[2], h[3], h[4])
        for i in 0..<80 {
            let (f, k): (UInt32, UInt32) = i < 20 ? ((b & c) | (~b & d), 0x5A827999)
                : i < 40 ? (b ^ c ^ d, 0x6ED9EBA1)
                : i < 60 ? ((b & c) | (b & d) | (c & d), 0x8F1BBCDC)
                : (b ^ c ^ d, 0xCA62C1D6)
            let t = rotl(a, 5) &+ f &+ e &+ k &+ w[i]
            (e, d, c, b, a) = (d, c, rotl(b, 30), a, t)
        }
        h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d; h[4] = h[4] &+ e
    }
    return h.flatMap { v in (0..<4).map { UInt8((v >> (24 - UInt32($0) * 8)) & 0xFF) } }
}

/// Runs the main run loop until `condition` holds or `timeout` passes. Returns whether it held.
@discardableResult
func waitUntil(_ timeout: TimeInterval = 5, _ condition: () -> Bool) -> Bool {
    let end = Date().addingTimeInterval(timeout)
    while !condition() && Date() < end {
        RunLoop.main.run(until: Date().addingTimeInterval(0.01))
    }
    return condition()
}
