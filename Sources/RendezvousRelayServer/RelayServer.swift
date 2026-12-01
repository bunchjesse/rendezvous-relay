import Crypto
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import Foundation
import NIOCore
import NIOPosix
import NIOConcurrencyHelpers
import RendezvousRelayProtocol

/// Limits and timings for a ``RelayServer``.
public struct RelayServerConfiguration: Sendable {
    /// Address to listen on, or nil for every interface: IPv6 and IPv4
    /// where the system has IPv6 (`::`), IPv4 alone where it doesn't.
    public var host: String?
    /// Port to listen on; 0 picks a free one.
    public var port: Int
    /// The namespaces the relay serves, or nil to serve any. Requests in any
    /// other namespace are refused with ``RelayRefusal/namespaceNotAllowed``.
    public var allowedNamespaces: Set<String>?
    /// Most connections served at once. Later ones are refused with
    /// ``RelayRefusal/busy`` and closed.
    public var maxConnections: Int
    /// Most connections served at once from one IPv4 address or IPv6 /64,
    /// the block one IPv6 subscriber typically holds. Behind NAT or a proxy
    /// that hides clients' addresses, those clients share the limit; a
    /// connection past it is refused with ``RelayRefusal/busy`` and closed.
    public var maxConnectionsPerAddress: Int
    /// Most sessions one host may have waiting to be accepted.
    public var maxPendingSessionsPerHost: Int
    /// How long a connection may take to send its request (and a host its proof).
    public var requestTimeout: TimeAmount
    /// How long a host has to accept a session.
    public var sessionTimeout: TimeAmount
    /// How often the relay pings each host's control connection. Must stay
    /// below the host's ``RelayHost/controlTimeout`` (50 s).
    public var pingInterval: TimeAmount
    /// How long a control connection may stay silent before the relay drops it.
    public var controlTimeout: TimeAmount
    /// How long a spliced session may stay half-closed after one side sends
    /// EOF before the relay closes both sides.
    public var halfCloseTimeout: TimeAmount
    /// Receives one line per notable event: listening, hosts registering
    /// and leaving, refused namespaces.
    public var log: @Sendable (String) -> Void

    /// Creates a configuration with production defaults.
    public init(
        host: String? = nil,
        port: Int = RelayFrame.defaultPort,
        allowedNamespaces: Set<String>? = nil,
        maxConnections: Int = 4096,
        maxConnectionsPerAddress: Int = 64,
        maxPendingSessionsPerHost: Int = 32,
        requestTimeout: TimeAmount = .seconds(10),
        sessionTimeout: TimeAmount = .seconds(10),
        pingInterval: TimeAmount = .seconds(20),
        controlTimeout: TimeAmount = .seconds(60),
        halfCloseTimeout: TimeAmount = .seconds(30),
        log: @escaping @Sendable (String) -> Void = RelayServerConfiguration.standardErrorLog
    ) {
        self.host = host
        self.port = port
        self.allowedNamespaces = allowedNamespaces
        self.maxConnections = maxConnections
        self.maxConnectionsPerAddress = maxConnectionsPerAddress
        self.maxPendingSessionsPerHost = maxPendingSessionsPerHost
        self.requestTimeout = requestTimeout
        self.sessionTimeout = sessionTimeout
        self.pingInterval = pingInterval
        self.controlTimeout = controlTimeout
        self.halfCloseTimeout = halfCloseTimeout
        self.log = log
    }

    /// Writes each line to standard error behind an ISO 8601 timestamp.
    public static let standardErrorLog: @Sendable (String) -> Void = { message in
        let line = "\(Date().formatted(.iso8601)) \(message)\n"
        FileHandle.standardError.write(Data(line.utf8))
    }
}

/// A rendezvous that joins a client's TCP connection to a host that can't
/// be reached directly.
///
/// Hosts keep a control connection open, registered under their endpoint ID
/// after proving they own its key. A client asks for a host by endpoint ID;
/// the relay tells the host over its control connection, the host opens a
/// second connection to take the session, and the relay copies bytes between
/// the two. The relay never reads those bytes: applications are expected to
/// authenticate and encrypt them end to end, so the relay sees only who talks
/// to whom, and can only refuse service.
public final class RelayServer: Sendable {
    /// An accepted connection, read and written asynchronously.
    private typealias Connection = NIOAsyncChannel<ByteBuffer, ByteBuffer>
    /// The writing half of a ``Connection``.
    private typealias Outbound = NIOAsyncChannelOutboundWriter<ByteBuffer>

    /// Longest namespace the relay accepts, in UTF-8 bytes.
    static let maxNamespaceLength = RelayFrame.maxNamespaceLength

    /// Limits and timings.
    private let configuration: RelayServerConfiguration
    /// The event loops the relay's connections run on.
    private let group: any EventLoopGroup
    /// Connections, registered hosts, and pending sessions.
    private let state = NIOLockedValueBox(State())

    /// Creates a relay. Call ``run(onBound:)`` to serve.
    public init(configuration: RelayServerConfiguration = RelayServerConfiguration(), group: any EventLoopGroup = MultiThreadedEventLoopGroup.singleton) {
        self.configuration = configuration
        self.group = group
    }

    /// Serves until the calling task is cancelled. `onBound` receives the
    /// bound port once the relay is listening.
    public func run(onBound: @Sendable (Int) -> Void = { _ in }) async throws {
        let server: NIOAsyncChannel<Connection, Never>
        if let host = configuration.host {
            server = try await bind(host: host)
        } else {
            do {
                server = try await bind(host: "::")
            } catch let error as IOError where Self.isIPv6Unavailable(error) {
                // Docker's default networks have no IPv6.
                server = try await bind(host: "0.0.0.0")
            }
        }
        let port = server.channel.localAddress?.port ?? configuration.port
        onBound(port)
        let namespaces = configuration.allowedNamespaces.map { $0.sorted().joined(separator: ", ") } ?? "any namespace"
        configuration.log("Listening on \(server.channel.localAddress?.ipAddress ?? "?") port \(port), serving \(namespaces)")

        var acceptFailure: (any Error)?
        try await withTaskCancellationHandler {
            try await server.executeThenClose { connections in
                await withDiscardingTaskGroup { group in
                    do {
                        for try await connection in connections {
                            let address = Self.limitKey(for: connection.channel.remoteAddress)
                            guard admitConnection(from: address) else {
                                // An `NIOAsyncChannel` must go through
                                // `executeThenClose`: dropping it deinits its
                                // outbound writer unfinished, which traps the
                                // process. A failure below just means the peer
                                // is gone, as in `serve`.
                                group.addTask {
                                    // Bound the wait: a peer that never reads
                                    // its refusal can't hold this task past
                                    // the request deadline.
                                    let deadline = connection.channel.eventLoop.scheduleTask(in: self.configuration.requestTimeout) {
                                        connection.channel.close(promise: nil)
                                    }
                                    defer { deadline.cancel() }
                                    try? await connection.executeThenClose { _, outbound in
                                        try await Self.send(.refused(.busy), to: outbound)
                                    }
                                }
                                continue
                            }
                            group.addTask {
                                await self.serve(connection)
                                self.releaseConnection(from: address)
                            }
                        }
                    } catch is CancellationError {
                        // Normal shutdown.
                    } catch {
                        configuration.log("Stopped accepting: \(error)")
                        acceptFailure = error
                    }
                    group.cancelAll()
                }
            }
        } onCancel: {
            server.channel.close(promise: nil)
        }
        if let acceptFailure, !Task.isCancelled {
            throw acceptFailure
        }
    }

    /// Whether a bind error on `::` means the host lacks IPv6 support rather
    /// than a real conflict like `EADDRINUSE` or `EACCES`.
    private static func isIPv6Unavailable(_ error: IOError) -> Bool {
        error.errnoCode == EAFNOSUPPORT || error.errnoCode == EADDRNOTAVAIL || error.errnoCode == EPROTONOSUPPORT
    }

    /// Listens on `host` and the configured port.
    private func bind(host: String) async throws -> NIOAsyncChannel<Connection, Never> {
        let log = configuration.log
        return try await ServerBootstrap(group: group)
            .serverChannelOption(.backlog, value: 256)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .serverChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    try channel.pipeline.syncOperations.addHandler(TransientAcceptErrorHandler(log: log))
                }
            }
            .bind(host: host, port: configuration.port) { [configuration] channel in
                channel.eventLoop.makeCompletedFuture {
                    Self.tune(channel, log: configuration.log)
                    return try Connection(
                        wrappingChannelSynchronously: channel,
                        configuration: .init(isOutboundHalfClosureEnabled: true)
                    )
                }
            }
    }

    /// Options the platform refused, each logged once.
    private static let refusedOptions = NIOLockedValueBox<Set<String>>([])

    /// Applies the socket options the relay prefers. They only tune
    /// performance and dead-peer detection, so one the platform refuses is
    /// logged and skipped: as `childChannelOption`s, a failure would end the
    /// whole accept loop.
    private static func tune(_ channel: any Channel, log: @Sendable (String) -> Void) {
        let options = channel.syncOptions
        var settings: [(String, () throws -> Void)] = [
            ("allowRemoteHalfClosure", { try options?.setOption(.allowRemoteHalfClosure, value: true) }),
            ("TCP_NODELAY", { try options?.setOption(.socketOption(.tcp_nodelay), value: 1) }),
            ("SO_KEEPALIVE", { try options?.setOption(.socketOption(.so_keepalive), value: 1) }),
        ]
        #if canImport(Darwin)
        settings.append(("TCP_KEEPALIVE", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPALIVE)), value: 60) }))
        settings.append(("TCP_KEEPINTVL", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPINTVL)), value: 15) }))
        settings.append(("TCP_KEEPCNT", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPCNT)), value: 4) }))
        #elseif canImport(Glibc)
        settings.append(("TCP_KEEPIDLE", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPIDLE)), value: 60) }))
        settings.append(("TCP_KEEPINTVL", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPINTVL)), value: 15) }))
        settings.append(("TCP_KEEPCNT", { try options?.setOption(.socket(SocketOptionLevel(IPPROTO_TCP), SocketOptionName(TCP_KEEPCNT)), value: 4) }))
        #endif
        for (name, apply) in settings {
            do {
                try apply()
            } catch {
                if refusedOptions.withLockedValue({ $0.insert(name).inserted }) {
                    log("Couldn't set \(name), continuing without it: \(error)")
                }
            }
        }
    }

    // MARK: - Connections

    /// The bucket ``RelayServerConfiguration/maxConnectionsPerAddress``
    /// counts `address` in: its IPv4 address, or its IPv6 /64, so one
    /// subscriber can't take every slot by rotating through its block.
    static func limitKey(for address: SocketAddress?) -> String {
        guard case .v6(let v6)? = address else { return address?.ipAddress ?? "?" }
        let bytes = withUnsafeBytes(of: v6.address.sin6_addr) { Array($0) }
        // An IPv4 client on a dual-stack socket arrives as ::ffff:a.b.c.d.
        if bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff {
            return bytes[12...].map(String.init).joined(separator: ".")
        }
        return Data(bytes[0..<8]).relayHex + "::/64"
    }

    /// Counts a new connection from `address`, or returns false if it would
    /// pass the overall or per-address limit.
    private func admitConnection(from address: String) -> Bool {
        state.withLockedValue { state in
            let fromAddress = state.connectionsByAddress[address, default: 0]
            guard state.connectionCount < configuration.maxConnections,
                  fromAddress < configuration.maxConnectionsPerAddress
            else { return false }
            state.connectionCount += 1
            state.connectionsByAddress[address] = fromAddress + 1
            return true
        }
    }

    /// Forgets a connection ``admitConnection(from:)`` counted.
    private func releaseConnection(from address: String) {
        state.withLockedValue { state in
            state.connectionCount -= 1
            let remaining = state.connectionsByAddress[address, default: 1] - 1
            state.connectionsByAddress[address] = remaining > 0 ? remaining : nil
        }
    }

    /// Reads a connection's first request and serves it as a host, a
    /// client, or a host taking a session.
    private func serve(_ connection: Connection) async {
        let channel = connection.channel
        do {
            try await connection.executeThenClose { inbound, outbound in
                var reader = FrameReader(inbound.makeAsyncIterator())
                let deadline = channel.eventLoop.scheduleTask(in: configuration.requestTimeout) {
                    channel.close(promise: nil)
                }
                defer { deadline.cancel() }
                let request: RelayRequest
                do {
                    guard let first = try await reader.next(RelayRequest.self) else { return }
                    request = first
                } catch is RelayFrameError {
                    try await Self.send(.refused(.invalidRequest), to: outbound)
                    return
                }
                switch request {
                case .listen(let namespace, let endpointID):
                    switch validate(namespace: namespace, endpointID: endpointID) {
                    case .valid(let publicKey):
                        try await serveHost(namespace: namespace, endpointID: endpointID, publicKey: publicKey, channel: channel, reader: &reader, outbound: outbound, deadline: deadline)
                    case .refused(let refusal):
                        try await Self.send(.refused(refusal), to: outbound)
                    }
                case .connect(let namespace, let endpointID):
                    deadline.cancel()
                    switch validate(namespace: namespace, endpointID: endpointID) {
                    case .valid(let publicKey):
                        try await serveClient(key: HostKey(namespace: namespace, endpointID: endpointID), publicKey: publicKey, channel: channel, reader: &reader, outbound: outbound)
                    case .refused(let refusal):
                        try await Self.send(.refused(refusal), to: outbound)
                    }
                case .accept(let sessionID, let signature):
                    deadline.cancel()
                    try await serveAccept(sessionID: sessionID, signature: signature, channel: channel, reader: &reader, outbound: outbound)
                case .proof, .pong:
                    try await Self.send(.refused(.invalidRequest), to: outbound)
                }
            }
        } catch {
            // Peers disconnect at any point; there's nothing to report back.
        }
    }

    /// Outcome of validating a request's namespace and endpoint ID.
    private enum Validation {
        /// Request is well-formed and allowed; carries the parsed Ed25519 key.
        case valid(Curve25519.Signing.PublicKey)
        /// Request must be refused for this reason.
        case refused(RelayRefusal)
    }

    /// Validates `namespace` and `endpointID`, returning the parsed Ed25519
    /// public key or the refusal reason.
    private func validate(namespace: String, endpointID: String) -> Validation {
        guard RelayFrame.isWellFormedNamespace(namespace), let publicKey = Self.publicKey(for: endpointID) else {
            return .refused(.invalidRequest)
        }
        if let allowed = configuration.allowedNamespaces, !allowed.contains(namespace) {
            configuration.log("Refused namespace \(Self.loggable(namespace))")
            return .refused(.namespaceNotAllowed)
        }
        return .valid(publicKey)
    }

    /// `namespace` quoted and capped for a log line: it's the client's, so
    /// it must not be able to forge or flood lines.
    private static func loggable(_ namespace: String) -> String {
        String(namespace.prefix(64)).debugDescription
    }

    /// The Ed25519 key `endpointID` names, or nil if it names none.
    private static func publicKey(for endpointID: String) -> Curve25519.Signing.PublicKey? {
        guard endpointID == endpointID.lowercased(), let bytes = Data(relayHex: endpointID) else { return nil }
        return try? Curve25519.Signing.PublicKey(rawRepresentation: bytes)
    }

    // MARK: Hosts

    /// Registers a host once it proves it owns `endpointID`'s key, then
    /// keeps its control connection alive until it ends.
    private func serveHost(
        namespace: String,
        endpointID: String,
        publicKey: Curve25519.Signing.PublicKey,
        channel: any Channel,
        reader: inout FrameReader,
        outbound: Outbound,
        deadline: Scheduled<Void>
    ) async throws {
        let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        try await Self.send(.challenge(nonce: nonce), to: outbound)
        let proofFrame: RelayRequest?
        do {
            proofFrame = try await reader.next(RelayRequest.self)
        } catch is RelayFrameError {
            try await Self.send(.refused(.invalidRequest), to: outbound)
            return
        }
        guard case .proof(let signature)? = proofFrame else {
            try await Self.send(.refused(.invalidRequest), to: outbound)
            return
        }
        deadline.cancel()
        let payload = RelayFrame.listenProofPayload(namespace: namespace, endpointID: endpointID, nonce: nonce)
        guard publicKey.isValidSignature(signature, for: payload) else {
            try await Self.send(.refused(.invalidProof), to: outbound)
            return
        }

        let key = HostKey(namespace: namespace, endpointID: endpointID)
        let registration = HostRegistration(channel: channel, outbound: outbound)
        let replaced = state.withLockedValue { state in
            defer { state.hosts[key] = registration }
            return state.hosts[key]
        }
        // Leaving for any reason, a failed `registered` included, must
        // unregister, or clients would wait out the session timeout on a
        // host that's gone.
        defer {
            state.withLockedValue { state in
                if state.hosts[key] === registration {
                    state.hosts[key] = nil
                }
            }
            configuration.log("Unregistered \(endpointID.prefix(12)) in \(Self.loggable(namespace))")
        }
        // A host reconnecting after a network change replaces its stale
        // registration; only a valid proof can do that.
        replaced?.channel.close(promise: nil)
        try await Self.send(.registered, to: outbound)
        configuration.log("Registered \(endpointID.prefix(12)) in \(Self.loggable(namespace))")

        let lastHeard = NIOLockedValueBox(NIODeadline.now())
        let pinger = channel.eventLoop.scheduleRepeatedTask(initialDelay: configuration.pingInterval, delay: configuration.pingInterval) { [configuration] task in
            guard NIODeadline.now() - lastHeard.withLockedValue({ $0 }) < configuration.controlTimeout else {
                channel.close(promise: nil)
                task.cancel()
                return
            }
            Task { try? await Self.send(.ping, to: outbound) }
        }
        defer { pinger.cancel() }
        while true {
            let message: RelayRequest?
            do {
                message = try await reader.next(RelayRequest.self)
            } catch is RelayFrameError {
                try await Self.send(.refused(.invalidRequest), to: outbound)
                return
            }
            guard let message else { break }
            guard message == .pong else {
                try await Self.send(.refused(.invalidRequest), to: outbound)
                return
            }
            lastHeard.withLockedValue { $0 = .now() }
        }
    }

    // MARK: Sessions

    /// Asks the host `key` to take a new session for this client, and
    /// splices the two once it does.
    private func serveClient(
        key: HostKey,
        publicKey: Curve25519.Signing.PublicKey,
        channel: any Channel,
        reader: inout FrameReader,
        outbound: Outbound
    ) async throws {
        let sessionID = Data((0..<RelayFrame.sessionIDByteCount).map { _ in UInt8.random(in: .min ... .max) }).relayHex
        let session = PendingSession(hostKey: key, hostPublicKey: publicKey, clientChannel: channel, clientOutbound: outbound)
        // Either the host to ask, or why there's none to ask.
        enum Lookup {
            case host(HostRegistration)
            case refused(RelayRefusal)
        }
        let lookup = state.withLockedValue { state -> Lookup in
            guard let host = state.hosts[key] else { return .refused(.hostOffline) }
            let waiting = state.pendingSessionsByHost[key, default: 0]
            guard waiting < configuration.maxPendingSessionsPerHost else { return .refused(.busy) }
            state.sessions[sessionID] = session
            state.pendingSessionsByHost[key] = waiting + 1
            return .host(host)
        }
        let host: HostRegistration
        switch lookup {
        case .host(let registered):
            host = registered
        case .refused(let refusal):
            try await Self.send(.refused(refusal), to: outbound)
            return
        }

        let timeout = channel.eventLoop.scheduleTask(in: configuration.sessionTimeout) {
            session.resolve(with: nil)
        }
        defer {
            timeout.cancel()
            removePendingSession(id: sessionID)
        }
        do {
            try await Self.send(.incoming(sessionID: sessionID), to: host.outbound)
        } catch {
            session.resolve(with: nil)
            try await Self.send(.refused(.hostDidNotAnswer), to: outbound)
            return
        }
        let pairing = await withTaskCancellationHandler {
            await session.waitForHost()
        } onCancel: {
            session.resolve(with: nil)
        }
        timeout.cancel()
        removePendingSession(id: sessionID)

        guard let pairing else {
            try await Self.send(.refused(.hostDidNotAnswer), to: outbound)
            return
        }
        // The accepting side sends `connected` to both ends; this device
        // sends nothing until it arrives.
        await pairing.splice.pump(from: &reader, to: pairing.hostOutbound)
    }

    /// Gives the pending session `sessionID` to the host that signed for
    /// it, and splices the two connections.
    private func serveAccept(
        sessionID: String,
        signature: Data,
        channel: any Channel,
        reader: inout FrameReader,
        outbound: Outbound
    ) async throws {
        // Only the registered host may take its sessions: the session ID
        // crossed the network in the clear, so it isn't proof on its own.
        guard let pending = state.withLockedValue({ $0.sessions[sessionID] }),
              Self.isValidAcceptProof(signature, sessionID: sessionID, pending: pending),
              let session = removePendingSession(id: sessionID)
        else {
            try await Self.send(.refused(.unknownSession), to: outbound)
            return
        }
        // Each end hears `connected` before the other's bytes, so neither
        // mistakes them for a relay frame. The host's goes out before the
        // session resolves, since resolving starts the client's pump toward
        // it; the client's goes out before this side's pump starts.
        do {
            try await Self.send(.connected, to: outbound)
        } catch {
            session.resolve(with: nil)
            return
        }
        let splice = Splice(channels: [session.clientChannel, channel], halfCloseTimeout: configuration.halfCloseTimeout)
        guard session.resolve(with: Pairing(hostOutbound: outbound, splice: splice)) else {
            channel.close(promise: nil)
            return
        }
        do {
            try await Self.send(.connected, to: session.clientOutbound)
        } catch {
            // Still pump: the client's side is already splicing and waits for
            // this direction to finish, which it does at once on a closed channel.
            session.clientChannel.close(promise: nil)
            channel.close(promise: nil)
        }
        await splice.pump(from: &reader, to: session.clientOutbound)
    }

    /// Removes `id` from `state.sessions` and updates its per-host counter.
    @discardableResult
    private func removePendingSession(id: String) -> PendingSession? {
        state.withLockedValue { state in
            guard let removed = state.sessions.removeValue(forKey: id) else { return nil }
            let remaining = state.pendingSessionsByHost[removed.hostKey, default: 1] - 1
            state.pendingSessionsByHost[removed.hostKey] = remaining > 0 ? remaining : nil
            return removed
        }
    }

    /// Whether `signature` is the registered host's over the accept payload.
    private static func isValidAcceptProof(_ signature: Data, sessionID: String, pending: PendingSession) -> Bool {
        let payload = RelayFrame.acceptProofPayload(namespace: pending.hostKey.namespace, endpointID: pending.hostKey.endpointID, sessionID: sessionID)
        return pending.hostPublicKey.isValidSignature(signature, for: payload)
    }

    /// Writes one framed event.
    private static func send(_ event: RelayEvent, to outbound: Outbound) async throws {
        try await outbound.write(ByteBuffer(bytes: try RelayFrame.encode(event)))
    }
}

/// Keeps transient `accept()` errors (`EMFILE`, `ECONNABORTED`, etc.) from
/// tearing down the listening `NIOAsyncChannel`, logging at most once per
/// ten seconds.
private final class TransientAcceptErrorHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = any Channel

    /// Receives rate-limited diagnostics.
    private let log: @Sendable (String) -> Void
    /// Last time a transient accept error was logged.
    private let lastLogged = NIOLockedValueBox<NIODeadline?>(nil)

    /// Creates a handler logging to `log`.
    init(log: @escaping @Sendable (String) -> Void) {
        self.log = log
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        if let ioError = error as? IOError, Self.isTransientAcceptError(ioError) {
            let now = NIODeadline.now()
            let shouldLog = lastLogged.withLockedValue { last in
                if let last, now - last < .seconds(10) { return false }
                last = now
                return true
            }
            if shouldLog {
                log("Transient accept error, keeping listener open: \(ioError)")
            }
            return
        }
        context.fireErrorCaught(error)
    }

    /// Whether `error` is a recoverable `accept(2)` error where the listening
    /// socket itself remains healthy.
    private static func isTransientAcceptError(_ error: IOError) -> Bool {
        switch error.errnoCode {
        case ECONNABORTED, EMFILE, ENFILE, ENOBUFS, ENOMEM:
            true
        default:
            false
        }
    }
}

// MARK: - State

extension RelayServer {
    /// A registered host's identity on the relay.
    private struct HostKey: Hashable, Sendable {
        /// The application's namespace.
        let namespace: String
        /// The host's Ed25519 public key, in hex.
        let endpointID: String
    }

    /// A host's live control connection.
    private final class HostRegistration: Sendable {
        /// The control connection.
        let channel: any Channel
        /// Where the relay writes the host's events.
        let outbound: Outbound

        /// Creates a registration for a control connection.
        init(channel: any Channel, outbound: Outbound) {
            self.channel = channel
            self.outbound = outbound
        }
    }

    /// What the host's accepting connection hands the waiting client.
    private struct Pairing: Sendable {
        /// The writing half of the host's session connection.
        let hostOutbound: Outbound
        /// The splice both connections pump through.
        let splice: Splice
    }

    /// A client waiting for its host to accept.
    private final class PendingSession: Sendable {
        /// The host the client asked for.
        let hostKey: HostKey
        /// The host's parsed Ed25519 public key, verified once on request.
        let hostPublicKey: Curve25519.Signing.PublicKey
        /// The client's connection.
        let clientChannel: any Channel
        /// The writing half of the client's connection.
        let clientOutbound: Outbound
        /// Whether the session settled, its pairing, and the client waiting on it.
        private let outcome = NIOLockedValueBox<(resolved: Bool, pairing: Pairing?, waiter: CheckedContinuation<Pairing?, Never>?)>((false, nil, nil))

        /// Creates a session for a client waiting on `hostKey`.
        init(hostKey: HostKey, hostPublicKey: Curve25519.Signing.PublicKey, clientChannel: any Channel, clientOutbound: Outbound) {
            self.hostKey = hostKey
            self.hostPublicKey = hostPublicKey
            self.clientChannel = clientChannel
            self.clientOutbound = clientOutbound
        }

        /// Settles the session once. Returns false if it was already settled.
        @discardableResult
        func resolve(with pairing: Pairing?) -> Bool {
            let (settled, waiter) = outcome.withLockedValue { state -> (Bool, CheckedContinuation<Pairing?, Never>?) in
                guard !state.resolved else { return (false, nil) }
                state.resolved = true
                state.pairing = pairing
                defer { state.waiter = nil }
                return (true, state.waiter)
            }
            waiter?.resume(returning: pairing)
            return settled
        }

        /// The pairing once the session settles, or nil if no host took it.
        func waitForHost() async -> Pairing? {
            await withCheckedContinuation { continuation in
                let settled = outcome.withLockedValue { state -> Pairing?? in
                    guard state.resolved else {
                        state.waiter = continuation
                        return nil
                    }
                    return .some(state.pairing)
                }
                if let settled {
                    continuation.resume(returning: settled)
                }
            }
        }
    }

    /// Everything the relay tracks across connections.
    private struct State {
        /// Connections being served.
        var connectionCount = 0
        /// Connections being served, by remote IP address.
        var connectionsByAddress: [String: Int] = [:]
        /// Each registered host's control connection.
        var hosts: [HostKey: HostRegistration] = [:]
        /// Sessions waiting for their host, by session ID.
        var sessions: [String: PendingSession] = [:]
        /// Number of pending sessions currently waiting per host.
        var pendingSessionsByHost: [HostKey: Int] = [:]
    }
}

/// Two joined connections. Each side's task copies its own input to the
/// other side's output; neither leaves (which closes its connection) until
/// both directions are done or the half-close timeout expires.
private final class Splice: Sendable {
    /// Both connections, closed together if either direction fails or stalls.
    private let channels: [any Channel]
    /// How long one direction may stay open after the other sends EOF.
    private let halfCloseTimeout: TimeAmount
    /// Directions still copying, the half-close deadline once one finishes,
    /// and the pumps waiting for the other.
    private let remaining = NIOLockedValueBox<(count: Int, deadline: Scheduled<Void>?, waiters: [CheckedContinuation<Void, Never>])>((2, nil, []))

    /// Joins `channels`, closing both if a half-close outlives `halfCloseTimeout`.
    init(channels: [any Channel], halfCloseTimeout: TimeAmount) {
        self.channels = channels
        self.halfCloseTimeout = halfCloseTimeout
    }

    /// Copies `reader`'s remaining input to `peer`, then waits for the
    /// other direction to finish.
    func pump(from reader: inout FrameReader, to peer: NIOAsyncChannelOutboundWriter<ByteBuffer>) async {
        do {
            if let leftover = reader.takeBuffered() {
                try await peer.write(ByteBuffer(bytes: leftover))
            }
            while let chunk = try await reader.nextChunk() {
                try await peer.write(chunk)
            }
            peer.finish()
        } catch {
            closeAll()
        }
        await finishDirection()
    }

    /// Closes both spliced channels.
    private func closeAll() {
        for channel in channels {
            channel.close(promise: nil)
        }
    }

    /// Marks one direction done and waits until the other is too (or closes
    /// both after `halfCloseTimeout` / task cancellation).
    private func finishDirection() async {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let action = remaining.withLockedValue { state -> (waiters: [CheckedContinuation<Void, Never>], startDeadline: Bool, cancelDeadline: Scheduled<Void>?) in
                    state.count -= 1
                    state.waiters.append(continuation)
                    if state.count == 0 {
                        let waiters = state.waiters
                        let deadline = state.deadline
                        state.waiters = []
                        state.deadline = nil
                        return (waiters, false, deadline)
                    }
                    return ([], state.deadline == nil, nil)
                }
                action.cancelDeadline?.cancel()
                if action.startDeadline, let loop = channels.first?.eventLoop {
                    let scheduled = loop.scheduleTask(in: halfCloseTimeout) { [self] in
                        self.closeAll()
                    }
                    let cancelImmediately = remaining.withLockedValue { state -> Bool in
                        if state.count == 0 { return true }
                        state.deadline = scheduled
                        return false
                    }
                    if cancelImmediately {
                        scheduled.cancel()
                    }
                }
                action.waiters.forEach { $0.resume() }
            }
        } onCancel: {
            closeAll()
        }
    }
}

/// Reads relay frames, then raw bytes, from a connection's input.
private struct FrameReader {
    /// The connection's input.
    private var iterator: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator
    /// Bytes read but not yet consumed as a frame.
    private var buffer = Data()

    /// Reads from `iterator`.
    init(_ iterator: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator) {
        self.iterator = iterator
    }

    /// The next frame, or nil when the connection ends first.
    mutating func next<T: Decodable>(_ type: T.Type) async throws -> T? {
        while true {
            if let message = try RelayFrame.decode(type, from: &buffer) {
                return message
            }
            guard let chunk = try await iterator.next() else { return nil }
            buffer.append(contentsOf: chunk.readableBytesView)
        }
    }

    /// Bytes read past the last frame, if any.
    mutating func takeBuffered() -> Data? {
        defer { buffer = Data() }
        return buffer.isEmpty ? nil : buffer
    }

    /// The next raw chunk, or nil at end of input.
    mutating func nextChunk() async throws -> ByteBuffer? {
        try await iterator.next()
    }
}
