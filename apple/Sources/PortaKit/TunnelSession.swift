import CPorta
import Foundation

/// The network settings of a connected tunnel, as the gateway assigned them.
public struct SessionInfo: Codable, Equatable {
    public struct Account: Codable, Equatable {
        public var expiresAt: Int64?
        public var quotaBytes: UInt64?
        public var quotaUsedBytes: UInt64?
        public var rateLimitKbps: UInt32?
    }

    public struct EvasionTelemetry: Codable, Equatable {
        public var tlsFragmentedHandshakes: UInt64
        public var tlsAutoEscalations: UInt64
        public var quicDecoyHandshakes: UInt64
        public var quicAutoEscalations: UInt64
        public var echHandshakes: UInt64
        public var echFallbacks: UInt64
        public var dohFragmentRetries: UInt64
        public var activeTlsEscalations: UInt64
        public var activeQuicEscalations: UInt64

        public init(
            tlsFragmentedHandshakes: UInt64 = 0,
            tlsAutoEscalations: UInt64 = 0,
            quicDecoyHandshakes: UInt64 = 0,
            quicAutoEscalations: UInt64 = 0,
            echHandshakes: UInt64 = 0,
            echFallbacks: UInt64 = 0,
            dohFragmentRetries: UInt64 = 0,
            activeTlsEscalations: UInt64 = 0,
            activeQuicEscalations: UInt64 = 0
        ) {
            self.tlsFragmentedHandshakes = tlsFragmentedHandshakes
            self.tlsAutoEscalations = tlsAutoEscalations
            self.quicDecoyHandshakes = quicDecoyHandshakes
            self.quicAutoEscalations = quicAutoEscalations
            self.echHandshakes = echHandshakes
            self.echFallbacks = echFallbacks
            self.dohFragmentRetries = dohFragmentRetries
            self.activeTlsEscalations = activeTlsEscalations
            self.activeQuicEscalations = activeQuicEscalations
        }

        private enum CodingKeys: String, CodingKey {
            case tlsFragmentedHandshakes, tlsAutoEscalations
            case quicDecoyHandshakes, quicAutoEscalations
            case echHandshakes, echFallbacks, dohFragmentRetries
            case activeTlsEscalations, activeQuicEscalations
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            tlsFragmentedHandshakes = try container.decodeIfPresent(UInt64.self, forKey: .tlsFragmentedHandshakes) ?? 0
            tlsAutoEscalations = try container.decodeIfPresent(UInt64.self, forKey: .tlsAutoEscalations) ?? 0
            quicDecoyHandshakes = try container.decodeIfPresent(UInt64.self, forKey: .quicDecoyHandshakes) ?? 0
            quicAutoEscalations = try container.decodeIfPresent(UInt64.self, forKey: .quicAutoEscalations) ?? 0
            echHandshakes = try container.decodeIfPresent(UInt64.self, forKey: .echHandshakes) ?? 0
            echFallbacks = try container.decodeIfPresent(UInt64.self, forKey: .echFallbacks) ?? 0
            dohFragmentRetries = try container.decodeIfPresent(UInt64.self, forKey: .dohFragmentRetries) ?? 0
            activeTlsEscalations = try container.decodeIfPresent(UInt64.self, forKey: .activeTlsEscalations) ?? 0
            activeQuicEscalations = try container.decodeIfPresent(UInt64.self, forKey: .activeQuicEscalations) ?? 0
        }
    }

    /// IPv4 address as `a.b.c.d/32`.
    public var address: String
    public var gateway: String?
    /// IPv6 address as `x::y/128`, when the gateway is dual-stack.
    public var address6: String?
    public var dns: String?
    public var mtu: Int
    /// `h3`, `h2` or `ws`.
    public var transport: String
    /// Split-tunnel prefixes; empty for a full tunnel.
    public var routes: [String]
    public var routes6: [String]
    /// Full-tunnel prefixes bypassed outside the tunnel (`x-porta-exclude-routes`).
    public var excludeRoutes: [String]
    public var excludeRoutes6: [String]
    public var dnsDomains: [String]
    public var fullTunnel: Bool
    /// Verified outer gateway IP dialed by the connected session.
    public var remoteAddress: String?
    public var account: Account
    public var evasionTelemetry: EvasionTelemetry?

    public init(
        address: String,
        gateway: String?,
        address6: String?,
        dns: String?,
        mtu: Int,
        transport: String,
        routes: [String],
        routes6: [String],
        excludeRoutes: [String] = [],
        excludeRoutes6: [String] = [],
        dnsDomains: [String],
        fullTunnel: Bool,
        remoteAddress: String? = nil,
        account: Account,
        evasionTelemetry: EvasionTelemetry? = nil
    ) {
        self.address = address
        self.gateway = gateway
        self.address6 = address6
        self.dns = dns
        self.mtu = mtu
        self.transport = transport
        self.routes = routes
        self.routes6 = routes6
        self.excludeRoutes = excludeRoutes
        self.excludeRoutes6 = excludeRoutes6
        self.dnsDomains = dnsDomains
        self.fullTunnel = fullTunnel
        self.remoteAddress = remoteAddress
        self.account = account
        self.evasionTelemetry = evasionTelemetry
    }

    private enum CodingKeys: String, CodingKey {
        case address, gateway, address6, dns, mtu, transport, routes, routes6
        case excludeRoutes, excludeRoutes6, dnsDomains, fullTunnel, remoteAddress, account, evasionTelemetry
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        address = try container.decode(String.self, forKey: .address)
        gateway = try container.decodeIfPresent(String.self, forKey: .gateway)
        address6 = try container.decodeIfPresent(String.self, forKey: .address6)
        dns = try container.decodeIfPresent(String.self, forKey: .dns)
        mtu = try container.decode(Int.self, forKey: .mtu)
        transport = try container.decode(String.self, forKey: .transport)
        routes = try container.decode([String].self, forKey: .routes)
        routes6 = try container.decode([String].self, forKey: .routes6)
        excludeRoutes = try container.decodeIfPresent([String].self, forKey: .excludeRoutes) ?? []
        excludeRoutes6 = try container.decodeIfPresent([String].self, forKey: .excludeRoutes6) ?? []
        dnsDomains = try container.decode([String].self, forKey: .dnsDomains)
        fullTunnel = try container.decode(Bool.self, forKey: .fullTunnel)
        remoteAddress = try container.decodeIfPresent(String.self, forKey: .remoteAddress)
        account = try container.decode(Account.self, forKey: .account)
        evasionTelemetry = try container.decodeIfPresent(EvasionTelemetry.self, forKey: .evasionTelemetry)
    }
}

/// Which protocol carries the tunnel.
public enum TunnelTransport: UInt32 {
    case automatic = 0
    case http2 = 2
    case http3 = 3
    case preferHttp2 = 4
    case webSocket = 5

    public static func from(code: String?) -> TunnelTransport {
        switch code {
        case "h3": return .http3
        case "h2": return .http2
        case "prefer-h2", "prefer_h2": return .preferHttp2
        case "ws": return .webSocket
        default: return .automatic
        }
    }
}

private enum RawJsonValue: Codable, Equatable {
    case string(String)
    case integer(Int64)
    case number(Double)
    case bool(Bool)
    case array([RawJsonValue])
    case object([String: RawJsonValue])
    case null

    init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let value = try? container.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? container.decode(Int64.self) {
            self = .integer(value)
        } else if let value = try? container.decode(Double.self) {
            self = .number(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else if let value = try? container.decode([RawJsonValue].self) {
            self = .array(value)
        } else if let value = try? container.decode([String: RawJsonValue].self) {
            self = .object(value)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value): try container.encode(value)
        case .integer(let value): try container.encode(value)
        case .number(let value): try container.encode(value)
        case .bool(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }
}

/// An ordered gateway endpoint resolved from manifests, DoH, latency probes, and weights.
public struct ResolvedCandidate: Codable, Equatable {
    public var server: String
    public var remoteAddress: String
    public var transport: String
    public var thumbprint: String
    public var sni: String
    public var wsPath: String
    public var echConfig: String
    public var evasionJson: String
    public var dohUrls: [String]
    public var weight: UInt16

    private enum CodingKeys: String, CodingKey {
        case server, remoteAddress, transport, thumbprint, sni, wsPath, echConfig, evasion, dohUrls, weight
    }

    public init(
        server: String,
        remoteAddress: String,
        transport: String,
        thumbprint: String,
        sni: String = "",
        wsPath: String = "",
        echConfig: String = "",
        evasionJson: String = "",
        dohUrls: [String] = [],
        weight: UInt16 = 100
    ) {
        self.server = server
        self.remoteAddress = remoteAddress
        self.transport = transport
        self.thumbprint = thumbprint
        self.sni = sni
        self.wsPath = wsPath
        self.echConfig = echConfig
        self.evasionJson = evasionJson
        self.dohUrls = dohUrls
        self.weight = weight
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        server = try container.decode(String.self, forKey: .server)
        remoteAddress = try container.decode(String.self, forKey: .remoteAddress)
        transport = try container.decode(String.self, forKey: .transport)
        thumbprint = try container.decode(String.self, forKey: .thumbprint)
        sni = try container.decodeIfPresent(String.self, forKey: .sni) ?? ""
        wsPath = try container.decodeIfPresent(String.self, forKey: .wsPath) ?? ""
        echConfig = try container.decodeIfPresent(String.self, forKey: .echConfig) ?? ""
        if let evasionObj = try container.decodeIfPresent([String: RawJsonValue].self, forKey: .evasion),
           !evasionObj.isEmpty {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            let data = try encoder.encode(evasionObj)
            evasionJson = String(data: data, encoding: .utf8) ?? ""
        } else {
            evasionJson = ""
        }
        dohUrls = try container.decodeIfPresent([String].self, forKey: .dohUrls) ?? []
        weight = try container.decodeIfPresent(UInt16.self, forKey: .weight) ?? 100
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(server, forKey: .server)
        try container.encode(remoteAddress, forKey: .remoteAddress)
        try container.encode(transport, forKey: .transport)
        try container.encode(thumbprint, forKey: .thumbprint)
        if !sni.isEmpty { try container.encode(sni, forKey: .sni) }
        if !wsPath.isEmpty { try container.encode(wsPath, forKey: .wsPath) }
        if !echConfig.isEmpty { try container.encode(echConfig, forKey: .echConfig) }
        if !evasionJson.isEmpty,
           let data = evasionJson.data(using: .utf8),
           let evasionObj = try? JSONDecoder().decode([String: RawJsonValue].self, from: data) {
            try container.encode(evasionObj, forKey: .evasion)
        }
        if !dohUrls.isEmpty { try container.encode(dohUrls, forKey: .dohUrls) }
        try container.encode(weight, forKey: .weight)
    }

    public static func shouldMigrateDrainingGateway(
        activeServer: String,
        candidates: [ResolvedCandidate]
    ) -> Bool {
        guard !activeServer.isEmpty else { return false }
        let activeKey = normalizedOriginKey(activeServer)
        let activeHealthy = candidates.contains { candidate in
            normalizedOriginKey(candidate.server) == activeKey && candidate.weight > 0
        }
        if activeHealthy { return false }
        return candidates.contains { candidate in
            normalizedOriginKey(candidate.server) != activeKey && candidate.weight > 0
        }
    }

    private static func normalizedOriginKey(_ raw: String) -> String {
        guard let components = URLComponents(string: raw),
              let scheme = components.scheme?.lowercased(),
              let host = components.host?.lowercased()
        else {
            return raw.trimmingCharacters(in: CharacterSet(charactersIn: "/")).lowercased()
        }
        let defaultPort = (scheme == "https") ? 443 : ((scheme == "http") ? 80 : nil)
        let port = components.port ?? defaultPort
        if let port {
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }
}

private struct ResolveCandidatesRequest: Encodable {
    var serverUrls: [String]
    var relays: [String]
    var manifestSources: [String]
    var manifestKey: String
    var manifestSecret: String
    var dohUrls: [String]
    var caPath: String
    var thumbprint: String
    var tlsSni: String
    var wsPath: String
    var transport: String
    var evasion: String
    var tlsEch: String
    var echConfig: String
    var cacheDir: String
    var skipProbes: Bool
}

/// A connected tunnel. `send` and `receive` may run on different threads;
/// `cancel` ends a blocked `receive`.
public final class TunnelSession {
    let handle: OpaquePointer
    /// Keeps the signing key alive while the tunnel re-proves the device.
    private let identity: DeviceIdentity
    public let info: SessionInfo

    /// Resolves signed/encrypted manifests, encrypted DoH, browser-impersonated
    /// latency probing, and weighted gateway ordering through the Rust core.
    public static func resolveCandidates(
        serverUrls: [String],
        relays: [String] = [],
        manifestSources: [String] = [],
        manifestKey: String? = nil,
        manifestSecret: String? = nil,
        dohUrls: [String] = [],
        caPath: String? = nil,
        thumbprint: String? = nil,
        tlsSni: String? = nil,
        wsPath: String? = nil,
        transport: String = "auto",
        evasion: String? = nil,
        tlsEch: String? = nil,
        echConfig: String? = nil,
        cacheDir: String? = nil,
        skipProbes: Bool = false
    ) throws -> [ResolvedCandidate] {
        let payload = ResolveCandidatesRequest(
            serverUrls: serverUrls,
            relays: relays,
            manifestSources: manifestSources,
            manifestKey: manifestKey ?? "",
            manifestSecret: manifestSecret ?? "",
            dohUrls: dohUrls,
            caPath: caPath ?? "",
            thumbprint: thumbprint ?? "",
            tlsSni: tlsSni ?? "",
            wsPath: wsPath ?? "",
            transport: transport,
            evasion: evasion ?? "",
            tlsEch: tlsEch ?? "",
            echConfig: echConfig ?? "",
            cacheDir: cacheDir ?? "",
            skipProbes: skipProbes
        )
        let encoded = try JSONEncoder().encode(payload)
        guard let jsonString = String(data: encoded, encoding: .utf8) else {
            throw PortaError.permanent("could not encode resolve configuration")
        }
        var status: Int32 = 0
        let (rawPointer, message) = withErrorBuffer { error, capacity in
            jsonString.withCString { cJson in
                porta_resolve_candidates(cJson, &status, error, capacity)
            }
        }
        guard let rawPointer else {
            throw PortaError(status: status, message: message)
        }
        defer { porta_string_free(rawPointer) }
        let responseJson = String(cString: rawPointer)
        return try JSONDecoder().decode([ResolvedCandidate].self, from: Data(responseJson.utf8))
    }

    /// Connects, blocking until the tunnel is up or fails.
    public static func connect(
        server: String,
        token: String,
        identity: DeviceIdentity,
        remoteAddress: String? = nil,
        caPath: String? = nil,
        thumbprint: String? = nil,
        tlsSni: String? = nil,
        wsPath: String? = nil,
        excludeRoutes: [String] = [],
        dohUrls: [String] = [],
        bypassChina: Bool = false,
        transport: TunnelTransport = .automatic,
        evasion: String? = nil,
        tlsEch: String? = nil,
        echConfig: String? = nil,
        timeout: TimeInterval = 15
    ) throws -> TunnelSession {
        let joinedExcludes: String? = excludeRoutes.isEmpty ? nil : excludeRoutes.joined(separator: ",")
        let joinedDoh: String? = dohUrls.isEmpty ? nil : dohUrls.joined(separator: ",")
        let strings = [
            server, token, remoteAddress, caPath, thumbprint, tlsSni, wsPath,
            joinedExcludes, joinedDoh, evasion, tlsEch, echConfig,
        ].map { value in
            value.map { strdup($0) } ?? nil
        }
        defer { strings.forEach { free($0) } }
        var config = PortaConfig(
            server: strings[0],
            token: strings[1],
            remote_address: strings[2],
            ca_path: strings[3],
            thumbprint: strings[4],
            tls_sni: strings[5],
            ws_path: strings[6],
            exclude_routes: strings[7],
            doh_urls: strings[8],
            bypass_china: bypassChina ? 1 : 0,
            transport: transport.rawValue,
            timeout_ms: UInt32(max(1, timeout * 1000)),
            evasion: strings[9],
            tls_ech: strings[10],
            ech_config: strings[11]
        )
        var status: Int32 = 0
        let (handle, message) = withErrorBuffer { error, capacity in
            porta_connect(&config, identity.handle, &status, error, capacity)
        }
        guard let handle else {
            throw PortaError(status: status, message: message)
        }
        do {
            return try TunnelSession(handle: handle, identity: identity)
        } catch {
            porta_close(handle)
            throw error
        }
    }

    private init(handle: OpaquePointer, identity: DeviceIdentity) throws {
        self.info = try Self.readSessionInfo(handle: handle)
        self.handle = handle
        self.identity = identity
    }

    private static func readSessionInfo(handle: OpaquePointer) throws -> SessionInfo {
        var needed = porta_session_info(handle, nil, 0)
        guard needed > 0 else {
            throw PortaError.permanent("the tunnel has no network settings")
        }
        var jsonString: String?
        for _ in 0 ..< 3 {
            let capacity = Int(needed) + 64
            var buffer = [CChar](repeating: 0, count: capacity)
            let actual = porta_session_info(handle, &buffer, buffer.count)
            guard actual > 0 else {
                throw PortaError.permanent("the tunnel has no network settings")
            }
            if Int(actual) < capacity {
                jsonString = buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                break
            }
            needed = actual
        }
        guard let json = jsonString else {
            throw PortaError.permanent("could not read tunnel network settings")
        }
        return try JSONDecoder().decode(SessionInfo.self, from: Data(json.utf8))
    }

    /// Reads refreshed session info (including live account quota usage and
    /// DPI evasion telemetry counters) from the native Rust session.
    public func currentInfo() -> SessionInfo {
        (try? Self.readSessionInfo(handle: handle)) ?? info
    }

    /// Cancels all in-flight candidate resolution and connection attempts.
    public static func cancelPending() {
        porta_cancel_pending()
    }

    /// Resets pending-operation cancellation before starting a tunnel.
    public static func resetPendingCancellation() {
        porta_reset_pending_cancellation()
    }

    deinit {
        porta_close(handle)
    }

    /// Sends one IP packet from the device into the tunnel.
    public func send(_ packet: Data) throws {
        let (status, message) = withErrorBuffer { error, capacity in
            packet.withUnsafeBytes { bytes in
                porta_send(handle, bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, error, capacity)
            }
        }
        if status != PORTA_OK {
            throw PortaError(status: status, message: message)
        }
    }

    /// Sends a batch of IP packets in a single FFI crossing and returns the
    /// total accepted packet bytes sent.
    public func sendBatch(_ packets: [Data]) throws -> UInt64 {
        guard !packets.isEmpty else { return 0 }
        var totalSize = 0
        for p in packets where !p.isEmpty && p.count <= Int(UInt16.max) {
            totalSize += 2 + p.count
        }
        guard totalSize > 0 else { return 0 }
        var packed = [UInt8]()
        packed.reserveCapacity(totalSize)
        var sentTotal: UInt64 = 0
        var chunkCount = 0

        func flushChunk() throws {
            guard !packed.isEmpty else { return }
            var chunkSent: UInt64 = 0
            let (status, message) = withErrorBuffer { error, capacity in
                packed.withUnsafeBufferPointer { ptr in
                    porta_send_batch(handle, ptr.baseAddress, ptr.count, &chunkSent, error, capacity)
                }
            }
            packed.removeAll(keepingCapacity: true)
            chunkCount = 0
            sentTotal += chunkSent
            if status != PORTA_OK {
                throw PortaError(status: status, message: message)
            }
        }

        for p in packets where !p.isEmpty && p.count <= Int(UInt16.max) {
            let len = UInt16(p.count)
            packed.append(UInt8(len >> 8))
            packed.append(UInt8(len & 0xff))
            packed.append(contentsOf: p)
            chunkCount += 1
            if chunkCount >= 64 || packed.count >= 60_000 {
                try flushChunk()
            }
        }
        try flushChunk()
        return sentTotal
    }

    /// The next IP packet for the device, or nil after `timeout`.
    public func receive(timeout: TimeInterval) throws -> Data? {
        var buffer = [UInt8](repeating: 0, count: 65_536)
        let capacity = buffer.count
        let (length, message) = withErrorBuffer { error, errorCapacity in
            buffer.withUnsafeMutableBufferPointer { pointer in
                porta_receive(handle, pointer.baseAddress, capacity, UInt32(max(0, timeout * 1000)), error, errorCapacity)
            }
        }
        if length < 0 {
            throw PortaError(status: Int32(length), message: message)
        }
        return length == 0 ? nil : Data(buffer[0 ..< Int(length)])
    }

    /// Receives up to `maxPackets` inbound IP packets in a single FFI crossing
    /// using a caller-owned reusable scratch buffer.
    public func receiveBatch(
        into buffer: inout [UInt8],
        maxPackets: Int = 64,
        timeout: TimeInterval = 1
    ) throws -> (packets: [Data], protocols: [NSNumber], totalBytes: UInt64) {
        if buffer.count < 65_536 {
            buffer = [UInt8](repeating: 0, count: 65_536)
        }
        let capacity = buffer.count
        let (written, message) = withErrorBuffer { error, errorCapacity in
            buffer.withUnsafeMutableBufferPointer { pointer in
                porta_receive_batch(
                    handle,
                    pointer.baseAddress,
                    capacity,
                    UInt32(max(1, min(maxPackets, 64))),
                    UInt32(max(0, timeout * 1000)),
                    error,
                    errorCapacity
                )
            }
        }
        if written < 0 {
            throw PortaError(status: Int32(written), message: message)
        }
        guard written > 0 else {
            return ([], [], 0)
        }
        var packets: [Data] = []
        var protocols: [NSNumber] = []
        packets.reserveCapacity(8)
        protocols.reserveCapacity(8)
        var totalBytes: UInt64 = 0
        var offset = 0
        let limit = Int(written)
        while offset + 2 <= limit {
            let len = (Int(buffer[offset]) << 8) | Int(buffer[offset + 1])
            offset += 2
            guard len > 0, offset + len <= limit else { break }
            let firstByte = buffer[offset]
            let family: Int32 = (firstByte >> 4) == 6 ? AF_INET6 : AF_INET
            packets.append(Data(buffer[offset ..< (offset + len)]))
            protocols.append(NSNumber(value: family))
            totalBytes += UInt64(len)
            offset += len
        }
        return (packets, protocols, totalBytes)
    }

    /// Enables or disables adaptive mobile power-saving keepalives.
    public func setPowerSave(_ enabled: Bool) {
        porta_set_power_save(handle, enabled ? 1 : 0)
    }

    /// Attempts live QUIC connection migration onto a fresh UDP socket. Returns
    /// `true` when path validation succeeded without dropping the session.
    public func migrateNetwork() -> Bool {
        let (status, _) = withErrorBuffer { error, capacity in
            porta_migrate_network(handle, error, capacity)
        }
        return status == PORTA_OK
    }

    /// Installs exact or wildcard (`*.example.com`) exclude-domain patterns for
    /// live lease-DNS-authenticated response snooping on this session.
    public func setExcludeDomains(_ domains: [String]) {
        let csv = domains.joined(separator: ",")
        csv.withCString { cStr in
            _ = porta_session_set_exclude_domains(handle, cStr)
        }
    }

    /// Returns updated dynamically learned bypass CIDRs when the session's
    /// DNS snooping cache version advances past `lastVersion`.
    public func pollDynamicExcludeRoutes(lastVersion: inout UInt64) -> [String]? {
        var version = lastVersion
        var needed = porta_session_poll_dynamic_excludes(handle, &version, nil, 0)
        guard needed > 0 else { return nil }
        for _ in 0 ..< 3 {
            let capacity = Int(needed) + 64
            var buffer = [CChar](repeating: 0, count: capacity)
            version = lastVersion
            let actual = porta_session_poll_dynamic_excludes(handle, &version, &buffer, buffer.count)
            guard actual > 0 else { return nil }
            if Int(actual) < capacity {
                lastVersion = version
                let csv = buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                if csv.isEmpty { return [] }
                return csv.split(separator: ",").map(String.init).filter { !$0.isEmpty }
            }
            needed = actual
        }
        return nil
    }

    /// Ends the tunnel; blocked and later calls fail.
    public func cancel() {
        porta_cancel(handle)
    }

    /// Clears transient per-network DNS, NAT64, QUIC blackhole, and endpoint
    /// penalty caches after a physical network handoff (Wi-Fi <-> cellular).
    public static func notifyNetworkChange() {
        porta_notify_network_change()
    }
}
