import Foundation
import NetworkExtension
import Security

/// The packet tunnel extension's provider. Use it as the extension's
/// principal class (or subclass it). The app saves a
/// `NETunnelProviderProtocol` whose `serverAddress` is the gateway origin,
/// whose `passwordReference` is a keychain item holding the account token,
/// and whose `providerConfiguration` may hold:
///
/// - `backupServers`: further gateway origins sharing the account;
/// - `transport`: `auto`, `h3` or `h2`;
/// - `identityTag` and `accessGroup`: where the device key lives, shared
///   with the app so both show the same device ID.
///
/// Set `includeAllNetworks` on the protocol for a fail-closed full tunnel,
/// and `excludeLocalNetworks` to keep the local network reachable beside it.
///
/// The app reads the tunnel's state by sending `TunnelReport.request`, and
/// the reason a tunnel stopped with `fetchLastDisconnectError`, which
/// `PortaError(reported:)` turns back into a `PortaError`.
open class PortaPacketTunnelProvider: NEPacketTunnelProvider {
    private static let stableSessionInterval: TimeInterval = 60

    private let lock = NSLock()
    private let backoffCondition = NSCondition()
    private var session: TunnelSession?
    private var manifestRefreshTask: Task<Void, Never>?
    private var sleepStandbyTask: Task<Void, Never>?
    private var activeManifestSpec: ManifestRefreshSpec?
    private var activeRemoteAddress: String?
    private var pathObservation: NSKeyValueObservation?
    private var lastNetworkPath: NetworkExtension.NWPath?
    private var lastNetworkSignature: String?
    private var running = false
    private var stopped = false
    private var reconnecting = false
    private var migrating = false
    private var migrationPending = false
    private var sleeping = false
    private var idleStandby = false
    private var consecutiveShortFailures = 0
    private var connectedAt: Date?
    private var connectedServer: String?
    private var cachedDomainExcludeRoutes: [String] = []
    private var configuredExcludeDomains: [String] = []
    private var bytesSent: UInt64 = 0
    private var bytesReceived: UInt64 = 0
    private var log = EventLog()
    private let connectQueue = DispatchQueue(label: "dev.porta.tunnel.connect")

    open override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let initialPath = defaultPath
        TunnelSession.resetPendingCancellation()
        lock.withLock {
            stopped = false
            reconnecting = false
            migrating = false
            migrationPending = false
            sleeping = false
            idleStandby = false
            sleepStandbyTask?.cancel()
            sleepStandbyTask = nil
            consecutiveShortFailures = 0
            cachedDomainExcludeRoutes = []
            configuredExcludeDomains = []
            activeManifestSpec = nil
            activeRemoteAddress = nil
            lastNetworkPath = initialPath
            lastNetworkSignature = Self.networkSignature(initialPath)
        }
        startObservingNetworkPath()
        connectQueue.async {
            if self.lock.withLock({ self.stopped }) {
                completionHandler(PortaError.retryable("tunnel was stopped before connecting"))
                return
            }
            do {
                self.record("Porta \(Self.version)")
                self.preResolveExcludeDomains()
                let connected = try self.connect()
                if self.lock.withLock({ self.stopped }) {
                    connected.session.cancel()
                    completionHandler(PortaError.retryable("tunnel was stopped during connection"))
                    return
                }
                let excludeDomains = self.lock.withLock { self.configuredExcludeDomains }
                if !excludeDomains.isEmpty {
                    connected.session.setExcludeDomains(excludeDomains)
                }
                let settings = TunnelSettings.make(info: connected.session.info, remoteAddress: connected.remoteAddress)
                self.setTunnelNetworkSettings(settings) { error in
                    if let error {
                        connected.session.cancel()
                        self.record("Could not apply the tunnel settings: \(error.localizedDescription)")
                        completionHandler(error)
                        return
                    }
                    let refresher = connected.manifestRefresh.map { spec in
                        Self.startManifestRefresher(spec, provider: self)
                    }
                    let installed = self.lock.withLock { () -> Bool in
                        if self.stopped {
                            return false
                        }
                        self.manifestRefreshTask?.cancel()
                        self.manifestRefreshTask = self.sleeping ? nil : refresher
                        self.activeManifestSpec = connected.manifestRefresh
                        self.activeRemoteAddress = connected.remoteAddress
                        self.session = connected.session
                        self.running = true
                        self.connectedAt = Date()
                        self.connectedServer = connected.server
                        if self.sleeping {
                            refresher?.cancel()
                            connected.session.setPowerSave(true)
                            self.armSleepStandbyLocked()
                        }
                        return true
                    }
                    guard installed else {
                        refresher?.cancel()
                        connected.session.cancel()
                        completionHandler(PortaError.retryable("tunnel was stopped before activation"))
                        return
                    }
                    self.readPackets()
                    self.startReceiving()
                    completionHandler(nil)
                }
            } catch {
                self.record("Connection failed: \(error)")
                completionHandler(error)
            }
        }
    }

    private enum StandbyOutcome {
        case suspend(TunnelSession)
        case wait(UInt64?)
        case stop
    }

    private func armSleepStandbyLocked() {
        sleepStandbyTask?.cancel()
        guard sleeping, running, !stopped, !idleStandby else {
            sleepStandbyTask = nil
            return
        }
        let baselineBytes = bytesSent &+ bytesReceived
        let standbyTask = Task.detached(priority: .utility) { [weak self] in
            var lastBytes = baselineBytes
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 60 * 1_000_000_000)
                if Task.isCancelled { return }
                guard let self else { return }
                let outcome = self.lock.withLock { () -> StandbyOutcome in
                    guard self.sleeping, self.running, !self.stopped, !self.idleStandby else {
                        return .stop
                    }
                    if self.reconnecting {
                        return .wait(nil)
                    }
                    guard let active = self.session else {
                        return .wait(nil)
                    }
                    let total = self.bytesSent &+ self.bytesReceived
                    if total != lastBytes {
                        return .wait(total)
                    }
                    self.session = nil
                    self.idleStandby = true
                    self.sleepStandbyTask = nil
                    return .suspend(active)
                }
                switch outcome {
                case .suspend(let active):
                    active.cancel()
                    self.record("Device asleep & idle for 60s; entering zero-heartbeat power-save standby")
                    return
                case .wait(let updated):
                    if let updated {
                        lastBytes = updated
                    }
                case .stop:
                    return
                }
            }
        }
        sleepStandbyTask = standbyTask
    }

    open override func sleep(completionHandler: @escaping () -> Void) {
        let (activeSession, refresher) = lock.withLock {
            () -> (TunnelSession?, Task<Void, Never>?) in
            sleeping = true
            let task = self.manifestRefreshTask
            self.manifestRefreshTask = nil
            armSleepStandbyLocked()
            return (self.session, task)
        }
        refresher?.cancel()
        activeSession?.setPowerSave(true)
        record("Device entering sleep; switching tunnel to low-power keepalive")
        completionHandler()
    }

    open override func wake() {
        let (activeSession, specToRestart, standbyTask, shouldResumeFromStandby) = lock.withLock {
            () -> (TunnelSession?, ManifestRefreshSpec?, Task<Void, Never>?, Bool) in
            sleeping = false
            let task = self.sleepStandbyTask
            self.sleepStandbyTask = nil
            if self.idleStandby {
                self.idleStandby = false
                return (nil, nil, task, self.running && !self.stopped)
            }
            let spec = (running && !stopped && manifestRefreshTask == nil) ? activeManifestSpec : nil
            return (self.session, spec, task, false)
        }
        standbyTask?.cancel()
        if shouldResumeFromStandby {
            record("Device woke from sleep; resuming tunnel from power-save standby")
            reconnect()
            return
        }
        activeSession?.setPowerSave(false)
        if let specToRestart {
            let refresher = Self.startManifestRefresher(specToRestart, provider: self)
            lock.withLock {
                if running && !stopped && !sleeping {
                    manifestRefreshTask?.cancel()
                    manifestRefreshTask = refresher
                } else {
                    refresher.cancel()
                }
            }
        }
        record("Device woke from sleep; restoring active tunnel keepalive")
    }

    open override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        record("Disconnected (reason \(reason.rawValue))")
        let (session, refresher, standbyTask, observation) = lock.withLock {
            () -> (TunnelSession?, Task<Void, Never>?, Task<Void, Never>?, NSKeyValueObservation?) in
            stopped = true
            running = false
            reconnecting = false
            migrating = false
            sleeping = false
            idleStandby = false
            connectedAt = nil
            connectedServer = nil
            activeManifestSpec = nil
            activeRemoteAddress = nil
            cachedDomainExcludeRoutes = []
            configuredExcludeDomains = []
            let task = self.manifestRefreshTask
            self.manifestRefreshTask = nil
            let standby = self.sleepStandbyTask
            self.sleepStandbyTask = nil
            let obs = self.pathObservation
            self.pathObservation = nil
            return (self.session, task, standby, obs)
        }
        observation?.invalidate()
        refresher?.cancel()
        standbyTask?.cancel()
        session?.cancel()
        TunnelSession.cancelPending()
        backoffCondition.lock()
        backoffCondition.broadcast()
        backoffCondition.unlock()
        connectQueue.async {
            let lateSession = self.lock.withLock { () -> TunnelSession? in
                let active = self.session
                self.session = nil
                return active
            }
            lateSession?.cancel()
            completionHandler()
        }
    }

    private static func networkSignature(_ path: NetworkExtension.NWPath?) -> String? {
        guard let path else { return nil }
        return "\(path.status.rawValue)|\(path.isExpensive)|\(path.isConstrained)"
    }

    private func startObservingNetworkPath() {
        let observation = observe(\.defaultPath, options: [.new]) { [weak self] provider, _ in
            guard let self else { return }
            let path = provider.defaultPath
            let nextSignature = Self.networkSignature(path)
            let sessionToHandle: TunnelSession? = self.lock.withLock {
                let previousPath = self.lastNetworkPath
                let previousSignature = self.lastNetworkSignature
                self.lastNetworkPath = path
                self.lastNetworkSignature = nextSignature
                let pathChanged: Bool
                if let previousPath, let path {
                    pathChanged = !path.isEqual(to: previousPath) || previousSignature != nextSignature
                } else {
                    pathChanged = previousSignature != nextSignature
                }
                guard self.running, !self.stopped, pathChanged else {
                    return nil
                }
                guard path?.status == .satisfied else {
                    return nil
                }
                if self.migrating {
                    self.migrationPending = true
                    return nil
                }
                if self.session != nil {
                    self.migrating = true
                    self.migrationPending = false
                }
                return self.session
            }
            if let path, path.status == .satisfied, sessionToHandle != nil || lock.withLock({ self.reconnecting }) {
                TunnelSession.notifyNetworkChange()
                if let active = sessionToHandle {
                    self.connectQueue.async {
                        while true {
                            guard self.lock.withLock({ self.running && !self.stopped && self.session === active }) else {
                                self.lock.withLock {
                                    self.migrating = false
                                    self.migrationPending = false
                                }
                                return
                            }
                            let migrated = (active.info.transport == "h3") && active.migrateNetwork()
                            if !migrated {
                                self.lock.withLock {
                                    self.migrating = false
                                    self.migrationPending = false
                                }
                                self.record("Underlying network changed; refreshing gateway paths")
                                active.cancel()
                                return
                            }
                            self.record("Underlying network changed; migrated HTTP/3 session seamlessly")
                            let shouldRetry = self.lock.withLock { () -> Bool in
                                if self.migrationPending {
                                    self.migrationPending = false
                                    return true
                                }
                                self.migrating = false
                                return false
                            }
                            if !shouldRetry {
                                return
                            }
                            TunnelSession.notifyNetworkChange()
                        }
                    }
                }
            }
        }
        lock.withLock {
            pathObservation?.invalidate()
            pathObservation = observation
        }
    }

    /// Answers `TunnelReport.request` with the tunnel's state.
    open override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard messageData == TunnelReport.request else {
            completionHandler?(nil)
            return
        }
        let report = lock.withLock {
            TunnelReport(
                info: connectedAt == nil ? nil : session?.currentInfo(),
                server: connectedAt == nil ? nil : connectedServer,
                connectedAt: connectedAt,
                bytesSent: bytesSent,
                bytesReceived: bytesReceived,
                log: log.entries
            )
        }
        completionHandler?(report.encoded())
    }

    /// Adds a line to the log the app shows. Never pass tokens.
    func record(_ message: String) {
        lock.withLock { log.append(message) }
    }

    static var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "unknown"
    }

    /// The IP of a relay given as `IP`, `IP:PORT` or `[IPv6]:PORT`.
    static func relayHost(_ relay: String) -> String {
        if relay.hasPrefix("["), let end = relay.firstIndex(of: "]") {
            return String(relay[relay.index(after: relay.startIndex)..<end])
        }
        let parts = relay.split(separator: ":")
        return parts.count == 2 ? String(parts[0]) : relay
    }

    private struct ManifestRefreshSpec: Sendable {
        let activeServer: String
        let serverUrls: [String]
        let relays: [String]
        let manifestSources: [String]
        let manifestKey: String
        let manifestSecret: String?
        let dohUrls: [String]
        let thumbprint: String?
        let tlsSni: String?
        let wsPath: String?
        let transport: String
        let evasion: String?
        let tlsEch: String?
        let echConfig: String?
        let cachePath: String?
        let warmStart: Bool
    }

    private struct Connected {
        let session: TunnelSession
        let server: String
        let remoteAddress: String
        let manifestRefresh: ManifestRefreshSpec?
    }

    static func normalizedHTTPSOrigin(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https",
              let host = components.host?.lowercased(), !host.isEmpty
        else {
            return nil
        }
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        let portSuffix: String
        if let port = components.port, port > 0, port != 443 {
            portSuffix = ":\(port)"
        } else {
            portSuffix = ""
        }
        return "https://\(formattedHost)\(portSuffix)"
    }

    static func manifestSourcesWithActiveGatewayGossip(
        _ sources: [String],
        activeServer: String
    ) -> [String] {
        guard Profile.isHTTPSOrigin(activeServer),
              let activeOrigin = normalizedHTTPSOrigin(activeServer)
        else { return sources }
        if sources.contains(where: { normalizedHTTPSOrigin($0) == activeOrigin }) {
            return sources
        }
        let gossip = "\(activeOrigin)/v1/manifest"
        var out: [String] = []
        out.reserveCapacity(sources.count + 1)
        var inserted = false
        for src in sources {
            if !inserted && src.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased().hasPrefix("inline:")
            {
                out.append(gossip)
                inserted = true
            }
            out.append(src)
        }
        if !inserted {
            out.append(gossip)
        }
        return out
    }

    private static func startManifestRefresher(
        _ spec: ManifestRefreshSpec,
        provider: PortaPacketTunnelProvider
    ) -> Task<Void, Never> {
        let effectiveSources = manifestSourcesWithActiveGatewayGossip(
            spec.manifestSources,
            activeServer: spec.activeServer
        )
        return Task.detached(priority: .utility) { [weak provider] in
            var firstPass = true
            while !Task.isCancelled {
                let delaySeconds: UInt64 = (firstPass && spec.warmStart) ? 15 : 30 * 60
                firstPass = false
                try? await Task.sleep(nanoseconds: delaySeconds * 1_000_000_000)
                if Task.isCancelled { break }
                guard let refreshed = try? TunnelSession.resolveCandidates(
                    serverUrls: spec.serverUrls,
                    relays: spec.relays,
                    manifestSources: effectiveSources,
                    manifestKey: spec.manifestKey,
                    manifestSecret: spec.manifestSecret,
                    dohUrls: spec.dohUrls,
                    thumbprint: spec.thumbprint,
                    tlsSni: spec.tlsSni,
                    wsPath: spec.wsPath,
                    transport: spec.transport,
                    evasion: spec.evasion,
                    tlsEch: spec.tlsEch,
                    echConfig: spec.echConfig,
                    cacheDir: spec.cachePath,
                    skipProbes: true
                ) else {
                    continue
                }
                if ResolvedCandidate.shouldMigrateDrainingGateway(
                    activeServer: spec.activeServer,
                    candidates: refreshed
                ) {
                    let jitterMillis = UInt64.random(in: 5_000 ... 25_000)
                    try? await Task.sleep(nanoseconds: jitterMillis * 1_000_000)
                    if Task.isCancelled { break }
                    provider?.record("Active gateway is draining; migrating to a healthy gateway")
                    provider?.reconnect()
                    break
                }
            }
        }
    }

    /// Connects to the first gateway that accepts the device, trying the
    /// backups in order on failures that another gateway may not have.
    private func connect() throws -> Connected {
        guard let configuration = protocolConfiguration as? NETunnelProviderProtocol else {
            throw PortaError.permanent("the VPN configuration has no gateway")
        }
        let options = configuration.providerConfiguration ?? [:]
        let configuredOrigin = (options["serverOrigin"] as? String) ?? configuration.serverAddress ?? ""
        let server = Profile.isHTTPSOrigin(configuredOrigin) ? configuredOrigin : ""
        let backups = (options["backupServers"] as? [String] ?? []).filter(Profile.isHTTPSOrigin)
        let manifestUrls = options["manifestUrls"] as? [String] ?? []
        let manifestPublicKey = options["manifestPublicKey"] as? String
        let manifestSecret: String?
        if let secretRef = options["manifestSecretReference"] as? Data {
            manifestSecret = try Self.token(reference: secretRef)
        } else {
            manifestSecret = options["manifestSecret"] as? String
        }
        let dohUrls = options["dohUrls"] as? [String] ?? []
        let originRelays = options["relays"] as? [String] ?? []
        if server.isEmpty && manifestUrls.isEmpty {
            throw PortaError.permanent("the VPN configuration has no gateway")
        }
        let token = try Self.token(reference: configuration.passwordReference)
        let identity = try DeviceIdentity.loadOrCreate(
            tag: options["identityTag"] as? String ?? "dev.porta.device-key",
            accessGroup: options["accessGroup"] as? String,
            deviceName: Self.deviceName()
        )
        let rawTransport = (options["transport"] as? String) ?? "auto"
        let transport = TunnelTransport.from(code: rawTransport)
        let profileWsPath = (options["wsPath"] as? String).flatMap { Profile.isWsPath($0) ? $0 : nil }
        let profileTlsSni = (options["tlsSni"] as? String).flatMap(Profile.normalizeTlsSni)
        let rawThumbprint = (options["thumbprint"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let profileThumbprint: String?
        if rawThumbprint.isEmpty {
            profileThumbprint = nil
        } else if let normalized = Profile.normalizeThumbprint(rawThumbprint) {
            profileThumbprint = normalized
        } else {
            throw PortaError.permanent("invalid server certificate thumbprint")
        }
        let profileEvasion = (options["evasion"] as? String).flatMap(Profile.normalizeEvasion)
        let profileTlsEch = (options["tlsEch"] as? String).flatMap(Profile.normalizeTlsEch)
        let profileEchConfig = (options["echConfig"] as? String).flatMap(Profile.normalizeEchConfig)
        let singleRelay = (options["relayAddress"] as? String) ?? ""
        let bypassChina = (options["bypassChina"] as? Bool) ?? false
        var excludeRoutes = (options["excludeRoutes"] as? [String] ?? []).filter(Profile.isExcludedPrefix)
        let domainPrefixes = lock.withLock { cachedDomainExcludeRoutes }
        for prefix in domainPrefixes where !excludeRoutes.contains(prefix) {
            excludeRoutes.append(prefix)
        }

        let initialServers: [String] = (server.isEmpty ? [] : [server]) + backups
        var combinedRelays = originRelays
        if !singleRelay.isEmpty, initialServers.count == 1 {
            combinedRelays.insert("\(initialServers[0])=\(singleRelay)", at: 0)
        }
        let fm = FileManager.default
        let legacyCacheDir = fm
            .urls(for: .cachesDirectory, in: .userDomainMask)
            .first?
            .appendingPathComponent("porta-manifests", isDirectory: true)
        let cacheDir = (fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.urls(for: .cachesDirectory, in: .userDomainMask).first)?
            .appendingPathComponent("porta-manifests", isDirectory: true)
        if let cacheDir {
            try? fm.createDirectory(at: cacheDir, withIntermediateDirectories: true)
            if let legacyCacheDir, legacyCacheDir.path != cacheDir.path {
                let existing = (try? fm.contentsOfDirectory(atPath: cacheDir.path)) ?? []
                if existing.isEmpty, let legacyFiles = try? fm.contentsOfDirectory(atPath: legacyCacheDir.path) {
                    for file in legacyFiles {
                        try? fm.copyItem(
                            at: legacyCacheDir.appendingPathComponent(file),
                            to: cacheDir.appendingPathComponent(file)
                        )
                    }
                }
            }
        }
        let cacheWasEmpty = cacheDir.map {
            ((try? FileManager.default.contentsOfDirectory(atPath: $0.path)) ?? []).isEmpty
        } ?? false
        let hasManifestRefresh = !manifestUrls.isEmpty && !(manifestPublicKey ?? "").isEmpty
        let candidates = try TunnelSession.resolveCandidates(
            serverUrls: initialServers,
            relays: combinedRelays,
            manifestSources: manifestUrls,
            manifestKey: manifestPublicKey,
            manifestSecret: manifestSecret,
            dohUrls: dohUrls,
            thumbprint: profileThumbprint,
            tlsSni: profileTlsSni,
            wsPath: profileWsPath,
            transport: rawTransport,
            evasion: profileEvasion,
            tlsEch: profileTlsEch,
            echConfig: profileEchConfig,
            cacheDir: cacheDir?.path
        )
        var lastError: Error = PortaError.retryable("no gateway answered")
        for candidate in candidates {
            if lock.withLock({ stopped }) {
                throw PortaError.retryable("tunnel was stopped")
            }
            let candidateTransport = candidate.transport.isEmpty
                ? transport
                : TunnelTransport.from(code: candidate.transport)
            let candidateThumbprint = candidate.thumbprint.isEmpty ? profileThumbprint : candidate.thumbprint
            let candidateSni = candidate.sni.isEmpty ? profileTlsSni : candidate.sni
            let candidateWsPath = candidate.wsPath.isEmpty ? profileWsPath : candidate.wsPath
            let candidateEchConfig = candidate.echConfig.isEmpty ? profileEchConfig : candidate.echConfig
            let candidateEvasion = candidate.evasionJson.isEmpty ? profileEvasion : candidate.evasionJson
            let candidateDohUrls = candidate.dohUrls.isEmpty ? dohUrls : candidate.dohUrls
            record("Connecting to \(candidate.server) (\(candidate.remoteAddress))")
            do {
                let session = try TunnelSession.connect(
                    server: candidate.server,
                    token: token,
                    identity: identity,
                    remoteAddress: candidate.remoteAddress,
                    thumbprint: candidateThumbprint,
                    tlsSni: candidateSni,
                    wsPath: candidateWsPath,
                    excludeRoutes: excludeRoutes,
                    dohUrls: candidateDohUrls,
                    bypassChina: bypassChina,
                    transport: candidateTransport,
                    evasion: candidateEvasion,
                    tlsEch: profileTlsEch,
                    echConfig: candidateEchConfig
                )
                recordConnected(session)
                let refreshSpec: ManifestRefreshSpec? = hasManifestRefresh
                    ? ManifestRefreshSpec(
                        activeServer: candidate.server,
                        serverUrls: initialServers,
                        relays: combinedRelays,
                        manifestSources: manifestUrls,
                        manifestKey: manifestPublicKey ?? "",
                        manifestSecret: manifestSecret,
                        dohUrls: dohUrls,
                        thumbprint: profileThumbprint,
                        tlsSni: profileTlsSni,
                        wsPath: profileWsPath,
                        transport: rawTransport,
                        evasion: profileEvasion,
                        tlsEch: profileTlsEch,
                        echConfig: profileEchConfig,
                        cachePath: cacheDir?.path,
                        warmStart: cacheWasEmpty
                    )
                    : nil
                return Connected(
                    session: session,
                    server: candidate.server,
                    remoteAddress: session.info.remoteAddress ?? Self.relayHost(candidate.remoteAddress),
                    manifestRefresh: refreshSpec
                )
            } catch let error as PortaError {
                record("\(candidate.server): \(error)")
                lastError = error
                if case .retryable = error { continue }
                throw error
            }
        }
        throw lastError
    }

    private func recordConnected(_ session: TunnelSession) {
        let info = session.info
        let transport: String
        switch info.transport {
        case "h3": transport = "HTTP/3"
        case "ws": transport = "WebSocket"
        default: transport = "HTTP/2"
        }
        var line = "Connected over \(transport); address \(info.address)"
        if let address6 = info.address6 { line += ", \(address6)" }
        line += "; MTU \(info.mtu)"
        if let dns = info.dns { line += "; DNS \(dns)" }
        if !info.fullTunnel { line += "; split tunnel with \(info.routes.count + info.routes6.count) routes" }
        record(line)
    }

    private static func isWakeWorthyUnicastPacket(_ packet: Data) -> Bool {
        guard packet.count >= 20 else { return false }
        let version = packet[packet.startIndex] >> 4
        if version == 4 {
            let dst0 = packet[packet.startIndex + 16]
            // Ignore multicast (224.0.0.0/4), broadcast (255.x), loopback (127.x), 0.x.
            return dst0 != 0 && dst0 != 127 && dst0 < 224
        }
        if version == 6 && packet.count >= 40 {
            let dst0 = packet[packet.startIndex + 24]
            let dst1 = packet[packet.startIndex + 25]
            // Ignore IPv6 multicast (ff00::/8) and link-local (fe80::/10).
            return dst0 != 0xFF && !(dst0 == 0xFE && (dst1 & 0xC0) == 0x80)
        }
        return false
    }

    /// Moves packets from the system into the tunnel in a single batched FFI call.
    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            let (session, running, wakeFromStandby) = self.lock.withLock { () -> (TunnelSession?, Bool, Bool) in
                guard self.running else { return (nil, false, false) }
                if let active = self.session {
                    return (active, true, false)
                }
                if self.idleStandby && packets.contains(where: Self.isWakeWorthyUnicastPacket) {
                    self.idleStandby = false
                    return (nil, true, true)
                }
                return (nil, true, false)
            }
            guard running else { return }
            if wakeFromStandby {
                self.record("Outbound traffic detected; resuming tunnel from power-save standby")
                self.reconnect()
            } else if let session, !packets.isEmpty {
                if let sent = try? session.sendBatch(packets), sent > 0 {
                    self.lock.withLock { self.bytesSent += sent }
                }
            }
            self.readPackets()
        }
    }

    /// Moves packets from the tunnel to the system in batches using one reused
    /// scratch buffer, polls dynamic DNS-snooped wildcard exclusions, and
    /// reconnects when the tunnel drops.
    private func startReceiving() {
        let thread = Thread { [weak self] in
            var scratch = [UInt8](repeating: 0, count: 65_536)
            var lastDynamicVersion: UInt64 = 0
            var lastDynamicPoll = Date.distantPast
            while let self {
                let (session, running, hasDynamicDomains) = self.lock.withLock {
                    (self.session, self.running, !self.configuredExcludeDomains.isEmpty)
                }
                guard running, let session else { return }
                do {
                    // Block purely event-driven (timeout: 0 => zero idle wakeups/hour)
                    // when no dynamic domain exclusions are configured; otherwise use
                    // a relaxed 15s timeout so idle iOS extensions stay asleep.
                    let waitTimeout: TimeInterval = hasDynamicDomains ? 15 : 0
                    let batch = try session.receiveBatch(into: &scratch, maxPackets: 64, timeout: waitTimeout)
                    if !batch.packets.isEmpty {
                        self.lock.withLock { self.bytesReceived += batch.totalBytes }
                        self.packetFlow.writePackets(batch.packets, withProtocols: batch.protocols)
                    }
                    if hasDynamicDomains {
                        let now = Date()
                        if now.timeIntervalSince(lastDynamicPoll) >= 2.0 {
                            lastDynamicPoll = now
                            if let dynamicPrefixes = session.pollDynamicExcludeRoutes(lastVersion: &lastDynamicVersion) {
                                self.applyDynamicDomainExcludes(dynamicPrefixes, for: session)
                            }
                        }
                    }
                } catch let error as PortaError {
                    guard self.lock.withLock({ self.running && !self.stopped && self.session === session }) else { return }
                    if case .retryable = error {
                        self.record("Connection lost: \(error)")
                        self.reconnect()
                    } else {
                        self.record("Connection ended: \(error)")
                        self.cancelTunnelWithError(error)
                    }
                    return
                } catch {
                    guard self.lock.withLock({ self.running && !self.stopped && self.session === session }) else { return }
                    self.record("Connection ended: \(error.localizedDescription)")
                    self.cancelTunnelWithError(error)
                    return
                }
            }
        }
        thread.name = "dev.porta.tunnel.receive"
        thread.start()
    }

    private func applyDynamicDomainExcludes(_ prefixes: [String], for activeSession: TunnelSession) {
        let remoteAddr = lock.withLock { () -> String? in
            guard running, !stopped, session === activeSession else { return nil }
            return activeRemoteAddress
        }
        guard let remoteAddr else { return }
        var updatedInfo = activeSession.info
        guard updatedInfo.fullTunnel else { return }
        for prefix in prefixes {
            if prefix.contains(":") {
                if !updatedInfo.excludeRoutes6.contains(prefix) {
                    updatedInfo.excludeRoutes6.append(prefix)
                }
            } else if !updatedInfo.excludeRoutes.contains(prefix) {
                updatedInfo.excludeRoutes.append(prefix)
            }
        }
        let settings = TunnelSettings.make(info: updatedInfo, remoteAddress: remoteAddr)
        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                self?.record("Could not update dynamic domain routes: \(error.localizedDescription)")
            }
        }
    }

    private func reconnect() {
        let (shouldStart, oldSession, oldRefresher, initialBackoff) = lock.withLock {
            () -> (Bool, TunnelSession?, Task<Void, Never>?, TimeInterval) in
            guard running, !stopped, !reconnecting else {
                return (false, nil, nil, 0.25)
            }
            reconnecting = true
            let stable = connectedAt.map { Date().timeIntervalSince($0) >= Self.stableSessionInterval } ?? false
            if stable {
                consecutiveShortFailures = 0
            } else {
                consecutiveShortFailures += 1
            }
            let exp = max(0, min(consecutiveShortFailures - 1, 7))
            let startDelay = min(0.25 * pow(2.0, Double(exp)), 30.0)
            connectedAt = nil
            connectedServer = nil
            let previousSession = session
            session = nil
            let previousRefresher = manifestRefreshTask
            manifestRefreshTask = nil
            return (true, previousSession, previousRefresher, startDelay)
        }
        guard shouldStart else { return }
        oldRefresher?.cancel()
        oldSession?.cancel()
        reasserting = true
        connectQueue.async {
            var baseDelay: TimeInterval = initialBackoff
            while self.lock.withLock({ self.running && !self.stopped }) {
                do {
                    let connected = try self.connect()
                    if self.lock.withLock({ !self.running || self.stopped }) {
                        connected.session.cancel()
                        return
                    }
                    let excludeDomains = self.lock.withLock { self.configuredExcludeDomains }
                    if !excludeDomains.isEmpty {
                        connected.session.setExcludeDomains(excludeDomains)
                    }
                    let settings = TunnelSettings.make(info: connected.session.info, remoteAddress: connected.remoteAddress)
                    self.setTunnelNetworkSettings(settings) { error in
                        if let error {
                            connected.session.cancel()
                            self.record("Could not apply reconnected tunnel settings: \(error.localizedDescription)")
                            self.lock.withLock { self.reconnecting = false }
                            self.reconnect()
                            return
                        }
                        let refresher = connected.manifestRefresh.map { spec in
                            Self.startManifestRefresher(spec, provider: self)
                        }
                        let installed = self.lock.withLock { () -> Bool in
                            guard self.running, !self.stopped else {
                                return false
                            }
                            self.manifestRefreshTask?.cancel()
                            self.manifestRefreshTask = self.sleeping ? nil : refresher
                            self.activeManifestSpec = connected.manifestRefresh
                            self.activeRemoteAddress = connected.remoteAddress
                            self.session = connected.session
                            self.connectedAt = Date()
                            self.connectedServer = connected.server
                            self.reconnecting = false
                            if self.sleeping {
                                refresher?.cancel()
                                connected.session.setPowerSave(true)
                                self.armSleepStandbyLocked()
                            }
                            return true
                        }
                        guard installed else {
                            refresher?.cancel()
                            connected.session.cancel()
                            return
                        }
                        self.reasserting = false
                        self.startReceiving()
                    }
                    return
                } catch PortaError.retryable {
                    if self.lock.withLock({ !self.running || self.stopped }) {
                        break
                    }
                    let jitteredDelay = baseDelay * Double.random(in: 0.85 ... 1.25)
                    self.record("Reconnecting in \(max(1, Int(jitteredDelay.rounded(.up)))) s")
                    let deadline = Date().addingTimeInterval(jitteredDelay)
                    self.backoffCondition.lock()
                    while Date() < deadline && !self.lock.withLock({ !self.running || self.stopped }) {
                        if !self.backoffCondition.wait(until: deadline) {
                            break
                        }
                    }
                    self.backoffCondition.unlock()
                    baseDelay = min(baseDelay * 2, 30)
                } catch {
                    self.lock.withLock { self.reconnecting = false }
                    self.record("Reconnecting failed: \(error)")
                    self.cancelTunnelWithError(error)
                    return
                }
            }
            self.lock.withLock { self.reconnecting = false }
        }
    }

    /// The account token the app stored in the keychain.
    static func token(reference: Data?) throws -> String {
        guard let reference else {
            throw PortaError.permanent("the VPN configuration has no token")
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecValuePersistentRef as String: reference,
            kSecReturnData as String: true,
            kSecUseDataProtectionKeychain as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let token = String(data: data, encoding: .utf8)
        else {
            throw PortaError.permanent("cannot read the account token from the keychain")
        }
        return token
    }

    /// A readable name for the device; the gateway shows it next to the
    /// device ID, which is what identifies the device.
    static func deviceName() -> String {
        #if os(macOS)
        return Host.current().localizedName ?? ProcessInfo.processInfo.hostName
        #else
        // iOS hides the name the user gave the device; the model identifier,
        // such as iPhone15,2, is the most specific name available.
        let host = ProcessInfo.processInfo.hostName
        if !host.isEmpty, host != "localhost" {
            return host
        }
        var system = utsname()
        uname(&system)
        let machine = withUnsafeBytes(of: &system.machine) { bytes in
            String(decoding: bytes.prefix(while: { $0 != 0 }), as: UTF8.self)
        }
        return machine.isEmpty ? "iOS" : machine
        #endif
    }

    /// Resolves configured `excludeDomains` once before tunnel DNS is installed
    /// (with a bounded 2-second deadline) and caches the prefixes so reconnect
    /// retries never block on dead tunnel DNS or stall `stopTunnel`.
    private func preResolveExcludeDomains() {
        guard let configuration = protocolConfiguration as? NETunnelProviderProtocol,
              let rawDomains = configuration.providerConfiguration?["excludeDomains"] as? [String],
              !rawDomains.isEmpty
        else { return }
        let cleaned = rawDomains
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { !$0.isEmpty }
        lock.withLock {
            if !stopped {
                configuredExcludeDomains = cleaned
            }
        }
        let prefixes = Self.resolveExcludeDomains(cleaned, timeout: 2.0) { [weak self] in
            self?.lock.withLock { self?.stopped ?? true } ?? true
        }
        lock.withLock {
            if !stopped {
                cachedDomainExcludeRoutes = prefixes
            }
        }
    }

    /// Resolves excluded domain names concurrently (capped at 64 entries and
    /// bounded by `timeout`) to deduplicated routable unicast `/32` and `/128`
    /// host bypass prefixes, ignoring invalid or non-routable IPs.
    static func resolveExcludeDomains(
        _ domains: [String],
        timeout: TimeInterval = 2.0,
        isCancelled: @escaping () -> Bool = { false }
    ) -> [String] {
        var hosts: [String] = []
        var seenHosts: Set<String> = []
        for raw in domains {
            for part in raw.split(separator: ",") {
                let trimmed = String(part)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .lowercased()
                    .trimmingCharacters(in: CharacterSet(charactersIn: "."))
                let host = trimmed.hasPrefix("*.") ? String(trimmed.dropFirst(2)) : trimmed
                guard !host.isEmpty, host.count <= 253, !host.contains(" "), !host.contains("/") else {
                    continue
                }
                if seenHosts.insert(host).inserted {
                    hosts.append(host)
                    if hosts.count >= 64 { break }
                }
            }
            if hosts.count >= 64 { break }
        }
        guard !hosts.isEmpty, !isCancelled() else { return [] }

        let resultLock = NSLock()
        var prefixes: [String] = []
        var seenPrefixes: Set<String> = []
        let group = DispatchGroup()
        let queue = DispatchQueue(label: "dev.porta.exclude-dns", attributes: .concurrent)

        for host in hosts {
            group.enter()
            queue.async {
                defer { group.leave() }
                guard !isCancelled() else { return }
                let resolved = resolveAll(host: host)
                guard !isCancelled(), !resolved.isEmpty else { return }
                resultLock.withLock {
                    for (family, ip) in resolved {
                        guard isRoutableUnicastBypass(family: family, ip: ip) else { continue }
                        let cidr = family == AF_INET6 ? "\(ip)/128" : "\(ip)/32"
                        if seenPrefixes.insert(cidr).inserted {
                            prefixes.append(cidr)
                        }
                    }
                }
            }
        }

        let deadline = Date().addingTimeInterval(max(0.1, timeout))
        while Date() < deadline && !isCancelled() {
            let slice = min(0.05, max(0.01, deadline.timeIntervalSinceNow))
            if group.wait(timeout: .now() + slice) == .success {
                break
            }
        }
        return resultLock.withLock { prefixes }
    }

    private static func isRoutableUnicastBypass(family: Int32, ip: String) -> Bool {
        if family == AF_INET {
            var addr = in_addr()
            guard inet_pton(AF_INET, ip, &addr) == 1 else { return false }
            let hostOrder = UInt32(bigEndian: addr.s_addr)
            let b0 = (hostOrder >> 24) & 0xff
            let b1 = (hostOrder >> 16) & 0xff
            if b0 == 0 || b0 == 127 || b0 >= 224 { return false }
            if b0 == 169 && b1 == 254 { return false }
            return true
        }
        if family == AF_INET6 {
            var addr = in6_addr()
            guard inet_pton(AF_INET6, ip, &addr) == 1 else { return false }
            let bytes = withUnsafeBytes(of: &addr) { Array($0) }
            guard bytes.count == 16 else { return false }
            let isZero = bytes.allSatisfy { $0 == 0 }
            let isLoopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
            let isMulticast = bytes[0] == 0xff
            let isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
            if isZero || isLoopback || isMulticast || isLinkLocal { return false }
            return true
        }
        return false
    }

    /// All numeric addresses of `host`.
    static func resolveAll(host: String) -> [(Int32, String)] {
        var hints = addrinfo(
            ai_flags: AI_ADDRCONFIG,
            ai_family: AF_UNSPEC,
            ai_socktype: SOCK_DGRAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            ai_canonname: nil,
            ai_addr: nil,
            ai_next: nil
        )
        var result: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &result) == 0, let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var addresses: [(Int32, String)] = []
        var entry: UnsafeMutablePointer<addrinfo>? = first
        while let current = entry {
            var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(current.pointee.ai_addr, current.pointee.ai_addrlen, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 {
                addresses.append((current.pointee.ai_family, String(cString: name)))
            }
            entry = current.pointee.ai_next
        }
        return addresses
    }

    /// A numeric address of `host`, IPv4 first.
    static func resolve(host: String) -> String? {
        let addresses = resolveAll(host: host)
        return addresses.first(where: { $0.0 == AF_INET })?.1 ?? addresses.first?.1
    }
}
