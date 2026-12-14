import Foundation

/// A gateway profile imported from the `porta://profile` setup link that
/// the download page shows as a QR code (see docs/endpoints.md).
public struct Profile: Equatable {
    public var server: String
    public var token: String
    public var name: String?
    public var backupServers: [String]
    public var relayAddress: String?
    public var relays: [String]
    public var manifestUrls: [String]
    public var manifestPublicKey: String?
    public var manifestSecret: String?
    public var dohUrls: [String]
    public var transport: String?
    public var wsPath: String?
    public var tlsSni: String?
    public var thumbprint: String?
    public var evasion: String?
    public var tlsEch: String?
    public var echConfig: String?
    public var bypassChina: Bool
    public var excludeRoutes: [String]
    public var excludeDomains: [String]

    public init(
        server: String,
        token: String,
        name: String? = nil,
        backupServers: [String] = [],
        relayAddress: String? = nil,
        relays: [String] = [],
        manifestUrls: [String] = [],
        manifestPublicKey: String? = nil,
        manifestSecret: String? = nil,
        dohUrls: [String] = [],
        transport: String? = nil,
        wsPath: String? = nil,
        tlsSni: String? = nil,
        thumbprint: String? = nil,
        evasion: String? = nil,
        tlsEch: String? = nil,
        echConfig: String? = nil,
        bypassChina: Bool = false,
        excludeRoutes: [String] = [],
        excludeDomains: [String] = []
    ) {
        self.server = server
        self.token = token
        self.name = name
        self.backupServers = backupServers
        self.relayAddress = relayAddress
        self.relays = relays
        self.manifestUrls = manifestUrls
        self.manifestPublicKey = manifestPublicKey
        self.manifestSecret = manifestSecret
        self.dohUrls = dohUrls
        self.transport = transport
        self.wsPath = wsPath
        self.tlsSni = tlsSni
        self.thumbprint = thumbprint
        self.evasion = evasion
        self.tlsEch = tlsEch
        self.echConfig = echConfig
        self.bypassChina = bypassChina
        self.excludeRoutes = excludeRoutes
        self.excludeDomains = excludeDomains
    }

    /// Parses a setup link, rejecting anything the Android app rejects.
    public init(setupLink: String) throws {
        func invalid(_ reason: String) -> PortaError {
            .permanent("invalid setup link: \(reason)")
        }
        guard setupLink.utf8.count <= 12288 else { throw invalid("too long") }
        guard setupLink == setupLink.trimmingCharacters(in: .whitespacesAndNewlines),
              !setupLink.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        else { throw invalid("surrounding whitespace or control characters") }
        let prefix = "porta://profile?"
        guard setupLink.hasPrefix(prefix) else { throw invalid("not a Porta profile") }
        let singleFields: Set<String> = [
            "v", "server", "token", "name", "manifest_secret", "transport",
            "ws_path", "sni", "thumbprint", "evasion",
            "tls_fragment", "tls_sni_mode", "tls_padding", "quic_evasion",
            "tls_ech", "ech", "ech_config", "bypass_china",
        ]
        let repeatableFields: Set<String> = [
            "backup", "manifest", "manifest_key", "doh", "relay",
            "exclude", "exclude_domain", "exclude_domains",
        ]
        var fields: [String: String] = [:]
        var backups: [String] = []
        var manifests: [String] = []
        var manifestKeys: [String] = []
        var dohs: [String] = []
        var rawRelays: [String] = []
        var rawExcludes: [String] = []
        var rawExcludeDomains: [String] = []
        for pair in setupLink.dropFirst(prefix.count).split(separator: "&", omittingEmptySubsequences: false) {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let key = Profile.formDecode(String(parts[0])),
                  let value = Profile.formDecode(String(parts[1]))
            else { throw invalid("malformed encoding") }
            if singleFields.contains(key) {
                guard fields[key] == nil else { throw invalid("duplicate field \(key)") }
                fields[key] = value
            } else if repeatableFields.contains(key) {
                switch key {
                case "backup": backups.append(value)
                case "manifest": manifests.append(value)
                case "manifest_key":
                    for part in value.split(separator: ",", omittingEmptySubsequences: false) {
                        let trimmed = part.trimmingCharacters(in: .whitespaces)
                        if trimmed.isEmpty { throw invalid("empty manifest_key entry") }
                        if !manifestKeys.contains(trimmed) {
                            manifestKeys.append(trimmed)
                        }
                    }
                case "doh": dohs.append(value)
                case "relay": rawRelays.append(value)
                case "exclude": rawExcludes.append(value)
                case "exclude_domain", "exclude_domains":
                    for part in value.split(separator: ",", omittingEmptySubsequences: true) {
                        let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
                        if !trimmed.isEmpty {
                            rawExcludeDomains.append(trimmed)
                        }
                    }
                default: break
                }
            } else {
                throw invalid("unknown field \(key)")
            }
        }
        guard fields["v"] == "1" else { throw invalid("unsupported version") }
        guard let token = fields["token"] else {
            throw invalid("token is required")
        }
        let joinedManifestKey: String? = manifestKeys.isEmpty ? nil : manifestKeys.joined(separator: ",")
        if !manifests.isEmpty {
            guard (1 ... 8).contains(manifestKeys.count),
                  manifestKeys.allSatisfy({ key in
                      (32 ... 256).contains(key.utf8.count) &&
                          key.unicodeScalars.allSatisfy({
                              ("0"..."9").contains($0) || ("a"..."z").contains($0) || ("A"..."Z").contains($0) || $0 == "-" || $0 == "_"
                          })
                  })
            else { throw invalid("manifest URLs require 1..8 base64url manifest_key values") }
            for manifest in manifests {
                if let inlinePayload = manifest.hasPrefix("inline:") ? String(manifest.dropFirst(7)) : nil {
                    guard (16 ... 8185).contains(inlinePayload.utf8.count),
                          inlinePayload.unicodeScalars.allSatisfy({
                              ("0"..."9").contains($0) || ("a"..."z").contains($0) || ("A"..."Z").contains($0)
                                  || $0 == "-" || $0 == "_" || $0 == "+" || $0 == "/" || $0 == "="
                          })
                    else { throw invalid("inline manifest must be base64/base64url within 8 KiB") }
                } else {
                    guard !manifest.isEmpty, manifest.utf8.count <= 512,
                          manifest.hasPrefix("https://") || manifest.hasPrefix("dns:")
                    else { throw invalid("manifest must be an https:// URL, dns: domain, or inline: seed") }
                }
            }
        } else if joinedManifestKey != nil || fields["manifest_secret"] != nil {
            throw invalid("manifest_key and manifest_secret require a manifest URL")
        }
        let server: String
        if let explicitServer = fields["server"] {
            guard explicitServer.utf8.count <= 512, Profile.isHTTPSOrigin(explicitServer) else {
                throw invalid("the server must be an HTTPS origin")
            }
            server = explicitServer
        } else if !manifests.isEmpty {
            server = ""
        } else {
            throw invalid("server or manifest is required")
        }
        guard backups.count <= 16 else {
            throw invalid("a profile lists at most 16 backup gateways")
        }
        for backup in backups {
            guard backup.utf8.count <= 512, Profile.isHTTPSOrigin(backup) else {
                throw invalid("backup servers must be HTTPS origins")
            }
        }
        var singleRelay: String?
        var originRelays: [String] = []
        if rawRelays.count == 1, !rawRelays[0].contains("=") {
            let relay = rawRelays[0]
            guard !relay.isEmpty, relay.utf8.count <= 128, !server.isEmpty else {
                throw invalid("invalid relay")
            }
            guard backups.isEmpty else { throw invalid("relay and backup servers cannot both be set") }
            singleRelay = relay
        } else if !rawRelays.isEmpty {
            guard rawRelays.count <= 16,
                  rawRelays.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 512 && Profile.isOriginRelayMapping($0) })
            else { throw invalid("invalid origin relay mapping") }
            originRelays = rawRelays
        }
        for doh in dohs {
            guard doh == "auto" || (doh.utf8.count <= 512 && doh.hasPrefix("https://")) else {
                throw invalid("doh must be auto or an https:// URL")
            }
        }
        var normalizedTransport: String?
        if let transport = fields["transport"] {
            switch transport {
            case "auto", "h3", "h2", "ws": normalizedTransport = transport
            case "prefer-h2", "prefer_h2": normalizedTransport = "prefer-h2"
            default: throw invalid("unsupported transport \(transport)")
            }
        }
        if let wsPath = fields["ws_path"], !Profile.isWsPath(wsPath) {
            throw invalid("invalid ws_path \(wsPath)")
        }
        let normalizedSni: String?
        if let rawSni = fields["sni"] {
            guard let cleanSni = Profile.normalizeTlsSni(rawSni) else {
                throw invalid("invalid sni \(rawSni)")
            }
            normalizedSni = cleanSni
        } else {
            normalizedSni = nil
        }
        let normalizedThumbprint: String?
        if let rawThumbprint = fields["thumbprint"] {
            guard let cleanThumbprint = Profile.normalizeThumbprint(rawThumbprint) else {
                throw invalid("invalid thumbprint \(rawThumbprint)")
            }
            normalizedThumbprint = cleanThumbprint
        } else {
            normalizedThumbprint = nil
        }
        let baseEvasionPreset: String?
        if let rawEvasion = fields["evasion"] {
            guard let cleanEvasion = Profile.normalizeEvasionPreset(rawEvasion) else {
                throw invalid("unsupported evasion \(rawEvasion)")
            }
            baseEvasionPreset = cleanEvasion
        } else {
            baseEvasionPreset = nil
        }
        if fields["tls_ech"] != nil && fields["ech"] != nil {
            throw invalid("duplicate field tls_ech")
        }
        let normalizedEchConfig: String?
        if let rawEchConfig = fields["ech_config"] {
            guard let cleanEchConfig = Profile.normalizeEchConfig(rawEchConfig) else {
                throw invalid("invalid ech_config")
            }
            normalizedEchConfig = cleanEchConfig
        } else {
            normalizedEchConfig = nil
        }
        let explicitTlsEch: String?
        if let rawTlsEch = fields["tls_ech"] ?? fields["ech"] {
            guard let cleanTlsEch = Profile.normalizeTlsEch(rawTlsEch) else {
                throw invalid("unsupported tls_ech \(rawTlsEch)")
            }
            explicitTlsEch = cleanTlsEch
        } else {
            explicitTlsEch = nil
        }
        let hasFineGrainedEvasion =
            fields["tls_fragment"] != nil ||
            fields["tls_sni_mode"] != nil ||
            fields["tls_padding"] != nil ||
            fields["quic_evasion"] != nil
        let normalizedEvasion: String?
        if hasFineGrainedEvasion {
            guard let resolved = Profile.resolveFineGrainedEvasion(
                basePreset: baseEvasionPreset,
                rawTlsFragment: fields["tls_fragment"],
                rawTlsSniMode: fields["tls_sni_mode"],
                rawTlsPadding: fields["tls_padding"],
                rawQuicEvasion: fields["quic_evasion"],
                explicitTlsEch: explicitTlsEch,
                hasEchConfig: normalizedEchConfig != nil
            ) else {
                throw invalid("invalid fine-grained evasion settings")
            }
            normalizedEvasion = resolved.isEmpty ? nil : resolved
        } else {
            normalizedEvasion = baseEvasionPreset
        }
        let normalizedTlsEch: String?
        if let explicitTlsEch {
            normalizedTlsEch = explicitTlsEch
        } else if normalizedEvasion == "off" {
            normalizedTlsEch = "off"
        } else if normalizedEchConfig != nil {
            normalizedTlsEch = "auto"
        } else {
            normalizedTlsEch = nil
        }
        let bypassChina: Bool
        if let rawBypass = fields["bypass_china"] {
            switch rawBypass {
            case "1", "true": bypassChina = true
            case "0", "false": bypassChina = false
            default: throw invalid("unsupported bypass_china \(rawBypass)")
            }
        } else {
            bypassChina = false
        }
        guard rawExcludes.count <= 64 else { throw invalid("too many exclude entries") }
        var normalizedExcludes: [String] = []
        for exclude in rawExcludes {
            guard Profile.isExcludedPrefix(exclude) else {
                throw invalid("invalid exclude prefix \(exclude)")
            }
            if !normalizedExcludes.contains(exclude) {
                normalizedExcludes.append(exclude)
            }
        }
        guard rawExcludeDomains.count <= 64 else { throw invalid("too many exclude_domain entries") }
        var normalizedExcludeDomains: [String] = []
        for rawDomain in rawExcludeDomains {
            let clean = rawDomain
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let stripped = clean.hasPrefix("*.") ? String(clean.dropFirst(2)) : clean
            guard !stripped.isEmpty, stripped.utf8.count <= 253,
                  stripped.unicodeScalars.allSatisfy({
                      ("0"..."9").contains($0) || ("a"..."z").contains($0) || $0 == "-" || $0 == "."
                  })
            else {
                throw invalid("invalid exclude_domain \(rawDomain)")
            }
            if !normalizedExcludeDomains.contains(stripped) {
                normalizedExcludeDomains.append(stripped)
            }
        }
        guard !token.isEmpty, token.utf8.count <= 512,
              token.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value < 0x7F })
        else { throw invalid("the token must be printable ASCII") }
        if let name = fields["name"], name.utf8.count > 80 {
            throw invalid("the name is too long")
        }
        self.init(
            server: server,
            token: token,
            name: fields["name"],
            backupServers: backups,
            relayAddress: singleRelay,
            relays: originRelays,
            manifestUrls: manifests,
            manifestPublicKey: joinedManifestKey,
            manifestSecret: fields["manifest_secret"],
            dohUrls: dohs,
            transport: normalizedTransport,
            wsPath: fields["ws_path"],
            tlsSni: normalizedSni,
            thumbprint: normalizedThumbprint,
            evasion: normalizedEvasion,
            tlsEch: normalizedTlsEch,
            echConfig: normalizedEchConfig,
            bypassChina: bypassChina,
            excludeRoutes: normalizedExcludes,
            excludeDomains: normalizedExcludeDomains
        )
    }

    public static func normalizeEvasionPreset(_ value: String) -> String? {
        guard value == value.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        switch value.lowercased() {
        case "off", "auto", "aggressive": return value.lowercased()
        default: return nil
        }
    }

    public static func normalizeTlsFragment(_ value: String) -> String? {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "off", "none": return "off"
        case "auto", "adaptive": return "auto"
        case "sni": return "sni"
        case "header", "hdr": return "header"
        case "version_split", "version-split", "version": return "version_split"
        default: return nil
        }
    }

    public static func normalizeTlsSniMode(_ value: String) -> String? {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "normal", "default": return "normal"
        case "omit", "none", "strip": return "omit"
        case "trailing_dot", "trailing-dot", "dot": return "trailing_dot"
        case "hex_punycode", "hex-punycode", "punycode": return "hex_punycode"
        default: return nil
        }
    }

    public static func normalizeQuicEvasion(_ value: String) -> String? {
        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "", "off", "none": return "off"
        case "auto", "adaptive": return "auto"
        case "decoy_crypto", "decoy-crypto", "decoy": return "decoy_crypto"
        case "ack_prefix", "ack-prefix", "ack": return "ack_prefix"
        case "decoy_and_ack", "decoy-and-ack", "both": return "decoy_and_ack"
        default: return nil
        }
    }

    public static func resolveFineGrainedEvasion(
        basePreset: String?,
        rawTlsFragment: String?,
        rawTlsSniMode: String?,
        rawTlsPadding: String?,
        rawQuicEvasion: String?,
        explicitTlsEch: String?,
        hasEchConfig: Bool
    ) -> String? {
        var tlsFragment: String = switch basePreset {
        case "auto": "auto"
        case "aggressive": "header"
        default: "off"
        }
        var tlsSniMode: String = (basePreset == "aggressive") ? "trailing_dot" : "normal"
        var tlsPadding = 0
        var quicEvasion: String = switch basePreset {
        case "auto": "auto"
        case "aggressive": "decoy_crypto"
        default: "off"
        }
        let tlsEch: String = if let explicitTlsEch, !explicitTlsEch.isEmpty {
            explicitTlsEch
        } else if basePreset == "auto" || basePreset == "aggressive" {
            "auto"
        } else if hasEchConfig && basePreset != "off" {
            "auto"
        } else {
            "off"
        }
        if let rawTlsFragment {
            guard let clean = normalizeTlsFragment(rawTlsFragment) else { return nil }
            tlsFragment = clean
        }
        if let rawTlsSniMode {
            guard let clean = normalizeTlsSniMode(rawTlsSniMode) else { return nil }
            tlsSniMode = clean
        }
        if let rawTlsPadding {
            guard let parsed = Int(rawTlsPadding.trimmingCharacters(in: .whitespacesAndNewlines)),
                  (0 ... 4096).contains(parsed)
            else { return nil }
            tlsPadding = parsed
        }
        if let rawQuicEvasion {
            guard let clean = normalizeQuicEvasion(rawQuicEvasion) else { return nil }
            quicEvasion = clean
        }
        if tlsFragment == "auto" && tlsSniMode == "normal" && tlsPadding == 0 && quicEvasion == "auto" {
            return "auto"
        }
        if tlsFragment == "header" && tlsSniMode == "trailing_dot" && tlsPadding == 0 && quicEvasion == "decoy_crypto" {
            return "aggressive"
        }
        if tlsFragment == "off" && tlsSniMode == "normal" && tlsPadding == 0 && quicEvasion == "off" {
            return basePreset == "off" ? "off" : ""
        }
        return "{\"tls_fragment\":\"\(tlsFragment)\",\"tls_sni_mode\":\"\(tlsSniMode)\",\"tls_padding\":\(tlsPadding),\"quic_evasion\":\"\(quicEvasion)\",\"tls_ech\":\"\(tlsEch)\"}"
    }

    public static func normalizeEvasion(_ value: String) -> String? {
        if let preset = normalizeEvasionPreset(value) {
            return preset
        }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("{"), trimmed.hasSuffix("}"),
              let data = trimmed.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return nil }
        guard let frag = normalizeTlsFragment((obj["tls_fragment"] as? String) ?? "off"),
              let sni = normalizeTlsSniMode((obj["tls_sni_mode"] as? String) ?? "normal"),
              let quic = normalizeQuicEvasion((obj["quic_evasion"] as? String) ?? "off")
        else { return nil }
        let pad = (obj["tls_padding"] as? Int) ?? 0
        guard (0 ... 4096).contains(pad) else { return nil }
        let echRaw = (obj["tls_ech"] as? String) ?? "off"
        let ech: String
        if echRaw.isEmpty {
            ech = "off"
        } else {
            guard let cleanEch = normalizeTlsEch(echRaw) else { return nil }
            ech = cleanEch
        }
        return "{\"tls_fragment\":\"\(frag)\",\"tls_sni_mode\":\"\(sni)\",\"tls_padding\":\(pad),\"quic_evasion\":\"\(quic)\",\"tls_ech\":\"\(ech)\"}"
    }

    public static func normalizeTlsEch(_ value: String) -> String? {
        guard value == value.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        switch value.lowercased() {
        case "off", "auto", "require": return value.lowercased()
        default: return nil
        }
    }

    public static func normalizeEchConfig(_ value: String) -> String? {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.utf8.count <= 6144 else { return nil }
        var standard = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = standard.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 {
            standard += String(repeating: "=", count: 4 - remainder)
        }
        guard let decoded = Data(base64Encoded: standard),
              (6 ... 4096).contains(decoded.count)
        else { return nil }
        let declaredLength = (Int(decoded[0]) << 8) | Int(decoded[1])
        guard declaredLength >= 4, declaredLength + 2 == decoded.count else { return nil }
        return trimmed
    }

    public static func normalizeTlsSni(_ value: String) -> String? {
        guard value == value.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        let clean = value.hasSuffix(".") ? String(value.dropLast()).lowercased() : value.lowercased()
        guard (1 ... 253).contains(clean.utf8.count) else { return nil }
        var v4 = in_addr()
        if clean.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return nil }
        var v6 = in6_addr()
        if clean.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 { return nil }
        let labels = clean.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return nil }
        for label in labels {
            guard (1 ... 63).contains(label.utf8.count),
                  !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.unicodeScalars.allSatisfy({
                      ("0" ... "9").contains($0) || ("a" ... "z").contains($0) || $0 == "-"
                  })
            else { return nil }
        }
        return clean
    }

    public static func normalizeThumbprint(_ value: String) -> String? {
        guard value == value.trimmingCharacters(in: .whitespacesAndNewlines) else { return nil }
        let stripped: Substring
        if value.lowercased().hasPrefix("sha256:") {
            stripped = value.dropFirst(7)
        } else {
            stripped = value[...]
        }
        var out = ""
        out.reserveCapacity(64)
        for scalar in stripped.unicodeScalars {
            if scalar == ":" { continue }
            if ("0" ... "9").contains(scalar) || ("a" ... "f").contains(scalar) {
                out.unicodeScalars.append(scalar)
            } else if ("A" ... "F").contains(scalar) {
                out.append(String(scalar).lowercased())
            } else {
                return nil
            }
            if out.utf8.count > 64 { return nil }
        }
        return out.utf8.count == 64 ? out : nil
    }

    public static func isWsPath(_ value: String) -> Bool {
        guard (2 ... 128).contains(value.utf8.count),
              value == value.trimmingCharacters(in: .whitespacesAndNewlines),
              value.hasPrefix("/")
        else { return false }
        for segment in value.dropFirst().split(separator: "/", omittingEmptySubsequences: false) {
            if segment.isEmpty || segment == "." || segment == ".." {
                return false
            }
            let validChars = segment.unicodeScalars.allSatisfy { scalar in
                ("0" ... "9").contains(scalar)
                    || ("a" ... "z").contains(scalar)
                    || ("A" ... "Z").contains(scalar)
                    || scalar == "-" || scalar == "_" || scalar == "." || scalar == "~"
            }
            if !validChars {
                return false
            }
        }
        return true
    }

    public static func isExcludedPrefix(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 64, value == value.trimmingCharacters(in: .whitespacesAndNewlines),
              let (host, prefixLength) = TunnelSettings.split(value)
        else { return false }
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            let addr = UInt32(bigEndian: v4.s_addr)
            let top = addr >> 24
            return (1 ... 32).contains(prefixLength) && addr != 0 && top != 127 && (top & 0xF0) != 224 && addr != UInt32.max
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            let bytes = withUnsafeBytes(of: v6) { Array($0) }
            let isZero = bytes.allSatisfy { $0 == 0 }
            let isLoopback = bytes.dropLast().allSatisfy { $0 == 0 } && bytes.last == 1
            let isMulticast = bytes[0] == 0xFF
            let isLinkLocal = bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80
            return (1 ... 128).contains(prefixLength) && !isZero && !isLoopback && !isMulticast && !isLinkLocal
        }
        return false
    }

    public static func isOriginRelayMapping(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let separator = trimmed.lastIndex(of: "="),
              separator > trimmed.startIndex,
              trimmed.index(after: separator) < trimmed.endIndex
        else { return false }
        let origin = String(trimmed[..<separator])
        let address = String(trimmed[trimmed.index(after: separator)...])
        return isHTTPSOrigin(origin) && !address.isEmpty && !address.contains(" ")
    }

    /// Form decoding: `+` is a space, then percent escapes.
    static func formDecode(_ value: String) -> String? {
        value.replacingOccurrences(of: "+", with: " ").removingPercentEncoding
    }

    public static func isHTTPSOrigin(_ value: String) -> Bool {
        guard let components = URLComponents(string: value),
              components.scheme == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/"
        else { return false }
        if let port = components.port, !(1 ... 65535).contains(port) {
            return false
        }
        return true
    }
}
