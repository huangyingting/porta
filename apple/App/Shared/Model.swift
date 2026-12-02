import Foundation
import Network
import PortaKit

/// A saved profile. Each one is a VPN configuration in the system's
/// settings, with its token in the keychain.
struct VPNProfile: Identifiable, Equatable {
    var id: String
    var name: String
    var server: String
    var backupServers: [String]
    var relayAddress: String
    var relays: [String] = []
    var manifestUrls: [String] = []
    var manifestPublicKey: String = ""
    var dohUrls: [String] = []
    var transport: String = "auto"
    var wsPath: String = ""
    var tlsSni: String = ""
    var thumbprint: String = ""
    var bypassChina: Bool = false
    var excludeRoutes: [String] = []
    var allowLocalNetwork: Bool
    var connectAutomatically: Bool

    /// The gateway as the profile list shows it, such as vpn.example.com:8443.
    var displayServer: String {
        if !server.isEmpty, let components = URLComponents(string: server), let host = components.host {
            return components.port.map { "\(host):\($0)" } ?? host
        }
        if let firstManifest = manifestUrls.first(where: { !$0.hasPrefix("inline:") }) {
            if firstManifest.hasPrefix("dns:") {
                return String(firstManifest.dropFirst(4))
            }
            if let components = URLComponents(string: firstManifest), let host = components.host {
                return host
            }
            return firstManifest
        }
        if manifestUrls.contains(where: { $0.hasPrefix("inline:") }) {
            return "Porta Fleet"
        }
        return server
    }

    var initial: String {
        name.first.map { String($0).uppercased() } ?? "P"
    }
}

/// The profile editor's fields. A nil `profileID` is a new profile.
struct ProfileDraft: Identifiable, Equatable {
    var profileID: String?
    var name = ""
    var server = "https://"
    var backupServers = ""
    var relayAddress = ""
    var relays: [String] = []
    var manifestUrls: [String] = []
    var manifestPublicKey = ""
    var manifestSecret = ""
    var dohUrls: [String] = []
    var transport = "auto"
    var wsPath = ""
    var tlsSni = ""
    var thumbprint = ""
    var bypassChina = false
    var excludeRoutes: [String] = []
    var token = ""
    var allowLocalNetwork = false
    var connectAutomatically = false

    var id: String { profileID ?? "new" }

    init() {}

    init(profile: VPNProfile) {
        profileID = profile.id
        name = profile.name
        server = profile.server
        backupServers = profile.backupServers.joined(separator: "\n")
        relayAddress = profile.relayAddress
        relays = profile.relays
        manifestUrls = profile.manifestUrls
        manifestPublicKey = profile.manifestPublicKey
        dohUrls = profile.dohUrls
        transport = profile.transport
        wsPath = profile.wsPath
        tlsSni = profile.tlsSni
        thumbprint = profile.thumbprint
        bypassChina = profile.bypassChina
        excludeRoutes = profile.excludeRoutes
        allowLocalNetwork = profile.allowLocalNetwork
        connectAutomatically = profile.connectAutomatically
    }

    /// A new profile from a setup link or profile QR code. It is not saved
    /// until the user reviews it.
    init(setup: Profile) {
        let fallbackName: String
        if let host = URLComponents(string: setup.server)?.host, !host.isEmpty {
            fallbackName = host
        } else if let firstManifest = setup.manifestUrls.first(where: { !$0.hasPrefix("inline:") }) {
            if firstManifest.hasPrefix("dns:") {
                fallbackName = String(firstManifest.dropFirst(4)).replacingOccurrences(of: "_porta.", with: "")
            } else {
                fallbackName = URLComponents(string: firstManifest)?.host ?? "Porta"
            }
        } else if setup.manifestUrls.contains(where: { $0.hasPrefix("inline:") }) {
            fallbackName = "Porta"
        } else {
            fallbackName = ""
        }
        name = setup.name ?? fallbackName
        server = setup.server
        backupServers = setup.backupServers.joined(separator: "\n")
        relayAddress = setup.relayAddress ?? ""
        relays = setup.relays
        manifestUrls = setup.manifestUrls
        manifestPublicKey = setup.manifestPublicKey ?? ""
        manifestSecret = setup.manifestSecret ?? ""
        dohUrls = setup.dohUrls
        transport = setup.transport ?? "auto"
        wsPath = setup.wsPath ?? ""
        tlsSni = setup.tlsSni ?? ""
        thumbprint = setup.thumbprint ?? ""
        bypassChina = setup.bypassChina
        excludeRoutes = setup.excludeRoutes
        token = setup.token
    }

    var hasManifest: Bool { !manifestUrls.isEmpty && !manifestPublicKey.isEmpty }
    var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }
    var trimmedServer: String {
        let cleaned = Self.origin(server)
        return (cleaned == "https:" || cleaned == "https://") && hasManifest ? "" : cleaned
    }
    var displayEndpoint: String {
        if !trimmedServer.isEmpty { return trimmedServer }
        if let first = manifestUrls.first(where: { !$0.hasPrefix("inline:") }) { return first }
        if manifestUrls.contains(where: { $0.hasPrefix("inline:") }) { return "inline manifest" }
        return "porta"
    }
    var trimmedRelay: String { relayAddress.trimmingCharacters(in: .whitespacesAndNewlines) }
    var trimmedToken: String { token.trimmingCharacters(in: .whitespacesAndNewlines) }
    var backupList: [String] {
        backupServers.split(whereSeparator: \.isNewline)
            .map { Self.origin(String($0)) }
            .filter { !$0.isEmpty }
    }

    /// Why the draft cannot be saved, or nil.
    func problem() -> String? {
        if trimmedName.isEmpty || trimmedName.count > 80 {
            return String(localized: "Enter a profile name.")
        }
        let serverValid = (trimmedServer.isEmpty && hasManifest) || Profile.isHTTPSOrigin(trimmedServer)
        if !serverValid || backupList.contains(where: { !Profile.isHTTPSOrigin($0) }) {
            return String(localized: "Enter the gateway as an HTTPS address, such as https://vpn.example.com.")
        }
        if !trimmedRelay.isEmpty {
            if !Self.isRelayAddress(trimmedRelay) {
                return String(localized: "Enter the relay as an IP address and port, such as 203.0.113.7:8443.")
            }
            if !backupList.isEmpty || trimmedServer.isEmpty {
                return String(localized: "A relay forwards to one gateway. Remove the backup gateways or the relay.")
            }
        }
        // A new profile needs a token; an edited one keeps its own when blank.
        if (profileID == nil || !trimmedToken.isEmpty) && !Self.isToken(trimmedToken) {
            return String(localized: "Enter a valid access token.")
        }
        return nil
    }

    /// The origin without surrounding space or a trailing slash.
    static func origin(_ value: String) -> String {
        var value = value.trimmingCharacters(in: .whitespacesAndNewlines)
        while value.hasSuffix("/") { value.removeLast() }
        return value
    }

    static func isToken(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 512
            && value.unicodeScalars.allSatisfy { $0.value > 0x20 && $0.value < 0x7F }
    }

    /// `IP`, `IP:PORT` or `[IPv6]:PORT`, as the other clients accept.
    static func isRelayAddress(_ value: String) -> Bool {
        func isPort(_ text: Substring) -> Bool {
            guard let port = Int(text) else { return false }
            return (1 ... 65535).contains(port)
        }
        if value.hasPrefix("[") {
            guard let end = value.firstIndex(of: "]") else { return false }
            let host = value[value.index(after: value.startIndex) ..< end]
            let rest = value[value.index(after: end)...]
            return IPv6Address(String(host)) != nil && rest.hasPrefix(":") && isPort(rest.dropFirst())
        }
        if IPv6Address(value) != nil || IPv4Address(value) != nil {
            return true
        }
        let parts = value.split(separator: ":", omittingEmptySubsequences: false)
        return parts.count == 2 && IPv4Address(String(parts[0])) != nil && isPort(parts[1])
    }
}

/// Live traffic for the chart, in bytes per second.
struct TrafficSample: Identifiable, Equatable {
    var id: Int
    var download: Double
    var upload: Double
}
