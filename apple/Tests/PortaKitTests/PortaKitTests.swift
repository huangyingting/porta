import NetworkExtension
import XCTest
@testable import PortaKit

final class ProfileTests: XCTestCase {
    func testParsesSetupLinks() throws {
        let profile = try Profile(setupLink: "porta://profile?v=1&server=https%3A%2F%2Fporta.example.com%3A8443&token=example-not-a-secret&name=My+Phone")
        XCTAssertEqual(profile, Profile(server: "https://porta.example.com:8443", token: "example-not-a-secret", name: "My Phone"))
        let minimal = try Profile(setupLink: "porta://profile?token=t0ken&v=1&server=https%3A%2F%2Fvpn.example.com")
        XCTAssertNil(minimal.name)

        let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + String(repeating: "A", count: 86)
        let enriched = try Profile(setupLink: "porta://profile?v=1&server=https%3A%2F%2Fhk.example.com&backup=https%3A%2F%2Fjp.example.com&manifest=https%3A%2F%2Fm.example.com%2Fv1%2Fmanifest&manifest=dns%3A_porta.example.com&manifest_key=\(key)&manifest_secret=s3cr3t&doh=auto&transport=prefer-h2&token=t0ken")
        XCTAssertEqual(enriched.backupServers, ["https://jp.example.com"])
        XCTAssertEqual(enriched.manifestUrls, ["https://m.example.com/v1/manifest", "dns:_porta.example.com"])
        XCTAssertEqual(enriched.manifestPublicKey, key)
        XCTAssertEqual(enriched.manifestSecret, "s3cr3t")
        XCTAssertEqual(enriched.dohUrls, ["auto"])
        XCTAssertEqual(enriched.transport, "prefer-h2")

        let manifestOnly = try Profile(setupLink: "porta://profile?v=1&manifest=dns%3A_porta.china.example.com&manifest_key=\(key)&relay=https%3A%2F%2Fhk.example.com%3D203.0.113.7%3A443&relay=https%3A%2F%2Fjp.example.com%3D198.51.100.8%3A443&doh=auto&transport=ws&token=t0ken")
        XCTAssertEqual(manifestOnly.server, "")
        XCTAssertEqual(manifestOnly.relays, ["https://hk.example.com=203.0.113.7:443", "https://jp.example.com=198.51.100.8:443"])
        XCTAssertEqual(manifestOnly.transport, "ws")

        let key2 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + String(repeating: "B", count: 86)
        let rotated = try Profile(setupLink: "porta://profile?v=1&manifest=dns%3A_porta.china.example.com&manifest_key=\(key)%2C\(key2)&ws_path=%2Fapi%2Fv2%2Frealtime&bypass_china=1&exclude=198.51.100.0%2F24&exclude=2001%3Adb8%3A%3A%2F32&token=t0ken")
        XCTAssertEqual(rotated.manifestPublicKey, "\(key),\(key2)")
        XCTAssertEqual(rotated.wsPath, "/api/v2/realtime")
        XCTAssertTrue(rotated.bypassChina)
        XCTAssertEqual(rotated.excludeRoutes, ["198.51.100.0/24", "2001:db8::/32"])

        let inlineSeed = "inline:" + String(repeating: "H4sIAAAAAAAA", count: 80)
        let inlineProfile = try Profile(setupLink: "porta://profile?v=1&manifest=\(inlineSeed)&manifest_key=\(key)&token=t0ken")
        XCTAssertEqual(inlineProfile.server, "")
        XCTAssertEqual(inlineProfile.manifestUrls, [inlineSeed])

        let colonFp = "SHA256:" + Array(repeating: "AB", count: 32).joined(separator: ":")
        let expectedFp = String(repeating: "ab", count: 32)
        let cloaked = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10%3A8443&sni=CDN.Example.COM.&thumbprint=\(colonFp.replacingOccurrences(of: ":", with: "%3A"))&evasion=aggressive&tls_ech=require&ech_config=AAQBAgME&token=t0ken"
        )
        XCTAssertEqual(cloaked.tlsSni, "cdn.example.com")
        XCTAssertEqual(cloaked.thumbprint, expectedFp)
        XCTAssertEqual(cloaked.evasion, "aggressive")
        XCTAssertEqual(cloaked.tlsEch, "require")
        XCTAssertEqual(cloaked.echConfig, "AAQBAgME")

        let echAlias = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10&evasion=off&ech=auto&ech_config=AAQBAgME&token=t0ken"
        )
        XCTAssertEqual(echAlias.evasion, "off")
        XCTAssertEqual(echAlias.tlsEch, "auto")
        XCTAssertEqual(echAlias.echConfig, "AAQBAgME")

        let echPromoted = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10&ech_config=AAQBAgME&token=t0ken"
        )
        XCTAssertEqual(echPromoted.tlsEch, "auto")
        XCTAssertEqual(echPromoted.echConfig, "AAQBAgME")

        let evasionOff = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10&evasion=off&ech_config=AAQBAgME&token=t0ken"
        )
        XCTAssertEqual(evasionOff.evasion, "off")
        XCTAssertEqual(evasionOff.tlsEch, "off")

        let canonicalAuto = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10&tls_fragment=auto&quic_evasion=auto&tls_ech=auto&token=t0ken"
        )
        XCTAssertEqual(canonicalAuto.evasion, "auto")
        XCTAssertEqual(canonicalAuto.tlsEch, "auto")

        let canonicalCustom = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2F203.0.113.10&tls_fragment=sni&tls_sni_mode=hex_punycode&tls_padding=256&quic_evasion=ack_prefix&token=t0ken"
        )
        XCTAssertEqual(canonicalCustom.evasion?.hasPrefix("{"), true)
        XCTAssertEqual(Profile.normalizeEvasion(canonicalCustom.evasion ?? ""), canonicalCustom.evasion)

        let sixteenBackups = (1...16)
            .map { "backup=https%3A%2F%2Fgw\($0).example.com" }
            .joined(separator: "&")
        let maxBackupsProfile = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2Fmain.example.com&token=t0ken&\(sixteenBackups)"
        )
        XCTAssertEqual(maxBackupsProfile.backupServers.count, 16)
        XCTAssertThrowsError(
            try Profile(
                setupLink: "porta://profile?v=1&server=https%3A%2F%2Fmain.example.com&token=t0ken&\(sixteenBackups)&backup=https%3A%2F%2Fgw17.example.com"
            )
        )
    }

    func testRejectsMalformedSetupLinks() {
        for link in [
            "porta://profile?v=2&server=https%3A%2F%2Fa.example&token=t",
            "porta://profile?v=1&server=http%3A%2F%2Fa.example&token=t",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example%2Fpath&token=t",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&token=u",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&extra=1",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=has+space",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=%ZZ",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&bypass_china=maybe",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&ws_path=relative",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&ws_path=%2Fv1%2F..%2Fws",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&sni=203.0.113.10",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&sni=-bad.example.com",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&thumbprint=not-hex",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&evasion=stealth",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&tls_ech=strict",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&tls_ech=auto&ech=require",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&ech_config=AAAA",
            "porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t&exclude=0.0.0.0%2F0",
            " porta://profile?v=1&server=https%3A%2F%2Fa.example&token=t",
            "https://profile?v=1&server=https%3A%2F%2Fa.example&token=t",
        ] {
            XCTAssertThrowsError(try Profile(setupLink: link), link)
        }
    }

    func testSettingsFollowTheSession() {
        let split = SessionInfo(
            address: "10.66.0.2/32", gateway: "10.66.0.1", address6: "fd66::2/128",
            dns: "10.66.0.1", mtu: 1400, transport: "h3",
            routes: ["10.20.0.0/16", "10.66.0.0/24"], routes6: ["fd66::/64"],
            dnsDomains: ["corp.example"], fullTunnel: false,
            account: .init(expiresAt: nil, quotaBytes: nil, quotaUsedBytes: nil, rateLimitKbps: nil)
        )
        let settings = TunnelSettings.make(info: split, remoteAddress: "192.0.2.1")
        XCTAssertEqual(settings.mtu, 1400)
        XCTAssertEqual(settings.ipv4Settings?.addresses, ["10.66.0.2"])
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.map(\.destinationAddress), ["10.20.0.0", "10.66.0.0", "10.66.0.1"])
        XCTAssertEqual(settings.ipv4Settings?.includedRoutes?.first?.destinationSubnetMask, "255.255.0.0")
        XCTAssertEqual(settings.ipv6Settings?.addresses, ["fd66::2"])
        XCTAssertEqual(settings.ipv6Settings?.includedRoutes?.map(\.destinationAddress), ["fd66::"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, ["corp.example"])

        var splitNoV6 = split
        splitNoV6.address6 = nil
        let splitNoV6Settings = TunnelSettings.make(info: splitNoV6, remoteAddress: "192.0.2.1")
        XCTAssertNil(splitNoV6Settings.ipv6Settings)

        var full = split
        full.fullTunnel = true
        full.routes = []
        full.address6 = nil
        let fullSettings = TunnelSettings.make(info: full, remoteAddress: "[2001:db8::10]")
        XCTAssertEqual(fullSettings.tunnelRemoteAddress, "2001:db8::10")
        XCTAssertEqual(fullSettings.ipv4Settings?.includedRoutes?.first?.destinationAddress, NEIPv4Route.default().destinationAddress)
        XCTAssertEqual(fullSettings.ipv6Settings?.addresses, ["fd00::ffff:ffff:ffff:ffff"])
        XCTAssertEqual(fullSettings.ipv6Settings?.includedRoutes?.first?.destinationAddress, NEIPv6Route.default().destinationAddress)
        XCTAssertEqual(fullSettings.ipv6Settings?.excludedRoutes?.map(\.destinationAddress), ["2001:db8::10"])
        XCTAssertEqual(fullSettings.dnsSettings?.matchDomains, [""])

        var chinaBypass = split
        chinaBypass.fullTunnel = true
        chinaBypass.routes = []
        chinaBypass.address6 = nil
        chinaBypass.excludeRoutes = ["36.0.0.0/10", "223.5.5.0/24"]
        chinaBypass.excludeRoutes6 = ["240e::/18"]
        let bypassSettings = TunnelSettings.make(info: chinaBypass, remoteAddress: "192.0.2.1")
        XCTAssertEqual(bypassSettings.ipv4Settings?.excludedRoutes?.map(\.destinationAddress), ["36.0.0.0", "223.5.5.0"])
        XCTAssertEqual(bypassSettings.ipv6Settings?.addresses, ["fd00::ffff:ffff:ffff:ffff"])
        XCTAssertEqual(bypassSettings.ipv6Settings?.excludedRoutes?.map(\.destinationAddress), ["240e::"])
    }

    func testMasksAndKeyEncoding() {
        XCTAssertEqual(TunnelSettings.ipv4Mask(prefixLength: 0), "0.0.0.0")
        XCTAssertEqual(TunnelSettings.ipv4Mask(prefixLength: 20), "255.255.240.0")
        XCTAssertEqual(TunnelSettings.ipv4Mask(prefixLength: 32), "255.255.255.255")
        XCTAssertNil(TunnelSettings.ipv4Mask(prefixLength: 33))
        let spki = DeviceIdentity.subjectPublicKeyInfo(point: Data([0x04] + [UInt8](repeating: 1, count: 64)))
        XCTAssertEqual(spki.count, 91)
        XCTAssertEqual(spki.prefix(2), Data([0x30, 0x59]))
    }

    func testRelayHostsDropThePort() {
        XCTAssertEqual(PortaPacketTunnelProvider.relayHost("203.0.113.7:8443"), "203.0.113.7")
        XCTAssertEqual(PortaPacketTunnelProvider.relayHost("203.0.113.7"), "203.0.113.7")
        XCTAssertEqual(PortaPacketTunnelProvider.relayHost("[2001:db8::7]:443"), "2001:db8::7")
        XCTAssertEqual(PortaPacketTunnelProvider.relayHost("2001:db8::7"), "2001:db8::7")
    }

    func testDenialsCarryTheirCode() {
        XCTAssertEqual(
            PortaError(status: -3, message: "account-denied:device-pending: Waiting for approval"),
            .denied(code: "device-pending", message: "Waiting for approval")
        )
        XCTAssertEqual(PortaError(status: -1, message: "timeout"), .retryable("timeout"))
    }

    func testReportedErrorsKeepTheirMeaning() {
        let denied = PortaError.denied(code: "device-pending", message: "Waiting for approval")
        // The system passes the extension's error to the app as an NSError.
        let reported = denied as NSError
        XCTAssertEqual(reported.domain, PortaError.errorDomain)
        XCTAssertEqual(reported.localizedDescription, "Waiting for approval")
        XCTAssertEqual(PortaError(reported: reported), denied)
        XCTAssertEqual(PortaError(reported: PortaError.retryable("timeout") as NSError), .retryable("timeout"))
        XCTAssertNil(PortaError(reported: NSError(domain: NSPOSIXErrorDomain, code: 1)))
    }

    func testReportsRoundTrip() throws {
        var log = EventLog(capacity: 2)
        for message in ["one", "two", "three"] {
            log.append(message, at: Date(timeIntervalSince1970: 1_700_000_000))
        }
        XCTAssertEqual(log.entries.map(\.message), ["two", "three"])
        let report = TunnelReport(
            info: SessionInfo(
                address: "10.66.0.2/32", gateway: nil, address6: nil, dns: "10.66.0.1", mtu: 1400,
                transport: "h3", routes: [], routes6: [], dnsDomains: [], fullTunnel: true,
                account: .init(expiresAt: 1_800_000_000, quotaBytes: nil, quotaUsedBytes: nil, rateLimitKbps: nil)
            ),
            connectedAt: Date(timeIntervalSince1970: 1_700_000_000),
            bytesSent: 1200,
            bytesReceived: 3400,
            log: log.entries
        )
        XCTAssertEqual(TunnelReport.decode(report.encoded()), report)
        XCTAssertNil(TunnelReport.decode(Data("not json".utf8)))
    }

    func testProactiveDrainMigrationRequiresDrainingActiveAndHealthyAlternative() throws {
        let decoded = try JSONDecoder().decode(
            [ResolvedCandidate].self,
            from: Data("""
            [
              {"server":"https://jp1.porta-edge.io","remoteAddress":"198.51.100.20:443","transport":"auto","thumbprint":"","echConfig":"AAQBAgME","evasion":{"tls_fragment":"sni","tls_ech":"require"},"weight":100},
              {"server":"https://hk1.porta-edge.io","remoteAddress":"198.51.100.10:443","transport":"auto","thumbprint":"","weight":0}
            ]
            """.utf8)
        )
        XCTAssertEqual(decoded[0].weight, 100)
        XCTAssertEqual(decoded[0].echConfig, "AAQBAgME")
        XCTAssertTrue(decoded[0].evasionJson.contains("\"tls_fragment\":\"sni\""))
        XCTAssertTrue(decoded[0].evasionJson.contains("\"tls_ech\":\"require\""))
        XCTAssertEqual(decoded[1].weight, 0)
        XCTAssertEqual(decoded[1].echConfig, "")
        XCTAssertEqual(decoded[1].evasionJson, "")
        XCTAssertTrue(
            ResolvedCandidate.shouldMigrateDrainingGateway(
                activeServer: "https://HK1.porta-edge.io:443",
                candidates: decoded
            )
        )
        XCTAssertFalse(
            ResolvedCandidate.shouldMigrateDrainingGateway(
                activeServer: "https://jp1.porta-edge.io",
                candidates: decoded
            )
        )
        XCTAssertFalse(
            ResolvedCandidate.shouldMigrateDrainingGateway(
                activeServer: "https://hk1.porta-edge.io",
                candidates: [decoded[1]]
            )
        )

        let gossipSources = PortaPacketTunnelProvider.manifestSourcesWithActiveGatewayGossip(
            ["https://cdn.example.com/m.json", "inline:eyJzZXF1ZW5jZSI6MX0"],
            activeServer: "https://hk1.porta-edge.io/"
        )
        XCTAssertEqual(
            gossipSources,
            [
                "https://cdn.example.com/m.json",
                "https://hk1.porta-edge.io/v1/manifest",
                "inline:eyJzZXF1ZW5jZSI6MX0",
            ]
        )
    }

    func testDecodesSessionInfoWithEvasionTelemetry() throws {
        let json = """
        {
          "address": "10.66.0.2/32",
          "gateway": "10.66.0.1",
          "address6": null,
          "dns": "10.66.0.1",
          "mtu": 1400,
          "transport": "h2",
          "routes": [],
          "routes6": [],
          "dnsDomains": [],
          "fullTunnel": true,
          "account": {},
          "evasionTelemetry": {
            "tlsFragmentedHandshakes": 3,
            "tlsAutoEscalations": 1,
            "quicDecoyHandshakes": 2,
            "quicAutoEscalations": 1,
            "echHandshakes": 4,
            "echFallbacks": 1,
            "dohFragmentRetries": 2,
            "activeTlsEscalations": 1,
            "activeQuicEscalations": 0
          }
        }
        """
        let info = try JSONDecoder().decode(SessionInfo.self, from: Data(json.utf8))
        XCTAssertEqual(info.evasionTelemetry?.tlsFragmentedHandshakes, 3)
        XCTAssertEqual(info.evasionTelemetry?.tlsAutoEscalations, 1)
        XCTAssertEqual(info.evasionTelemetry?.quicDecoyHandshakes, 2)
        XCTAssertEqual(info.evasionTelemetry?.quicAutoEscalations, 1)
        XCTAssertEqual(info.evasionTelemetry?.echHandshakes, 4)
        XCTAssertEqual(info.evasionTelemetry?.echFallbacks, 1)
        XCTAssertEqual(info.evasionTelemetry?.dohFragmentRetries, 2)
        XCTAssertEqual(info.evasionTelemetry?.activeTlsEscalations, 1)
        XCTAssertEqual(info.evasionTelemetry?.activeQuicEscalations, 0)

        let report = TunnelReport(
            info: info,
            server: "https://jp.example.com",
            bytesSent: 128,
            bytesReceived: 256
        )
        let decodedReport = TunnelReport.decode(report.encoded())
        XCTAssertEqual(decodedReport?.server, "https://jp.example.com")

        let domainProfile = try Profile(
            setupLink: "porta://profile?v=1&server=https%3A%2F%2Fvpn.example.com&token=t0ken&exclude_domain=*.corp.example,bank.example&exclude_domains=intranet.example"
        )
        XCTAssertEqual(domainProfile.excludeDomains, ["corp.example", "bank.example", "intranet.example"])
    }
}
