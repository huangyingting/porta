import Flutter
import Foundation
import NetworkExtension
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var portaBridge: PortaAppleBridge?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let bridge = PortaAppleBridge(platform: "ios")
    bridge.register(messenger: engineBridge.applicationRegistrar.messenger())
    self.portaBridge = bridge
  }
}

private enum PortaKeychain {
  static let tokenService = "dev.porta.token"
  static let manifestSecretService = "dev.porta.manifest-secret"

  static func save(
    token: String,
    profileID: String,
    accessGroup: String?,
    service: String = tokenService
  ) throws -> Data {
    let matchQuery = query(profileID: profileID, accessGroup: accessGroup, service: service)
    let updateAttributes: [String: Any] = [
      kSecValueData as String: Data(token.utf8),
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttributes as CFDictionary)
    if updateStatus == errSecSuccess {
      var copyQuery = matchQuery
      copyQuery[kSecReturnPersistentRef as String] = true
      var existingRef: CFTypeRef?
      let copyStatus = SecItemCopyMatching(copyQuery as CFDictionary, &existingRef)
      if copyStatus == errSecSuccess, let data = existingRef as? Data {
        return data
      }
    } else if updateStatus != errSecItemNotFound {
      delete(profileID: profileID, accessGroup: accessGroup, service: service)
    }
    var attributes = matchQuery
    attributes[kSecValueData as String] = Data(token.utf8)
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    attributes[kSecReturnPersistentRef as String] = true
    var ref: CFTypeRef?
    let status = SecItemAdd(attributes as CFDictionary, &ref)
    guard status == errSecSuccess, let data = ref as? Data else {
      throw NSError(domain: "dev.porta.keychain", code: Int(status), userInfo: [
        NSLocalizedDescriptionKey: "Could not store secret in Keychain (\(status))."
      ])
    }
    return data
  }

  static func delete(profileID: String, accessGroup: String?, service: String = tokenService) {
    SecItemDelete(query(profileID: profileID, accessGroup: accessGroup, service: service) as CFDictionary)
  }

  private static func query(profileID: String, accessGroup: String?, service: String) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: profileID,
      kSecUseDataProtectionKeychain as String: true,
    ]
    if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
    return q
  }
}

private struct ParsedPortaProfileLink {
  let name: String
  let serverOrigin: String
  let token: String
  let backupServers: [String]
  let manifestUrls: [String]
  let manifestKey: String
  let manifestSecret: String
  let dohUrls: [String]
  let wsPath: String
  let tlsSni: String
  let thumbprint: String
  let relay: String
  let relays: [String]
  let excludeRoutes: [String]
  let transport: String
  let evasion: String
  let tlsEch: String
  let echConfig: String
  let bypassChina: Bool?

  static func parse(_ raw: String) -> ParsedPortaProfileLink? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.lowercased().hasPrefix("porta://"),
          let components = URLComponents(string: trimmed),
          components.host?.lowercased() == "profile"
    else { return nil }

    let items = components.queryItems ?? []
    func first(_ keys: [String]) -> String {
      for key in keys {
        if let value = items.first(where: { $0.name == key })?.value?
          .trimmingCharacters(in: .whitespacesAndNewlines),
          !value.isEmpty {
          return value
        }
      }
      return ""
    }
    func all(_ keys: [String]) -> [String] {
      items.compactMap { item in
        guard keys.contains(item.name),
              let value = item.value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !value.isEmpty
        else { return nil }
        return value
      }
    }

    let bypassRaw = first(["bypass_china", "bypassChina"]).lowercased()
    let bypassChina: Bool?
    switch bypassRaw {
    case "1", "true", "yes": bypassChina = true
    case "0", "false", "no": bypassChina = false
    default: bypassChina = nil
    }

    let rawRelays = all(["relay"])
    let singleRelay = (rawRelays.count == 1 && !rawRelays[0].contains("=")) ? rawRelays[0] : ""
    let originRelays = rawRelays.filter { $0.contains("=") }
    var manifestKeys: [String] = []
    for rawKey in all(["manifest_key", "manifestKey"]) {
      for part in rawKey.split(separator: ",") {
        let k = part.trimmingCharacters(in: .whitespacesAndNewlines)
        if !k.isEmpty && !manifestKeys.contains(k) {
          manifestKeys.append(k)
        }
      }
    }

    return ParsedPortaProfileLink(
      name: first(["name"]),
      serverOrigin: first(["server", "url"]),
      token: first(["token", "t"]),
      backupServers: all(["backup", "backups"]),
      manifestUrls: all(["manifest", "manifests"]),
      manifestKey: manifestKeys.joined(separator: ","),
      manifestSecret: first(["manifest_secret", "manifestSecret"]),
      dohUrls: all(["doh"]),
      wsPath: first(["ws_path", "wsPath"]),
      tlsSni: first(["sni", "tls_sni", "tlsSni"]),
      thumbprint: first(["thumbprint", "sha256"]),
      relay: singleRelay,
      relays: originRelays,
      excludeRoutes: all(["exclude"]),
      transport: first(["transport"]),
      evasion: first(["evasion"]),
      tlsEch: first(["tls_ech", "ech", "tlsEch"]),
      echConfig: first(["ech_config", "echConfig"]),
      bypassChina: bypassChina
    )
  }
}

private func normalizePortaTransport(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "h3", "http3", "http/3", "quic": return "h3"
  case "h2", "http2", "http/2": return "h2"
  case "prefer-h2", "prefer_h2": return "prefer-h2"
  case "ws", "websocket", "websockets": return "ws"
  default: return "auto"
  }
}

private func normalizePortaEvasion(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "off": return "off"
  case "aggressive": return "aggressive"
  default: return "auto"
  }
}

private func normalizePortaTlsEch(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "off": return "off"
  case "require": return "require"
  default: return "auto"
  }
}

private final class PortaAppleBridge: NSObject, FlutterStreamHandler {
  private let platform: String
  private var eventSink: FlutterEventSink?
  private var managers: [String: NETunnelProviderManager] = [:]
  private var selectedProfileID: String = ""
  private var activity: [String] = []
  private var latestReportInfo: [String: Any]?
  private var observer: NSObjectProtocol?
  private let logTimeFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "HH:mm:ss"
    return f
  }()
  private let isoFormatter: ISO8601DateFormatter = {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime]
    return f
  }()

  private var tunnelBundleID: String {
    (Bundle.main.bundleIdentifier ?? "dev.porta.app") + ".tunnel"
  }

  private var keychainGroup: String? {
    guard let group = Bundle.main.object(forInfoDictionaryKey: "PortaKeychainGroup") as? String,
          !group.isEmpty, !group.hasPrefix("$(")
    else { return nil }
    return group
  }

  init(platform: String) {
    self.platform = platform
    super.init()
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      self?.emitSnapshot()
    }
  }

  deinit {
    if let observer { NotificationCenter.default.removeObserver(observer) }
  }

  func register(messenger: FlutterBinaryMessenger) {
    let methodChannel = FlutterMethodChannel(name: "dev.porta/tunnel", binaryMessenger: messenger)
    methodChannel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call: call, result: result)
    }
    let eventChannel = FlutterEventChannel(name: "dev.porta/events", binaryMessenger: messenger)
    eventChannel.setStreamHandler(self)
  }

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    self.eventSink = events
    reloadAndEmit()
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    self.eventSink = nil
    return nil
  }

  private func handle(call: FlutterMethodCall, result: @escaping FlutterResult) {
    let args = call.arguments as? [String: Any] ?? [:]
    switch call.method {
    case "snapshot":
      loadManagers { [weak self] in
        result(self?.snapshotJSONString())
      }
    case "selectProfile":
      if let id = args["id"] as? String, !id.isEmpty {
        selectedProfileID = id
      }
      emitSnapshot()
      result(snapshotJSONString())
    case "saveProfile":
      saveProfile(args: args) { [weak self] err in
        if let err {
          result(FlutterError(code: "SAVE_FAILED", message: err.localizedDescription, details: nil))
        } else {
          self?.loadManagers {
            self?.emitSnapshot()
            result(self?.snapshotJSONString())
          }
        }
      }
    case "deleteProfile":
      let id = args["id"] as? String ?? ""
      deleteProfile(id: id) { [weak self] err in
        if let err {
          result(FlutterError(code: "DELETE_FAILED", message: err.localizedDescription, details: nil))
        } else {
          self?.loadManagers {
            self?.emitSnapshot()
            result(self?.snapshotJSONString())
          }
        }
      }
    case "connect":
      let id = args["id"] as? String ?? selectedProfileID
      connect(id: id) { [weak self] err in
        if let err {
          result(FlutterError(code: "CONNECT_FAILED", message: err.localizedDescription, details: nil))
        } else {
          self?.emitSnapshot()
          result(self?.snapshotJSONString())
        }
      }
    case "disconnect", "restoreNetwork", "signInNetwork":
      for manager in managers.values {
        manager.connection.stopVPNTunnel()
      }
      appendLog("Disconnected tunnel")
      emitSnapshot()
      result(snapshotJSONString())
    case "clearActivity":
      activity.removeAll()
      emitSnapshot()
      result(snapshotJSONString())
    case "exportActivityLog":
      let content = args["content"] as? String ?? ""
      let url = FileManager.default.temporaryDirectory.appendingPathComponent("porta-activity.log")
      do {
        try content.write(to: url, atomically: true, encoding: .utf8)
        result(url.path)
      } catch {
        result(FlutterError(code: "EXPORT_FAILED", message: error.localizedDescription, details: nil))
      }
    case "scanQrCode":
      result(nil)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func loadManagers(completion: @escaping () -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { [weak self] list, error in
      DispatchQueue.main.async {
        guard let self else { return }
        if let error {
          self.appendLog("Could not load VPN configurations: \(error.localizedDescription)")
        } else if let list {
          var map: [String: NETunnelProviderManager] = [:]
          for m in list {
            if let proto = m.protocolConfiguration as? NETunnelProviderProtocol,
               let id = proto.providerConfiguration?["profileID"] as? String {
              map[id] = m
            }
          }
          self.managers = map
          if self.selectedProfileID.isEmpty || map[self.selectedProfileID] == nil {
            self.selectedProfileID = map.keys.sorted().first ?? ""
          }
        }
        completion()
      }
    }
  }

  private func saveProfile(args: [String: Any], completion: @escaping (Error?) -> Void) {
    let rawID = (args["id"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    let id = rawID.isEmpty ? UUID().uuidString : rawID
    let rawName = ((args["name"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawServer = ((args["serverUrl"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawBackups = (args["backupServers"] as? [String] ?? [])
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { !$0.isEmpty }
    let rawTransport = ((args["transport"] as? String) ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawEvasion = ((args["evasion"] as? String) ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawTlsEch = ((args["tlsEch"] as? String) ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawEchConfig = ((args["echConfig"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawToken = ((args["token"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let allowLan = args["allowLan"] as? Bool ?? false
    let bypassChinaArg = args["bypassChina"] as? Bool ?? false
    let connectAtLogin = args["connectAtLogin"] as? Bool ?? false
    let rawRelay = ((args["relay"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

    let manager = managers[id] ?? NETunnelProviderManager()
    let previous = manager.protocolConfiguration as? NETunnelProviderProtocol
    let prevOpts = previous?.providerConfiguration ?? [:]
    let parsedLink = ParsedPortaProfileLink.parse(rawServer)

    let serverOrigin: String
    if let link = parsedLink {
      serverOrigin = link.serverOrigin
    } else if !rawServer.isEmpty {
      serverOrigin = rawServer
    } else {
      serverOrigin = (prevOpts["serverOrigin"] as? String) ?? ""
    }

    let backups = rawBackups.isEmpty ? (parsedLink?.backupServers ?? []) : rawBackups
    let manifestUrls: [String]
    if let link = parsedLink {
      manifestUrls = link.manifestUrls
    } else {
      manifestUrls = prevOpts["manifestUrls"] as? [String] ?? []
    }
    let manifestKey: String? = if let link = parsedLink {
      link.manifestKey.isEmpty ? nil : link.manifestKey
    } else {
      prevOpts["manifestPublicKey"] as? String
    }
    let dohUrls: [String] = if let link = parsedLink {
      link.dohUrls
    } else {
      prevOpts["dohUrls"] as? [String] ?? []
    }
    let wsPath: String? = if let link = parsedLink {
      link.wsPath.isEmpty ? nil : link.wsPath
    } else {
      prevOpts["wsPath"] as? String
    }
    let tlsSni: String? = if let link = parsedLink {
      link.tlsSni.isEmpty ? nil : link.tlsSni
    } else {
      prevOpts["tlsSni"] as? String
    }
    let thumbprint: String? = if let link = parsedLink {
      link.thumbprint.isEmpty ? nil : link.thumbprint
    } else {
      prevOpts["thumbprint"] as? String
    }
    let relays: [String]
    if let link = parsedLink {
      relays = link.relays
    } else {
      let existingRelays = prevOpts["relays"] as? [String] ?? []
      if !manifestUrls.isEmpty {
        relays = existingRelays
      } else {
        let validOrigins = Set(([serverOrigin] + backups).filter { !$0.isEmpty }.map { $0.lowercased() })
        relays = existingRelays.filter { entry in
          guard let eq = entry.firstIndex(of: "=") else { return true }
          let orig = String(entry[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
          return validOrigins.contains(orig)
        }
      }
    }
    let relay = !rawRelay.isEmpty ? rawRelay : (parsedLink?.relay ?? "")
    let normalizedArgTransport = normalizePortaTransport(rawTransport)
    let transport: String
    if let link = parsedLink, !link.transport.isEmpty, normalizedArgTransport == "auto" {
      transport = normalizePortaTransport(link.transport)
    } else {
      transport = normalizedArgTransport
    }
    let prevEvasion = (prevOpts["evasion"] as? String) ?? ""
    let normalizedArgEvasion = normalizePortaEvasion(rawEvasion)
    let evasion: String
    if rawEvasion.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "custom",
       prevEvasion.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
      evasion = prevEvasion
    } else if let link = parsedLink, !link.evasion.isEmpty, normalizedArgEvasion == "auto" {
      evasion = link.evasion.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{")
        ? link.evasion
        : normalizePortaEvasion(link.evasion)
    } else {
      evasion = normalizedArgEvasion
    }
    let normalizedArgTlsEch = normalizePortaTlsEch(rawTlsEch)
    let tlsEch: String
    if let link = parsedLink, !link.tlsEch.isEmpty, normalizedArgTlsEch == "auto" {
      tlsEch = normalizePortaTlsEch(link.tlsEch)
    } else if let link = parsedLink, link.tlsEch.isEmpty, evasion == "off", normalizedArgTlsEch == "auto" {
      tlsEch = "off"
    } else {
      tlsEch = normalizedArgTlsEch
    }
    let echConfig = !rawEchConfig.isEmpty ? rawEchConfig : (parsedLink?.echConfig ?? "")
    let bypassChina: Bool
    if previous == nil, let linkBypass = parsedLink?.bypassChina {
      bypassChina = bypassChinaArg || linkBypass
    } else {
      bypassChina = bypassChinaArg
    }
    let token = !rawToken.isEmpty ? rawToken : (parsedLink?.token ?? "")
    let name: String
    if !rawName.isEmpty {
      name = rawName
    } else if let linkName = parsedLink?.name, !linkName.isEmpty {
      name = linkName
    } else if !serverOrigin.isEmpty, let host = URL(string: serverOrigin)?.host, !host.isEmpty {
      name = host
    } else {
      name = "Porta"
    }

    if serverOrigin.isEmpty && manifestUrls.isEmpty {
      completion(NSError(domain: "dev.porta", code: 2, userInfo: [
        NSLocalizedDescriptionKey: "Enter a valid https:// gateway URL or porta://profile link."
      ]))
      return
    }
    if token.isEmpty && previous?.passwordReference == nil {
      completion(NSError(domain: "dev.porta", code: 3, userInfo: [
        NSLocalizedDescriptionKey: "Enter a valid access token."
      ]))
      return
    }
    if token.isEmpty, previous?.passwordReference != nil {
      let prevServer = ((prevOpts["serverOrigin"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let prevBackups = (prevOpts["backupServers"] as? [String] ?? []).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
      let allowedOrigins = Set(([prevServer] + prevBackups).filter { !$0.isEmpty })
      let nextOrigins = ([serverOrigin] + backups).map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
      let prevManifests = Set(prevOpts["manifestUrls"] as? [String] ?? [])
      if nextOrigins.contains(where: { !allowedOrigins.contains($0) }) || !Set(manifestUrls).isSubset(of: prevManifests) {
        completion(NSError(domain: "dev.porta", code: 3, userInfo: [
          NSLocalizedDescriptionKey: "Re-enter the access token when changing the gateway or adding backup servers."
        ]))
        return
      }
    }
    if !relay.isEmpty && !backups.isEmpty {
      completion(NSError(domain: "dev.porta", code: 4, userInfo: [
        NSLocalizedDescriptionKey: "A single relay address cannot be combined with backup servers; use per-gateway origin=IP:PORT relays."
      ]))
      return
    }

    let proto = NETunnelProviderProtocol()
    proto.providerBundleIdentifier = tunnelBundleID
    proto.serverAddress = serverOrigin.isEmpty ? "porta" : serverOrigin

    var manifestSecretRef = prevOpts["manifestSecretReference"] as? Data
    do {
      if token.isEmpty, let prevRef = previous?.passwordReference {
        proto.passwordReference = prevRef
      } else if !token.isEmpty {
        proto.passwordReference = try PortaKeychain.save(token: token, profileID: id, accessGroup: keychainGroup)
      }
      if let secret = parsedLink?.manifestSecret, !secret.isEmpty {
        manifestSecretRef = try PortaKeychain.save(
          token: secret,
          profileID: id,
          accessGroup: keychainGroup,
          service: PortaKeychain.manifestSecretService
        )
      }
    } catch {
      completion(error)
      return
    }

    let fullTunnel = prevOpts["fullTunnel"] as? Bool ?? true
    let excludeRoutes: [String]
    if let link = parsedLink, !link.excludeRoutes.isEmpty {
      excludeRoutes = link.excludeRoutes
    } else {
      excludeRoutes = prevOpts["excludeRoutes"] as? [String] ?? []
    }
    let hasBypassRoutes = bypassChina || !excludeRoutes.isEmpty
    var options: [String: Any] = [
      "profileID": id,
      "serverOrigin": serverOrigin,
      "backupServers": backups,
      "transport": transport,
      "evasion": evasion,
      "tlsEch": tlsEch,
      "identityTag": "dev.porta.device-key",
      "connectAutomatically": connectAtLogin,
      "fullTunnel": fullTunnel,
      "bypassChina": bypassChina,
    ]
    if let group = keychainGroup { options["accessGroup"] = group }
    if !echConfig.isEmpty { options["echConfig"] = echConfig }
    if !relay.isEmpty { options["relayAddress"] = relay }
    if !relays.isEmpty { options["relays"] = relays }
    if !manifestUrls.isEmpty { options["manifestUrls"] = manifestUrls }
    if let manifestKey, !manifestKey.isEmpty { options["manifestPublicKey"] = manifestKey }
    if let manifestSecretRef { options["manifestSecretReference"] = manifestSecretRef }
    if !dohUrls.isEmpty { options["dohUrls"] = dohUrls }
    if let wsPath, !wsPath.isEmpty { options["wsPath"] = wsPath }
    if let tlsSni, !tlsSni.isEmpty { options["tlsSni"] = tlsSni }
    if let thumbprint, !thumbprint.isEmpty { options["thumbprint"] = thumbprint }
    if !excludeRoutes.isEmpty { options["excludeRoutes"] = excludeRoutes }

    proto.providerConfiguration = options
    proto.includeAllNetworks = fullTunnel && !hasBypassRoutes
    if #available(iOS 14.2, *) {
      proto.enforceRoutes = !proto.includeAllNetworks
    }
    proto.excludeLocalNetworks = allowLan

    manager.protocolConfiguration = proto
    manager.localizedDescription = name
    let rule = NEOnDemandRuleConnect()
    rule.interfaceTypeMatch = .any
    manager.onDemandRules = [rule]
    manager.isEnabled = true
    manager.isOnDemandEnabled = connectAtLogin

    manager.saveToPreferences { [weak self] error in
      DispatchQueue.main.async {
        if let error {
          completion(error)
          return
        }
        self?.selectedProfileID = id
        self?.appendLog("Saved profile \(name)")
        completion(nil)
      }
    }
  }

  private func deleteProfile(id: String, completion: @escaping (Error?) -> Void) {
    guard let manager = managers[id] else {
      completion(nil)
      return
    }
    manager.connection.stopVPNTunnel()
    manager.removeFromPreferences { [weak self] error in
      DispatchQueue.main.async {
        if error == nil {
          PortaKeychain.delete(profileID: id, accessGroup: self?.keychainGroup)
          PortaKeychain.delete(
            profileID: id,
            accessGroup: self?.keychainGroup,
            service: PortaKeychain.manifestSecretService
          )
          self?.appendLog("Deleted profile")
        }
        completion(error)
      }
    }
  }

  private func connect(id: String, completion: @escaping (Error?) -> Void) {
    guard let manager = managers[id] else {
      completion(NSError(domain: "dev.porta", code: 1, userInfo: [
        NSLocalizedDescriptionKey: "Profile not found."
      ]))
      return
    }
    for (otherID, otherManager) in managers where otherID != id {
      if [.connecting, .connected, .reasserting].contains(otherManager.connection.status) {
        otherManager.connection.stopVPNTunnel()
      }
    }
    selectedProfileID = id
    manager.isEnabled = true
    manager.saveToPreferences { [weak self] error in
      DispatchQueue.main.async {
        if let error {
          completion(error)
          return
        }
        do {
          try manager.connection.startVPNTunnel()
          self?.appendLog("Connecting \(manager.localizedDescription ?? "Porta")")
          completion(nil)
        } catch {
          completion(error)
        }
      }
    }
  }

  private func appendLog(_ message: String) {
    activity.append("\(logTimeFormatter.string(from: Date())) \(message)")
    if activity.count > 200 { activity.removeFirst(activity.count - 200) }
  }

  private func reloadAndEmit() {
    loadManagers { [weak self] in self?.emitSnapshot() }
  }

  private func refreshActiveReport(completion: (() -> Void)? = nil) {
    guard let manager = managers.values.first(where: { $0.connection.status == .connected }),
          let session = manager.connection as? NETunnelProviderSession
    else {
      latestReportInfo = nil
      completion?()
      return
    }
    do {
      try session.sendProviderMessage(Data("report".utf8)) { [weak self] data in
        DispatchQueue.main.async {
          if let data,
             let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
             let info = json["info"] as? [String: Any] {
            self?.latestReportInfo = info
          }
          completion?()
        }
      }
    } catch {
      completion?()
    }
  }

  private func emitSnapshot() {
    if managers.values.contains(where: { $0.connection.status == .connected }) {
      refreshActiveReport { [weak self] in self?.sendSnapshotNow() }
    } else {
      latestReportInfo = nil
      sendSnapshotNow()
    }
  }

  private func sendSnapshotNow() {
    guard let sink = eventSink else { return }
    let payload: [String: Any] = [
      "event": "snapshot",
      "payload": snapshotDictionary(),
    ]
    if let data = try? JSONSerialization.data(withJSONObject: payload),
       let text = String(data: data, encoding: .utf8) {
      DispatchQueue.main.async { sink(text) }
    }
  }

  private func snapshotJSONString() -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: snapshotDictionary()),
          let text = String(data: data, encoding: .utf8)
    else { return "{}" }
    return text
  }

  private func snapshotDictionary() -> [String: Any] {
    var activeID = ""
    var activeStatus: NEVPNStatus = .disconnected
    var activeConnectedDate: Date?
    let sortedKeys = managers.keys.sorted()
    var profiles: [[String: Any]] = []

    for id in sortedKeys {
      guard let m = managers[id],
            let proto = m.protocolConfiguration as? NETunnelProviderProtocol
      else { continue }
      let opts = proto.providerConfiguration ?? [:]
      let st = m.connection.status
      let isActive = [.connecting, .connected, .reasserting, .disconnecting].contains(st)
      if isActive && activeID.isEmpty {
        activeID = id
        activeStatus = st
        activeConnectedDate = m.connection.connectedDate
      }
      profiles.append([
        "id": id,
        "name": m.localizedDescription ?? "Porta",
        "serverUrl": (opts["serverOrigin"] as? String) ?? proto.serverAddress ?? "",
        "backupServers": opts["backupServers"] as? [String] ?? [],
        "manifestSources": opts["manifestUrls"] as? [String] ?? [],
        "bypassChina": opts["bypassChina"] as? Bool ?? false,
        "transport": opts["transport"] as? String ?? "auto",
        "allowLan": proto.excludeLocalNetworks,
        "connectAtLogin": opts["connectAutomatically"] as? Bool ?? false,
        "relay": opts["relayAddress"] as? String ?? "",
        "browser": "auto",
        "evasion": opts["evasion"] as? String ?? "off",
        "tlsEch": opts["tlsEch"] as? String ?? "off",
        "echConfig": opts["echConfig"] as? String ?? "",
        "selected": id == selectedProfileID,
        "active": isActive,
        "status": statusString(st),
      ])
    }

    let connected = activeStatus == .connected
    let running = [.connecting, .connected, .reasserting].contains(activeStatus)
    let disconnecting = activeStatus == .disconnecting
    let tone = connected ? "connected" : (running || disconnecting ? "working" : "offline")
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.61"
    let connectedAt = (connected ? activeConnectedDate : nil).map { isoFormatter.string(from: $0) } ?? ""
    let reportInfo = connected ? latestReportInfo : nil

    var snapshot: [String: Any] = [
      "platform": platform,
      "version": version,
      "profiles": profiles,
      "selectedProfileId": selectedProfileID,
      "activeProfileId": activeID,
      "status": statusString(activeStatus),
      "detail": profiles.isEmpty ? "Add a profile to connect securely." : "",
      "tone": tone,
      "running": running,
      "connected": connected,
      "restoring": false,
      "disconnecting": disconnecting,
      "recoveryAvailable": false,
      "startupBlocked": false,
      "address": (reportInfo?["address"] as? String) ?? "",
      "transport": (reportInfo?["transport"] as? String) ?? "",
      "mtu": (reportInfo?["mtu"] as? Int) ?? 0,
      "connectedAt": connectedAt,
      "bytesUploaded": 0,
      "bytesDownloaded": 0,
      "uploadRate": 0,
      "downloadRate": 0,
      "accountExpiresAt": 0,
      "quotaBytes": 0,
      "rateLimitKbps": 0,
      "accountDenial": "",
      "splitRoutes": [],
      "splitDnsDomains": [],
      "directPeers": [],
      "signInUntil": "",
      "signInSuggested": false,
      "activity": activity,
    ]
    if let telemetry = reportInfo?["evasionTelemetry"] as? [String: Any] {
      snapshot["evasionTelemetry"] = telemetry
    }
    return snapshot
  }

  private func statusString(_ status: NEVPNStatus) -> String {
    switch status {
    case .connected: return "Connected"
    case .connecting: return "Connecting"
    case .reasserting: return "Reconnecting"
    case .disconnecting: return "Disconnecting"
    default: return "Disconnected"
    }
  }
}
