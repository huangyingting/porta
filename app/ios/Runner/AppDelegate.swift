import AppIntents
import AVFoundation
import Flutter
import Foundation
import LocalAuthentication
import NetworkExtension
import Security
import UIKit
import UserNotifications
#if canImport(WidgetKit)
import WidgetKit
#endif

@main
@objc class AppDelegate: FlutterAppDelegate, FlutterImplicitEngineDelegate {
  private var portaBridge: PortaAppleBridge?
  private var bufferedLaunchURL: URL?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    if let url = launchOptions?[.url] as? URL, url.scheme?.lowercased() == "porta" {
      bufferedLaunchURL = url
    }
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    if url.scheme?.lowercased() == "porta" {
      if let portaBridge {
        portaBridge.handleIncomingURL(url)
      } else {
        bufferedLaunchURL = url
      }
      return true
    }
    return super.application(app, open: url, options: options)
  }

  func handleSceneURLs(_ urlContexts: Set<UIOpenURLContext>) {
    for context in urlContexts {
      let url = context.url
      if url.scheme?.lowercased() == "porta" {
        if let portaBridge {
          portaBridge.handleIncomingURL(url)
        } else {
          bufferedLaunchURL = url
        }
        return
      }
    }
  }

  func didInitializeImplicitFlutterEngine(_ engineBridge: FlutterImplicitEngineBridge) {
    GeneratedPluginRegistrant.register(with: engineBridge.pluginRegistry)
    let bridge = PortaAppleBridge(platform: "ios")
    if let url = bufferedLaunchURL {
      bufferedLaunchURL = nil
      bridge.handleIncomingURL(url)
    }
    bridge.register(messenger: engineBridge.applicationRegistrar.messenger())
    self.portaBridge = bridge
  }
}

private enum PortaKeychain {
  static let tokenService = "dev.porta.token"
  static let manifestSecretService = "dev.porta.manifest-secret"

  static func read(reference: Data?) -> String? {
    guard let reference else { return nil }
    let q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecValuePersistentRef as String: reference,
      kSecReturnData as String: true,
      kSecUseDataProtectionKeychain as String: true,
    ]
    var item: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
          let data = item as? Data,
          let value = String(data: data, encoding: .utf8)
    else { return nil }
    return value
  }

  static func saveStaged(
    token: String,
    profileID: String,
    accessGroup: String?,
    service: String = tokenService
  ) throws -> (ref: Data, account: String) {
    let account = "\(profileID)#\(UUID().uuidString)"
    var attributes = query(account: account, accessGroup: accessGroup, service: service)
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
    return (data, account)
  }

  @discardableResult
  static func delete(account: String, accessGroup: String?, service: String = tokenService) -> OSStatus {
    let status = SecItemDelete(query(account: account, accessGroup: accessGroup, service: service) as CFDictionary)
    return (status == errSecItemNotFound) ? errSecSuccess : status
  }

  private static func query(account: String, accessGroup: String?, service: String) -> [String: Any] {
    var q: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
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
  let excludeDomains: [String]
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

    let version = first(["v"])
    if !version.isEmpty && version != "1" {
      return nil
    }
    let serverOrigin = first(["server", "url"])
    if !serverOrigin.isEmpty {
      guard let url = URL(string: serverOrigin),
            url.scheme?.lowercased() == "https",
            let host = url.host, !host.isEmpty,
            url.user == nil, url.password == nil,
            url.path.isEmpty || url.path == "/",
            url.query == nil, url.fragment == nil
      else { return nil }
    }
    let backupServers = all(["backup", "backups"])
    for bk in backupServers {
      guard let url = URL(string: bk),
            url.scheme?.lowercased() == "https",
            let host = url.host, !host.isEmpty,
            url.user == nil, url.password == nil,
            url.path.isEmpty || url.path == "/",
            url.query == nil, url.fragment == nil
      else { return nil }
    }
    let rawThumbprint = first(["thumbprint", "sha256"])
    let normalizedThumbprint: String
    if rawThumbprint.isEmpty {
      normalizedThumbprint = ""
    } else {
      let stripped = rawThumbprint.lowercased().hasPrefix("sha256:")
        ? String(rawThumbprint.dropFirst(7))
        : rawThumbprint
      let hex = stripped.replacingOccurrences(of: ":", with: "").lowercased()
      guard hex.count == 64, hex.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }) else {
        return nil
      }
      normalizedThumbprint = hex
    }
    let wsPath = first(["ws_path", "wsPath"])
    if !wsPath.isEmpty {
      guard wsPath.hasPrefix("/"), wsPath != "/", !wsPath.contains(".."),
            !wsPath.contains("?"), !wsPath.contains("#")
      else { return nil }
    }

    let bypassRaw = first(["bypass_china", "bypassChina"]).lowercased()
    let bypassChina: Bool?
    switch bypassRaw {
    case "": bypassChina = nil
    case "1", "true", "yes": bypassChina = true
    case "0", "false", "no": bypassChina = false
    default: return nil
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

    let baseEvasion = first(["evasion"])
    let tlsFragment = first(["tls_fragment"])
    let tlsSniMode = first(["tls_sni_mode"])
    let tlsPaddingRaw = first(["tls_padding"])
    let quicEvasion = first(["quic_evasion"])
    let rawTlsEch = first(["tls_ech", "ech", "tlsEch"])
    let rawEchConfig = first(["ech_config", "echConfig"])
    let resolvedEvasion: String
    if !tlsFragment.isEmpty || !tlsSniMode.isEmpty || !tlsPaddingRaw.isEmpty || !quicEvasion.isEmpty {
      var obj: [String: Any] = [:]
      switch baseEvasion.lowercased() {
      case "off":
        obj["tls_fragment"] = "off"
        obj["tls_sni_mode"] = "normal"
        obj["tls_padding"] = 0
        obj["quic_evasion"] = "off"
        obj["tls_ech"] = "off"
      case "aggressive":
        obj["tls_fragment"] = "header"
        obj["tls_sni_mode"] = "trailing_dot"
        obj["tls_padding"] = 0
        obj["quic_evasion"] = "decoy_crypto"
        obj["tls_ech"] = "auto"
      default:
        obj["tls_fragment"] = "auto"
        obj["tls_sni_mode"] = "normal"
        obj["tls_padding"] = 0
        obj["quic_evasion"] = "auto"
        obj["tls_ech"] = "auto"
      }
      if !tlsFragment.isEmpty {
        let v: String
        switch tlsFragment.lowercased() {
        case "off", "none": v = "off"
        case "auto", "adaptive": v = "auto"
        case "sni": v = "sni"
        case "header", "hdr": v = "header"
        case "version_split", "version-split", "version": v = "version_split"
        default: return nil
        }
        obj["tls_fragment"] = v
      }
      if !tlsSniMode.isEmpty {
        let v: String
        switch tlsSniMode.lowercased() {
        case "normal", "default": v = "normal"
        case "omit", "none", "strip": v = "omit"
        case "trailing_dot", "trailing-dot", "dot": v = "trailing_dot"
        case "hex_punycode", "hex-punycode", "punycode": v = "hex_punycode"
        default: return nil
        }
        obj["tls_sni_mode"] = v
      }
      if !tlsPaddingRaw.isEmpty {
        guard let pad = Int(tlsPaddingRaw), (0...4096).contains(pad) else { return nil }
        obj["tls_padding"] = pad
      }
      if !quicEvasion.isEmpty {
        let v: String
        switch quicEvasion.lowercased() {
        case "off", "none": v = "off"
        case "auto", "adaptive": v = "auto"
        case "decoy_crypto", "decoy-crypto", "decoy": v = "decoy_crypto"
        case "ack_prefix", "ack-prefix", "ack": v = "ack_prefix"
        case "decoy_and_ack", "decoy-and-ack", "both": v = "decoy_and_ack"
        default: return nil
        }
        obj["quic_evasion"] = v
      }
      if !rawTlsEch.isEmpty {
        let v = rawTlsEch.lowercased()
        guard ["off", "auto", "require"].contains(v) else { return nil }
        obj["tls_ech"] = v
      } else if !rawEchConfig.isEmpty {
        obj["tls_ech"] = "auto"
      }
      guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
            let json = String(data: data, encoding: .utf8)
      else { return nil }
      resolvedEvasion = json
    } else {
      resolvedEvasion = baseEvasion
    }

    return ParsedPortaProfileLink(
      name: first(["name"]),
      serverOrigin: serverOrigin,
      token: first(["token", "t"]),
      backupServers: backupServers,
      manifestUrls: all(["manifest", "manifests"]),
      manifestKey: manifestKeys.joined(separator: ","),
      manifestSecret: first(["manifest_secret", "manifestSecret"]),
      dohUrls: all(["doh"]),
      wsPath: wsPath,
      tlsSni: first(["sni", "tls_sni", "tlsSni"]),
      thumbprint: normalizedThumbprint,
      relay: singleRelay,
      relays: originRelays,
      excludeRoutes: all(["exclude"]),
      excludeDomains: {
        var out: [String] = []
        for raw in all(["exclude_domain", "exclude_domains", "excludeDomain", "excludeDomains"]) {
          for part in raw.split(separator: ",") {
            let clean = String(part)
              .trimmingCharacters(in: .whitespacesAndNewlines)
              .lowercased()
              .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let stripped = clean.hasPrefix("*.") ? String(clean.dropFirst(2)) : clean
            if !stripped.isEmpty && !out.contains(stripped) {
              out.append(stripped)
              if out.count >= 64 { break }
            }
          }
          if out.count >= 64 { break }
        }
        return out
      }(),
      transport: first(["transport"]),
      evasion: resolvedEvasion,
      tlsEch: rawTlsEch,
      echConfig: rawEchConfig,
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
  private var connectGeneration: UInt64 = 0
  private var activity: [String] = []
  private var extensionLogs: [String] = []
  private var latestReportInfo: [String: Any]?
  private var latestConnectedServer: String?
  private var latestBytesUploaded: UInt64 = 0
  private var latestBytesDownloaded: UInt64 = 0
  private var latestUploadRate: UInt64 = 0
  private var latestDownloadRate: UInt64 = 0
  private var lastTrafficSample: (time: Date, up: UInt64, down: UInt64)?
  private var lastDisconnectDetail: String = ""
  private var lastAccountDenial: String = ""
  private var reportTimer: Timer?
  private var observer: NSObjectProtocol?
  private var backgroundObserver: NSObjectProtocol?
  private var foregroundObserver: NSObjectProtocol?
  private var appInForeground: Bool = true
  private var lastWidgetSignature: String = ""
  private let logTimeFormatter: DateFormatter = {
    let f = DateFormatter()
    f.locale = Locale(identifier: "en_US_POSIX")
    f.dateFormat = "yyyy-MM-dd HH:mm:ss"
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
    ) { [weak self] note in
      guard let self else { return }
      if let conn = note.object as? NEVPNConnection, conn.status == .disconnected {
        if #available(iOS 16.0, *) {
          conn.fetchLastDisconnectError { [weak self] error in
            DispatchQueue.main.async {
              self?.recordDisconnectError(error)
              self?.emitSnapshot()
            }
          }
          return
        }
      }
      self.emitSnapshot()
    }
    backgroundObserver = NotificationCenter.default.addObserver(
      forName: UIApplication.didEnterBackgroundNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      guard let self else { return }
      self.appInForeground = false
      self.syncReportTimer(connected: false)
    }
    foregroundObserver = NotificationCenter.default.addObserver(
      forName: UIApplication.willEnterForegroundNotification,
      object: nil,
      queue: .main
    ) { [weak self] _ in
      guard let self else { return }
      self.appInForeground = true
      self.emitSnapshot()
    }
  }

  deinit {
    reportTimer?.invalidate()
    if let observer { NotificationCenter.default.removeObserver(observer) }
    if let backgroundObserver { NotificationCenter.default.removeObserver(backgroundObserver) }
    if let foregroundObserver { NotificationCenter.default.removeObserver(foregroundObserver) }
  }

  func register(messenger: FlutterBinaryMessenger) {
    let methodChannel = FlutterMethodChannel(name: "dev.porta/tunnel", binaryMessenger: messenger)
    methodChannel.setMethodCallHandler { [weak self] call, result in
      self?.handle(call: call, result: result)
    }
    let eventChannel = FlutterEventChannel(name: "dev.porta/events", binaryMessenger: messenger)
    eventChannel.setStreamHandler(self)
  }

  private var pendingInitialLink: String?
  private var activeQrResult: FlutterResult?

  func handleIncomingURL(_ url: URL) {
    let raw = url.absoluteString.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !raw.isEmpty else { return }
    if let sink = eventSink {
      let payload: [String: Any] = [
        "event": "deepLink",
        "payload": ["uri": raw],
      ]
      if let data = try? JSONSerialization.data(withJSONObject: payload),
         let text = String(data: data, encoding: .utf8) {
        DispatchQueue.main.async { sink(text) }
      }
    } else {
      pendingInitialLink = raw
    }
  }

  func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
    self.eventSink = events
    reloadAndEmit()
    return nil
  }

  func onCancel(withArguments arguments: Any?) -> FlutterError? {
    self.eventSink = nil
    reportTimer?.invalidate()
    reportTimer = nil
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
      connectGeneration &+= 1
      for manager in managers.values {
        manager.connection.stopVPNTunnel()
      }
      appendLog("Disconnected tunnel")
      emitSnapshot()
      result(snapshotJSONString())
    case "clearActivity":
      activity.removeAll()
      extensionLogs.removeAll()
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
    case "consumeInitialLink":
      let link = pendingInitialLink
      pendingInitialLink = nil
      result(link)
    case "scanQrCode":
      presentQrScanner(result: result)
    case "canAuthenticateBiometrics":
      let ctx = LAContext()
      var authErr: NSError?
      result(ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authErr))
    case "authenticateBiometric":
      let reason = (args["reason"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
      let prompt = (reason?.isEmpty == false) ? reason! : "Unlock Porta"
      let ctx = LAContext()
      ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: prompt) { ok, _ in
        DispatchQueue.main.async { result(ok) }
      }
    case "readAppLockConfig":
      if let url = appLockFileURL(), FileManager.default.fileExists(atPath: url.path) {
        do {
          result(try String(contentsOf: url, encoding: .utf8))
        } catch {
          result(FlutterError(code: "LOCK_READ_FAILED", message: error.localizedDescription, details: nil))
        }
      } else {
        result(nil)
      }
    case "writeAppLockConfig":
      let content = args["content"] as? String ?? ""
      guard let url = appLockFileURL() else {
        result(FlutterError(code: "LOCK_WRITE_FAILED", message: "Application Support directory unavailable.", details: nil))
        return
      }
      do {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: url, atomically: true, encoding: .utf8)
        result(true)
      } catch {
        result(FlutterError(code: "LOCK_WRITE_FAILED", message: error.localizedDescription, details: nil))
      }
    case "exportBackupFile":
      let content = args["content"] as? String ?? ""
      let stamp = Int(Date().timeIntervalSince1970)
      let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
        ?? FileManager.default.temporaryDirectory
      let url = docs.appendingPathComponent("porta-backup-\(stamp).porta-backup")
      do {
        try content.write(to: url, atomically: true, encoding: .utf8)
        result(url.path)
      } catch {
        result(FlutterError(code: "EXPORT_FAILED", message: error.localizedDescription, details: nil))
      }
    case "exportBackupProfiles":
      result(exportBackupProfilesJSON())
    case "readUiPrefs":
      if let url = uiPrefsFileURL(), FileManager.default.fileExists(atPath: url.path) {
        result(try? String(contentsOf: url, encoding: .utf8))
      } else {
        result(nil)
      }
    case "writeUiPrefs":
      let content = args["content"] as? String ?? ""
      if let url = uiPrefsFileURL() {
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? content.write(to: url, atomically: true, encoding: .utf8)
      }
      result(true)
    case "openExternalUrl":
      let raw = (args["url"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let hasControl = raw.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
      if !hasControl,
         let comps = URLComponents(string: raw),
         let scheme = comps.scheme?.lowercased(),
         (scheme == "http" || scheme == "https"),
         let host = comps.host, !host.isEmpty,
         comps.user == nil, comps.password == nil,
         let url = comps.url {
        DispatchQueue.main.async {
          UIApplication.shared.open(url, options: [:]) { ok in
            result(ok)
          }
        }
      } else {
        result(false)
      }
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func uiPrefsFileURL() -> URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("Porta", isDirectory: true)
      .appendingPathComponent("ui-prefs.json")
  }

  private func appLockFileURL() -> URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("Porta", isDirectory: true)
      .appendingPathComponent("app-lock.json")
  }

  private func exportBackupProfilesJSON() -> String {
    var out: [[String: Any]] = []
    for id in managers.keys.sorted() {
      guard let m = managers[id],
            let proto = m.protocolConfiguration as? NETunnelProviderProtocol
      else { continue }
      let opts = proto.providerConfiguration ?? [:]
      let tok = PortaKeychain.read(reference: proto.passwordReference) ?? ""
      let manifestSecret = PortaKeychain.read(reference: opts["manifestSecretReference"] as? Data) ?? ""
      out.append([
        "id": id,
        "name": m.localizedDescription ?? "Porta",
        "serverUrl": (opts["serverOrigin"] as? String) ?? proto.serverAddress ?? "",
        "token": tok,
        "backupServers": opts["backupServers"] as? [String] ?? [],
        "manifestSources": opts["manifestUrls"] as? [String] ?? [],
        "manifestKey": opts["manifestPublicKey"] as? String ?? "",
        "manifestSecret": manifestSecret,
        "dohUrls": opts["dohUrls"] as? [String] ?? [],
        "wsPath": opts["wsPath"] as? String ?? "",
        "tlsSni": opts["tlsSni"] as? String ?? "",
        "thumbprint": opts["thumbprint"] as? String ?? "",
        "relays": opts["relays"] as? [String] ?? [],
        "bypassChina": opts["bypassChina"] as? Bool ?? false,
        "transport": opts["transport"] as? String ?? "auto",
        "allowLan": proto.excludeLocalNetworks,
        "connectAtLogin": opts["connectAutomatically"] as? Bool ?? false,
        "relay": opts["relayAddress"] as? String ?? "",
        "evasion": opts["evasion"] as? String ?? "off",
        "tlsEch": opts["tlsEch"] as? String ?? "off",
        "echConfig": opts["echConfig"] as? String ?? "",
        "excludeRoutes": opts["excludeRoutes"] as? [String] ?? [],
        "excludeDomains": opts["excludeDomains"] as? [String] ?? [],
        "trustedWifiSsids": opts["trustedWifiSsids"] as? [String] ?? [],
        "strictLeakGuard": opts["strictLeakGuard"] as? Bool ?? true,
        "onDemandMode": opts["onDemandMode"] as? String ?? "off",
      ])
    }
    guard let data = try? JSONSerialization.data(withJSONObject: out),
          let text = String(data: data, encoding: .utf8)
    else { return "[]" }
    return text
  }

  private func topViewController() -> UIViewController? {
    let scene = UIApplication.shared.connectedScenes
      .compactMap { $0 as? UIWindowScene }
      .first(where: { $0.activationState == .foregroundActive })
      ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first
    var vc = scene?.windows.first(where: { $0.isKeyWindow })?.rootViewController
    while let presented = vc?.presentedViewController {
      vc = presented
    }
    return vc
  }

  private func presentQrScanner(result: @escaping FlutterResult) {
    DispatchQueue.main.async { [weak self] in
      guard let self else {
        result(nil)
        return
      }
      if let prior = self.activeQrResult {
        prior(nil)
        self.activeQrResult = nil
      }
      guard AVCaptureDevice.default(for: .video) != nil else {
        result(FlutterError(
          code: "CAMERA_UNAVAILABLE",
          message: "No camera is available on this device to scan a QR code.",
          details: nil
        ))
        return
      }
      let startPresentation: () -> Void = {
        guard let presenter = self.topViewController() else {
          result(nil)
          return
        }
        self.activeQrResult = result
        let scanner = PortaQrScannerViewController { [weak self] scanned in
          guard let self else { return }
          let cb = self.activeQrResult
          self.activeQrResult = nil
          cb?(scanned)
        }
        scanner.modalPresentationStyle = .fullScreen
        presenter.present(scanner, animated: true)
      }
      switch AVCaptureDevice.authorizationStatus(for: .video) {
      case .authorized:
        startPresentation()
      case .notDetermined:
        AVCaptureDevice.requestAccess(for: .video) { granted in
          DispatchQueue.main.async {
            if granted {
              startPresentation()
            } else {
              result(FlutterError(
                code: "CAMERA_DENIED",
                message: "Camera permission is required to scan Porta profile QR codes.",
                details: nil
              ))
            }
          }
        }
      default:
        result(FlutterError(
          code: "CAMERA_DENIED",
          message: "Camera permission is denied. Enable camera access for Porta in iOS Settings.",
          details: nil
        ))
      }
    }
  }

  private func loadManagers(completion: @escaping () -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { [weak self] list, error in
      DispatchQueue.main.async {
        guard let self else { return }
        if let error {
          self.appendLog("Could not load VPN configurations: \(error.localizedDescription)")
        } else {
          let list = list ?? []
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
    if rawServer.lowercased().hasPrefix("porta://") && parsedLink == nil {
      completion(NSError(domain: "dev.porta", code: 2, userInfo: [
        NSLocalizedDescriptionKey: "Enter a valid porta://profile link."
      ]))
      return
    }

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
    var resolvedEvasion = evasion
    if resolvedEvasion.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{"),
       args["tlsEch"] != nil,
       let data = resolvedEvasion.data(using: .utf8),
       var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
      obj["tls_ech"] = tlsEch
      if let updated = try? JSONSerialization.data(withJSONObject: obj),
         let updatedText = String(data: updated, encoding: .utf8) {
        resolvedEvasion = updatedText
      }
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
      let prevManifestKey = ((prevOpts["manifestPublicKey"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let prevRelay = ((prevOpts["relayAddress"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let prevRelays = Set(prevOpts["relays"] as? [String] ?? [])
      let prevThumbprint = ((prevOpts["thumbprint"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let nextManifestKey = (manifestKey ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let nextThumbprint = (thumbprint ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let trustOrDestinationChanged =
        nextOrigins.contains(where: { !allowedOrigins.contains($0) }) ||
        !Set(manifestUrls).isSubset(of: prevManifests) ||
        (!nextManifestKey.isEmpty && nextManifestKey != prevManifestKey) ||
        (!relay.isEmpty && relay != prevRelay) ||
        !Set(relays).isSubset(of: prevRelays) ||
        (nextThumbprint != prevThumbprint)
      if trustOrDestinationChanged {
        completion(NSError(domain: "dev.porta", code: 3, userInfo: [
          NSLocalizedDescriptionKey: "Re-enter the access token when changing the gateway, relay, manifest, or certificate pin."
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
    let prevTokenAccount = prevOpts["tokenAccount"] as? String
    let prevSecretAccount = prevOpts["manifestSecretAccount"] as? String
    var nextTokenAccount = prevTokenAccount
    var nextSecretAccount = prevSecretAccount
    var stagedToRollback: [(account: String, service: String)] = []
    var obsoleteAfterCommit: [(account: String, service: String)] = []
    do {
      if token.isEmpty, let prevRef = previous?.passwordReference {
        proto.passwordReference = prevRef
      } else if !token.isEmpty {
        let staged = try PortaKeychain.saveStaged(token: token, profileID: id, accessGroup: keychainGroup)
        proto.passwordReference = staged.ref
        nextTokenAccount = staged.account
        stagedToRollback.append((staged.account, PortaKeychain.tokenService))
        if let prevTokenAccount {
          obsoleteAfterCommit.append((prevTokenAccount, PortaKeychain.tokenService))
        } else if previous?.passwordReference != nil {
          obsoleteAfterCommit.append((id, PortaKeychain.tokenService))
        }
      }
      if let link = parsedLink {
        if !link.manifestSecret.isEmpty {
          let staged = try PortaKeychain.saveStaged(
            token: link.manifestSecret,
            profileID: id,
            accessGroup: keychainGroup,
            service: PortaKeychain.manifestSecretService
          )
          manifestSecretRef = staged.ref
          nextSecretAccount = staged.account
          stagedToRollback.append((staged.account, PortaKeychain.manifestSecretService))
          if let prevSecretAccount {
            obsoleteAfterCommit.append((prevSecretAccount, PortaKeychain.manifestSecretService))
          } else if prevOpts["manifestSecretReference"] != nil {
            obsoleteAfterCommit.append((id, PortaKeychain.manifestSecretService))
          }
        } else if manifestSecretRef != nil {
          // Replacement profile link has no manifest_secret: clear the old
          // Keychain secret after the new preferences commit so plaintext
          // manifests are not rejected.
          manifestSecretRef = nil
          nextSecretAccount = nil
          if let prevSecretAccount {
            obsoleteAfterCommit.append((prevSecretAccount, PortaKeychain.manifestSecretService))
          } else {
            obsoleteAfterCommit.append((id, PortaKeychain.manifestSecretService))
          }
        }
      }
    } catch {
      for item in stagedToRollback {
        PortaKeychain.delete(account: item.account, accessGroup: keychainGroup, service: item.service)
      }
      completion(error)
      return
    }

    let fullTunnel = prevOpts["fullTunnel"] as? Bool ?? true
    let excludeRoutes: [String]
    if let explicitRoutes = args["excludeRoutes"] as? [String] {
      excludeRoutes = explicitRoutes
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
    } else if let link = parsedLink, !link.excludeRoutes.isEmpty {
      excludeRoutes = link.excludeRoutes
    } else {
      excludeRoutes = prevOpts["excludeRoutes"] as? [String] ?? []
    }
    let excludeDomains: [String]
    if let explicitDomains = args["excludeDomains"] as? [String] {
      excludeDomains = explicitDomains
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        .filter { !$0.isEmpty }
    } else if let link = parsedLink, !link.excludeDomains.isEmpty {
      excludeDomains = link.excludeDomains
        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
        .filter { !$0.isEmpty }
    } else {
      excludeDomains = prevOpts["excludeDomains"] as? [String] ?? []
    }
    let trustedWifiSsids: [String]
    if let explicitSsids = args["trustedWifiSsids"] as? [String] {
      var dedup: [String] = []
      for item in explicitSsids {
        let trimmed = item.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty && trimmed.utf8.count <= 32 && !dedup.contains(trimmed) {
          dedup.append(trimmed)
        }
        if dedup.count >= 32 { break }
      }
      trustedWifiSsids = dedup
    } else {
      trustedWifiSsids = prevOpts["trustedWifiSsids"] as? [String] ?? []
    }
    let hasBypassRoutes = bypassChina || !excludeRoutes.isEmpty || !excludeDomains.isEmpty
    var options: [String: Any] = [
      "profileID": id,
      "serverOrigin": serverOrigin,
      "backupServers": backups,
      "transport": transport,
      "evasion": resolvedEvasion,
      "tlsEch": tlsEch,
      "identityTag": "dev.porta.device-key",
      "connectAutomatically": connectAtLogin,
      "fullTunnel": fullTunnel,
      "bypassChina": bypassChina,
    ]
    if let group = keychainGroup { options["accessGroup"] = group }
    if let nextTokenAccount { options["tokenAccount"] = nextTokenAccount }
    if let nextSecretAccount { options["manifestSecretAccount"] = nextSecretAccount }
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
    let strictLeakGuard = (args["strictLeakGuard"] as? Bool) ?? (prevOpts["strictLeakGuard"] as? Bool) ?? true
    let rawOnDemandMode = ((args["onDemandMode"] as? String) ?? (prevOpts["onDemandMode"] as? String) ?? "")
      .trimmingCharacters(in: .whitespacesAndNewlines)
      .lowercased()
    let onDemandMode: String
    switch rawOnDemandMode {
    case "always", "untrusted_wifi", "wifi_only", "cellular_only", "off":
      onDemandMode = rawOnDemandMode
    default:
      onDemandMode = connectAtLogin ? "always" : "off"
    }
    if !excludeRoutes.isEmpty { options["excludeRoutes"] = excludeRoutes }
    if !excludeDomains.isEmpty { options["excludeDomains"] = excludeDomains }
    if !trustedWifiSsids.isEmpty { options["trustedWifiSsids"] = trustedWifiSsids }
    options["strictLeakGuard"] = strictLeakGuard
    options["onDemandMode"] = onDemandMode

    proto.providerConfiguration = options
    proto.includeAllNetworks = strictLeakGuard && fullTunnel && !hasBypassRoutes
    if #available(iOS 14.2, *) {
      proto.enforceRoutes = !proto.includeAllNetworks
    }
    if #available(iOS 16.4, *) {
      // Keep VoLTE, Wi-Fi Calling, and Apple Push Notifications reliable even
      // under strict includeAllNetworks leak protection.
      proto.excludeCellularServices = true
      proto.excludeAPNs = true
    }
    proto.excludeLocalNetworks = allowLan

    let prevProto = manager.protocolConfiguration
    let prevDesc = manager.localizedDescription
    let prevRules = manager.onDemandRules
    let prevEnabled = manager.isEnabled
    let prevOnDemand = manager.isOnDemandEnabled

    manager.protocolConfiguration = proto
    manager.localizedDescription = name
    var onDemandRules: [NEOnDemandRule] = []
    if !trustedWifiSsids.isEmpty {
      let disconnectOnTrusted = NEOnDemandRuleDisconnect()
      disconnectOnTrusted.interfaceTypeMatch = .wiFi
      disconnectOnTrusted.ssidMatch = trustedWifiSsids
      onDemandRules.append(disconnectOnTrusted)
    }
    switch onDemandMode {
    case "wifi_only", "untrusted_wifi":
      let connectWifi = NEOnDemandRuleConnect()
      connectWifi.interfaceTypeMatch = .wiFi
      onDemandRules.append(connectWifi)
      let disconnectOther = NEOnDemandRuleDisconnect()
      disconnectOther.interfaceTypeMatch = .any
      onDemandRules.append(disconnectOther)
    case "cellular_only":
      let connectCell = NEOnDemandRuleConnect()
      connectCell.interfaceTypeMatch = .cellular
      onDemandRules.append(connectCell)
      let disconnectOther = NEOnDemandRuleDisconnect()
      disconnectOther.interfaceTypeMatch = .any
      onDemandRules.append(disconnectOther)
    default:
      let connectRule = NEOnDemandRuleConnect()
      connectRule.interfaceTypeMatch = .any
      onDemandRules.append(connectRule)
    }
    manager.onDemandRules = onDemandRules
    manager.isEnabled = true
    manager.isOnDemandEnabled = (onDemandMode != "off") && (connectAtLogin || onDemandMode != "always" || args["onDemandMode"] != nil)

    manager.saveToPreferences { [weak self] error in
      DispatchQueue.main.async {
        if let error {
          manager.protocolConfiguration = prevProto
          manager.localizedDescription = prevDesc
          manager.onDemandRules = prevRules
          manager.isEnabled = prevEnabled
          manager.isOnDemandEnabled = prevOnDemand
          for item in stagedToRollback {
            PortaKeychain.delete(account: item.account, accessGroup: self?.keychainGroup, service: item.service)
          }
          completion(error)
          return
        }
        for item in obsoleteAfterCommit {
          PortaKeychain.delete(account: item.account, accessGroup: self?.keychainGroup, service: item.service)
        }
        self?.selectedProfileID = id
        self?.appendLog("Saved profile \(name)")
        completion(nil)
      }
    }
  }

  private func deleteProfile(id: String, completion: @escaping (Error?) -> Void) {
    connectGeneration &+= 1
    let existingManager = managers[id]
    let opts = (existingManager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration ?? [:]
    let tokenAcc = (opts["tokenAccount"] as? String) ?? id
    let secretAcc = (opts["manifestSecretAccount"] as? String) ?? id
    let deleteKeychainSecrets = { [weak self] () -> Error? in
      let group = self?.keychainGroup
      let s1 = PortaKeychain.delete(account: tokenAcc, accessGroup: group, service: PortaKeychain.tokenService)
      if tokenAcc != id {
        PortaKeychain.delete(account: id, accessGroup: group, service: PortaKeychain.tokenService)
      }
      let s2 = PortaKeychain.delete(account: secretAcc, accessGroup: group, service: PortaKeychain.manifestSecretService)
      if secretAcc != id {
        PortaKeychain.delete(account: id, accessGroup: group, service: PortaKeychain.manifestSecretService)
      }
      if s1 != errSecSuccess {
        return NSError(domain: "dev.porta.keychain", code: Int(s1), userInfo: [
          NSLocalizedDescriptionKey: "Could not remove token from Keychain (\(s1))."
        ])
      }
      if s2 != errSecSuccess {
        return NSError(domain: "dev.porta.keychain", code: Int(s2), userInfo: [
          NSLocalizedDescriptionKey: "Could not remove manifest secret from Keychain (\(s2))."
        ])
      }
      return nil
    }
    guard let manager = existingManager else {
      completion(deleteKeychainSecrets())
      return
    }
    manager.connection.stopVPNTunnel()
    manager.removeFromPreferences { [weak self] error in
      DispatchQueue.main.async {
        if let error {
          completion(error)
          return
        }
        if let kcErr = deleteKeychainSecrets() {
          completion(kcErr)
          return
        }
        self?.appendLog("Deleted profile")
        completion(nil)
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
    connectGeneration &+= 1
    let expectedGen = connectGeneration
    lastDisconnectDetail = ""
    lastAccountDenial = ""
    for (otherID, otherManager) in managers where otherID != id {
      if [.connecting, .connected, .reasserting].contains(otherManager.connection.status) {
        otherManager.connection.stopVPNTunnel()
      }
    }
    selectedProfileID = id
    manager.isEnabled = true
    manager.saveToPreferences { [weak self] error in
      DispatchQueue.main.async {
        guard let self else { return }
        if let error {
          completion(error)
          return
        }
        guard self.connectGeneration == expectedGen, self.managers[id] === manager else {
          completion(nil)
          return
        }
        do {
          try manager.connection.startVPNTunnel()
          self.appendLog("Connecting \(manager.localizedDescription ?? "Porta")")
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

  private func recordDisconnectError(_ error: Error?) {
    guard let error else { return }
    let text = error.localizedDescription
    if let range = text.range(of: "account-denied:") {
      let rest = text[range.upperBound...]
      let parts = rest.split(separator: ":", maxSplits: 1)
      if let code = parts.first {
        lastAccountDenial = String(code)
      }
      lastDisconnectDetail = parts.count > 1 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : text
    } else if !text.isEmpty {
      lastDisconnectDetail = text
    }
  }

  private func syncReportTimer(connected: Bool) {
    if connected && appInForeground && eventSink != nil {
      if reportTimer == nil {
        reportTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
          self?.refreshActiveReport { self?.sendSnapshotNow() }
        }
      }
    } else {
      reportTimer?.invalidate()
      reportTimer = nil
      lastTrafficSample = nil
      latestUploadRate = 0
      latestDownloadRate = 0
    }
  }

  private func reconcileSplitTunnelFlag(manager: NETunnelProviderManager, info: [String: Any]) {
    guard let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
          let isFull = info["fullTunnel"] as? Bool
    else { return }
    var opts = proto.providerConfiguration ?? [:]
    let savedFull = opts["fullTunnel"] as? Bool ?? true
    let strictLeakGuard = opts["strictLeakGuard"] as? Bool ?? true
    let bypassChina = opts["bypassChina"] as? Bool ?? false
    let cfgExcludeRoutes = opts["excludeRoutes"] as? [String] ?? []
    let cfgExcludeDomains = opts["excludeDomains"] as? [String] ?? []
    let advExcludes = (info["excludeRoutes"] as? [String] ?? []) + (info["excludeRoutes6"] as? [String] ?? [])
    let expectedIncludeAll = strictLeakGuard && isFull && !bypassChina &&
      cfgExcludeRoutes.isEmpty && cfgExcludeDomains.isEmpty && advExcludes.isEmpty
    if savedFull != isFull || proto.includeAllNetworks != expectedIncludeAll {
      let wasIncludeAll = proto.includeAllNetworks
      opts["fullTunnel"] = isFull
      proto.providerConfiguration = opts
      proto.includeAllNetworks = expectedIncludeAll
      if #available(iOS 14.2, *) {
        proto.enforceRoutes = !expectedIncludeAll
      }
      if #available(iOS 16.4, *) {
        proto.excludeCellularServices = true
        proto.excludeAPNs = true
      }
      manager.protocolConfiguration = proto
      let expectedGen = connectGeneration
      manager.saveToPreferences { [weak self] error in
        guard error == nil, wasIncludeAll && !expectedIncludeAll else { return }
        DispatchQueue.main.async {
          guard let self, self.connectGeneration == expectedGen,
                self.managers.values.contains(where: { $0 === manager }) else { return }
          self.appendLog("Reconciled split-tunnel/bypass routing policy; reconnecting to apply")
          manager.connection.stopVPNTunnel()
          DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in
            guard let self, self.connectGeneration == expectedGen,
                  self.managers.values.contains(where: { $0 === manager }) else { return }
            try? manager.connection.startVPNTunnel()
          }
        }
      }
    }
  }

  private func refreshActiveReport(completion: (() -> Void)? = nil) {
    guard let manager = managers.values.first(where: { $0.connection.status == .connected }),
          let session = manager.connection as? NETunnelProviderSession
    else {
      latestReportInfo = nil
      latestConnectedServer = nil
      syncReportTimer(connected: false)
      completion?()
      return
    }
    syncReportTimer(connected: true)
    do {
      try session.sendProviderMessage(Data("report".utf8)) { [weak self] data in
        DispatchQueue.main.async {
          guard let self, manager.connection.status == .connected else {
            completion?()
            return
          }
          if let data,
             let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            if let server = json["server"] as? String, !server.isEmpty {
              self.latestConnectedServer = server
            }
            if let info = json["info"] as? [String: Any] {
              self.latestReportInfo = info
              self.reconcileSplitTunnelFlag(manager: manager, info: info)
            }
            let sent = (json["bytesSent"] as? NSNumber)?.uint64Value ?? 0
            let recv = (json["bytesReceived"] as? NSNumber)?.uint64Value ?? 0
            let now = Date()
            if let prev = self.lastTrafficSample {
              let dt = now.timeIntervalSince(prev.time)
              if dt >= 0.2 {
                self.latestUploadRate = sent >= prev.up ? UInt64(Double(sent - prev.up) / dt) : 0
                self.latestDownloadRate = recv >= prev.down ? UInt64(Double(recv - prev.down) / dt) : 0
                self.lastTrafficSample = (now, sent, recv)
              }
            } else {
              self.lastTrafficSample = (now, sent, recv)
            }
            self.latestBytesUploaded = sent
            self.latestBytesDownloaded = recv
            if let sink = self.eventSink {
              let trafficPayload: [String: Any] = [
                "event": "traffic",
                "payload": [
                  "bytesUploaded": sent,
                  "bytesDownloaded": recv,
                  "uploadRate": self.latestUploadRate,
                  "downloadRate": self.latestDownloadRate,
                ],
              ]
              if let tData = try? JSONSerialization.data(withJSONObject: trafficPayload),
                 let tText = String(data: tData, encoding: .utf8) {
                sink(tText)
              }
            }
            if let entries = json["log"] as? [[String: Any]] {
              self.extensionLogs = entries.compactMap { entry in
                guard let msg = entry["message"] as? String else { return nil }
                if let ms = (entry["time"] as? NSNumber)?.doubleValue {
                  let ts = self.logTimeFormatter.string(from: Date(timeIntervalSince1970: ms / 1000.0))
                  return "\(ts) \(msg)"
                }
                return msg
              }
            }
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
      latestConnectedServer = nil
      syncReportTimer(connected: false)
      sendSnapshotNow()
    }
  }

  private func sendSnapshotNow() {
    let snap = snapshotDictionary()
    // Persist App Group widget snapshot whenever any field displayed by the
    // widget changes (status, connected, running, active/selected profile name,
    // server, or transport), avoiding 3,600 redundant disk writes/hour during 1s ticks.
    let profiles = snap["profiles"] as? [[String: Any]] ?? []
    let activeId = snap["activeProfileId"] as? String ?? ""
    let selectedId = snap["selectedProfileId"] as? String ?? ""
    let chosen = profiles.first(where: { ($0["id"] as? String) == activeId && !activeId.isEmpty })
      ?? profiles.first(where: { ($0["id"] as? String) == selectedId && !selectedId.isEmpty })
      ?? profiles.first
    let profileName = (chosen?["name"] as? String) ?? ""
    let sig = "\(snap["status"] ?? "")|\(snap["connected"] ?? false)|\(snap["running"] ?? false)|\(activeId)|\(selectedId)|\(profileName)|\(snap["connectedServer"] ?? "")|\(snap["transport"] ?? "")"
    if sig != lastWidgetSignature {
      lastWidgetSignature = sig
      PortaWidgetSnapshotStore.save(snapshot: snap)
    }
    guard let sink = eventSink else { return }
    let payload: [String: Any] = [
      "event": "snapshot",
      "payload": snap,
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
        "excludeRoutes": opts["excludeRoutes"] as? [String] ?? [],
        "excludeDomains": opts["excludeDomains"] as? [String] ?? [],
        "trustedWifiSsids": opts["trustedWifiSsids"] as? [String] ?? [],
        "strictLeakGuard": opts["strictLeakGuard"] as? Bool ?? true,
        "onDemandMode": opts["onDemandMode"] as? String ?? ((opts["connectAutomatically"] as? Bool ?? false) ? "always" : "off"),
        "selected": id == selectedProfileID,
        "active": isActive,
        "status": statusString(st),
      ])
    }

    let connected = activeStatus == .connected
    let running = [.connecting, .connected, .reasserting].contains(activeStatus)
    let disconnecting = activeStatus == .disconnecting
    let hasError = !connected && !running && !disconnecting && (!lastDisconnectDetail.isEmpty || !lastAccountDenial.isEmpty)
    let tone = connected ? "connected" : (hasError ? "danger" : (running || disconnecting ? "working" : "offline"))
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.94"
    let connectedAt = (connected ? activeConnectedDate : nil).map { isoFormatter.string(from: $0) } ?? ""
    let reportInfo = connected ? latestReportInfo : nil
    let accountInfo = reportInfo?["account"] as? [String: Any]
    let isFull = (reportInfo?["fullTunnel"] as? Bool) ?? true
    let splitRoutes: [String] = isFull
      ? []
      : ((reportInfo?["routes"] as? [String] ?? []) + (reportInfo?["routes6"] as? [String] ?? []))
    let splitDnsDomains: [String] = isFull ? [] : (reportInfo?["dnsDomains"] as? [String] ?? [])
    let combinedActivity = Array((extensionLogs + activity).suffix(200))

    var snapshot: [String: Any] = [
      "platform": platform,
      "version": version,
      "profiles": profiles,
      "selectedProfileId": selectedProfileID,
      "activeProfileId": activeID,
      "status": hasError ? "Connection error" : statusString(activeStatus),
      "detail": hasError ? lastDisconnectDetail : (profiles.isEmpty ? "Add a profile to connect securely." : ""),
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
      "connectedServer": connected
        ? (latestConnectedServer
            ?? (reportInfo?["server"] as? String)
            ?? (managers[activeID]?.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["serverOrigin"] as? String
            ?? (managers[activeID]?.protocolConfiguration as? NETunnelProviderProtocol)?.serverAddress
            ?? "")
        : "",
      "bytesUploaded": connected ? latestBytesUploaded : 0,
      "bytesDownloaded": connected ? latestBytesDownloaded : 0,
      "uploadRate": connected ? latestUploadRate : 0,
      "downloadRate": connected ? latestDownloadRate : 0,
      "accountExpiresAt": (accountInfo?["expiresAt"] as? NSNumber)?.int64Value ?? 0,
      "quotaBytes": (accountInfo?["quotaBytes"] as? NSNumber)?.uint64Value ?? 0,
      "rateLimitKbps": (accountInfo?["rateLimitKbps"] as? NSNumber)?.uint32Value ?? 0,
      "accountDenial": lastAccountDenial,
      "splitRoutes": splitRoutes,
      "splitDnsDomains": splitDnsDomains,
      "directPeers": [],
      "signInUntil": "",
      "signInSuggested": false,
      "activity": combinedActivity,
    ]
    if let quotaUsed = (accountInfo?["quotaUsedBytes"] as? NSNumber)?.uint64Value {
      snapshot["quotaUsedBytes"] = quotaUsed
    }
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

private final class PortaQrScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
  private let completion: (String?) -> Void
  private let captureSession = AVCaptureSession()
  private let sessionQueue = DispatchQueue(label: "dev.porta.qr-session")
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private var finished = false

  init(completion: @escaping (String?) -> Void) {
    self.completion = completion
    super.init(nibName: nil, bundle: nil)
  }

  required init?(coder: NSCoder) {
    return nil
  }

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black

    guard let videoDevice = AVCaptureDevice.default(for: .video),
          let input = try? AVCaptureDeviceInput(device: videoDevice),
          captureSession.canAddInput(input)
    else {
      finish(with: nil)
      return
    }
    captureSession.addInput(input)

    let output = AVCaptureMetadataOutput()
    guard captureSession.canAddOutput(output) else {
      finish(with: nil)
      return
    }
    captureSession.addOutput(output)
    output.setMetadataObjectsDelegate(self, queue: DispatchQueue.main)
    if output.availableMetadataObjectTypes.contains(.qr) {
      output.metadataObjectTypes = [.qr]
    }

    let preview = AVCaptureVideoPreviewLayer(session: captureSession)
    preview.frame = view.layer.bounds
    preview.videoGravity = .resizeAspectFill
    view.layer.addSublayer(preview)
    previewLayer = preview

    let cancelButton = UIButton(type: .system)
    cancelButton.setTitle("Cancel", for: .normal)
    cancelButton.setTitleColor(.white, for: .normal)
    cancelButton.titleLabel?.font = UIFont.systemFont(ofSize: 16, weight: .semibold)
    cancelButton.backgroundColor = UIColor.black.withAlphaComponent(0.6)
    cancelButton.layer.cornerRadius = 18
    cancelButton.contentEdgeInsets = UIEdgeInsets(top: 8, left: 18, bottom: 8, right: 18)
    cancelButton.translatesAutoresizingMaskIntoConstraints = false
    cancelButton.addTarget(self, action: #selector(handleCancel), for: .touchUpInside)
    view.addSubview(cancelButton)

    let hintLabel = UILabel()
    hintLabel.text = "Point the camera at a Porta profile QR code"
    hintLabel.textColor = .white
    hintLabel.font = UIFont.systemFont(ofSize: 14, weight: .medium)
    hintLabel.textAlignment = .center
    hintLabel.numberOfLines = 2
    hintLabel.backgroundColor = UIColor.black.withAlphaComponent(0.55)
    hintLabel.layer.cornerRadius = 12
    hintLabel.clipsToBounds = true
    hintLabel.translatesAutoresizingMaskIntoConstraints = false
    view.addSubview(hintLabel)

    NSLayoutConstraint.activate([
      cancelButton.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor, constant: 16),
      cancelButton.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -16),
      hintLabel.bottomAnchor.constraint(equalTo: view.safeAreaLayoutGuide.bottomAnchor, constant: -28),
      hintLabel.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
      hintLabel.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
      hintLabel.heightAnchor.constraint(greaterThanOrEqualToConstant: 40),
    ])

    sessionQueue.async { [weak self] in
      guard let self else { return }
      let cancelled = DispatchQueue.main.sync { self.finished }
      guard !cancelled, !self.captureSession.isRunning else { return }
      self.captureSession.startRunning()
    }
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.layer.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    let session = captureSession
    sessionQueue.async {
      if session.isRunning {
        session.stopRunning()
      }
    }
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard !finished,
          let readable = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
          let payload = readable.stringValue?.trimmingCharacters(in: .whitespacesAndNewlines),
          !payload.isEmpty
    else { return }
    finish(with: payload)
  }

  @objc private func handleCancel() {
    finish(with: nil)
  }

  private func finish(with payload: String?) {
    guard !finished else { return }
    finished = true
    let session = captureSession
    sessionQueue.async {
      if session.isRunning {
        session.stopRunning()
      }
    }
    dismiss(animated: true) { [completion] in
      completion(payload)
    }
  }
}

/// Persists a compact status snapshot in the shared App Group `UserDefaults`
/// suite so iOS/iPadOS WidgetKit extensions and Shortcuts read fresh VPN state.
private enum PortaWidgetSnapshotStore {
  static let key = "dev.porta.widget.snapshot.v1"

  static func save(snapshot: [String: Any]) {
    let suite = (Bundle.main.object(forInfoDictionaryKey: "PortaAppGroup") as? String)
      .flatMap { !$0.isEmpty && !$0.hasPrefix("$(") ? $0 : nil }
      ?? "group.dev.porta.portaApp"
    let defaults = UserDefaults(suiteName: suite) ?? UserDefaults.standard
    let profiles = snapshot["profiles"] as? [[String: Any]] ?? []
    let activeId = snapshot["activeProfileId"] as? String ?? ""
    let selectedId = snapshot["selectedProfileId"] as? String ?? ""
    let chosen = profiles.first(where: { ($0["id"] as? String) == activeId && !activeId.isEmpty })
      ?? profiles.first(where: { ($0["id"] as? String) == selectedId && !selectedId.isEmpty })
      ?? profiles.first
    let profileName = (chosen?["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
    let compact: [String: Any] = [
      "connected": snapshot["connected"] as? Bool ?? false,
      "running": snapshot["running"] as? Bool ?? false,
      "status": snapshot["status"] as? String ?? "Disconnected",
      "profileName": (profileName?.isEmpty == false) ? profileName! : "Porta",
      "server": snapshot["connectedServer"] as? String ?? "",
      "transport": snapshot["transport"] as? String ?? "",
      "updatedAt": Date().timeIntervalSince1970,
    ]
    if let data = try? JSONSerialization.data(withJSONObject: compact) {
      defaults.set(data, forKey: key)
      #if canImport(WidgetKit)
      if #available(iOS 14.0, *) {
        WidgetCenter.shared.reloadAllTimelines()
      }
      #endif
    }
  }
}

@available(iOS 16.0, *)
private func loadPrimaryPortaManager() async throws -> NETunnelProviderManager? {
  try await withCheckedThrowingContinuation { cont in
    NETunnelProviderManager.loadAllFromPreferences { managers, error in
      if let error {
        cont.resume(throwing: error)
        return
      }
      let list = managers ?? []
      let preferred = list.first(where: { $0.isEnabled }) ?? list.first
      cont.resume(returning: preferred)
    }
  }
}

@available(iOS 16.0, *)
struct PortaConnectIntent: AppIntent {
  static var title: LocalizedStringResource = "Connect Porta VPN"
  static var description = IntentDescription("Connects your active Porta VPN profile.")
  static var openAppWhenRun: Bool = false

  func perform() async throws -> some IntentResult & ProvidesDialog {
    guard let manager = try await loadPrimaryPortaManager() else {
      return .result(dialog: "No Porta VPN profile is configured yet.")
    }
    try manager.connection.startVPNTunnel()
    let name = manager.localizedDescription ?? "Porta"
    return .result(dialog: "Connecting Porta (\(name)).")
  }
}

@available(iOS 16.0, *)
struct PortaDisconnectIntent: AppIntent {
  static var title: LocalizedStringResource = "Disconnect Porta VPN"
  static var description = IntentDescription("Disconnects any active Porta VPN tunnel.")
  static var openAppWhenRun: Bool = false

  func perform() async throws -> some IntentResult & ProvidesDialog {
    let managers = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<[NETunnelProviderManager], Error>) in
      NETunnelProviderManager.loadAllFromPreferences { list, error in
        if let error { cont.resume(throwing: error) } else { cont.resume(returning: list ?? []) }
      }
    }
    for manager in managers {
      manager.connection.stopVPNTunnel()
    }
    return .result(dialog: "Disconnected Porta VPN.")
  }
}

@available(iOS 16.0, *)
struct PortaToggleIntent: AppIntent {
  static var title: LocalizedStringResource = "Toggle Porta VPN"
  static var description = IntentDescription("Connects or disconnects your Porta VPN profile.")
  static var openAppWhenRun: Bool = false

  func perform() async throws -> some IntentResult & ProvidesDialog {
    guard let manager = try await loadPrimaryPortaManager() else {
      return .result(dialog: "No Porta VPN profile is configured yet.")
    }
    let status = manager.connection.status
    if status == .connected || status == .connecting || status == .reasserting {
      manager.connection.stopVPNTunnel()
      return .result(dialog: "Disconnecting Porta VPN.")
    }
    try manager.connection.startVPNTunnel()
    let name = manager.localizedDescription ?? "Porta"
    return .result(dialog: "Connecting Porta (\(name)).")
  }
}

@available(iOS 16.0, *)
struct PortaStatusIntent: AppIntent {
  static var title: LocalizedStringResource = "Porta VPN Status"
  static var description = IntentDescription("Reports the current Porta VPN connection status.")
  static var openAppWhenRun: Bool = false

  func perform() async throws -> some IntentResult & ProvidesDialog {
    guard let manager = try await loadPrimaryPortaManager() else {
      return .result(dialog: "No Porta VPN profile configured.")
    }
    let name = manager.localizedDescription ?? "Porta"
    switch manager.connection.status {
    case .connected:
      return .result(dialog: "Porta (\(name)) is connected.")
    case .connecting, .reasserting:
      return .result(dialog: "Porta (\(name)) is connecting.")
    default:
      return .result(dialog: "Porta (\(name)) is disconnected.")
    }
  }
}

@available(iOS 17.0, *)
struct PortaShortcutsProvider: AppShortcutsProvider {
  static var appShortcuts: [AppShortcut] {
    AppShortcut(
      intent: PortaToggleIntent(),
      phrases: [
        "Toggle \(.applicationName)",
        "Switch \(.applicationName) VPN",
      ],
      shortTitle: "Toggle VPN",
      systemImageName: "shield.lefthalf.filled"
    )
    AppShortcut(
      intent: PortaConnectIntent(),
      phrases: ["Connect \(.applicationName)"],
      shortTitle: "Connect VPN",
      systemImageName: "lock.shield"
    )
    AppShortcut(
      intent: PortaDisconnectIntent(),
      phrases: ["Disconnect \(.applicationName)"],
      shortTitle: "Disconnect VPN",
      systemImageName: "shield.slash"
    )
    AppShortcut(
      intent: PortaStatusIntent(),
      phrases: ["Check \(.applicationName) status"],
      shortTitle: "VPN Status",
      systemImageName: "info.circle"
    )
  }
}
