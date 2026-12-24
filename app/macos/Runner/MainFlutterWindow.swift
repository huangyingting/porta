import Cocoa
import FlutterMacOS
import Foundation
import LocalAuthentication
import Network
import NetworkExtension
import Security
import UserNotifications

class MainFlutterWindow: NSWindow, NSWindowDelegate {
  private var portaBridge: PortaMacBridge?

  override func awakeFromNib() {
    let flutterViewController = FlutterViewController()
    let windowFrame = NSRect(x: self.frame.origin.x, y: self.frame.origin.y, width: 500, height: 780)
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)
    self.title = "Porta"
    self.delegate = self

    RegisterGeneratedPlugins(registry: flutterViewController)

    let bridge = PortaMacBridge()
    bridge.attachWindow(self)
    bridge.register(messenger: flutterViewController.engine.binaryMessenger)
    self.portaBridge = bridge

    super.awakeFromNib()
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    // Keep Porta alive in the macOS menu bar when closing the main window;
    // Cmd+Q or "Quit Porta" in the menu bar terminates the application.
    self.orderOut(nil)
    return false
  }

  func handleIncomingURL(_ url: URL) {
    portaBridge?.handleIncomingURL(url)
  }
}

private enum PortaMacKeychain {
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

private struct ParsedMacPortaProfileLink {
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

  static func parse(_ raw: String) -> ParsedMacPortaProfileLink? {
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

    return ParsedMacPortaProfileLink(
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

private func normalizeMacPortaTransport(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "h3", "http3", "http/3", "quic": return "h3"
  case "h2", "http2", "http/2": return "h2"
  case "prefer-h2", "prefer_h2": return "prefer-h2"
  case "ws", "websocket", "websockets": return "ws"
  default: return "auto"
  }
}

private func normalizeMacPortaEvasion(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "off": return "off"
  case "aggressive": return "aggressive"
  default: return "auto"
  }
}

private func normalizeMacPortaTlsEch(_ raw: String) -> String {
  switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
  case "off": return "off"
  case "require": return "require"
  default: return "auto"
  }
}

private final class PortaMacBridge: NSObject, FlutterStreamHandler, NSMenuDelegate {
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
  private var wakeObserver: NSObjectProtocol?
  private weak var mainWindow: NSWindow?
  private var statusItem: NSStatusItem?
  private var statusMenu: NSMenu?
  private var appLocked: Bool = false
  private var pendingInitialLink: String?
  private var localProxy: PortaMacLocalProxy?
  private var localProxyBindSpec: String = ""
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

  override init() {
    super.init()
    observer = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange,
      object: nil,
      queue: .main
    ) { [weak self] note in
      guard let self else { return }
      if let conn = note.object as? NEVPNConnection, conn.status == .disconnected {
        if #available(macOS 13.0, *) {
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
  }

  deinit {
    localProxy?.stop()
    reportTimer?.invalidate()
    if let observer { NotificationCenter.default.removeObserver(observer) }
    if let wakeObserver { NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver) }
    if let statusItem {
      NSStatusBar.system.removeStatusItem(statusItem)
    }
  }

  func attachWindow(_ window: NSWindow) {
    self.mainWindow = window
    setupStatusBarItem()
    if wakeObserver == nil {
      wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
        forName: NSWorkspace.didWakeNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        guard let self else { return }
        self.appendLog("Mac woke from sleep; refreshing tunnel state")
        self.emitSnapshot()
      }
    }
  }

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

  private func setupStatusBarItem() {
    guard statusItem == nil else { return }
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    if let button = item.button {
      if #available(macOS 11.0, *) {
        button.image = NSImage(systemSymbolName: "shield", accessibilityDescription: "Porta")
        button.image?.isTemplate = true
      } else {
        button.title = "Porta"
      }
      button.toolTip = "Porta — Disconnected"
    }
    let menu = NSMenu()
    menu.delegate = self
    item.menu = menu
    self.statusItem = item
    self.statusMenu = menu
    if let url = appLockFileURL(),
       let data = try? Data(contentsOf: url),
       let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
       (json["enabled"] as? Bool) == true {
      self.appLocked = true
    }
    populateStatusMenu(menu)
  }

  func menuNeedsUpdate(_ menu: NSMenu) {
    populateStatusMenu(menu)
  }

  private func populateStatusMenu(_ menu: NSMenu) {
    menu.removeAllItems()
    let activeManager = managers.values.first(where: {
      [.connecting, .connected, .reasserting].contains($0.connection.status)
    })
    let connected = activeManager?.connection.status == .connected
    let running = activeManager != nil
    let statusText = connected ? "Connected" : (running ? "Connecting" : "Disconnected")

    if appLocked {
      let header = NSMenuItem(title: "Porta · Locked (\(statusText))", action: nil, keyEquivalent: "")
      header.isEnabled = false
      menu.addItem(header)
      menu.addItem(NSMenuItem.separator())
      let unlock = NSMenuItem(title: "Unlock Porta…", action: #selector(handleMenuShow(_:)), keyEquivalent: "")
      unlock.target = self
      menu.addItem(unlock)
      menu.addItem(NSMenuItem.separator())
      let quit = NSMenuItem(title: "Quit Porta", action: #selector(handleMenuQuit(_:)), keyEquivalent: "q")
      quit.target = self
      menu.addItem(quit)
      return
    }

    let profileName = activeManager?.localizedDescription
      ?? managers[selectedProfileID]?.localizedDescription
      ?? ""
    let header = NSMenuItem(
      title: profileName.isEmpty ? "Porta · \(statusText)" : "Porta · \(statusText) (\(profileName))",
      action: nil,
      keyEquivalent: ""
    )
    header.isEnabled = false
    menu.addItem(header)
    if connected, let exitOrigin = latestConnectedServer, !exitOrigin.isEmpty {
      let host = exitOrigin.replacingOccurrences(of: "https://", with: "")
      let exitItem = NSMenuItem(title: "Exit: \(host)", action: nil, keyEquivalent: "")
      exitItem.isEnabled = false
      menu.addItem(exitItem)
    }
    menu.addItem(NSMenuItem.separator())

    let toggle = NSMenuItem(
      title: running ? "Disconnect" : "Connect",
      action: #selector(handleMenuToggle(_:)),
      keyEquivalent: ""
    )
    toggle.target = self
    toggle.isEnabled = running || !managers.isEmpty
    menu.addItem(toggle)

    let sortedIDs = managers.keys.sorted()
    if !sortedIDs.isEmpty {
      menu.addItem(NSMenuItem.separator())
      for id in sortedIDs.prefix(16) {
        guard let mgr = managers[id] else { continue }
        let title = mgr.localizedDescription ?? "Porta"
        let pItem = NSMenuItem(
          title: title,
          action: #selector(handleMenuSelectProfile(_:)),
          keyEquivalent: ""
        )
        pItem.target = self
        pItem.representedObject = id
        let isMgrActive = [.connecting, .connected, .reasserting].contains(mgr.connection.status)
        pItem.state = (isMgrActive || id == selectedProfileID) ? .on : .off
        menu.addItem(pItem)
      }
    }

    menu.addItem(NSMenuItem.separator())
    let show = NSMenuItem(title: "Show Porta", action: #selector(handleMenuShow(_:)), keyEquivalent: "")
    show.target = self
    menu.addItem(show)

    let quit = NSMenuItem(title: "Quit Porta", action: #selector(handleMenuQuit(_:)), keyEquivalent: "q")
    quit.target = self
    menu.addItem(quit)
  }

  private func updateStatusBarItem() {
    DispatchQueue.main.async { [weak self] in
      guard let self, let item = self.statusItem else { return }
      let activeManager = self.managers.values.first(where: {
        [.connecting, .connected, .reasserting].contains($0.connection.status)
      })
      let connected = activeManager?.connection.status == .connected
      let running = activeManager != nil
      let statusText = connected ? "Connected" : (running ? "Connecting" : "Disconnected")
      let profileName = self.appLocked ? "" : (
        activeManager?.localizedDescription
          ?? self.managers[self.selectedProfileID]?.localizedDescription
          ?? ""
      )

      if let button = item.button, #available(macOS 11.0, *) {
        let symbol = connected ? "shield.fill" : (running ? "shield.lefthalf.filled" : "shield")
        button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Porta \(statusText)")
        button.image?.isTemplate = true
        button.toolTip = self.appLocked
          ? "Porta — Locked (\(statusText))"
          : (profileName.isEmpty ? "Porta — \(statusText)" : "Porta — \(statusText) (\(profileName))")
      }
    }
  }

  @objc private func handleMenuSelectProfile(_ sender: NSMenuItem) {
    if appLocked {
      handleMenuShow(sender)
      return
    }
    guard let id = sender.representedObject as? String, !id.isEmpty else { return }
    let alreadyActive = managers[id].map {
      [.connecting, .connected, .reasserting].contains($0.connection.status)
    } ?? false
    selectedProfileID = id
    if alreadyActive {
      emitSnapshot()
      return
    }
    let wasRunning = managers.values.contains {
      [.connecting, .connected, .reasserting].contains($0.connection.status)
    }
    if wasRunning {
      connect(id: id) { [weak self] _ in
        self?.emitSnapshot()
      }
    } else {
      emitSnapshot()
    }
  }

  @objc private func handleMenuToggle(_ sender: Any?) {
    if appLocked {
      handleMenuShow(sender)
      return
    }
    let activeManagers = managers.values.filter {
      [.connecting, .connected, .reasserting].contains($0.connection.status)
    }
    if !activeManagers.isEmpty {
      connectGeneration &+= 1
      for manager in activeManagers {
        manager.connection.stopVPNTunnel()
      }
      emitSnapshot()
      return
    }
    let targetID = selectedProfileID.isEmpty ? managers.keys.sorted().first : selectedProfileID
    guard let targetID, !targetID.isEmpty else {
      handleMenuShow(sender)
      return
    }
    connect(id: targetID) { [weak self] _ in
      self?.emitSnapshot()
    }
  }

  @objc private func handleMenuShow(_ sender: Any?) {
    mainWindow?.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  @objc private func handleMenuQuit(_ sender: Any?) {
    NSApp.terminate(nil)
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
    loadManagers { [weak self] in self?.emitSnapshot() }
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
      let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        ?? FileManager.default.temporaryDirectory
      let url = downloads.appendingPathComponent("porta-activity.log")
      do {
        try content.write(to: url, atomically: true, encoding: .utf8)
        result(url.path)
      } catch {
        result(FlutterError(code: "EXPORT_FAILED", message: error.localizedDescription, details: nil))
      }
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
      let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        ?? FileManager.default.temporaryDirectory
      let url = downloads.appendingPathComponent("porta-backup-\(stamp).porta-backup")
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
    case "setAppLocked":
      self.appLocked = (args["locked"] as? Bool) ?? false
      self.updateStatusBarItem()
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
          result(NSWorkspace.shared.open(url))
        }
      } else {
        result(false)
      }
    case "consumeInitialLink":
      let link = pendingInitialLink
      pendingInitialLink = nil
      result(link)
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func appLockFileURL() -> URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("Porta", isDirectory: true)
      .appendingPathComponent("app-lock.json")
  }

  private func uiPrefsFileURL() -> URL? {
    FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
      .appendingPathComponent("Porta", isDirectory: true)
      .appendingPathComponent("ui-prefs.json")
  }

  private func exportBackupProfilesJSON() -> String {
    var out: [[String: Any]] = []
    for id in managers.keys.sorted() {
      guard let m = managers[id],
            let proto = m.protocolConfiguration as? NETunnelProviderProtocol
      else { continue }
      let opts = proto.providerConfiguration ?? [:]
      let tok = PortaMacKeychain.read(reference: proto.passwordReference) ?? ""
      let manifestSecret = PortaMacKeychain.read(reference: opts["manifestSecretReference"] as? Data) ?? ""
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
        "localProxy": opts["localProxy"] as? String ?? "",
        "strictLeakGuard": opts["strictLeakGuard"] as? Bool ?? true,
        "onDemandMode": opts["onDemandMode"] as? String ?? "off",
      ])
    }
    guard let data = try? JSONSerialization.data(withJSONObject: out),
          let text = String(data: data, encoding: .utf8)
    else { return "[]" }
    return text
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
    let parsedLink = ParsedMacPortaProfileLink.parse(rawServer)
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
    let normalizedArgTransport = normalizeMacPortaTransport(rawTransport)
    let transport: String
    if let link = parsedLink, !link.transport.isEmpty, normalizedArgTransport == "auto" {
      transport = normalizeMacPortaTransport(link.transport)
    } else {
      transport = normalizedArgTransport
    }
    let prevEvasion = (prevOpts["evasion"] as? String) ?? ""
    let normalizedArgEvasion = normalizeMacPortaEvasion(rawEvasion)
    let evasion: String
    if rawEvasion.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "custom",
       prevEvasion.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{") {
      evasion = prevEvasion
    } else if let link = parsedLink, !link.evasion.isEmpty, normalizedArgEvasion == "auto" {
      evasion = link.evasion.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("{")
        ? link.evasion
        : normalizeMacPortaEvasion(link.evasion)
    } else {
      evasion = normalizedArgEvasion
    }
    let normalizedArgTlsEch = normalizeMacPortaTlsEch(rawTlsEch)
    let tlsEch: String
    if let link = parsedLink, !link.tlsEch.isEmpty, normalizedArgTlsEch == "auto" {
      tlsEch = normalizeMacPortaTlsEch(link.tlsEch)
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
        let staged = try PortaMacKeychain.saveStaged(token: token, profileID: id, accessGroup: keychainGroup)
        proto.passwordReference = staged.ref
        nextTokenAccount = staged.account
        stagedToRollback.append((staged.account, PortaMacKeychain.tokenService))
        if let prevTokenAccount {
          obsoleteAfterCommit.append((prevTokenAccount, PortaMacKeychain.tokenService))
        } else if previous?.passwordReference != nil {
          obsoleteAfterCommit.append((id, PortaMacKeychain.tokenService))
        }
      }
      if let link = parsedLink {
        if !link.manifestSecret.isEmpty {
          let staged = try PortaMacKeychain.saveStaged(
            token: link.manifestSecret,
            profileID: id,
            accessGroup: keychainGroup,
            service: PortaMacKeychain.manifestSecretService
          )
          manifestSecretRef = staged.ref
          nextSecretAccount = staged.account
          stagedToRollback.append((staged.account, PortaMacKeychain.manifestSecretService))
          if let prevSecretAccount {
            obsoleteAfterCommit.append((prevSecretAccount, PortaMacKeychain.manifestSecretService))
          } else if prevOpts["manifestSecretReference"] != nil {
            obsoleteAfterCommit.append((id, PortaMacKeychain.manifestSecretService))
          }
        } else if manifestSecretRef != nil {
          manifestSecretRef = nil
          nextSecretAccount = nil
          if let prevSecretAccount {
            obsoleteAfterCommit.append((prevSecretAccount, PortaMacKeychain.manifestSecretService))
          } else {
            obsoleteAfterCommit.append((id, PortaMacKeychain.manifestSecretService))
          }
        }
      }
    } catch {
      for item in stagedToRollback {
        PortaMacKeychain.delete(account: item.account, accessGroup: keychainGroup, service: item.service)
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
    let localProxySpec: String
    if let explicitProxy = args["localProxy"] as? String {
      localProxySpec = explicitProxy.trimmingCharacters(in: .whitespacesAndNewlines)
    } else {
      localProxySpec = ((prevOpts["localProxy"] as? String) ?? "")
        .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    if !localProxySpec.isEmpty,
       let proxyError = PortaMacLocalProxy.validateBindSpec(localProxySpec, allowLan: allowLan) {
      completion(NSError(domain: "dev.porta", code: 2, userInfo: [
        NSLocalizedDescriptionKey: proxyError
      ]))
      return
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
    case "always", "untrusted_wifi", "wifi_only", "off":
      onDemandMode = rawOnDemandMode
    default:
      onDemandMode = connectAtLogin ? "always" : "off"
    }
    if !excludeRoutes.isEmpty { options["excludeRoutes"] = excludeRoutes }
    if !excludeDomains.isEmpty { options["excludeDomains"] = excludeDomains }
    if !trustedWifiSsids.isEmpty { options["trustedWifiSsids"] = trustedWifiSsids }
    if !localProxySpec.isEmpty { options["localProxy"] = localProxySpec }
    options["strictLeakGuard"] = strictLeakGuard
    options["onDemandMode"] = onDemandMode

    proto.providerConfiguration = options
    proto.includeAllNetworks = strictLeakGuard && fullTunnel && !hasBypassRoutes
    if #available(macOS 11.0, *) {
      proto.enforceRoutes = !proto.includeAllNetworks
    }
    if #available(macOS 13.3, *) {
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
            PortaMacKeychain.delete(account: item.account, accessGroup: self?.keychainGroup, service: item.service)
          }
          completion(error)
          return
        }
        for item in obsoleteAfterCommit {
          PortaMacKeychain.delete(account: item.account, accessGroup: self?.keychainGroup, service: item.service)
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
      let s1 = PortaMacKeychain.delete(account: tokenAcc, accessGroup: group, service: PortaMacKeychain.tokenService)
      if tokenAcc != id {
        PortaMacKeychain.delete(account: id, accessGroup: group, service: PortaMacKeychain.tokenService)
      }
      let s2 = PortaMacKeychain.delete(account: secretAcc, accessGroup: group, service: PortaMacKeychain.manifestSecretService)
      if secretAcc != id {
        PortaMacKeychain.delete(account: id, accessGroup: group, service: PortaMacKeychain.manifestSecretService)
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
    if connected && eventSink != nil {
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
      if #available(macOS 11.0, *) {
        proto.enforceRoutes = !expectedIncludeAll
      }
      if #available(macOS 13.3, *) {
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

  private func syncLocalProxy() {
    let activeManager = managers.values.first {
      [.connecting, .connected, .reasserting].contains($0.connection.status)
    }
    let connected = activeManager?.connection.status == .connected
    let tunnelProto = activeManager?.protocolConfiguration as? NETunnelProviderProtocol
    let allowLan = tunnelProto?.excludeLocalNetworks ?? false
    let desiredSpec = (tunnelProto?.providerConfiguration?["localProxy"] as? String)?
      .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    if desiredSpec.isEmpty {
      if localProxy != nil {
        localProxy?.stop()
        localProxy = nil
        localProxyBindSpec = ""
      }
      return
    }
    if let proxyError = PortaMacLocalProxy.validateBindSpec(desiredSpec, allowLan: allowLan) {
      if localProxy != nil {
        localProxy?.stop()
        localProxy = nil
        localProxyBindSpec = ""
      }
      appendLog("Refusing to start local proxy on \(desiredSpec): \(proxyError)")
      return
    }
    if localProxyBindSpec != desiredSpec || localProxy == nil {
      localProxy?.stop()
      localProxy = nil
      localProxyBindSpec = ""
      if let started = PortaMacLocalProxy.start(bindSpec: desiredSpec) {
        localProxy = started
        localProxyBindSpec = desiredSpec
        appendLog("Local HTTP/SOCKS5 proxy listening on \(desiredSpec) (active while connected)")
      } else {
        appendLog("Could not start local proxy on \(desiredSpec)")
      }
    }
    localProxy?.setTunnelActive(connected)
  }

  private func sendSnapshotNow() {
    updateStatusBarItem()
    syncLocalProxy()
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
        "excludeRoutes": opts["excludeRoutes"] as? [String] ?? [],
        "excludeDomains": opts["excludeDomains"] as? [String] ?? [],
        "trustedWifiSsids": opts["trustedWifiSsids"] as? [String] ?? [],
        "localProxy": opts["localProxy"] as? String ?? "",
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
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.95"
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
      "platform": "macos",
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

/// Optional native macOS HTTP `CONNECT` + RFC 1928 SOCKS5 proxy running in the
/// host app process so outbound sockets traverse the active Porta VPN tunnel.
private final class PortaMacLocalProxy {
  private let queue = DispatchQueue(label: "dev.porta.macos.local-proxy")
  private let listener: NWListener
  private let lock = NSLock()
  private var tunnelActive = false
  private var activeConnections: [ObjectIdentifier: (NWConnection, NWConnection?)] = [:]
  private let maxConns = 256

  private init(listener: NWListener) {
    self.listener = listener
  }

  static func start(bindSpec: String) -> PortaMacLocalProxy? {
    guard let parsed = parseBindSpec(bindSpec) else { return nil }
    let params = Network.NWParameters.tcp
    params.allowLocalEndpointReuse = true
    if let host = parsed.host {
      params.requiredLocalEndpoint = Network.NWEndpoint.hostPort(
        host: Network.NWEndpoint.Host(host),
        port: parsed.port
      )
    }
    guard let listener = try? Network.NWListener(using: params, on: parsed.port) else {
      return nil
    }
    let instance = PortaMacLocalProxy(listener: listener)
    listener.newConnectionHandler = { [weak instance] (conn: Network.NWConnection) in
      instance?.accept(conn)
    }
    listener.start(queue: instance.queue)
    return instance
  }

  static func isLoopbackHost(_ host: String?) -> Bool {
    guard let raw = host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
          !raw.isEmpty
    else { return false }
    if raw == "::1" || raw == "0:0:0:0:0:0:0:1" {
      return true
    }
    let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
    return parts.count == 4 && parts[0] == "127" && parts.allSatisfy { UInt8($0) != nil }
  }

  static func validateBindSpec(_ raw: String, allowLan: Bool) -> String? {
    guard let parsed = parseBindSpec(raw) else {
      return "Local proxy address must be host:port with port 1024-65535."
    }
    if !isLoopbackHost(parsed.host) && !allowLan {
      return "Binding local proxy to a non-loopback address requires enabling Allow Local Network (allow_lan)."
    }
    return nil
  }

  static func parseBindSpec(_ raw: String) -> (host: String?, port: Network.NWEndpoint.Port)? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return nil }
    if let bare = UInt16(trimmed), bare >= 1024, let port = Network.NWEndpoint.Port(rawValue: bare) {
      return ("127.0.0.1", port)
    }
    guard let colon = trimmed.lastIndex(of: ":") else { return nil }
    let portStr = String(trimmed[trimmed.index(after: colon)...])
    var host = String(trimmed[..<colon])
    if host.hasPrefix("[") && host.hasSuffix("]") {
      host = String(host.dropFirst().dropLast())
    }
    guard let portNum = UInt16(portStr), portNum >= 1024,
          let port = Network.NWEndpoint.Port(rawValue: portNum), !host.isEmpty
    else { return nil }
    if host == "0.0.0.0" || host == "::" {
      return (nil, port)
    }
    return (host, port)
  }

  func setTunnelActive(_ active: Bool) {
    var toCancel: [(NWConnection, NWConnection?)] = []
    lock.lock()
    let prev = tunnelActive
    tunnelActive = active
    if !active && prev {
      toCancel = Array(activeConnections.values)
      activeConnections.removeAll()
    }
    lock.unlock()
    for (c, u) in toCancel {
      c.cancel()
      u?.cancel()
    }
  }

  func stop() {
    var toCancel: [(NWConnection, NWConnection?)] = []
    lock.lock()
    tunnelActive = false
    toCancel = Array(activeConnections.values)
    activeConnections.removeAll()
    lock.unlock()
    for (c, u) in toCancel {
      c.cancel()
      u?.cancel()
    }
    listener.cancel()
  }

  private func accept(_ client: NWConnection) {
    let key = ObjectIdentifier(client)
    lock.lock()
    let count = activeConnections.count
    if count >= maxConns {
      lock.unlock()
      client.cancel()
      return
    }
    activeConnections[key] = (client, nil)
    lock.unlock()

    client.stateUpdateHandler = { [weak self] state in
      if case .failed = state {
        self?.dropPair(key)
      } else if case .cancelled = state {
        self?.dropPair(key)
      }
    }
    client.start(queue: queue)
    readHandshake(client: client, key: key, buffer: Data())
  }

  private func dropPair(_ key: ObjectIdentifier) {
    lock.lock()
    let pair = activeConnections.removeValue(forKey: key)
    lock.unlock()
    pair?.0.cancel()
    pair?.1?.cancel()
  }

  private func readHandshake(client: NWConnection, key: ObjectIdentifier, buffer: Data) {
    client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
      guard let self else { return }
      guard error == nil, let data, !data.isEmpty else {
        if isComplete { self.dropPair(key) }
        return
      }
      var acc = buffer
      acc.append(data)
      if acc.first == 0x05 {
        self.handleSocks5Greeting(client: client, key: key, data: acc)
      } else {
        self.handleHttpConnect(client: client, key: key, data: acc)
      }
    }
  }

  private func handleSocks5Greeting(client: NWConnection, key: ObjectIdentifier, data: Data) {
    guard data.count >= 2 else {
      readHandshake(client: client, key: key, buffer: data)
      return
    }
    let nmethods = Int(data[1])
    guard data.count >= 2 + nmethods else {
      readHandshake(client: client, key: key, buffer: data)
      return
    }
    let methods = data[2..<(2 + nmethods)]
    guard methods.contains(0x00) else {
      sendAndClose(client, key: key, payload: Data([0x05, 0xFF]))
      return
    }
    client.send(content: Data([0x05, 0x00]), completion: .contentProcessed { [weak self] err in
      guard let self, err == nil else {
        self?.dropPair(key)
        return
      }
      self.readSocks5Request(client: client, key: key, buffer: Data())
    })
  }

  private func readSocks5Request(client: NWConnection, key: ObjectIdentifier, buffer: Data) {
    client.receive(minimumIncompleteLength: 1, maximumLength: 512) { [weak self] data, _, isComplete, error in
      guard let self, error == nil, let data, !data.isEmpty else {
        if isComplete || error != nil { self?.dropPair(key) }
        return
      }
      var acc = buffer
      acc.append(data)
      if acc.count > 512 {
        self.dropPair(key)
        return
      }
      guard acc.count >= 4 else {
        self.readSocks5Request(client: client, key: key, buffer: acc)
        return
      }
      guard acc[0] == 0x05 else {
        self.dropPair(key)
        return
      }
      guard acc[1] == 0x01 else {
        self.sendAndClose(client, key: key, payload: Data([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        return
      }
      let host: String
      let portOffset: Int
      switch acc[3] {
      case 0x01:
        guard acc.count >= 10 else { self.readSocks5Request(client: client, key: key, buffer: acc); return }
        host = "\(acc[4]).\(acc[5]).\(acc[6]).\(acc[7])"
        portOffset = 8
      case 0x03:
        guard acc.count >= 5 else { self.readSocks5Request(client: client, key: key, buffer: acc); return }
        let len = Int(acc[4])
        if len == 0 {
          self.sendAndClose(client, key: key, payload: Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          return
        }
        guard acc.count >= 5 + len + 2 else { self.readSocks5Request(client: client, key: key, buffer: acc); return }
        guard let h = String(data: acc[5..<(5 + len)], encoding: .utf8) else {
          self.sendAndClose(client, key: key, payload: Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          return
        }
        host = h
        portOffset = 5 + len
      case 0x04:
        guard acc.count >= 22 else { self.readSocks5Request(client: client, key: key, buffer: acc); return }
        var addr = in6_addr()
        _ = withUnsafeMutableBytes(of: &addr) { dst in acc[4..<20].copyBytes(to: dst) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
          self.sendAndClose(client, key: key, payload: Data([0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          return
        }
        host = String(cString: buf)
        portOffset = 20
      default:
        self.sendAndClose(client, key: key, payload: Data([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        return
      }
      let port = (UInt16(acc[portOffset]) << 8) | UInt16(acc[portOffset + 1])
      self.dialValidated(client: client, key: key, host: host, port: port, isSocks5: true, earlyData: Data())
    }
  }

  private func handleHttpConnect(client: NWConnection, key: ObjectIdentifier, data: Data) {
    let sep = Data("\r\n\r\n".utf8)
    guard let range = data.range(of: sep) else {
      if data.count > 8192 {
        sendAndClose(client, key: key, payload: Data("HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n".utf8))
        return
      }
      readHandshake(client: client, key: key, buffer: data)
      return
    }
    let headerData = data[..<range.upperBound]
    let earlyData = data[range.upperBound...]
    guard let text = String(data: headerData, encoding: .utf8),
          let firstLine = text.components(separatedBy: "\r\n").first
    else {
      sendAndClose(client, key: key, payload: Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8))
      return
    }
    let parts = firstLine.split(separator: " ")
    guard parts.count >= 3 else {
      sendAndClose(client, key: key, payload: Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8))
      return
    }
    guard parts[0] == "CONNECT" else {
      sendAndClose(client, key: key, payload: Data("HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n".utf8))
      return
    }
    let authority = String(parts[1])
    guard let colon = authority.lastIndex(of: ":"),
          let port = UInt16(authority[authority.index(after: colon)...]), port > 0
    else {
      sendAndClose(client, key: key, payload: Data("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n".utf8))
      return
    }
    var host = String(authority[..<colon])
    if host.hasPrefix("[") && host.hasSuffix("]") {
      host = String(host.dropFirst().dropLast())
    }
    dialValidated(client: client, key: key, host: host, port: port, isSocks5: false, earlyData: Data(earlyData))
  }

  private func dialValidated(
    client: NWConnection,
    key: ObjectIdentifier,
    host: String,
    port: UInt16,
    isSocks5: Bool,
    earlyData: Data
  ) {
    lock.lock()
    let active = tunnelActive
    lock.unlock()
    guard active else {
      let reply = isSocks5
        ? Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        : Data("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n".utf8)
      sendAndClose(client, key: key, payload: reply)
      return
    }
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      guard let self else { return }
      let resolved = Self.resolveAllNumeric(host: host)
      guard !resolved.isEmpty else {
        let reply = isSocks5
          ? Data([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
          : Data("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".utf8)
        self.queue.async { self.sendAndClose(client, key: key, payload: reply) }
        return
      }
      let localIPs = Self.hostInterfaceIPs()
      for (family, ip) in resolved {
        let canonical = Self.canonicalIPString(family: family, ip: ip)
        if Self.isForbiddenTarget(family: family, ip: ip) || localIPs.contains(canonical) {
          let reply = isSocks5
            ? Data([0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            : Data("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".utf8)
          self.queue.async { self.sendAndClose(client, key: key, payload: reply) }
          return
        }
      }
      guard let targetIP = resolved.first?.1, let nwPort = Network.NWEndpoint.Port(rawValue: port) else {
        self.queue.async { self.dropPair(key) }
        return
      }
      self.queue.async {
        self.lock.lock()
        let stillActive = self.tunnelActive
        self.lock.unlock()
        guard stillActive else {
          self.dropPair(key)
          return
        }
        let upstream = Network.NWConnection(
          host: Network.NWEndpoint.Host(targetIP),
          port: nwPort,
          using: .tcp
        )
        self.lock.lock()
        guard self.activeConnections[key] != nil else {
          self.lock.unlock()
          upstream.cancel()
          return
        }
        self.activeConnections[key] = (client, upstream)
        self.lock.unlock()
        var replied = false
        upstream.stateUpdateHandler = { [weak self] state in
          guard let self else { return }
          switch state {
          case .ready:
            guard !replied else { return }
            replied = true
            let ok = isSocks5
              ? Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
              : Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
            client.send(content: ok, completion: .contentProcessed { err in
              guard err == nil else { self.dropPair(key); return }
              if !earlyData.isEmpty {
                upstream.send(content: earlyData, completion: .contentProcessed { _ in })
              }
              self.pump(from: client, to: upstream, key: key)
              self.pump(from: upstream, to: client, key: key)
            })
          case .failed, .cancelled:
            if !replied {
              replied = true
              let fail = isSocks5
                ? Data([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                : Data("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".utf8)
              self.sendAndClose(client, key: key, payload: fail)
            } else {
              self.dropPair(key)
            }
          default:
            break
          }
        }
        upstream.start(queue: self.queue)
      }
    }
  }

  private func pump(from src: NWConnection, to dst: NWConnection, key: ObjectIdentifier) {
    src.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
      guard let self else { return }
      if let data, !data.isEmpty {
        dst.send(content: data, completion: .contentProcessed { sendErr in
          if sendErr != nil {
            self.dropPair(key)
          } else if isComplete {
            self.dropPair(key)
          } else {
            self.pump(from: src, to: dst, key: key)
          }
        })
      } else if isComplete || error != nil {
        self.dropPair(key)
      }
    }
  }

  private func sendAndClose(_ client: NWConnection, key: ObjectIdentifier, payload: Data) {
    client.send(content: payload, completion: .contentProcessed { [weak self] _ in
      self?.dropPair(key)
    })
  }

  private static func resolveAllNumeric(host: String) -> [(Int32, String)] {
    var hints = addrinfo(
      ai_flags: AI_ADDRCONFIG,
      ai_family: AF_UNSPEC,
      ai_socktype: SOCK_STREAM,
      ai_protocol: 0,
      ai_addrlen: 0,
      ai_canonname: nil,
      ai_addr: nil,
      ai_next: nil
    )
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return [] }
    defer { freeaddrinfo(first) }
    var out: [(Int32, String)] = []
    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let entry = cur {
      var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      if getnameinfo(entry.pointee.ai_addr, entry.pointee.ai_addrlen, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 {
        out.append((entry.pointee.ai_family, String(cString: name)))
      }
      cur = entry.pointee.ai_next
    }
    return out
  }

  private static func hostInterfaceIPs() -> Set<String> {
    var addrs: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&addrs) == 0, let first = addrs else { return [] }
    defer { freeifaddrs(first) }
    var out: Set<String> = []
    var cur: UnsafeMutablePointer<ifaddrs>? = first
    while let entry = cur {
      if let sa = entry.pointee.ifa_addr {
        let fam = Int32(sa.pointee.sa_family)
        if fam == AF_INET || fam == AF_INET6 {
          var name = [CChar](repeating: 0, count: Int(NI_MAXHOST))
          let len = socklen_t(fam == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
          if getnameinfo(sa, len, &name, socklen_t(name.count), nil, 0, NI_NUMERICHOST) == 0 {
            let ip = String(cString: name).split(separator: "%").first.map(String.init) ?? ""
            if !ip.isEmpty { out.insert(canonicalIPString(family: fam, ip: ip)) }
          }
        }
      }
      cur = entry.pointee.ifa_next
    }
    return out
  }

  /// Canonicalizes IPv4-mapped IPv6 literals (`::ffff:a.b.c.d`) to their plain
  /// IPv4 form so host-interface SSRF checks cannot be bypassed via IPv6 aliases.
  private static func canonicalIPString(family: Int32, ip: String) -> String {
    guard family == AF_INET6 else { return ip }
    var addr = in6_addr()
    guard inet_pton(AF_INET6, ip, &addr) == 1 else { return ip }
    let bytes = withUnsafeBytes(of: &addr) { Array($0) }
    guard bytes.count == 16,
          bytes[0..<10].allSatisfy({ $0 == 0 }),
          bytes[10] == 0xff, bytes[11] == 0xff
    else { return ip }
    return "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
  }

  private static func isForbiddenTarget(family: Int32, ip: String) -> Bool {
    if family == AF_INET {
      var addr = in_addr()
      guard inet_pton(AF_INET, ip, &addr) == 1 else { return true }
      let h = UInt32(bigEndian: addr.s_addr)
      let b0 = (h >> 24) & 0xff
      let b1 = (h >> 16) & 0xff
      return b0 == 0 || b0 == 127 || b0 >= 224 || (b0 == 169 && b1 == 254)
    }
    if family == AF_INET6 {
      var addr = in6_addr()
      guard inet_pton(AF_INET6, ip, &addr) == 1 else { return true }
      let bytes = withUnsafeBytes(of: &addr) { Array($0) }
      guard bytes.count == 16 else { return true }
      let isZero = bytes.allSatisfy { $0 == 0 }
      let isLoopback = bytes[0..<15].allSatisfy { $0 == 0 } && bytes[15] == 1
      let isMulticast = bytes[0] == 0xff
      let isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
      let isV4Mapped = bytes[0..<10].allSatisfy { $0 == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
      if isV4Mapped {
        let b0 = bytes[12]
        let b1 = bytes[13]
        if b0 == 0 || b0 == 127 || b0 >= 224 || (b0 == 169 && b1 == 254) { return true }
      }
      return isZero || isLoopback || isMulticast || isLinkLocal
    }
    return true
  }
}
