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
  private static let service = "dev.porta.token"

  static func save(token: String, profileID: String, accessGroup: String?) throws -> Data {
    delete(profileID: profileID, accessGroup: accessGroup)
    var attributes = query(profileID: profileID, accessGroup: accessGroup)
    attributes[kSecValueData as String] = Data(token.utf8)
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    attributes[kSecReturnPersistentRef as String] = true
    var ref: CFTypeRef?
    let status = SecItemAdd(attributes as CFDictionary, &ref)
    guard status == errSecSuccess, let data = ref as? Data else {
      throw NSError(domain: "dev.porta.keychain", code: Int(status), userInfo: [
        NSLocalizedDescriptionKey: "Could not store access token in Keychain (\(status))."
      ])
    }
    return data
  }

  static func delete(profileID: String, accessGroup: String?) {
    SecItemDelete(query(profileID: profileID, accessGroup: accessGroup) as CFDictionary)
  }

  private static func query(profileID: String, accessGroup: String?) -> [String: Any] {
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

private final class PortaAppleBridge: NSObject, FlutterStreamHandler {
  private let platform: String
  private var eventSink: FlutterEventSink?
  private var managers: [String: NETunnelProviderManager] = [:]
  private var selectedProfileID: String = ""
  private var activity: [String] = []
  private var observer: NSObjectProtocol?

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
    let name = ((args["name"] as? String) ?? "Porta").trimmingCharacters(in: .whitespacesAndNewlines)
    let rawServer = ((args["serverUrl"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let backups = args["backupServers"] as? [String] ?? []
    let transport = ((args["transport"] as? String) ?? "auto").trimmingCharacters(in: .whitespacesAndNewlines)
    let token = ((args["token"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    let allowLan = args["allowLan"] as? Bool ?? false
    let bypassChina = args["bypassChina"] as? Bool ?? false
    let connectAtLogin = args["connectAtLogin"] as? Bool ?? false
    let relay = ((args["relay"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

    let manager = managers[id] ?? NETunnelProviderManager()
    let previous = manager.protocolConfiguration as? NETunnelProviderProtocol
    let proto = NETunnelProviderProtocol()
    proto.providerBundleIdentifier = tunnelBundleID
    proto.serverAddress = rawServer.isEmpty ? "porta" : rawServer

    do {
      if token.isEmpty, let prevRef = previous?.passwordReference {
        proto.passwordReference = prevRef
      } else if !token.isEmpty {
        proto.passwordReference = try PortaKeychain.save(token: token, profileID: id, accessGroup: keychainGroup)
      }
    } catch {
      completion(error)
      return
    }

    let fullTunnel = previous?.providerConfiguration?["fullTunnel"] as? Bool ?? true
    let excludeRoutes = previous?.providerConfiguration?["excludeRoutes"] as? [String] ?? []
    let hasBypassRoutes = bypassChina || !excludeRoutes.isEmpty
    var options: [String: Any] = [
      "profileID": id,
      "serverOrigin": rawServer,
      "backupServers": backups,
      "transport": transport.isEmpty ? "auto" : transport,
      "identityTag": "dev.porta.device-key",
      "connectAutomatically": connectAtLogin,
      "fullTunnel": fullTunnel,
      "bypassChina": bypassChina,
    ]
    if let group = keychainGroup { options["accessGroup"] = group }
    if !relay.isEmpty { options["relayAddress"] = relay }
    if !excludeRoutes.isEmpty { options["excludeRoutes"] = excludeRoutes }

    proto.providerConfiguration = options
    proto.includeAllNetworks = fullTunnel && !hasBypassRoutes
    proto.excludeLocalNetworks = allowLan

    manager.protocolConfiguration = proto
    manager.localizedDescription = name.isEmpty ? "Porta" : name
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
    manager.removeFromPreferences { [weak self] error in
      DispatchQueue.main.async {
        if error == nil {
          PortaKeychain.delete(profileID: id, accessGroup: self?.keychainGroup)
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
    let formatter = DateFormatter()
    formatter.dateFormat = "HH:mm:ss"
    activity.append("\(formatter.string(from: Date())) \(message)")
    if activity.count > 200 { activity.removeFirst(activity.count - 200) }
  }

  private func reloadAndEmit() {
    loadManagers { [weak self] in self?.emitSnapshot() }
  }

  private func emitSnapshot() {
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
        "selected": id == selectedProfileID,
        "active": isActive,
        "status": statusString(st),
      ])
    }

    let connected = activeStatus == .connected
    let running = [.connecting, .connected, .reasserting].contains(activeStatus)
    let disconnecting = activeStatus == .disconnecting
    let tone = connected ? "connected" : (running || disconnecting ? "working" : "offline")
    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.1.48"

    return [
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
      "address": "",
      "transport": "",
      "mtu": 0,
      "connectedAt": "",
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
