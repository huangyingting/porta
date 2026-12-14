import ActivityKit
import AppIntents
import Foundation
import NetworkExtension
import SwiftUI
import WidgetKit

/// Shared App Group snapshot written by `PortaWidgetSnapshotStore` in
/// `app/ios/Runner/AppDelegate.swift`.
public struct PortaWidgetSnapshot: Codable, Sendable {
  public var connected: Bool
  public var running: Bool
  public var status: String
  public var profileName: String
  public var server: String
  public var transport: String
  public var updatedAt: TimeInterval

  public static let storageKey = "dev.porta.widget.snapshot.v1"

  public static let placeholder = PortaWidgetSnapshot(
    connected: false,
    running: false,
    status: "Disconnected",
    profileName: "Porta",
    server: "",
    transport: "",
    updatedAt: 0
  )

  public static func load(appGroup: String = "group.dev.porta.portaApp") -> PortaWidgetSnapshot {
    guard let defaults = UserDefaults(suiteName: appGroup),
          let data = defaults.data(forKey: storageKey),
          let decoded = try? JSONDecoder().decode(PortaWidgetSnapshot.self, from: data)
    else {
      return .placeholder
    }
    return decoded
  }
}

/// Interactive cross-process AppIntent used by both the WidgetKit button and
/// the iOS 18 Control Center `ControlWidget`, driving `NETunnelProviderManager`
/// directly from the extension process.
@available(iOS 17.0, *)
public struct PortaWidgetToggleIntent: AppIntent {
  public static var title: LocalizedStringResource = "Toggle Porta VPN"
  public static var openAppWhenRun: Bool = false

  public init() {}

  public func perform() async throws -> some IntentResult {
    let manager: NETunnelProviderManager? = try await withCheckedThrowingContinuation { cont in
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
    if let manager {
      let st = manager.connection.status
      if st == .connected || st == .connecting || st == .reasserting {
        manager.connection.stopVPNTunnel()
      } else {
        try manager.connection.startVPNTunnel()
      }
    }
    WidgetCenter.shared.reloadAllTimelines()
    return .result()
  }
}

public struct PortaTimelineEntry: TimelineEntry {
  public let date: Date
  public let snapshot: PortaWidgetSnapshot
}

public struct PortaTimelineProvider: TimelineProvider {
  public init() {}

  public func placeholder(in context: Context) -> PortaTimelineEntry {
    PortaTimelineEntry(date: Date(), snapshot: .placeholder)
  }

  public func getSnapshot(in context: Context, completion: @escaping (PortaTimelineEntry) -> Void) {
    completion(PortaTimelineEntry(date: Date(), snapshot: PortaWidgetSnapshot.load()))
  }

  public func getTimeline(in context: Context, completion: @escaping (Timeline<PortaTimelineEntry>) -> Void) {
    let entry = PortaTimelineEntry(date: Date(), snapshot: PortaWidgetSnapshot.load())
    let refresh = Calendar.current.date(byAdding: .minute, value: 15, to: Date()) ?? Date().addingTimeInterval(900)
    completion(Timeline(entries: [entry], policy: .after(refresh)))
  }
}

@available(iOS 17.0, *)
public struct PortaHomeWidgetView: View {
  @Environment(\.widgetFamily) private var family
  let entry: PortaTimelineEntry

  public var body: some View {
    Group {
      switch family {
      case .accessoryCircular:
        ZStack {
          AccessoryWidgetBackground()
          Image(systemName: entry.snapshot.connected ? "lock.shield.fill" : "lock.shield")
            .font(.title3)
        }
      case .accessoryRectangular:
        VStack(alignment: .leading, spacing: 2) {
          Label(entry.snapshot.profileName, systemImage: entry.snapshot.connected ? "lock.shield.fill" : "lock.shield")
            .font(.headline)
            .lineLimit(1)
          Text(entry.snapshot.status)
            .font(.caption)
            .foregroundStyle(.secondary)
            .lineLimit(1)
        }
      default:
        VStack(alignment: .leading, spacing: 8) {
          HStack(spacing: 6) {
            Circle()
              .fill(entry.snapshot.connected ? Color.green : Color.secondary)
              .frame(width: 8, height: 8)
            Text(entry.snapshot.profileName)
              .font(.headline)
              .lineLimit(1)
            Spacer()
          }
          Text(entry.snapshot.status)
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .lineLimit(1)
          if !entry.snapshot.server.isEmpty {
            Text(entry.snapshot.server.replacingOccurrences(of: "https://", with: ""))
              .font(.caption2)
              .foregroundStyle(.tertiary)
              .lineLimit(1)
          }
          Spacer(minLength: 0)
          Button(intent: PortaWidgetToggleIntent()) {
            Text(entry.snapshot.connected ? "Disconnect" : "Connect")
              .font(.caption.weight(.semibold))
              .frame(maxWidth: .infinity)
              .padding(.vertical, 6)
          }
          .buttonStyle(.borderedProminent)
          .tint(entry.snapshot.connected ? .red : .blue)
        }
        .padding(4)
      }
    }
    .containerBackground(for: .widget) {
      if family == .accessoryCircular || family == .accessoryRectangular {
        Color.clear
      } else {
        Color.clear.background(.fill.tertiary)
      }
    }
  }
}

/// Home Screen and Lock Screen WidgetKit extension.
@available(iOS 17.0, *)
public struct PortaHomeWidget: Widget {
  public let kind = "dev.porta.home-widget"

  public init() {}

  public var body: some WidgetConfiguration {
    StaticConfiguration(kind: kind, provider: PortaTimelineProvider()) { entry in
      PortaHomeWidgetView(entry: entry)
    }
    .configurationDisplayName("Porta VPN")
    .description("View connection status and toggle Porta VPN with one tap.")
    .supportedFamilies([.systemSmall, .systemMedium, .accessoryCircular, .accessoryRectangular])
  }
}

/// Native iOS 18 Control Center toggle button.
@available(iOS 18.0, *)
public struct PortaControlToggleWidget: ControlWidget {
  public let kind = "dev.porta.control-toggle"

  public init() {}

  public var body: some ControlWidgetConfiguration {
    StaticControlConfiguration(kind: kind) {
      let snap = PortaWidgetSnapshot.load()
      ControlWidgetButton(action: PortaWidgetToggleIntent()) {
        Label(
          snap.connected ? "Porta On" : "Porta Off",
          systemImage: snap.connected ? "lock.shield.fill" : "lock.shield"
        )
      }
    }
    .displayName("Porta VPN")
    .description("Toggle Porta VPN directly from Control Center.")
  }
}

/// ActivityKit attributes for Lock Screen & Dynamic Island Live Activities.
@available(iOS 16.2, *)
public struct PortaTunnelActivityAttributes: ActivityAttributes {
  public struct ContentState: Codable, Hashable {
    public var status: String
    public var connected: Bool
    public var server: String
    public var transport: String
    public var uploadedFormatted: String
    public var downloadedFormatted: String
  }

  public var profileName: String
}

@available(iOS 16.2, *)
public struct PortaTunnelLiveActivity: Widget {
  public init() {}

  public var body: some WidgetConfiguration {
    ActivityConfiguration(for: PortaTunnelActivityAttributes.self) { context in
      HStack(spacing: 12) {
        Image(systemName: context.state.connected ? "lock.shield.fill" : "lock.shield")
          .foregroundStyle(context.state.connected ? .green : .orange)
          .font(.title2)
        VStack(alignment: .leading, spacing: 2) {
          Text(context.attributes.profileName)
            .font(.headline)
          Text("\(context.state.status) · \(context.state.transport)")
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        Spacer()
        VStack(alignment: .trailing, spacing: 2) {
          Text("↓ \(context.state.downloadedFormatted)")
            .font(.caption2.monospacedDigit())
          Text("↑ \(context.state.uploadedFormatted)")
            .font(.caption2.monospacedDigit())
        }
      }
      .padding(14)
    } dynamicIsland: { context in
      DynamicIsland {
        DynamicIslandExpandedRegion(.leading) {
          Label(context.attributes.profileName, systemImage: "lock.shield.fill")
            .font(.caption.weight(.semibold))
        }
        DynamicIslandExpandedRegion(.trailing) {
          Text(context.state.transport.uppercased())
            .font(.caption2.weight(.bold))
            .foregroundStyle(.secondary)
        }
        DynamicIslandExpandedRegion(.bottom) {
          HStack {
            Text(context.state.server.replacingOccurrences(of: "https://", with: ""))
              .font(.caption2)
              .lineLimit(1)
            Spacer()
            Text("↓ \(context.state.downloadedFormatted)  ↑ \(context.state.uploadedFormatted)")
              .font(.caption2.monospacedDigit())
          }
        }
      } compactLeading: {
        Image(systemName: context.state.connected ? "lock.shield.fill" : "lock.shield")
          .foregroundStyle(context.state.connected ? .green : .orange)
      } compactTrailing: {
        Text(context.state.connected ? "VPN" : "…")
          .font(.caption2.weight(.semibold))
      } minimal: {
        Image(systemName: "lock.shield.fill")
          .foregroundStyle(context.state.connected ? .green : .orange)
      }
    }
  }
}

@available(iOS 17.0, *)
@main
public struct PortaWidgetBundle: WidgetBundle {
  public init() {}

  public var body: some Widget {
    PortaHomeWidget()
    if #available(iOS 18.0, *) {
      PortaControlToggleWidget()
    }
    PortaTunnelLiveActivity()
  }
}
