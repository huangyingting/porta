import PortaKit
import SwiftUI

/// The app's and the tunnel's recent events. Tokens are never logged.
struct LogView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @State private var copied = false
    @State private var filterText = ""

    private var filteredEntries: [LogEntry] {
        let entries = store.combinedLog.reversed()
        let query = filterText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return Array(entries) }
        return entries.filter { $0.message.localizedCaseInsensitiveContains(query) }
    }

    var body: some View {
        NavigationStack {
            List {
                if let deviceID = store.deviceID {
                    Section {
                        LabeledContent("Device ID", value: deviceID)
                            .textSelection(.enabled)
                        LabeledContent("Version", value: Self.version)
                    }
                }
                Section {
                    if filteredEntries.isEmpty {
                        Text(filterText.isEmpty ? LocalizedStringKey("No connection events yet.") : "No matching events.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(filteredEntries) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(entry.time.formatted(date: .numeric, time: .standard))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                            Text(entry.message)
                                .font(.callout)
                                .foregroundStyle(color(for: entry.message))
                                .textSelection(.enabled)
                        }
                    }
                } footer: {
                    Text("The log stays on this device. It contains addresses and the device name, so share it only with your administrator.")
                }
            }
            .searchable(text: $filterText, prompt: Text("Filter events"))
            .navigationTitle("Connection log")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Close") { dismiss() }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button(copied ? LocalizedStringKey("Copied") : "Copy log") {
                        Pasteboard.string = text
                        copied = true
                    }
                }
                ToolbarItem(placement: .destructiveAction) {
                    Button("Clear", role: .destructive) { store.clearLog() }
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 520, minHeight: 480)
        #endif
    }

    private func color(for message: String) -> Color {
        let lower = message.lowercased()
        if lower.contains("failed") || lower.contains("error") || lower.contains("denied")
            || lower.contains("rejected") || lower.contains("could not")
        {
            return .red
        }
        if lower.contains("reconnect") || lower.contains("lost") || lower.contains("timeout")
            || lower.contains("waiting")
        {
            return .orange
        }
        if lower.contains(": connected") {
            return .accentColor
        }
        return .primary
    }

    private var text: String {
        var lines = ["Porta \(Self.version)"]
        if let deviceID = store.deviceID { lines.append("Device \(deviceID)") }
        for entry in store.combinedLog {
            lines.append("\(entry.time.formatted(.iso8601)) \(entry.message)")
        }
        return lines.joined(separator: "\n")
    }

    static var version: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return "\(short) (\(build))"
    }
}
