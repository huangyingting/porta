import Charts
import NetworkExtension
import PortaKit
import SwiftUI

/// The main screen: the connection, live traffic and the profiles, as in
/// the other Porta clients.
struct ContentView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var editing: ProfileDraft?
    @State private var deleting: VPNProfile?
    @State private var showingLog = false
    @State private var scanning = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    StatusView()
                }
                Section {
                    TrafficView()
                }
                Section {
                    if store.profiles.isEmpty {
                        emptyState
                    } else {
                        ForEach(store.profiles) { profile in
                            ProfileRow(profile: profile, onEdit: { edit(profile) })
                                .swipeActions(edge: .trailing) {
                                    Button(role: .destructive) { deleting = profile } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                    .disabled(ProfileStore.isActive(store.status(of: profile)))
                                }
                                .swipeActions(edge: .leading) {
                                    Button { edit(profile) } label: {
                                        Label("Edit", systemImage: "pencil")
                                    }
                                    .tint(.accentColor)
                                }
                                .contextMenu {
                                    Button { edit(profile) } label: { Label("Edit", systemImage: "pencil") }
                                    Button(role: .destructive) { deleting = profile } label: {
                                        Label("Delete", systemImage: "trash")
                                    }
                                }
                        }
                    }
                } header: {
                    Text("VPN profiles")
                } footer: {
                    if !store.profiles.isEmpty {
                        #if os(iOS)
                        Text("Swipe a profile to edit or delete it.")
                        #else
                        Text("Control-click a profile to edit or delete it.")
                        #endif
                    }
                }
            }
            .navigationTitle("Porta")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    addMenu
                }
                ToolbarItem(placement: .secondaryAction) {
                    Button { showingLog = true } label: { Label("Log", systemImage: "list.bullet.rectangle") }
                }
            }
            .sheet(item: $editing) { draft in
                ProfileEditor(draft: draft)
                    .environmentObject(store)
            }
            .sheet(isPresented: $showingLog) {
                LogView()
                    .environmentObject(store)
            }
            #if os(iOS)
            .fullScreenCover(isPresented: $scanning) {
                QRScannerSheet { link in
                    scanning = false
                    store.openSetupLink(link)
                }
            }
            #endif
            .confirmationDialog(
                "Delete profile?",
                isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
                titleVisibility: .visible,
                presenting: deleting
            ) { profile in
                Button("Delete", role: .destructive) {
                    Task { await store.delete(profile) }
                }
            } message: { profile in
                Text("Delete “\(profile.name)” from this device? This does not delete the server account or release its device slot.")
            }
            .alert("Porta", isPresented: Binding(get: { store.alert != nil }, set: { if !$0 { store.alert = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(store.alert ?? "")
            }
            .onChange(of: store.pendingDraft) { draft in
                guard let draft else { return }
                store.pendingDraft = nil
                editing = draft
            }
        }
    }

    private var addMenu: some View {
        Menu {
            #if os(iOS)
            Button { scanning = true } label: { Label("Scan QR code", systemImage: "qrcode.viewfinder") }
            #endif
            Button { pasteSetup() } label: { Label("Paste setup", systemImage: "doc.on.clipboard") }
            Button { editing = ProfileDraft() } label: { Label("Enter manually", systemImage: "square.and.pencil") }
        } label: {
            Label("Add profile", systemImage: "plus")
        }
    }

    private var emptyState: some View {
        VStack(spacing: 8) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.largeTitle)
                .foregroundStyle(.tint)
            Text("No VPN profiles")
                .font(.headline)
            Text("Add the profile from your Porta downloads page to start a secure connection.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            addMenu
                .menuStyle(.borderlessButton)
                .fixedSize()
                .padding(.top, 4)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 16)
    }

    private func edit(_ profile: VPNProfile) {
        if ProfileStore.isActive(store.status(of: profile)) {
            store.alert = String(localized: "Disconnect this profile before editing it.")
        } else {
            editing = ProfileDraft(profile: profile)
        }
    }

    private func pasteSetup() {
        guard let text = Pasteboard.string, !text.isEmpty else {
            store.alert = String(localized: "Copy setup on your Porta downloads page first, then choose Paste setup.")
            return
        }
        store.openSetupLink(text)
    }
}

/// The connection: its state and, when connected, how and with what limits.
struct StatusView: View {
    @EnvironmentObject private var store: ProfileStore
    @State private var copiedAddress = false
    @State private var pulse = false

    var body: some View {
        let active = store.profiles.first { $0.id == store.activeProfileID }
        let target = active ?? store.profiles.first
        let status = active.map { store.status(of: $0) } ?? .disconnected
        let info = status == .connected ? store.report?.info : nil
        let isRunning = ProfileStore.isActive(status)

        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 14) {
                statusBadge(for: status)
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(Messages.state(status))
                            .font(.title3.weight(.semibold))
                            .foregroundStyle(.primary)
                        if let info {
                            StatusPill(text: Messages.transportBadge(info), tint: .accentColor)
                        }
                    }
                    if let info {
                        Text(Messages.transport(info))
                        Text(Messages.routing(info))
                        if let account = Messages.account(info.account) {
                            Text(account)
                                .foregroundStyle(Messages.accountNeedsAttention(info.account) ? Color.orange : Color.secondary)
                                .fontWeight(Messages.accountNeedsAttention(info.account) ? .semibold : .regular)
                        }
                        if let connectedAt = store.report?.connectedAt {
                            HStack(spacing: 6) {
                                Text("Connected since \(connectedAt.formatted(date: .omitted, time: .shortened))")
                                Text("·")
                                Button {
                                    Pasteboard.string = info.address
                                    copiedAddress = true
                                    Task {
                                        try? await Task.sleep(nanoseconds: 1_500_000_000)
                                        copiedAddress = false
                                    }
                                } label: {
                                    Label(
                                        copiedAddress ? String(localized: "Copied") : info.address,
                                        systemImage: copiedAddress ? "checkmark" : "doc.on.doc"
                                    )
                                    .font(.caption.monospacedDigit())
                                }
                                .buttonStyle(.borderless)
                                .foregroundStyle(copiedAddress ? Color.accentColor : Color.secondary)
                            }
                        }
                    } else if status == .connecting || status == .reasserting {
                        Text(status == .connecting ? LocalizedStringKey("Establishing a secure tunnel…") : "Restoring the secure tunnel…")
                    } else if let failure = store.profiles.compactMap({ store.failures[$0.id] }).first {
                        Text(failure)
                            .foregroundStyle(.red)
                    } else {
                        Text(store.profiles.isEmpty ? LocalizedStringKey("Add a profile to connect.") : "Choose a VPN profile to connect.")
                    }
                }
                .font(.subheadline)
                .foregroundStyle(.secondary)
            }

            if info != nil || (target.map { !$0.manifestUrls.isEmpty || $0.bypassChina } ?? false) {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        if let info {
                            StatusPill(text: "MTU \(info.mtu)", tint: .accentColor)
                        }
                        if let target, !target.manifestUrls.isEmpty {
                            StatusPill(text: String(localized: "Fleet Auto"), tint: .blue)
                        }
                        if let target, target.bypassChina {
                            StatusPill(text: String(localized: "China Direct"), tint: .accentColor)
                        }
                    }
                }
            }

            if let target {
                Group {
                    if isRunning {
                        Button {
                            Task { await store.disconnect(target) }
                        } label: {
                            Label("Disconnect", systemImage: "stop.circle")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.large)
                        .disabled(status == .disconnecting)
                    } else {
                        Button {
                            Task { await store.connect(target) }
                        } label: {
                            Label("Connect \(target.name)", systemImage: "bolt.shield.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.large)
                    }
                }
            }
        }
        .padding(.vertical, 6)
        .listRowBackground(ambientTint(for: status))
        .onAppear { updatePulse(for: status) }
        .onChange(of: status) { newStatus in updatePulse(for: newStatus) }
    }

    private func statusBadge(for status: NEVPNStatus) -> some View {
        let dotColor = color(status)
        let animate = status == .connected || status == .connecting || status == .reasserting
        return ZStack {
            Circle()
                .fill(dotColor.opacity(0.16))
                .frame(width: 34, height: 34)
                .scaleEffect(animate && pulse ? 1.18 : 1.0)
                .opacity(animate && pulse ? 0.45 : 1.0)
            Circle()
                .stroke(dotColor.opacity(0.35), lineWidth: 1)
                .frame(width: 34, height: 34)
            Circle()
                .fill(dotColor)
                .frame(width: 11, height: 11)
        }
        .padding(.top, 2)
    }

    private func updatePulse(for status: NEVPNStatus) {
        let animate = status == .connected || status == .connecting || status == .reasserting
        if animate {
            pulse = false
            withAnimation(.easeInOut(duration: status == .connected ? 1.8 : 0.9).repeatForever(autoreverses: true)) {
                pulse = true
            }
        } else {
            withAnimation(.default) {
                pulse = false
            }
        }
    }

    private func ambientTint(for status: NEVPNStatus) -> Color? {
        switch status {
        case .connected:
            return Color.accentColor.opacity(0.08)
        case .connecting, .reasserting, .disconnecting:
            return Color.orange.opacity(0.08)
        default:
            return nil
        }
    }

    private func color(_ status: NEVPNStatus) -> Color {
        switch status {
        case .connected: return .green
        case .connecting, .reasserting, .disconnecting: return .orange
        default: return .gray
        }
    }
}

private struct StatusPill: View {
    let text: String
    let tint: Color

    var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(tint.opacity(0.14), in: Capsule())
    }
}

/// Download and upload over the last minute.
struct TrafficView: View {
    @EnvironmentObject private var store: ProfileStore

    private var peakRate: Double {
        store.samples.reduce(0) { max($0, $1.download, $1.upload) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Real-time traffic")
                    .font(.footnote.weight(.semibold))
                    .textCase(.uppercase)
                    .foregroundStyle(.secondary)
                Spacer()
                if peakRate > 0 {
                    Text(Messages.rate(peakRate))
                        .font(.caption2.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Text(store.report == nil ? LocalizedStringKey("Idle") : "● Live")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(store.report == nil ? Color.secondary : Color.accentColor)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(
                        (store.report == nil ? Color.secondary : Color.accentColor).opacity(0.14),
                        in: Capsule()
                    )
            }
            Chart(store.samples) { sample in
                AreaMark(
                    x: .value("Time", sample.id),
                    yStart: .value("Base", 0.0),
                    yEnd: .value("Bytes per second", sample.download),
                    series: .value("Direction", "download-area")
                )
                .interpolationMethod(.catmullRom)
                .foregroundStyle(
                    LinearGradient(
                        colors: [Color.accentColor.opacity(0.32), Color.accentColor.opacity(0.0)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                LineMark(
                    x: .value("Time", sample.id),
                    y: .value("Bytes per second", sample.download),
                    series: .value("Direction", "download")
                )
                .interpolationMethod(.catmullRom)
                .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                .foregroundStyle(Color.accentColor)

                AreaMark(
                    x: .value("Time", sample.id),
                    yStart: .value("Base", 0.0),
                    yEnd: .value("Bytes per second", sample.upload),
                    series: .value("Direction", "upload-area")
                )
                .interpolationMethod(.catmullRom)
                .foregroundStyle(
                    LinearGradient(
                        colors: [Color.blue.opacity(0.24), Color.blue.opacity(0.0)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )
                LineMark(
                    x: .value("Time", sample.id),
                    y: .value("Bytes per second", sample.upload),
                    series: .value("Direction", "upload")
                )
                .interpolationMethod(.catmullRom)
                .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                .foregroundStyle(Color.blue)
            }
            .chartXAxis(.hidden)
            .chartYAxis(.hidden)
            .frame(height: 100)

            HStack(spacing: 10) {
                RateTile(
                    title: String(localized: "Download"),
                    rate: Messages.rate(store.downloadRate),
                    systemImage: "arrow.down",
                    tint: .accentColor
                )
                RateTile(
                    title: String(localized: "Upload"),
                    rate: Messages.rate(store.uploadRate),
                    systemImage: "arrow.up",
                    tint: .blue
                )
            }

            Text("Downloaded \(Messages.bytes(store.report?.bytesReceived ?? 0)) · Uploaded \(Messages.bytes(store.report?.bytesSent ?? 0))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 6)
    }
}

private struct RateTile: View {
    let title: String
    let rate: String
    let systemImage: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(title, systemImage: systemImage)
                .font(.caption2.weight(.semibold))
                .textCase(.uppercase)
                .foregroundStyle(tint)
            Text(rate)
                .font(.subheadline.weight(.bold).monospacedDigit())
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(tint.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

/// One profile with its connection switch.
struct ProfileRow: View {
    @EnvironmentObject private var store: ProfileStore
    let profile: VPNProfile
    var onEdit: () -> Void = {}

    var body: some View {
        let status = store.status(of: profile)
        let active = ProfileStore.isActive(status)
        HStack(spacing: 12) {
            ZStack(alignment: .bottomTrailing) {
                Text(profile.initial)
                    .font(.headline)
                    .foregroundStyle(.tint)
                    .frame(width: 40, height: 40)
                    .background(
                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                            .fill(Color.accentColor.opacity(0.15))
                    )
                if status == .connected {
                    Circle()
                        .fill(Color.green)
                        .frame(width: 10, height: 10)
                        .overlay(Circle().stroke(Color.primary.opacity(0.15), lineWidth: 1))
                }
            }
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(profile.name)
                        .font(.headline)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    if !profile.manifestUrls.isEmpty {
                        StatusPill(text: String(localized: "Fleet"), tint: .blue)
                    }
                    if profile.bypassChina {
                        StatusPill(text: String(localized: "CN"), tint: .accentColor)
                    }
                }
                Text(profile.displayServer)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                Text(detail(status))
                    .font(.caption)
                    .foregroundStyle(status == .connected ? Color.green : Color.secondary)
            }
            Spacer()
            #if os(macOS)
            Button(action: onEdit) {
                Image(systemName: "pencil")
            }
            .buttonStyle(.borderless)
            .help("Edit")
            .disabled(active)
            #endif
            Toggle(isOn: Binding(
                get: { status == .connected || status == .connecting || status == .reasserting },
                set: { on in
                    Task {
                        if on {
                            await store.connect(profile)
                        } else {
                            await store.disconnect(profile)
                        }
                    }
                }
            )) {
                Text(profile.name)
            }
            .labelsHidden()
            .disabled(status == .disconnecting)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    private func detail(_ status: NEVPNStatus) -> String {
        if status != .disconnected && status != .invalid {
            return Messages.state(status)
        }
        return profile.connectAutomatically ? String(localized: "Connects automatically") : String(localized: "Ready")
    }
}
