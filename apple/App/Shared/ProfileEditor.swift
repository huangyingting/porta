import PortaKit
import SwiftUI

/// Adds or edits a profile. Saving validates it as the other clients do.
struct ProfileEditor: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @State var draft: ProfileDraft
    @State private var problem: String?
    @State private var saving = false
    @State private var showToken = false
    @State private var showAdvanced = false

    var body: some View {
        NavigationStack {
            Form {
                if draft.profileID == nil {
                    Section {
                        Button {
                            pasteSetup()
                        } label: {
                            Label("Paste setup link from clipboard", systemImage: "doc.on.clipboard")
                        }
                    } footer: {
                        Text("Copy a porta:// setup link from your downloads page to fill all fields automatically.")
                    }
                }
                if draft.hasManifest || draft.bypassChina || (!draft.transport.isEmpty && draft.transport != "auto") {
                    Section {
                        ScrollView(.horizontal, showsIndicators: false) {
                            HStack(spacing: 6) {
                                if draft.hasManifest {
                                    EditorTag(text: String(localized: "Fleet Auto"), tint: .blue)
                                }
                                if draft.bypassChina {
                                    EditorTag(text: String(localized: "China Direct"), tint: .accentColor)
                                }
                                if !draft.transport.isEmpty && draft.transport != "auto" {
                                    EditorTag(text: draft.transport.uppercased(), tint: .accentColor)
                                }
                            }
                        }
                    }
                }
                Section {
                    TextField("Profile name", text: $draft.name, prompt: Text("Home, Work, Lab…"))
                    TextField(
                        "Gateway",
                        text: $draft.server,
                        prompt: Text(draft.hasManifest ? LocalizedStringKey("Managed by manifest (optional)") : "https://vpn.example.com")
                    )
                        .addressEntry()
                    HStack {
                        if showToken {
                            TextField(
                                "Access token",
                                text: $draft.token,
                                prompt: Text(draft.profileID == nil ? LocalizedStringKey("Access token") : "Leave blank to keep the current token")
                            )
                            .addressEntry()
                        } else {
                            SecureField(
                                "Access token",
                                text: $draft.token,
                                prompt: Text(draft.profileID == nil ? LocalizedStringKey("Access token") : "Leave blank to keep the current token")
                            )
                            .addressEntry()
                        }
                        Button {
                            showToken.toggle()
                        } label: {
                            Image(systemName: showToken ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(showToken ? String(localized: "Hide token") : String(localized: "Show token"))
                    }
                } footer: {
                    Text("Device identity uses a security key on this device; its name or model is shown for recognition.")
                }
                Section {
                    DisclosureGroup("Advanced routing & backups", isExpanded: $showAdvanced) {
                        TextField("Backup gateways", text: $draft.backupServers, prompt: Text("Optional, one per line: gateways sharing this account"), axis: .vertical)
                            .lineLimit(1 ... 4)
                            .addressEntry()
                        TextField("Relay address", text: $draft.relayAddress, prompt: Text("Optional IP:port of a relay to the gateway"))
                            .addressEntry()
                    }
                }
                Section {
                    Toggle(isOn: $draft.allowLocalNetwork) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Allow local network")
                            Text("Keep printers, file shares and casting on this network reachable while everything else uses the tunnel.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    Toggle(isOn: $draft.connectAutomatically) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Connect automatically")
                            Text("Keeps this profile connected whenever a network is available. Only one profile can connect automatically.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if let problem {
                    Section {
                        Text(problem)
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)
            .navigationTitle(draft.profileID == nil ? LocalizedStringKey("Add profile") : "Edit profile")
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { save() }
                        .disabled(saving)
                }
            }
            .onAppear {
                showAdvanced = !draft.backupList.isEmpty || !draft.trimmedRelay.isEmpty
            }
        }
        #if os(macOS)
        .frame(minWidth: 460, minHeight: 540)
        #endif
    }

    private func pasteSetup() {
        guard let text = Pasteboard.string?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else {
            problem = String(localized: "Copy setup on your Porta downloads page first, then choose Paste setup.")
            return
        }
        do {
            let parsed = try Profile(setupLink: text)
            let updated = ProfileDraft(setup: parsed)
            draft = updated
            showAdvanced = !updated.backupList.isEmpty || !updated.trimmedRelay.isEmpty
            problem = nil
        } catch {
            problem = String(localized: "This is not a valid Porta profile. Scan the setup QR code or copy setup from the client download page, then try again.")
        }
    }

    private func save() {
        if let problem = draft.problem() {
            self.problem = problem
            return
        }
        problem = nil
        saving = true
        Task {
            do {
                try await store.save(draft)
                dismiss()
            } catch {
                problem = Messages.describe(error)
            }
            saving = false
        }
    }
}

private struct EditorTag: View {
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

extension View {
    /// Fields for addresses and tokens: no capitals or corrections.
    func addressEntry() -> some View {
        #if os(iOS)
        return self
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .keyboardType(.asciiCapable)
        #else
        return autocorrectionDisabled()
        #endif
    }
}
