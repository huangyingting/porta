# Porta iOS WidgetKit, Control Center & Dynamic Island Extension

`PortaWidgets.swift` provides the ready-to-attach SwiftUI Widget Extension
bundle for signed Xcode / TestFlight / App Store builds:

- **`PortaHomeWidget`** (iOS 17+): Home Screen (`.systemSmall`,
  `.systemMedium`) and Lock Screen (`.accessoryCircular`,
  `.accessoryRectangular`) widgets with interactive one-tap toggle.
- **`PortaControlToggleWidget`** (iOS 18+): Native Control Center
  `ControlWidget` toggle button.
- **`PortaTunnelLiveActivity`** (iOS 16.2+): Lock Screen and Dynamic Island
  Live Activity displaying live status, active transport, gateway host, and
  transfer counters.

## Xcode setup

1. Open `app/ios/Runner.xcworkspace` in Xcode.
2. Choose **File → New → Target → Widget Extension** (name it `PortaWidgets`,
   enable **Include Live Activity** and **Include Control**).
3. Add the App Group entitlement **`group.dev.porta.portaApp`** to both
   `Runner` and `PortaWidgets` (matching `PortaWidgetSnapshotStore` in
   `app/ios/Runner/AppDelegate.swift`).
4. Replace the generated Swift file with `apple/Widgets/PortaWidgets.swift` and
   set the widget target deployment target to iOS 17.0+.
5. Add `NSSupportsLiveActivities = YES` to `app/ios/Runner/Info.plist` if
   enabling Dynamic Island Live Activities.
