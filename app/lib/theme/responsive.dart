import 'package:material_ui/material_ui.dart';

/// Material 3 adaptive viewport size classes for phones, tablets, and desktops.
enum PortaLayoutClass {
  /// Phones and narrow split-screen windows (`width < 720`).
  compact,

  /// Tablet portrait and split-screen viewports (`720 <= width < 1080`).
  medium,

  /// Tablet landscape and desktop windows (`width >= 1080`).
  expanded,
}

class PortaLayout {
  const PortaLayout._();

  static const double tabletBreakpoint = 720;
  static const double expandedBreakpoint = 1080;

  static PortaLayoutClass ofWidth(double width) {
    if (width >= expandedBreakpoint) {
      return PortaLayoutClass.expanded;
    }
    if (width >= tabletBreakpoint) {
      return PortaLayoutClass.medium;
    }
    return PortaLayoutClass.compact;
  }

  static PortaLayoutClass of(BuildContext context) {
    return ofWidth(MediaQuery.sizeOf(context).width);
  }

  /// Number of columns to render in the responsive profiles grid for the
  /// available content width (excluding navigation rail and outer padding).
  static int profileGridColumns(double contentWidth) {
    if (contentWidth >= 980) {
      return 3;
    }
    if (contentWidth >= 580) {
      return 2;
    }
    return 1;
  }

  /// Whether the Overview tab has enough horizontal room for a side-by-side
  /// two-pane dashboard (status + live traffic on left, profiles on right).
  static bool useTwoPaneOverview(double contentWidth) => contentWidth >= 820;

  /// Whether the profile editor should appear as a centered modal dialog
  /// rather than a full-width bottom sheet.
  static bool useDialogEditor(double screenWidth) =>
      screenWidth >= tabletBreakpoint;
}
