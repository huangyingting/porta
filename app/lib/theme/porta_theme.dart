import 'package:material_ui/material_ui.dart';

import '../models/porta_models.dart';

class PortaPalette {
  const PortaPalette({
    required this.isDark,
    required this.bg,
    required this.surface,
    required this.surfaceElevated,
    required this.border,
    required this.borderStrong,
    required this.textPrimary,
    required this.textSecondary,
    required this.textMuted,
    required this.accent,
    required this.accentSoft,
    required this.info,
    required this.warning,
    required this.danger,
    required this.offline,
    required this.downloadLine,
    required this.uploadLine,
  });

  final bool isDark;
  final Color bg;
  final Color surface;
  final Color surfaceElevated;
  final Color border;
  final Color borderStrong;
  final Color textPrimary;
  final Color textSecondary;
  final Color textMuted;
  final Color accent;
  final Color accentSoft;
  final Color info;
  final Color warning;
  final Color danger;
  final Color offline;
  final Color downloadLine;
  final Color uploadLine;

  static const dark = PortaPalette(
    isDark: true,
    bg: Color(0xFF0B1120),
    surface: Color(0xFF111827),
    surfaceElevated: Color(0xFF182235),
    border: Color(0xFF1F2937),
    borderStrong: Color(0xFF334155),
    textPrimary: Color(0xFFF8FAFC),
    textSecondary: Color(0xFFCBD5E1),
    textMuted: Color(0xFF64748B),
    accent: Color(0xFF10B981),
    accentSoft: Color(0x1F10B981),
    info: Color(0xFF38BDF8),
    warning: Color(0xFFF59E0B),
    danger: Color(0xFFEF4444),
    offline: Color(0xFF64748B),
    downloadLine: Color(0xFF10B981),
    uploadLine: Color(0xFF38BDF8),
  );

  static const light = PortaPalette(
    isDark: false,
    bg: Color(0xFFF1F5F9),
    surface: Color(0xFFFFFFFF),
    surfaceElevated: Color(0xFFF8FAFC),
    border: Color(0xFFE2E8F0),
    borderStrong: Color(0xFFCBD5E1),
    textPrimary: Color(0xFF0F172A),
    textSecondary: Color(0xFF334155),
    textMuted: Color(0xFF64748B),
    accent: Color(0xFF059669),
    accentSoft: Color(0x18059669),
    info: Color(0xFF0284C7),
    warning: Color(0xFFD97706),
    danger: Color(0xFFDC2626),
    offline: Color(0xFF64748B),
    downloadLine: Color(0xFF059669),
    uploadLine: Color(0xFF0284C7),
  );

  static PortaPalette of(BuildContext context) {
    return Theme.of(context).brightness == Brightness.dark ? dark : light;
  }

  Color toneColor(PortaTone tone) {
    switch (tone) {
      case PortaTone.connected:
        return accent;
      case PortaTone.working:
        return info;
      case PortaTone.warning:
        return warning;
      case PortaTone.danger:
        return danger;
      case PortaTone.offline:
        return offline;
    }
  }
}

ThemeData buildPortaTheme(Brightness brightness) {
  final palette =
      brightness == Brightness.dark ? PortaPalette.dark : PortaPalette.light;
  final scheme = ColorScheme.fromSeed(
    seedColor: palette.accent,
    brightness: brightness,
    primary: palette.accent,
    surface: palette.surface,
    error: palette.danger,
  );
  return ThemeData(
    useMaterial3: true,
    brightness: brightness,
    colorScheme: scheme,
    scaffoldBackgroundColor: palette.bg,
    cardColor: palette.surface,
    dividerColor: palette.border,
    appBarTheme: AppBarTheme(
      backgroundColor: palette.bg,
      foregroundColor: palette.textPrimary,
      elevation: 0,
      scrolledUnderElevation: 0,
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: palette.surfaceElevated,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: palette.border),
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: palette.border),
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: palette.accent, width: 1.5),
      ),
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
    ),
    snackBarTheme: SnackBarThemeData(
      behavior: SnackBarBehavior.floating,
      backgroundColor: palette.surfaceElevated,
      contentTextStyle: TextStyle(color: palette.textPrimary, fontSize: 13),
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(12),
        side: BorderSide(color: palette.borderStrong),
      ),
    ),
    navigationRailTheme: NavigationRailThemeData(
      backgroundColor: palette.surface,
      indicatorColor: palette.accentSoft,
      selectedIconTheme: IconThemeData(color: palette.accent),
      unselectedIconTheme: IconThemeData(color: palette.textSecondary),
      selectedLabelTextStyle: TextStyle(
        fontSize: 12.5,
        fontWeight: FontWeight.w600,
        color: palette.accent,
      ),
      unselectedLabelTextStyle: TextStyle(
        fontSize: 12.5,
        fontWeight: FontWeight.w500,
        color: palette.textSecondary,
      ),
    ),
  );
}
