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
  final isDark = brightness == Brightness.dark;
  final surfaceLowest =
      isDark ? const Color(0xFF070C17) : const Color(0xFFF8FAFC);
  final surfaceHigh =
      isDark ? const Color(0xFF1E293B) : const Color(0xFFF1F5F9);
  final surfaceHighest =
      isDark ? const Color(0xFF263347) : const Color(0xFFE2E8F0);

  final containerBg =
      isDark ? const Color(0xFF0F2E2A) : const Color(0xFFD1FAE5);
  final containerFg =
      isDark ? const Color(0xFF34D399) : const Color(0xFF065F46);
  final focusedLabelColor =
      isDark ? palette.accent : const Color(0xFF047857);

  // Explicit slate surface ramp eliminates Material 3's sage-green seed tint
  // on dialogs, bottom sheets, menus, chips, switches, and tonal buttons.
  final scheme = ColorScheme.fromSeed(
    seedColor: palette.accent,
    brightness: brightness,
  ).copyWith(
    primary: palette.accent,
    onPrimary: Colors.white,
    primaryContainer: containerBg,
    onPrimaryContainer: containerFg,
    secondary: palette.info,
    onSecondary: Colors.white,
    secondaryContainer: containerBg,
    onSecondaryContainer: containerFg,
    error: palette.danger,
    onError: Colors.white,
    surface: palette.surface,
    onSurface: palette.textPrimary,
    onSurfaceVariant: palette.textSecondary,
    surfaceTint: Colors.transparent,
    surfaceContainerLowest: surfaceLowest,
    surfaceContainerLow: palette.bg,
    surfaceContainer: palette.surface,
    surfaceContainerHigh: palette.surfaceElevated,
    surfaceContainerHighest: surfaceHighest,
    outline: palette.borderStrong,
    outlineVariant: palette.border,
  );

  final buttonShape = RoundedRectangleBorder(
    borderRadius: BorderRadius.circular(12),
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
      surfaceTintColor: Colors.transparent,
      elevation: 0,
      scrolledUnderElevation: 0,
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: palette.surfaceElevated,
      labelStyle: TextStyle(color: palette.textSecondary, fontSize: 13.5),
      floatingLabelStyle: WidgetStateTextStyle.resolveWith((states) {
        if (states.contains(WidgetState.error)) {
          return TextStyle(
            color: palette.danger,
            fontSize: 13,
            fontWeight: FontWeight.w600,
          );
        }
        if (states.contains(WidgetState.disabled)) {
          return TextStyle(color: palette.textMuted, fontSize: 13);
        }
        if (states.contains(WidgetState.focused)) {
          return TextStyle(
            color: focusedLabelColor,
            fontSize: 13,
            fontWeight: FontWeight.w600,
          );
        }
        return TextStyle(
          color: palette.textSecondary,
          fontSize: 13,
          fontWeight: FontWeight.w500,
        );
      }),
      hintStyle: TextStyle(color: palette.textMuted, fontSize: 13.5),
      helperStyle: TextStyle(color: palette.textMuted, fontSize: 11.5),
      prefixIconColor: palette.textSecondary,
      suffixIconColor: palette.textSecondary,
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
      errorBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: palette.danger),
      ),
      focusedErrorBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(12),
        borderSide: BorderSide(color: palette.danger, width: 1.5),
      ),
      contentPadding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
    ),
    chipTheme: ChipThemeData(
      backgroundColor: palette.surfaceElevated,
      selectedColor: palette.accentSoft,
      disabledColor: palette.surface,
      surfaceTintColor: Colors.transparent,
      shadowColor: Colors.transparent,
      checkmarkColor: palette.accent,
      side: WidgetStateBorderSide.resolveWith((states) {
        if (states.contains(WidgetState.selected)) {
          return BorderSide(color: palette.accent.withValues(alpha: 0.65));
        }
        return BorderSide(color: palette.border);
      }),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
      labelStyle: TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w500,
        color: palette.textPrimary,
      ),
      secondaryLabelStyle: TextStyle(
        fontSize: 12,
        fontWeight: FontWeight.w600,
        color: palette.accent,
      ),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: palette.surface,
      surfaceTintColor: Colors.transparent,
      elevation: isDark ? 12 : 6,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(20),
        side: BorderSide(color: palette.borderStrong),
      ),
      titleTextStyle: TextStyle(
        fontSize: 17,
        fontWeight: FontWeight.w700,
        color: palette.textPrimary,
      ),
      contentTextStyle: TextStyle(
        fontSize: 13.5,
        color: palette.textSecondary,
      ),
    ),
    bottomSheetTheme: BottomSheetThemeData(
      backgroundColor: palette.surface,
      modalBackgroundColor: palette.surface,
      surfaceTintColor: Colors.transparent,
      dragHandleColor: palette.borderStrong,
      dragHandleSize: const Size(36, 4),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(22)),
      ),
    ),
    popupMenuTheme: PopupMenuThemeData(
      color: palette.surfaceElevated,
      surfaceTintColor: Colors.transparent,
      elevation: 8,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: palette.borderStrong),
      ),
      textStyle: TextStyle(fontSize: 13.5, color: palette.textPrimary),
    ),
    dropdownMenuTheme: DropdownMenuThemeData(
      menuStyle: MenuStyle(
        backgroundColor: WidgetStatePropertyAll<Color>(palette.surfaceElevated),
        surfaceTintColor: const WidgetStatePropertyAll<Color>(Colors.transparent),
        shape: WidgetStatePropertyAll<OutlinedBorder>(
          RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(14),
            side: BorderSide(color: palette.borderStrong),
          ),
        ),
      ),
    ),
    switchTheme: SwitchThemeData(
      thumbColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.disabled)) {
          if (states.contains(WidgetState.selected)) {
            return palette.surface;
          }
          return palette.textPrimary.withValues(alpha: 0.38);
        }
        if (states.contains(WidgetState.selected)) {
          return Colors.white;
        }
        return isDark ? palette.textSecondary : const Color(0xFF475569);
      }),
      trackColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.disabled)) {
          return palette.textPrimary.withValues(alpha: 0.12);
        }
        if (states.contains(WidgetState.selected)) {
          return palette.accent;
        }
        return isDark ? surfaceHigh : surfaceHighest;
      }),
      trackOutlineColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.selected)) {
          return Colors.transparent;
        }
        if (states.contains(WidgetState.disabled)) {
          return palette.textPrimary.withValues(alpha: 0.12);
        }
        return palette.borderStrong;
      }),
    ),
    checkboxTheme: CheckboxThemeData(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(5)),
      fillColor: WidgetStateProperty.resolveWith((states) {
        if (states.contains(WidgetState.disabled)) {
          if (states.contains(WidgetState.selected)) {
            return palette.textMuted.withValues(alpha: 0.38);
          }
          return Colors.transparent;
        }
        if (states.contains(WidgetState.selected)) {
          return palette.accent;
        }
        return Colors.transparent;
      }),
      checkColor: const WidgetStatePropertyAll<Color>(Colors.white),
      side: WidgetStateBorderSide.resolveWith((states) {
        if (states.contains(WidgetState.selected)) {
          return BorderSide.none;
        }
        if (states.contains(WidgetState.disabled)) {
          return BorderSide(
            color: palette.textMuted.withValues(alpha: 0.38),
            width: 1.5,
          );
        }
        return BorderSide(color: palette.textMuted, width: 1.5);
      }),
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        shape: buttonShape,
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: palette.textPrimary,
        side: BorderSide(color: palette.borderStrong),
        shape: buttonShape,
        textStyle: const TextStyle(fontWeight: FontWeight.w500),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: palette.accent,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
        textStyle: const TextStyle(fontWeight: FontWeight.w600),
      ),
    ),
    progressIndicatorTheme: ProgressIndicatorThemeData(
      color: palette.accent,
      linearTrackColor: palette.border,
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
