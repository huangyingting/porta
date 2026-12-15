import 'dart:convert';
import 'dart:io';

import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';

class UiPreferences {
  const UiPreferences({
    required this.themeMode,
    required this.locale,
  });

  final ThemeMode themeMode;
  final PortaLocale locale;

  Map<String, dynamic> toJson() => <String, dynamic>{
        'theme': themeMode == ThemeMode.light ? 'light' : 'dark',
        'locale': locale == PortaLocale.zh ? 'zh' : 'en',
      };

  static UiPreferences? tryParse(String raw) {
    try {
      final decoded = jsonDecode(raw);
      if (decoded is! Map) return null;
      final themeStr = (decoded['theme'] ?? '').toString().toLowerCase();
      final localeStr = (decoded['locale'] ?? '').toString().toLowerCase();
      final theme =
          themeStr == 'light' ? ThemeMode.light : ThemeMode.dark;
      final locale =
          localeStr.startsWith('zh') ? PortaLocale.zh : PortaLocale.en;
      return UiPreferences(themeMode: theme, locale: locale);
    } catch (_) {
      return null;
    }
  }
}

/// Persists theme (`dark`/`light`) and language (`en`/`zh`) preferences across
/// app launches using native platform storage on mobile/macOS and user-config
/// files on Linux/Windows desktops.
class AppPreferencesService {
  const AppPreferencesService({
    this.storageFile,
    this.readStorage,
    this.writeStorage,
  });

  final File? storageFile;
  final Future<String?> Function()? readStorage;
  final Future<void> Function(String content)? writeStorage;

  File _resolveFile() {
    if (storageFile != null) return storageFile!;
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        Directory.systemTemp.path;
    final sep = Platform.pathSeparator;
    final baseDir = Platform.isWindows
        ? (Platform.environment['LOCALAPPDATA'] ?? home)
        : '$home$sep.config';
    return File('$baseDir${sep}porta${sep}ui-prefs.json');
  }

  Future<UiPreferences?> load() async {
    try {
      String? raw;
      if (readStorage != null) {
        raw = await readStorage!();
      } else {
        final file = _resolveFile();
        if (!file.existsSync()) return null;
        raw = file.readAsStringSync();
      }
      if (raw == null || raw.trim().isEmpty) return null;
      return UiPreferences.tryParse(raw);
    } catch (_) {
      return null;
    }
  }

  Future<void> save(UiPreferences prefs) async {
    final encoded = jsonEncode(prefs.toJson());
    try {
      if (writeStorage != null) {
        await writeStorage!(encoded);
      } else {
        final file = _resolveFile();
        file.parent.createSync(recursive: true);
        file.writeAsStringSync(encoded, flush: true);
      }
    } catch (_) {}
  }
}
