import 'dart:ui' show AppExitResponse;

import 'package:material_ui/material_ui.dart';

import 'l10n/strings.dart';
import 'screens/home_screen.dart';
import 'services/app_preferences.dart';
import 'services/porta_backend.dart';
import 'services/porta_controller.dart';
import 'theme/porta_theme.dart';

void main(List<String> args) {
  WidgetsFlutterBinding.ensureInitialized();
  String? initialProfileUri;
  for (final arg in args) {
    final trimmed = arg.trim();
    if (trimmed.toLowerCase().startsWith('porta://')) {
      initialProfileUri = trimmed;
      break;
    }
  }
  runApp(
    PortaApp(
      connectAtLogin: args.contains('--connect-at-login'),
      initialProfileUri: initialProfileUri,
    ),
  );
}

class PortaApp extends StatefulWidget {
  const PortaApp({
    super.key,
    this.controller,
    this.connectAtLogin = false,
    this.initialProfileUri,
  });

  final PortaController? controller;
  final bool connectAtLogin;
  final String? initialProfileUri;

  @override
  State<PortaApp> createState() => _PortaAppState();
}

class _PortaAppState extends State<PortaApp> with WidgetsBindingObserver {
  static final ThemeData _lightTheme = buildPortaTheme(Brightness.light);
  static final ThemeData _darkTheme = buildPortaTheme(Brightness.dark);

  late final PortaController _controller;
  late final bool _ownsController;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _ownsController = widget.controller == null;
    if (widget.controller != null) {
      _controller = widget.controller!;
    } else {
      final backend = createPlatformBackend();
      final sysLocale = WidgetsBinding.instance.platformDispatcher.locale;
      final defaultLocale =
          sysLocale.languageCode.toLowerCase().startsWith('zh')
              ? PortaLocale.zh
              : PortaLocale.en;
      final prefs = AppPreferencesService(
        readStorage:
            backend.usesNativeAppLockStorage ? backend.readUiPrefs : null,
        writeStorage:
            backend.usesNativeAppLockStorage ? backend.writeUiPrefs : null,
      );
      _controller = PortaController(
        backend: backend,
        preferencesService: prefs,
        initialLocale: defaultLocale,
      );
    }
    _controller.start(
      connectAtLogin: widget.connectAtLogin,
      initialProfileUri: widget.initialProfileUri,
    );
  }

  @override
  Future<AppExitResponse> didRequestAppExit() async {
    if (_ownsController) {
      _controller.dispose();
    }
    return AppExitResponse.exit;
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    if (_ownsController) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: Listenable.merge(<Listenable>[
        _controller.themeModeNotifier,
        _controller.appLockedNotifier,
      ]),
      builder: (context, _) {
        return MaterialApp(
          title: 'Porta',
          debugShowCheckedModeBanner: false,
          themeMode: _controller.themeModeNotifier.value,
          theme: _lightTheme,
          darkTheme: _darkTheme,
          builder: (ctx, child) {
            final content = child ?? const SizedBox.shrink();
            if (!_controller.appLockedNotifier.value) return content;
            return Stack(
              children: <Widget>[
                content,
                Positioned.fill(
                  child: PortaAppLockGate(
                    controller: _controller,
                    palette: PortaPalette.of(ctx),
                  ),
                ),
              ],
            );
          },
          home: HomeScreen(controller: _controller),
        );
      },
    );
  }
}
