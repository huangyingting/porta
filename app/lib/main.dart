import 'dart:ui' show AppExitResponse;

import 'package:material_ui/material_ui.dart';

import 'screens/home_screen.dart';
import 'services/porta_backend.dart';
import 'services/porta_controller.dart';
import 'theme/porta_theme.dart';

void main(List<String> args) {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(PortaApp(connectAtLogin: args.contains('--connect-at-login')));
}

class PortaApp extends StatefulWidget {
  const PortaApp({super.key, this.controller, this.connectAtLogin = false});

  final PortaController? controller;
  final bool connectAtLogin;

  @override
  State<PortaApp> createState() => _PortaAppState();
}

class _PortaAppState extends State<PortaApp> with WidgetsBindingObserver {
  late final PortaController _controller;
  late final bool _ownsController;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _ownsController = widget.controller == null;
    _controller =
        widget.controller ?? PortaController(backend: createPlatformBackend());
    _controller.start(connectAtLogin: widget.connectAtLogin);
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
      animation: _controller,
      builder: (context, _) {
        return MaterialApp(
          title: 'Porta',
          debugShowCheckedModeBanner: false,
          themeMode: _controller.themeMode,
          theme: buildPortaTheme(Brightness.light),
          darkTheme: buildPortaTheme(Brightness.dark),
          home: HomeScreen(controller: _controller),
        );
      },
    );
  }
}
