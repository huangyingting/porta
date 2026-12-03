import 'package:material_ui/material_ui.dart';

import 'screens/home_screen.dart';
import 'services/porta_backend.dart';
import 'services/porta_controller.dart';
import 'theme/porta_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const PortaApp());
}

class PortaApp extends StatefulWidget {
  const PortaApp({super.key, this.controller});

  final PortaController? controller;

  @override
  State<PortaApp> createState() => _PortaAppState();
}

class _PortaAppState extends State<PortaApp> {
  late final PortaController _controller;
  late final bool _ownsController;

  @override
  void initState() {
    super.initState();
    _ownsController = widget.controller == null;
    _controller =
        widget.controller ?? PortaController(backend: createPlatformBackend());
    _controller.start();
  }

  @override
  void dispose() {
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
