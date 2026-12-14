import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../services/diagnostics.dart';
import '../theme/porta_theme.dart';

class DiagnosticsDialog extends StatefulWidget {
  const DiagnosticsDialog({
    super.key,
    required this.strings,
    required this.onRun,
    this.onExport,
  });

  final PortaStrings strings;
  final Future<DiagnosticReport> Function() onRun;
  final Future<String?> Function(String redactedText)? onExport;

  @override
  State<DiagnosticsDialog> createState() => _DiagnosticsDialogState();
}

class _DiagnosticsDialogState extends State<DiagnosticsDialog> {
  DiagnosticReport? _report;
  bool _running = true;

  @override
  void initState() {
    super.initState();
    _execute();
  }

  Future<void> _execute() async {
    setState(() => _running = true);
    final result = await widget.onRun();
    if (!mounted) return;
    setState(() {
      _report = result;
      _running = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final s = widget.strings;
    final report = _report;

    return AlertDialog(
      title: Row(
        children: <Widget>[
          Icon(Icons.health_and_safety_rounded, size: 20, color: palette.accent),
          const SizedBox(width: 8),
          Expanded(child: Text(s.diagnosticsTitle)),
          IconButton(
            tooltip: s.rerunDiagnostics,
            onPressed: _running ? null : _execute,
            icon: const Icon(Icons.refresh_rounded, size: 18),
            visualDensity: VisualDensity.compact,
          ),
        ],
      ),
      content: SizedBox(
        width: 480,
        child: _running && report == null
            ? Padding(
                padding: const EdgeInsets.symmetric(vertical: 28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    CircularProgressIndicator(color: palette.accent),
                    const SizedBox(height: 12),
                    Text(
                      s.runningDiagnostics,
                      style: TextStyle(fontSize: 13, color: palette.textSecondary),
                    ),
                  ],
                ),
              )
            : SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    for (final check in report?.checks ?? const <DiagnosticCheck>[])
                      _CheckRow(check: check, palette: palette),
                  ],
                ),
              ),
      ),
      actions: <Widget>[
        if (report != null)
          TextButton.icon(
            onPressed: () async {
              await Clipboard.setData(
                ClipboardData(text: report.toRedactedText()),
              );
              if (context.mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text(s.diagnosticsCopied)),
                );
              }
            },
            icon: const Icon(Icons.copy_rounded, size: 15),
            label: Text(s.copyDiagnostics),
          ),
        if (report != null && widget.onExport != null)
          TextButton.icon(
            onPressed: () async {
              final path = await widget.onExport!(report.toRedactedText());
              if (context.mounted && path != null && path.isNotEmpty) {
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text('${s.diagnosticsExported}: $path')),
                );
              }
            },
            icon: const Icon(Icons.download_rounded, size: 15),
            label: Text(s.exportDiagnostics),
          ),
        FilledButton(
          onPressed: () => Navigator.of(context).pop(),
          style: FilledButton.styleFrom(
            backgroundColor: palette.accent,
            foregroundColor: Colors.white,
          ),
          child: Text(s.done),
        ),
      ],
    );
  }
}

class _CheckRow extends StatelessWidget {
  const _CheckRow({required this.check, required this.palette});

  final DiagnosticCheck check;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    final (icon, color) = switch (check.severity) {
      DiagnosticSeverity.pass => (Icons.check_circle_rounded, palette.accent),
      DiagnosticSeverity.warn => (Icons.warning_amber_rounded, palette.warning),
      DiagnosticSeverity.fail => (Icons.error_rounded, palette.danger),
    };

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: palette.surfaceElevated,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: palette.border),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 18, color: color),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  check.title,
                  style: TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.w600,
                    color: palette.textPrimary,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  check.detail,
                  style: TextStyle(fontSize: 12, color: palette.textSecondary),
                ),
                if (check.remediation.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 4),
                  Text(
                    check.remediation,
                    style: TextStyle(fontSize: 11.5, color: color),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}
