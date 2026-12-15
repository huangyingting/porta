import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../theme/porta_theme.dart';

class ActivityLogView extends StatelessWidget {
  static final RegExp _errorLineRegex = RegExp(
    r'error|fail|denied|expired|quota|block',
    caseSensitive: false,
  );

  const ActivityLogView({
    super.key,
    required this.lines,
    required this.filter,
    required this.strings,
    required this.version,
    required this.platform,
    required this.confirmClearArmed,
    required this.onFilterChanged,
    required this.onExport,
    required this.onClear,
    required this.onRestoreNetwork,
    this.onDiagnose,
  });

  final List<String> lines;
  final LogFilter filter;
  final PortaStrings strings;
  final String version;
  final String platform;
  final bool confirmClearArmed;
  final ValueChanged<LogFilter> onFilterChanged;
  final Future<String?> Function() onExport;
  final VoidCallback onClear;
  final VoidCallback onRestoreNetwork;
  final VoidCallback? onDiagnose;

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final filters = Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: <Widget>[
        _FilterChip(
          label: strings.filterAll,
          selected: filter == LogFilter.all,
          onTap: () => onFilterChanged(LogFilter.all),
          palette: palette,
        ),
        _FilterChip(
          label: strings.filterErrors,
          selected: filter == LogFilter.errors,
          onTap: () => onFilterChanged(LogFilter.errors),
          palette: palette,
        ),
        _FilterChip(
          label: strings.filterRouting,
          selected: filter == LogFilter.routing,
          onTap: () => onFilterChanged(LogFilter.routing),
          palette: palette,
        ),
      ],
    );
    final actions = Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        OutlinedButton.icon(
          onPressed: lines.isEmpty
              ? null
              : () async {
                  await Clipboard.setData(ClipboardData(text: lines.join('\n')));
                  if (context.mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text(strings.copiedToast)),
                    );
                  }
                },
          icon: const Icon(Icons.copy_rounded, size: 15),
          label: Text(strings.copyLog),
        ),
        OutlinedButton.icon(
          onPressed: lines.isEmpty
              ? null
              : () async {
                  final path = await onExport();
                  if (context.mounted && path != null && path.isNotEmpty) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      SnackBar(content: Text('${strings.exportedToast}: $path')),
                    );
                  }
                },
          icon: const Icon(Icons.download_rounded, size: 15),
          label: Text(strings.exportLog),
        ),
        OutlinedButton.icon(
          onPressed: lines.isEmpty ? null : onClear,
          icon: Icon(
            confirmClearArmed ? Icons.warning_amber_rounded : Icons.delete_sweep_rounded,
            size: 15,
          ),
          label: Text(confirmClearArmed ? strings.confirmClearLog : strings.clearLog),
          style: confirmClearArmed
              ? OutlinedButton.styleFrom(
                  foregroundColor: palette.danger,
                  side: BorderSide(color: palette.danger),
                )
              : null,
        ),
        OutlinedButton.icon(
          onPressed: onRestoreNetwork,
          icon: const Icon(Icons.healing_rounded, size: 15),
          label: Text(strings.restoreNetwork),
        ),
        if (onDiagnose != null)
          OutlinedButton.icon(
            onPressed: onDiagnose,
            icon: const Icon(Icons.health_and_safety_outlined, size: 15),
            label: Text(strings.runDiagnostics),
          ),
      ],
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        LayoutBuilder(
          builder: (context, constraints) {
            if (constraints.maxWidth >= 780) {
              return Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: <Widget>[
                  filters,
                  const SizedBox(width: 12),
                  Expanded(
                    child: Align(
                      alignment: Alignment.centerRight,
                      child: actions,
                    ),
                  ),
                ],
              );
            }
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                filters,
                const SizedBox(height: 10),
                actions,
              ],
            );
          },
        ),
        const SizedBox(height: 12),
        Expanded(
          child: Container(
            width: double.infinity,
            decoration: BoxDecoration(
              color: palette.surface,
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: palette.border, width: 1.25),
            ),
            padding: const EdgeInsets.all(14),
            child: lines.isEmpty
                ? Center(
                    child: Text(
                      strings.noActivity,
                      style: TextStyle(fontSize: 13, color: palette.textMuted),
                    ),
                  )
                : SelectionArea(
                    child: ListView.separated(
                      itemCount: lines.length,
                      separatorBuilder: (_, _) => Divider(
                        height: 10,
                        color: palette.border.withValues(alpha: 0.5),
                      ),
                      itemBuilder: (context, index) {
                        final line = lines[lines.length - 1 - index];
                        final isErr = _errorLineRegex.hasMatch(line);
                        return Text(
                          line,
                          style: TextStyle(
                            fontFamily: 'monospace',
                            fontSize: 12,
                            height: 1.4,
                            color: isErr ? palette.danger : palette.textSecondary,
                          ),
                        );
                      },
                    ),
                  ),
          ),
        ),
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Text(
              'Porta v$version · ${platform.toUpperCase()}',
              style: TextStyle(fontSize: 11.5, color: palette.textMuted),
            ),
          ],
        ),
      ],
    );
  }
}

class _FilterChip extends StatelessWidget {
  const _FilterChip({
    required this.label,
    required this.selected,
    required this.onTap,
    required this.palette,
  });

  final String label;
  final bool selected;
  final VoidCallback onTap;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    return ChoiceChip(
      label: Text(label),
      selected: selected,
      onSelected: (_) => onTap(),
      selectedColor: palette.accentSoft,
      labelStyle: TextStyle(
        fontSize: 12.5,
        fontWeight: FontWeight.w600,
        color: selected ? palette.accent : palette.textSecondary,
      ),
      side: BorderSide(color: selected ? palette.accent : palette.border),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
    );
  }
}
