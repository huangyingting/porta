import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:material_ui/material_ui.dart';

import '../theme/porta_theme.dart';

/// Single option displayed inside [PortaSelectField].
class PortaSelectOption<T> {
  const PortaSelectOption({
    required this.value,
    required this.label,
    this.subtitle,
  });

  final T value;
  final String label;
  final String? subtitle;
}

/// Platform-native, Porta-themed selector replacing raw Material 2 dropdowns:
/// - **iOS:** Native [CupertinoActionSheet] with active selection indicator and Cancel button.
/// - **Android / compact mobile:** Draggable Material 3 rounded bottom sheet matching
///   the Switch Node picker, with emerald checkmark highlight.
/// - **Desktop / wide dialog:** Porta-themed rounded popup menu anchored cleanly to the field.
class PortaSelectField<T> extends StatelessWidget {
  const PortaSelectField({
    super.key,
    required this.label,
    required this.value,
    required this.options,
    required this.onChanged,
    required this.cancelLabel,
    this.useCupertino = false,
    this.usePopupMenu = false,
  });

  final String label;
  final T value;
  final List<PortaSelectOption<T>> options;
  final ValueChanged<T> onChanged;
  final String cancelLabel;
  final bool useCupertino;
  final bool usePopupMenu;

  PortaSelectOption<T>? get _selectedOption {
    for (final opt in options) {
      if (opt.value == value) return opt;
    }
    return options.isNotEmpty ? options.first : null;
  }

  Future<void> _openPicker(BuildContext context) async {
    if (options.isEmpty) return;
    FocusManager.instance.primaryFocus?.unfocus();
    final T? picked;
    if (useCupertino && !usePopupMenu) {
      picked = await _showCupertinoPicker(context);
    } else if (usePopupMenu) {
      picked = await _showDesktopPopup(context);
    } else {
      picked = await _showMaterialSheet(context);
    }
    if (picked != null && picked != value) {
      onChanged(picked);
    }
  }

  Future<T?> _showCupertinoPicker(BuildContext context) {
    final palette = PortaPalette.of(context);
    return showCupertinoModalPopup<T>(
      context: context,
      builder: (ctx) => CupertinoActionSheet(
        title: Text(label),
        actions: <Widget>[
          for (final opt in options)
            CupertinoActionSheetAction(
              onPressed: () => Navigator.of(ctx).pop(opt.value),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.center,
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  Flexible(
                    child: Text(
                      opt.label,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontWeight: opt.value == value
                            ? FontWeight.w700
                            : FontWeight.w400,
                        color: opt.value == value
                            ? palette.accent
                            : palette.textPrimary,
                      ),
                    ),
                  ),
                  if (opt.value == value) ...<Widget>[
                    const SizedBox(width: 6),
                    Icon(
                      CupertinoIcons.checkmark_alt,
                      size: 18,
                      color: palette.accent,
                    ),
                  ],
                ],
              ),
            ),
        ],
        cancelButton: CupertinoActionSheetAction(
          onPressed: () => Navigator.of(ctx).pop(),
          child: Text(cancelLabel),
        ),
      ),
    );
  }

  Future<T?> _showMaterialSheet(BuildContext context) {
    final palette = PortaPalette.of(context);
    return showModalBottomSheet<T>(
      context: context,
      isScrollControlled: true,
      showDragHandle: true,
      backgroundColor: palette.surface,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(22)),
      ),
      builder: (ctx) {
        final p = PortaPalette.of(ctx);
        return SafeArea(
          child: Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 16, 18),
            child: ConstrainedBox(
              constraints: BoxConstraints(
                maxHeight: MediaQuery.sizeOf(ctx).height * 0.6,
              ),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(4, 2, 4, 12),
                    child: Text(
                      label,
                      style: TextStyle(
                        fontSize: 16.5,
                        fontWeight: FontWeight.w700,
                        color: p.textPrimary,
                      ),
                    ),
                  ),
                  Flexible(
                    child: ListView.separated(
                      shrinkWrap: true,
                      itemCount: options.length,
                      separatorBuilder: (_, _) => const SizedBox(height: 8),
                      itemBuilder: (ctx, idx) {
                        final opt = options[idx];
                        final selected = opt.value == value;
                        return Material(
                          color: selected ? p.accentSoft : p.surfaceElevated,
                          shape: RoundedRectangleBorder(
                            borderRadius: BorderRadius.circular(14),
                            side: BorderSide(
                              color: selected ? p.accent : p.border,
                              width: selected ? 1.4 : 1.0,
                            ),
                          ),
                          child: InkWell(
                            borderRadius: BorderRadius.circular(14),
                            onTap: () => Navigator.of(ctx).pop(opt.value),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 14,
                                vertical: 13,
                              ),
                              child: Row(
                                children: <Widget>[
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: <Widget>[
                                        Text(
                                          opt.label,
                                          style: TextStyle(
                                            fontSize: 14.5,
                                            fontWeight: selected
                                                ? FontWeight.w700
                                                : FontWeight.w500,
                                            color: selected
                                                ? p.accent
                                                : p.textPrimary,
                                          ),
                                        ),
                                        if (opt.subtitle != null &&
                                            opt.subtitle!.isNotEmpty) ...<Widget>[
                                          const SizedBox(height: 2),
                                          Text(
                                            opt.subtitle!,
                                            style: TextStyle(
                                              fontSize: 12,
                                              color: p.textMuted,
                                            ),
                                          ),
                                        ],
                                      ],
                                    ),
                                  ),
                                  if (selected)
                                    Icon(
                                      Icons.check_circle_rounded,
                                      size: 20,
                                      color: p.accent,
                                    )
                                  else
                                    Icon(
                                      Icons.radio_button_unchecked_rounded,
                                      size: 20,
                                      color: p.borderStrong,
                                    ),
                                ],
                              ),
                            ),
                          ),
                        );
                      },
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  Future<T?> _showDesktopPopup(BuildContext context) {
    final palette = PortaPalette.of(context);
    final box = context.findRenderObject() as RenderBox?;
    final overlay =
        Overlay.of(context).context.findRenderObject() as RenderBox?;
    if (box == null || overlay == null) {
      return _showMaterialSheet(context);
    }
    final topLeft = box.localToGlobal(Offset.zero, ancestor: overlay);
    final bottomRight = box.localToGlobal(
      box.size.bottomRight(Offset.zero),
      ancestor: overlay,
    );
    final position = RelativeRect.fromLTRB(
      topLeft.dx,
      bottomRight.dy + 4,
      overlay.size.width - bottomRight.dx,
      overlay.size.height - bottomRight.dy,
    );
    return showMenu<T>(
      context: context,
      position: position,
      constraints: BoxConstraints(
        minWidth: box.size.width,
        maxWidth: box.size.width < 280 ? 360 : box.size.width,
      ),
      color: palette.surfaceElevated,
      surfaceTintColor: Colors.transparent,
      elevation: 10,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(14),
        side: BorderSide(color: palette.borderStrong),
      ),
      items: <PopupMenuEntry<T>>[
        for (final opt in options)
          PopupMenuItem<T>(
            value: opt.value,
            height: opt.subtitle != null ? 52 : 42,
            child: Row(
              children: <Widget>[
                Expanded(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        opt.label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 13.5,
                          fontWeight: opt.value == value
                              ? FontWeight.w700
                              : FontWeight.w500,
                          color: opt.value == value
                              ? palette.accent
                              : palette.textPrimary,
                        ),
                      ),
                      if (opt.subtitle != null &&
                          opt.subtitle!.isNotEmpty)
                        Text(
                          opt.subtitle!,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 11.5,
                            color: palette.textMuted,
                          ),
                        ),
                    ],
                  ),
                ),
                if (opt.value == value) ...<Widget>[
                  const SizedBox(width: 8),
                  Icon(
                    Icons.check_rounded,
                    size: 18,
                    color: palette.accent,
                  ),
                ],
              ],
            ),
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final selected = _selectedOption;
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(12),
      child: InkWell(
        borderRadius: BorderRadius.circular(12),
        onTap: () => _openPicker(context),
        child: InputDecorator(
          decoration: InputDecoration(
            labelText: label,
            suffixIcon: Icon(
              useCupertino
                  ? CupertinoIcons.chevron_up_chevron_down
                  : Icons.unfold_more_rounded,
              size: 18,
              color: palette.textSecondary,
            ),
          ),
          child: Text(
            selected?.label ?? '',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontSize: 14.5,
              color: palette.textPrimary,
            ),
          ),
        ),
      ),
    );
  }
}
