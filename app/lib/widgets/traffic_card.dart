import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import '../theme/porta_theme.dart';

class TrafficCard extends StatelessWidget {
  const TrafficCard({
    super.key,
    required this.snapshot,
    required this.samples,
    required this.peakRate,
    required this.strings,
    this.revision = 0,
  });

  final PortaSnapshot snapshot;
  final Iterable<PortaTrafficSample> samples;
  final int peakRate;
  final PortaStrings strings;
  final int revision;

  @override
  Widget build(BuildContext context) {
    final palette = PortaPalette.of(context);
    final sampleList = samples is List<PortaTrafficSample>
        ? samples as List<PortaTrafficSample>
        : samples.toList(growable: false);
    return Container(
      decoration: BoxDecoration(
        color: palette.surface,
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: palette.border, width: 1.25),
      ),
      padding: const EdgeInsets.all(18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Expanded(
                child: Text(
                  strings.liveTraffic,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 14,
                    fontWeight: FontWeight.w600,
                    color: palette.textPrimary,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  '${strings.peak} ${formatRate(peakRate)}',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11.5,
                    color: palette.textMuted,
                    fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Row(
            children: <Widget>[
              Expanded(
                child: _MetricTile(
                  icon: Icons.south_rounded,
                  label: strings.download,
                  rate: formatRate(snapshot.downloadRate),
                  total: formatBytes(snapshot.bytesDownloaded),
                  color: palette.downloadLine,
                  palette: palette,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: _MetricTile(
                  icon: Icons.north_rounded,
                  label: strings.upload,
                  rate: formatRate(snapshot.uploadRate),
                  total: formatBytes(snapshot.bytesUploaded),
                  color: palette.uploadLine,
                  palette: palette,
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          RepaintBoundary(
            child: SizedBox(
              height: 92,
              width: double.infinity,
              child: CustomPaint(
                isComplex: true,
                painter: _TrafficChartPainter(
                  samples: sampleList,
                  revision: revision,
                  downloadColor: palette.downloadLine,
                  uploadColor: palette.uploadLine,
                  gridColor: palette.border,
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MetricTile extends StatelessWidget {
  const _MetricTile({
    required this.icon,
    required this.label,
    required this.rate,
    required this.total,
    required this.color,
    required this.palette,
  });

  final IconData icon;
  final String label;
  final String rate;
  final String total;
  final Color color;
  final PortaPalette palette;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: palette.surfaceElevated,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: palette.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            children: <Widget>[
              Icon(icon, size: 14, color: color),
              const SizedBox(width: 4),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w500,
                    color: palette.textMuted,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              Flexible(
                child: Text(
                  total,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11,
                    color: palette.textMuted,
                    fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            rate,
            style: TextStyle(
              fontSize: 16,
              fontWeight: FontWeight.w700,
              color: palette.textPrimary,
              fontFeatures: const <FontFeature>[FontFeature.tabularFigures()],
            ),
          ),
        ],
      ),
    );
  }
}

class _TrafficChartPainter extends CustomPainter {
  const _TrafficChartPainter({
    required this.samples,
    required this.revision,
    required this.downloadColor,
    required this.uploadColor,
    required this.gridColor,
  });

  final List<PortaTrafficSample> samples;
  final int revision;
  final Color downloadColor;
  final Color uploadColor;
  final Color gridColor;

  @override
  void paint(Canvas canvas, Size size) {
    final gridPaint = Paint()
      ..color = gridColor.withValues(alpha: 0.6)
      ..strokeWidth = 1;
    for (var i = 1; i <= 3; i++) {
      final y = size.height * (i / 4);
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }

    if (samples.length < 2) {
      final baselinePaint = Paint()
        ..color = downloadColor.withValues(alpha: 0.25)
        ..strokeWidth = 1.5;
      canvas.drawLine(
        Offset(0, size.height - 2),
        Offset(size.width, size.height - 2),
        baselinePaint,
      );
      return;
    }

    var maxVal = 1024.0;
    var hasDown = false;
    var hasUp = false;
    for (final s in samples) {
      if (s.downloadRate > 0) hasDown = true;
      if (s.uploadRate > 0) hasUp = true;
      final d = s.downloadRate.toDouble();
      final u = s.uploadRate.toDouble();
      if (d > maxVal) maxVal = d;
      if (u > maxVal) maxVal = u;
    }
    maxVal *= 1.15;

    _drawSeries(canvas, size, maxVal, downloadColor, isDownload: true, hasArea: hasDown);
    _drawSeries(canvas, size, maxVal, uploadColor, isDownload: false, hasArea: hasUp);
  }

  void _drawSeries(
    Canvas canvas,
    Size size,
    double maxVal,
    Color color, {
    required bool isDownload,
    required bool hasArea,
  }) {
    final n = samples.length;
    final stepX = size.width / math.max(1, n - 1);
    final usableHeight = size.height - 10;

    double yFor(int index) {
      final raw = isDownload
          ? samples[index].downloadRate.toDouble()
          : samples[index].uploadRate.toDouble();
      final normalized = (raw / maxVal).clamp(0.0, 1.0);
      return size.height - 4 - normalized * usableHeight;
    }

    var prevX = 0.0;
    var prevY = yFor(0);
    final stroke = Path()..moveTo(prevX, prevY);
    for (var i = 1; i < n; i++) {
      final x = i * stepX;
      final y = yFor(i);
      final midX = (prevX + x) * 0.5;
      stroke.cubicTo(midX, prevY, midX, y, x, y);
      prevX = x;
      prevY = y;
    }

    if (hasArea) {
      final fill = Path.from(stroke)
        ..lineTo(prevX, size.height)
        ..lineTo(0, size.height)
        ..close();
      final fillPaint = Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: <Color>[
            color.withValues(alpha: 0.24),
            color.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));
      canvas.drawPath(fill, fillPaint);
    }

    final linePaint = Paint()
      ..color = color
      ..strokeWidth = 2
      ..style = PaintingStyle.stroke
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round;
    canvas.drawPath(stroke, linePaint);
  }

  @override
  bool shouldRepaint(covariant _TrafficChartPainter oldDelegate) {
    if (revision != 0 || oldDelegate.revision != 0) {
      return oldDelegate.revision != revision ||
          oldDelegate.downloadColor != downloadColor ||
          oldDelegate.uploadColor != uploadColor ||
          oldDelegate.gridColor != gridColor;
    }
    return oldDelegate.samples != samples ||
        oldDelegate.downloadColor != downloadColor ||
        oldDelegate.uploadColor != uploadColor ||
        oldDelegate.gridColor != gridColor;
  }
}
