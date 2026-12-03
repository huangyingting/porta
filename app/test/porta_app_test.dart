import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:porta_app/main.dart';
import 'package:porta_app/models/porta_models.dart';
import 'package:porta_app/services/porta_backend.dart';
import 'package:porta_app/services/porta_controller.dart';

class _FakeBackend extends PortaBackend {
  final _snapCtrl = StreamController<PortaSnapshot>.broadcast();
  final _trafficCtrl = StreamController<PortaTrafficSample>.broadcast();

  PortaSnapshot state = const PortaSnapshot(
    platform: 'linux',
    version: '0.1.47',
    selectedProfileId: 'p1',
    status: 'Disconnected',
    detail: 'Choose a profile to connect securely.',
    tone: PortaTone.offline,
    profiles: <PortaProfile>[
      PortaProfile(
        id: 'p1',
        name: 'Tokyo Edge',
        serverUrl: 'https://jp.porta.example:443',
        manifestSources: <String>['https://fleet.porta.example/manifest'],
        bypassChina: true,
        transport: 'auto',
        selected: true,
      ),
    ],
    activity: <String>[
      '12:00:01 Porta service started',
      '12:00:02 Loaded manifest fleet (3 nodes)',
      '12:00:03 Error: test timeout on probe',
    ],
  );

  @override
  String get platformName => 'linux';

  @override
  bool get supportsConnectAtLogin => true;

  @override
  Stream<PortaSnapshot> get snapshots => _snapCtrl.stream;

  @override
  Stream<PortaTrafficSample> get traffic => _trafficCtrl.stream;

  @override
  Future<void> initialize() async {}

  @override
  Future<PortaSnapshot> fetchSnapshot() async => state;

  @override
  Future<PortaSnapshot> selectProfile(String id) async {
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: state.profiles
          .map(
            (p) => PortaProfile(
              id: p.id,
              name: p.name,
              serverUrl: p.serverUrl,
              manifestSources: p.manifestSources,
              bypassChina: p.bypassChina,
              transport: p.transport,
              selected: p.id == id,
              active: p.active,
            ),
          )
          .toList(),
      selectedProfileId: id,
      activeProfileId: state.activeProfileId,
      status: state.status,
      detail: state.detail,
      tone: state.tone,
      activity: state.activity,
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<PortaSnapshot> saveProfile(ProfileDraft draft) async {
    final created = PortaProfile(
      id: draft.id.isEmpty ? 'p${state.profiles.length + 1}' : draft.id,
      name: draft.name,
      serverUrl: draft.serverUrl,
      backupServers: draft.backupServers,
      bypassChina: draft.bypassChina ?? false,
      transport: draft.transport,
      allowLan: draft.allowLan,
      connectAtLogin: draft.connectAtLogin,
      relay: draft.relay,
      selected: true,
    );
    final updated = <PortaProfile>[
      ...state.profiles.where((p) => p.id != created.id),
      created,
    ];
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: updated,
      selectedProfileId: created.id,
      status: state.status,
      detail: state.detail,
      tone: state.tone,
      activity: state.activity,
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<PortaSnapshot> deleteProfile(String id) async {
    final updated = state.profiles.where((p) => p.id != id).toList();
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: updated,
      selectedProfileId: updated.isEmpty ? '' : updated.first.id,
      status: state.status,
      detail: state.detail,
      tone: state.tone,
      activity: state.activity,
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<PortaSnapshot> connect(String id) async {
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: state.profiles
          .map(
            (p) => PortaProfile(
              id: p.id,
              name: p.name,
              serverUrl: p.serverUrl,
              manifestSources: p.manifestSources,
              bypassChina: p.bypassChina,
              transport: p.transport,
              selected: p.id == id,
              active: p.id == id,
            ),
          )
          .toList(),
      selectedProfileId: id,
      activeProfileId: id,
      status: 'Connected',
      detail: 'Protected via HTTP/3 (QUIC)',
      tone: PortaTone.connected,
      running: true,
      connected: true,
      address: '10.200.0.2',
      transport: 'h3',
      mtu: 1280,
      connectedAt: DateTime.now().toUtc().toIso8601String(),
      activity: state.activity,
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<PortaSnapshot> disconnect() async {
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: state.profiles,
      selectedProfileId: state.selectedProfileId,
      status: 'Disconnected',
      detail: 'Choose a profile to connect securely.',
      tone: PortaTone.offline,
      activity: state.activity,
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<PortaSnapshot> restoreNetwork() async => state;

  @override
  Future<PortaSnapshot> signInNetwork() async => state;

  @override
  Future<PortaSnapshot> clearActivity() async {
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: state.profiles,
      selectedProfileId: state.selectedProfileId,
      status: state.status,
      detail: state.detail,
      tone: state.tone,
      activity: const <String>[],
    );
    _snapCtrl.add(state);
    return state;
  }

  @override
  Future<String> exportActivityLog(String content) async =>
      '/tmp/porta-activity.log';

  void emitTraffic(int down, int up) {
    _trafficCtrl.add(
      PortaTrafficSample(
        timestamp: DateTime.now(),
        bytesUploaded: up * 10,
        bytesDownloaded: down * 10,
        uploadRate: up,
        downloadRate: down,
      ),
    );
  }

  @override
  void dispose() {
    _snapCtrl.close();
    _trafficCtrl.close();
  }
}

void main() {
  test('ParsedProfileUri parses fleet, bypass_china, backups and transport', () {
    final parsed = ParsedProfileUri.tryParse(
      'porta://profile?server=https://gw.example.com:443&backup=https://b1.example.com'
      '&manifest=https://cdn.example.com/m&token=secret123&transport=ws&bypass_china=1&name=Global',
    );
    expect(parsed, isNotNull);
    expect(parsed!.name, 'Global');
    expect(parsed.serverUrl, 'https://gw.example.com:443');
    expect(parsed.backupServers, <String>['https://b1.example.com']);
    expect(parsed.manifestSources, <String>['https://cdn.example.com/m']);
    expect(parsed.token, 'secret123');
    expect(parsed.transport, 'ws');
    expect(parsed.bypassChina, isTrue);

    expect(ParsedProfileUri.tryParse('https://example.com'), isNull);
  });

  test('format helpers format bytes, rates, and durations cleanly', () {
    expect(formatBytes(0), '0 B');
    expect(formatBytes(1536), '1.5 KB');
    expect(formatRate(2 * 1024 * 1024), '2.0 MB/s');
    expect(formatDuration(const Duration(minutes: 4, seconds: 9)), '04:09');
    expect(
      formatDuration(const Duration(hours: 1, minutes: 2, seconds: 3)),
      '01:02:03',
    );
  });

  testWidgets('PortaApp connects, toggles language, filters & clears activity',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(520, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    final controller = PortaController(backend: backend);

    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.text('Porta'), findsOneWidget);
    expect(find.textContaining('Tokyo Edge'), findsWidgets);
    expect(find.text('Fleet Auto'), findsWidgets);
    expect(find.text('China Direct'), findsWidgets);

    // Connect via primary hero button.
    await tester.tap(find.widgetWithText(FilledButton, 'Connect'));
    await tester.pumpAndSettle();
    expect(find.text('Connected'), findsWidgets);
    expect(find.text('10.200.0.2'), findsOneWidget);
    expect(find.text('MTU 1280'), findsOneWidget);

    // Stream live traffic samples.
    backend.emitTraffic(512 * 1024, 128 * 1024);
    backend.emitTraffic(1024 * 1024, 256 * 1024);
    await tester.pumpAndSettle();
    expect(find.text('1.0 MB/s'), findsOneWidget);

    // Verify Profiles tab shows uniform rounded ProfileCard.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Profiles'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Tokyo Edge'), findsOneWidget);

    // Toggle to Chinese UI.
    await tester.tap(find.text('中'));
    await tester.pumpAndSettle();
    expect(find.text('安全隧道'), findsOneWidget);

    // Toggle back to English and inspect Activity tab with filter + 2-step clear.
    await tester.tap(find.text('EN'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Activity'));
    await tester.pumpAndSettle();

    expect(find.textContaining('Loaded manifest fleet'), findsOneWidget);
    await tester.tap(find.text('Issues'));
    await tester.pumpAndSettle();
    expect(find.textContaining('Error: test timeout'), findsOneWidget);
    expect(find.textContaining('Loaded manifest fleet'), findsNothing);

    await tester.tap(find.text('All'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Clear'));
    await tester.pumpAndSettle();
    expect(find.text('Tap again to clear'), findsOneWidget);
    await tester.tap(find.text('Tap again to clear'));
    await tester.pumpAndSettle();
    expect(find.text('No activity recorded yet.'), findsOneWidget);

    controller.dispose();
  });
}
