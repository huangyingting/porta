import 'dart:async';
import 'dart:io';

import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:porta_app/l10n/strings.dart';
import 'package:porta_app/main.dart';
import 'package:porta_app/models/porta_models.dart';
import 'package:porta_app/services/account_service.dart';
import 'package:porta_app/services/app_lock_service.dart';
import 'package:porta_app/services/app_preferences.dart';
import 'package:porta_app/services/diagnostics.dart';
import 'package:porta_app/services/gateway_prober.dart';
import 'package:porta_app/services/notification_service.dart';
import 'package:porta_app/services/porta_backend.dart';
import 'package:porta_app/services/porta_controller.dart';
import 'package:porta_app/services/profile_backup.dart';
import 'package:porta_app/services/update_checker.dart';
import 'package:porta_app/theme/porta_theme.dart';
import 'package:porta_app/theme/responsive.dart';
import 'package:porta_app/widgets/porta_select_field.dart';
import 'package:porta_app/widgets/profile_card.dart';
import 'package:porta_app/widgets/profile_editor_sheet.dart';
import 'package:porta_app/widgets/security_backup_dialog.dart';
import 'package:porta_app/widgets/settings_view.dart';
import 'package:porta_app/widgets/status_hero_card.dart';

class _FakeBackend extends PortaBackend {
  final _snapCtrl = StreamController<PortaSnapshot>.broadcast();
  final _trafficCtrl = StreamController<PortaTrafficSample>.broadcast();

  PortaSnapshot state = const PortaSnapshot(
    platform: 'linux',
    version: '0.1.94',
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
              backupServers: p.backupServers,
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
      '&manifest=https://cdn.example.com/m&token=secret123&transport=ws&bypass_china=1'
      '&evasion=aggressive&tls_ech=require&ech_config=QUFBQQ==&name=Global',
    );
    expect(parsed, isNotNull);
    expect(parsed!.name, 'Global');
    expect(parsed.serverUrl, 'https://gw.example.com:443');
    expect(parsed.backupServers, <String>['https://b1.example.com']);
    expect(parsed.manifestSources, <String>['https://cdn.example.com/m']);
    expect(parsed.token, 'secret123');
    expect(parsed.transport, 'ws');
    expect(parsed.bypassChina, isTrue);
    expect(parsed.evasion, 'aggressive');
    expect(parsed.tlsEch, 'require');
    expect(parsed.echConfig, 'QUFBQQ==');

    expect(ParsedProfileUri.tryParse('https://example.com'), isNull);
  });

  test('normalizeEvasion, normalizeTlsEch and PortaSnapshot evasionTelemetry parse cleanly', () {
    expect(normalizeEvasion(''), 'auto');
    expect(normalizeEvasion('AGGRESSIVE'), 'aggressive');
    expect(normalizeEvasion('disabled'), 'off');
    expect(normalizeEvasion('custom'), 'custom');
    expect(normalizeTlsEch(''), 'auto');
    expect(normalizeTlsEch('strict'), 'require');
    expect(normalizeTlsEch('off'), 'off');

    final snap = PortaSnapshot.fromJson(<String, dynamic>{
      'status': 'Connected',
      'tone': 'connected',
      'connected': true,
      'evasionTelemetry': <String, dynamic>{
        'tlsFragmentedHandshakes': 3,
        'tlsAutoEscalations': 1,
        'quicDecoyHandshakes': 2,
        'quicAutoEscalations': 0,
        'echHandshakes': 4,
        'echFallbacks': 0,
        'dohFragmentRetries': 1,
        'activeTlsEscalations': 1,
        'activeQuicEscalations': 0,
      },
    });
    expect(snap.evasionTelemetry, isNotNull);
    expect(snap.evasionTelemetry!.totalEvadedHandshakes, 5);
    expect(snap.evasionTelemetry!.totalAutoEscalations, 1);
    expect(snap.evasionTelemetry!.echHandshakes, 4);
    expect(snap.evasionTelemetry!.hasActivity, isTrue);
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
    // Connect tab must NOT duplicate the full ProfileCard list (zero redundancy).
    expect(find.byType(ProfileCard), findsNothing);

    // Connect via primary hero button.
    await tester.tap(find.widgetWithText(FilledButton, 'Connect'));
    await tester.pumpAndSettle();
    expect(find.text('Connected'), findsWidgets);
    expect(find.text('10.200.0.2'), findsOneWidget);
    expect(find.text('MTU 1280'), findsOneWidget);

    // Stream live traffic samples via local ValueNotifier without rebuilding whole app.
    backend.emitTraffic(512 * 1024, 128 * 1024);
    backend.emitTraffic(1024 * 1024, 256 * 1024);
    await tester.pumpAndSettle();
    expect(find.text('1.0 MB/s'), findsOneWidget);

    // Verify Profiles tab is the single authoritative home for ProfileCard.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Profiles'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(ProfileCard), findsOneWidget);
    expect(find.text('Tokyo Edge'), findsOneWidget);

    // Open Settings tab, toggle language to Chinese and back to English.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Settings'),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.text('中'));
    await tester.pumpAndSettle();
    expect(find.text('设置'), findsWidgets);

    await tester.tap(find.text('EN'));
    await tester.pumpAndSettle();
    // Open secondary Connection Log screen from Settings and verify filter + 2-step clear.
    await tester.ensureVisible(find.text('Connection Log'));
    await tester.tap(find.text('Connection Log'));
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

  test('normalizeTransport and normalizeBrowser canonicalize aliases safely', () {
    expect(normalizeTransport('HTTP3'), 'h3');
    expect(normalizeTransport('quic'), 'h3');
    expect(normalizeTransport('http/2'), 'h2');
    expect(normalizeTransport('prefer-h2'), 'prefer-h2');
    expect(normalizeTransport('prefer_h2'), 'prefer-h2');
    expect(normalizeTransport('WebSocket'), 'ws');
    expect(normalizeTransport('unknown-proto'), 'auto');

    expect(normalizeBrowser('Chrome'), 'chrome');
    expect(normalizeBrowser('Edge'), 'edge');
    expect(normalizeBrowser('FIREFOX'), 'firefox');
    expect(normalizeBrowser('safari'), 'auto');

    final parsed = ParsedProfileUri.tryParse(
      'porta://profile?server=https://gw.example.com&token=tok&transport=WebSocket&ech=require',
    );
    expect(parsed, isNotNull);
    expect(parsed!.transport, 'ws');
    expect(parsed.tlsEch, 'require');

    final promoted = ParsedProfileUri.tryParse(
      'porta://profile?server=https://gw.example.com&token=tok&ech_config=AAT%2BDQAA',
    );
    expect(promoted, isNotNull);
    expect(promoted!.tlsEch, 'auto');
    expect(promoted.echConfig, 'AAT+DQAA');

    final disabled = ParsedProfileUri.tryParse(
      'porta://profile?server=https://gw.example.com&token=tok&evasion=off&ech_config=AAT%2BDQAA',
    );
    expect(disabled, isNotNull);
    expect(disabled!.evasion, 'off');
    expect(disabled.tlsEch, 'off');

    // Malformed percent-encoding returns null instead of throwing FormatException.
    expect(ParsedProfileUri.tryParse('porta://profile?name=%FF&token=tok'), isNull);

    // Per-gateway origin=IP:PORT relay mappings do not pollute single-relay field.
    final mappedRelay = ParsedProfileUri.tryParse(
      'porta://profile?server=https://gw.example.com&token=tok&relay=https://gw.example.com=203.0.113.4:443',
    );
    expect(mappedRelay, isNotNull);
    expect(mappedRelay!.relay, isEmpty);
  });

  test('PortaController tracks overlapping busy ops and tolerates early dispose',
      () async {
    final first = Completer<PortaSnapshot>();
    final second = Completer<PortaSnapshot>();
    var calls = 0;

    final backend = _SlowBackend(
      onConnect: () {
        calls++;
        return calls == 1 ? first.future : second.future;
      },
    );
    final controller = PortaController(backend: backend);
    await controller.start();

    final f1 = controller.connectProfile('p1');
    final f2 = controller.connectProfile('p1');
    expect(controller.busy, isTrue);

    first.complete(backend.state);
    await f1;
    expect(controller.busy, isTrue);

    second.complete(backend.state);
    await f2;
    expect(controller.busy, isFalse);

    // Disposing while an async operation is still pending must not throw.
    final pending = Completer<PortaSnapshot>();
    final backend2 = _SlowBackend(onConnect: () => pending.future);
    final controller2 = PortaController(backend: backend2);
    await controller2.start();
    final inflight = controller2.connectProfile('p1');
    controller2.dispose();
    pending.complete(backend2.state);
    await inflight;

    controller.dispose();
  });

  testWidgets('ProfileEditorSheet normalizes URI transport and shows inline save error',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(520, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    String? lastError;
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: false,
            supportsQrScan: false,
            onScanQr: () async => null,
            getError: () => lastError,
            onSave: (_) async {
              lastError = 'Invalid access token format';
              return false;
            },
          ),
        ),
      ),
    );

    await tester.enterText(
      find.byType(TextField).first,
      'porta://profile?server=https://edge.example.com&token=abc&transport=WebSocket&bypass_china=1&name=Edge',
    );
    await tester.tap(find.text('Apply Link'));
    await tester.pumpAndSettle();

    expect(find.text('WebSocket (CDN Rescue)'), findsOneWidget);
    // Secret token must not appear unobscured in the visible quick-setup or server URL text fields.
    expect(find.textContaining('token=abc'), findsNothing);

    await tester.ensureVisible(
      find.widgetWithText(FilledButton, 'Save Profile'),
    );
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(find.text('Invalid access token format'), findsOneWidget);
  });

  test('ParsedProfileUri validates version/thumbprint and preserves fine-grained evasion', () {
    expect(
      ParsedProfileUri.tryParse(
        'porta://profile?v=2&server=https://gw.example.com&token=tok',
      ),
      isNull,
    );
    expect(
      ParsedProfileUri.tryParse(
        'porta://profile?v=1&server=https://gw.example.com&token=tok&thumbprint=not-hex',
      ),
      isNull,
    );
    final fineGrained = ParsedProfileUri.tryParse(
      'porta://profile?v=1&server=https://gw.example.com&token=tok'
      '&tls_fragment=sni&tls_sni_mode=hex_punycode&tls_padding=256&quic_evasion=ack_prefix',
    );
    expect(fineGrained, isNotNull);
    expect(fineGrained!.evasion, 'custom');

    final synced = ParsedProfileUri.syncFormOverrides(
      'porta://profile?v=1&server=https://gw.example.com&token=tok'
      '&tls_fragment=sni&tls_sni_mode=hex_punycode&tls_padding=256&quic_evasion=ack_prefix',
      name: 'Custom',
      backupServers: const <String>[],
      transport: 'auto',
      token: 'tok',
      allowLan: false,
      bypassChina: false,
      relay: '',
      browser: 'auto',
      evasion: 'custom',
      tlsEch: 'auto',
      echConfig: '',
    );
    final syncedParams = Uri.parse(synced).queryParameters;
    expect(syncedParams['tls_fragment'], 'sni');
    expect(syncedParams['tls_sni_mode'], 'hex_punycode');
    expect(syncedParams['tls_padding'], '256');
    expect(syncedParams['quic_evasion'], 'ack_prefix');

    // Switching from custom back to auto must clear stale fine-grained params.
    final backToAuto = ParsedProfileUri.syncFormOverrides(
      synced,
      name: 'Custom',
      backupServers: const <String>[],
      transport: 'auto',
      token: 'tok',
      allowLan: false,
      bypassChina: false,
      relay: '',
      browser: 'auto',
      evasion: 'auto',
      tlsEch: 'auto',
      echConfig: '',
    );
    final autoParams = Uri.parse(backToAuto).queryParameters;
    expect(autoParams.containsKey('tls_fragment'), isFalse);
    expect(autoParams.containsKey('tls_sni_mode'), isFalse);
    expect(autoParams.containsKey('tls_padding'), isFalse);
    expect(autoParams.containsKey('quic_evasion'), isFalse);
  });

  testWidgets('ProfileCard renders Connecting instead of Connected while establishing',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(520, 960);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'linux',
      selectedProfileId: 'p1',
      activeProfileId: 'p1',
      status: 'Connecting',
      detail: 'Establishing a secure tunnel...',
      tone: PortaTone.warning,
      running: true,
      connected: false,
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Tokyo Edge',
          serverUrl: 'https://jp.porta.example:443',
          selected: true,
          active: true,
        ),
      ],
    );
    final controller = PortaController(backend: backend);

    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pump(const Duration(milliseconds: 200));

    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Profiles'),
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.text('Connecting'), findsOneWidget);
    expect(find.text('Connected'), findsNothing);
    controller.dispose();
  });

  test('PortaController re-initializes and subscribes on refresh after startup failure',
      () async {
    var initAttempts = 0;
    final backend = _FlakyInitBackend(
      onInitialize: () async {
        initAttempts++;
        if (initAttempts == 1) {
          throw const PortaBackendException(
            'Daemon starting up',
            isServiceUnavailable: true,
          );
        }
      },
    );

    final controller = PortaController(backend: backend);
    await controller.start();

    expect(initAttempts, 1);
    expect(controller.serviceUnavailable, isTrue);
    expect(controller.errorMessage, 'Daemon starting up');

    // Retry via refresh() must re-run initialize() and attach live streams.
    await controller.refresh();
    expect(initAttempts, 2);
    expect(controller.serviceUnavailable, isFalse);
    expect(controller.errorMessage, isNull);
    expect(controller.snapshot.profiles, isNotEmpty);

    // Live traffic stream must be subscribed after recovery.
    backend.emitTraffic(4096, 1024);
    await Future<void>.delayed(Duration.zero);
    expect(controller.trafficHistory, hasLength(1));
    expect(controller.trafficHistory.first.downloadRate, 4096);

    controller.dispose();
  });

  test('ParsedProfileUri.syncFormOverrides updates edited fields while preserving fleet secrets', () {
    const imported =
        'porta://profile?server=https://gw.example.com:443'
        '&manifest=https://cdn.example.com/m'
        '&manifest_key=pub123&manifest_secret=sec456'
        '&doh=https://dns.example.com/dns-query'
        '&relay=https://gw.example.com:443=198.51.100.2:443'
        '&token=oldtok&name=OldName&transport=h3&bypass_china=0';
    final synced = ParsedProfileUri.syncFormOverrides(
      imported,
      name: 'Edited Name',
      backupServers: const <String>['https://bk1.example.com'],
      transport: 'ws',
      token: 'newtok',
      allowLan: true,
      bypassChina: true,
      relay: '',
      browser: 'firefox',
      evasion: 'aggressive',
      tlsEch: 'require',
      echConfig: 'QUFBQQ==',
    );
    final uri = Uri.parse(synced);
    expect(uri.queryParameters['manifest_key'], 'pub123');
    expect(uri.queryParameters['manifest_secret'], 'sec456');
    expect(uri.queryParameters['doh'], 'https://dns.example.com/dns-query');
    expect(
      uri.queryParametersAll['relay'],
      <String>['https://gw.example.com:443=198.51.100.2:443'],
    );
    expect(uri.queryParameters['name'], 'Edited Name');
    expect(uri.queryParameters['token'], 'newtok');
    expect(uri.queryParameters['backup'], 'https://bk1.example.com');
    expect(uri.queryParameters['transport'], 'ws');
    expect(uri.queryParameters['allow_lan'], '1');
    expect(uri.queryParameters['bypass_china'], '1');
    expect(uri.queryParameters['browser'], 'firefox');
    expect(uri.queryParameters['evasion'], 'aggressive');
    expect(uri.queryParameters['tls_ech'], 'require');
    expect(uri.queryParameters['ech_config'], 'QUFBQQ==');

    // Empty token/name arguments must preserve embedded credentials in the URI.
    final preservedCreds = ParsedProfileUri.syncFormOverrides(
      imported,
      name: '',
      backupServers: const <String>[],
      transport: 'auto',
      token: '',
      allowLan: false,
      bypassChina: false,
      relay: '',
      browser: 'auto',
      evasion: 'auto',
      tlsEch: 'auto',
      echConfig: '',
    );
    final preservedUri = Uri.parse(preservedCreds);
    expect(preservedUri.queryParameters['token'], 'oldtok');
    expect(preservedUri.queryParameters['name'], 'OldName');
  });

  test('PortaController ignores stale refresh snapshots and guards disconnecting state', () async {
    final slowFetch = Completer<PortaSnapshot>();
    var fetchCount = 0;
    final backend = _StaleRefreshBackend(
      onFetch: (fallback) {
        fetchCount++;
        if (fetchCount == 2) {
          return slowFetch.future;
        }
        return Future<PortaSnapshot>.value(fallback);
      },
    );
    final controller = PortaController(backend: backend);
    await controller.start();

    final staleSnapshot = backend.state;
    final refreshFuture = controller.refresh();
    await controller.connectProfile('p1');
    expect(controller.snapshot.connected, isTrue);

    slowFetch.complete(staleSnapshot);
    await refreshFuture;
    expect(controller.snapshot.connected, isTrue);

    // While disconnecting=true, togglePrimaryConnection must be a no-op.
    backend.state = PortaSnapshot(
      platform: 'macos',
      version: backend.state.version,
      profiles: backend.state.profiles,
      selectedProfileId: 'p1',
      status: 'Disconnecting',
      tone: PortaTone.working,
      disconnecting: true,
    );
    await controller.refresh();
    expect(controller.snapshot.disconnecting, isTrue);
    await controller.togglePrimaryConnection();
    expect(controller.snapshot.connected, isFalse);
    expect(controller.snapshot.disconnecting, isTrue);

    controller.dispose();
  });

  test('PortaLayout classifies phone, tablet portrait, and tablet landscape widths', () {
    expect(PortaLayout.ofWidth(390), PortaLayoutClass.compact);
    expect(PortaLayout.ofWidth(719), PortaLayoutClass.compact);
    expect(PortaLayout.ofWidth(720), PortaLayoutClass.medium);
    expect(PortaLayout.ofWidth(768), PortaLayoutClass.medium);
    expect(PortaLayout.ofWidth(1079), PortaLayoutClass.medium);
    expect(PortaLayout.ofWidth(1080), PortaLayoutClass.expanded);
    expect(PortaLayout.ofWidth(1280), PortaLayoutClass.expanded);

    expect(PortaLayout.profileGridColumns(520), 1);
    expect(PortaLayout.profileGridColumns(600), 2);
    expect(PortaLayout.profileGridColumns(1000), 3);

    expect(PortaLayout.useTwoPaneOverview(680), isFalse);
    expect(PortaLayout.useTwoPaneOverview(840), isTrue);

    expect(PortaLayout.useDialogEditor(520), isFalse);
    expect(PortaLayout.useDialogEditor(768), isTrue);
  });

  testWidgets('Tablet portrait uses NavigationRail, 2-column profile grid, and Dialog editor',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(768, 1024);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'ios',
      selectedProfileId: 'p1',
      status: 'Disconnected',
      detail: 'Choose a profile to connect securely.',
      tone: PortaTone.offline,
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Tokyo Edge',
          serverUrl: 'https://jp.porta.example:443',
          selected: true,
        ),
        PortaProfile(
          id: 'p2',
          name: 'Singapore Core',
          serverUrl: 'https://sg.porta.example:443',
        ),
      ],
    );
    final controller = PortaController(backend: backend);

    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    final rail = tester.widget<NavigationRail>(find.byType(NavigationRail));
    expect(rail.extended, isFalse);

    // Unified Home workspace shows 2-column ProfileCard grid directly with no duplicate Profiles tab.
    expect(
      find.descendant(
        of: find.byType(NavigationRail),
        matching: find.text('Profiles'),
      ),
      findsNothing,
    );
    final cards = find.byType(ProfileCard);
    expect(cards, findsNWidgets(2));
    final firstPos = tester.getTopLeft(cards.at(0));
    final secondPos = tester.getTopLeft(cards.at(1));
    expect(secondPos.dx, greaterThan(firstPos.dx));
    expect((secondPos.dy - firstPos.dy).abs(), lessThan(2.0));

    // Opening Add Profile on tablet uses a centered Dialog instead of a bottom sheet.
    await tester.tap(find.byTooltip('Add Profile').first);
    await tester.pumpAndSettle();
    expect(find.byType(Dialog), findsOneWidget);
    expect(
      tester.widget<ProfileEditorSheet>(find.byType(ProfileEditorSheet)).asDialog,
      isTrue,
    );

    await tester.tap(find.byIcon(Icons.close_rounded));
    await tester.pumpAndSettle();
    expect(find.byType(Dialog), findsNothing);

    controller.dispose();
  });

  testWidgets('Tablet landscape uses extended NavigationRail and two-pane Overview dashboard',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'android',
      selectedProfileId: 'p1',
      status: 'Connected',
      detail: 'HTTP/3 MASQUE active',
      tone: PortaTone.connected,
      connected: true,
      running: true,
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Tokyo Edge',
          serverUrl: 'https://jp.porta.example:443',
          selected: true,
          active: true,
        ),
        PortaProfile(
          id: 'p2',
          name: 'Hong Kong Relay',
          serverUrl: 'https://hk.porta.example:443',
        ),
      ],
      activity: <String>[
        'Connected over HTTP/3 to jp.porta.example',
        'Routing: full tunnel with China direct bypass',
      ],
    );
    final controller = PortaController(backend: backend);

    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pump(const Duration(milliseconds: 200));

    expect(find.byType(NavigationRail), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    final rail = tester.widget<NavigationRail>(find.byType(NavigationRail));
    expect(rail.extended, isTrue);

    // Overview renders StatusHeroCard on the left pane and ProfileCard on the right pane.
    final heroPos = tester.getTopLeft(find.byType(StatusHeroCard));
    final firstProfilePos = tester.getTopLeft(find.byType(ProfileCard).first);
    expect(firstProfilePos.dx, greaterThan(heroPos.dx + 250));

    // Activity tab renders cleanly on wide screens without overflow.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationRail),
        matching: find.text('Activity'),
      ),
    );
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.textContaining('Connected over HTTP/3'), findsOneWidget);

    controller.dispose();
  });

  testWidgets('Incoming porta:// deep link opens pre-filled ProfileEditorSheet without auto-saving',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(768, 1024);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    final controller = PortaController(backend: backend);
    await tester.pumpWidget(
      PortaApp(
        controller: controller,
        initialProfileUri:
            'porta://profile?v=1&name=DeepLinkNode&server=https://dl.porta.example:443&token=secret-link-token&bypass_china=1',
      ),
    );
    await tester.pumpAndSettle();

    expect(find.byType(ProfileEditorSheet), findsOneWidget);
    expect(find.text('DeepLinkNode'), findsOneWidget);
    expect(find.text('https://dl.porta.example:443'), findsOneWidget);
    // Visible quick-link field must show a redacted porta:// URI, and the token must stay obscured.
    expect(find.textContaining('porta://profile?v=1'), findsOneWidget);
    final tokenFields = tester.widgetList<EditableText>(
      find.textContaining('secret-link-token'),
    );
    expect(tokenFields, hasLength(1));
    expect(tokenFields.single.obscureText, isTrue);
    expect(backend.state.profiles.any((p) => p.name == 'DeepLinkNode'), isFalse);

    controller.dispose();
  });

  testWidgets('Android per-app split tunneling picker filters apps and saves appMode/apps',
      (WidgetTester tester) async {
    ProfileDraft? savedDraft;
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: false,
            supportsQrScan: true,
            supportsPerAppSplitTunnel: true,
            supportsBrowserFingerprint: false,
            onScanQr: () async => null,
            onListInstalledApps: () async => const <InstalledAppInfo>[
              InstalledAppInfo(packageName: 'com.tencent.mm', label: 'WeChat'),
              InstalledAppInfo(packageName: 'com.android.chrome', label: 'Chrome'),
            ],
            onSave: (draft) async {
              savedDraft = draft;
              return true;
            },
            existing: const PortaProfile(
              id: 'p1',
              name: 'Tokyo',
              serverUrl: 'https://jp.porta.example:443',
              appMode: 'except',
              apps: <String>[],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    // Open searchable app picker, filter for WeChat, check it, confirm, and save.
    await tester.ensureVisible(find.text('Choose apps'));
    await tester.tap(find.text('Choose apps'));
    await tester.pumpAndSettle();

    expect(find.text('WeChat'), findsOneWidget);
    expect(find.text('Chrome'), findsOneWidget);

    await tester.enterText(find.byType(TextField).last, 'wechat');
    await tester.pumpAndSettle();
    expect(find.text('WeChat'), findsOneWidget);
    expect(find.text('Chrome'), findsNothing);

    await tester.tap(find.text('WeChat'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Done (1)'));
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(savedDraft, isNotNull);
    expect(savedDraft!.appMode, 'except');
    expect(savedDraft!.apps, <String>['com.tencent.mm']);
  });

  testWidgets('StatusHeroCard shows active exit and gateway prober displays RTT & reorders preferred exit',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'linux',
      selectedProfileId: 'p1',
      activeProfileId: 'p1',
      status: 'Connected',
      detail: 'HTTP/3 MASQUE active',
      tone: PortaTone.connected,
      connected: true,
      running: true,
      connectedServer: 'https://jp.porta.example:443',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Asia Fleet',
          serverUrl: 'https://sg.porta.example:443',
          backupServers: <String>['https://jp.porta.example:443'],
          selected: true,
          active: true,
        ),
      ],
    );
    final controller = PortaController(
      backend: backend,
      gatewayProber: GatewayProber(
        probeEndpoint: (url, _) async => GatewayProbeResult(
          url: url,
          host: Uri.parse(url).host,
          latencyMs: url.contains('jp.') ? 38 : 112,
          reachable: true,
        ),
      ),
    );

    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pump(const Duration(milliseconds: 200));

    // Active connected gateway host pill (with region badge) appears in StatusHeroCard.
    expect(
      find.descendant(
        of: find.byType(StatusHeroCard),
        matching: find.text('JP · jp.porta.example:443'),
      ),
      findsOneWidget,
    );

    // Run latency probe via Ping button and verify RTT pill on ProfileCard.
    await tester.tap(find.text('Ping'));
    await tester.pump(const Duration(milliseconds: 200));
    expect(find.text('112 ms'), findsOneWidget);

    // Open Exits dialog and promote jp.porta.example:443 as primary exit.
    await tester.tap(find.text('Exits'));
    await tester.pump(const Duration(milliseconds: 200));
    expect(
      find.descendant(
        of: find.byType(StatusHeroCard),
        matching: find.text('38 ms'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(
        of: find.byType(AlertDialog),
        matching: find.textContaining('38 ms'),
      ),
      findsOneWidget,
    );
    await tester.tap(find.text('Prefer'));
    await tester.pump(const Duration(milliseconds: 200));
    expect(backend.state.profiles.first.serverUrl, 'https://jp.porta.example:443');
    expect(
      backend.state.profiles.first.backupServers,
      <String>['https://sg.porta.example:443'],
    );

    controller.dispose();
  });

  test('excludeRoutes and excludeDomains validate and round-trip through porta:// URIs', () {
    expect(isValidExcludeCidr('198.51.100.0/24'), isTrue);
    expect(isValidExcludeCidr('2001:db8::/32'), isTrue);
    expect(isValidExcludeCidr('0.0.0.0/0'), isFalse);
    expect(isValidExcludeCidr('127.0.0.1/32'), isFalse);
    expect(isValidExcludeCidr('not-a-cidr'), isFalse);

    expect(normalizeExcludeDomain('*.Corp.Example.COM.'), 'corp.example.com');
    expect(normalizeExcludeDomain('bank.cn'), 'bank.cn');
    expect(normalizeExcludeDomain('localhost'), isNull);
    expect(normalizeExcludeDomain('198.51.100.1'), isNull);

    final parsed = ParsedProfileUri.tryParse(
      'porta://profile?v=1&server=https://gw.example.com:443&token=tok'
      '&exclude=198.51.100.0/24&exclude_domain=*.Corp.Example.com&exclude_domain=bank.cn',
    );
    expect(parsed, isNotNull);
    expect(parsed!.excludeRoutes, <String>['198.51.100.0/24']);
    expect(parsed.excludeDomains, <String>['corp.example.com', 'bank.cn']);

    final synced = ParsedProfileUri.syncFormOverrides(
      'porta://profile?v=1&server=https://gw.example.com:443&token=tok',
      name: 'Split',
      backupServers: const <String>[],
      transport: 'auto',
      token: 'tok',
      allowLan: false,
      bypassChina: false,
      relay: '',
      browser: 'auto',
      evasion: 'auto',
      tlsEch: 'auto',
      echConfig: '',
      excludeRoutes: const <String>['10.90.0.0/16'],
      excludeDomains: const <String>['intranet.company.com'],
    );
    final reparsed = ParsedProfileUri.tryParse(synced);
    expect(reparsed, isNotNull);
    expect(reparsed!.excludeRoutes, <String>['10.90.0.0/16']);
    expect(reparsed.excludeDomains, <String>['intranet.company.com']);
  });

  testWidgets('UpdateChecker detects newer gateway release and renders dismissible banner',
      (WidgetTester tester) async {
    expect(compareSemver('0.1.77', '0.1.76'), greaterThan(0));
    expect(compareSemver('v0.1.76+1073', '0.1.76'), 0);
    expect(isNewerVersion('0.2.0', '0.1.99'), isTrue);
    expect(isNewerVersion('0.1.75', '0.1.76'), isFalse);

    tester.view.physicalSize = const Size(768, 1024);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    final controller = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (uri, _) async {
          expect(uri.path, '/v1/version');
          return '9.9.9';
        },
      ),
    );
    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pumpAndSettle();

    expect(find.text('Update available: v9.9.9'), findsOneWidget);
    expect(find.text('Download Update'), findsOneWidget);

    await tester.tap(find.byIcon(Icons.close_rounded));
    await tester.pumpAndSettle();
    expect(find.text('Update available: v9.9.9'), findsNothing);

    controller.dispose();
  });

  testWidgets('One-tap Network Diagnostics evaluates checks and redacts secrets',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(768, 1024);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    final controller = PortaController(
      backend: backend,
      gatewayProber: GatewayProber(
        probeEndpoint: (url, _) async => GatewayProbeResult(
          url: url,
          host: Uri.parse(url).host,
          latencyMs: 42,
          reachable: true,
        ),
      ),
      diagnosticsRunner: NetworkDiagnosticsRunner(
        dnsLookup: (_) async => <InternetAddress>[
          InternetAddress('198.51.100.10'),
        ],
      ),
    );
    await tester.pumpWidget(PortaApp(controller: controller));
    await tester.pumpAndSettle();

    await tester.tap(
      find.descendant(
        of: find.byType(NavigationRail),
        matching: find.text('Settings'),
      ),
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('Network Diagnostics'));
    await tester.tap(find.text('Network Diagnostics'));
    await tester.pumpAndSettle();

    expect(
      find.descendant(
        of: find.byType(Dialog),
        matching: find.text('Network Diagnostics'),
      ),
      findsOneWidget,
    );
    expect(find.text('Profile configuration'), findsOneWidget);
    expect(find.text('Gateway reachability'), findsOneWidget);
    expect(find.textContaining('42 ms'), findsOneWidget);
    expect(find.text('DNS resolution'), findsOneWidget);
    expect(find.text('Copy Report'), findsOneWidget);

    final redacted = DiagnosticReport(
      generatedAt: DateTime.utc(2026, 12, 14),
      platform: 'linux',
      version: '1.0.0',
      checks: const <DiagnosticCheck>[
        DiagnosticCheck(
          title: 'Link',
          detail: 'porta://profile?token=supersecret&manifest_secret=abc',
          severity: DiagnosticSeverity.pass,
        ),
      ],
    ).toRedactedText();
    expect(redacted, isNot(contains('supersecret')));
    expect(redacted, isNot(contains('=abc')));
    expect(redacted, contains('token=<redacted>'));

    controller.dispose();
  });

  testWidgets('Apple ProfileEditorSheet edits and persists trustedWifiSsids when On-Demand is enabled',
      (WidgetTester tester) async {
    ProfileDraft? savedDraft;
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: true,
            supportsQrScan: true,
            supportsTrustedWifiSsids: true,
            supportsBrowserFingerprint: false,
            onScanQr: () async => null,
            onSave: (draft) async {
              savedDraft = draft;
              return true;
            },
            existing: const PortaProfile(
              id: 'p1',
              name: 'iPhone Fleet',
              serverUrl: 'https://sg.porta.example:443',
              connectAtLogin: true,
              trustedWifiSsids: <String>['Home-WiFi'],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final ssidField = find.widgetWithText(
      TextFormField,
      'Trusted Wi-Fi SSIDs (auto-pause On-Demand)',
    );
    await tester.ensureVisible(ssidField);
    expect(ssidField, findsOneWidget);
    await tester.enterText(ssidField, 'Home-WiFi\nOffice-5G\nHome-WiFi');
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(savedDraft, isNotNull);
    expect(savedDraft!.trustedWifiSsids, <String>['Home-WiFi', 'Office-5G']);
  });

  test('isValidLocalProxyAddr validates loopback, LAN, IPv6, and bare port addresses', () {
    expect(isValidLocalProxyAddr(''), isTrue);
    expect(isValidLocalProxyAddr('1080'), isTrue);
    expect(isValidLocalProxyAddr('127.0.0.1:1080'), isTrue);
    expect(isValidLocalProxyAddr('0.0.0.0:1080'), isTrue);
    expect(isValidLocalProxyAddr('[::1]:1080'), isTrue);
    expect(isValidLocalProxyAddr('0'), isFalse);
    expect(isValidLocalProxyAddr('80'), isFalse);
    expect(isValidLocalProxyAddr('127.0.0.1:443'), isFalse);
    expect(isValidLocalProxyAddr('0.0.0.0:1023'), isFalse);
    expect(isValidLocalProxyAddr('127.0.0.1:0'), isFalse);
    expect(isValidLocalProxyAddr('127.0.0.1:70000'), isFalse);
    expect(isValidLocalProxyAddr('bad:addr'), isFalse);
    expect(isLoopbackLocalProxyAddr('1080'), isTrue);
    expect(isLoopbackLocalProxyAddr('127.0.0.1:1080'), isTrue);
    expect(isLoopbackLocalProxyAddr('[::1]:1080'), isTrue);
    expect(isLoopbackLocalProxyAddr('0.0.0.0:1080'), isFalse);
    expect(isLoopbackLocalProxyAddr('[::]:1080'), isFalse);
  });

  test('GatewayProber probes more than 12 gateways in bounded concurrent batches', () async {
    var active = 0;
    var maxActive = 0;
    final prober = GatewayProber(
      probeEndpoint: (url, _) async {
        active++;
        if (active > maxActive) maxActive = active;
        await Future<void>.delayed(const Duration(milliseconds: 5));
        active--;
        return GatewayProbeResult(
          url: url,
          host: Uri.parse(url).host,
          latencyMs: 20,
          reachable: true,
        );
      },
    );
    final urls = List<String>.generate(
      18,
      (i) => 'https://gw$i.porta.example:443',
    );
    final results = await prober.probeAll(urls);
    expect(results.length, 18);
    expect(maxActive, lessThanOrEqualTo(8));
  });

  testWidgets('ProfileEditorSheet auto-expands imported bypasses and preserves raw porta:// exclusions',
      (WidgetTester tester) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: false,
            supportsQrScan: false,
            initialProfileUri:
                'porta://profile?v=1&name=Corp&server=https://gw.example.com&token=tok123'
                '&exclude=198.51.100.0/24&exclude_domain=corp.example.com',
            onScanQr: () async => null,
            onSave: (_) async => true,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('198.51.100.0/24'), findsOneWidget);
    expect(find.text('corp.example.com'), findsOneWidget);

    ProfileDraft? rawSaved;
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            key: const ValueKey<String>('raw-paste'),
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: false,
            supportsQrScan: false,
            onScanQr: () async => null,
            onSave: (draft) async {
              rawSaved = draft;
              return true;
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(
      find.widgetWithText(TextFormField, 'Profile Name'),
      'DirectPaste',
    );
    await tester.enterText(
      find.widgetWithText(TextFormField, 'Gateway URL or porta://profile'),
      'porta://profile?v=1&server=https://gw.example.com&token=tok123&exclude=198.51.100.0/24&bypass_china=1',
    );
    await tester.pumpAndSettle();

    await tester.ensureVisible(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(rawSaved, isNotNull);
    expect(rawSaved!.excludeRoutes, isNull);
    expect(rawSaved!.excludeDomains, isNull);
    expect(rawSaved!.bypassChina, isNull);
  });

  test('PortaController checks updates once manifest-only profile connects and reports connectedServer',
      () async {
    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'linux',
      version: '1.0.0',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'm1',
          name: 'Fleet',
          serverUrl: '',
          manifestSources: <String>['https://cdn.example/manifest'],
          selected: true,
        ),
      ],
      selectedProfileId: 'm1',
      status: 'Disconnected',
    );
    var fetchCount = 0;
    final controller = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (uri, _) async {
          fetchCount++;
          expect(uri.toString(), 'https://sg.porta.example/v1/version');
          return '2.0.0';
        },
      ),
    );
    await controller.start();
    expect(fetchCount, 0);
    expect(controller.availableUpdate, isNull);

    backend._snapCtrl.add(
      const PortaSnapshot(
        platform: 'linux',
        version: '1.0.0',
        profiles: <PortaProfile>[
          PortaProfile(
            id: 'm1',
            name: 'Fleet',
            serverUrl: '',
            manifestSources: <String>['https://cdn.example/manifest'],
            selected: true,
            active: true,
          ),
        ],
        selectedProfileId: 'm1',
        activeProfileId: 'm1',
        status: 'Connected',
        connected: true,
        running: true,
        connectedServer: 'https://sg.porta.example',
      ),
    );
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(fetchCount, 1);
    expect(controller.availableUpdate?.latestVersion, '2.0.0');

    controller.dispose();
  });

  test('isValidExcludeCidr strictly validates IPv6 syntax and rejects non-routable aliases', () {
    expect(isValidExcludeCidr('2001:db8::/32'), isTrue);
    expect(isValidExcludeCidr('2001::1::2/64'), isFalse);
    expect(isValidExcludeCidr('fe80::1/64'), isFalse);
    expect(isValidExcludeCidr('ff02::1/128'), isFalse);
    expect(isValidExcludeCidr('::ffff:127.0.0.1/128'), isFalse);
    expect(isValidExcludeCidr('169.254.169.254/32'), isFalse);
  });

  testWidgets('ProfileEditorSheet preserves comma in trusted Wi-Fi SSID and allow_lan deep-link flag',
      (WidgetTester tester) async {
    ProfileDraft? savedSsid;
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            key: const ValueKey<String>('ssid-comma'),
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: true,
            supportsQrScan: false,
            supportsTrustedWifiSsids: true,
            onScanQr: () async => null,
            onSave: (draft) async {
              savedSsid = draft;
              return true;
            },
            existing: const PortaProfile(
              id: 'p1',
              name: 'Mac Fleet',
              serverUrl: 'https://sg.porta.example:443',
              connectAtLogin: true,
              trustedWifiSsids: <String>['Home-WiFi'],
            ),
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final ssidField = find.widgetWithText(
      TextFormField,
      'Trusted Wi-Fi SSIDs (auto-pause On-Demand)',
    );
    await tester.ensureVisible(ssidField);
    await tester.enterText(ssidField, 'Office,Guest\nHome-WiFi');
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(savedSsid?.trustedWifiSsids, <String>['Office,Guest', 'Home-WiFi']);

    ProfileDraft? savedAllowLan;
    await tester.pumpWidget(
      MaterialApp(
        key: const ValueKey<String>('allow-lan-app'),
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: ProfileEditorSheet(
            key: const ValueKey<String>('allow-lan-link'),
            strings: const PortaStrings(PortaLocale.en),
            supportsConnectAtLogin: false,
            supportsQrScan: false,
            initialProfileUri:
                'porta://profile?v=1&name=Home&server=https://gw.example.com&token=tok123&allow_lan=1',
            onScanQr: () async => null,
            onSave: (draft) async {
              savedAllowLan = draft;
              return true;
            },
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.tap(find.widgetWithText(FilledButton, 'Save Profile'));
    await tester.pumpAndSettle();

    expect(savedAllowLan?.allowLan, isTrue);
    expect(savedAllowLan?.serverUrl, contains('allow_lan=1'));
  });

  test('PortaController ignores stale in-flight update response after origin switches', () async {
    final firstCompleter = Completer<String?>();
    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'linux',
      version: '1.0.0',
      selectedProfileId: 'p1',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Old',
          serverUrl: 'https://old.porta.example',
          selected: true,
        ),
      ],
    );
    final controller = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (uri, _) async {
          if (uri.host == 'old.porta.example') {
            return firstCompleter.future;
          }
          return '1.0.0';
        },
      ),
    );
    await controller.start();

    // Switch to a newer/different gateway while old.porta.example is still in flight.
    backend._snapCtrl.add(
      const PortaSnapshot(
        platform: 'linux',
        version: '1.0.0',
        selectedProfileId: 'p2',
        profiles: <PortaProfile>[
          PortaProfile(
            id: 'p2',
            name: 'New',
            serverUrl: 'https://new.porta.example',
            selected: true,
          ),
        ],
      ),
    );
    firstCompleter.complete('9.9.9');
    await Future<void>.delayed(const Duration(milliseconds: 30));

    expect(controller.availableUpdate, isNull);
    controller.dispose();
  });

  test('PortaController.preferGateway waits for async desktop disconnect before saving and reconnecting',
      () async {
    final backend = _AsyncDisconnectBackend();
    final controller = PortaController(backend: backend);
    await controller.start();

    final ok = await controller.preferGateway(
      controller.snapshot.profiles.first,
      'https://jp.porta.example:443',
    );
    expect(ok, isTrue);
    expect(backend.savedWhileBusy, isFalse);
    expect(controller.snapshot.connected, isTrue);
    expect(
      controller.snapshot.profiles.first.serverUrl,
      'https://jp.porta.example:443',
    );
    expect(
      controller.snapshot.profiles.first.backupServers,
      <String>['https://sg.porta.example:443'],
    );
    controller.dispose();
  });

  test('inferGatewayRegion detects region badges and selectFastestGateway promotes lowest RTT',
      () async {
    expect(inferGatewayRegion('https://porta-sg.i-csu.org')?.code, 'SG');
    expect(inferGatewayRegion('https://jp1.porta.example:443')?.code, 'JP');
    expect(inferGatewayRegion('https://porta-hk.i-csu.org')?.zhName, '香港');
    expect(inferGatewayRegion('https://vpn.example.com'), isNull);

    final backend = _AsyncDisconnectBackend();
    final controller = PortaController(
      backend: backend,
      gatewayProber: GatewayProber(
        probeEndpoint: (url, _) async => GatewayProbeResult(
          url: url,
          host: Uri.parse(url).host,
          latencyMs: url.contains('jp') ? 22 : 95,
          reachable: true,
        ),
      ),
    );
    await controller.start();

    final chosen = await controller.selectFastestGateway(
      controller.snapshot.profiles.first,
    );
    expect(chosen, 'https://jp.porta.example:443');
    expect(
      controller.snapshot.profiles.first.serverUrl,
      'https://jp.porta.example:443',
    );
    controller.dispose();
  });

  test('PortaNotificationTracker deduplicates quota, expiry, fallback & migration notices', () {
    final tracker = PortaNotificationTracker();
    const strings = PortaStrings(PortaLocale.en);
    final soonEpoch = DateTime.now()
            .toUtc()
            .add(const Duration(days: 3))
            .millisecondsSinceEpoch ~/
        1000;

    final n1 = tracker.evaluate(
      PortaSnapshot(
        connected: true,
        running: true,
        transport: 'h3',
        connectedServer: 'https://porta-sg.i-csu.org',
        quotaBytes: 1000,
        quotaUsedBytes: 850,
        accountExpiresAt: soonEpoch,
      ),
      strings,
    );
    expect(n1.map((e) => e.kind), containsAll(<PortaNoticeKind>[
      PortaNoticeKind.quotaWarning,
      PortaNoticeKind.expirySoon,
    ]));

    // Repeat identical snapshot must not spam duplicate notices.
    final n2 = tracker.evaluate(
      PortaSnapshot(
        connected: true,
        running: true,
        transport: 'h3',
        connectedServer: 'https://porta-sg.i-csu.org',
        quotaBytes: 1000,
        quotaUsedBytes: 860,
        accountExpiresAt: soonEpoch,
      ),
      strings,
    );
    expect(n2, isEmpty);

    // Automatic UDP->TCP fallback + seamless gateway migration + quota exhaustion.
    final n3 = tracker.evaluate(
      PortaSnapshot(
        connected: true,
        running: true,
        transport: 'h2',
        connectedServer: 'https://porta-jp.i-csu.org',
        quotaBytes: 1000,
        quotaUsedBytes: 1000,
        accountExpiresAt: soonEpoch,
      ),
      strings,
    );
    expect(n3.map((e) => e.kind), containsAll(<PortaNoticeKind>[
      PortaNoticeKind.quotaExhausted,
      PortaNoticeKind.transportFallback,
      PortaNoticeKind.gatewayMigrated,
    ]));
  });

  test('ProfileBackupCodec encrypts, decrypts, and rejects wrong passphrase or tampering', () {
    final profiles = <PortaProfile>[
      const PortaProfile(
        id: 'p1',
        name: 'Asia Fleet',
        serverUrl: 'https://porta-sg.i-csu.org:443',
        backupServers: <String>['https://porta-jp.i-csu.org:443'],
        bypassChina: true,
        strictLeakGuard: false,
        onDemandMode: 'untrusted_wifi',
        excludeDomains: <String>['corp.example.com'],
      ),
    ];
    final encoded = ProfileBackupCodec.encryptProfiles(
      profiles: profiles,
      passphrase: 'correct-horse-battery',
      tokensByProfileId: const <String, String>{'p1': 'tok_secret_123'},
      iterations: 2000,
    );
    expect(encoded, isNot(contains('tok_secret_123')));
    expect(encoded, isNot(contains('porta-sg.i-csu.org')));

    final restored = ProfileBackupCodec.decryptProfiles(
      encoded: encoded,
      passphrase: 'correct-horse-battery',
    );
    expect(restored.length, 1);
    expect(restored.first.name, 'Asia Fleet');
    expect(restored.first.serverUrl, 'https://porta-sg.i-csu.org:443');
    expect(restored.first.token, 'tok_secret_123');
    expect(restored.first.strictLeakGuard, isFalse);
    expect(restored.first.onDemandMode, 'untrusted_wifi');
    expect(restored.first.excludeDomains, <String>['corp.example.com']);

    expect(
      () => ProfileBackupCodec.decryptProfiles(
        encoded: encoded,
        passphrase: 'wrong-passphrase',
      ),
      throwsA(isA<ProfileBackupException>()),
    );

    final tampered = encoded.replaceFirst('"ciphertext": "', '"ciphertext": "AA');
    expect(
      () => ProfileBackupCodec.decryptProfiles(
        encoded: tampered,
        passphrase: 'correct-horse-battery',
      ),
      throwsA(isA<ProfileBackupException>()),
    );

    // Non-loopback localProxy is cleared on backup import when allowLan is false.
    final proxyEncoded = ProfileBackupCodec.encryptProfiles(
      profiles: const <PortaProfile>[
        PortaProfile(
          id: 'p_lan_off',
          name: 'LanOff',
          serverUrl: 'https://porta-sg.i-csu.org:443',
          allowLan: false,
          localProxy: '0.0.0.0:1080',
        ),
        PortaProfile(
          id: 'p_lan_on',
          name: 'LanOn',
          serverUrl: 'https://porta-sg.i-csu.org:443',
          allowLan: true,
          localProxy: '0.0.0.0:1080',
        ),
      ],
      passphrase: 'correct-horse-battery',
      tokensByProfileId: const <String, String>{
        'p_lan_off': 'tok1',
        'p_lan_on': 'tok2',
      },
      iterations: 2000,
    );
    final proxyRestored = ProfileBackupCodec.decryptProfiles(
      encoded: proxyEncoded,
      passphrase: 'correct-horse-battery',
    );
    expect(proxyRestored[0].localProxy, '');
    expect(proxyRestored[1].localProxy, '0.0.0.0:1080');
  });

  test('AppLockService persists salted PIN lock, verifies PIN, and disables cleanly', () async {
    final dir = await Directory.systemTemp.createTemp('porta-lock-test-');
    addTearDown(() => dir.delete(recursive: true));
    final file = File('${dir.path}/lock.json');

    final lock1 = AppLockService(storageFile: file);
    await lock1.load();
    expect(lock1.enabled, isFalse);
    expect(lock1.locked, isFalse);

    await lock1.enable(pin: '258099', useBiometrics: false);
    expect(lock1.enabled, isTrue);
    expect(lock1.locked, isFalse);

    // Reloading from disk starts locked and rejects wrong PINs.
    final lock2 = AppLockService(storageFile: file);
    await lock2.load();
    expect(lock2.enabled, isTrue);
    expect(lock2.locked, isTrue);
    expect(lock2.verifyPin('000000'), isFalse);
    expect(lock2.locked, isTrue);
    expect(lock2.verifyPin('258099'), isTrue);
    expect(lock2.locked, isFalse);

    await lock2.disable();
    final lock3 = AppLockService(storageFile: file);
    await lock3.load();
    expect(lock3.enabled, isFalse);
    expect(lock3.locked, isFalse);
  });

  test('NetworkDiagnosticsRunner detects DNS sinkhole answers and redacts Bearer tokens', () async {
    final runner = NetworkDiagnosticsRunner(
      dnsLookup: (_) async => <InternetAddress>[InternetAddress('127.0.0.1')],
    );
    final report = await runner.run(
      snapshot: const PortaSnapshot(
        platform: 'android',
        version: '1.0.0',
        profiles: <PortaProfile>[
          PortaProfile(
            id: 'p1',
            name: 'SG',
            serverUrl: 'https://porta-sg.i-csu.org:443',
            selected: true,
          ),
        ],
        selectedProfileId: 'p1',
        status: 'Disconnected',
      ),
      strings: const PortaStrings(PortaLocale.en),
      prober: GatewayProber(
        probeEndpoint: (url, _) async => GatewayProbeResult(
          url: url,
          host: Uri.parse(url).host,
          reachable: true,
          latencyMs: 42,
        ),
      ),
    );
    final dnsCheck = report.checks.firstWhere((c) => c.title == 'DNS resolution');
    expect(dnsCheck.severity, DiagnosticSeverity.warn);
    expect(dnsCheck.detail, contains('sinkhole'));
    final gwCheck = report.checks.firstWhere((c) => c.title == 'Gateway reachability');
    expect(gwCheck.detail, contains('[SG]'));

    final sampleReport = DiagnosticReport(
      generatedAt: DateTime.utc(2026, 1, 1),
      platform: 'android',
      version: '1.0.0',
      checks: const <DiagnosticCheck>[
        DiagnosticCheck(
          title: 'Auth',
          detail: 'Authorization: Bearer secretTok999 token=abc123',
          severity: DiagnosticSeverity.warn,
        ),
      ],
    );
    final redacted = sampleReport.toRedactedText();
    expect(redacted, isNot(contains('secretTok999')));
    expect(redacted, isNot(contains('abc123')));
    expect(redacted, contains('Bearer <redacted>'));
    expect(redacted, contains('token=<redacted>'));
  });

  test('AppPreferencesService persists theme & locale and PortaController restores them', () async {
    final dir = await Directory.systemTemp.createTemp('porta-prefs-test-');
    addTearDown(() => dir.delete(recursive: true));
    final prefsFile = File('${dir.path}/ui-prefs.json');
    final prefs = AppPreferencesService(storageFile: prefsFile);

    final backend1 = _FakeBackend();
    final ctrl1 = PortaController(backend: backend1, preferencesService: prefs);
    await ctrl1.start();
    expect(ctrl1.themeMode, ThemeMode.dark);
    expect(ctrl1.locale, PortaLocale.en);
    ctrl1.toggleTheme();
    ctrl1.toggleLocale();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    ctrl1.dispose();

    final backend2 = _FakeBackend();
    final ctrl2 = PortaController(backend: backend2, preferencesService: prefs);
    await ctrl2.start();
    expect(ctrl2.themeMode, ThemeMode.light);
    expect(ctrl2.locale, PortaLocale.zh);
    ctrl2.dispose();
  });

  test('toggleBypassChina, formatProxyEnvCommand, AccountOverview & buildShareableProfileUri work cleanly', () async {
    expect(
      PortaController.formatProxyEnvCommand('0.0.0.0:1080', 'linux'),
      'export http_proxy="http://127.0.0.1:1080" https_proxy="http://127.0.0.1:1080" ALL_PROXY="socks5h://127.0.0.1:1080"',
    );
    expect(
      PortaController.formatProxyEnvCommand('1080', 'windows'),
      '\$env:HTTP_PROXY="http://127.0.0.1:1080"; \$env:HTTPS_PROXY="http://127.0.0.1:1080"; \$env:ALL_PROXY="socks5h://127.0.0.1:1080"',
    );
    // Reject shell / PowerShell command injection payloads.
    expect(
      PortaController.formatProxyEnvCommand('127.0.0.1:1080"; rm -rf /; #', 'linux'),
      '',
    );
    expect(
      PortaController.formatProxyEnvCommand('127.0.0.1:1080"; calc.exe', 'windows'),
      '',
    );
    // Strict external URL validation rejects authority-less and userInfo URIs.
    expect(PortaBackend.parseSafeExternalHttpUri('http:calc.exe'), isNull);
    expect(PortaBackend.parseSafeExternalHttpUri('http://'), isNull);
    expect(PortaBackend.parseSafeExternalHttpUri('https://user:pass@example.com'), isNull);
    expect(PortaBackend.parseSafeExternalHttpUri('https://example.com\r\nfoo'), isNull);
    expect(
      PortaBackend.parseSafeExternalHttpUri(
        'http://connectivitycheck.gstatic.com/generate_204',
      )?.host,
      'connectivitycheck.gstatic.com',
    );

    final backend = _AccountShareFakeBackend();
    var forgottenId = '';
    final ctrl = PortaController(
      backend: backend,
      accountService: PortaAccountService(
        customFetch: (origin, token) async {
          expect(origin, 'https://porta-sg.i-csu.org:443');
          expect(token, 'tok_live_abc');
          return AccountOverview.fromJson(<String, dynamic>{
            'name': 'Alice',
            'status': 'active',
            'enabled': true,
            'device_count': 2,
            'max_devices': 5,
            'can_forget_devices': true,
            'read_only': true,
            'monthly_quota_bytes': 10737418240,
            'quota_used_bytes': 2147483648,
            'devices': <Map<String, dynamic>>[
              <String, dynamic>{
                'id': 'd-oldphone',
                'name': 'Old Phone',
                'active_sessions': 0,
              },
            ],
          });
        },
        customForget: (origin, token, devId) async {
          forgottenId = devId;
        },
      ),
    );
    await ctrl.start();
    final p = ctrl.snapshot.profiles.first;

    // Cross-gateway safety: even if another profile is connected to a different
    // server, querying Profile p must ONLY send p's token to p's own serverUrl.
    backend.state = PortaSnapshot(
      platform: 'macos',
      version: '1.0.0',
      connected: true,
      running: true,
      activeProfileId: 'other-profile',
      connectedServer: 'https://evil-other-gateway.example:443',
      selectedProfileId: 'p1',
      profiles: backend.state.profiles,
    );
    backend._snapCtrl.add(backend.state);
    await Future<void>.delayed(const Duration(milliseconds: 10));

    final overview = await ctrl.fetchAccountOverview(p);
    expect(overview.name, 'Alice');
    expect(overview.canForgetDevices, isTrue);
    expect(overview.devices.single.id, 'd-oldphone');
    await ctrl.forgetEnrolledDevice(p, 'd-oldphone');
    expect(forgottenId, 'd-oldphone');

    final shareUri = await ctrl.buildShareableProfileUri(p.id, overrideName: 'SG Copy');
    expect(shareUri, isNotNull);
    // Must emit repeated singular `relay=` (never `relays=`) and preserve evasion/ECH.
    expect(shareUri!, isNot(contains('relays=')));
    expect(shareUri, contains('relay=https%3A%2F%2Fporta-jp.i-csu.org%3D203.0.113.8%3A443'));
    expect(shareUri, contains('evasion=aggressive'));
    expect(shareUri, contains('tls_ech=auto'));
    final parsed = ParsedProfileUri.tryParse(shareUri);
    expect(parsed, isNotNull);
    expect(parsed!.name, 'SG Copy');
    expect(parsed.token, 'tok_live_abc');
    expect(parsed.bypassChina, isFalse);

    final toggled = await ctrl.toggleBypassChina(p);
    expect(toggled, isTrue);
    expect(ctrl.snapshot.profiles.first.bypassChina, isTrue);
    ctrl.dispose();
  });

  test('Authenticated update download mints /v1/portal-ticket URL and falls back cleanly on 404',
      () async {
    final openedUrls = <String>[];
    final backend = _UpdateTicketFakeBackend(openedUrls: openedUrls);
    var requestedToken = '';
    final ctrl = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (_, _) async => '9.9.9',
        fetchPortalTicket: (uri, token, _) async {
          expect(uri.host, 'porta-sg.i-csu.org');
          expect(uri.port, 443);
          expect(uri.path, '/v1/portal-ticket');
          requestedToken = token;
          return 'https://porta-sg.i-csu.org/join#invite=signed-ticket-xyz';
        },
      ),
    );
    await ctrl.start();
    final res = await ctrl.openAuthenticatedUpdateDownload();
    expect(requestedToken, 'tok_live_abc');
    expect(res.opened, isTrue);
    expect(res.authenticated, isTrue);
    expect(res.url, 'https://porta-sg.i-csu.org/join#invite=signed-ticket-xyz');
    expect(openedUrls, <String>['https://porta-sg.i-csu.org/join#invite=signed-ticket-xyz']);
    ctrl.dispose();

    // Older server lacking /v1/portal-ticket falls back to /access + saved token.
    final fallbackUrls = <String>[];
    final fallbackBackend = _UpdateTicketFakeBackend(openedUrls: fallbackUrls);
    final ctrlFallback = PortaController(
      backend: fallbackBackend,
      updateChecker: UpdateChecker(
        fetchVersion: (_, _) async => '9.9.9',
        fetchPortalTicket: (_, _, _) async => null,
      ),
    );
    await ctrlFallback.start();
    final fb = await ctrlFallback.openAuthenticatedUpdateDownload();
    expect(fb.authenticated, isFalse);
    expect(fb.url, 'https://porta-sg.i-csu.org/access');
    expect(fb.fallbackToken, 'tok_live_abc');
    expect(fallbackUrls, <String>['https://porta-sg.i-csu.org/access']);
    ctrlFallback.dispose();
  });

  testWidgets('iOS phone layout uses native CupertinoNavigationBar, CupertinoTabBar and CupertinoListSection',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _IosFakeBackend();
    final ctrl = PortaController(backend: backend);
    await tester.pumpWidget(PortaApp(controller: ctrl));
    await tester.pumpAndSettle();

    expect(find.byType(CupertinoNavigationBar), findsOneWidget);
    expect(find.byType(CupertinoTabBar), findsOneWidget);
    expect(find.byType(NavigationBar), findsNothing);
    expect(find.byType(ProfileCard), findsNothing);

    await tester.tap(
      find.descendant(
        of: find.byType(CupertinoTabBar),
        matching: find.text('Settings'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(CupertinoListSection), findsWidgets);
    expect(find.byType(CupertinoSwitch), findsOneWidget);

    ctrl.dispose();
  });

  testWidgets('Mobile compact layout lazy-mounts tabs, keeps bottom sheets for quick actions, pushes pages for settings & deduplicates China Direct badge',
      (WidgetTester tester) async {
    tester.view.physicalSize = const Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(() {
      tester.view.resetPhysicalSize();
      tester.view.resetDevicePixelRatio();
    });

    final backend = _FakeBackend();
    backend.state = const PortaSnapshot(
      platform: 'android',
      version: '1.0.0',
      selectedProfileId: 'p1',
      status: 'Disconnected',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'SG Node',
          serverUrl: 'https://porta-sg.i-csu.org:443',
          backupServers: <String>['https://porta-jp.i-csu.org:443'],
          bypassChina: true,
          selected: true,
        ),
      ],
    );
    final ctrl = PortaController(backend: backend);
    await tester.pumpWidget(PortaApp(controller: ctrl));
    await tester.pumpAndSettle();

    // Lazy IndexedStack mounting: SettingsView & ProfileCard are not built yet on Tab 0.
    expect(find.byType(SettingsView), findsNothing);
    expect(find.byType(ProfileCard), findsNothing);

    // China Direct appears exactly once on the Connect hero card (interactive toggle chip only,
    // no duplicate read-only pill above it).
    expect(find.text('China Direct'), findsOneWidget);

    // Tapping Active Node opens the native draggable Switch Node BottomSheet.
    await tester.tap(find.text('SG · SG Node'));
    await tester.pumpAndSettle();
    expect(find.text('Switch Node'), findsOneWidget);
    expect(find.byType(BottomSheet), findsOneWidget);
    expect(find.byType(AlertDialog), findsNothing);
    Navigator.of(tester.element(find.text('Switch Node'))).pop();
    await tester.pumpAndSettle();

    // Tapping Settings tab mounts SettingsView and pushes Security & Backup as a full page.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Settings'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(SettingsView), findsOneWidget);

    await tester.tap(find.text('Security & Backup').last);
    await tester.pumpAndSettle();
    expect(find.byType(SecurityBackupDialog), findsOneWidget);
    expect(find.byType(AlertDialog), findsNothing);
    await tester.pageBack();
    await tester.pumpAndSettle();

    // Tapping Profiles tab mounts ProfileCard and Add Profile opens ProfileEditorSheet bottom sheet.
    await tester.tap(
      find.descendant(
        of: find.byType(NavigationBar),
        matching: find.text('Profiles'),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.byType(ProfileCard), findsOneWidget);
    await tester.tap(find.byType(FloatingActionButton));
    await tester.pumpAndSettle();
    expect(find.byType(ProfileEditorSheet), findsOneWidget);
    expect(find.byType(BottomSheet), findsOneWidget);
    expect(find.byType(AlertDialog), findsNothing);

    ctrl.dispose();
  });

  test('Auto update checks throttle for 6 hours while force: true runs immediately',
      () async {
    var fetches = 0;
    final backend = _AccountShareFakeBackend();
    final ctrl = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (_, _) async {
          fetches++;
          return '9.9.9';
        },
      ),
    );
    await ctrl.start();
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(fetches, 1);
    expect(ctrl.availableUpdate?.latestVersion, '9.9.9');

    // Second automatic check on the same origin within 6 hours is throttled.
    await ctrl.checkForUpdates();
    expect(fetches, 1);

    // Explicit manual check bypasses the 6-hour auto throttle.
    await ctrl.checkForUpdates(force: true);
    expect(fetches, 2);

    // Switching to a different gateway origin still checks immediately within 6 hours.
    backend.state = const PortaSnapshot(
      platform: 'macos',
      version: '1.0.0',
      selectedProfileId: 'p2',
      status: 'Disconnected',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p2',
          name: 'JP',
          serverUrl: 'https://porta-jp.i-csu.org:443',
          selected: true,
        ),
      ],
    );
    backend._snapCtrl.add(backend.state);
    await Future<void>.delayed(const Duration(milliseconds: 20));
    expect(fetches, 3);
    ctrl.dispose();
  });

  test('appLockedNotifier locks even if backend.initialize() throws at startup',
      () async {
    final dir = await Directory.systemTemp.createTemp('porta-lock-fail-init-');
    addTearDown(() => dir.delete(recursive: true));
    final lockFile = File('${dir.path}/app-lock.json');
    final pre = AppLockService(storageFile: lockFile);
    await pre.load();
    await pre.enable(pin: '258099', useBiometrics: false);

    final ctrl = PortaController(
      backend: _FailingInitBackend(),
      appLockService: AppLockService(storageFile: lockFile),
    );
    await ctrl.start();
    expect(ctrl.appLocked, isTrue);
    expect(ctrl.appLockedNotifier.value, isTrue);
    ctrl.dispose();
  });

  testWidgets('Update banner copy-link button copies authenticated /join#invite ticket URL',
      (WidgetTester tester) async {
    String? copiedText;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (MethodCall call) async {
        if (call.method == 'Clipboard.setData') {
          copiedText = (call.arguments as Map<dynamic, dynamic>)['text'] as String?;
        }
        return null;
      },
    );
    addTearDown(() {
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        null,
      );
    });

    final backend = _UpdateTicketFakeBackend(openedUrls: <String>[]);
    final ctrl = PortaController(
      backend: backend,
      updateChecker: UpdateChecker(
        fetchVersion: (_, _) async => '9.9.9',
        fetchPortalTicket: (_, _, _) async =>
            'https://porta-sg.i-csu.org/join#invite=copy-ticket-999',
      ),
    );
    await tester.pumpWidget(PortaApp(controller: ctrl));
    await tester.pumpAndSettle();

    final copyBtn = find.byTooltip('Copy Download Link');
    expect(copyBtn, findsOneWidget);
    await tester.tap(copyBtn);
    await tester.pumpAndSettle();

    expect(
      copiedText,
      'https://porta-sg.i-csu.org/join#invite=copy-ticket-999',
    );
    ctrl.dispose();
  });

  test('buildPortaTheme maps Material 3 surfaces to Porta slate ramp with zero sage tint',
      () {
    for (final brightness in Brightness.values) {
      final theme = buildPortaTheme(brightness);
      final palette =
          brightness == Brightness.dark ? PortaPalette.dark : PortaPalette.light;
      expect(theme.colorScheme.surfaceTint, Colors.transparent);
      expect(theme.colorScheme.surface, palette.surface);
      expect(theme.colorScheme.surfaceContainerHigh, palette.surfaceElevated);
      expect(theme.dialogTheme.backgroundColor, palette.surface);
      expect(theme.bottomSheetTheme.backgroundColor, palette.surface);
      expect(theme.chipTheme.backgroundColor, palette.surfaceElevated);
      expect(theme.popupMenuTheme.color, palette.surfaceElevated);
    }
  });

  testWidgets('PortaSelectField renders native picker per platform (Android sheet, iOS action sheet, Desktop popup)',
      (WidgetTester tester) async {
    const opts = <PortaSelectOption<String>>[
      PortaSelectOption<String>(value: 'auto', label: 'Auto'),
      PortaSelectOption<String>(value: 'h3', label: 'HTTP/3 (QUIC)'),
      PortaSelectOption<String>(value: 'h2', label: 'HTTP/2 (TLS)'),
    ];

    // 1. Android / compact mobile -> draggable Material BottomSheet.
    var pickedAndroid = 'auto';
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: StatefulBuilder(
            builder: (_, setState) => PortaSelectField<String>(
              label: 'Transport',
              value: pickedAndroid,
              options: opts,
              cancelLabel: 'Cancel',
              onChanged: (v) => setState(() => pickedAndroid = v),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Auto'));
    await tester.pumpAndSettle();
    expect(find.byType(BottomSheet), findsOneWidget);
    await tester.tap(find.text('HTTP/2 (TLS)'));
    await tester.pumpAndSettle();
    expect(pickedAndroid, 'h2');

    // 2. iOS -> native CupertinoActionSheet.
    var pickedIos = 'auto';
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: StatefulBuilder(
            builder: (_, setState) => PortaSelectField<String>(
              label: 'Transport',
              value: pickedIos,
              options: opts,
              cancelLabel: 'Cancel',
              useCupertino: true,
              onChanged: (v) => setState(() => pickedIos = v),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Auto'));
    await tester.pumpAndSettle();
    expect(find.byType(CupertinoActionSheet), findsOneWidget);
    await tester.tap(find.text('HTTP/3 (QUIC)'));
    await tester.pumpAndSettle();
    expect(pickedIos, 'h3');

    // 3. Desktop -> Porta-themed PopupMenu.
    var pickedDesktop = 'auto';
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: StatefulBuilder(
            builder: (_, setState) => PortaSelectField<String>(
              label: 'Transport',
              value: pickedDesktop,
              options: opts,
              cancelLabel: 'Cancel',
              usePopupMenu: true,
              onChanged: (v) => setState(() => pickedDesktop = v),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Auto'));
    await tester.pumpAndSettle();
    expect(find.byType(PopupMenuItem<String>), findsNWidgets(3));
    await tester.tap(find.text('HTTP/3 (QUIC)'));
    await tester.pumpAndSettle();
    expect(pickedDesktop, 'h3');
  });

  testWidgets('StatusHeroCard and ProfileCard split long error strings without overflow on narrow screens',
      (WidgetTester tester) async {
    const longError =
        'Connection rejected: intercepted: TLS handshake failed: invalid peer certificate: revoked; if this network has a sign-in page, sign in to it first';
    const profile = PortaProfile(
      id: 'jp',
      name: 'Japan',
      serverUrl: 'https://porta-jp.i-csu.org:443',
      active: true,
      selected: true,
    );
    const snap = PortaSnapshot(
      platform: 'android',
      version: '1.0.0',
      profiles: <PortaProfile>[profile],
      selectedProfileId: 'jp',
      activeProfileId: 'jp',
      status: longError,
      tone: PortaTone.danger,
      running: true,
      connected: false,
    );
    await tester.pumpWidget(
      MaterialApp(
        theme: buildPortaTheme(Brightness.dark),
        home: Scaffold(
          body: SizedBox(
            width: 320,
            child: SingleChildScrollView(
              child: Column(
                children: <Widget>[
                  StatusHeroCard(
                    snapshot: snap,
                    strings: const PortaStrings(PortaLocale.en),
                    sessionDuration: null,
                    busy: false,
                    onToggleConnect: () {},
                    onRestoreNetwork: () {},
                    onSignInNetwork: () {},
                    onAddProfile: () {},
                  ),
                  const SizedBox(height: 12),
                  ProfileCard(
                    profile: profile,
                    strings: const PortaStrings(PortaLocale.en),
                    isConnected: false,
                    activeStatusLabel: longError,
                    onSelect: () {},
                    onConnect: () {},
                    onEdit: () {},
                    onDelete: () {},
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
    await tester.pump();
    expect(tester.takeException(), isNull);
    final headline = tester.widget<Text>(find.text('Connection rejected'));
    expect(headline.style?.fontSize, 20);
    final detail = tester.widget<Text>(
      find.text(
        'intercepted: TLS handshake failed: invalid peer certificate: revoked; if this network has a sign-in page, sign in to it first',
      ),
    );
    expect(detail.style?.fontSize, 12.5);
  });
}

class _UpdateTicketFakeBackend extends _AccountShareFakeBackend {
  _UpdateTicketFakeBackend({required this.openedUrls});
  final List<String> openedUrls;

  @override
  Future<bool> openExternalUrl(String url) async {
    openedUrls.add(url);
    return true;
  }
}

class _IosFakeBackend extends _FakeBackend {
  @override
  String get platformName => 'ios';
}

class _FailingInitBackend extends _FakeBackend {
  @override
  Future<void> initialize() async {
    throw const PortaBackendException(
      'Service offline',
      isServiceUnavailable: true,
    );
  }
}

class _AccountShareFakeBackend extends _FakeBackend {
  _AccountShareFakeBackend() {
    state = const PortaSnapshot(
      platform: 'macos',
      version: '1.0.0',
      selectedProfileId: 'p1',
      status: 'Disconnected',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'SG',
          serverUrl: 'https://porta-sg.i-csu.org:443',
          bypassChina: false,
          selected: true,
        ),
      ],
    );
  }

  @override
  Future<List<Map<String, dynamic>>?> exportBackupProfiles() async =>
      <Map<String, dynamic>>[
        <String, dynamic>{
          'id': 'p1',
          'name': 'SG',
          'serverUrl': 'https://porta-sg.i-csu.org:443',
          'token': 'tok_live_abc',
          'relays': <String>['https://porta-jp.i-csu.org=203.0.113.8:443'],
          'evasion': 'aggressive',
          'tlsEch': 'auto',
          'bypassChina': false,
          'transport': 'auto',
        },
      ];
}

class _AsyncDisconnectBackend extends _FakeBackend {
  bool savedWhileBusy = false;

  _AsyncDisconnectBackend() {
    state = const PortaSnapshot(
      platform: 'linux',
      version: '1.0.0',
      selectedProfileId: 'p1',
      activeProfileId: 'p1',
      status: 'Connected',
      connected: true,
      running: true,
      connectedServer: 'https://sg.porta.example:443',
      profiles: <PortaProfile>[
        PortaProfile(
          id: 'p1',
          name: 'Fleet',
          serverUrl: 'https://sg.porta.example:443',
          backupServers: <String>['https://jp.porta.example:443'],
          selected: true,
          active: true,
        ),
      ],
    );
  }

  @override
  Future<PortaSnapshot> disconnect() async {
    // Match real Linux/Windows desktop daemons: return immediately with
    // running=true & disconnecting=true, then finish teardown asynchronously.
    state = PortaSnapshot(
      platform: state.platform,
      version: state.version,
      profiles: state.profiles,
      selectedProfileId: state.selectedProfileId,
      activeProfileId: state.activeProfileId,
      status: 'Disconnecting',
      running: true,
      disconnecting: true,
    );
    _snapCtrl.add(state);
    unawaited(
      Future<void>.delayed(const Duration(milliseconds: 40), () {
        state = PortaSnapshot(
          platform: state.platform,
          version: state.version,
          profiles: state.profiles
              .map(
                (p) => PortaProfile(
                  id: p.id,
                  name: p.name,
                  serverUrl: p.serverUrl,
                  backupServers: p.backupServers,
                  selected: p.selected,
                ),
              )
              .toList(),
          selectedProfileId: state.selectedProfileId,
          status: 'Disconnected',
        );
        _snapCtrl.add(state);
      }),
    );
    return state;
  }

  @override
  Future<PortaSnapshot> saveProfile(ProfileDraft draft) async {
    if (state.running || state.disconnecting || state.restoring) {
      savedWhileBusy = true;
      throw const PortaBackendException(
        'profiles cannot be changed while Porta is busy',
      );
    }
    return super.saveProfile(draft);
  }
}

class _StaleRefreshBackend extends _FakeBackend {
  _StaleRefreshBackend({required this.onFetch});

  final Future<PortaSnapshot> Function(PortaSnapshot current) onFetch;

  @override
  Future<PortaSnapshot> fetchSnapshot() => onFetch(state);
}

class _FlakyInitBackend extends _FakeBackend {
  _FlakyInitBackend({required this.onInitialize});

  final Future<void> Function() onInitialize;

  @override
  Future<void> initialize() => onInitialize();
}

class _SlowBackend extends _FakeBackend {
  _SlowBackend({required this.onConnect});

  final Future<PortaSnapshot> Function() onConnect;

  @override
  Future<PortaSnapshot> connect(String id) => onConnect();
}
