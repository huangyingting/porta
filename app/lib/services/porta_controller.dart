import 'dart:async';
import 'dart:collection';

import 'package:material_ui/material_ui.dart';

import '../l10n/strings.dart';
import '../models/porta_models.dart';
import 'account_service.dart';
import 'app_lock_service.dart';
import 'app_preferences.dart';
import 'desktop_tray.dart';
import 'diagnostics.dart';
import 'gateway_prober.dart';
import 'notification_service.dart';
import 'porta_backend.dart';
import 'profile_backup.dart';
import 'update_checker.dart';

class PortaController extends ChangeNotifier {
  PortaController({
    required this.backend,
    this.gatewayProber = const GatewayProber(),
    this.updateChecker = const UpdateChecker(),
    this.diagnosticsRunner = const NetworkDiagnosticsRunner(),
    this.accountService = const PortaAccountService(),
    AppLockService? appLockService,
    AppPreferencesService? preferencesService,
    ThemeMode initialThemeMode = ThemeMode.dark,
    PortaLocale initialLocale = PortaLocale.en,
  })  : _appLock = appLockService ??
            AppLockService(
              readStorage: backend.usesNativeAppLockStorage
                  ? backend.readAppLockConfig
                  : null,
              writeStorage: backend.usesNativeAppLockStorage
                  ? backend.writeAppLockConfig
                  : null,
            ),
        _preferences = preferencesService,
        _themeMode = initialThemeMode,
        _locale = initialLocale {
    themeModeNotifier.value = initialThemeMode;
    appLockedNotifier.value = _appLock.locked;
  }

  static const int maxTrafficSamples = 60;
  static final RegExp _errorLogRegex = RegExp(
    r'error|fail|denied|expired|quota|timeout|block|warn|recovery',
    caseSensitive: false,
  );
  static final RegExp _routingLogRegex = RegExp(
    r'route|dns|china|split|manifest|fleet|relay|peer|direct|quic|h2|h3|ws|transport',
    caseSensitive: false,
  );

  final PortaBackend backend;
  final GatewayProber gatewayProber;
  final UpdateChecker updateChecker;
  final NetworkDiagnosticsRunner diagnosticsRunner;
  final PortaAccountService accountService;
  final AppLockService _appLock;
  final AppPreferencesService? _preferences;
  ThemeMode _themeMode;
  PortaLocale _locale;
  PortaSnapshot _snapshot = const PortaSnapshot();
  final ListQueue<PortaTrafficSample> _trafficHistory =
      ListQueue<PortaTrafficSample>();

  bool _loading = true;
  bool _initialized = false;
  int _busyCount = 0;
  int _mutationEpoch = 0;
  bool _disposed = false;
  bool _serviceUnavailable = false;
  String? _errorMessage;
  String? _pendingProfileUri;
  final Map<String, GatewayProbeResult> _gatewayProbes =
      <String, GatewayProbeResult>{};
  bool _probingGateways = false;
  UpdateInfo? _availableUpdate;
  String? _dismissedUpdateVersion;
  String? _checkedUpdateOrigin;
  DateTime? _lastAutoUpdateCheckAt;
  bool _checkingForUpdates = false;
  static const Duration _autoUpdateCheckInterval = Duration(hours: 6);
  final PortaNotificationTracker _noticeTracker = PortaNotificationTracker();
  PortaNotice? _latestNotice;
  LogFilter _logFilter = LogFilter.all;
  bool _confirmClearArmed = false;

  StreamSubscription<PortaSnapshot>? _snapSub;
  StreamSubscription<PortaTrafficSample>? _trafficSub;
  StreamSubscription<String>? _linkSub;
  DesktopTrayBridge? _trayBridge;
  Timer? _clockTimer;
  Timer? _clearConfirmTimer;
  bool _appForeground = true;

  /// Dedicated notifiers so `MaterialApp` only rebuilds on theme or lock-gate
  /// changes, eliminating whole-app rebuilds on profile/probe/status updates.
  final ValueNotifier<ThemeMode> themeModeNotifier =
      ValueNotifier<ThemeMode>(ThemeMode.dark);
  final ValueNotifier<bool> appLockedNotifier = ValueNotifier<bool>(false);

  /// Lightweight per-second ticker notifier so live session duration & signing-in
  /// countdown widgets repaint locally without rebuilding the entire MaterialApp.
  final ValueNotifier<int> clockTick = ValueNotifier<int>(0);

  /// Lightweight live traffic notifier so speed/sparkline widgets repaint locally
  /// without triggering whole-app rebuilds on every 1-second traffic sample.
  final ValueNotifier<int> trafficTick = ValueNotifier<int>(0);

  ThemeMode get themeMode => _themeMode;
  PortaLocale get locale => _locale;
  PortaStrings get strings => PortaStrings(_locale);
  PortaSnapshot get snapshot => _snapshot;
  List<PortaTrafficSample> get trafficHistory =>
      List<PortaTrafficSample>.unmodifiable(_trafficHistory);

  bool get loading => _loading;
  bool get busy => _busyCount > 0;
  bool get serviceUnavailable => _serviceUnavailable;
  String? get errorMessage => _errorMessage;
  String? get pendingProfileUri => _pendingProfileUri;
  Map<String, GatewayProbeResult> get gatewayProbes =>
      Map<String, GatewayProbeResult>.unmodifiable(_gatewayProbes);
  bool get probingGateways => _probingGateways;
  UpdateInfo? get availableUpdate =>
      (_availableUpdate != null &&
              _availableUpdate!.latestVersion != _dismissedUpdateVersion)
          ? _availableUpdate
          : null;
  PortaNotice? get latestNotice => _latestNotice;
  bool get appLockEnabled => _appLock.enabled;
  bool get appLocked => _appLock.locked;
  bool get appLockHasPin => _appLock.config.hasPin;
  bool get appLockUseBiometrics => _appLock.config.useBiometrics;
  LogFilter get logFilter => _logFilter;
  bool get confirmClearArmed => _confirmClearArmed;

  void submitIncomingProfileUri(String raw) {
    if (_disposed) return;
    final trimmed = raw.trim();
    if (ParsedProfileUri.tryParse(trimmed) == null) return;
    _pendingProfileUri = trimmed;
    _notify();
  }

  String? takePendingProfileUri() {
    final uri = _pendingProfileUri;
    if (uri != null) {
      _pendingProfileUri = null;
    }
    return uri;
  }

  void _notify() {
    if (!_disposed) {
      notifyListeners();
    }
  }

  int get peakRate {
    var peak = 0;
    for (final s in _trafficHistory) {
      if (s.downloadRate > peak) peak = s.downloadRate;
      if (s.uploadRate > peak) peak = s.uploadRate;
    }
    return peak;
  }

  Duration? get sessionDuration {
    if (!_snapshot.connected || _snapshot.connectedAt.isEmpty) return null;
    final start = DateTime.tryParse(_snapshot.connectedAt);
    if (start == null) return null;
    final diff = DateTime.now().toUtc().difference(start.toUtc());
    return diff.isNegative ? Duration.zero : diff;
  }

  List<String> get filteredActivity {
    final all = _snapshot.activity;
    switch (_logFilter) {
      case LogFilter.all:
        return all;
      case LogFilter.errors:
        return all.where(_errorLogRegex.hasMatch).toList(growable: false);
      case LogFilter.routing:
        return all.where(_routingLogRegex.hasMatch).toList(growable: false);
    }
  }

  Future<void> start({
    bool connectAtLogin = false,
    String? initialProfileUri,
  }) async {
    if (_disposed) return;
    if (initialProfileUri != null && initialProfileUri.trim().isNotEmpty) {
      submitIncomingProfileUri(initialProfileUri);
    }
    _loading = true;
    _errorMessage = null;
    _notify();

    try {
      if (_preferences != null) {
        final saved = await _preferences.load();
        if (saved != null && !_disposed) {
          _themeMode = saved.themeMode;
          themeModeNotifier.value = _themeMode;
          _locale = saved.locale;
        }
      }
      await _appLock.load();
      if (!_disposed) {
        appLockedNotifier.value = appLocked;
      }
      await backend.initialize();
      if (_disposed) return;
      _snapSub?.cancel();
      _snapSub = backend.snapshots.listen(
        _applySnapshot,
        onError: _onSnapshotError,
      );
      _trafficSub?.cancel();
      _trafficSub = backend.traffic.listen(_applyTraffic);
      _linkSub?.cancel();
      _linkSub = backend.incomingLinks.listen(submitIncomingProfileUri);
      final launchedLink = await backend.consumeInitialLink();
      if (_disposed) return;
      if (launchedLink != null) {
        submitIncomingProfileUri(launchedLink);
      }
      _trayBridge ??= DesktopTrayBridge(
        onToggleConnection: () async {
          if (_disposed || appLocked) return;
          await togglePrimaryConnection();
        },
        onDeepLink: submitIncomingProfileUri,
        onSelectProfile: (id) async {
          if (_disposed || appLocked) return;
          final wasRunning = _snapshot.running || _snapshot.connected;
          if (wasRunning && id != _snapshot.activeProfileId) {
            await disconnect();
            if (_disposed) return;
            await _waitUntilTunnelStopped();
            if (_disposed) return;
            await connectProfile(id);
          } else {
            await selectProfile(id);
          }
        },
        onFastestExit: () async {
          if (_disposed || appLocked) return;
          final target = _snapshot.activeProfile ?? _snapshot.selectedProfile;
          if (target != null && target.backupServers.isNotEmpty) {
            await selectFastestGateway(target);
          }
        },
        onSystemWake: () async {
          if (_disposed) return;
          await refresh();
          unawaited(probeAllGateways());
        },
      )..attach();
      _syncLockAndTray();
      unawaited(
        _trayBridge!.consumeInitialLink().then((trayLaunchLink) {
          if (trayLaunchLink != null && !_disposed) {
            submitIncomingProfileUri(trayLaunchLink);
          }
        }),
      );
      _initialized = true;
      await refresh();
      if (connectAtLogin && !_disposed) {
        final snap = await backend.connectAtLogin();
        if (snap != null && !_disposed) {
          _applySnapshot(snap);
        }
      }
    } on PortaBackendException catch (e) {
      _serviceUnavailable = e.isServiceUnavailable;
      _errorMessage = e.message;
    } catch (e) {
      _errorMessage = e.toString();
    } finally {
      _loading = false;
      _notify();
    }

    if (_disposed) return;
    _syncClockTimer();
  }

  /// Pauses the 1-second UI clock timer whenever the app leaves the foreground
  /// (Android/iOS background or screen-off) to eliminate idle Dart VM wakeups.
  void setAppForeground(bool foreground) {
    if (_disposed || _appForeground == foreground) return;
    _appForeground = foreground;
    _syncClockTimer();
    if (foreground && (_snapshot.connected || _snapshot.isSigningIn)) {
      clockTick.value++;
    }
  }

  void _syncClockTimer() {
    final shouldTick = _appForeground &&
        _initialized &&
        (_snapshot.connected || _snapshot.isSigningIn);
    if (!shouldTick) {
      _clockTimer?.cancel();
      _clockTimer = null;
      return;
    }
    if (_clockTimer != null) return;
    _clockTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (_disposed || !_appForeground) return;
      if (_snapshot.connected || _snapshot.isSigningIn) {
        clockTick.value++;
      } else {
        _syncClockTimer();
        _notify();
      }
    });
  }

  void _onSnapshotError(Object error) {
    if (_disposed) return;
    if (error is PortaBackendException && error.isServiceUnavailable) {
      _serviceUnavailable = true;
      _errorMessage = error.message;
      _trafficHistory.clear();
      final clearedProfiles = _snapshot.profiles
          .map(
            (p) => p.active || p.status.isNotEmpty
                ? PortaProfile.fromJson(
                    <String, dynamic>{...p.toJson(), 'active': false, 'status': ''},
                  )
                : p,
          )
          .toList(growable: false);
      _snapshot = PortaSnapshot(
        platform: _snapshot.platform,
        version: _snapshot.version,
        profiles: clearedProfiles,
        selectedProfileId: _snapshot.selectedProfileId,
        status: 'Disconnected',
        detail: error.message,
        tone: PortaTone.danger,
        activity: _snapshot.activity,
      );
      _notify();
      _syncClockTimer();
    }
  }

  void _applySnapshot(PortaSnapshot next) {
    if (_disposed) return;
    final resetHistory =
        (_snapshot.connected && !next.connected) ||
        (_snapshot.activeProfileId != next.activeProfileId &&
            next.activeProfileId.isNotEmpty);
    _snapshot = next;
    if (_serviceUnavailable) {
      _serviceUnavailable = false;
      _errorMessage = null;
    }
    if (resetHistory) {
      _trafficHistory.clear();
    }
    _trayBridge?.syncSnapshot(_snapshot, locked: appLocked);
    final notices = _noticeTracker.evaluate(_snapshot, strings);
    if (notices.isNotEmpty) {
      _latestNotice = notices.last;
      for (final notice in notices) {
        _trayBridge?.showNotification(notice.title, notice.body);
      }
    }
    final updateOrigin = _resolveUpdateOrigin();
    final now = DateTime.now().toUtc();
    final updateWindowElapsed = _lastAutoUpdateCheckAt == null ||
        now.difference(_lastAutoUpdateCheckAt!) >= _autoUpdateCheckInterval;
    if (updateOrigin.isNotEmpty &&
        _snapshot.version.isNotEmpty &&
        (_checkedUpdateOrigin != updateOrigin || updateWindowElapsed) &&
        !_checkingForUpdates) {
      unawaited(checkForUpdates());
    }
    _syncClockTimer();
    trafficTick.value++;
    _notify();
  }

  void _applyTraffic(PortaTrafficSample sample) {
    if (_disposed) return;
    _snapshot = _snapshot.copyWithTraffic(sample);
    _trafficHistory.addLast(sample);
    while (_trafficHistory.length > maxTrafficSamples) {
      _trafficHistory.removeFirst();
    }
    // Notify only lightweight traffic listeners instead of rebuilding the whole app.
    trafficTick.value++;
  }

  Future<void> refresh() async {
    if (!_initialized) {
      await start();
      return;
    }
    await _run(() => backend.fetchSnapshot(), showBusy: false, mutatesState: false);
  }

  Future<void> selectProfile(String id) async {
    await _run(() => backend.selectProfile(id), showBusy: false);
  }

  Future<bool> saveProfile(ProfileDraft draft) async {
    return _run(() => backend.saveProfile(draft));
  }

  Future<bool> deleteProfile(String id) async {
    return _run(() => backend.deleteProfile(id));
  }

  Future<void> togglePrimaryConnection() async {
    if (_snapshot.disconnecting) {
      return;
    }
    if (_snapshot.running || _snapshot.connected) {
      await _run(() => backend.disconnect());
      return;
    }
    final selected = _snapshot.selectedProfile;
    if (selected == null) return;
    await _run(() => backend.connect(selected.id));
  }

  Future<void> connectProfile(String id) async {
    await _run(() => backend.connect(id));
  }

  Future<void> disconnect() async {
    await _run(() => backend.disconnect());
  }

  Future<void> restoreNetwork() async {
    await _run(() => backend.restoreNetwork());
  }

  Future<void> signInNetwork() async {
    await _run(() => backend.signInNetwork());
  }

  Future<bool> requestClearActivity() async {
    if (_disposed) return false;
    if (!_confirmClearArmed) {
      _confirmClearArmed = true;
      _notify();
      _clearConfirmTimer?.cancel();
      _clearConfirmTimer = Timer(const Duration(seconds: 4), () {
        _confirmClearArmed = false;
        _notify();
      });
      return false;
    }
    _clearConfirmTimer?.cancel();
    _confirmClearArmed = false;
    _notify();
    return _run(() => backend.clearActivity(), showBusy: false);
  }

  Future<String?> exportActivityLog() async {
    if (_disposed) return null;
    try {
      final content = _snapshot.activity.join('\n');
      return await backend.exportActivityLog(content);
    } on PortaBackendException catch (e) {
      _errorMessage = e.message;
      _notify();
      return null;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return null;
    }
  }

  Future<String?> scanQrCode() async {
    if (_disposed) return null;
    try {
      return await backend.scanQrCode();
    } on PortaBackendException catch (e) {
      _errorMessage = e.message;
      _notify();
      return null;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return null;
    }
  }

  Future<List<InstalledAppInfo>> listInstalledApps() async {
    if (_disposed) return const <InstalledAppInfo>[];
    try {
      return await backend.listInstalledApps();
    } catch (_) {
      return const <InstalledAppInfo>[];
    }
  }

  void dismissUpdate() {
    if (_availableUpdate == null) return;
    _dismissedUpdateVersion = _availableUpdate!.latestVersion;
    _notify();
  }

  /// Resolves an authenticated portal download URL for the active/selected
  /// profile by requesting a short-lived `/join#invite=<ticket>` via
  /// `POST /v1/portal-ticket` with the client's saved access token.
  ///
  /// Returns `(url, authenticated, fallbackToken)` where:
  /// - `authenticated == true`: `url` is a ready-to-open `/join#invite=...` link
  ///   that signs straight into `/portal/downloads` without typing a token.
  /// - `authenticated == false`: older gateway lacking `/v1/portal-ticket`;
  ///   `url` points to `/access` and `fallbackToken` (if available on in-sandbox
  ///   platforms) can be copied for quick sign-in.
  Future<({String url, bool authenticated, String? fallbackToken})?>
      resolveAuthenticatedUpdateDownload() async {
    final profile = _snapshot.activeProfile ?? _snapshot.selectedProfile;
    final origin = _resolveUpdateOrigin();
    if (origin.isEmpty) return null;
    final base = Uri.tryParse(origin.replaceFirst(RegExp(r'/+$'), ''));
    if (base == null || base.scheme.toLowerCase() != 'https' || base.host.isEmpty) {
      return null;
    }
    final accessUrl = Uri(
      scheme: base.scheme,
      host: base.host,
      port: base.hasPort ? base.port : null,
      path: '/access',
    ).toString();

    if (profile != null) {
      try {
        final proxied = await backend.requestPortalDownloadUrl(profile.id);
        if (proxied != null && proxied.isNotEmpty) {
          return (url: proxied, authenticated: true, fallbackToken: null);
        }
      } catch (_) {}
      try {
        final creds = await _resolvePortalCredentials(profile);
        final ticketUrl = await updateChecker.requestPortalDownloadUrl(
          gatewayOrigin: creds.origin,
          token: creds.token,
        );
        if (ticketUrl != null && ticketUrl.isNotEmpty) {
          return (url: ticketUrl, authenticated: true, fallbackToken: null);
        }
        return (url: accessUrl, authenticated: false, fallbackToken: creds.token);
      } catch (_) {}
    }
    return (url: accessUrl, authenticated: false, fallbackToken: null);
  }

  /// Opens the authenticated portal downloads page directly in the system
  /// browser using the active profile's client token.
  Future<({bool opened, bool authenticated, String? url, String? fallbackToken})>
      openAuthenticatedUpdateDownload() async {
    final resolved = await resolveAuthenticatedUpdateDownload();
    if (resolved == null) {
      return (opened: false, authenticated: false, url: null, fallbackToken: null);
    }
    final opened = await backend.openExternalUrl(resolved.url);
    return (
      opened: opened,
      authenticated: resolved.authenticated,
      url: resolved.url,
      fallbackToken: resolved.fallbackToken,
    );
  }

  void dismissNotice() {
    if (_latestNotice == null) return;
    _latestNotice = null;
    _notify();
  }

  String _resolveUpdateOrigin() {
    if (_snapshot.connectedServer.isNotEmpty) {
      return _snapshot.connectedServer;
    }
    if (_snapshot.activeProfile?.serverUrl.isNotEmpty == true) {
      return _snapshot.activeProfile!.serverUrl;
    }
    return _snapshot.selectedProfile?.serverUrl ?? '';
  }

  Future<UpdateInfo?> checkForUpdates({bool force = false}) async {
    if (_disposed || _checkingForUpdates) return null;
    final requestedOrigin = _resolveUpdateOrigin();
    if (requestedOrigin.isEmpty || _snapshot.version.isEmpty) return null;
    if (!force &&
        _lastAutoUpdateCheckAt != null &&
        _checkedUpdateOrigin == requestedOrigin &&
        DateTime.now().toUtc().difference(_lastAutoUpdateCheckAt!) <
            _autoUpdateCheckInterval) {
      return _availableUpdate;
    }
    _checkingForUpdates = true;
    var needsRecheck = false;
    try {
      final info = await updateChecker.check(
        gatewayOrigin: requestedOrigin,
        currentVersion: _snapshot.version,
      );
      if (_disposed) return null;
      final currentOrigin = _resolveUpdateOrigin();
      if (currentOrigin != requestedOrigin) {
        needsRecheck =
            currentOrigin.isNotEmpty && _checkedUpdateOrigin != currentOrigin;
        return null;
      }
      _checkedUpdateOrigin = requestedOrigin;
      _lastAutoUpdateCheckAt = DateTime.now().toUtc();
      if (_availableUpdate != info) {
        _availableUpdate = info;
        _notify();
      }
      return info;
    } finally {
      _checkingForUpdates = false;
      if (needsRecheck && !_disposed) {
        unawaited(checkForUpdates(force: true));
      }
    }
  }

  Future<DiagnosticReport> runDiagnostics() {
    return diagnosticsRunner.run(
      snapshot: _snapshot,
      strings: strings,
      prober: gatewayProber,
    );
  }

  Future<void> probeAllGateways() async {
    if (_disposed || _probingGateways) return;
    final urls = <String>[];
    final prioritized = _snapshot.activeProfile ?? _snapshot.selectedProfile;
    if (prioritized != null) {
      if (prioritized.serverUrl.isNotEmpty) urls.add(prioritized.serverUrl);
      urls.addAll(prioritized.backupServers);
    }
    for (final profile in _snapshot.profiles) {
      if (profile.serverUrl.isNotEmpty) urls.add(profile.serverUrl);
      urls.addAll(profile.backupServers);
    }
    if (urls.isEmpty) return;
    _probingGateways = true;
    _notify();
    try {
      final results = await gatewayProber.probeAll(urls);
      if (_disposed) return;
      _gatewayProbes.addAll(results);
    } finally {
      _probingGateways = false;
      _notify();
    }
  }

  Future<bool> _waitUntilTunnelStopped({
    Duration timeout = const Duration(seconds: 8),
  }) async {
    bool isStopped(PortaSnapshot snap) =>
        !snap.running && !snap.disconnecting && !snap.restoring;
    if (isStopped(_snapshot)) return true;
    final completer = Completer<bool>();
    StreamSubscription<PortaSnapshot>? sub;
    sub = backend.snapshots.listen((snap) {
      if (isStopped(snap) && !completer.isCompleted) {
        completer.complete(true);
      }
    });
    final deadline = DateTime.now().add(timeout);
    try {
      while (!_disposed && !completer.isCompleted) {
        if (isStopped(_snapshot)) return true;
        final remaining = deadline.difference(DateTime.now());
        if (remaining <= Duration.zero) return false;
        final waitStep = remaining < const Duration(milliseconds: 120)
            ? remaining
            : const Duration(milliseconds: 120);
        final done = await completer.future.timeout(
          waitStep,
          onTimeout: () => false,
        );
        if (done) return true;
        if (_disposed) return false;
        try {
          final polled = await backend.fetchSnapshot();
          if (_disposed) return false;
          if (isStopped(polled)) {
            _applySnapshot(polled);
            return true;
          }
        } catch (_) {}
      }
      return isStopped(_snapshot);
    } finally {
      await sub.cancel();
    }
  }

  /// Probes all gateways in [profile] and promotes the reachable exit with the
  /// lowest measured TCP RTT to primary. Returns the chosen URL, or `null` if
  /// no gateway responded.
  Future<String?> selectFastestGateway(PortaProfile profile) async {
    if (_disposed) return null;
    final all = <String>[
      if (profile.serverUrl.isNotEmpty) profile.serverUrl,
      ...profile.backupServers,
    ];
    if (all.isEmpty) return null;
    _probingGateways = true;
    _notify();
    Map<String, GatewayProbeResult> results;
    try {
      results = await gatewayProber.probeAll(all);
      if (_disposed) return null;
      _gatewayProbes.addAll(results);
    } finally {
      _probingGateways = false;
      _notify();
    }
    GatewayProbeResult? best;
    for (final url in all) {
      final probe = results[url];
      if (probe == null || !probe.reachable || probe.latencyMs == null) {
        continue;
      }
      if (best == null || probe.latencyMs! < best.latencyMs!) {
        best = probe;
      }
    }
    if (best == null) return null;
    if (best.url == profile.serverUrl) return best.url;
    final ok = await preferGateway(profile, best.url);
    return ok ? best.url : null;
  }

  /// Promotes [preferredUrl] to primary `serverUrl` within [profile] while
  /// keeping all other gateways as `backupServers` for automatic failover.
  /// On Linux/Windows desktops where active profiles cannot be edited live,
  /// disconnects, waits for full teardown, saves, and reconnects seamlessly.
  Future<bool> preferGateway(PortaProfile profile, String preferredUrl) async {
    final target = preferredUrl.trim();
    if (target.isEmpty || target == profile.serverUrl) return true;
    final all = <String>[
      if (profile.serverUrl.isNotEmpty) profile.serverUrl,
      ...profile.backupServers,
    ];
    if (!all.contains(target)) return false;
    final reorderedBackups = all.where((u) => u != target).toList(growable: false);
    final wasActiveDesktop = profile.active &&
        (_snapshot.running || _snapshot.connected) &&
        (_snapshot.platform == 'linux' || _snapshot.platform == 'windows');
    _busyCount++;
    _notify();
    try {
      if (wasActiveDesktop) {
        await disconnect();
        if (_disposed) return false;
        final stopped = await _waitUntilTunnelStopped();
        if (!stopped || _disposed) {
          _errorMessage = strings.t(
            'Timed out waiting for the active tunnel to stop before switching exits.',
            '等待当前隧道断开超时，无法切换首选节点。',
          );
          _notify();
          return false;
        }
      }
      final ok = await saveProfile(
        ProfileDraft(
          id: profile.id,
          name: profile.name,
          serverUrl: target,
          backupServers: reorderedBackups,
          transport: profile.transport,
          allowLan: profile.allowLan,
          connectAtLogin: profile.connectAtLogin,
          bypassChina: profile.bypassChina,
          relay: profile.relay,
          browser: profile.browser,
          evasion: profile.evasion,
          tlsEch: profile.tlsEch,
          echConfig: profile.echConfig,
          excludeRoutes: profile.excludeRoutes,
          excludeDomains: profile.excludeDomains,
          trustedWifiSsids: backend.supportsTrustedWifiSsids
              ? profile.trustedWifiSsids
              : null,
          strictLeakGuard: backend.supportsStrictLeakGuard
              ? profile.strictLeakGuard
              : null,
          onDemandMode: backend.supportsTrustedWifiSsids
              ? profile.onDemandMode
              : null,
          localProxy: backend.supportsLocalProxy ? profile.localProxy : null,
          appMode: backend.supportsPerAppSplitTunnel ? profile.appMode : null,
          apps: backend.supportsPerAppSplitTunnel ? profile.apps : null,
        ),
      );
      if (wasActiveDesktop && ok && !_disposed) {
        await connectProfile(profile.id);
      }
      return ok;
    } finally {
      _busyCount = (_busyCount - 1).clamp(0, 1 << 20);
      _notify();
    }
  }

  void _syncLockAndTray() {
    appLockedNotifier.value = appLocked;
    _trayBridge?.syncSnapshot(_snapshot, locked: appLocked);
    unawaited(backend.setAppLocked(appLocked));
  }

  Future<void> enableAppLock({String? pin, bool useBiometrics = true}) async {
    await _appLock.enable(pin: pin, useBiometrics: useBiometrics);
    _syncLockAndTray();
    _notify();
  }

  Future<void> disableAppLock() async {
    await _appLock.disable();
    _syncLockAndTray();
    _notify();
  }

  void lockAppIfEnabled() {
    if (_appLock.enabled && !_appLock.locked) {
      _appLock.lockIfEnabled();
      _syncLockAndTray();
      _notify();
    }
  }

  Future<bool> unlockWithBiometrics() async {
    final ok = await backend.authenticateBiometric(strings.unlockPorta);
    if (ok) {
      _appLock.markUnlocked();
      _syncLockAndTray();
      _notify();
    }
    return ok;
  }

  bool unlockWithPin(String pin) {
    final ok = _appLock.verifyPin(pin);
    if (ok) {
      _syncLockAndTray();
      _notify();
    }
    return ok;
  }

  Future<bool> unlockWithPinAsync(String pin) async {
    final ok = await _appLock.verifyPinAsync(pin);
    if (ok) {
      _syncLockAndTray();
      _notify();
    }
    return ok;
  }

  /// Builds a passphrase-encrypted `.porta-backup` payload (either inside the
  /// privileged desktop daemon/service when running elevated, or in a background
  /// isolate from in-sandbox Keychain/Keystore profiles) and saves it to disk.
  Future<({String encoded, String? filePath, bool includesSecrets})>
      exportEncryptedBackup(String passphrase) async {
    final privilegedEncoded = await backend.exportEncryptedBackup(passphrase);
    final String encoded;
    final bool includesSecrets;
    if (privilegedEncoded != null && privilegedEncoded.isNotEmpty) {
      encoded = privilegedEncoded;
      includesSecrets = true;
    } else {
      final nativeProfiles = await backend.exportBackupProfiles();
      includesSecrets = nativeProfiles != null && nativeProfiles.isNotEmpty;
      final rawProfiles = includesSecrets
          ? nativeProfiles
          : _snapshot.profiles.map((p) => p.toJson()).toList(growable: false);
      encoded = await ProfileBackupCodec.encryptRawProfilesAsync(
        rawProfiles: rawProfiles,
        passphrase: passphrase,
      );
    }
    String? path;
    try {
      final p = await backend.exportBackupFile(encoded);
      if (p.isNotEmpty) path = p;
    } catch (_) {}
    return (encoded: encoded, filePath: path, includesSecrets: includesSecrets);
  }

  Future<int> importEncryptedBackup(String encoded, String passphrase) async {
    final drafts = await ProfileBackupCodec.decryptProfilesAsync(
      encoded: encoded,
      passphrase: passphrase,
    );
    var imported = 0;
    for (final draft in drafts) {
      if (await saveProfile(draft)) {
        imported++;
      }
    }
    return imported;
  }

  Future<String?> exportRawContent(String content) async {
    try {
      final path = await backend.exportActivityLog(content);
      return path.isEmpty ? null : path;
    } catch (_) {
      return null;
    }
  }

  /// Toggles `bypassChina` ("China Direct" vs "Global") directly from the
  /// Overview card, performing a clean stop -> save -> reconnect cycle whenever
  /// the target profile is active so live routing stays in sync across every
  /// platform (Linux, Windows, macOS, Android, and iOS).
  Future<bool> toggleBypassChina(PortaProfile profile) async {
    final nextBypass = !profile.bypassChina;
    final wasActive = profile.active &&
        (_snapshot.running || _snapshot.connected);
    _busyCount++;
    _notify();
    try {
      if (wasActive) {
        await disconnect();
        if (_disposed) return false;
        final stopped = await _waitUntilTunnelStopped();
        if (!stopped || _disposed) {
          _errorMessage = strings.t(
            'Timed out waiting for the active tunnel to stop before switching routing mode.',
            '等待当前隧道断开超时，无法切换路由模式。',
          );
          _notify();
          return false;
        }
      }
      final ok = await saveProfile(
        ProfileDraft(
          id: profile.id,
          name: profile.name,
          serverUrl: profile.serverUrl,
          backupServers: profile.backupServers,
          transport: profile.transport,
          allowLan: profile.allowLan,
          connectAtLogin: profile.connectAtLogin,
          bypassChina: nextBypass,
          relay: profile.relay,
          browser: profile.browser,
          evasion: profile.evasion,
          tlsEch: profile.tlsEch,
          echConfig: profile.echConfig,
          excludeRoutes: profile.excludeRoutes,
          excludeDomains: profile.excludeDomains,
          trustedWifiSsids: backend.supportsTrustedWifiSsids
              ? profile.trustedWifiSsids
              : null,
          strictLeakGuard: backend.supportsStrictLeakGuard
              ? profile.strictLeakGuard
              : null,
          onDemandMode: backend.supportsTrustedWifiSsids
              ? profile.onDemandMode
              : null,
          localProxy: backend.supportsLocalProxy ? profile.localProxy : null,
          appMode: backend.supportsPerAppSplitTunnel ? profile.appMode : null,
          apps: backend.supportsPerAppSplitTunnel ? profile.apps : null,
        ),
      );
      if (wasActive && ok && !_disposed) {
        await connectProfile(profile.id);
      }
      return ok;
    } finally {
      _busyCount = (_busyCount - 1).clamp(0, 1 << 20);
      _notify();
    }
  }

  /// Resolves a profile's stored access token and its OWN gateway origin to
  /// query self-service account quota and enrolled devices (never sending one
  /// profile's token to a different active profile's gateway).
  Future<({String origin, String token})> _resolvePortalCredentials(
    PortaProfile profile,
  ) async {
    final exported = await backend.exportBackupProfiles();
    final match = exported?.cast<Map<String, dynamic>?>().firstWhere(
          (m) => m != null && (m['id'] ?? '').toString() == profile.id,
          orElse: () => null,
        );
    final token = (match?['token'] ?? '').toString().trim();
    final useConnectedOrigin = _snapshot.connected &&
        _snapshot.activeProfileId == profile.id &&
        _snapshot.connectedServer.isNotEmpty;
    final origin = useConnectedOrigin
        ? _snapshot.connectedServer
        : (profile.serverUrl.isNotEmpty
            ? profile.serverUrl
            : (profile.backupServers.isNotEmpty ? profile.backupServers.first : ''));
    if (origin.isEmpty) {
      throw const AccountServiceException(
        'Connect to a gateway first or configure a gateway URL to view account details.',
      );
    }
    if (token.isEmpty) {
      throw const AccountServiceException(
        'Could not retrieve the saved access token for this profile.',
      );
    }
    return (origin: origin, token: token);
  }

  Future<AccountOverview> fetchAccountOverview(PortaProfile profile) async {
    try {
      final proxied = await backend.fetchProfileAccount(profile.id);
      if (proxied != null) {
        return AccountOverview.fromJson(proxied);
      }
    } on PortaBackendException catch (e) {
      throw AccountServiceException(e.message);
    }
    final creds = await _resolvePortalCredentials(profile);
    return accountService.fetchAccount(
      gatewayOrigin: creds.origin,
      token: creds.token,
    );
  }

  Future<void> forgetEnrolledDevice(PortaProfile profile, String deviceId) async {
    try {
      final proxied = await backend.forgetProfileDevice(profile.id, deviceId);
      if (proxied != null) return;
    } on PortaBackendException catch (e) {
      throw AccountServiceException(e.message);
    }
    final creds = await _resolvePortalCredentials(profile);
    await accountService.forgetDevice(
      gatewayOrigin: creds.origin,
      token: creds.token,
      deviceId: deviceId,
    );
  }

  /// Constructs a full `porta://profile?...` setup URI (including stored token
  /// and fleet metadata) for sharing a profile to another personal device or
  /// duplicating it cleanly.
  Future<String?> buildShareableProfileUri(
    String profileId, {
    String? overrideName,
  }) async {
    final exported = await backend.exportBackupProfiles();
    final match = exported?.cast<Map<String, dynamic>?>().firstWhere(
          (m) => m != null && (m['id'] ?? '').toString() == profileId,
          orElse: () => null,
        );
    if (match == null) return null;
    final token = (match['token'] ?? '').toString().trim();
    if (token.isEmpty) return null;
    final p = PortaProfile.fromJson(match);
    final name = (overrideName != null && overrideName.trim().isNotEmpty)
        ? overrideName.trim()
        : p.name;
    final manifestKey = (match['manifestKey'] ?? '').toString().trim();
    final manifestSecret = (match['manifestSecret'] ?? '').toString().trim();
    final dohUrls = (match['dohUrls'] is List)
        ? (match['dohUrls'] as List)
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList()
        : const <String>[];
    final wsPath = (match['wsPath'] ?? '').toString().trim();
    final tlsSni = (match['tlsSni'] ?? '').toString().trim();
    final thumbprint = (match['thumbprint'] ?? '').toString().trim();
    final relays = (match['relays'] is List)
        ? (match['relays'] as List)
            .map((e) => e.toString().trim())
            .where((e) => e.isNotEmpty)
            .toList()
        : const <String>[];
    final params = <String>[
      'v=1',
      if (name.isNotEmpty) 'name=${Uri.encodeQueryComponent(name)}',
      if (p.serverUrl.isNotEmpty) 'server=${Uri.encodeQueryComponent(p.serverUrl)}',
      'token=${Uri.encodeQueryComponent(token)}',
      for (final b in p.backupServers) 'backup=${Uri.encodeQueryComponent(b)}',
      for (final m in p.manifestSources) 'manifest=${Uri.encodeQueryComponent(m)}',
      if (manifestKey.isNotEmpty)
        'manifest_key=${Uri.encodeQueryComponent(manifestKey)}',
      if (manifestSecret.isNotEmpty)
        'manifest_secret=${Uri.encodeQueryComponent(manifestSecret)}',
      for (final d in dohUrls) 'doh=${Uri.encodeQueryComponent(d)}',
      if (wsPath.isNotEmpty) 'ws_path=${Uri.encodeQueryComponent(wsPath)}',
      if (tlsSni.isNotEmpty) 'sni=${Uri.encodeQueryComponent(tlsSni)}',
      if (thumbprint.isNotEmpty)
        'thumbprint=${Uri.encodeQueryComponent(thumbprint)}',
      if (p.relay.isNotEmpty) 'relay=${Uri.encodeQueryComponent(p.relay)}',
      for (final r in relays) 'relay=${Uri.encodeQueryComponent(r)}',
      if (p.transport.isNotEmpty)
        'transport=${Uri.encodeQueryComponent(p.transport)}',
      ...ProfileBackupCodec.appendEvasionQueryParams(
        evasion: p.evasion,
        tlsEch: p.tlsEch,
        echConfig: p.echConfig,
      ),
      if (p.bypassChina) 'bypass_china=1',
      if (p.allowLan) 'allow_lan=1',
      for (final r in p.excludeRoutes) 'exclude=${Uri.encodeQueryComponent(r)}',
      for (final d in p.excludeDomains)
        'exclude_domain=${Uri.encodeQueryComponent(d)}',
    ];
    return 'porta://profile?${params.join('&')}';
  }

  /// Launches a lightweight HTTP captive-portal trigger URL in the OS browser
  /// so hotel/airport Wi-Fi login pages appear immediately.
  Future<bool> openCaptivePortalBrowser() {
    final trigger = _snapshot.platform == 'ios' || _snapshot.platform == 'macos'
        ? 'http://captive.apple.com/hotspot-detect.html'
        : 'http://connectivitycheck.gstatic.com/generate_204';
    return backend.openExternalUrl(trigger);
  }

  /// Formats a ready-to-paste shell environment command for [localProxySpec].
  /// Strictly rejects malformed or injected specs to prevent shell command injection.
  static String formatProxyEnvCommand(String localProxySpec, String platform) {
    final trimmed = localProxySpec.trim();
    if (trimmed.isEmpty || !isValidLocalProxyAddr(trimmed)) return '';
    final barePort = int.tryParse(trimmed);
    var hostPort = barePort != null ? '127.0.0.1:$barePort' : trimmed;
    if (hostPort.startsWith('0.0.0.0:')) {
      hostPort = '127.0.0.1:${hostPort.substring('0.0.0.0:'.length)}';
    } else if (hostPort.startsWith('[::]:')) {
      hostPort = '127.0.0.1:${hostPort.substring('[::]:'.length)}';
    }
    if (platform == 'windows') {
      return '\$env:HTTP_PROXY="http://$hostPort"; '
          '\$env:HTTPS_PROXY="http://$hostPort"; '
          '\$env:ALL_PROXY="socks5h://$hostPort"';
    }
    return 'export http_proxy="http://$hostPort" '
        'https_proxy="http://$hostPort" '
        'ALL_PROXY="socks5h://$hostPort"';
  }

  void setLogFilter(LogFilter filter) {
    if (_logFilter == filter) return;
    _logFilter = filter;
    _notify();
  }

  void toggleTheme() {
    _themeMode =
        _themeMode == ThemeMode.dark ? ThemeMode.light : ThemeMode.dark;
    themeModeNotifier.value = _themeMode;
    _persistUiPreferences();
    _notify();
  }

  void toggleLocale() {
    _locale = _locale == PortaLocale.en ? PortaLocale.zh : PortaLocale.en;
    _persistUiPreferences();
    _notify();
  }

  void _persistUiPreferences() {
    if (_preferences == null) return;
    unawaited(
      _preferences.save(
        UiPreferences(themeMode: _themeMode, locale: _locale),
      ),
    );
  }

  void clearError() {
    if (_errorMessage == null) return;
    _errorMessage = null;
    _notify();
  }

  Future<bool> _run(
    Future<PortaSnapshot> Function() action, {
    bool showBusy = true,
    bool mutatesState = true,
  }) async {
    if (_disposed) return false;
    final epochAtStart = mutatesState ? ++_mutationEpoch : _mutationEpoch;
    if (showBusy) {
      _busyCount++;
      _notify();
    }
    try {
      final next = await action();
      if (_disposed) return false;
      _errorMessage = null;
      if (mutatesState || epochAtStart == _mutationEpoch) {
        _applySnapshot(next);
      }
      return true;
    } on PortaBackendException catch (e) {
      _serviceUnavailable = e.isServiceUnavailable;
      _errorMessage = e.message;
      _notify();
      return false;
    } catch (e) {
      _errorMessage = e.toString();
      _notify();
      return false;
    } finally {
      if (showBusy) {
        _busyCount = _busyCount > 0 ? _busyCount - 1 : 0;
        _notify();
      }
    }
  }

  @override
  void dispose() {
    _disposed = true;
    _trayBridge?.dispose();
    _trayBridge = null;
    _clockTimer?.cancel();
    _clearConfirmTimer?.cancel();
    _snapSub?.cancel();
    _trafficSub?.cancel();
    _linkSub?.cancel();
    clockTick.dispose();
    trafficTick.dispose();
    themeModeNotifier.dispose();
    appLockedNotifier.dispose();
    backend.dispose();
    super.dispose();
  }
}
