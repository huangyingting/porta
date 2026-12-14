/*
 * Porta tunnel C interface, for the macOS and iOS packet tunnel extension.
 *
 * Build libporta.a with the porta-apple crate (see apple/README.md). All
 * functions may be called from any thread. Strings are NUL-terminated UTF-8.
 * Errors are written into caller buffers; account denials start with
 * "account-denied:CODE:".
 */
#ifndef PORTA_H
#define PORTA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PORTA_OK 0
/* The tunnel failed in a way that reconnecting may fix. */
#define PORTA_RETRYABLE (-1)
/* Reconnecting with the same settings will fail again. */
#define PORTA_PERMANENT (-2)
/* The gateway refused the account or device; see the error text. */
#define PORTA_DENIED (-3)

#define PORTA_TRANSPORT_AUTO 0
#define PORTA_TRANSPORT_HTTP2 2
#define PORTA_TRANSPORT_HTTP3 3
#define PORTA_TRANSPORT_PREFER_HTTP2 4
#define PORTA_TRANSPORT_WEBSOCKET 5

typedef struct PortaIdentity PortaIdentity;
typedef struct PortaSession PortaSession;
typedef struct PortaLocalProxy PortaLocalProxy;

/*
 * Signs message with the device's P-256 key (ECDSA over SHA-256, such as
 * kSecKeyAlgorithmECDSASignatureMessageX962SHA256) and writes the DER
 * signature. Returns 0 on success.
 */
typedef int32_t (*PortaSignCallback)(void *context, const uint8_t *message,
                                     size_t message_length, uint8_t *signature,
                                     size_t signature_capacity,
                                     size_t *signature_length);

/* What a session connects to; optional strings may be NULL. */
typedef struct PortaConfig {
  /* Gateway origin, such as "https://vpn.example.com:8443". */
  const char *server;
  const char *token;
  /* Numeric gateway address to dial instead of resolving server. */
  const char *remote_address;
  /* PEM CA certificate for a privately signed gateway. */
  const char *ca_path;
  /* SHA-256 thumbprint the gateway certificate must match. */
  const char *thumbprint;
  /* Optional TLS ClientHello SNI hostname override (DNS name). */
  const char *tls_sni;
  /* Optional custom HTTP/1.1 WebSocket upgrade path (defaults to "/v1/ws"). */
  const char *ws_path;
  /* Optional comma-separated IPv4/IPv6 CIDRs bypassed outside a full tunnel. */
  const char *exclude_routes;
  /* Optional comma-separated HTTPS DoH resolver URLs or "auto". */
  const char *doh_urls;
  /* Non-zero to bypass Mainland China domestic IPv4/IPv6 supernets. */
  uint32_t bypass_china;
  /* One of the PORTA_TRANSPORT_ values. */
  uint32_t transport;
  /* Connection deadline; 0 means 15 seconds. */
  uint32_t timeout_ms;
  /* Optional DPI evasion preset ("off", "auto", "aggressive") or JSON EvasionConfig. */
  const char *evasion;
  /* Optional RFC 9849 TLS ECH mode ("off", "auto", "require"). */
  const char *tls_ech;
  /* Optional base64-encoded RFC 9849 ECHConfigList. */
  const char *ech_config;
} PortaConfig;

/* The library version, a static string. */
const char *porta_version(void);

/* Loads the device key from path, creating it on first use; NULL on error. */
PortaIdentity *porta_identity_file(const char *path, const char *device_name,
                                   char *error, size_t error_capacity);

/*
 * An identity whose key the app keeps, such as a Secure Enclave key.
 * public_key is its DER SubjectPublicKeyInfo. context is passed back to sign
 * and must outlive the identity and every session connected with it.
 */
PortaIdentity *porta_identity_external(const uint8_t *public_key,
                                       size_t public_key_length,
                                       const char *device_name,
                                       PortaSignCallback sign, void *context,
                                       char *error, size_t error_capacity);

/* The device ID ("d-..."), valid until the identity is freed. */
const char *porta_identity_device_id(const PortaIdentity *identity);

/* Frees an identity; sessions connected with it keep working. */
void porta_identity_free(PortaIdentity *identity);

/*
 * Connects a tunnel. Returns NULL and writes error on failure; status, if
 * not NULL, receives PORTA_OK or the failure class.
 */
PortaSession *porta_connect(const PortaConfig *config,
                            const PortaIdentity *identity, int32_t *status,
                            char *error, size_t error_capacity);

/*
 * Writes the session's network settings as JSON and returns the length the
 * JSON needs without the NUL; retry with a larger buffer when the result is
 * not smaller than capacity. The object holds "address" (IPv4 /32),
 * "gateway", "address6" (/128 or null), "dns", "mtu", "transport",
 * "routes" and "routes6" (split-tunnel prefixes; empty for a full tunnel),
 * "dnsDomains", "fullTunnel" and "account" limits.
 */
int64_t porta_session_info(const PortaSession *session, char *buffer,
                           size_t capacity);

/* Sends one IP packet into the tunnel; PORTA_OK or a failure class. */
int32_t porta_send(const PortaSession *session, const uint8_t *packet,
                   size_t length, char *error, size_t error_capacity);

/*
 * Sends a batch of IP packets packed as repeated `[u16 big-endian length][bytes]`
 * frames in a single FFI crossing and writes total accepted packet bytes to
 * `*sent_bytes_out` (if non-NULL). Returns PORTA_OK or a failure class.
 */
int32_t porta_send_batch(const PortaSession *session, const uint8_t *packed,
                         size_t packed_length, uint64_t *sent_bytes_out,
                         char *error, size_t error_capacity);

/*
 * Waits up to timeout_ms for an IP packet and copies it into buffer.
 * Returns its length, 0 on timeout, or a negative failure class.
 */
int64_t porta_receive(const PortaSession *session, uint8_t *buffer,
                      size_t capacity, uint32_t timeout_ms, char *error,
                      size_t error_capacity);

/*
 * Waits up to timeout_ms for the first IP packet, then drains up to
 * max_packets - 1 immediately queued packets into buffer as repeated
 * `[u16 big-endian length][bytes]` frames. Returns total bytes written,
 * 0 on timeout, or a negative failure class.
 */
int64_t porta_receive_batch(const PortaSession *session, uint8_t *buffer,
                            size_t capacity, uint32_t max_packets,
                            uint32_t timeout_ms, char *error,
                            size_t error_capacity);

/*
 * Toggles adaptive mobile power-saving keepalive mode (enabled != 0) on an
 * active session (e.g., during iOS NEPacketTunnelProvider sleep/wake).
 */
void porta_set_power_save(const PortaSession *session, uint32_t enabled);

/*
 * Attempts live QUIC connection migration onto a fresh UDP socket without
 * tearing down the tunnel lease. Returns PORTA_OK on confirmed migration,
 * or PORTA_RETRYABLE / PORTA_PERMANENT so the caller can fall back to reconnect.
 */
int32_t porta_migrate_network(const PortaSession *session, char *error,
                              size_t error_capacity);

/*
 * Configures comma-separated exclude domain patterns (exact or `*.example.com`)
 * for live lease-DNS-authenticated response snooping on this session.
 */
int32_t porta_session_set_exclude_domains(const PortaSession *session,
                                          const char *domains_csv);

/*
 * Polls dynamically learned IPv4/IPv6 bypass CIDRs (comma-separated) when the
 * dynamic domain cache version advances past `*last_version_inout`. Updates
 * `*last_version_inout` and returns the required byte length (0 when unchanged,
 * -1 on invalid session).
 */
int64_t porta_session_poll_dynamic_excludes(const PortaSession *session,
                                            uint64_t *last_version_inout,
                                            char *buffer, size_t capacity);

/* Ends the tunnel; blocked and later receives fail. Free with porta_close. */
void porta_cancel(const PortaSession *session);

/* Closes and frees a session; no other call on it may run concurrently. */
void porta_close(PortaSession *session);

/*
 * Resolves signed/encrypted gateway manifests, encrypted DoH (A/AAAA/TXT),
 * browser-impersonated latency probing, and weighted gateway failover from a
 * JSON configuration object:
 *   {
 *     "serverUrls": ["https://..."],
 *     "relays": ["https://...=203.0.113.7:443"],
 *     "manifestSources": ["https://...", "dns:_porta.example.com"],
 *     "manifestKey": "...",
 *     "manifestSecret": "...",
 *     "dohUrls": ["auto"],
 *     "caPath": "/optional/ca.pem",
 *     "thumbprint": "",
 *     "transport": "auto",
 *     "cacheDir": "/optional/cache/dir"
 *   }
 * Returns a heap-allocated NUL-terminated JSON array of ordered endpoints
 * (`[{"server","remoteAddress","transport","thumbprint"}]`) that the caller
 * frees with porta_string_free(). Returns NULL and writes error on failure;
 * status, if not NULL, receives PORTA_OK or the failure class.
 */
char *porta_resolve_candidates(const char *config_json, int32_t *status,
                               char *error, size_t error_capacity);

/* Frees a string returned by porta_resolve_candidates(); safe on NULL. */
void porta_string_free(char *value);

/*
 * Clears transient per-network DNS, NAT64, QUIC blackhole, and circuit-breaker
 * state after switching physical networks (such as Wi-Fi <-> cellular).
 */
void porta_notify_network_change(void);

/*
 * Cancels all in-flight porta_resolve_candidates() and porta_connect() calls so
 * NEPacketTunnelProvider.stopTunnel completes without waiting for timeouts.
 */
void porta_cancel_pending(void);

/*
 * Resets the pending-operation cancellation token before starting a new tunnel.
 */
void porta_reset_pending_cancellation(void);

/*
 * Starts an optional local HTTP CONNECT + SOCKS5 proxy bound to bind_addr
 * (e.g. "127.0.0.1:1080", "0.0.0.0:1080", or "1080"). Outbound forwarding is
 * gated by porta_local_proxy_set_active(). Returns NULL and writes error on
 * failure.
 */
PortaLocalProxy *porta_local_proxy_start(const char *bind_addr, char *error,
                                         size_t error_capacity);

/*
 * Toggles tunnel readiness for an active PortaLocalProxy. Setting active=0
 * refuses new dials and immediately cancels live relayed streams.
 */
void porta_local_proxy_set_active(const PortaLocalProxy *proxy, uint32_t active);

/* Shuts down and frees a PortaLocalProxy; safe on NULL. */
void porta_local_proxy_stop(PortaLocalProxy *proxy);

#ifdef __cplusplus
}
#endif

#endif /* PORTA_H */
