# Remote alert content and explicit policies

The default now preserves application-chosen messages and supported Zap fields.
It does not select a content filter or redact credential-shaped values on the
application's behalf. See [HTTP alert content and admission](../docs/http-alert-content.md)
for the complete representation, migration, size, delivery and receiver contract.

`WithAlertDiagnosticRedaction()` explicitly opts into the former default policy:
sanitized entry messages/logger names and primitive diagnostic fields, sanitized
error text, no complex marshalers, and namespace-stop behavior. Its established
1 MiB diagnostic marker is part of that explicitly selected projection only.
`WithAlertFieldAllowlist(...)` retains the previous explicit exact-name/type filter
and targeted redaction. An empty list selects metadata only; later allowlists
replace earlier ones. The allowlist takes precedence over diagnostic redaction
regardless of option order. `SanitizeDiagnosticText` remains an application-owned
text projection. Tests keep the historical assertions under these explicit modes.

Attach `GetZapCore()` directly using a Zap tee to preserve eager `With` snapshots
and namespace ordering. `GetZapHook()` is retained but deprecated for bound-context
use because it cannot recover earlier encoding/order from the enclosing core.

The complete alert is capped at 16 KiB by default, configurable through 1 MiB.
Whole-entry overflow or encoding failure rejects admission; the faithful default
never substitutes a marker or omits a field to fit. The existing nonblocking
20-message queue, optional rate limiter and asynchronous HTTP sender remain.
Local admission is not recipient delivery. `Close` cancels rather than flushes;
`Done` follows release of queued payload references. Transport diagnostics remain
fixed messages without application payload, alert token or raw remote error.

## Caller-controlled HTTP delivery

Use `WithAlertHTTPClient(client)` to configure transport, TLS trust, proxy,
cookies, redirects and client timeout. The supplied client is used without
mutation. Do not mutate it concurrently with delivery. A nil or omitted client
retains the existing standard `net/http` client with the alert timeout.
`WithAlertPushTimeout` still bounds every request through its context; a shorter
client timeout also applies. Close cancels in-flight requests rather than flushing.

GraphQL reads at most 1 MiB of the final response, after any decompression by
the transport. This fixed budget bounds the response-processing work done by
Alert. A complete JSON reply within the budget still succeeds with extra data
following it. If the reply needs more bytes, delivery is logged as failed even
if the server accepted the alert. GraphQL uses the selected HTTP client
without wrapping the transport or mutating its response. The budget does not
cover reads in caller-provided redirect callbacks, net/http's own redirect
handling, or buffering inside a custom transport.

The default still supports HTTP and caller-selected redirect handling, including
local receivers. For production receivers that accept HTTPS directly, add
`WithAlertHTTPSOnly()` to `NewAlert`. This rejects endpoints without an absolute
HTTPS URL, with URL user information, or with a numeric port outside 0–65535
at construction. Omit the port to use the HTTPS default. Use the final
receiver URL: redirect responses do not trigger another request and are treated
as failed deliveries. Existing alert admission and diagnostic behavior stays the
same.

The option keeps the caller's timeout, cookie jar and transport, including custom
trust roots, but replaces the redirect policy on an internal client copy. It never
calls or changes the caller's redirect callback. Use a trusted client transport
with TLS peer verification enabled; the option does not change TLS configuration.
