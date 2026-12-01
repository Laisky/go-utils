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

Delivery reads at most 1 MiB of each response, after any decompression by the
transport, and ignores the rest. This limit keeps a faulty or hostile endpoint
from using up memory or delaying `Close`, and cannot be changed. Normal
responses are much smaller. If the JSON reply does not end within the limit,
the delivery is logged as failed, although the server may have accepted the
alert. The limit is applied to a copy of the client for each delivery, so the
supplied client and the requests it sends do not change.

HTTP endpoints and redirects remain supported. Go 307/308 redirects can replay
the GraphQL POST body, including its token and message, and custom headers can
be forwarded to another origin. Choose destinations and redirect policy suitable
for your application. This documented HTTP behavior is not an SDK-created
vulnerability and does not justify overriding explicit caller policy.
