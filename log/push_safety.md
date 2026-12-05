# Log pusher delivery and diagnostics

The default pusher has one worker, a 128-entry queue and a 64 KiB per-entry
limit. Enqueue never waits for a slow sender. A full queue returns
`ErrPusherQueueFull` and increments `Stats().Dropped`; oversized entries and
post-cancellation entries are rejected too. A zero-length queue is supported,
but accepts only when its receiver is already ready. The default is best effort,
not a durable logging or billing channel.

Every send receives a 30-second deadline unless the caller already has an earlier
one. `WithPusherSendTimeout` sets a different positive worker deadline. Direct
`PusherHTTPSender.Send` calls also impose the 30-second ceiling, even when the
supplied HTTP client has no timeout. The constructor copies client configuration
and headers and supplies a default client when nil is passed.

Custom senders must honor context cancellation. Custom formatters and filters
must return promptly. The library does not spawn a disposable goroutine for each
blocked callback or pretend it can forcibly stop arbitrary callback code.
`Close` is idempotent: it cancels the worker and abandons queued entries, without
flushing. `Done` signals actual worker termination. Keep durable delivery in a
separate acknowledged spool when it is required.

`Stats` exposes enqueued, delivered, failed and rejected entries without logging
back through a potentially recursive hook. Enqueued includes pending/in-flight
entries; shutdown-abandoned entries are not counted as enqueue rejections.

HTTP endpoint diagnostics show only scheme and authority. Userinfo, path, query,
fragment and malformed input are excluded. The private cause remains available
through explicit `errors.Is`/`errors.As` classification, but is not part of a
printable `Unwrap` chain. Do not log an original error extracted with `errors.As`.
HTTP response payloads and user-provided message bodies are separate data and
must not contain credentials intended to remain secret from their recipients.

## Caller-controlled HTTP delivery

`NewPusherHTTPSender` retains the supplied client's Transport, CheckRedirect,
Timeout and Jar in its existing shallow configuration copy. Transport and jar
remain shared; callers must not mutate them concurrently. A nil client uses
standard `net/http` defaults. HTTP, TLS trust, proxy and redirect choices belong
to the application. Existing payload, header-copy and deadline behavior is unchanged.

For production receivers that accept HTTPS directly, use
`NewPusherHTTPSOnlySender(client, endpoint, headers)` instead and handle its
configuration error before passing it to `WithPusherSender`. It rejects non-HTTPS
endpoints, URL user information, and numeric ports outside 0–65535 before
sending anything. Omit the port to use the HTTPS default. Use the final
receiver URL regardless of redirect policy on the original client. Redirects are
not followed, and a non-200 response still fails delivery.

The new constructor preserves the client's timeout, cookie jar and transport,
including custom trust roots. Redirect handling is replaced on a private client
copy; the original is not changed. Use a trusted client transport with TLS
peer verification enabled. Neither constructor changes payloads, headers, the
per-send deadline, or endpoint diagnostic redaction.
