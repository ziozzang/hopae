# Hopae security patch to Hangang Runtime

This is hangang-runtime 0.1.2, copied from https://github.com/ziozzang/hangang-runtime at bf3ba2c0ccfb8603a34b14a30bc52d5112f0677a (MIT, per upstream Cargo.toml).

Hopae security patch, 2026-10-25: use the maintained rustls::pki_types PEM APIs instead of rustls-pemfile (RUSTSEC-2025-0134), and disable TLS certificate compression explicitly. No transport API changes. Remove this patch after upstream adopts these changes.

Plain HTTP listeners now use bounded sockets (2048), headers (32 KiB, 64 fields, 5 seconds) and connection retirement (295 seconds after the first headers, with at most 5 seconds to receive those headers). HTTPS retires 300 seconds after its TLS handshake. At retirement, Hyper disables HTTP/1 keep-alive and sends `Connection: close` if response headers are still writable; already-started bodies finish before EOF. HTTP/2 sends GOAWAY and drains active streams. Both listeners allow at most 30 further seconds to finish existing requests and responses, without resetting the allowance for traffic. This covers Hopae's existing 5-second body read and 10-second provider-call budgets plus response delivery. Header, handshake, body, per-call and socket-capacity limits remain in force. The independent server-shutdown drain remains 5 seconds.

Regression tests reproduce a 2-second request started at connection age 294 seconds, a 2 MiB response held across retirement, HTTP/1 pipelined-request refusal, HTTP/2 GOAWAY while a stream remains active, and cancellation of a stuck handler after the completion allowance. They use real loopback TCP connections and a controlled Tokio clock; excessive and stalled header tests remain enabled.

This selected source snapshot omits the upstream Korean README and its navigation link; no license or source text is removed.

The vendored package is a workspace member so its header and transport regression tests run against this patch.

Rust source is formatted to the workspace style; formatting does not change the upstream clock or ingress semantics.
