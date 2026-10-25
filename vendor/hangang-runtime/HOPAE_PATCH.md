# Hopae security patch to Hangang Runtime

This is hangang-runtime 0.1.2, copied from https://github.com/ziozzang/hangang-runtime at bf3ba2c0ccfb8603a34b14a30bc52d5112f0677a (MIT, per upstream Cargo.toml).

Hopae security patch, 2026-10-25: use the maintained rustls::pki_types PEM APIs instead of rustls-pemfile (RUSTSEC-2025-0134), and disable TLS certificate compression explicitly. No transport API changes. Remove this patch after upstream adopts these changes.

Plain HTTP listeners now use bounded sockets (2048), headers (32 KiB, 64 fields, 5 seconds) and connection lifetime (300 seconds), matching the existing HTTPS bounds. Regression tests cover excessive and stalled headers.

This selected source snapshot omits the upstream Korean README and its navigation link; no license or source text is removed.

The vendored package is a workspace member so its header and transport regression tests run against this patch.

Rust source is formatted to the workspace style; formatting does not change the upstream clock or ingress semantics.
