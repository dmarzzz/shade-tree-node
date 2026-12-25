# Temporary Arti descriptor phase-budget patch

Related: https://github.com/dmarzzz/shade-tree-node/issues/555 (non-closing reference).

Only `tor-dirclient` and `tor-hsclient` 0.46.0 are patched. Their published crate archives match the checksums in `arti-provenance.json` and the prior Cargo.lock. Upstream source and license declarations are retained. The shared MIT/Apache license texts are included from the exact Arti commit recorded in the crate archives. Only the two request-path source files and the focused test differ from those archives; redundant original manifests and the unused hidden-service crate lockfile are omitted. No other dependency version changes.

The circuit-derived round-trip estimate previously wrapped the entire descriptor request, including body transfer. The new directory API applies the same budget to request write/flush and headers. Successful response bodies retain the downloader's existing fixed ten-second timer, which progress does not reset. Ordinary directory callers retain the existing API and behavior. The descriptor caller preserves timeout classification and retry-error precedence. Circuit/stream deadlines, retries, byte/decompression limits, parsing, descriptor validation and all ShadeNet admission/accounting/isolation code are unchanged.

Vendoring two crates is a temporary dependency-level correction: the required phase boundary is internal to Arti and cannot be changed through ShadeNet's existing configuration. Root `[patch.crates-io]` entries keep the correction auditable and usable in offline builds without depending on a moving external fork. Remove these overrides and vendor directories once an Arti release provides the correction, then rerun the regression. The root patch applies to builds of this workspace; it is not a portable downstream published-crate override. The SDK is currently `publish = false`.

## Offline regression

`cargo test --manifest-path vendor/tor-dirclient/Cargo.toml --locked --features hs-client,tor-netdoc/hs-client --lib descriptor_phase_budget`

The in-memory asynchronous fixture uses Arti's existing mock runtime with automatic time advancement and synthetic bytes, with no sockets or network. Seventeen scenarios compare the unchanged API under the original outer deadline against the phased API: fast and delayed bodies, late/missing headers, fixed body stalls, late completion, delayed EOF, early EOF, I/O and size errors, compressed responses, blocked writes/flushes, and HTTP refusal/rate-limit responses. It asserts identical request bytes/count, no retries, the fixed body bound and rejection by the real descriptor validator. Delayed headers remain subject to the original deadline. HTTP framing is unchanged; completion still includes EOF/decompression.

Rendezvous and application-ACK failures are outside this correction. No diagnostics, deployment data or runtime settings are included.

The regression adds no dependency declarations: it uses the directory crate's existing test dependencies. CI runs it separately because these vendored crates are excluded from the ShadeNet workspace version checks.
