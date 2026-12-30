# Vendored OpenSnitch daemon and eBPF sources

This directory contains an unmodified copy of the upstream OpenSnitch
interception daemon (`daemon/`) and its eBPF C programs (`ebpf_prog/`) so the
outwatch repository and release artifacts can be built and run standalone.

- Upstream project: https://github.com/evilsocket/opensnitch
- Upstream commit copied: `a1353848ba1b660320e90cefea782c3fba272c00`
- Upstream daemon version: 1.9.0 (`daemon/core/version.go`)
- License: GNU GPL v3.0 or later (see `LICENSE` in this directory and the
  repository root `LICENSE`). Copyright belongs to the OpenSnitch authors and
  contributors.

outwatch itself is an independent console UI/service (`outwatchd`) that speaks
OpenSnitch's `ui.proto` protocol. The vendored code here is the unchanged
interception engine and eBPF programs; build instructions live in the top-level
`REFERENCE.md` and `scripts/build_opensnitchd.py`.

Build integration is performed by top-level scripts/packaging. For
standalone/offline builds we additionally include:

- `daemon/ui/protocol/ui.pb.go` and `ui_grpc.pb.go` (generated from the
  repository's `proto/ui.proto`; upstream keeps these generated at build time),
- `daemon/vendor/` (Go module dependencies produced by `go mod vendor`).

The upstream Go/C source files themselves are unmodified.
