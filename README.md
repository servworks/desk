# desk

Standalone Servworks project management, ticketing, cycles, and roadmaps platform (`servworks/desk`).

- Single Rust binary (`desk serve`, `desk admin`, client CLI with `--json`).
- 100% standalone on SQLite (WAL + FTS5), with optional protocol-only integrations for `veco`, `cast`, `bank`, `silo`, `gate`, and `halo`.
- Full `UNIFIED_INTERFACES.md` and `oath` PQ JWS (`HS512` + `ML-DSA-65`) compliance.
