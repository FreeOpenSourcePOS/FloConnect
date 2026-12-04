# Agent notes

- Design of record: `docs/design.md`.
- Cloudflare only; no other server adapter and no support for old POS versions.
- Keep the Cloudflare bill as low as possible. Per-store hostnames, if needed, go on `flo.best`.
- This repository is public: never commit secrets, account IDs or local paths.
- Run execution work through `claude -p` workers to save the desktop session tokens.
