# sidera-vault-plugin

- **Status:** Implemented in 0.1.0
- **Builds on:** sidera's `.specs/sidera-secret-sources.md` §5 (the backend `vault`) and §7 (threat model); sidera 0.10.2

What this repository adds to sidera's spec:

1. **Client.** OpenBao's Go client, `github.com/openbao/openbao/api/v2`, built from `api.NewConfig` (no environment), with TLS 1.2 or later and 30 seconds per request.
2. **Shutdown.** The AppRole token is revoked by the secret source's `Close(ctx)`, which sidera's SDK calls at shutdown (0.10.1). A configured token is never revoked.
3. **Cache.** Reads are cached by path for the run and dropped at `Release`. One lock serialises the reads, so that two fields of a dynamic path come from one read. The lease of a path goes with the first field asked.
4. **Locations.** `PATH#FIELD`: one `#`; no empty, `.` or `..` segment; no `?`. `FuzzLocation` checks it.
5. **KV version.** Looked up once per mount through `sys/internal/ui/mounts/PATH`; a 403 or 404 there reads the path as version 1, as the `vault` CLI does.
6. **Errors.** 401 and 403, and a 400 at login: `permission`. 404 and missing fields: `not_found`. Network errors, 429 and 5xx: `unavailable`. Anything else, and a malformed location: `invalid_argument`. Messages keep Vault's error strings, never a raw body.
7. **Release.** A 400 or 404 on revoke means the lease is gone: no error.
8. **Tests.** A fake store over TLS for the units; OpenBao dev (TLS) and PostgreSQL in Docker for `sdktest.SecretSource` (skipped without Docker); `make lab` runs sidera itself with the plugin.
