<p align="center"><img src="assets/logo/sidera.svg" width="96" height="96" alt="sidera: a white four-pointed star with an S cut out of it, in a starry sky"></p>

# sidera-vault-plugin

The secret source of [sidera](https://github.com/dihedron/sidera) for HashiCorp Vault and OpenBao: a course writes `secret("vault:kv/db#password")`, and sidera asks the plugin for the value when an operation needs it. Key-value secrets (KV versions 1 and 2) and dynamic secrets, whose leases are revoked when the run ends.

The design is in sidera's repository: §5 and §7 of [sidera-secret-sources.md](https://github.com/dihedron/sidera/blob/main/.specs/sidera-secret-sources.md).

## Status

Version 0.5.0, a preview, for trying the plugin out and commenting on it. Until 1.0.0, its settings may change between releases. It needs sidera 0.13.0 or later, and its packages for Linux 0.23.0.

New in 0.5.0:

- **Sign in with a token that says who runs sidera**: `jwt: {role: ..., token: identity:openbao}`, with sidera 0.29.0 and SPIRE. No token of the store then lies on the controller. Other signed tokens, such as those of a pipeline, work too, from `env:` or `file:`.
- **SSH certificates**: with `ssh.certificates` in `sidera.yaml` and sidera 0.29.0, the SSH engine of OpenBao or Vault signs a key that sidera makes for each run. No key that opens the hosts lies on the controller.
- The Windows binary has an icon and the details of its version.

Before upgrading:

- Nothing has to change: `token` and `approle` work as before, and so does sidera 0.13.0 with them.

New in 0.4.0:

- **Packages for Linux**: `.deb`, `.rpm` and `.apk`, for amd64 and arm64. They put the plugin where `sidera plugin install vault` finds it, without a version or a file. A package alone, or its upgrade, changes no project: each one pins the plugin in its `sidera.lock`, as before.

Before upgrading:

- Nothing else has changed. The archive installs as before: `sidera plugin install vault@0.4.0 FILE`.
- The packages need sidera 0.23.0 or later, installed from its own package.

New in 0.3.1:

- **The manual says more**: how a host's SSH key comes from here (`ssh_key`, with sidera 0.18.0), and how courses take their passwords.
- The plugin does what it did in 0.3.0. It is built with the SDK of sidera 0.17.0.

There is nothing to do before upgrading.

New in 0.3.0:

- **The range of sidera versions is an interval**, `[0.13.0,)`, as sidera 0.13.0 reads them. The plugin does what it did in 0.2.0.

Before upgrading:

- Install sidera 0.13.0, then this plugin: `sidera plugin install vault@0.3.0 FILE`.
- Write the ranges of your courses again: `REQUIRES = requires(sidera = "[0.13.0,)", plugins = {"vault": "[0.3.0,)"})`.

New in 0.2.0:

- **The plugin says which versions of sidera it works with**: sidera 0.12.0 compares it before it installs or starts a plugin, and refuses one that does not say it, such as the earlier versions of this one.

Before upgrading:

- Install sidera 0.12.0, then this plugin: `sidera plugin install vault@0.2.0 FILE`.
- A course may say which versions of the plugin it works with, in `REQUIRES`.

New in 0.1.0:

- **The backend `vault`**: references `vault:PATH#FIELD`, for Vault and OpenBao over HTTPS, with a token, or by a login with an AppRole or a signed token such as SPIRE's (whose own token is renewed during the run, and revoked when the plugin shuts down), a namespace, and the system's CAs or one of the project.
- **KV versions 1 and 2**: on a version 2 mount, `data/` is inserted as `vault kv get` does. A string field gives the string, any other its JSON.
- **One read per path and run**, so that the fields of a dynamic secret match, and its **lease revoked** at the end of the run, however it ended.
- **The sidera-vault-plugin Manual**, attached to the release as a PDF: setup, operation and architecture and design, with the reference of the settings generated from the plugin's manifest.

Known limits:

- Only token, AppRole and JWT logins: Kubernetes and certificate logins are not supported yet.
- Reads of one run go one at a time.
- The plugin reads secrets and has SSH certificates signed; it never writes, renews or rotates a secret.

## Install

Check the release, then install the binary into a project:

```bash
repo=https://raw.githubusercontent.com/dihedron/sidera-vault-plugin/main
curl -fsSLO $repo/packaging/signing-key.asc
gpg --import signing-key.asc
gpg --verify checksums.txt.asc checksums.txt      # "Good signature from sidera-vault-plugin packaging"
sha256sum --check --ignore-missing checksums.txt
```

From the package, on Linux, with sidera 0.23.0 or later from its own package; there are an `.rpm` and an `.apk` too:

```bash
sudo apt install ./sidera-vault-plugin_0.5.0_linux_amd64.deb
sidera plugin install vault                      # in the project
```

From the archive:

```bash
tar xzf sidera-vault-plugin_0.5.0_Linux_x86_64.tar.gz sidera-vault
sidera plugin install vault@0.5.0 ./sidera-vault
```

## Use

In `sidera.yaml`:

```yaml
plugins:
  vault:
    address: https://vault.example.org:8200
    ca: certs/vault-ca.pem        # optional: the CA to trust instead of the system's
    token: env:VAULT_TOKEN        # or approle: {role_id: ..., secret_id: file:.state/secret-id}, or jwt: {role: ..., token: identity:openbao}
```

In a course:

```python
load("@op//file", "file")

REQUIRES = requires(sidera = "[0.13.0,)", plugins = {"vault": "[0.3.0,)"})

def main(ctx):
    for h in ctx.fleet.all():
        file.content(h, path = "/etc/app/db.password", mode = "0600",
                     secret_data = secret("vault:kv/deploy/db#password"))
```

With sidera 0.18.0, the SSH key of a host or a group can come from here too, in `fleet.star`:

```python
group("web", ssh_key = secret("vault:kv/deploy/ssh#private_key"))
```

With sidera 0.29.0, the store can sign an SSH certificate for each run instead, so that no key opens the hosts for good, in `sidera.yaml`:

```yaml
ssh:
  certificates:
    - signer: vault:ssh/sign/deploy
```

The manual says more: policies, AppRole, dynamic secrets, errors.

## Build

```bash
make          # lint, then build for the current platform into dist/
make test     # tests with coverage and the race detector (OpenBao in Docker, when there is Docker)
make lab      # sidera itself with the plugin, against OpenBao and PostgreSQL in containers
make help     # every target
```

Building needs Go (the version in `go.mod`), [GoReleaser](https://goreleaser.com) v2 and golangci-lint v2.14.

[RELEASING.md](RELEASING.md) says how a release is made.

## License

AGPL-3.0-only; see [LICENSE](LICENSE). The plugin links OpenBao's Go client, which is MPL-2.0. sidera is under the same license, and runs the plugin as a separate program.
