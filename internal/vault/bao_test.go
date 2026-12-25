package vault

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/sidera/pkg/sdk/sdktest"
)

// bao is an OpenBao dev server with TLS in a container, next to a
// PostgreSQL for the database engine.
type bao struct {
	t       *testing.T
	id, net string
	addr    string // https://127.0.0.1:PORT
	ca      string // the CA's file, on this machine
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	// stdout only: a pull prints its progress on stderr
	var stderr strings.Builder
	c := exec.Command("docker", args...)
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// startBao skips without Docker: go test ./... passes anywhere, CI runs it.
func startBao(t *testing.T) *bao {
	t.Helper()
	if testing.Short() {
		t.Skip("-short: no containers")
	}
	if runtime.GOOS != "linux" {
		t.Skip("the images are Linux's")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("no docker")
	}
	b := &bao{t: t, net: fmt.Sprintf("sidera-vault-test-%d", time.Now().UnixNano())}
	docker(t, "network", "create", b.net)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", b.net).Run() })
	pg := docker(t, "run", "-d", "--rm", "--network", b.net, "--network-alias", "pg", "-e", "POSTGRES_PASSWORD=pg-test-only", "postgres:17-alpine")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", pg).Run() })
	b.id = docker(t, "run", "-d", "--rm", "--network", b.net, "-p", "127.0.0.1::8200", "--entrypoint", "sh", "openbao/openbao:latest",
		"-c", "mkdir -p /tmp/certs && exec bao server -dev -dev-tls -dev-tls-cert-dir=/tmp/certs -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", b.id).Run() })
	b.addr = "https://127.0.0.1:" + docker(t, "inspect", "-f", `{{(index (index .NetworkSettings.Ports "8200/tcp") 0).HostPort}}`, b.id)
	b.ca = filepath.Join(t.TempDir(), "ca.pem")
	wait(t, "openbao", func() error {
		out, err := exec.Command("docker", "exec", b.id, "cat", "/tmp/certs/vault-ca.pem").Output()
		if err != nil {
			return err
		}
		if err := os.WriteFile(b.ca, out, 0o600); err != nil {
			return err
		}
		_, err = b.try("status")
		return err
	})
	wait(t, "postgres", func() error { return exec.Command("docker", "exec", pg, "pg_isready", "-U", "postgres").Run() })
	return b
}

func wait(t *testing.T, what string, ok func() error) {
	t.Helper()
	var err error
	for range 120 {
		if err = ok(); err == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s did not start: %v", what, err)
}

// try runs the bao command in the container, as root.
func (b *bao) try(args ...string) (string, error) {
	out, err := exec.Command("docker", append([]string{"exec", "-e", "BAO_ADDR=https://127.0.0.1:8200", "-e", "BAO_CACERT=/tmp/certs/vault-ca.pem",
		"-e", "BAO_TOKEN=root", b.id, "bao"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (b *bao) run(args ...string) string {
	b.t.Helper()
	out, err := b.try(args...)
	if err != nil {
		b.t.Fatalf("bao %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// project writes a sidera.yaml with the plugin's settings.
func (b *bao) project(settings string) string {
	root := b.t.TempDir()
	y := "plugins:\n  vault:\n    address: " + b.addr + "\n    ca: " + b.ca + "\n" + settings
	if err := os.WriteFile(filepath.Join(root, "sidera.yaml"), []byte(y), 0o600); err != nil {
		b.t.Fatal(err)
	}
	return root
}

func TestOpenBao(t *testing.T) {
	b := startBao(t)
	b.run("secrets", "enable", "-path=old", "-version=1", "kv")
	b.run("kv", "put", "-mount=old", "app", "token=v1-token", `tags=["a"]`)
	b.run("kv", "put", "-mount=secret", "db", "password=v2-password", "port=5432")
	b.run("secrets", "enable", "database")
	b.run("write", "database/config/pg", "plugin_name=postgresql-database-plugin", "allowed_roles=app",
		"connection_url=postgresql://{{username}}:{{password}}@pg:5432/postgres?sslmode=disable", "username=postgres", "password=pg-test-only")
	b.run("write", "database/roles/app", "db_name=pg", "default_ttl=5m", "max_ttl=10m",
		`creation_statements=CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`)
	b.run("auth", "enable", "approle")
	b.run("write", "sys/policies/acl/reader", `policy=path "secret/*" { capabilities = ["read"] }`)
	b.run("write", "auth/approle/role/ci", "token_policies=reader", "token_ttl=10m")
	roleID := b.run("read", "-field=role_id", "auth/approle/role/ci/role-id")
	secretID := b.run("write", "-f", "-field=secret_id", "auth/approle/role/ci/secret-id")

	t.Run("token", func(t *testing.T) {
		t.Setenv("BAO_TEST_TOKEN", "root")
		sdktest.SecretSource(t, Plugin(), b.project("    token: env:BAO_TEST_TOKEN\n"), []sdktest.SecretCase{
			{Ref: "vault:secret/db#password", Want: "v2-password"},
			{Ref: "vault:secret/db#port", Want: "5432"},
			{Ref: "vault:old/app#token", Want: "v1-token"},
			{Ref: "vault:old/app#tags", Want: `["a"]`},
			{Ref: "vault:secret/db#nope", WantErr: `not_found: secret/db has no field "nope"`},
			{Ref: "vault:secret/nope#x", WantErr: "not_found"},
			{Ref: "vault:database/creds/app#username"},
			{Ref: "vault:database/creds/app#password"},
		})
		// the harness released the lease of the dynamic secret
		if out, err := b.try("list", "sys/leases/lookup/database/creds/app"); err == nil && strings.Contains(out, "Keys") {
			t.Errorf("leases left:\n%s", out)
		}
	})
	t.Run("bad token", func(t *testing.T) {
		t.Setenv("BAO_TEST_TOKEN", "not-a-token")
		sdktest.SecretSource(t, Plugin(), b.project("    token: env:BAO_TEST_TOKEN\n"), []sdktest.SecretCase{
			{Ref: "vault:secret/db#password", WantErr: "permission"},
		})
	})
	t.Run("approle", func(t *testing.T) {
		before := b.run("list", "-format=json", "auth/token/accessors")
		t.Setenv("BAO_TEST_SECRET_ID", secretID)
		sdktest.SecretSource(t, Plugin(), b.project("    approle:\n      role_id: "+roleID+"\n      secret_id: env:BAO_TEST_SECRET_ID\n"), []sdktest.SecretCase{
			{Ref: "vault:secret/db#password", Want: "v2-password"},
			{Ref: "vault:old/app#token", WantErr: "permission"},
		})
		// the token of the login is revoked at shutdown
		if after := b.run("list", "-format=json", "auth/token/accessors"); after != before {
			t.Errorf("tokens before\n%s\nafter\n%s", before, after)
		}
	})
}
