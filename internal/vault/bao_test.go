package vault

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/sidera/pkg/sdk"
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

// signer signs tokens as SPIRE does.
type signer struct{ key *ecdsa.PrivateKey }

func (s signer) token(t *testing.T, sub, aud string, ttl time.Duration) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{"sub": sub, "aud": []string{aud}, "iat": time.Now().Unix(), "exp": time.Now().Add(ttl).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	text := enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(claims)
	sum := sha256.Sum256([]byte(text))
	r, v, err := ecdsa.Sign(rand.Reader, s.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	v.FillBytes(sig[32:])
	return text + "." + enc(sig)
}

func newSigner(t *testing.T) (signer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return signer{key}, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
}

// The store accepts one subject and one audience, signed by whom it trusts, and
// a run may last longer than the token that it signs in with and the token
// that it gets.
func TestOpenBaoJWT(t *testing.T) {
	b := startBao(t)
	const ann = "spiffe://example.org/controller/y/ann"
	mine, pub := newSigner(t)
	other, _ := newSigner(t)
	b.run("kv", "put", "-mount=secret", "db", "password=v2-password")
	b.run("write", "sys/policies/acl/reader", `policy=path "secret/*" { capabilities = ["read"] }`)
	b.run("auth", "enable", "jwt")
	b.run("write", "auth/jwt/config", "jwt_validation_pubkeys="+pub)
	b.run("write", "auth/jwt/role/deploy", "role_type=jwt", "user_claim=sub", "bound_subject="+ann, "bound_audiences=openbao", "token_policies=reader", "token_ttl=6s", "token_max_ttl=10m")
	settings := b.project("    jwt:\n      role: deploy\n      token: env:BAO_TEST_JWT\n")

	t.Run("in", func(t *testing.T) {
		before := b.run("list", "-format=json", "auth/token/accessors")
		t.Setenv("BAO_TEST_JWT", mine.token(t, ann, "openbao", time.Minute))
		sdktest.SecretSource(t, Plugin(), settings, []sdktest.SecretCase{
			{Ref: "vault:secret/db#password", Want: "v2-password"},
			{Ref: "vault:sys/mounts#x", WantErr: "permission"},
		})
		if after := b.run("list", "-format=json", "auth/token/accessors"); after != before {
			t.Errorf("tokens before\n%s\nafter\n%s", before, after)
		}
	})
	ca, err := os.ReadFile(b.ca)
	if err != nil {
		t.Fatal(err)
	}
	login := func(token string) (*source, error) {
		s := &source{}
		return s, s.configure(t.Context(), settingsOf(b.addr, ca, token))
	}
	t.Run("long run", func(t *testing.T) {
		s, err := login(mine.token(t, ann, "openbao", 2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(9 * time.Second) // both tokens would have ended
		if v, _, err := s.Resolve(t.Context(), "vault", "secret/db#password"); err != nil || string(v) != "v2-password" {
			t.Errorf("%q, %v", v, err)
		}
		if err := s.Close(t.Context()); err != nil {
			t.Error(err)
		}
	})
	for name, token := range map[string]string{
		"another user":     mine.token(t, "spiffe://example.org/controller/y/bob", "openbao", time.Minute),
		"another machine":  mine.token(t, "spiffe://example.org/controller/z/ann", "openbao", time.Minute),
		"another audience": mine.token(t, ann, "shop", time.Minute),
		"another signer":   other.token(t, ann, "openbao", time.Minute),
		"ended":            mine.token(t, ann, "openbao", -5*time.Minute),
	} {
		if _, err := login(token); kind(err) != "permission" || strings.Contains(err.Error(), token) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func settingsOf(addr string, ca []byte, token string) settings {
	return settings{Address: addr, CAPEM: ca, JWT: jwt{Role: "deploy", Token: sdk.Secret(token)}}
}

// The SSH secrets engine signs what its role allows, and the policy says who
// may ask it.
func TestOpenBaoSSH(t *testing.T) {
	b := startBao(t)
	b.run("secrets", "enable", "ssh")
	b.run("write", "ssh/config/ca", "generate_signing_key=true", "key_type=ed25519")
	b.run("write", "ssh/roles/free", "key_type=ca", "allow_user_certificates=true", "allowed_users=deploy", "max_ttl=1h", "allow_user_key_ids=true")
	docker(t, "cp", "testdata/ssh-role.json", b.id+":/tmp/ssh-role.json")
	b.run("write", "ssh/roles/named", "@/tmp/ssh-role.json")
	b.run("write", "sys/policies/acl/signer", `policy=path "ssh/sign/free" { capabilities = ["update"] }`)

	t.Setenv("BAO_TEST_TOKEN", "root")
	root := b.project("    token: env:BAO_TEST_TOKEN\n")
	got := sdktest.CertificateSource(t, Plugin(), root, []sdktest.CertificateCase{
		{Signer: "vault:ssh/sign/free", User: "deploy"},
		{Signer: "vault:ssh/sign/named", User: "deploy", TTL: 5 * time.Minute},
		{Signer: "vault:ssh/sign/free", User: "root", WantErr: "invalid_argument: ssh/sign/free: "},
		{Signer: "vault:ssh/sign/free", User: "deploy", TTL: 2 * time.Hour, WantErr: "invalid_argument: ssh/sign/free: "},
		{Signer: "vault:ssh/sign/nope", User: "deploy", WantErr: "nope"},
		{Signer: "vault:ssh/sign/../roles/free", User: "deploy", WantErr: "want MOUNT/sign/ROLE"},
		{Signer: "vault:secret/data/x", User: "deploy", WantErr: "secret/data/x"},
	})
	if t.Failed() {
		return
	}
	if id := got[0].KeyId; !strings.HasPrefix(id, "sidera ") {
		t.Errorf("the ID that was asked for: %q", id)
	}
	if c := got[1]; c.KeyId != "token" || c.CriticalOptions["source-address"] != "192.0.2.1/32" || len(c.Extensions) != 1 {
		t.Errorf("the ID and the options of the role: %q, %v", c.KeyId, c.Permissions)
	}
	t.Setenv("BAO_TEST_TOKEN", b.run("token", "create", "-policy=signer", "-field=token"))
	sdktest.CertificateSource(t, Plugin(), root, []sdktest.CertificateCase{
		{Signer: "vault:ssh/sign/free", User: "deploy"},
		{Signer: "vault:ssh/sign/named", User: "deploy", WantErr: "permission: ssh/sign/named: "},
	})
}

func TestSignWithoutSettings(t *testing.T) {
	if _, err := (&source{}).Sign(t.Context(), sdk.CertificateRequest{Location: "ssh/sign/x"}); kind(err) != "invalid_argument" {
		t.Errorf("%v", err)
	}
}
