//go:build lab

package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestLab runs sidera itself, as an operator does: the plugin installed in
// a project, a course whose request bodies are vault: secrets. Each body
// reaches the server, the dynamic secret is read once and its lease is
// revoked after the run, and no value is in the logbook.
func TestLab(t *testing.T) {
	b := startBao(t)
	b.run("kv", "put", "-mount=secret", "db", "password=lab-kv-password")
	b.run("secrets", "enable", "database")
	b.run("write", "database/config/pg", "plugin_name=postgresql-database-plugin", "allowed_roles=app",
		"connection_url=postgresql://{{username}}:{{password}}@pg:5432/postgres?sslmode=disable", "username=postgres", "password=pg-test-only")
	b.run("write", "database/roles/app", "db_name=pg", "default_ttl=5m", "max_ttl=10m",
		`creation_statements=CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';`)

	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		sum := sha256.Sum256(body)
		_, _ = io.WriteString(w, hex.EncodeToString(sum[:]))
	}))
	defer srv.Close()

	bin := t.TempDir()
	for out, pkg := range map[string]string{"sidera": "github.com/dihedron/sidera/cmd/sidera", "sidera-vault": "../../cmd/sidera-vault"} {
		if o, err := exec.Command("go", "build", "-o", filepath.Join(bin, out), pkg).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, o)
		}
	}
	dir := b.project("    token: env:BAO_LAB_TOKEN\n")
	course := `load("@op//http", "http")
def main(ctx):
    send = lambda ref: http.request(url = "` + srv.URL + `", secret_body = secret(ref)).out.body
    return [send("vault:secret/db#password"), send("vault:database/creds/app#username"), send("vault:database/creds/app#password"), send("vault:database/creds/app#password")]
`
	if err := os.WriteFile(filepath.Join(dir, "site.star"), []byte(course), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "XDG_DATA_HOME="+t.TempDir(), "BAO_LAB_TOKEN=root")
	sidera := func(args ...string) string {
		t.Helper()
		c := exec.Command(filepath.Join(bin, "sidera"), args...)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("sidera %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return string(out)
	}
	sidera("plugin", "install", "vault@0.0.0", filepath.Join(bin, "sidera-vault"))
	if out := sidera("plugin", "list"); !strings.Contains(out, "vault") {
		t.Errorf("plugin list:\n%s", out)
	}
	sidera("course", "preflight", "site.star")
	out := sidera("course", "apply", "site.star", "-o", "plain", "--dir", "runs")

	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 4 || bodies[0] != "lab-kv-password" || bodies[2] != bodies[3] || bodies[1] == "" || bodies[1] == bodies[2] {
		t.Fatalf("the server got %d bodies", len(bodies))
	}
	for _, v := range bodies {
		sum := sha256.Sum256([]byte(v))
		if !strings.Contains(out, hex.EncodeToString(sum[:])) {
			t.Errorf("no hash of a body in the output:\n%s", out)
		}
	}
	if o, err := b.try("list", "sys/leases/lookup/database/creds/app"); err == nil && strings.Contains(o, "Keys") {
		t.Errorf("leases left after the run:\n%s", o)
	}
	err := filepath.WalkDir(filepath.Join(dir, "runs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		for _, v := range bodies {
			if err == nil && strings.Contains(string(data), v) {
				t.Errorf("%s holds a value", p)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
