package vault

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dihedron/sidera/pkg/sdk"
)

// fake answers the few endpoints of Vault the plugin calls.
type fake struct {
	mu      sync.Mutex
	token   string // the token it accepts
	reads   map[string]int
	revoked []string
	selfRev []string
	renewed int
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	if path == "auth/approle/login" {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role_id"] != "role" || in["secret_id"] != "sid" {
			reply(400, map[string]any{"errors": []string{"invalid role or secret ID"}})
			return
		}
		reply(200, map[string]any{"auth": map[string]any{"client_token": "s.approle"}})
		return
	}
	if path == "auth/spire/login" {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["role"] != "deploy" || in["jwt"] != "signed" {
			reply(400, map[string]any{"errors": []string{"error validating claims: claim \"sub\" does not match"}})
			return
		}
		reply(200, map[string]any{"auth": map[string]any{"client_token": "s.jwt", "renewable": true, "lease_duration": 60}})
		return
	}
	if r.Header.Get("X-Vault-Token") != f.token {
		reply(403, map[string]any{"errors": []string{"permission denied"}})
		return
	}
	if r.Header.Get("X-Vault-Namespace") != "" && r.Header.Get("X-Vault-Namespace") != "team/" {
		reply(403, map[string]any{"errors": []string{"no such namespace"}})
		return
	}
	switch {
	case path == "auth/token/renew-self":
		f.renewed++
		reply(200, map[string]any{"auth": map[string]any{"client_token": f.token, "renewable": true, "lease_duration": 60}})
		return
	case path == "auth/token/revoke-self":
		f.selfRev = append(f.selfRev, r.Header.Get("X-Vault-Token"))
		w.WriteHeader(204)
		return
	case path == "sys/leases/revoke":
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !strings.HasPrefix(in["lease_id"], "database/creds/") {
			reply(400, map[string]any{"errors": []string{"invalid lease"}})
			return
		}
		f.revoked = append(f.revoked, in["lease_id"])
		w.WriteHeader(204)
		return
	case strings.HasPrefix(path, "sys/internal/ui/mounts/"):
		p := strings.TrimPrefix(path, "sys/internal/ui/mounts/")
		switch {
		case strings.HasPrefix(p, "kv/"):
			reply(200, map[string]any{"data": map[string]any{"path": "kv/", "options": map[string]any{"version": "2"}}})
		case strings.HasPrefix(p, "hidden/"):
			reply(403, map[string]any{"errors": []string{"permission denied"}})
		default:
			reply(200, map[string]any{"data": map[string]any{"path": strings.SplitN(p, "/", 2)[0] + "/"}})
		}
		return
	}
	f.reads[path]++
	switch path {
	case "kv/data/db":
		reply(200, map[string]any{"data": map[string]any{"data": map[string]any{"password": "kv2-pw", "port": 5432}, "metadata": map[string]any{"version": 3}}})
	case "old/app", "hidden/app":
		reply(200, map[string]any{"data": map[string]any{"token": "kv1-token", "tags": []string{"a", "b"}}})
	case "database/creds/app":
		reply(200, map[string]any{"lease_id": "database/creds/app/" + strings.Repeat("x", f.reads[path]), "lease_duration": 60, "renewable": true,
			"data": map[string]any{"username": "u-dyn", "password": "p-dyn"}})
	case "broken/x":
		reply(500, map[string]any{"errors": []string{"internal error"}})
	case "denied/x":
		reply(403, map[string]any{"errors": []string{"permission denied"}})
	default:
		reply(404, map[string]any{"errors": []string{}})
	}
}

// server starts a fake with TLS and gives the settings that reach it.
func server(t *testing.T) (*fake, settings) {
	t.Helper()
	f := &fake{token: "s.root", reads: map[string]int{}}
	srv := httptest.NewUnstartedServer(f)
	// nothing but the post-quantum key exchange: the plugin must have it
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return f, settings{Address: srv.URL, CAPEM: ca, Token: sdk.Secret("s.root")}
}

func configured(t *testing.T, s settings) *source {
	t.Helper()
	src := &source{}
	if err := src.configure(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	return src
}

func kind(err error) string {
	var e *sdk.Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func TestSettings(t *testing.T) {
	_, ok := server(t)
	for name, c := range map[string]struct {
		edit func(*settings)
		want string
	}{
		"http":          {func(s *settings) { s.Address = "http://vault.example.org" }, "address must be https://"},
		"no address":    {func(s *settings) { s.Address = "" }, "address must be https://"},
		"neither":       {func(s *settings) { s.Token = nil }, "set one of token, approle and jwt"},
		"both":          {func(s *settings) { s.AppRole = approle{RoleID: "role", SecretID: sdk.Secret("sid")} }, "set one of token, approle and jwt"},
		"token and jwt": {func(s *settings) { s.JWT = jwt{Role: "deploy", Token: sdk.Secret("signed")} }, "set one of token, approle and jwt"},
		"no role":       {func(s *settings) { s.Token, s.JWT = nil, jwt{Token: sdk.Secret("signed")} }, "jwt needs role and token"},
		"half role":     {func(s *settings) { s.Token, s.AppRole = nil, approle{RoleID: "role"} }, "approle needs role_id and secret_id"},
		"two CAs":       {func(s *settings) { s.CA = "ca.pem" }, "set ca or ca_pem, not both"},
		"bad CA":        {func(s *settings) { s.CAPEM = sdk.Secret("junk") }, "ca_pem"},
		"no CA file":    {func(s *settings) { s.CAPEM, s.CA = nil, "nosuch.pem" }, "ca"},
	} {
		t.Run(name, func(t *testing.T) {
			s := ok
			c.edit(&s)
			err := (&source{}).configure(t.Context(), s)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestLocation(t *testing.T) {
	for in, want := range map[string][2]string{
		"kv/db#password":           {"kv/db", "password"},
		"database/creds/app#a#b":   {"", ""},
		"kv/db":                    {"", ""},
		"#f":                       {"", ""},
		"kv/db#":                   {"", ""},
		"/kv/db#f":                 {"", ""},
		"kv/../sys/x#f":            {"", ""},
		"kv//db#f":                 {"", ""},
		"kv/db/#f":                 {"", ""},
		"kv/db?list=true#f":        {"", ""},
		"secret/team a/x#api key":  {"secret/team a/x", "api key"},
		"kv/data/explicit#version": {"kv/data/explicit", "version"},
	} {
		p, f, err := location(in)
		if want[0] == "" {
			if kind(err) != "invalid_argument" {
				t.Errorf("%q: %q %q %v, want invalid_argument", in, p, f, err)
			}
			continue
		}
		if err != nil || p != want[0] || f != want[1] {
			t.Errorf("%q: %q %q %v, want %v", in, p, f, err, want)
		}
	}
}

func FuzzLocation(f *testing.F) {
	for _, s := range []string{"kv/db#password", "a#b#c", "/x#y", "a/../b#c", "a//b#c", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, field, err := location(s)
		if err != nil {
			return
		}
		if p+"#"+field != s || p == "" || field == "" || strings.Contains(field, "#") ||
			strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.Contains(p, "//") || strings.ContainsAny(p, "?#") {
			t.Fatalf("%q accepted as %q, %q", s, p, field)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("%q accepted with %q", s, seg)
			}
		}
	})
}

func TestResolve(t *testing.T) {
	f, s := server(t)
	src := configured(t, s)
	ctx := t.Context()
	get := func(loc string) (string, string, error) {
		v, lease, err := src.Resolve(ctx, "vault", loc)
		return string(v), lease, err
	}
	for loc, want := range map[string]string{
		"kv/db#password":   "kv2-pw",
		"kv/db#port":       "5432",
		"old/app#token":    "kv1-token",
		"old/app#tags":     `["a","b"]`,
		"hidden/app#token": "kv1-token", // no right to look up the mount: read as version 1
	} {
		if v, lease, err := get(loc); err != nil || v != want || lease != "" {
			t.Errorf("%s = %q, %q, %v; want %q", loc, v, lease, err, want)
		}
	}
	if f.reads["kv/data/db"] != 1 || f.reads["old/app"] != 1 {
		t.Errorf("reads %v: want one per path", f.reads)
	}
	// a dynamic secret: one read, its lease given once
	u, l1, err1 := get("database/creds/app#username")
	p, l2, err2 := get("database/creds/app#password")
	if err1 != nil || err2 != nil || u != "u-dyn" || p != "p-dyn" || l1 != "database/creds/app/x" || l2 != "" {
		t.Errorf("dynamic: %q %q %v, %q %q %v", u, l1, err1, p, l2, err2)
	}
	for loc, want := range map[string][2]string{
		"kv/db#nope": {"not_found", `kv/db has no field "nope"`},
		"kv/nope#x":  {"not_found", "kv/nope: no secret there"},
		"denied/x#y": {"permission", "denied/x: permission denied"},
		"broken/x#y": {"unavailable", "broken/x: internal error"},
		"bad#a#b":    {"invalid_argument", "PATH#FIELD"},
	} {
		_, _, err := get(loc)
		if kind(err) != want[0] || err == nil || !strings.Contains(err.Error(), want[1]) {
			t.Errorf("%s: %v (%s), want %s %q", loc, err, kind(err), want[0], want[1])
		}
	}
	if err := src.Release(ctx, []string{l1, "gone/lease"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.revoked, ",") != l1 {
		t.Errorf("revoked %v", f.revoked)
	}
	// the run ended: the next one reads again
	if _, l3, err := get("database/creds/app#username"); err != nil || l3 != "database/creds/app/xx" {
		t.Errorf("after release: %q, %v", l3, err)
	}
	if err := src.Close(ctx); err != nil || len(f.selfRev) != 0 {
		t.Errorf("Close revoked a configured token: %v %v", err, f.selfRev)
	}
}

func TestAppRole(t *testing.T) {
	f, s := server(t)
	f.token = "s.approle"
	s.Token, s.AppRole, s.Namespace = nil, approle{RoleID: "role", SecretID: sdk.Secret("sid")}, "team"
	src := configured(t, s)
	if v, _, err := src.Resolve(t.Context(), "vault", "kv/db#password"); err != nil || string(v) != "kv2-pw" {
		t.Fatalf("%q, %v", v, err)
	}
	if err := src.Close(t.Context()); err != nil || strings.Join(f.selfRev, ",") != "s.approle" {
		t.Errorf("Close: %v, revoked %v", err, f.selfRev)
	}
	s.AppRole.SecretID = sdk.Secret("wrong")
	err := (&source{}).configure(t.Context(), s)
	if kind(err) != "permission" || strings.Contains(err.Error(), "wrong") {
		t.Errorf("bad secret_id: %v (%s)", err, kind(err))
	}
}

func TestJWT(t *testing.T) {
	f, s := server(t)
	f.token = "s.jwt"
	s.Token, s.JWT = nil, jwt{Mount: "spire", Role: "deploy", Token: sdk.Secret("signed")}
	src := configured(t, s)
	if v, _, err := src.Resolve(t.Context(), "vault", "kv/db#password"); err != nil || string(v) != "kv2-pw" {
		t.Fatalf("%q, %v", v, err)
	}
	if err := src.Close(t.Context()); err != nil || strings.Join(f.selfRev, ",") != "s.jwt" {
		t.Errorf("Close: %v, revoked %v", err, f.selfRev)
	}
	s.JWT.Token = sdk.Secret("forged")
	err := (&source{}).configure(t.Context(), s)
	if kind(err) != "permission" || strings.Contains(err.Error(), "forged") || !strings.Contains(err.Error(), "jwt login: ") {
		t.Errorf("another token: %v (%s)", err, kind(err))
	}
}

// The environment of the process does not reach the client.
func TestNoEnvironment(t *testing.T) {
	f, s := server(t)
	t.Setenv("BAO_TOKEN", "s.root")
	t.Setenv("VAULT_TOKEN", "s.root")
	t.Setenv("VAULT_ADDR", "https://127.0.0.1:1")
	f.token = "s.other"
	s.Token = sdk.Secret("s.other")
	src := configured(t, s)
	if _, _, err := src.Resolve(t.Context(), "vault", "kv/db#password"); err != nil {
		t.Fatal(err)
	}
}

// A store that does not answer fails as unavailable, within the context.
func TestUnavailable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer srv.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	src := configured(t, settings{Address: srv.URL, CAPEM: ca, Token: sdk.Secret("t")})
	ctx, cancel := context.WithTimeout(t.Context(), 200e6)
	defer cancel()
	if _, _, err := src.Resolve(ctx, "vault", "kv/db#password"); kind(err) != "unavailable" {
		t.Fatalf("%v (%s)", err, kind(err))
	}
	srv.Close()
}
