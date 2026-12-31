package vault

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/dihedron/sidera/pkg/sdk"
	"github.com/openbao/openbao/api/v2"
)

// requestTimeout bounds each request to the store.
const requestTimeout = 30 * time.Second

// settings are the plugin's, under plugins.vault in sidera.yaml.
type settings struct {
	Address   string     `sidera:"address,required" doc:"the https:// URL of the server"`
	CA        string     `sidera:"ca" doc:"a file of the project with the CA to trust, instead of the system's"`
	CAPEM     sdk.Secret `sidera:"ca_pem" doc:"the CA to trust, as PEM text"`
	Namespace string     `sidera:"namespace" doc:"the namespace of the secrets"`
	Token     sdk.Secret `sidera:"token" doc:"a token; set one of token, approle and jwt"`
	AppRole   approle    `sidera:"approle" doc:"an AppRole to log in with, once per run"`
	JWT       jwt        `sidera:"jwt" doc:"a signed token that says who runs sidera, to log in with, once per run"`
}

type approle struct {
	Mount    string     `sidera:"mount" doc:"where the AppRole method is mounted (default approle)"`
	RoleID   string     `sidera:"role_id" doc:"the role's ID"`
	SecretID sdk.Secret `sidera:"secret_id" doc:"the role's secret ID"`
}

// jwt is a login with a token that somebody whom the store trusts has signed,
// such as SPIRE (sidera's .specs/sidera-identity.md §3).
type jwt struct {
	Mount string     `sidera:"mount" doc:"where the JWT method is mounted (default jwt)"`
	Role  string     `sidera:"role" doc:"the role to ask for"`
	Token sdk.Secret `sidera:"token" doc:"the signed token, such as identity:openbao"`
}

// entry is a read of one path in the current run.
type entry struct {
	data  map[string]any
	lease string // given with the first field asked, then ""
}

// source serves the backend vault.
type source struct {
	client  *api.Client
	watch   *api.LifetimeWatcher // renews the token of a login, which is revoked at shutdown; nil for a token of the settings
	mu      sync.Mutex
	mounts  map[string]mount // by path read, for the run
	entries map[string]*entry
}

type mount struct {
	path string // such as kv/
	v2   bool
}

// configure checks the settings and signs in, if they do not hold a token.
func (s *source) configure(ctx context.Context, in settings) error {
	if !strings.HasPrefix(in.Address, "https://") {
		return fmt.Errorf("address must be https://, not %q", in.Address)
	}
	role := in.AppRole.RoleID != "" || len(in.AppRole.SecretID) > 0
	signed := in.JWT.Role != "" || len(in.JWT.Token) > 0
	ways := 0
	for _, way := range []bool{len(in.Token) > 0, role, signed} {
		if way {
			ways++
		}
	}
	switch {
	case ways != 1:
		return errors.New("set one of token, approle and jwt")
	case signed && (in.JWT.Role == "" || len(in.JWT.Token) == 0):
		return errors.New("jwt needs role and token")
	case role && (in.AppRole.RoleID == "" || len(in.AppRole.SecretID) == 0):
		return errors.New("approle needs role_id and secret_id")
	case in.CA != "" && len(in.CAPEM) > 0:
		return errors.New("set ca or ca_pem, not both")
	}
	c := api.NewConfig() // reads no environment, unlike DefaultConfig
	if c.Error != nil {
		return c.Error
	}
	c.Address, c.Timeout = in.Address, requestTimeout
	if err := c.ConfigureTLS(&api.TLSConfig{CACert: in.CA, CACertBytes: in.CAPEM}); err != nil {
		if in.CA != "" {
			return fmt.Errorf("ca %s: %w", in.CA, err)
		}
		return fmt.Errorf("ca_pem: %w", err)
	}
	c.HttpClient.Transport.(*http.Transport).TLSClientConfig.MinVersion = tls.VersionTLS12
	client, err := api.NewClient(c)
	if err != nil {
		return err
	}
	client.ClearToken()
	if in.Namespace != "" {
		client.SetNamespace(strings.TrimSuffix(in.Namespace, "/") + "/")
	}
	s.client, s.mounts, s.entries = client, map[string]mount{}, map[string]*entry{}
	switch {
	case role:
		return s.login(ctx, "approle", in.AppRole.Mount, map[string]any{"role_id": in.AppRole.RoleID, "secret_id": string(in.AppRole.SecretID)})
	case signed:
		return s.login(ctx, "jwt", in.JWT.Mount, map[string]any{"role": in.JWT.Role, "jwt": string(in.JWT.Token)})
	}
	client.SetToken(string(in.Token))
	return nil
}

// login gets a token from an auth method of the store, mounted under the
// method's name unless mount says otherwise. The token is renewed until Close,
// as a run may outlast it: a signed token that was good for minutes cannot be
// used a second time.
func (s *source) login(ctx context.Context, method, mount string, data map[string]any) error {
	if mount == "" {
		mount = method
	}
	r, err := s.client.Logical().WriteWithContext(ctx, "auth/"+mount+"/login", data)
	if err != nil {
		return failed(method+" login", err)
	}
	if r == nil || r.Auth == nil || r.Auth.ClientToken == "" {
		return sdk.Errorf("permission", "%s login: no token in the answer", method)
	}
	s.client.SetToken(r.Auth.ClientToken)
	if s.watch, err = s.client.NewLifetimeWatcher(&api.LifetimeWatcherInput{Secret: r}); err != nil {
		return fmt.Errorf("%s login: %w", method, err)
	}
	// it ends by itself when the token cannot be renewed any more: what the
	// plugin asks the store after that says so
	go s.watch.Start()
	return nil
}

// errNoSettings is the answer of a plugin that cannot reach any store.
var errNoSettings = sdk.Errorf("invalid_argument", "the plugin has no settings: plugins.vault in sidera.yaml")

func (*source) Backends() []string { return []string{"vault"} }

// Resolve reads PATH#FIELD; every field of a path comes from one read per
// run, and a lease comes with the first field asked.
func (s *source) Resolve(ctx context.Context, _, loc string) ([]byte, string, error) {
	path, field, err := location(loc)
	if err != nil {
		return nil, "", err
	}
	if s.client == nil {
		return nil, "", errNoSettings
	}
	// shortcut: one lock for all reads, so that two fields of a dynamic path
	// share one read; per-path locks if runs read many paths at once
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.read(ctx, path)
	if err != nil {
		return nil, "", err
	}
	v, ok := e.data[field]
	if !ok {
		return nil, "", sdk.Errorf("not_found", "%s has no field %q", path, field)
	}
	lease := e.lease
	e.lease = ""
	if str, ok := v.(string); ok {
		return []byte(str), lease, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, "", sdk.Errorf("invalid_argument", "%s: field %q: %v", path, field, err)
	}
	return b, lease, nil
}

func (s *source) read(ctx context.Context, path string) (*entry, error) {
	if e, ok := s.entries[path]; ok {
		return e, nil
	}
	m, err := s.mount(ctx, path)
	if err != nil {
		return nil, err
	}
	api := path
	if m.v2 && !strings.HasPrefix(path, m.path+"data/") {
		api = m.path + "data/" + strings.TrimPrefix(path, m.path)
	}
	r, err := s.client.Logical().ReadWithContext(ctx, api)
	if err != nil {
		return nil, failed(path, err)
	}
	if r == nil || r.Data == nil {
		return nil, sdk.Errorf("not_found", "%s: no secret there", path)
	}
	data := r.Data
	if m.v2 {
		d, ok := data["data"].(map[string]any)
		if !ok {
			return nil, sdk.Errorf("not_found", "%s: no secret there (deleted?)", path)
		}
		data = d
	}
	e := &entry{data: data, lease: r.LeaseID}
	s.entries[path] = e
	return e, nil
}

// mount finds the KV version of path's mount, once per run. Without the
// right to look, the path is read as is, as the vault CLI does.
func (s *source) mount(ctx context.Context, path string) (mount, error) {
	for p, m := range s.mounts {
		if strings.HasPrefix(path, p) {
			return m, nil
		}
	}
	r, err := s.client.Logical().ReadWithContext(ctx, "sys/internal/ui/mounts/"+path)
	var re *api.ResponseError
	if errors.As(err, &re) && (re.StatusCode == http.StatusForbidden || re.StatusCode == http.StatusNotFound) {
		return mount{}, nil
	}
	if err != nil {
		return mount{}, failed(path, err)
	}
	if r == nil || r.Data == nil {
		return mount{}, nil
	}
	p, _ := r.Data["path"].(string)
	opts, _ := r.Data["options"].(map[string]any)
	m := mount{path: p, v2: opts["version"] == "2"}
	if p != "" {
		s.mounts[p] = m
	}
	return m, nil
}

// Release revokes the run's leases and forgets its reads; a lease already
// gone is no error.
func (s *source) Release(ctx context.Context, leases []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mounts, s.entries = map[string]mount{}, map[string]*entry{}
	var errs []error
	for _, l := range leases {
		err := s.client.Sys().RevokeWithContext(ctx, l)
		var re *api.ResponseError
		if errors.As(err, &re) && (re.StatusCode == http.StatusBadRequest || re.StatusCode == http.StatusNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, failed("revoke", err))
		}
	}
	return errors.Join(errs...)
}

// Close revokes the token that a login gave; a configured token is left alone.
func (s *source) Close(ctx context.Context) error {
	if s.watch == nil {
		return nil
	}
	s.watch.Stop()
	s.watch = nil
	if err := s.client.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		return failed("revoke the token of the login", err)
	}
	return nil
}

// location splits PATH#FIELD; the path has no empty, . or .. segment.
func location(loc string) (string, string, error) {
	path, field, ok := strings.Cut(loc, "#")
	if !ok || field == "" || strings.Contains(field, "#") || !plain(path) {
		return "", "", sdk.Errorf("invalid_argument", "want PATH#FIELD, such as kv/db#password")
	}
	return path, field, nil
}

// plain says whether path has no query and no empty, . or .. segment.
func plain(path string) bool {
	for seg := range strings.SplitSeq(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return !strings.Contains(path, "?")
}

// failed gives an error of the store its kind; it keeps the status and
// Vault's error strings, never a body that may hold data.
func failed(what string, err error) error {
	var re *api.ResponseError
	if !errors.As(err, &re) {
		return sdk.Errorf("unavailable", "%s: %v", what, err)
	}
	msg := http.StatusText(re.StatusCode)
	if !re.RawError && len(re.Errors) > 0 {
		msg = strings.Join(re.Errors, "; ")
	}
	switch {
	case re.StatusCode == http.StatusForbidden || re.StatusCode == http.StatusUnauthorized ||
		(re.StatusCode == http.StatusBadRequest && strings.Contains(what, "login")):
		return sdk.Errorf("permission", "%s: %s", what, msg)
	case re.StatusCode == http.StatusNotFound:
		return sdk.Errorf("not_found", "%s: %s", what, msg)
	case re.StatusCode >= 500 || re.StatusCode == http.StatusTooManyRequests:
		return sdk.Errorf("unavailable", "%s: %s", what, msg)
	}
	return sdk.Errorf("invalid_argument", "%s: %s", what, msg)
}
