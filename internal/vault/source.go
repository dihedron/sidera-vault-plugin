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
	Token     sdk.Secret `sidera:"token" doc:"a token; set token or approle"`
	AppRole   approle    `sidera:"approle" doc:"an AppRole to log in with, once per run; set token or approle"`
}

type approle struct {
	Mount    string     `sidera:"mount" doc:"where the AppRole method is mounted (default approle)"`
	RoleID   string     `sidera:"role_id" doc:"the role's ID"`
	SecretID sdk.Secret `sidera:"secret_id" doc:"the role's secret ID"`
}

// entry is a read of one path in the current run.
type entry struct {
	data  map[string]any
	lease string // given with the first field asked, then ""
}

// source serves the backend vault.
type source struct {
	client  *api.Client
	login   bool // the token came from AppRole: revoke it at shutdown
	mu      sync.Mutex
	mounts  map[string]mount // by path read, for the run
	entries map[string]*entry
}

type mount struct {
	path string // such as kv/
	v2   bool
}

func (s *source) configure(ctx context.Context, in settings) error {
	if !strings.HasPrefix(in.Address, "https://") {
		return fmt.Errorf("address must be https://, not %q", in.Address)
	}
	role := in.AppRole.RoleID != "" || len(in.AppRole.SecretID) > 0
	switch {
	case len(in.Token) > 0 && role:
		return errors.New("set token or approle, not both")
	case len(in.Token) == 0 && !role:
		return errors.New("set token or approle")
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
	if !role {
		client.SetToken(string(in.Token))
		return nil
	}
	m := in.AppRole.Mount
	if m == "" {
		m = "approle"
	}
	r, err := client.Logical().WriteWithContext(ctx, "auth/"+m+"/login", map[string]any{"role_id": in.AppRole.RoleID, "secret_id": string(in.AppRole.SecretID)})
	if err != nil {
		return failed("approle login", err)
	}
	if r == nil || r.Auth == nil || r.Auth.ClientToken == "" {
		return sdk.Errorf("permission", "approle login: no token in the answer")
	}
	client.SetToken(r.Auth.ClientToken)
	s.login = true
	return nil
}

func (*source) Backends() []string { return []string{"vault"} }

// Resolve reads PATH#FIELD; every field of a path comes from one read per
// run, and a lease comes with the first field asked.
func (s *source) Resolve(ctx context.Context, _, loc string) ([]byte, string, error) {
	path, field, err := location(loc)
	if err != nil {
		return nil, "", err
	}
	if s.client == nil {
		return nil, "", sdk.Errorf("invalid_argument", "the plugin has no settings: plugins.vault in sidera.yaml")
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

// Close revokes the token AppRole gave; a configured token is left alone.
func (s *source) Close(ctx context.Context) error {
	if !s.login {
		return nil
	}
	s.login = false
	if err := s.client.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		return failed("revoke the approle token", err)
	}
	return nil
}

// location splits PATH#FIELD; the path has no empty, . or .. segment.
func location(loc string) (string, string, error) {
	path, field, ok := strings.Cut(loc, "#")
	bad := !ok || path == "" || field == "" || strings.Contains(field, "#") || strings.ContainsAny(path, "?")
	for _, seg := range strings.Split(path, "/") {
		bad = bad || seg == "" || seg == "." || seg == ".."
	}
	if bad {
		return "", "", sdk.Errorf("invalid_argument", "want PATH#FIELD, such as kv/db#password")
	}
	return path, field, nil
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
