package vault

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dihedron/sidera/pkg/sdk"
	"github.com/openbao/openbao/api/v2"
)

// Sign has the SSH secrets engine sign a public key: the location is the path
// MOUNT/sign/ROLE (sidera's .specs/sidera-identity.md §2). A role that lets
// nobody choose the key ID refuses it, and is asked again without: then the ID
// is the role's, which says who asked. The extensions are the role's.
func (s *source) Sign(ctx context.Context, r sdk.CertificateRequest) (string, error) {
	if !plain(r.Location) || strings.Contains(r.Location, "#") {
		return "", sdk.Errorf("invalid_argument", "want MOUNT/sign/ROLE, such as ssh/sign/deploy")
	}
	if s.client == nil {
		return "", errNoSettings
	}
	data := map[string]any{
		"public_key": r.PublicKey, "cert_type": "user", "valid_principals": r.Principal,
		"ttl": strconv.FormatInt(int64(r.TTL/time.Second), 10) + "s", "key_id": r.KeyID,
	}
	out, err := s.client.Logical().WriteWithContext(ctx, r.Location, data)
	var re *api.ResponseError
	if errors.As(err, &re) && re.StatusCode == http.StatusBadRequest && strings.Contains(strings.Join(re.Errors, " "), "key_id") {
		delete(data, "key_id")
		out, err = s.client.Logical().WriteWithContext(ctx, r.Location, data)
	}
	if err != nil {
		return "", failed(r.Location, err)
	}
	if out != nil {
		if cert, ok := out.Data["signed_key"].(string); ok {
			return cert, nil
		}
	}
	return "", sdk.Errorf("invalid_argument", "%s: the answer has no certificate: want MOUNT/sign/ROLE, such as ssh/sign/deploy", r.Location)
}
