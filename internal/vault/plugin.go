// Package vault is the plugin: the secret backend vault, for Vault and
// OpenBao (sidera's .specs/sidera-secret-sources.md §5).
package vault

import (
	"github.com/dihedron/sidera-vault-plugin/pkg/metadata"
	"github.com/dihedron/sidera/pkg/sdk"
)

// Plugin is the plugin that sidera starts.
func Plugin() *sdk.Plugin {
	s := &source{}
	return &sdk.Plugin{
		Name:    "vault",
		Version: metadata.VersionMajor + "." + metadata.VersionMinor + "." + metadata.VersionPatch,
		Sidera:  "[0.13.0,)",
		Doc:     "Resolves vault: secret references from Vault or OpenBao, and has them sign SSH certificates.",
		Config:  sdk.Settings[settings](s.configure),
		Secrets: s,

		Certificates: s,
	}
}
