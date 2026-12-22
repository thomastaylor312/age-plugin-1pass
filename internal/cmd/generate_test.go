package cmd

import (
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/thomastaylor312/age-plugin-1pass/internal/identity"
)

// Silently falling back to a non-post-quantum key would leave users' files open to retroactive
// decryption with nothing visibly broken, so the default is pinned here.
func TestGenerateDefaultsToPostQuantumKey(t *testing.T) {
	var f GenerateFlags
	secret, recipient, keyType, err := generateKey(f.LegacyX25519)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.ParseHybridIdentity(secret); err != nil {
		t.Errorf("default secret is not a hybrid identity: %v", err)
	}
	if !strings.HasPrefix(recipient, "age1pq1") {
		t.Errorf("default recipient %.12q... is not post-quantum", recipient)
	}
	if keyType != identity.KeyTypeHybrid {
		t.Errorf("keyType = %q, want %q", keyType, identity.KeyTypeHybrid)
	}
}
