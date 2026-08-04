// SPDX-License-Identifier: Apache-2.0

// Package verifierkey holds the key the CTEM loop harness signs its stub
// verification claims with.
//
// This is a TEST KEY. Its seed is a constant in this file, so anybody with
// the repository can forge a claim it signs. That is the point: the harness
// needs a verifier identity the runtime will trust, and both halves — the
// keyring the stack is started with and the signer inside the test — have to
// agree without a secret being passed between them.
//
// It must never appear in a keyring that anything real reads. A stack that
// trusts this key trusts every reader of this repository to declare an
// exposure verified, which is exactly the authority a verification carries.
package verifierkey

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
)

// KeyID is how the keyring and the claim refer to this identity.
const KeyID = "surfacematrix-ctem-harness"

// VerifiedBy is the verifier name the stub claims to be.
//
// Not "adversarymatrix": this stub verifies nothing. It exists to prove the
// write path and the re-ranking, and a finding it touched must not read as
// though a real verifier had reproduced it.
const VerifiedBy = "surfacematrix-ctem-harness"

// seed is fixed so the public half can be written into a compose file and the
// private half derived inside the test, with nothing shared at runtime.
var seed = [ed25519.SeedSize]byte{
	0x63, 0x74, 0x65, 0x6d, 0x2d, 0x68, 0x61, 0x72,
	0x6e, 0x65, 0x73, 0x73, 0x2d, 0x74, 0x65, 0x73,
	0x74, 0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x64, 0x6f,
	0x2d, 0x6e, 0x6f, 0x74, 0x2d, 0x75, 0x73, 0x65,
}

// Private returns the signing key.
func Private() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(seed[:])
}

// PublicHex returns the public key as the keyring encodes it.
func PublicHex() string {
	public := Private().Public().(ed25519.PublicKey)

	return hex.EncodeToString(public)
}

// KeyringJSON returns the MATRIX_VERIFIER_KEYRING value that makes a runtime
// trust this identity.
//
// Tier "official" is what the contract requires for a verification to be
// applied; a key at tier "unknown" is refused, which is one of the paths the
// harness asserts.
func KeyringJSON() (string, error) {
	keyring := map[string]map[string]string{
		KeyID: {"public_key": PublicHex(), "tier": "official"},
	}

	encoded, err := json.Marshal(keyring)
	if err != nil {
		return "", err
	}

	return string(encoded), nil
}
