package cryptosuite

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"github.com/mr-tron/base58"
	obs "github.com/srikrsna/obs"
)

// ECDSASigner returns an [obs.Signer] configured for ECDSA with the
// ecdsa-rdfc-2019 cryptosuite. Supports P-256 and P-384 keys.
func ECDSASigner(key *ecdsa.PrivateKey, verificationMethod string) obs.Signer {
	jwtAlg := "ES256"
	keyType := "EcdsaSecp256r1VerificationKey2019"
	if key.Curve == elliptic.P384() {
		jwtAlg = "ES384"
		keyType = "EcdsaSecp384r1VerificationKey2019"
	}
	var publicKeyMultibase string
	if ecdhKey, err := key.PublicKey.ECDH(); err == nil {
		publicKeyMultibase = "u" + base64.RawURLEncoding.EncodeToString(ecdhKey.Bytes())
	}
	return obs.Signer{
		Key:                key,
		Cryptosuite:        "ecdsa-rdfc-2019",
		VerificationMethod: verificationMethod,
		JWTAlgorithm:       jwtAlg,
		KeyType:            keyType,
		PublicKeyMultibase: publicKeyMultibase,
	}
}

type ecdsaVerifier struct {
	key *ecdsa.PublicKey
}

// ECDSAVerifier returns an [obs.Verifier] for ECDSA DataIntegrityProofs.
// Works with both P-256 and P-384 public keys.
func ECDSAVerifier(key *ecdsa.PublicKey) obs.Verifier {
	return &ecdsaVerifier{key: key}
}

func (v *ecdsaVerifier) Verify(hashData []byte, p *obs.Proof) error {
	if len(p.ProofValue) == 0 || p.ProofValue[0] != 'z' {
		return errors.New("cryptosuite: proofValue must be base58-btc multibase (prefix 'z')")
	}
	sigBytes, err := base58.Decode(p.ProofValue[1:])
	if err != nil {
		return fmt.Errorf("cryptosuite: decoding proofValue: %w", err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sigBytes, &sig); err != nil {
		return fmt.Errorf("cryptosuite: decoding ECDSA signature: %w", err)
	}
	if !ecdsa.Verify(v.key, hashData, sig.R, sig.S) {
		return errors.New("cryptosuite: ECDSA signature verification failed")
	}
	return nil
}
