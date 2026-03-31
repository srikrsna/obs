package obs

import "crypto"

// Signer holds a signing key and the metadata needed to produce a
// DataIntegrityProof. [crypto.Signer] is the only behavior; the remaining
// fields are data embedded in the proof.
//
// Use convenience constructors in [github.com/srikrsna/obs/signer] for common
// key types, or construct a Signer directly for custom [crypto.Signer]
// implementations (HSM, KMS).
type Signer struct {
	// Key is the signing key. Both [crypto/ed25519.PrivateKey] and
	// [*crypto/ecdsa.PrivateKey] implement [crypto.Signer]; so do most
	// HSM/KMS client libraries.
	Key crypto.Signer

	// Cryptosuite is the W3C Data Integrity cryptosuite identifier
	// (e.g. "eddsa-rdfc-2022", "ecdsa-rdfc-2019").
	Cryptosuite string

	// VerificationMethod is the URI placed in the proof's verificationMethod
	// field, pointing verifiers to the public key document.
	VerificationMethod string

	// JWTAlgorithm is the JWA algorithm name used when serializing the
	// credential as a JWT-VC (e.g. "EdDSA", "ES256", "ES384"). The value
	// must be registered with [github.com/golang-jwt/jwt/v5.GetSigningMethod].
	// Leave empty if JWT-VC output is not needed.
	JWTAlgorithm string

	// KeyType is the JSON-LD verification key type string
	// (e.g. "Ed25519VerificationKey2020", "EcdsaSecp256r1VerificationKey2019").
	// Used by [Issuer.MarshalJSON] to build the verificationMethod object in
	// the issuer profile. Leave empty to omit the key from the profile.
	KeyType string

	// PublicKeyMultibase is the multibase-encoded public key
	// (e.g. "u" + base64url for Ed25519). Used together with KeyType by
	// [Issuer.MarshalJSON] to embed the verification key in the issuer profile.
	PublicKeyMultibase string
}

// Proof holds a DataIntegrityProof attached to a signed OB3 credential.
// It is populated by [Issuer.Issue] and should not be constructed manually.
type Proof struct {
	Type               string `json:"type"`
	Created            string `json:"created"`
	VerificationMethod string `json:"verificationMethod"`
	Cryptosuite        string `json:"cryptosuite,omitempty"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue,omitempty"`
	JWS                string `json:"jws,omitempty"`
}

// Verifier verifies an OB3 DataIntegrityProof.
type Verifier interface {
	// Verify checks that p is a valid signature over hashData.
	Verify(hashData []byte, p *Proof) error
}
