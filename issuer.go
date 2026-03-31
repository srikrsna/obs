package obs

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/mr-tron/base58"
	ld "github.com/piprate/json-gold/ld"
	"github.com/srikrsna/obs/internal/jsonld"
)

// Issuer validates, signs, and issues OB3 credentials.
type Issuer struct {
	profileParts []Document
	signer       Signer
}

// NewIssuer returns a new Issuer that signs credentials with signer and
// identifies itself using the supplied profile parts. Parts are merged
// left-to-right: later parts overwrite earlier parts for the same JSON key.
// At minimum, pass a [*BaseProfile] with a non-empty ID.
//
// To extend the issuer profile with custom fields, pass additional
// [Document] values as extensions:
//
//	obs.NewIssuer(&obs.BaseProfile{ID: "...", Type: []string{"Profile"}}, signer, &myExt)
func NewIssuer(profile Document, signer Signer, extensions ...Document) *Issuer {
	parts := make([]Document, 0, 1+len(extensions))
	parts = append(parts, profile)
	parts = append(parts, extensions...)
	return &Issuer{profileParts: parts, signer: signer}
}

// Issue validates and signs one or more credential parts. Parts are merged
// left-to-right: later parts overwrite earlier parts for the same JSON key.
// The issuer injects @context, type, and issuer into the merged document
// before signing. Returns a ValidationError if no parts are provided or any
// part's Validate function returns an error.
func (i *Issuer) Issue(ctx context.Context, parts ...Document) (SignedCredential, error) {
	if len(parts) == 0 {
		return SignedCredential{}, &ValidationError{Field: "parts", Reason: "at least one credential part required"}
	}

	// Collect descriptors in part order.
	descs := make([]Descriptor, len(parts))
	for idx, p := range parts {
		descs[idx] = p.Descriptor()
	}

	// Validate all parts before doing any work.
	for _, d := range descs {
		if d.Validate != nil {
			if err := d.Validate(); err != nil {
				return SignedCredential{}, err
			}
		}
	}

	// Build a per-call loader that includes any custom context documents
	// declared by the parts. The bundled OB3 contexts are always present.
	var loaderOpts []jsonld.LoaderOption
	for _, d := range descs {
		for url, doc := range d.ContextDocs {
			loaderOpts = append(loaderOpts, jsonld.WithExtraContext(url, doc))
		}
	}

	// Merge JSON fields from all parts left-to-right.
	// Later parts overwrite earlier parts for the same top-level key.
	merged := make(map[string]any)
	for _, p := range parts {
		raw, err := json.Marshal(p)
		if err != nil {
			return SignedCredential{}, &SigningError{Cause: fmt.Errorf("marshaling part %T: %w", p, err)}
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return SignedCredential{}, &SigningError{Cause: fmt.Errorf("parsing part %T: %w", p, err)}
		}
		maps.Copy(merged, m)
	}

	// Inject envelope fields. These always overwrite whatever parts serialized.
	// The JSON-LD processor (json-gold) requires @context and type arrays to be
	// []any, not []string, to avoid "invalid local context" errors.
	ctxStrings := unionStrings(descs, func(d Descriptor) []string { return d.Contexts })
	ctxAny := make([]any, len(ctxStrings))
	for idx, s := range ctxStrings {
		ctxAny[idx] = s
	}
	merged["@context"] = ctxAny

	typeStrings := append(
		[]string{"VerifiableCredential"},
		unionStrings(descs, func(d Descriptor) []string { return d.Types })...,
	)
	typeAny := make([]any, len(typeStrings))
	for idx, s := range typeStrings {
		typeAny[idx] = s
	}
	merged["type"] = typeAny

	// Merge the issuer profile parts and inject the result as the issuer field.
	profileMap, err := i.mergeDocument()
	if err != nil {
		return SignedCredential{}, err
	}
	merged["issuer"] = profileMap

	// Sign the merged document.
	p, err := i.signMap(merged, loaderOpts)
	if err != nil {
		return SignedCredential{}, err
	}

	// Inject proof as a map so the whole document remains a map[string]any.
	proofRaw, err := json.Marshal(p)
	if err != nil {
		return SignedCredential{}, &SigningError{Cause: fmt.Errorf("marshaling proof: %w", err)}
	}
	var proofVal map[string]any
	if err := json.Unmarshal(proofRaw, &proofVal); err != nil {
		return SignedCredential{}, &SigningError{Cause: fmt.Errorf("parsing proof: %w", err)}
	}
	merged["proof"] = proofVal

	return SignedCredential{doc: merged, signer: i.signer}, nil
}

// MarshalJSON implements [json.Marshaler]. It returns the merged issuer profile
// as a JSON-LD document with the standard OB3 context URLs, any additional
// contexts declared by profile parts via [Descriptor.Contexts], and a
// verificationMethod derived from the signer's key material.
func (i *Issuer) MarshalJSON() ([]byte, error) {
	profileMap, err := i.mergeDocument()
	if err != nil {
		return nil, err
	}

	descs := make([]Descriptor, len(i.profileParts))
	for idx, p := range i.profileParts {
		descs[idx] = p.Descriptor()
	}

	baseContexts := []string{ContextCredentialsV2, ContextOB3}
	extContexts := unionStrings(descs, func(d Descriptor) []string { return d.Contexts })

	seen := make(map[string]bool)
	var allContexts []any
	for _, c := range baseContexts {
		if !seen[c] {
			seen[c] = true
			allContexts = append(allContexts, c)
		}
	}
	for _, c := range extContexts {
		if !seen[c] {
			seen[c] = true
			allContexts = append(allContexts, c)
		}
	}
	profileMap["@context"] = allContexts

	if i.signer.KeyType != "" && i.signer.PublicKeyMultibase != "" {
		controller, _ := profileMap["id"].(string)
		profileMap["verificationMethod"] = []any{
			map[string]any{
				"id":                 i.signer.VerificationMethod,
				"type":               i.signer.KeyType,
				"controller":         controller,
				"publicKeyMultibase": i.signer.PublicKeyMultibase,
			},
		}
	}

	return json.Marshal(profileMap)
}

// mergeDocument merges all profile parts left-to-right into a single
// map[string]any, validates each part, and injects the unioned type list.
func (i *Issuer) mergeDocument() (map[string]any, error) {
	descs := make([]Descriptor, len(i.profileParts))
	for idx, p := range i.profileParts {
		descs[idx] = p.Descriptor()
	}

	for _, d := range descs {
		if d.Validate != nil {
			if err := d.Validate(); err != nil {
				return nil, err
			}
		}
	}

	profileMap := make(map[string]any)
	for _, p := range i.profileParts {
		raw, err := json.Marshal(p)
		if err != nil {
			return nil, &SigningError{Cause: fmt.Errorf("marshaling profile part %T: %w", p, err)}
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, &SigningError{Cause: fmt.Errorf("parsing profile part %T: %w", p, err)}
		}
		maps.Copy(profileMap, m)
	}

	// Override the type field with the unioned, deduplicated list from descriptors.
	typeStrings := unionStrings(descs, func(d Descriptor) []string { return d.Types })
	typeAny := make([]any, len(typeStrings))
	for idx, s := range typeStrings {
		typeAny[idx] = s
	}
	profileMap["type"] = typeAny

	return profileMap, nil
}

// signMap implements the DataIntegrityProof signing algorithm over a pre-built
// document map using URDNA2015 canonicalization. The issuer owns all proof
// construction; the crypto.Signer on i.signer.Key only produces raw bytes.
func (i *Issuer) signMap(docMap map[string]any, loaderOpts []jsonld.LoaderOption) (*Proof, error) {
	loader := jsonld.NewLoader(loaderOpts...)
	proc := ld.NewJsonLdProcessor()
	opts := ld.NewJsonLdOptions("")
	opts.DocumentLoader = loader
	opts.Format = "application/n-quads"
	opts.Algorithm = "URDNA2015"

	created := time.Now().UTC().Format(time.RFC3339)
	proofOptions := map[string]any{
		"@context":           docMap["@context"],
		"type":               "DataIntegrityProof",
		"cryptosuite":        i.signer.Cryptosuite,
		"created":            created,
		"verificationMethod": i.signer.VerificationMethod,
		"proofPurpose":       "assertionMethod",
	}

	canonicalProof, err := proc.Normalize(proofOptions, opts)
	if err != nil {
		return nil, &SigningError{Cause: fmt.Errorf("canonicalize proof options: %w", err)}
	}
	canonicalProofStr, ok := canonicalProof.(string)
	if !ok {
		return nil, &SigningError{Cause: fmt.Errorf("canonicalize proof options: unexpected type %T", canonicalProof)}
	}
	hashA := sha256.Sum256([]byte(canonicalProofStr))

	// Copy the document without the proof field for canonicalization.
	docCopy := make(map[string]any, len(docMap))
	for k, v := range docMap {
		if k != "proof" {
			docCopy[k] = v
		}
	}
	canonicalDoc, err := proc.Normalize(docCopy, opts)
	if err != nil {
		return nil, &SigningError{Cause: fmt.Errorf("canonicalize credential: %w", err)}
	}
	canonicalDocStr, ok := canonicalDoc.(string)
	if !ok {
		return nil, &SigningError{Cause: fmt.Errorf("canonicalize credential: unexpected type %T", canonicalDoc)}
	}
	hashB := sha256.Sum256([]byte(canonicalDocStr))

	// The Data Integrity proof algorithm signs the raw concatenation of two
	// SHA-256 digests (64 bytes). crypto.Hash(0) indicates the data has not
	// been pre-hashed through a standard hash function.
	hashData := append(hashA[:], hashB[:]...)
	sig, err := i.signer.Key.Sign(rand.Reader, hashData, crypto.Hash(0))
	if err != nil {
		return nil, &SigningError{Cause: fmt.Errorf("signing: %w", err)}
	}

	return &Proof{
		Type:               "DataIntegrityProof",
		Cryptosuite:        i.signer.Cryptosuite,
		Created:            created,
		VerificationMethod: i.signer.VerificationMethod,
		ProofPurpose:       "assertionMethod",
		ProofValue:         "z" + base58.Encode(sig),
	}, nil
}

// unionStrings returns a deduplicated slice of strings gathered from fn(d)
// for each descriptor, preserving first-occurrence order.
func unionStrings[D any](descs []D, fn func(D) []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, d := range descs {
		for _, s := range fn(d) {
			if !seen[s] {
				seen[s] = true
				result = append(result, s)
			}
		}
	}
	return result
}

// SignedCredential is a signed OB3 credential. Obtain serialized formats via
// its methods.
type SignedCredential struct {
	doc    map[string]any
	signer Signer
}

// JWTVC returns the credential serialized as a signed JWT-VC string.
// The signing algorithm is determined by [Signer.JWTAlgorithm].
func (s SignedCredential) JWTVC() (string, error) {
	if s.signer.JWTAlgorithm == "" {
		return "", &SerializationError{
			Format: "jwt-vc",
			Cause:  errors.New("signer has no JWTAlgorithm configured"),
		}
	}
	method := jwt.GetSigningMethod(s.signer.JWTAlgorithm)
	if method == nil {
		return "", &SerializationError{
			Format: "jwt-vc",
			Cause:  fmt.Errorf("unknown JWT algorithm %q", s.signer.JWTAlgorithm),
		}
	}

	// Extract JWT standard claims from the document map.
	issuerID := ""
	switch v := s.doc["issuer"].(type) {
	case string:
		issuerID = v
	case map[string]any:
		if id, ok := v["id"].(string); ok {
			issuerID = id
		}
	}

	id, _ := s.doc["id"].(string)

	var nbf time.Time
	if vf, ok := s.doc["validFrom"].(string); ok {
		if t, err := time.Parse(time.RFC3339, vf); err == nil {
			nbf = t
		}
	}

	subjectID := ""
	if cs, ok := s.doc["credentialSubject"].(map[string]any); ok {
		subjectID, _ = cs["id"].(string)
	}

	// Build the vc claim: document minus JWT-mapped top-level fields and proof.
	vcPayload := make(map[string]any, len(s.doc))
	maps.Copy(vcPayload, s.doc)
	delete(vcPayload, "id")
	delete(vcPayload, "issuer")
	delete(vcPayload, "validFrom")
	delete(vcPayload, "validUntil")
	delete(vcPayload, "proof")

	type vcClaims struct {
		jwt.RegisteredClaims

		VC any `json:"vc"`
	}
	claims := vcClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuerID,
			Subject:   subjectID,
			NotBefore: jwt.NewNumericDate(nbf),
			ID:        id,
		},
		VC: vcPayload,
	}
	if vu, ok := s.doc["validUntil"].(string); ok {
		if exp, err := time.Parse(time.RFC3339, vu); err == nil {
			claims.ExpiresAt = jwt.NewNumericDate(exp)
		}
	}

	t := jwt.NewWithClaims(method, claims)
	token, err := t.SignedString(s.signer.Key)
	if err != nil {
		return "", &SerializationError{Format: "jwt-vc", Cause: err}
	}
	return token, nil
}

// JSONLD returns the credential serialized as indented JSON-LD.
func (s SignedCredential) JSONLD() ([]byte, error) {
	data, err := json.MarshalIndent(s.doc, "", "  ")
	if err != nil {
		return nil, &SerializationError{Format: "json-ld", Cause: err}
	}
	return data, nil
}
