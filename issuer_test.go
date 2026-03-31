package obs_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	obs "github.com/srikrsna/obs"
	"github.com/srikrsna/obs/cryptosuite/suitetest"
	"go.akshayshah.org/attest"
)

// testAchievementCredential returns a minimal valid AchievementCredential part.
// No @context, type, issuer, or proof — those are injected by Issuer.Issue.
func testAchievementCredential() *obs.AchievementCredential {
	return &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/1",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			Type: []string{"AchievementSubject"},
			ID:   "did:example:subject",
			Achievement: obs.Achievement{
				ID:   "https://example.edu/achievements/1",
				Type: []string{"Achievement"},
				Name: "Test Achievement",
				Criteria: &obs.Criteria{
					Narrative: "Complete the test.",
				},
			},
		},
	}
}

// profileExtPart is a test helper ProfilePart that contributes extra fields
// to the issuer profile. Unexported fields are not marshaled by json.Marshal.
type profileExtPart struct {
	Department string `json:"ext:department,omitempty"`
}

func (p *profileExtPart) Descriptor() obs.Descriptor {
	return obs.Descriptor{}
}

// profileExtPartWithContext is like profileExtPart but declares a custom context URL.
type profileExtPartWithContext struct {
	Department string `json:"ext:department,omitempty"`
	ctxURL     string
}

func (p *profileExtPartWithContext) Descriptor() obs.Descriptor {
	return obs.Descriptor{
		Contexts: []string{p.ctxURL},
	}
}

// extPart is a test helper that contributes arbitrary extension fields as a
// credential part. Unexported fields are not marshaled by json.Marshal.
type extPart struct {
	CourseCode string `json:"ext:courseCode"`
	ctxURL     string
	ctxDoc     []byte
}

func (e *extPart) Descriptor() obs.Descriptor {
	return obs.Descriptor{
		Contexts:    []string{e.ctxURL},
		ContextDocs: map[string][]byte{e.ctxURL: e.ctxDoc},
	}
}

func TestIssuerIssueAchievement(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
		Name: "Example University",
	}, pair.Signer)

	signed, err := issuer.Issue(context.Background(), testAchievementCredential())
	attest.Ok(t, err)

	data, err := signed.JSONLD()
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	// The issuer injects the envelope; verify it.
	types := got["type"].([]any) //nolint:forcetypeassert // test: type array format is known; wrong type panics the test.
	attest.Equal(t, types[0], "VerifiableCredential", attest.Continue())
	attest.Equal(t, types[1], "AchievementCredential", attest.Continue())

	p, ok := got["proof"].(map[string]any)
	attest.True(t, ok, attest.Sprintf("expected proof to be an object, got %T", got["proof"]))
	attest.Equal(t, p["type"], "DataIntegrityProof", attest.Continue())
	attest.NotZero(t, p["proofValue"], attest.Continue())
}

func TestIssuerValidatesRequiredFields(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := testAchievementCredential()
	cred.ValidFrom = obs.DateTime{}
	_, err := issuer.Issue(context.Background(), cred)
	attest.Error(t, err)

	var ve *obs.ValidationError
	attest.True(t, errors.As(err, &ve), attest.Sprintf("expected *ValidationError, got %T: %v", err, err))
}

func TestIssuerZeroPartsErrors(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	_, err := issuer.Issue(context.Background())
	attest.Error(t, err)

	var ve *obs.ValidationError
	attest.True(t, errors.As(err, &ve), attest.Sprintf("expected *ValidationError, got %T: %v", err, err))
}

func TestIssuerIssueEndorsement(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.EndorsementCredential{
		ID:        "https://example.edu/endorsements/1",
		Name:      "Endorsement of Test Achievement",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.EndorsementSubject{
			ID:                 "https://example.edu/credentials/1",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "Great credential.",
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	attest.Ok(t, err)

	data, err := signed.JSONLD()
	attest.Ok(t, err)
	attest.NotZero(t, data, attest.Continue())
}

func TestIssuerProfileExtensionMerged(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(
		&obs.BaseProfile{
			ID:   "https://example.edu/issuers/1",
			Type: []string{"Profile"},
			Name: "Example University",
		},
		pair.Signer,
		&profileExtPart{Department: "Engineering"},
	)

	signed, err := issuer.Issue(context.Background(), testAchievementCredential())
	attest.Ok(t, err)

	data, err := signed.JSONLD()
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	issuerField, ok := got["issuer"].(map[string]any)
	attest.True(t, ok, attest.Sprintf("expected issuer to be an object, got %T", got["issuer"]))
	attest.Equal(t, issuerField["name"], "Example University", attest.Continue())
	attest.Equal(t, issuerField["ext:department"], "Engineering", attest.Continue())
}

func TestIssuerProfileMissingIDErrors(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		Type: []string{"Profile"},
	}, pair.Signer)

	_, err := issuer.Issue(context.Background(), testAchievementCredential())
	attest.Error(t, err)

	var ve *obs.ValidationError
	attest.True(t, errors.As(err, &ve), attest.Sprintf("expected *ValidationError, got %T: %v", err, err))
}

func TestIssuerMarshalJSON(t *testing.T) {
	t.Parallel()

	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
		Name: "Example University",
	}, pair.Signer)

	data, err := json.Marshal(issuer)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	// @context includes the standard OB3 URLs.
	ctxs := got["@context"].([]any) //nolint:forcetypeassert // test
	attest.Equal(t, ctxs[0], obs.ContextCredentialsV2, attest.Continue())
	attest.Equal(t, ctxs[1], obs.ContextOB3, attest.Continue())

	// Standard profile fields are present.
	attest.Equal(t, got["id"], "https://example.edu/issuers/1", attest.Continue())
	attest.Equal(t, got["name"], "Example University", attest.Continue())

	// verificationMethod is present with key material from the signer.
	vms := got["verificationMethod"].([]any) //nolint:forcetypeassert // test
	attest.Equal(t, len(vms), 1)
	vm := vms[0].(map[string]any) //nolint:forcetypeassert // test
	attest.Equal(t, vm["id"], "https://example.edu/keys/1", attest.Continue())
	attest.Equal(t, vm["type"], "Ed25519VerificationKey2020", attest.Continue())
	attest.Equal(t, vm["controller"], "https://example.edu/issuers/1", attest.Continue())
	attest.NotZero(t, vm["publicKeyMultibase"], attest.Continue())
}

func TestIssuerMarshalJSONWithExtension(t *testing.T) {
	t.Parallel()

	customCtxURL := "https://example.edu/contexts/v1"

	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	ext := &profileExtPartWithContext{
		Department: "Engineering",
		ctxURL:     customCtxURL,
	}
	issuer := obs.NewIssuer(
		&obs.BaseProfile{
			ID:   "https://example.edu/issuers/1",
			Type: []string{"Profile"},
			Name: "Example University",
		},
		pair.Signer,
		ext,
	)

	data, err := json.Marshal(issuer)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	// Extension field is merged.
	attest.Equal(t, got["ext:department"], "Engineering", attest.Continue())

	// Extension context URL appears in @context.
	ctxs := got["@context"].([]any) //nolint:forcetypeassert // test
	found := false
	for _, c := range ctxs {
		if c == customCtxURL {
			found = true
		}
	}
	attest.True(t, found, attest.Sprint("expected extension context URL in @context"))
}

func TestIssuerMarshalJSONMissingIDErrors(t *testing.T) {
	t.Parallel()

	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		Type: []string{"Profile"},
	}, pair.Signer)

	_, err := json.Marshal(issuer)
	attest.Error(t, err)
}

func TestIssuerMarshalJSONECDSA(t *testing.T) {
	t.Parallel()

	pair := suitetest.NewECDSAP256Pair("https://example.edu/keys/ecdsa-1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	data, err := json.Marshal(issuer)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	vms := got["verificationMethod"].([]any) //nolint:forcetypeassert // test
	vm := vms[0].(map[string]any)            //nolint:forcetypeassert // test
	attest.Equal(t, vm["type"], "EcdsaSecp256r1VerificationKey2019", attest.Continue())
	attest.NotZero(t, vm["publicKeyMultibase"], attest.Continue())
}

func TestIssuerMergesExtensionPart(t *testing.T) {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	customCtxURL := "https://example.edu/contexts/v1"
	customCtxDoc := []byte(`{"@context":{"ext":"https://example.edu/ns#"}}`)

	ext := &extPart{
		CourseCode: "CS-401",
		ctxURL:     customCtxURL,
		ctxDoc:     customCtxDoc,
	}

	signed, err := issuer.Issue(context.Background(), testAchievementCredential(), ext)
	attest.Ok(t, err)

	data, err := signed.JSONLD()
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	// Extension field from second part is present.
	attest.Equal(t, got["ext:courseCode"], "CS-401", attest.Continue())

	// Custom context URL appears in @context.
	ctxs := got["@context"].([]any) //nolint:forcetypeassert // test: context array format is known; wrong type panics the test.
	found := false
	for _, c := range ctxs {
		if c == customCtxURL {
			found = true
		}
	}
	attest.True(t, found, attest.Sprint("expected custom context URL in @context"))
}
