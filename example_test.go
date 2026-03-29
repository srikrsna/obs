package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	stdpng "image/png"
	"strings"
	"time"

	obs "github.com/srikrsna/obs/obs"
	"github.com/srikrsna/obs/obs/cryptosuite/suitetest"
	obimage "github.com/srikrsna/obs/obs/image"
)

// Example_issueAchievementCredential demonstrates issuing a minimal
// AchievementCredential signed with Ed25519 and printing its JSON-LD.
func Example_issueAchievementCredential() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")

	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
		Name: "Example University",
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/1",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		Name:      "Teamwork Badge",
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:   "https://example.edu/achievements/teamwork",
				Type: []string{"Achievement"},
				Name: "Teamwork",
				Criteria: obs.Criteria{
					Narrative: "Demonstrated outstanding collaborative skills.",
				},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		panic(err)
	}
	fmt.Println("type:", v["type"].([]any)[1]) //nolint:forcetypeassert // Example: credential format is known; wrong type panics the test.
	fmt.Println("has proof:", v["proof"] != nil)
	// Output:
	// type: AchievementCredential
	// has proof: true
}

// Example_issueEndorsementCredential demonstrates issuing an
// EndorsementCredential that endorses an existing credential.
func Example_issueEndorsementCredential() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")

	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
		Name: "Example University",
	}, pair.Signer)

	cred := &obs.EndorsementCredential{
		ID:        "https://example.edu/endorsements/1",
		Name:      "Endorsement of Teamwork Badge",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.EndorsementSubject{
			ID:                 "https://example.edu/credentials/1",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "This credential represents a genuine achievement in teamwork.",
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	if err := json.Unmarshal(data, &v); err != nil {
		panic(err)
	}
	fmt.Println("type:", v["type"].([]any)[1]) //nolint:forcetypeassert // Example: credential format is known; wrong type panics the test.
	fmt.Println("has proof:", v["proof"] != nil)
	// Output:
	// type: EndorsementCredential
	// has proof: true
}

// Example_issueWithECDSAP256 demonstrates using an ECDSA P-256 signer
// instead of the default Ed25519.
func Example_issueWithECDSAP256() {
	pair := suitetest.NewECDSAP256Pair("https://example.edu/keys/2")

	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/2",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:   "https://example.edu/achievements/leadership",
				Type: []string{"Achievement"},
				Name: "Leadership",
				Criteria: obs.Criteria{
					Narrative: "Led a team to deliver a successful project.",
				},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(data, &v)         //nolint:errcheck // Example: JSON is from our own JSONLD() call; error is unreachable.
	p := v["proof"].(map[string]any) //nolint:forcetypeassert // Example: proof is always a map; wrong type panics the test.
	fmt.Println("cryptosuite:", p["cryptosuite"])
	// Output:
	// cryptosuite: ecdsa-rdfc-2019
}

// Example_jwtVC demonstrates encoding a signed AchievementCredential as a
// JWT-VC. The result is a compact JWT string (header.payload.signature).
func Example_jwtVC() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")

	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/3",
		ValidFrom: obs.NewDateTime(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Innovation Award",
				Criteria: obs.Criteria{Narrative: "Demonstrated innovative thinking."},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	token, err := signed.JWTVC()
	if err != nil {
		panic(err)
	}

	// A compact JWT has exactly three dot-separated segments: header.payload.signature.
	fmt.Println("JWT segments:", strings.Count(token, ".")+1)
	// Output:
	// JWT segments: 3
}

// Example_bakePNG demonstrates embedding a signed credential into a PNG image
// and extracting it back (OB3 "baking").
func Example_bakePNG() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/4",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Badge",
				Criteria: obs.Criteria{Narrative: "Completed the course."},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	// Create a minimal badge image to bake into.
	img := image.NewRGBA(image.Rect(0, 0, 1, 1))
	img.Set(0, 0, color.RGBA{R: 100, G: 149, B: 237, A: 255})
	var rawPNG bytes.Buffer
	if err := stdpng.Encode(&rawPNG, img); err != nil {
		panic(err)
	}

	// Bake: embed the credential into the PNG as an iTXt chunk.
	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}
	bakedPNG, err := obimage.BakePNG(rawPNG.Bytes(), data)
	if err != nil {
		panic(err)
	}

	// Extract: extract the credential from the PNG.
	extracted, err := obimage.ExtractPNG(bakedPNG)
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(extracted, &v)                        //nolint:errcheck // Example: JSON is from our own ExtractPNG/SVG call; error is unreachable.
	fmt.Println("extracted type:", v["type"].([]any)[1]) //nolint:forcetypeassert // Example: credential format is known; wrong type panics the test.
	fmt.Println("extracted has proof:", v["proof"] != nil)
	// Output:
	// extracted type: AchievementCredential
	// extracted has proof: true
}

// Example_bakeSVG demonstrates embedding a signed credential into an SVG image
// as an <openbadges:assertion> element and extracting it back.
func Example_bakeSVG() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/5",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Badge",
				Criteria: obs.Criteria{Narrative: "Completed the course."},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	svgSrc := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200">
  <circle cx="100" cy="100" r="90" fill="gold"/>
  <text x="50%" y="50%" text-anchor="middle" dy=".3em">Badge</text>
</svg>`)

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}
	bakedSVG, err := obimage.BakeSVG(svgSrc, data)
	if err != nil {
		panic(err)
	}

	extracted, err := obimage.ExtractSVG(bakedSVG)
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(extracted, &v)                        //nolint:errcheck // Example: JSON is from our own ExtractPNG/SVG call; error is unreachable.
	fmt.Println("extracted type:", v["type"].([]any)[1]) //nolint:forcetypeassert // Example: credential format is known; wrong type panics the test.
	fmt.Println("extracted has proof:", v["proof"] != nil)
	// Output:
	// extracted type: AchievementCredential
	// extracted has proof: true
}

// customContextPart is a credential extension that contributes a custom
// JSON-LD context and extension fields. Used in Example_extraContext.
type customContextPart struct {
	SkillLevel string `json:"skillLevel,omitempty"`
	ctxURL     string
	ctxDoc     []byte
}

func (e *customContextPart) Descriptor() obs.CredentialDescriptor {
	return obs.CredentialDescriptor{
		Contexts:    []string{e.ctxURL},
		ContextDocs: map[string][]byte{e.ctxURL: e.ctxDoc},
	}
}

// Example_extraContext demonstrates composing a standard AchievementCredential
// with a custom extension part that carries its own JSON-LD context document.
// No issuer-level setup is required — the part is self-describing.
func Example_extraContext() {
	customContextURL := "https://example.edu/contexts/skills.json"
	customContextDoc := []byte(`{
		"@context": {
			"skillLevel": "https://example.edu/ns#skillLevel"
		}
	}`)

	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(
		&obs.BaseProfile{
			ID:   "https://example.edu/issuers/1",
			Type: []string{"Profile"},
		},
		pair.Signer,
		// No WithExtraContext option needed — the part carries its own context doc.
	)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/6",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Advanced Go",
				Criteria: obs.Criteria{Narrative: "Passed advanced Go assessment."},
			},
		},
	}

	ext := &customContextPart{
		SkillLevel: "advanced",
		ctxURL:     customContextURL,
		ctxDoc:     customContextDoc,
	}

	signed, err := issuer.Issue(context.Background(), cred, ext)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(data, &v)                                  //nolint:errcheck // Example: JSON is from our own JSONLD() call; error is unreachable.
	fmt.Println("context count:", len(v["@context"].([]any))) //nolint:forcetypeassert // Example: @context is always a slice; wrong type panics the test.
	fmt.Println("has proof:", v["proof"] != nil)
	// Output:
	// context count: 3
	// has proof: true
}

// Example_achievementWithEvidence demonstrates issuing a rich credential that
// includes evidence, a credential status reference, and a validity window.
func Example_achievementWithEvidence() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
		Name: "Example University",
	}, pair.Signer)

	validUntil := obs.NewDateTime(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	cred := &obs.AchievementCredential{
		ID:         "https://example.edu/credentials/7",
		ValidFrom:  obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		ValidUntil: &validUntil,
		Name:       "Capstone Project",
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:          "https://example.edu/achievements/capstone",
				Type:        []string{"Achievement"},
				Name:        "Capstone Project",
				Description: "Designed and implemented a full-stack application.",
				Criteria:    obs.Criteria{Narrative: "Complete and present a capstone project."},
			},
		},
		Evidence: []obs.Evidence{
			{
				ID:          "https://example.edu/evidence/1",
				Type:        []string{"Evidence"},
				Name:        "Project Repository",
				Description: "GitHub repository containing the final project.",
				Genre:       "Project",
			},
		},
		CredentialStatus: &obs.CredentialStatus{
			ID:   "https://example.edu/status/1#42",
			Type: "StatusList2021Entry",
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(data, &v) //nolint:errcheck // Example: JSON is from our own JSONLD() call; error is unreachable.
	fmt.Println("has evidence:", v["evidence"] != nil)
	fmt.Println("has credentialStatus:", v["credentialStatus"] != nil)
	fmt.Println("has validUntil:", v["validUntil"] != nil)
	// Output:
	// has evidence: true
	// has credentialStatus: true
	// has validUntil: true
}

// Example_proofFields demonstrates inspecting the DataIntegrityProof fields
// on an issued credential.
func Example_proofFields() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")
	issuer := obs.NewIssuer(&obs.BaseProfile{
		ID:   "https://example.edu/issuers/1",
		Type: []string{"Profile"},
	}, pair.Signer)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/8",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Achievement",
				Criteria: obs.Criteria{Narrative: "Demonstrate proficiency."},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(data, &v)         //nolint:errcheck // Example: JSON is from our own JSONLD() call; error is unreachable.
	p := v["proof"].(map[string]any) //nolint:forcetypeassert // Example: proof is always a map; wrong type panics the test.
	fmt.Println("proof type:", p["type"])
	fmt.Println("proof purpose:", p["proofPurpose"])
	fmt.Println("cryptosuite:", p["cryptosuite"])
	fmt.Println("verificationMethod:", p["verificationMethod"])
	// Output:
	// proof type: DataIntegrityProof
	// proof purpose: assertionMethod
	// cryptosuite: eddsa-rdfc-2022
	// verificationMethod: https://example.edu/keys/1
}

// orgProfileExt is a ProfilePart that adds institution-specific fields to the
// issuer profile JSON without touching the built-in Profile struct.
type orgProfileExt struct {
	Department string `json:"ext:department,omitempty"`
	Campus     string `json:"ext:campus,omitempty"`
}

func (o *orgProfileExt) ProfileDescriptor() obs.ProfileDescriptor {
	return obs.ProfileDescriptor{}
}

// Example_issuerProfileExtension demonstrates extending the issuer profile
// with custom fields using a ProfilePart. The extension fields appear in the
// issued credential's "issuer" object alongside the standard Profile fields.
func Example_issuerProfileExtension() {
	pair := suitetest.NewEd25519Pair("https://example.edu/keys/1")

	issuer := obs.NewIssuer(
		&obs.BaseProfile{
			ID:   "https://example.edu/issuers/1",
			Type: []string{"Profile"},
			Name: "Example University",
		},
		pair.Signer,
		&orgProfileExt{Department: "Engineering", Campus: "North"},
	)

	cred := &obs.AchievementCredential{
		ID:        "https://example.edu/credentials/9",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:learner",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:       "https://example.edu/achievements/1",
				Type:     []string{"Achievement"},
				Name:     "Go Fundamentals",
				Criteria: obs.Criteria{Narrative: "Complete the Go fundamentals course."},
			},
		},
	}

	signed, err := issuer.Issue(context.Background(), cred)
	if err != nil {
		panic(err)
	}

	data, err := signed.JSONLD()
	if err != nil {
		panic(err)
	}

	var v map[string]any
	json.Unmarshal(data, &v) //nolint:errcheck // Example: JSON is from our own JSONLD() call; error is unreachable.
	issuerObj, _ := v["issuer"].(map[string]any)
	fmt.Println("issuer name:", issuerObj["name"])
	fmt.Println("department:", issuerObj["ext:department"])
	fmt.Println("campus:", issuerObj["ext:campus"])
	// Output:
	// issuer name: Example University
	// department: Engineering
	// campus: North
}
