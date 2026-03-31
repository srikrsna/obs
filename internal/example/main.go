// Package main is an end-to-end demonstration of the obs library.
//
// Scenario: State University runs a digital credentials system that issues
// tamper-evident course-completion badges. Each badge carries standard OB3
// fields plus institution-specific extension fields (ext:courseCode,
// ext:creditHours, ext:grade) defined in a custom JSON-LD context. An external
// accreditation body endorses the achievement definition using a separate key.
//
// The program:
//  1. Prints a signed course credential and an endorsement credential to stdout.
//  2. Starts an HTTP server on :8080 that exposes the issuer profile and
//     signing-key document so that third parties can verify credentials
//     without contacting the issuer.
//
// Run with:
//
//	go run github.com/srikrsna/obs/internal/example
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"time"

	obs "github.com/srikrsna/obs"
	"github.com/srikrsna/obs/cryptosuite"
)

// Well-known URLs for this deployment. A verifier can fetch issuerID to learn
// about the issuer and keyID to obtain the public key needed to check a proof.
const (
	base         = "http://localhost:8080"
	issuerID     = base + "/issuers/state-university"
	keyID        = base + "/keys/state-university-signing-key-2024"
	customCtxURL = base + "/contexts/courses/v1"
)

// customContextDoc is the JSON-LD context that introduces the "ext:" compact
// IRI prefix. Any struct field tagged json:"ext:X" serializes to the JSON key
// "ext:X". When the URDNA2015 canonicalization algorithm encounters that key
// it expands it to the full IRI "https://example.state.edu/ns/courses#X".
//
// Crucially, extension fields are canonicalized together with the rest of the
// credential before signing. Altering ext:grade or ext:courseCode after
// issuance invalidates the DataIntegrityProof exactly like altering the
// recipient's DID would.
const customContextDoc = `{
  "@context": {
    "ext": "https://example.state.edu/ns/courses#"
  }
}`

// ── Extension type ─────────────────────────────────────────────────────────

// CourseExtension is a credential part that contributes course-specific
// extension fields to a credential. It implements obs.Document, carrying its
// own JSON-LD context document so no issuer-level setup is required.
//
// The unexported fields (ctxURL, ctxDoc) are not marshaled by json.Marshal —
// only the exported ext: fields appear in the merged credential JSON.
type CourseExtension struct {
	// ext:courseCode is the institution's internal course identifier.
	CourseCode string `json:"ext:courseCode,omitempty"`

	// ext:creditHours is the number of academic credit hours for the course.
	CreditHours int `json:"ext:creditHours,omitempty"`

	// ext:rubricURL points to the publicly accessible grading rubric. Because
	// this field is canonicalized with the credential, a verifier can be
	// confident the rubric URL was set by the issuer and has not been swapped.
	RubricURL string `json:"ext:rubricURL,omitempty"`

	// ext:grade is the letter grade awarded to this specific recipient. It
	// belongs on the subject rather than the achievement because the achievement
	// definition is shared across all recipients; only the grade is individual.
	Grade string `json:"ext:grade,omitempty"`
}

// Descriptor implements obs.Document. It declares the custom context URL
// and provides the raw context document so the issuer's bundled loader can
// resolve it during URDNA2015 canonicalization without making network calls.
func (e *CourseExtension) Descriptor() obs.Descriptor {
	return obs.Descriptor{
		Contexts: []string{customCtxURL},
		ContextDocs: map[string][]byte{
			customCtxURL: []byte(customContextDoc),
		},
	}
}

// ── Profile extension ─────────────────────────────────────────────────────────

// UniversityExtension extends the base issuer profile with institution-specific
// fields. It implements obs.Document so it can be passed to obs.NewIssuer.
// The ext: fields are defined by the same custom JSON-LD context used for
// credential extensions, so a single context document covers both.
type UniversityExtension struct {
	// ext:department is the organizational unit within the university.
	Department string `json:"ext:department,omitempty"`

	// ext:campus identifies the physical campus location.
	Campus string `json:"ext:campus,omitempty"`
}

// Descriptor implements obs.Document. It declares the custom context URL
// so the ext: prefix resolves when the issuer profile is served as JSON-LD.
func (e *UniversityExtension) Descriptor() obs.Descriptor {
	return obs.Descriptor{
		Contexts: []string{customCtxURL},
	}
}

// ── Key document ──────────────────────────────────────────────────────────────

// keyDocument builds the JSON-LD descriptor that resolves proof.verificationMethod.
// A verifier follows the verificationMethod URI to this endpoint and extracts
// the public key to check the DataIntegrityProof signature.
//
// The "controller" field asserts that this key belongs to the issuer at
// issuerID. A thorough verifier confirms that the credential's issuer.id
// matches this controller value, preventing key-substitution attacks.
func keyDocument(pub ed25519.PublicKey) []byte {
	doc := map[string]any{
		"@context": []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/suites/ed25519-2020/v1",
		},
		"id":                 keyID,
		"type":               "Ed25519VerificationKey2020",
		"controller":         issuerID,
		"publicKeyMultibase": "u" + base64.RawURLEncoding.EncodeToString(pub),
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		panic(fmt.Sprintf("keyDocument: marshal: %v", err))
	}
	return b
}

// ── Main ──────────────────────────────────────────────────────────────────────

func main() {
	ctx := context.Background()

	// Generate a fresh Ed25519 key pair for this session.
	//
	// Production: load the private key from a secret manager (Vault, AWS KMS,
	// GCP Secret Manager) and keep it stable across restarts. The public key
	// must remain reachable at keyID for as long as any credential signed with
	// it needs to be verifiable — often years after issuance.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	// The signer carries the private key and the verification-method URI.
	// That URI is embedded in every proof this signer produces, pointing
	// verifiers to the key document served below.
	issuerSigner := cryptosuite.Ed25519Signer(priv, keyID)

	// ── Issuer profile ────────────────────────────────────────────────────────

	issuerProfile := obs.BaseProfile{
		ID:          issuerID,
		Type:        []string{"Profile"},
		Name:        "State University",
		URL:         "https://www.state.edu",
		Description: "State University issues tamper-evident course completion credentials compliant with Open Badges 3.0.",
		Email:       "registrar@state.edu",
	}

	// UniversityExtension adds institution-specific ext: fields to the profile.
	// When the issuer is marshaled as JSON (for the profile endpoint), these
	// fields appear alongside the standard OB3 profile fields.
	universityExt := &UniversityExtension{
		Department: "Office of the Registrar",
		Campus:     "Main Campus",
	}

	// NewIssuer accepts optional profile extensions after the signer. Custom
	// context documents for credentials are carried by the CourseExtension
	// part itself via ContextDocs in its Descriptor.
	issuer := obs.NewIssuer(&issuerProfile, issuerSigner, universityExt)

	// ── Course credential ─────────────────────────────────────────────────────

	now := time.Now().UTC().Truncate(time.Second)
	expiry := obs.NewDateTime(now.Add(5 * 365 * 24 * time.Hour))

	// The standard AchievementCredential part carries all OB3-defined fields.
	// It declares the OB3 context URLs in its Descriptor; no manual @context
	// list is needed here.
	achievement := &obs.AchievementCredential{
		ID:         base + "/credentials/cs401-jane-doe-2024S",
		Name:       "CS-401: Distributed Systems — Course Completion",
		ValidFrom:  obs.NewDateTime(now),
		ValidUntil: &expiry,
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:jane-doe",
			Type: []string{"AchievementSubject"},
			// Narrative provides a human-readable summary of what the
			// recipient did to earn this credential.
			Narrative: "Jane completed all coursework, passed the final exam with 94%, and delivered a fully functional Raft consensus implementation.",
			// Term is a standard OB3 subject field; no ext: needed.
			Term:          "Spring 2024",
			CreditsEarned: new(3.0),
			Achievement: obs.Achievement{
				ID:              base + "/achievements/cs401-2024",
				Type:            []string{"Achievement"},
				Name:            "CS-401: Distributed Systems",
				AchievementType: "Course",
				Description:     "Graduate course covering consensus algorithms, distributed storage, and fault-tolerant system design.",
				FieldOfStudy:    "Computer Science",
				Tag:             []string{"distributed-systems", "consensus", "graduate"},
				Version:         "2024",
				Criteria: &obs.Criteria{
					Narrative: "Complete all coursework, pass the final exam (≥70%), and submit a working distributed system project.",
					ID:        base + "/achievements/cs401-2024/criteria",
				},
				// Alignment links this achievement to an external competency
				// framework. Automated systems can use this to match the
				// credential to job requirements or transfer credit policies
				// without manual review.
				Alignment: []obs.Alignment{
					{
						Type:            []string{"Alignment"},
						TargetName:      "ACM/IEEE-CS Computing Curricula — Parallel and Distributed Computing",
						TargetURL:       "https://www.acm.org/education/curricula-recommendations",
						TargetFramework: "ACM/IEEE-CS Computing Curricula 2023",
						TargetType:      "Framework",
					},
				},
			},
		},
		Evidence: []obs.Evidence{
			{
				ID:          base + "/evidence/cs401-jane-doe-raft",
				Type:        []string{"Evidence"},
				Name:        "Raft Consensus Implementation",
				Description: "A fully functional implementation of the Raft consensus algorithm in Go, with a replicated key–value store tested under simulated network partitions.",
				Genre:       "Project",
				Audience:    "Faculty",
			},
		},
		// CredentialStatus lets verifiers check revocation without contacting
		// the issuer at verification time.
		CredentialStatus: &obs.CredentialStatus{
			ID:   base + "/status/2024#42",
			Type: "StatusList2021Entry",
		},
	}

	// CourseExtension contributes the ext: fields and registers its custom
	// context document via Descriptor().ContextDocs. Issue() picks these up
	// automatically — no issuer configuration required.
	courseExt := &CourseExtension{
		CourseCode:  "CS-401",
		CreditHours: 3,
		RubricURL:   base + "/achievements/cs401-2024/rubric",
		// ext:grade is individual to this recipient; it lives here rather than
		// on the shared achievement definition.
		Grade: "A",
	}

	// Issue merges the two parts: achievement fields first, extension fields
	// second (extension keys win on collision). @context, type, and issuer
	// are injected automatically from Descriptors and the issuer profile.
	signed, err := issuer.Issue(ctx, achievement, courseExt)
	if err != nil {
		log.Fatalf("issuing course credential: %v", err)
	}
	courseJSON, err := signed.JSONLD()
	if err != nil {
		log.Fatal(err)
	}

	// ── Endorsement by external accreditation body ────────────────────────────

	// A separate organization endorses the CS-401 achievement definition.
	// They use their own key pair and Issuer instance.
	_, accredPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	accredSigner := cryptosuite.Ed25519Signer(
		accredPriv,
		base+"/keys/ncdb-signing-key-2024",
	)
	accredIssuer := obs.NewIssuer(
		&obs.BaseProfile{
			ID:   base + "/issuers/national-credentials-board",
			Type: []string{"Profile"},
			Name: "National Digital Credentials Board",
		},
		accredSigner,
	)

	signedEndorsement, err := accredIssuer.Issue(ctx, &obs.EndorsementCredential{
		ID:        base + "/endorsements/cs401-2024-ncdb",
		Name:      "NCDB Endorsement of CS-401 Distributed Systems Achievement",
		ValidFrom: obs.NewDateTime(now),
		CredentialSubject: obs.EndorsementSubject{
			// Endorsing the achievement definition URL means the accreditor
			// vouches for the framework quality, not for any individual earner.
			ID:                 base + "/achievements/cs401-2024",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "The CS-401 Distributed Systems achievement meets NCDB standards for rigour, transparency, and alignment with industry competency frameworks.",
		},
	})
	if err != nil {
		log.Fatalf("issuing endorsement: %v", err)
	}
	endorsementJSON, err := signedEndorsement.JSONLD()
	if err != nil {
		log.Fatal(err)
	}

	// ── Print sample output ───────────────────────────────────────────────────

	fmt.Println("=== Course Credential (ext: extension fields) ===") //nolint:forbidigo // Example program intentionally writes to stdout.
	fmt.Println(string(courseJSON))                                  //nolint:forbidigo
	fmt.Println()                                                    //nolint:forbidigo
	fmt.Println("=== Endorsement Credential ===")                    //nolint:forbidigo
	fmt.Println(string(endorsementJSON))                             //nolint:forbidigo
	fmt.Println()                                                    //nolint:forbidigo

	// ── HTTP server ───────────────────────────────────────────────────────────

	issuerProfileJSON, err := json.MarshalIndent(issuer, "", "  ")
	if err != nil {
		log.Fatalf("marshaling issuer profile: %v", err)
	}
	keyDoc := keyDocument(pub)

	mux := http.NewServeMux()

	// GET /issuers/state-university — issuer profile.
	//
	// Verifiers resolve a credential's issuer.id field to this endpoint to
	// identify the issuing organization. Cross-referencing with the key
	// document's "controller" field confirms the key belongs to this issuer.
	mux.HandleFunc("GET /issuers/state-university", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ld+json")
		_, _ = w.Write(issuerProfileJSON)
	})

	// GET /keys/state-university-signing-key-2024 — key document.
	//
	// Verifiers follow proof.verificationMethod to this endpoint to obtain the
	// public key. They then recompute the URDNA2015 hash of the credential and
	// verify the Ed25519 signature in proof.proofValue.
	mux.HandleFunc("GET /keys/state-university-signing-key-2024", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ld+json")
		_, _ = w.Write(keyDoc)
	})

	// GET /contexts/courses/v1 — custom JSON-LD context.
	//
	// Any JSON-LD processor that resolves the context URL from a credential's
	// @context gets the document defining the "ext:" prefix. In production the
	// URL is stable and versioned so credentials issued today remain parseable
	// years from now.
	mux.HandleFunc("GET /contexts/courses/v1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ld+json")
		fmt.Fprint(w, customContextDoc)
	})

	// GET /credentials/cs401-jane-doe-2024S — signed credential.
	//
	// Recipients can share this URL instead of the raw JSON. Verifiers fetching
	// from the issuer's server always get the canonical, issuer-authoritative
	// copy of the credential.
	mux.HandleFunc("GET /credentials/cs401-jane-doe-2024S", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ld+json")
		_, _ = w.Write(courseJSON)
	})

	slog.Info("server ready",
		"issuer_profile", issuerID,
		"key_document", keyID,
		"credential", base+"/credentials/cs401-jane-doe-2024S",
		"custom_context", customCtxURL,
	)
	log.Fatal(http.ListenAndServe(":8080", mux)) //nolint:gosec // G114: example program; production deployments should configure timeouts.
}
