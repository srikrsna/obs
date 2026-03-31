package obs

import (
	"encoding/json"
	"fmt"
	"time"
)

// DateTime is an RFC 3339 timestamp as required by the OB3 spec.
// It serializes with second precision in UTC (e.g. "2024-01-01T00:00:00Z").
// The zero value serializes as "0001-01-01T00:00:00Z" and is considered unset.
//
//nolint:recvcheck // MarshalJSON uses a value receiver (readable on non-pointer
type DateTime time.Time

// NewDateTime constructs a DateTime from a time.Time, truncating to second
// precision and normalizing to UTC.
func NewDateTime(t time.Time) DateTime {
	return DateTime(t.UTC().Truncate(time.Second))
}

// IsZero reports whether d is the zero DateTime.
func (d DateTime) IsZero() bool {
	return time.Time(d).IsZero()
}

// Time returns the underlying time.Time value.
func (d DateTime) Time() time.Time {
	return time.Time(d)
}

// String returns the RFC 3339 representation.
func (d DateTime) String() string {
	return time.Time(d).UTC().Format(time.RFC3339)
}

// Equal reports whether d and other represent the same instant in time.
// This method allows go-cmp (and attest) to compare DateTime values without
// inspecting time.Time's unexported fields.
func (d DateTime) Equal(other DateTime) bool {
	return time.Time(d).Equal(time.Time(other))
}

// MarshalJSON serializes as an RFC 3339 string with second precision in UTC.
func (d DateTime) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.String())
}

// UnmarshalJSON parses an RFC 3339 datetime string, or a date-only string
// ("2006-01-02") which is also permitted by the OB3 spec.
func (d *DateTime) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t, err = time.Parse("2006-01-02", s)
		if err != nil {
			return fmt.Errorf("obs: invalid DateTime %q: must be RFC 3339 or date-only (YYYY-MM-DD)", s)
		}
	}
	*d = DateTime(t.UTC())
	return nil
}

// Standard OB3 context URLs, provided as constants for convenience.
//
//nolint:gosec // G101: these are public JSON-LD vocabulary URLs, not credentials.
const (
	ContextCredentialsV1 = "https://www.w3.org/2018/credentials/v1"
	// ContextCredentialsV2 is the W3C Verifiable Credentials Data Model v2
	// context URL, required by the OB3 JSON Schema for conformance.
	ContextCredentialsV2 = "https://www.w3.org/ns/credentials/v2"
	ContextOB3           = "https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json"
	ContextDataIntegrity = "https://w3id.org/security/data-integrity/v1"
)

// AchievementCredential is an OB3 credential part asserting that a subject
// has earned an achievement. Pass it to Issuer.Issue to produce a signed
// credential; the issuer injects @context, type, and issuer automatically.
type AchievementCredential struct {
	ID                string             `json:"id,omitempty"`
	Name              string             `json:"name,omitempty"`
	Description       string             `json:"description,omitempty"`
	Image             *Image             `json:"image,omitempty"`
	CredentialSubject AchievementSubject `json:"credentialSubject"`
	ValidFrom         DateTime           `json:"validFrom"`
	ValidUntil        *DateTime          `json:"validUntil,omitempty"`
	Evidence          []Evidence         `json:"evidence,omitempty"`
	CredentialStatus  *CredentialStatus  `json:"credentialStatus,omitempty"`
}

// Descriptor implements Credential. It declares the OB3 contexts and types
// required by an AchievementCredential and validates required fields.
func (c *AchievementCredential) Descriptor() Descriptor {
	return Descriptor{
		Contexts: []string{ContextCredentialsV2, ContextOB3},
		Types:    []string{"AchievementCredential"},
		Validate: func() error {
			if c.ValidFrom.IsZero() {
				return &ValidationError{Field: "validFrom", Reason: "required"}
			}
			if c.CredentialSubject.Achievement.Name == "" {
				return &ValidationError{Field: "credentialSubject.achievement.name", Reason: "required"}
			}
			return nil
		},
	}
}

// OpenBadgeCredential is identical to AchievementCredential but uses
// "OpenBadgeCredential" as its type string. Both are conformant to OB3 — the
// spec allows either term, and the OB3 JSON-LD context maps AchievementCredential
// to OpenBadgeCredential at the IRI level. Prefer this type when the consuming
// system expects the canonical term from the OB3 vocabulary.
type OpenBadgeCredential AchievementCredential

// Descriptor implements Credential. Same fields and validation as
// AchievementCredential; the only difference is the type string.
func (c *OpenBadgeCredential) Descriptor() Descriptor {
	return Descriptor{
		Contexts: []string{ContextCredentialsV2, ContextOB3},
		Types:    []string{"OpenBadgeCredential"},
		Validate: func() error {
			if c.ValidFrom.IsZero() {
				return &ValidationError{Field: "validFrom", Reason: "required"}
			}
			if c.CredentialSubject.Achievement.Name == "" {
				return &ValidationError{Field: "credentialSubject.achievement.name", Reason: "required"}
			}
			return nil
		},
	}
}

// EndorsementCredential is an OB3 credential part endorsing another
// credential, achievement, or profile. Pass it to Issuer.Issue to produce a
// signed credential; the issuer injects @context, type, and issuer automatically.
type EndorsementCredential struct {
	ID                string             `json:"id,omitempty"`
	Name              string             `json:"name"`
	Description       string             `json:"description,omitempty"`
	CredentialSubject EndorsementSubject `json:"credentialSubject"`
	ValidFrom         DateTime           `json:"validFrom"`
	ValidUntil        *DateTime          `json:"validUntil,omitempty"`
	CredentialStatus  *CredentialStatus  `json:"credentialStatus,omitempty"`
}

// Descriptor implements Credential. It declares the OB3 contexts and types
// required by an EndorsementCredential and validates required fields.
func (c *EndorsementCredential) Descriptor() Descriptor {
	return Descriptor{
		Contexts: []string{ContextCredentialsV2, ContextOB3},
		Types:    []string{"EndorsementCredential"},
		Validate: func() error {
			if c.ValidFrom.IsZero() {
				return &ValidationError{Field: "validFrom", Reason: "required"}
			}
			if c.Name == "" {
				return &ValidationError{Field: "name", Reason: "required"}
			}
			if c.CredentialSubject.ID == "" {
				return &ValidationError{Field: "credentialSubject.id", Reason: "required"}
			}
			return nil
		},
	}
}

// Achievement describes a competency, skill, or accomplishment.
type Achievement struct {
	ID                string              `json:"id,omitempty"`
	Type              []string            `json:"type"`
	Name              string              `json:"name"`
	Description       string              `json:"description,omitempty"`
	Image             *Image              `json:"image,omitempty"`
	Criteria          *Criteria           `json:"criteria,omitempty"`
	Alignment         []Alignment         `json:"alignment,omitempty"`
	AchievementType   string              `json:"achievementType,omitempty"`
	Creator           *BaseProfile        `json:"creator,omitempty"`
	FieldOfStudy      string              `json:"fieldOfStudy,omitempty"`
	HumanCode         string              `json:"humanCode,omitempty"`
	Language          string              `json:"language,omitempty"`
	OtherIdentifier   []IdentifierEntry   `json:"otherIdentifier,omitempty"`
	ResultDescription []ResultDescription `json:"resultDescription,omitempty"`
	Specialization    string              `json:"specialization,omitempty"`
	Tag               []string            `json:"tag,omitempty"`
	Version           string              `json:"version,omitempty"`
}

// AchievementSubject is the subject of an AchievementCredential.
type AchievementSubject struct {
	ID                string           `json:"id,omitempty"`
	Type              []string         `json:"type"`
	Achievement       Achievement      `json:"achievement"`
	ActivityEndDate   *DateTime        `json:"activityEndDate,omitempty"`
	ActivityStartDate *DateTime        `json:"activityStartDate,omitempty"`
	CreditsEarned     *float64         `json:"creditsEarned,omitempty"`
	Identifier        []IdentityObject `json:"identifier,omitempty"`
	Image             *Image           `json:"image,omitempty"`
	LicenseNumber     string           `json:"licenseNumber,omitempty"`
	Narrative         string           `json:"narrative,omitempty"`
	Result            []Result         `json:"result,omitempty"`
	Role              string           `json:"role,omitempty"`
	Term              string           `json:"term,omitempty"`
}

// EndorsementSubject is the subject of an EndorsementCredential.
type EndorsementSubject struct {
	ID                 string   `json:"id"`
	Type               []string `json:"type"`
	EndorsementComment string   `json:"endorsementComment,omitempty"`
}

// BaseProfile represents an OB3 issuer or related party.
// It implements [Profile] and can be passed directly to [NewIssuer].
type BaseProfile struct {
	ID              string            `json:"id,omitempty"`
	Type            []string          `json:"type"`
	Name            string            `json:"name,omitempty"`
	URL             string            `json:"url,omitempty"`
	Phone           string            `json:"phone,omitempty"`
	Description     string            `json:"description,omitempty"`
	Image           *Image            `json:"image,omitempty"`
	Email           string            `json:"email,omitempty"`
	OtherIdentifier []IdentifierEntry `json:"otherIdentifier,omitempty"`
	Official        string            `json:"official,omitempty"`
	ParentOrg       *BaseProfile      `json:"parentOrg,omitempty"`
	FamilyName      string            `json:"familyName,omitempty"`
	GivenName       string            `json:"givenName,omitempty"`
	AdditionalName  string            `json:"additionalName,omitempty"`
}

// Criteria describes how an achievement is earned.
type Criteria struct {
	ID        string `json:"id,omitempty"`
	Narrative string `json:"narrative,omitempty"`
}

// Evidence describes work submitted as evidence for an achievement.
type Evidence struct {
	ID          string   `json:"id,omitempty"`
	Type        []string `json:"type"`
	Narrative   string   `json:"narrative,omitempty"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Genre       string   `json:"genre,omitempty"`
	Audience    string   `json:"audience,omitempty"`
}

// Result describes a result achieved for a given ResultDescription.
type Result struct {
	Type              []string    `json:"type"`
	AchievedLevel     string      `json:"achievedLevel,omitempty"`
	Alignment         []Alignment `json:"alignment,omitempty"`
	ResultDescription string      `json:"resultDescription,omitempty"`
	Status            string      `json:"status,omitempty"`
	Value             string      `json:"value,omitempty"`
}

// ResultDescription defines a possible result for an Achievement.
type ResultDescription struct {
	ID            string      `json:"id"`
	Type          []string    `json:"type"`
	Alignment     []Alignment `json:"alignment,omitempty"`
	AllowedValue  []string    `json:"allowedValue,omitempty"`
	Name          string      `json:"name"`
	RequiredLevel string      `json:"requiredLevel,omitempty"`
	RequiredValue string      `json:"requiredValue,omitempty"`
	ResultType    string      `json:"resultType"`
	ValueMax      string      `json:"valueMax,omitempty"`
	ValueMin      string      `json:"valueMin,omitempty"`
}

// Alignment links an Achievement to an external framework standard.
type Alignment struct {
	Type              []string `json:"type"`
	TargetCode        string   `json:"targetCode,omitempty"`
	TargetDescription string   `json:"targetDescription,omitempty"`
	TargetName        string   `json:"targetName"`
	TargetFramework   string   `json:"targetFramework,omitempty"`
	TargetType        string   `json:"targetType,omitempty"`
	TargetURL         string   `json:"targetUrl"`
}

// Image is an OB3 image reference.
type Image struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Caption string `json:"caption,omitempty"`
}

// IdentifierEntry is a typed identifier for a profile or subject.
type IdentifierEntry struct {
	Type           []string `json:"type"`
	Identifier     string   `json:"identifier"`
	IdentifierType string   `json:"identifierType"`
}

// IdentityObject identifies the credential subject.
type IdentityObject struct {
	Type         []string `json:"type"`
	IdentityHash string   `json:"identityHash"`
	IdentityType string   `json:"identityType"`
	Hashed       bool     `json:"hashed"`
	Salt         string   `json:"salt,omitempty"`
}

// CredentialStatus references a credential status mechanism (e.g. revocation).
type CredentialStatus struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// RevokedCredential represents an entry in a 1EdTechRevocationList.
type RevokedCredential struct {
	ID               string `json:"id"`
	Revoked          *bool  `json:"revoked,omitempty"`
	RevocationReason string `json:"revocationReason,omitempty"`
}

// OneEdTechRevocationList is a status method for managing and verifying the
// revocation of credentials. It can be issued as its own Verifiable Credential.
type OneEdTechRevocationList struct {
	ID                string              `json:"id"`
	Type              []string            `json:"type"`
	Issuer            string              `json:"issuer"`
	RevokedCredential []RevokedCredential `json:"revokedCredential"`
}

// Descriptor implements [Document]. It contributes the types and validation
// required by a 1EdTechRevocationList.
func (l *OneEdTechRevocationList) Descriptor() Descriptor {
	return Descriptor{
		Contexts: []string{ContextCredentialsV2, ContextOB3},
		Types:    []string{"1EdTechRevocationList"},
		Validate: func() error {
			if l.ID == "" {
				return &ValidationError{Field: "id", Reason: "required"}
			}
			if l.Issuer == "" {
				return &ValidationError{Field: "issuer", Reason: "required"}
			}
			return nil
		},
	}
}

// ProfileOrURI holds either a full BaseProfile object or a URI string.
// OB3 allows the issuer field to be either form.
type ProfileOrURI struct {
	Profile *BaseProfile
	URI     string
}

func (p ProfileOrURI) MarshalJSON() ([]byte, error) {
	if p.Profile != nil {
		return json.Marshal(p.Profile)
	}
	return json.Marshal(p.URI)
}

func (p *ProfileOrURI) UnmarshalJSON(data []byte) error {
	var uri string
	if err := json.Unmarshal(data, &uri); err == nil {
		p.URI = uri
		return nil
	}
	var profile BaseProfile
	if err := json.Unmarshal(data, &profile); err != nil {
		return err
	}
	p.Profile = &profile
	return nil
}

// Descriptor describes what a JSON-LD part contributes to a merged document.
// Both [Credential] and [Profile] implementations return a Descriptor.
type Descriptor struct {
	// Contexts are the JSON-LD context URLs this part requires. The issuer
	// unions them across all parts, deduplicating while preserving order.
	Contexts []string

	// Types are the JSON-LD type strings this part adds
	// (e.g. "AchievementCredential", "Profile").
	// For credentials, do not include "VerifiableCredential" — the issuer
	// prepends it automatically.
	Types []string

	// ContextDocs maps context URL → raw JSON-LD document for any contexts
	// not bundled with the library. The issuer registers these per-call so
	// the canonicalization step can resolve them without network access.
	// Nil means all contexts in Contexts are already bundled.
	ContextDocs map[string][]byte

	// Validate is called before signing or marshaling. Return a
	// *ValidationError for field violations. Nil means this part requires
	// no validation.
	Validate func() error
}

// Document is implemented by any type that contributes fields to a merged
// JSON-LD document. Credential documents are passed to [Issuer.Issue]; profile
// documents are passed to [NewIssuer]. The issuer calls Descriptor() once per
// document, in the order the documents are provided.
type Document interface {
	Descriptor() Descriptor
}

// Descriptor implements [Document]. It contributes the profile's own Type
// field and validates that ID is present.
func (p *BaseProfile) Descriptor() Descriptor {
	return Descriptor{
		Types: p.Type,
		Validate: func() error {
			if p.ID == "" {
				return &ValidationError{Field: "id", Reason: "required for issuer profile"}
			}
			return nil
		},
	}
}
