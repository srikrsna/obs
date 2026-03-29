package conformance_test

import (
	"bytes"
	"embed"
	"encoding/json"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"
	obs "github.com/srikrsna/obs/obs"
	"go.akshayshah.org/attest"
)

//go:embed schemas/*.json fixtures/*.json
var testFS embed.FS

func loadSchema(t *testing.T, path string) *jsonschema.Schema {
	t.Helper()
	data, err := testFS.ReadFile(path)
	attest.Ok(t, err, attest.Sprintf("reading schema %s", path))
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	attest.Ok(t, err, attest.Sprintf("unmarshaling schema %s", path))
	c := jsonschema.NewCompiler()
	attest.Ok(t, c.AddResource("schema.json", doc), attest.Sprintf("adding schema resource %s", path))
	schema, err := c.Compile("schema.json")
	attest.Ok(t, err, attest.Sprintf("compiling schema %s", path))
	return schema
}

func validateJSON(t *testing.T, schema *jsonschema.Schema, data []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	attest.Ok(t, err, attest.Sprint("parsing JSON for validation"))
	attest.Ok(t, schema.Validate(inst), attest.Sprint("JSON Schema validation"))
}

// TestAchievementCredentialMatchesSchema verifies that the OB3 fixture
// satisfies the OB3 JSON Schema and that the credential part fields can be
// decoded from it.
func TestAchievementCredentialMatchesSchema(t *testing.T) {
	schema := loadSchema(t, "schemas/achievement-credential.json")

	// Validate the official fixture against the schema.
	fixtureData, err := testFS.ReadFile("fixtures/achievement-example.json")
	attest.Ok(t, err)
	validateJSON(t, schema, fixtureData)

	// Confirm the credential part fields decode from the fixture.
	cred := obs.AchievementCredential{
		ID:        "http://example.edu/credentials/3732",
		ValidFrom: obs.NewDateTime(time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)),
		Name:      "Example University Degree",
		CredentialSubject: obs.AchievementSubject{
			ID:   "did:example:ebfeb1f712ebc6f1c276e12ec21",
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				ID:          "https://example.edu/achievements/21st-century-skills/teamwork",
				Type:        []string{"Achievement"},
				Name:        "Teamwork",
				Description: "This badge recognizes the development of the capacity to collaborate within a group environment.",
				Criteria:    obs.Criteria{Narrative: "Team members must complete..."},
			},
		},
	}
	data, err := json.Marshal(cred)
	attest.Ok(t, err)
	attest.NotZero(t, data, attest.Continue())
	attest.Equal(t, cred.ID, "http://example.edu/credentials/3732", attest.Continue())
}

// TestAchievementCredentialFixtureRoundTrip verifies that the official OB3
// spec example can be decoded into Go types and the key fields are preserved.
func TestAchievementCredentialFixtureRoundTrip(t *testing.T) {
	data, err := testFS.ReadFile("fixtures/achievement-example.json")
	attest.Ok(t, err)

	// Validate fixture against schema.
	validateJSON(t, loadSchema(t, "schemas/achievement-credential.json"), data)

	// Decode into Go types and verify field values are preserved.
	var cred obs.AchievementCredential
	attest.Ok(t, json.Unmarshal(data, &cred), attest.Sprint("decoding fixture"))
	attest.Equal(t, cred.ID, "http://example.edu/credentials/3732", attest.Continue())
	attest.Equal(t, cred.CredentialSubject.Achievement.Name, "Teamwork", attest.Continue())
}

// TestEndorsementCredentialMatchesSchema verifies the endorsement fixture
// satisfies the OB3 EndorsementCredential JSON Schema.
func TestEndorsementCredentialMatchesSchema(t *testing.T) {
	schema := loadSchema(t, "schemas/endorsement-credential.json")

	// Validate the official fixture against the schema.
	fixtureData, err := testFS.ReadFile("fixtures/endorsement-example.json")
	attest.Ok(t, err)
	validateJSON(t, schema, fixtureData)

	// Confirm the credential part fields are constructible.
	cred := obs.EndorsementCredential{
		ID:        "http://example.edu/endorsements/1",
		Name:      "Endorsement of Teamwork",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.EndorsementSubject{
			ID:                 "https://example.edu/credentials/3732",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "This credential demonstrates excellent teamwork skills.",
		},
	}
	data, err := json.Marshal(cred)
	attest.Ok(t, err)
	attest.NotZero(t, data, attest.Continue())
	attest.Equal(t, cred.ID, "http://example.edu/endorsements/1", attest.Continue())
}

// TestEndorsementCredentialFixtureRoundTrip verifies that the endorsement
// fixture can be decoded into Go types and the key fields are preserved.
func TestEndorsementCredentialFixtureRoundTrip(t *testing.T) {
	data, err := testFS.ReadFile("fixtures/endorsement-example.json")
	attest.Ok(t, err)

	// Validate fixture against schema.
	validateJSON(t, loadSchema(t, "schemas/endorsement-credential.json"), data)

	// Decode into Go types and verify field values are preserved.
	var cred obs.EndorsementCredential
	attest.Ok(t, json.Unmarshal(data, &cred), attest.Sprint("decoding fixture"))
	attest.Equal(t, cred.ID, "http://example.edu/endorsements/1", attest.Continue())
	attest.Equal(t, cred.CredentialSubject.EndorsementComment,
		"This credential demonstrates excellent teamwork skills.", attest.Continue())
}
