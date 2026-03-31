package obs_test

import (
	"encoding/json"
	"testing"
	"time"

	obs "github.com/srikrsna/obs"
	"go.akshayshah.org/attest"
)

func TestAchievementCredentialMarshal(t *testing.T) {
	c := obs.AchievementCredential{
		ID:        "https://example.edu/credentials/3732",
		ValidFrom: obs.NewDateTime(time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			Type: []string{"AchievementSubject"},
			ID:   "did:example:ebfeb1f712ebc6f1c276e12ec21",
			Achievement: obs.Achievement{
				ID:   "https://example.edu/achievements/21st-century-skills/teamwork",
				Type: []string{"Achievement"},
				Name: "Teamwork",
				Criteria: &obs.Criteria{
					Narrative: "Team members must complete...",
				},
			},
		},
	}
	data, err := json.Marshal(c)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	attest.Equal(t, got["id"], "https://example.edu/credentials/3732", attest.Continue())
	attest.Equal(t, got["validFrom"], "2010-01-01T00:00:00Z", attest.Continue())
}

func TestAchievementCredentialRoundTrip(t *testing.T) {
	original := obs.AchievementCredential{
		ID:        "https://example.edu/credentials/1",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.AchievementSubject{
			Type: []string{"AchievementSubject"},
			Achievement: obs.Achievement{
				Type:     []string{"Achievement"},
				Name:     "Test",
				Criteria: &obs.Criteria{Narrative: "Pass"},
			},
		},
	}
	data, err := json.Marshal(original)
	attest.Ok(t, err)

	var got obs.AchievementCredential
	attest.Ok(t, json.Unmarshal(data, &got))

	attest.Equal(t, got.ID, original.ID, attest.Continue())
	attest.Equal(t, got.ValidFrom, original.ValidFrom, attest.Continue())
}

func TestEndorsementCredentialMarshal(t *testing.T) {
	c := obs.EndorsementCredential{
		ID:        "https://example.edu/endorsements/1",
		Name:      "Endorsement of Teamwork",
		ValidFrom: obs.NewDateTime(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)),
		CredentialSubject: obs.EndorsementSubject{
			ID:                 "https://example.edu/credentials/3732",
			Type:               []string{"EndorsementSubject"},
			EndorsementComment: "This is a great achievement.",
		},
	}
	data, err := json.Marshal(c)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	attest.Equal(t, got["name"], "Endorsement of Teamwork", attest.Continue())
	attest.Equal(t, got["id"], "https://example.edu/endorsements/1", attest.Continue())
}

func TestOneEdTechRevocationListMarshal(t *testing.T) {
	revoked := true
	l := obs.OneEdTechRevocationList{
		ID:     "https://example.edu/revocations/24",
		Type:   []string{"1EdTechRevocationList"},
		Issuer: "https://example.edu/issuers/14",
		RevokedCredential: []obs.RevokedCredential{
			{
				ID:               "https://example.edu/credentials/3732",
				Revoked:          &revoked,
				RevocationReason: "Credential issued in error",
			},
		},
	}
	data, err := json.Marshal(l)
	attest.Ok(t, err)

	var got map[string]any
	attest.Ok(t, json.Unmarshal(data, &got))

	attest.Equal(t, got["id"], "https://example.edu/revocations/24", attest.Continue())
	attest.Equal[any](t, got["type"], []any{"1EdTechRevocationList"}, attest.Continue())
	attest.Equal(t, got["issuer"], "https://example.edu/issuers/14", attest.Continue())

	revokedList, ok := got["revokedCredential"].([]any)
	attest.True(t, ok, attest.Continue())
	attest.Equal(t, len(revokedList), 1, attest.Continue())

	entry, ok := revokedList[0].(map[string]any)
	attest.True(t, ok, attest.Continue())
	attest.Equal(t, entry["id"], "https://example.edu/credentials/3732", attest.Continue())
	attest.Equal(t, entry["revoked"], true, attest.Continue())
	attest.Equal(t, entry["revocationReason"], "Credential issued in error", attest.Continue())
}
