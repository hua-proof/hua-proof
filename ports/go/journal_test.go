package huaproof

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type journalCase struct {
	Name       string          `json:"name"`
	Export     json.RawMessage `json:"export"`
	Checkpoint *string         `json:"checkpoint"`
	PublicKey  *string         `json:"publicKey"`
	Expected   struct {
		Status        string `json:"status"`
		Reason        string `json:"reason"`
		Seq           int64  `json:"seq"`
		Entries       int64  `json:"entries"`
		Head          int64  `json:"head"`
		SealedThrough int64  `json:"sealedThrough"`
		Signer        string `json:"signer"`
	} `json:"expected"`
}

type journalVectors struct {
	Cases      []journalCase `json:"cases"`
	Invalid    []journalCase `json:"invalid"`
	Checkpoint struct {
		Token  string `json:"token"`
		Fields struct {
			ID, Hash, Signer, Kid string
			Seq, At               int64
		} `json:"fields"`
	} `json:"checkpoint"`
}

func loadJournalVectors(t *testing.T) *journalVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "library", "vectors", "journal-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	v := &journalVectors{}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestJournalVectorsGetTheReferenceVerdict(t *testing.T) {
	v := loadJournalVectors(t)
	if len(v.Cases) < 31 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	seen := map[string]bool{}
	for _, c := range v.Cases {
		checkpoint, key := "", []byte(nil)
		if c.Checkpoint != nil {
			checkpoint = *c.Checkpoint
		}
		if c.PublicKey != nil {
			raw, err := base64.RawURLEncoding.DecodeString(*c.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			key = raw
		}
		got, err := VerifyJournalExport(c.Export, checkpoint, key)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		want := JournalState{Status: c.Expected.Status, Reason: c.Expected.Reason, Seq: c.Expected.Seq, Entries: c.Expected.Entries,
			Head: c.Expected.Head, SealedThrough: c.Expected.SealedThrough, Signer: c.Expected.Signer}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, want)
		}
		seen[got.Status+" "+got.Reason] = true
	}
	for _, state := range []string{"intact matches_checkpoint", "not_evaluated no_checkpoint", "not_evaluated checkpoint_signature_invalid",
		"not_evaluated checkpoint_before_retained_history", "broken line_altered", "broken sequence_gap", "broken chain_link_mismatch",
		"broken time_reversed", "broken line_malformed", "broken head_mismatch", "broken genesis_mismatch", "broken checkpoint_mismatch",
		"broken truncated_after_checkpoint", "broken checkpoint_for_another_journal"} {
		if !seen[state] {
			t.Errorf("state never seen: %s", state)
		}
	}
}

func TestInvalidJournalExportsAreRefused(t *testing.T) {
	v := loadJournalVectors(t)
	if len(v.Invalid) < 5 {
		t.Fatalf("only %d invalid exports", len(v.Invalid))
	}
	for _, c := range v.Invalid {
		if _, err := VerifyJournalExport(c.Export, "", nil); err != ErrInvalidJournalExport {
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	if _, err := VerifyJournalExport([]byte("{"), "", nil); err != ErrInvalidJournalExport {
		t.Errorf("truncated JSON: %v", err)
	}
}

func TestCheckpointIsReadStrictly(t *testing.T) {
	v := loadJournalVectors(t)
	token, f := v.Checkpoint.Token, v.Checkpoint.Fields
	seen, err := ReadCheckpoint(token)
	if err != nil {
		t.Fatal(err)
	}
	if seen.ID != f.ID || seen.Hash != f.Hash || seen.Signer != f.Signer || seen.Kid != f.Kid || seen.Seq != f.Seq || seen.At != f.At {
		t.Errorf("got %+v, want %+v", seen, f)
	}
	for _, bad := range []string{"", "a.b", token + "A", token[1:], token + ".x",
		token[:len(token)-90] + base64.RawURLEncoding.EncodeToString([]byte("[1]")) + token[len(token)-87:]} {
		if _, err := ReadCheckpoint(bad); err != ErrInvalidCheckpoint {
			t.Errorf("accepted %q", bad)
		}
	}
}
