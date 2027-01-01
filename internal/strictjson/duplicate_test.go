package strictjson

import (
	"strings"
	"testing"
)

func TestRejectDuplicateKeysAcceptsWellFormedDocuments(t *testing.T) {
	t.Parallel()

	documents := []struct {
		name string
		body string
	}{
		{
			name: "distinct top-level keys",
			body: `{"alias":"a","host_ip":"192.168.1.10"}`,
		},
		{
			name: "string value equals another key",
			body: `{"alias":"host_ip","host_ip":"192.168.1.10"}`,
		},
		{
			name: "same key in sibling objects",
			body: `{"first":{"key":"a"},"second":{"key":"b"}}`,
		},
		{
			name: "objects inside an array",
			body: `[{"key":"a"},{"key":"b"}]`,
		},
		{
			name: "nested arrays and objects",
			body: `{"list":[{"inner":{"value":1}},{"inner":{"value":2}}]}`,
		},
		{
			name: "empty object and array",
			body: `{"object":{},"array":[]}`,
		},
	}

	for _, tc := range documents {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := RejectDuplicateKeys([]byte(tc.body)); err != nil {
				t.Fatalf("expected %s to be accepted, got %v", tc.body, err)
			}
		})
	}
}

func TestRejectDuplicateKeysRejectsRepeatedKeys(t *testing.T) {
	t.Parallel()

	documents := []struct {
		name string
		body string
		key  string
	}{
		{
			name: "top-level key repeated",
			body: `{"redaction_patterns":["password=\\S+"],"redaction_patterns":[]}`,
			key:  "redaction_patterns",
		},
		{
			name: "key repeated with different case",
			body: `{"blacklist_regex":["^rm$"],"Blacklist_Regex":[]}`,
			key:  "Blacklist_Regex",
		},
		{
			name: "escaped key repeated",
			body: `{"alias":"one","\u0061lias":"two"}`,
			key:  "alias",
		},
		{
			name: "key repeated inside a nested object",
			body: `{"outer":{"inner":"one","inner":"two"}}`,
			key:  "inner",
		},
		{
			name: "key repeated inside an array object",
			body: `{"list":[{"key":"one","key":"two"}]}`,
			key:  "key",
		},
	}

	for _, tc := range documents {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := RejectDuplicateKeys([]byte(tc.body))
			if err == nil {
				t.Fatalf("expected %s to be refused", tc.body)
			}
			if !strings.Contains(err.Error(), "duplicate object key") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected error to name the repeated key, got %v", err)
			}
		})
	}
}

func TestRejectDuplicateKeysRejectsMalformedJSON(t *testing.T) {
	t.Parallel()

	documents := []string{
		`{"alias":`,
		`{"alias":"one"} trailing`,
		`{"alias" "one"}`,
		`{]`,
	}

	for _, body := range documents {
		body := body
		t.Run(body, func(t *testing.T) {
			t.Parallel()
			if err := RejectDuplicateKeys([]byte(body)); err == nil {
				t.Fatalf("expected invalid JSON %s to be refused", body)
			}
		})
	}
}
