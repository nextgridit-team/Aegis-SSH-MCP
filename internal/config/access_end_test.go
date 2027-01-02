package config

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// accessEndConfig builds a minimal fixed-host config body around extra JSON
// fields placed before the closing brace.
func accessEndConfig(fields string) string {
	return `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "` + testFingerprint + `",
  ` + fields + `
}`
}

func TestLoadHostConfigParsesAccessEnds(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", accessEndConfig(`
  "ends_at": "2027-03-01T12:00:00+02:00",
  "api_keys": [
    "plain-token",
    {"key": "ending-token", "ends_at": "2027-03-01T10:00:00Z"},
    {"key": "object-token"}
  ]`))

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}

	hostEnd, ok := cfg.HostEnd()
	if !ok {
		t.Fatal("host entry end was not parsed")
	}
	if want := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC); !hostEnd.Equal(want) {
		t.Fatalf("host entry end = %s, want the same instant as %s", hostEnd, want)
	}

	if len(cfg.APIKeys) != 3 {
		t.Fatalf("expected 3 keys, got %d: %v", len(cfg.APIKeys), cfg.APIKeys)
	}
	if cfg.APIKeys[0].Key != "plain-token" || !cfg.APIKeys[0].End.IsZero() {
		t.Fatalf("plain string key = %+v, want no end", cfg.APIKeys[0])
	}
	wantKeyEnd := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	if cfg.APIKeys[1].Key != "ending-token" || !cfg.APIKeys[1].End.Equal(wantKeyEnd) {
		t.Fatalf("ending key = %+v, want end %s", cfg.APIKeys[1], wantKeyEnd)
	}
	if cfg.APIKeys[2].Key != "object-token" || !cfg.APIKeys[2].End.IsZero() {
		t.Fatalf("object key without ends_at = %+v, want no end", cfg.APIKeys[2])
	}
}

func TestExistingSettingsFileKeepsWorkingWithoutEnds(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", accessEndConfig(`"api_keys": ["plain-token"]`))

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}
	if _, ok := cfg.HostEnd(); ok {
		t.Fatal("a config without ends_at must have no host entry end")
	}
	if len(cfg.APIKeys) != 1 || cfg.APIKeys[0].Key != "plain-token" || !cfg.APIKeys[0].End.IsZero() {
		t.Fatalf("plain api_keys list = %+v, want one key without an end", cfg.APIKeys)
	}
}

func TestLoadHostConfigRefusesUnreadableEnds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		fields string
		want   string
	}{
		{
			name:   "host end has no time zone",
			fields: `"ends_at": "2027-03-01T12:00:00"`,
			want:   "has no time zone",
		},
		{
			name:   "host end is not a date",
			fields: `"ends_at": "tomorrow"`,
			want:   "ends_at",
		},
		{
			name:   "host end is empty",
			fields: `"ends_at": ""`,
			want:   "ends_at",
		},
		{
			name:   "host end is null",
			fields: `"ends_at": null`,
			want:   "ends_at",
		},
		{
			name:   "host end is a number",
			fields: `"ends_at": 1800000000`,
			want:   "ends_at",
		},
		{
			name:   "key end has no time zone",
			fields: `"api_keys": [{"key": "ending-token", "ends_at": "2027-03-01T12:00:00"}]`,
			want:   "has no time zone",
		},
		{
			name:   "key end is not a date",
			fields: `"api_keys": [{"key": "ending-token", "ends_at": "never"}]`,
			want:   "ends_at",
		},
		{
			name:   "key end is null",
			fields: `"api_keys": [{"key": "ending-token", "ends_at": null}]`,
			want:   "ends_at",
		},
		{
			name:   "key entry has a misspelled end",
			fields: `"api_keys": [{"key": "ending-token", "end": "2027-03-01T12:00:00Z"}]`,
			want:   "api_keys",
		},
		{
			name:   "key entry object has no key",
			fields: `"api_keys": [{"ends_at": "2027-03-01T12:00:00Z"}]`,
			want:   `missing "key"`,
		},
		{
			name:   "key entry is null",
			fields: `"api_keys": [null]`,
			want:   "api_keys",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := writeConfig(t, dir, "host.json", accessEndConfig(tc.fields))
			_, err := LoadHostConfig(path)
			if err == nil {
				t.Fatal("expected the unreadable end to be refused at load")
			}
			var loadErr *LoadError
			if !errors.As(err, &loadErr) {
				t.Fatalf("error is %T, want *LoadError so the whole config scan fails: %v", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.want)
			}
		})
	}
}

func TestScanConfigDirFailsOnUnreadableEnd(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeConfig(t, dir, "good.json", accessEndConfig(`"alias": "good-host"`))
	writeConfig(t, dir, "bad.json", accessEndConfig(`
  "alias": "bad-host",
  "ends_at": "2027-03-01T12:00:00"`))

	if _, err := ScanConfigDir(dir); err == nil {
		t.Fatal("an unreadable end in one config must fail the whole config scan")
	} else if !strings.Contains(err.Error(), "refusing to change the loaded config set") {
		t.Fatalf("unexpected scan error: %v", err)
	}
}

func TestValidateDeduplicatesAPIKeysWithEnds(t *testing.T) {
	t.Parallel()

	end := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	cfg := &HostConfig{
		Alias:              "test-host",
		HostIP:             "192.168.1.10",
		SSHUser:            "root",
		AuthMethod:         AuthMethodKey,
		KeyPath:            "/keys/test.pem",
		RuleProfile:        "readonly-safe",
		HostKeyFingerprint: testFingerprint,
		APIKeys: []APIKey{
			{Key: " ending-token ", End: end},
			{Key: "ending-token", End: end},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate host config: %v", err)
	}
	if len(cfg.APIKeys) != 1 || cfg.APIKeys[0].Key != "ending-token" || !cfg.APIKeys[0].End.Equal(end) {
		t.Fatalf("deduplicated keys = %+v, want one trimmed key with its end", cfg.APIKeys)
	}

	conflicting := *cfg
	conflicting.APIKeys = []APIKey{
		{Key: "ending-token", End: end},
		{Key: "ending-token"},
	}
	err := conflicting.Validate()
	var loadErr *LoadError
	if !errors.As(err, &loadErr) {
		t.Fatalf("expected a conflicting duplicate key end to be a load error, got %v", err)
	}
	if !strings.Contains(err.Error(), "api_keys") {
		t.Fatalf("error text does not name api_keys: %v", err)
	}
	if strings.Contains(err.Error(), "ending-token") {
		t.Fatalf("error text leaked the token: %v", err)
	}
}

func TestHostConfigJSONKeepsExistingShapeWithoutEnds(t *testing.T) {
	t.Parallel()

	plain := HostConfig{
		Alias:              "test-host",
		HostIP:             "192.168.1.10",
		SSHUser:            "root",
		AuthMethod:         AuthMethodKey,
		KeyPath:            "/keys/test.pem",
		RuleProfile:        "readonly-safe",
		HostKeyFingerprint: testFingerprint,
		APIKeys:            []APIKey{{Key: "plain-token"}},
	}
	data, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal plain config: %v", err)
	}
	if strings.Contains(string(data), "ends_at") {
		t.Fatalf("a config without ends wrote an ends_at field: %s", data)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("decode marshalled config: %v", err)
	}
	keys, ok := decoded["api_keys"].([]any)
	if !ok || len(keys) != 1 || keys[0] != "plain-token" {
		t.Fatalf("a key without an end was not written as a plain string: %s", data)
	}

	end := time.Date(2027, 3, 1, 10, 0, 0, 0, time.UTC)
	hostEnd := AccessEnd{at: end}
	withEnds := plain
	withEnds.EndsAt = hostEnd
	withEnds.APIKeys = []APIKey{{Key: "ending-token", End: end}}
	data, err = json.Marshal(withEnds)
	if err != nil {
		t.Fatalf("marshal config with ends: %v", err)
	}
	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", string(data))
	reloaded, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("reload marshalled config: %v", err)
	}
	gotHostEnd, ok := reloaded.HostEnd()
	if !ok || !gotHostEnd.Equal(end) {
		t.Fatalf("reloaded host end = %s (set=%v), want %s", gotHostEnd, ok, end)
	}
	if len(reloaded.APIKeys) != 1 || !reloaded.APIKeys[0].End.Equal(end) {
		t.Fatalf("reloaded keys = %+v, want the end %s", reloaded.APIKeys, end)
	}
}
