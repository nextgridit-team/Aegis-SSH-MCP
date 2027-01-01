package config

import "testing"

func TestSendRequestIDDefaultsOff(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}
	if cfg.SendRequestID {
		t.Fatal("send_request_id must be off when the host config does not set it")
	}
}

func TestSendRequestIDAcceptsExplicitValue(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		json string
		want bool
	}{
		{name: "true", json: `"send_request_id": true`, want: true},
		{name: "false", json: `"send_request_id": false`, want: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  `+tc.json+`
}`)

			cfg, err := LoadHostConfig(path)
			if err != nil {
				t.Fatalf("load host config: %v", err)
			}
			if cfg.SendRequestID != tc.want {
				t.Fatalf("send_request_id = %v, want %v", cfg.SendRequestID, tc.want)
			}
		})
	}
}
