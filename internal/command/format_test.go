package command

import "testing"

func TestFormatTokensMatchesParseNormalization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		tokens []string
		want   string
	}{
		{[]string{"df", "-h"}, "df -h"},
		{[]string{"grep", "connection refused", "/var/log/syslog"}, "grep 'connection refused' /var/log/syslog"},
		{[]string{"echo", "a'b"}, `echo 'a'"'"'b'`},
		{[]string{"echo", "*"}, `echo '*'`},
	}
	for _, tc := range cases {
		formatted := FormatTokens(tc.tokens)
		if formatted != tc.want {
			t.Errorf("FormatTokens(%q) = %q, want %q", tc.tokens, formatted, tc.want)
		}
		parsed, err := Parse(formatted)
		if err != nil {
			t.Fatalf("parse formatted command %q: %v", formatted, err)
		}
		if parsed.Normalized != formatted {
			t.Errorf("normalized %q differs from formatted %q", parsed.Normalized, formatted)
		}
	}
}
