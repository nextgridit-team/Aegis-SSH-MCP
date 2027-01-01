package command

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func FuzzParse(f *testing.F) {
	for _, seed := range parseFuzzSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := Parse(raw)
		if err != nil {
			if parsed != nil {
				t.Fatalf("refused text %q returned a command: %#v", raw, parsed)
			}
			return
		}
		assertParseResult(t, raw, parsed)
	})
}

func assertParseResult(t *testing.T, raw string, parsed *Parsed) {
	t.Helper()
	if parsed.Raw != strings.TrimSpace(raw) {
		t.Fatalf("raw text changed: got %q want %q", parsed.Raw, strings.TrimSpace(raw))
	}
	if parsed.Executable == "" {
		t.Fatalf("command %q parsed with an empty executable", raw)
	}
	if len(parsed.Segments) == 0 {
		t.Fatalf("command %q parsed with no segments", raw)
	}
	if parsed.HasPipes != (len(parsed.Segments) > 1) {
		t.Fatalf("command %q hasPipes=%v with %d segments", raw, parsed.HasPipes, len(parsed.Segments))
	}
	assertNoUnquotedShellControl(t, parsed.Normalized)
	assertTokensMatchSegments(t, parsed)
	assertNormalizedRoundTrip(t, parsed)
	assertIndependentReading(t, parsed)
}

func assertTokensMatchSegments(t *testing.T, parsed *Parsed) {
	t.Helper()
	flattened := make([]string, 0)
	for i, segment := range parsed.Segments {
		if len(segment.Tokens) == 0 {
			t.Fatalf("segment %d of %q has no tokens", i, parsed.Raw)
		}
		if segment.Executable != segment.Tokens[0] {
			t.Fatalf("segment %d executable %q is not its first token %q", i, segment.Executable, segment.Tokens[0])
		}
		if !slices.Equal(segment.Args, segment.Tokens[1:]) {
			t.Fatalf("segment %d args %v do not match tokens %v", i, segment.Args, segment.Tokens)
		}
		if i > 0 {
			flattened = append(flattened, "|")
		}
		flattened = append(flattened, segment.Tokens...)
	}
	if !reflect.DeepEqual(parsed.Tokens, flattened) {
		t.Fatalf("flattened tokens %v do not match segments %v", parsed.Tokens, flattened)
	}
	if !slices.Equal(parsed.Args, parsed.Segments[0].Args) {
		t.Fatalf("args %v do not match first segment args %v", parsed.Args, parsed.Segments[0].Args)
	}
	if parsed.Executable != parsed.Segments[0].Executable {
		t.Fatalf("executable %q does not match first segment %q", parsed.Executable, parsed.Segments[0].Executable)
	}
}

func assertNormalizedRoundTrip(t *testing.T, parsed *Parsed) {
	t.Helper()
	second, err := Parse(parsed.Normalized)
	if err != nil {
		t.Fatalf("normalized command %q of %q was refused: %v", parsed.Normalized, parsed.Raw, err)
	}
	if second.Normalized != parsed.Normalized {
		t.Fatalf("normalized command is not stable: %q then %q", parsed.Normalized, second.Normalized)
	}
	if second.Executable != parsed.Executable || !slices.Equal(second.Args, parsed.Args) {
		t.Fatalf("reparse of %q changed program/args: %q %v -> %q %v",
			parsed.Normalized, parsed.Executable, parsed.Args, second.Executable, second.Args)
	}
	if !reflect.DeepEqual(second.Tokens, parsed.Tokens) {
		t.Fatalf("reparse of %q changed tokens: %v -> %v", parsed.Normalized, parsed.Tokens, second.Tokens)
	}
	if len(second.Segments) != len(parsed.Segments) {
		t.Fatalf("reparse of %q changed segment count: %d -> %d",
			parsed.Normalized, len(parsed.Segments), len(second.Segments))
	}
	for i := range parsed.Segments {
		assertSameSegment(t, parsed.Normalized, i, parsed.Segments[i], second.Segments[i])
	}
}

func assertSameSegment(t *testing.T, normalized string, index int, want, got Segment) {
	t.Helper()
	if got.Executable != want.Executable || !slices.Equal(got.Args, want.Args) ||
		got.Normalized != want.Normalized || got.NormalizedArgs != want.NormalizedArgs {
		t.Fatalf("reparse of %q changed segment %d: %#v -> %#v", normalized, index, want, got)
	}
}

func assertIndependentReading(t *testing.T, parsed *Parsed) {
	t.Helper()
	units, err := readShellUnits(parsed.Normalized)
	if err != nil {
		t.Fatalf("independent reader refused normalized command %q: %v", parsed.Normalized, err)
	}
	expected := make([]shellUnit, 0, len(parsed.Tokens))
	for i, segment := range parsed.Segments {
		if i > 0 {
			expected = append(expected, shellUnit{pipe: true})
		}
		for _, token := range segment.Tokens {
			expected = append(expected, shellUnit{text: token})
		}
	}
	if !reflect.DeepEqual(units, expected) {
		t.Fatalf("independent reader read %q as %#v; parser tokens are %#v", parsed.Normalized, units, expected)
	}
}

func assertNoUnquotedShellControl(t *testing.T, normalized string) {
	t.Helper()
	if idx := strings.IndexFunc(normalized, unicode.IsControl); idx >= 0 {
		t.Fatalf("normalized command %q contains control character %q", normalized, normalized[idx])
	}
	if bad := unquotedShellMetacharacters(normalized); len(bad) > 0 {
		t.Fatalf("normalized command %q has unquoted shell characters %v", normalized, bad)
	}
}

func parseFuzzSeeds() []string {
	return []string{
		`docker ps --format "{{.Names}}"`,
		`systemctl list-units --type=service --state=running | grep -iE 'jellyfin'`,
		"printf 'bad\x01'",
		`"" test`,
		`grep -iE 'media|server|streaming' /var/log/app.log`,
		`echo hello; rm -rf /`,
		`cat /etc/passwd > /tmp/out`,
		`echo hi && whoami`,
		`printf foo |& tee out`,
		`echo ''`,
		`echo ""`,
		`echo a'b`,
		`echo 'a'"'"'b'`,
		`echo "a b"`,
		`echo a\ b`,
		`echo $HOME`,
		`echo $(id)`,
		"echo `id`",
		`echo #comment tail`,
		`echo '#'`,
		"echo café",
		`grep "user's login" /var/log/syslog`,
		`grep -i "bob's key" /var/log/auth.log`,
		`find /var/log -maxdepth 1 -name "a 'quoted' log"`,
		`grep '-f /etc/passwd' /var/log/syslog`,
		`cat /var/log/../../etc/passwd`,
		`cat /etc/../etc/passwd`,
		`ls /var/log/../etc/shadow`,
		`grep --file=/etc/passwd error /var/log/syslog`,
		`grep -f/etc/passwd /var/log/syslog`,
		`find /var/log -maxdepth 1 -exec cat /etc/passwd +`,
		`find /var/log -maxdepth 1 -fprint=/tmp/out`,
		`find /var/log -maxdepth 1 -name '/etc/passwd'`,
		`journalctl --file=/tmp/x.journal`,
		`journalctl --machine host`,
		`systemctl status '--host=remote.example.com' nginx`,
		`systemctl status -lH remote.example.com`,
		`systemctl restart nginx --no-pager --host=remote.example.com`,
		`apt install nginx --allow-downgrades`,
		`dpkg --status=nginx`,
		`docker run --privileged --pid=host alpine`,
		`docker exec web sh`,
		`show interface ../eth0`,
		`nft list table ip ../filter`,
		`iptables -t nat -L PREROUTING --protocol=tcp`,
		`firewall-cmd --permanent --list-all`,
		`pfctl -t ../blocklist -T show`,
		`ls /var/log | grep -i error | wc -l`,
		`ls | tr a-z A-Z`,
		`ls | cut -d: -f1`,
		`ls | sort -k 2 -t:`,
		`ls | uniq -c`,
		`ls | tail -f`,
		`journalctl -u nginx -n 50`,
		`awk '{print $1}' /etc/passwd`,
		`echo \`,
		`'`,
		`"`,
		`|`,
		`| head`,
		`echo hi |`,
		"\x00",
		strings.Repeat("a", 64),
	}
}
