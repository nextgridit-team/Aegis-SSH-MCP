package rules

import (
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestBundledDockerReadonlyRefusesOutputOptions(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "compose config output long", command: "docker compose config --output /tmp/out.yaml", allowed: false},
		{name: "compose config file output long", command: "docker compose config -f /srv/app/compose.yml --output /tmp/out.yaml", allowed: false},
		{name: "compose config output short", command: "docker compose config -o /home/op/.bashrc", allowed: false},
		{name: "compose config output eq", command: "docker compose config --output=/tmp/out.yaml", allowed: false},
		{name: "compose config output attached short", command: "docker compose config -o/tmp/out.yaml", allowed: false},
		{name: "compose config output combined short", command: "docker compose config -qo /tmp/out.yaml", allowed: false},
		{name: "compose ps output long", command: "docker compose ps --output /tmp/out.yaml", allowed: false},
		{name: "compose logs output long", command: "docker compose logs --output /tmp/out.yaml", allowed: false},
		{name: "compose config", command: "docker compose config", allowed: true},
		{name: "compose config services", command: "docker compose config --services", allowed: true},
		{name: "compose config no interpolate", command: "docker compose config --no-interpolate", allowed: true},
		{name: "compose ps", command: "docker compose ps", allowed: true},
		{name: "compose logs tail", command: "docker compose logs --tail 50 web", allowed: true},
		{name: "docker ps", command: "docker ps", allowed: true},
		{name: "docker logs tail", command: "docker logs --tail 100 web", allowed: true},
		{name: "journalctl output format", command: "journalctl -o json -n 5", allowed: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate("docker-readonly", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("profile docker-readonly command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}
