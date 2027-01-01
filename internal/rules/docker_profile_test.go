// Package rules loads bundled command profiles and validates parsed commands against them.
package rules

import (
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type profileCase struct {
	name    string
	profile string
	command string
	allowed bool
}

func runProfileCases(t *testing.T, cases []profileCase) {
	t.Helper()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate(tc.profile, parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("profile %s command %q: got passed=%v reason=%q want %v", tc.profile, tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledDockerOpsAllowsScopedCommands(t *testing.T) {
	t.Parallel()

	runProfileCases(t, []profileCase{
		{name: "ps", profile: "docker-ops", command: "docker ps", allowed: true},
		{name: "ps format", profile: "docker-ops", command: `docker ps --format "{{.Names}}"`, allowed: true},
		{name: "inspect", profile: "docker-ops", command: "docker inspect web", allowed: true},
		{name: "logs tail", profile: "docker-ops", command: "docker logs --tail 100 web", allowed: true},
		{name: "stats no stream", profile: "docker-ops", command: "docker stats --no-stream", allowed: true},
		{name: "top", profile: "docker-ops", command: "docker top web", allowed: true},
		{name: "port", profile: "docker-ops", command: "docker port web", allowed: true},
		{name: "diff", profile: "docker-ops", command: "docker diff web", allowed: true},
		{name: "history", profile: "docker-ops", command: "docker history alpine:3.20", allowed: true},
		{name: "images", profile: "docker-ops", command: "docker images", allowed: true},
		{name: "image ls", profile: "docker-ops", command: "docker image ls", allowed: true},
		{name: "container ls", profile: "docker-ops", command: "docker container ls", allowed: true},
		{name: "container inspect", profile: "docker-ops", command: "docker container inspect web", allowed: true},
		{name: "network ls", profile: "docker-ops", command: "docker network ls", allowed: true},
		{name: "network inspect", profile: "docker-ops", command: "docker network inspect bridge", allowed: true},
		{name: "network inspect verbose short", profile: "docker-ops", command: "docker network inspect -v bridge", allowed: true},
		{name: "volume ls", profile: "docker-ops", command: "docker volume ls", allowed: true},
		{name: "volume inspect", profile: "docker-ops", command: "docker volume inspect data", allowed: true},
		{name: "system df", profile: "docker-ops", command: "docker system df", allowed: true},
		{name: "system df verbose short", profile: "docker-ops", command: "docker system df -v", allowed: true},
		{name: "system info", profile: "docker-ops", command: "docker system info", allowed: true},
		{name: "start", profile: "docker-ops", command: "docker start web", allowed: true},
		{name: "stop", profile: "docker-ops", command: "docker stop web", allowed: true},
		{name: "restart", profile: "docker-ops", command: "docker restart web", allowed: true},
		{name: "kill", profile: "docker-ops", command: "docker kill web", allowed: true},
		{name: "pause", profile: "docker-ops", command: "docker pause web", allowed: true},
		{name: "unpause", profile: "docker-ops", command: "docker unpause web", allowed: true},
		{name: "rm", profile: "docker-ops", command: "docker rm web", allowed: true},
		{name: "rm volumes short", profile: "docker-ops", command: "docker rm -v web", allowed: true},
		{name: "rmi", profile: "docker-ops", command: "docker rmi alpine:3.20", allowed: true},
		{name: "pull", profile: "docker-ops", command: "docker pull alpine:3.20", allowed: true},
		{name: "tag", profile: "docker-ops", command: "docker tag alpine:3.20 alpine:latest", allowed: true},
		{name: "compose ps", profile: "docker-ops", command: "docker compose ps", allowed: true},
		{name: "compose file ps", profile: "docker-ops", command: "docker compose -f /srv/app/compose.yml ps", allowed: true},
		{name: "compose file eq logs", profile: "docker-ops", command: "docker compose --file=/srv/app/compose.yml logs --tail 50 web", allowed: true},
		{name: "compose project config", profile: "docker-ops", command: "docker compose --project-name app config", allowed: true},
		{name: "compose logs", profile: "docker-ops", command: "docker compose logs web", allowed: true},
		{name: "compose config", profile: "docker-ops", command: "docker compose config", allowed: true},
		{name: "compose config services", profile: "docker-ops", command: "docker compose config --services", allowed: true},
		{name: "compose config no interpolate", profile: "docker-ops", command: "docker compose config --no-interpolate", allowed: true},
		{name: "compose version", profile: "docker-ops", command: "docker compose version", allowed: true},
		{name: "compose ls", profile: "docker-ops", command: "docker compose ls", allowed: true},
		{name: "v1 compose file ps", profile: "docker-ops", command: "docker-compose -f /srv/app/docker-compose.yml ps", allowed: true},
		{name: "v1 compose config", profile: "docker-ops", command: "docker-compose config", allowed: true},
		{name: "v1 compose version", profile: "docker-ops", command: "docker-compose version", allowed: true},
		{name: "systemctl restart docker", profile: "docker-ops", command: "systemctl restart docker", allowed: true},
		{name: "systemctl status docker service", profile: "docker-ops", command: "systemctl status docker.service", allowed: true},
	})
}

func TestBundledDockerOpsRefusesEscapeCommands(t *testing.T) {
	t.Parallel()

	runProfileCases(t, []profileCase{
		{name: "run host bind short", profile: "docker-ops", command: "docker run --rm -v=/:/host alpine cat /host/etc/shadow", allowed: false},
		{name: "run host bind mount", profile: "docker-ops", command: "docker run --rm --mount type=bind,src=/,dst=/host alpine sh", allowed: false},
		{name: "run privileged", profile: "docker-ops", command: "docker run --privileged alpine sh", allowed: false},
		{name: "run privileged eq", profile: "docker-ops", command: "docker run --privileged=true alpine sh", allowed: false},
		{name: "create privileged", profile: "docker-ops", command: "docker create --privileged alpine sh", allowed: false},
		{name: "exec shell", profile: "docker-ops", command: "docker exec -it web sh", allowed: false},
		{name: "cp out", profile: "docker-ops", command: "docker cp web:/etc/shadow /tmp/x", allowed: false},
		{name: "build", profile: "docker-ops", command: "docker build -t demo .", allowed: false},
		{name: "plugin install", profile: "docker-ops", command: "docker plugin install demo/plugin", allowed: false},
		{name: "container run", profile: "docker-ops", command: "docker container run --privileged alpine sh", allowed: false},
		{name: "container create", profile: "docker-ops", command: "docker container create alpine sh", allowed: false},
		{name: "container exec", profile: "docker-ops", command: "docker container exec web sh", allowed: false},
		{name: "container cp", profile: "docker-ops", command: "docker container cp web:/etc/shadow /tmp/x", allowed: false},
		{name: "image build", profile: "docker-ops", command: "docker image build -t demo .", allowed: false},
		{name: "buildx build", profile: "docker-ops", command: "docker buildx build -t demo .", allowed: false},
		{name: "compose up", profile: "docker-ops", command: "docker compose up -d", allowed: false},
		{name: "compose file up", profile: "docker-ops", command: "docker compose -f /srv/app/compose.yml up -d", allowed: false},
		{name: "compose run", profile: "docker-ops", command: "docker compose run --rm web sh", allowed: false},
		{name: "compose exec", profile: "docker-ops", command: "docker compose exec web sh", allowed: false},
		{name: "compose create", profile: "docker-ops", command: "docker compose create", allowed: false},
		{name: "compose build", profile: "docker-ops", command: "docker compose build", allowed: false},
		{name: "compose down", profile: "docker-ops", command: "docker compose down", allowed: false},
		{name: "v1 compose up", profile: "docker-ops", command: "docker-compose up -d", allowed: false},
		{name: "v1 compose run", profile: "docker-ops", command: "docker-compose run web sh", allowed: false},
		{name: "v1 compose exec", profile: "docker-ops", command: "docker-compose exec web sh", allowed: false},
		{name: "stack deploy", profile: "docker-ops", command: "docker stack deploy -c compose.yml app", allowed: false},
		{name: "service create mount", profile: "docker-ops", command: "docker service create --mount type=bind,src=/,dst=/host alpine sh", allowed: false},
		{name: "volume create host option", profile: "docker-ops", command: "docker volume create --driver local --opt type=none --opt device=/ --opt o=bind host", allowed: false},
		{name: "network create", profile: "docker-ops", command: "docker network create demo", allowed: false},
		{name: "system prune", profile: "docker-ops", command: "docker system prune -af", allowed: false},
		{name: "events", profile: "docker-ops", command: "docker events", allowed: false},
		{name: "host global short", profile: "docker-ops", command: "docker -H tcp://203.0.113.10:2375 ps", allowed: false},
		{name: "host global eq", profile: "docker-ops", command: "docker --host=tcp://203.0.113.10:2375 ps", allowed: false},
		{name: "context global", profile: "docker-ops", command: "docker --context demo ps", allowed: false},
		{name: "context global short", profile: "docker-ops", command: "docker -c demo ps", allowed: false},
		{name: "context after command", profile: "docker-ops", command: "docker ps --context demo", allowed: false},
		{name: "host after command", profile: "docker-ops", command: "docker ps --host tcp://203.0.113.10:2375", allowed: false},
		{name: "host short after command", profile: "docker-ops", command: "docker ps -H tcp://203.0.113.10:2375", allowed: false},
		{name: "config global", profile: "docker-ops", command: "docker --config /tmp/demo ps", allowed: false},
		{name: "context short after command", profile: "docker-ops", command: "docker ps -c demo", allowed: false},
		{name: "mount after command", profile: "docker-ops", command: "docker logs --mount type=bind,src=/,dst=/host web", allowed: false},
		{name: "privileged after command", profile: "docker-ops", command: "docker ps --privileged", allowed: false},
		{name: "device after command", profile: "docker-ops", command: "docker image inspect --device /dev/sda", allowed: false},
		{name: "volume after command", profile: "docker-ops", command: "docker logs --volume /:/host web", allowed: false},
		{name: "compose context after command", profile: "docker-ops", command: "docker compose -f /srv/app/compose.yml ps --context demo", allowed: false},
		{name: "systemctl socket", profile: "docker-ops", command: "systemctl restart docker.socket", allowed: false},
		{name: "systemctl other unit", profile: "docker-ops", command: "systemctl stop docker-other", allowed: false},
		{name: "container prune", profile: "docker-ops", command: "docker container prune -f", allowed: false},
		{name: "image load", profile: "docker-ops", command: "docker image load -i demo.tar", allowed: false},
		{name: "compose path traversal up", profile: "docker-ops", command: "docker compose -f ../../etc/docker-compose.yml up -d", allowed: false},
		{name: "compose config output long", profile: "docker-ops", command: "docker compose config --output /tmp/out.yaml", allowed: false},
		{name: "compose file config output long", profile: "docker-ops", command: "docker compose -f /srv/app/compose.yml config --output /tmp/out.yaml", allowed: false},
		{name: "compose config output short", profile: "docker-ops", command: "docker compose config -o /home/op/.bashrc", allowed: false},
		{name: "compose config output eq", profile: "docker-ops", command: "docker compose config --output=/tmp/out.yaml", allowed: false},
		{name: "compose config output attached short", profile: "docker-ops", command: "docker compose config -o/tmp/out.yaml", allowed: false},
		{name: "compose config output combined short", profile: "docker-ops", command: "docker compose config -qo /tmp/out.yaml", allowed: false},
		{name: "v1 compose config output short", profile: "docker-ops", command: "docker-compose config -o /tmp/out.yaml", allowed: false},
		{name: "start checkpoint dir", profile: "docker-ops", command: "docker start --checkpoint-dir /var/tmp/ckpt web", allowed: false},
		{name: "start checkpoint dir eq", profile: "docker-ops", command: "docker start --checkpoint-dir=/var/tmp/ckpt web", allowed: false},
		{name: "logs volume short separator", profile: "docker-ops", command: "docker logs -v /:/host web", allowed: false},
		{name: "logs volume attached separator", profile: "docker-ops", command: "docker logs -v/etc:/host web", allowed: false},
		{name: "start checkpoint restore", profile: "docker-ops", command: "docker start --checkpoint ckpt web", allowed: false},
		{name: "start checkpoint restore eq", profile: "docker-ops", command: "docker start --checkpoint=ckpt web", allowed: false},
		{name: "container start checkpoint restore", profile: "docker-ops", command: "docker container start --checkpoint ckpt web", allowed: false},
	})
}
