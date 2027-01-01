package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

type bundledProfileCase struct {
	allowed []string
	refused []string
}

var bundledProfileCases = map[string]bundledProfileCase{
	"debian-readonly.json": {
		allowed: []string{
			"apt list --installed",
			"apt list --upgradable",
			"apt show nginx",
			"apt-cache policy nginx",
			"dpkg -l",
			"dpkg -l nginx",
			"dpkg -s nginx",
			"systemctl status nginx",
			"systemctl list-units --type=service",
			"service nginx status",
			"journalctl -u nginx -n 50",
			"hostnamectl status",
			"hostnamectl status --static",
			"timedatectl status",
			"lsb_release -a",
			"ls -l /var/log",
			"cat /etc/os-release",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"apt install nginx",
			"apt list --installed extra",
			"cat /var/log/../../etc/passwd",
			"cat /var/log/syslog /etc/passwd",
			"cat /etc/os-release /etc/passwd",
			"cat /etc/passwd",
			"cat /var/log/..",
			"hostname newname",
			"hostname -F /etc/hostname",
			"service nginx status extra",
			"dpkg -s nginx extra",
			"dpkg --status=nginx",
			"journalctl -f",
			"systemctl restart nginx",
			"uname newname",
			"whoami extra",
		},
	},
	"debian-ops.json": {
		allowed: []string{
			"apt update",
			"apt install nginx",
			"apt-get install nginx",
			"apt-cache show nginx",
			"dpkg -l",
			"dpkg -s nginx",
			"systemctl restart nginx",
			"systemctl status nginx",
			"systemctl enable nginx",
			"service nginx restart",
			"journalctl -u nginx -n 100",
			"hostnamectl status",
			"timedatectl status",
			"lsb_release -a",
			"ls -l /var/log/jellyfin",
			"cat /etc/os-release",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"cat /var/log/syslog /etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /etc/os-release /etc/passwd",
			"hostname newname",
			"service nginx restart extra",
			"dpkg --status=nginx",
			"apt install nginx --allow-downgrades",
			"apt full-upgrade",
			"journalctl -f",
			"systemctl halt",
			"whoami extra",
		},
	},
	"logs-readonly.json": {
		allowed: []string{
			"journalctl -u nginx -n 50",
			"journalctl --no-pager -u nginx",
			"tail -n 50 /var/log/syslog",
			"tail /var/log/syslog",
			"head -n 20 /var/log/syslog",
			"grep error /var/log/syslog",
			"grep -i error /var/log/syslog",
			"grep -n -A 2 error /var/log/syslog",
			"zgrep error /var/log/syslog.gz",
			"zgrep -i error /var/log/syslog.gz",
			"grep \"connection refused\" /var/log/syslog",
			"grep -i \"failed password\" /var/log/auth.log",
			"zgrep \"connection refused\" /var/log/syslog.gz",
			"grep \"user's login\" /var/log/syslog",
			"grep \"session 'closed' for user\" /var/log/auth.log",
			"grep -i \"bob's key\" /var/log/auth.log",
			"zgrep \"won't match\" /var/log/syslog.gz",
			"grep \"it's\" /var/log/syslog",
			"ls /var/log",
			"ls -lh /var/log/nginx",
			"cat /var/log/syslog",
			"find /var/log -maxdepth 2 -type f",
			"find /var/log/nginx -maxdepth 1 -type d -name sites-enabled",
			"find /var/log -maxdepth 1 -name 'auth log'",
			"find /var/log -maxdepth 1 -iname 'auth log'",
			"find /var/log -maxdepth 1 -name \"a 'quoted' log\"",
			"find /var/log -maxdepth 1 -iname \"a 'quoted' log\"",
			"find /var/log -maxdepth 1 -name \"auth'log\"",
		},
		refused: []string{
			"cat /var/log/../../etc/passwd",
			"tail /var/log/../auth.log",
			"cat /var/log/syslog /etc/passwd",
			"cat /etc/passwd",
			"cat /var/log/..",
			"tail --lines=5 /var/log/syslog",
			"head -n=5 /var/log/syslog",
			"tail -n 50 /var/log/syslog extra",
			"ls -lh /etc",
			"find /var/log -maxdepth 1 -exec cat /etc/passwd",
			"find /var/log -maxdepth 1 -execdir cat '{}'",
			"find /var/log -maxdepth 1 -delete",
			"find /var/log -maxdepth=1",
			"find /var/log -maxdepth 5 /root -name shadow",
			"find /var/log -maxdepth 1 /etc -name passwd",
			"find /var/log -maxdepth 1 -ls /root",
			"find /var/log -maxdepth 1 -printf %p",
			"find /var/log -maxdepth 1 /root -name shadow",
			"find /var/log -maxdepth 1 /etc",
			"find /var/log -maxdepth 1 -name /etc/passwd",
			"find /var/log -maxdepth 1 -files0-from /etc/passwd",
			"find /var/log -maxdepth 1 -name 'auth log' /root",
			"find /var/log -maxdepth 1 -name '/etc/passwd'",
			"grep --file=/etc/passwd error /var/log/syslog",
			"grep -f /etc/passwd error /var/log/syslog",
			"grep error /etc/passwd /var/log/syslog",
			"grep error /root/.ssh/authorized_keys /var/log/syslog",
			"grep -h error /etc/shadow /var/log/syslog",
			"zgrep error /etc/passwd /var/log/syslog.gz",
			"grep -f/etc/passwd /var/log/syslog",
			"grep --color=never error /var/log/syslog",
			"grep 'error' /etc/passwd /var/log/syslog",
			"grep 'connection refused' /etc/passwd /var/log/syslog",
			"grep -h 'failed password' /etc/shadow /var/log/syslog",
			"grep \"user's login\" /etc/passwd /var/log/syslog",
			"grep \"session 'closed' for user\" /root/.ssh/authorized_keys /var/log/auth.log",
			"zgrep \"won't match\" /etc/passwd /var/log/syslog.gz",
			"grep '-f /etc/passwd' /var/log/syslog",
			"zgrep '-f /etc/passwd' /var/log/syslog.gz",
			"grep '-m5 /etc/passwd' /var/log/syslog",
			"grep '-A2 /etc/passwd' /var/log/syslog",
			"grep '-r /var/log' /var/log/syslog",
			"grep '-i x' /var/log/syslog",
			"grep '- /etc/passwd' /var/log/syslog",
			"grep '-f?' /var/log/syslog",
			"grep \"user's ../../login\" /var/log/syslog",
			"zgrep 'connection refused' /etc/passwd /var/log/syslog.gz",
			"find /var/log -maxdepth 1 -name \"a 'quoted' log\" /root",
			"find /var/log -maxdepth 1 -name \"a 'quoted' /etc/passwd\"",
			"journalctl -f",
		},
	},
	"readonly-safe.json": {
		allowed: []string{
			"ls -la /var/log",
			"cat /etc/os-release",
			"cat /etc/hosts",
			"cat /proc/cpuinfo",
			"df -h",
			"free -m",
			"uptime",
			"uname -a",
			"hostname",
			"hostname -f",
			"date",
			"date +%s",
			"date -u",
			"date -d 2020-01-01 +%Y",
			"id",
			"whoami",
			"ps aux",
			"netstat -tulpn",
			"ss -tulpn",
			"ss -t",
			"ss -s",
			"ss -f inet",
			"ss -A tcp",
			"ss -A tcp,!udp",
			"ip addr",
			"ip addr show",
			"ip route show",
			"ip route get 1.1.1.1",
			"ip link show",
			"ip neigh show",
			"lsmem",
			"lsblk -f",
			"lspci -nn",
			"dmidecode",
			"systemctl status nginx",
			"systemctl list-units",
			"journalctl -n 20",
			"top -b -n 1",
			"vmstat 1 5",
			"iostat -x",
			"dmesg -T",
			"env",
			"printenv",
		},
		refused: []string{
			"cat /etc/os-release /etc/passwd",
			"cat /etc/passwd",
			"cat /etc/../etc/passwd",
			"cat /proc/cpuinfo /etc/passwd",
			"hostname newname",
			"hostname -F /etc/hostname",
			"date -s 2020-01-01",
			"date 010100002025",
			"env cat /etc/passwd",
			"env --ignore-environment cat /etc/passwd",
			"printenv PATH",
			"ip link set eth0 down",
			"ip addr add 192.0.2.1/24 dev eth0",
			"ip route del default",
			"dmesg -c",
			"dmesg --clear",
			"whoami extra",
			"top -b -n 1 -d 1",
			"ss -K state established",
			"ss --kill state established",
			"ss -t -K",
			"ss -D /tmp/diag.bin",
			"ss --diag=/tmp/diag.bin",
			"ss -F /etc/passwd",
			"ss -tK",
			"ss -f badfamily",
			"ss -A badtable",
			"ss -t state established",
			"systemctl restart nginx",
			"snap list",
		},
	},
	"docker-readonly.json": {
		allowed: []string{
			"docker ps",
			"docker ps -a",
			"docker images",
			"docker logs --tail 50 web",
			"docker inspect web",
			"docker info",
			"docker version",
			"docker network ls",
			"docker volume ls",
			"docker compose ps",
			"docker compose logs web",
			"docker compose config",
			"systemctl status docker",
			"systemctl is-active docker",
			"journalctl -u docker -n 50",
			"df -h",
			"free -m",
			"uptime",
			"uname -a",
			"hostname",
			"hostname -f",
			"date",
			"date +%s",
			"ls /var/log",
			"cat /var/log/syslog",
			"top -b -n 1",
		},
		refused: []string{
			"docker run --rm alpine sh",
			"docker exec web sh",
			"docker rm web",
			"docker rmi alpine",
			"docker compose up",
			"docker compose --file=x ps",
			"cat /var/log/../../etc/passwd",
			"cat /var/log/syslog /etc/passwd",
			"cat /etc/passwd",
			"cat /var/log/..",
			"hostname newname",
			"date -s 2020-01-01",
			"ls",
			"systemctl status",
			"top -b -n 1 -d 1",
		},
	},
	"kubernetes-readonly.json": {
		allowed: []string{
			"kubectl get pods",
			"kubectl get pods -o wide",
			"kubectl describe pod web",
			"kubectl logs web",
			"kubectl top pods",
			"kubectl version --client",
			"kubectl cluster-info",
			"kubectl api-resources",
			"kubectl api-versions",
			"kubectl config current-context",
			"kubectl config get-contexts",
			"kubectl get pods --field-selector=status.phase=Running",
		},
		refused: []string{
			"kubectl delete pod web",
			"kubectl exec web -- sh",
			"kubectl apply -f manifest.yaml",
			"kubectl config use-context other",
			"kubectl get",
			"kubectl get pods --filename=../secret.yaml",
			"kubectl logs ../secret",
		},
	},
	"network-diagnostics.json": {
		allowed: []string{
			"ip addr",
			"ip addr show",
			"ip addr show dev eth0",
			"ip route",
			"ip route show",
			"ip route get 1.1.1.1",
			"ip link show",
			"ip neigh show",
			"ss -tulpn",
			"ss -t",
			"ss -s",
			"ss -f inet",
			"ss -A tcp",
			"ss -A tcp,!udp",
			"netstat -tulpn",
			"ping example.com",
			"ping6 example.com",
			"traceroute example.com",
			"tracepath example.com",
			"dig example.com",
			"dig",
			"dig +short example.com",
			"dig @203.0.113.1 example.com",
			"dig -t MX example.com",
			"dig +noall +answer example.com",
			"nslookup example.com",
			"host example.com",
			"ethtool -i eth0",
			"ethtool eth0",
			"arp",
			"arp -a",
			"arp -n",
			"arp -n -a",
			"arp -e",
			"arp -v -n -a",
			"arp -i eth0 -a",
			"arp -H ether -a",
			"arp -a 192.0.2.1",
			"arp 192.0.2.1",
		},
		refused: []string{
			"ip link set eth0 down",
			"ip addr add 192.0.2.1/24 dev eth0",
			"ip route del default",
			"ip route change default via 192.0.2.1",
			"ip addr show dev ../bad",
			"arp -s 192.0.2.1 aa:bb:cc:dd:ee:ff",
			"arp -d 192.0.2.1",
			"arp -f /etc/ethers",
			"arp -n -d 192.0.2.1",
			"arp -v -s 192.0.2.2 02:00:00:00:00:01",
			"arp -n -f /tmp/arp-entries",
			"arp -nd 192.0.2.1",
			"arp --delete 192.0.2.1",
			"arp 192.0.2.1 -d",
			"arp -A inet -a",
			"arp -a 192.0.2.1 192.0.2.2",
			"arp -i=eth0 -a",
			"dig -f /etc/ethers",
			"dig -f /etc/passwd",
			"dig example.com -f /etc/passwd",
			"dig -4f /etc/ethers",
			"dig --file /etc/ethers",
			"dig /etc/passwd",
			"dig -b 192.0.2.1 example.com",
			"dig +bogus example.com",
			"ss -K state established",
			"ss --kill state established",
			"ss -t -K",
			"ss -D /tmp/diag.bin",
			"ss --diag=/tmp/diag.bin",
			"ss -F /etc/passwd",
			"ss -tK",
			"ss -f badfamily",
			"ss -A badtable",
			"ss -t state established",
			"ethtool -i eth0 extra",
			"ethtool --driver=eth0",
			"host",
		},
	},
	"package-readonly.json": {
		allowed: []string{
			"apt list --installed",
			"apt list --upgradable",
			"apt show nginx",
			"apt-cache policy nginx",
			"dpkg -l",
			"dpkg -l nginx",
			"dpkg -s nginx",
			"rpm -qa",
			"rpm -qa --qf",
			"rpm -qi bash",
			"rpm -qf /bin/bash",
			"yum list installed",
			"yum info bash",
			"yum repolist",
			"dnf list installed",
			"dnf info bash",
			"dnf repolist",
			"apk info",
			"zypper search nginx",
			"pacman -Q",
			"pacman -Qi bash",
			"pacman -Ql bash",
		},
		refused: []string{
			"apt install nginx",
			"apt list --installed extra",
			"dpkg -s nginx extra",
			"dpkg --status=nginx",
			"rpm -q bash",
			"rpm -qi bash extra",
			"dnf install nginx",
			"pacman -S bash",
			"pacman -Qi",
			"apt-cache policy nginx ../secret",
		},
	},
	"proxmox-readonly.json": {
		allowed: []string{
			"pveversion",
			"pveversion -v",
			"pvesh get /nodes",
			"pvesh ls /nodes/pve/qemu",
			"pvecm status",
			"pvecm nodes",
			"qm list",
			"qm status 101",
			"qm config 101",
			"pct list",
			"pct status 101",
			"pct config 101",
			"pvesm status",
			"pvesm list local",
			"systemctl status pveproxy",
			"journalctl -u pveproxy -n 50",
			"hostnamectl status",
			"timedatectl status",
			"ls /var/log",
			"cat /etc/os-release",
			"cat /etc/pve/corosync.conf",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"qm start 101",
			"pct start 101",
			"pvesh set /nodes/pve/qemu/101/config",
			"pvesh get /nodes/../etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /var/log/syslog /etc/passwd",
			"cat /etc/os-release /etc/passwd",
			"cat /etc/pve/corosync.conf extra",
			"hostname newname",
			"systemctl restart pveproxy",
			"service pveproxy status",
		},
	},
	"proxmox-ops.json": {
		allowed: []string{
			"pveversion",
			"pvesh get /nodes",
			"pvesh ls /nodes",
			"pvecm status",
			"qm list",
			"qm status 101",
			"qm config 101",
			"qm start 101",
			"qm shutdown 101",
			"pct list",
			"pct start 101",
			"pvesm status",
			"pvesm list local",
			"systemctl restart pveproxy",
			"systemctl status pveproxy",
			"journalctl -u pveproxy -n 50",
			"hostnamectl status",
			"timedatectl status",
			"ls /var/log",
			"cat /etc/os-release",
			"cat /etc/pve/corosync.conf",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"qm destroy 101",
			"pct destroy 101",
			"pvesh set /nodes",
			"cat /var/log/syslog /etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /etc/os-release /etc/passwd",
			"cat /etc/pve/corosync.conf extra",
			"hostname newname",
			"systemctl restart pveproxy extra",
		},
	},
	"rhel-readonly.json": {
		allowed: []string{
			"dnf repolist",
			"dnf check-update",
			"dnf info bash",
			"dnf list installed",
			"yum repolist",
			"rpm -qa",
			"rpm -qi bash",
			"rpm -qf /bin/bash",
			"systemctl status sshd",
			"service sshd status",
			"journalctl -u sshd -n 50",
			"hostnamectl status",
			"timedatectl status",
			"ls -l /var/log",
			"cat /etc/os-release",
			"cat /etc/redhat-release",
			"cat /var/log/messages",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
			"sestatus",
			"getenforce",
		},
		refused: []string{
			"dnf install nginx",
			"yum install nginx",
			"rpm -qi bash extra",
			"cat /var/log/messages /etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /etc/redhat-release /etc/passwd",
			"hostname newname",
			"systemctl restart sshd",
			"service sshd status extra",
			"getenforce extra",
		},
	},
	"rhel-ops.json": {
		allowed: []string{
			"dnf install nginx",
			"dnf update",
			"dnf remove nginx",
			"yum install nginx",
			"rpm -qa",
			"rpm -qi bash",
			"systemctl restart sshd",
			"systemctl status sshd",
			"service sshd restart",
			"journalctl -u sshd -n 50",
			"hostnamectl status",
			"timedatectl status",
			"ls /var/log",
			"cat /etc/os-release",
			"cat /etc/redhat-release",
			"cat /var/log/messages",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
			"sestatus",
			"getenforce",
		},
		refused: []string{
			"dnf distro-sync",
			"dnf shell",
			"cat /var/log/messages /etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /etc/redhat-release /etc/passwd",
			"hostname newname",
			"systemctl reboot",
			"service sshd restart extra",
			"getenforce extra",
		},
	},
	"systemd-ops.json": {
		allowed: []string{
			"systemctl status nginx",
			"systemctl show nginx",
			"systemctl cat nginx",
			"systemctl is-active nginx",
			"systemctl is-enabled nginx",
			"systemctl list-units --type=service",
			"systemctl list-unit-files",
			"systemctl restart nginx",
			"systemctl start nginx",
			"systemctl stop nginx",
			"systemctl enable nginx",
			"systemctl disable nginx",
			"journalctl -u nginx -n 50",
		},
		refused: []string{
			"systemctl reboot",
			"systemctl poweroff",
			"systemctl halt",
			"systemctl mask nginx",
			"systemctl restart",
			"journalctl -f",
			"journalctl --vacuum-time=1d",
			"journalctl --vacuum-size=1G",
		},
	},
	"ubuntu-readonly.json": {
		allowed: []string{
			"apt list --installed",
			"apt show nginx",
			"apt-cache policy nginx",
			"dpkg -l",
			"dpkg -s nginx",
			"snap list",
			"snap services",
			"snap changes",
			"snap version",
			"snap info nginx",
			"snap connections nginx",
			"snap logs nginx",
			"snap tasks nginx",
			"systemctl status snapd",
			"service snapd status",
			"journalctl -u snapd -n 20",
			"hostnamectl status",
			"timedatectl status",
			"lsb_release -a",
			"ls /var/log",
			"cat /etc/os-release",
			"cat /etc/lsb-release",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"snap install nginx",
			"snap restart lxd",
			"apt install nginx",
			"cat /var/log/../../etc/passwd",
			"cat /var/log/syslog /etc/passwd",
			"cat /etc/lsb-release /etc/passwd",
			"hostname newname",
			"systemctl restart snapd",
			"apt list --installed extra",
			"dpkg --status=nginx",
		},
	},
	"ubuntu-ops.json": {
		allowed: []string{
			"apt update",
			"apt install nginx",
			"apt-get install nginx",
			"apt-cache show nginx",
			"dpkg -l",
			"dpkg -s nginx",
			"snap install nginx",
			"snap restart lxd",
			"snap list",
			"snap info nginx",
			"systemctl restart snapd",
			"systemctl status snapd",
			"service snapd restart",
			"journalctl -u snapd -n 20",
			"hostnamectl status",
			"timedatectl status",
			"lsb_release -a",
			"ls /var/log",
			"cat /etc/os-release",
			"cat /etc/lsb-release",
			"cat /var/log/syslog",
			"uname -a",
			"hostname",
			"hostname -f",
			"df -h",
			"free -m",
			"uptime",
			"id",
			"whoami",
		},
		refused: []string{
			"apt install nginx --allow-downgrades",
			"apt full-upgrade",
			"cat /var/log/syslog /etc/passwd",
			"cat /var/log/../../etc/passwd",
			"cat /etc/lsb-release /etc/passwd",
			"hostname newname",
			"systemctl reboot",
			"service snapd restart extra",
			"snap install",
			"dpkg --status=nginx",
		},
	},
	"docker-ops.json": {
		allowed: []string{
			"docker ps",
			"docker ps -a",
			"docker inspect web",
			"docker logs --tail 50 web",
			"docker start web",
			"docker stop web",
			"docker restart web",
			"docker container ls",
			"docker image ls",
			"docker network inspect bridge",
			"docker volume ls",
			"docker system df",
			"docker compose ps",
			"docker compose -f compose.yml ps",
			"docker compose --project-name demo logs web",
			"docker-compose ps",
			"systemctl restart docker",
			"systemctl status docker.service",
		},
		refused: []string{
			"docker run --rm alpine sh",
			"docker run --privileged alpine sh",
			"docker exec web sh",
			"docker compose up",
			"docker compose run web sh",
			"docker volume create --opt device=/",
			"docker -H tcp://example.com ps",
			"docker compose -f ../secret.yml ps",
			"systemctl restart docker extra",
			"systemctl restart docker.socket",
		},
	},
	"panos-readonly.json": {
		allowed: []string{
			"show system info",
			"show system resources",
			"show system uptime",
			"show system disk-space",
			"show session info",
			"show session all",
			"show rule-hit-count vsys vsys-name vsys1 rule-base security rules all",
			"show interface all",
			"show interface logical",
			"show interface physical",
			"show interface hardware",
			"show routing route",
			"show routing fib",
		},
		refused: []string{
			"show system info extra",
			"show system info --format=json",
			"show system info -x",
			"show session all filter source 192.0.2.1",
			"show interface all extra",
			"show interface ../eth0",
			"show routing route extra",
			"show rule-hit-count vsys vsys-name vsys1 rule-base security rules all extra",
			"show rule-hit-count vsys vsys-name ../vsys1 rule-base security rules all",
			"show config running",
			"configure",
			"set system hostname fw1",
			"commit",
			"debug filter",
			"request system reboot",
			"clear session all",
			"delete rulebase security rules",
		},
	},
	"linux-firewall-readonly.json": {
		allowed: []string{
			"nft list ruleset",
			"nft list tables",
			"nft list table ip filter",
			"nft list table ip6 filter",
			"nft list table inet firewall",
			"nft list chain ip filter input",
			"nft list chain inet firewall forward",
			"iptables -L",
			"iptables -L -n",
			"iptables -L -n -v",
			"iptables -L -v -n",
			"iptables -S",
			"iptables -t nat -L PREROUTING -n -v",
			"iptables -t filter -S INPUT",
			"ip6tables -L -n -v",
			"ip6tables -t nat -S PREROUTING",
			"firewall-cmd --state",
			"firewall-cmd --list-all",
			"firewall-cmd --list-all-zones",
			"firewall-cmd --get-active-zones",
			"firewall-cmd --get-default-zone",
			"firewall-cmd --list-services",
			"firewall-cmd --get-zones",
			"firewall-cmd --list-ports",
			"firewall-cmd --list-rich-rules",
		},
		refused: []string{
			"nft list ruleset extra",
			"nft list tables extra",
			"nft list table ip filter extra",
			"nft list table ip ../filter",
			"nft list table ip filter,extra",
			"nft list chain ip filter",
			"nft list chain ip filter input extra",
			"nft flush ruleset",
			"nft add rule ip filter input accept",
			"nft delete table ip filter",
			"nft -f /etc/nftables.conf",
			"nft --file=/etc/nftables.conf",
			"iptables -F",
			"iptables -Z",
			"iptables -A INPUT -j ACCEPT",
			"iptables -I INPUT 1 -j ACCEPT",
			"iptables -P INPUT DROP",
			"iptables --list",
			"iptables --table=nat -L",
			"iptables -t=nat -L",
			"iptables -Ln",
			"iptables -Lnv",
			"iptables -nv -L",
			"iptables -L INPUT -F",
			"iptables -L INPUT extra",
			"iptables -t nat -L PREROUTING -n -v extra",
			"iptables -t nat -L PREROUTING --protocol=tcp",
			"ip6tables -F",
			"ip6tables -L -nv",
			"firewall-cmd --reload",
			"firewall-cmd --complete-reload",
			"firewall-cmd --permanent --list-all",
			"firewall-cmd --list-all --permanent",
			"firewall-cmd --zone=public --list-all",
			"firewall-cmd --state=active",
			"firewall-cmd --panic-on",
			"firewall-cmd --list-all extra",
			"firewall-offline-cmd --list-all",
		},
	},
	"opnsense-readonly.json": {
		allowed: []string{
			"pfctl -si",
			"pfctl -sr",
			"pfctl -st",
			"pfctl -T show",
			"pfctl -t blocklist -T show",
			"pfctl -t bogons -T show",
		},
		refused: []string{
			"pfctl",
			"pfctl -si extra",
			"pfctl -sr extra",
			"pfctl -sir",
			"pfctl -vvsr",
			"pfctl -si -sr",
			"pfctl -T show extra",
			"pfctl -T show -v",
			"pfctl -t blocklist -T show extra",
			"pfctl -t blocklist -T add 192.0.2.1",
			"pfctl -t blocklist -T flush",
			"pfctl -t blocklist -T replace -f /etc/list.txt",
			"pfctl -t=blocklist -T show",
			"pfctl -t ../blocklist -T show",
			"pfctl -T flush",
			"pfctl -T add 192.0.2.1",
			"pfctl -F all",
			"pfctl -f /etc/pf.conf",
			"pfctl -nf /etc/pf.conf",
			"pfctl -e",
			"pfctl -d",
			"pfctl -k 192.0.2.1",
			"pfctl -a anchor -sr",
		},
	},
}

func TestBundledProfilesAllowAndRefuseCommands(t *testing.T) {
	t.Parallel()

	rulesDir := filepath.Join("..", "..", "rules")
	engine, err := NewEngine(rulesDir)
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		t.Fatalf("read rules directory: %v", err)
	}

	covered := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		tc, ok := bundledProfileCases[entry.Name()]
		if !ok {
			t.Fatalf("missing bundled profile cases for %s", entry.Name())
		}
		covered++
		profile, profileName := loadBundledProfileName(t, filepath.Join(rulesDir, entry.Name()))

		for i, raw := range tc.allowed {
			t.Run(fmt.Sprintf("%s/allowed/%d", profile, i), func(t *testing.T) {
				expectBundledAllowed(t, engine, profileName, raw)
			})
		}
		for i, raw := range tc.refused {
			t.Run(fmt.Sprintf("%s/refused/%d", profile, i), func(t *testing.T) {
				expectBundledRefused(t, engine, profileName, raw)
			})
		}
	}
	if covered != len(bundledProfileCases) {
		t.Fatalf("covered %d rule files, table has %d entries", covered, len(bundledProfileCases))
	}
}

func TestBundledProfileWhitelistPatternsAreAnchored(t *testing.T) {
	t.Parallel()

	rulesDir := filepath.Join("..", "..", "rules")
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		t.Fatalf("read rules directory: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(rulesDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		var p Profile
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, group := range []struct {
			name     string
			patterns []string
		}{
			{name: "whitelist_regex", patterns: p.WhitelistRegex},
			{name: "executable_whitelist_regex", patterns: p.ExecutableWhitelistRegex},
			{name: "arguments_whitelist_regex", patterns: p.ArgumentsWhitelistRegex},
		} {
			for _, pattern := range group.patterns {
				if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
					t.Errorf("%s %s pattern %q is not anchored at both ends", entry.Name(), group.name, pattern)
				}
			}
		}
	}
}

func loadBundledProfileName(t *testing.T, path string) (string, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return filepath.Base(path), p.ProfileName
}

func expectBundledAllowed(t *testing.T, engine *Engine, profileName, raw string) {
	t.Helper()
	got := validateBundledCommand(t, engine, profileName, raw)
	if !got.Passed {
		t.Fatalf("profile %s command %q: passed=false reason=%q want passed=true", profileName, raw, got.Reason)
	}
}

func expectBundledRefused(t *testing.T, engine *Engine, profileName, raw string) {
	t.Helper()
	got := validateBundledCommand(t, engine, profileName, raw)
	if got.Passed {
		t.Fatalf("profile %s command %q: passed=true want passed=false", profileName, raw)
	}
}

func validateBundledCommand(t *testing.T, engine *Engine, profileName, raw string) ValidationResult {
	t.Helper()
	parsed, err := command.Parse(raw)
	if err != nil {
		t.Fatalf("parse command %q: %v", raw, err)
	}
	return engine.Validate(profileName, parsed)
}

func loadBundledEngine(t *testing.T) *Engine {
	t.Helper()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}
	return engine
}

func TestReadonlySafeEnvAndPrintenvEntries(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "bare env", command: "env", allowed: true},
		{name: "bare printenv", command: "printenv", allowed: true},
		{name: "env with program", command: "env cat /etc/shadow", allowed: false},
		{name: "env with shell", command: "env bash -c 'cat /etc/shadow'", allowed: false},
		{name: "env with copy", command: "env cp /etc/shadow /tmp/leaked", allowed: false},
		{name: "env with sed", command: "env sed -n 1p /etc/shadow", allowed: false},
		{name: "env with assignment and program", command: "env FOO=bar cat /etc/shadow", allowed: false},
		{name: "env with option", command: "env -i", allowed: false},
		{name: "printenv with variable", command: "printenv PATH", allowed: false},
		{name: "printenv with two variables", command: "printenv PATH HOME", allowed: false},
		{name: "printenv with option", command: "printenv -0", allowed: false},
		{name: "cat shadow refused", command: "cat /etc/shadow", allowed: false},
		{name: "bash refused", command: "bash -c 'cat /etc/shadow'", allowed: false},
		{name: "cp refused", command: "cp /etc/shadow /tmp/leaked", allowed: false},
		{name: "sed refused", command: "sed -n 1p /etc/shadow", allowed: false},
		{name: "cat os-release allowed", command: "cat /etc/os-release", allowed: true},
		{name: "uptime allowed", command: "uptime", allowed: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate("readonly-safe", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("readonly-safe command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledProfilesRefuseProgramRunnerExecutables(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)
	runnerCommands := []string{
		"env /bin/true",
		"env -i /bin/true",
		"nohup /bin/true",
		"setsid /bin/true",
		"timeout 5 /bin/true",
		"nice /bin/true",
		"ionice /bin/true",
		"xargs /bin/true",
		"stdbuf -oL /bin/true",
		"chroot / /bin/true",
		"watch -n 1 /bin/true",
		"flock /tmp/lock /bin/true",
		"taskset 1 /bin/true",
	}

	for _, profile := range engine.ProfileNames() {
		for _, cmdText := range runnerCommands {
			parsed, err := command.Parse(cmdText)
			if err != nil {
				t.Fatalf("profile %s: parse command %q: %v", profile, cmdText, err)
			}
			if got := engine.Validate(profile, parsed); got.Passed {
				t.Errorf("profile %s allows runner command %q: %s", profile, cmdText, got.Reason)
			}
		}
	}
}
