package main

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/firststart"
	aegismcp "aegis-ssh-mcp/internal/mcp"
	"aegis-ssh-mcp/internal/version"
)

// bannerFormat renders the start banner with the build version from the
// version package, so the banner always matches aegis_status and initialize.
const bannerFormat = `
=============================================
           Aegis-SSH-MCP %s
   Secure MCP Gateway for SSH Infrastructure
=============================================
`

func main() {
	if len(os.Args) > 1 && os.Args[1] == "requests" {
		os.Exit(runRequestsCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(runCheckCommand(os.Args[2:], os.Stdout, os.Stderr))
	}

	_, _ = fmt.Fprintf(os.Stderr, bannerFormat, version.Version)

	logger, err := newAuditLogger()
	if err != nil {
		log.Fatalf("[AEGIS] Fatal: failed to configure the audit log: %v", err)
	}
	configsDir := resolveDir("AEGIS_CONFIGS_DIR", "configs", "/configs")
	rulesDir := resolveDir("AEGIS_RULES_DIR", "rules", "/rules")
	if err := runFirstStart(configsDir, rulesDir); err != nil {
		log.Fatalf("[AEGIS] Fatal: first-start setup failed: %v", err)
	}

	srv, err := aegismcp.NewAegisServer(configsDir, rulesDir, logger)
	if err != nil {
		log.Fatalf("[AEGIS] Fatal: failed to initialize server: %v", err)
	}

	transport := strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_TRANSPORT")))
	if transport == "" {
		transport = "stdio"
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		fmt.Fprintf(os.Stderr, "\n[AEGIS] Received signal %s - shutting down.\n", sig)
		srv.Stop()
		if transport == "stdio" {
			os.Exit(0)
		}
	}()

	fmt.Fprintf(
		os.Stderr,
		"[AEGIS] Server starting - transport: %s | configs: %s | rules: %s\n",
		transport,
		configsDir,
		rulesDir,
	)

	err = startServer(srv, transport)
	if err != nil {
		log.Fatalf("[AEGIS] Server exited with error: %v", err)
	}
}

// runFirstStart applies the optional AEGIS_SETUP step before the server loads
// its configuration.  It is off unless AEGIS_SETUP is true.
func runFirstStart(configsDir, rulesDir string) error {
	enabled, err := firststart.Enabled(os.Getenv)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	cfg, err := firststart.FromEnv(os.Getenv, configsDir, rulesDir)
	if err != nil {
		return err
	}
	return firststart.Run(cfg)
}

func startServer(srv *aegismcp.AegisServer, transport string) error {
	switch transport {
	case "stdio":
		return srv.StartStdio()
	case "sse":
		disableTLS, err := envBool("AEGIS_SSE_DISABLE_TLS")
		if err != nil {
			return err
		}
		return srv.StartSSE(aegismcp.SSEConfig{
			Addr:           envOrDefault("AEGIS_SSE_ADDR", ":8443"),
			BaseURL:        strings.TrimSpace(os.Getenv("AEGIS_SSE_BASE_URL")),
			BasePath:       envOrDefault("AEGIS_SSE_BASE_PATH", "/mcp"),
			TLSCertFile:    strings.TrimSpace(os.Getenv("AEGIS_SSE_TLS_CERT_FILE")),
			TLSKeyFile:     strings.TrimSpace(os.Getenv("AEGIS_SSE_TLS_KEY_FILE")),
			DisableTLS:     disableTLS,
			AllowedOrigins: allowedOriginsFromEnv(),
		})
	default:
		return fmt.Errorf("unsupported AEGIS_TRANSPORT %q", transport)
	}
}

func resolveDir(key, localFallback, containerFallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	if info, err := os.Stat(localFallback); err == nil && info.IsDir() {
		return localFallback
	}
	return containerFallback
}

// newAuditLogger builds the process audit logger and attaches the optional
// syslog copy configured in the environment.  An invalid setting fails
// startup instead of silently dropping the copy.
func newAuditLogger() (*audit.Logger, error) {
	logger := audit.New()
	forwardCfg, err := audit.LoadForwardConfig(os.Getenv)
	if err != nil {
		return nil, err
	}
	if forwardCfg.Addr == "" {
		return logger, nil
	}
	forwarder, err := audit.NewForwarder(forwardCfg)
	if err != nil {
		return nil, err
	}
	logger.AttachForwarder(forwarder)
	return logger, nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return false, nil
	}

	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value for %s: %q", key, raw)
	}
	return value, nil
}

// allowedOriginsFromEnv reads the comma-separated AEGIS_SSE_ALLOWED_ORIGINS
// list. Empty entries are kept so start-up validation reports the malformed
// value instead of silently dropping it.
func allowedOriginsFromEnv() []string {
	raw := strings.TrimSpace(os.Getenv("AEGIS_SSE_ALLOWED_ORIGINS"))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	origins := make([]string, 0, len(parts))
	for _, part := range parts {
		origins = append(origins, strings.TrimSpace(part))
	}
	return origins
}
