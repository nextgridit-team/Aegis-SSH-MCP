package check

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"aegis-ssh-mcp/internal/audit"
)

// Environment carries the resolved directories, audit logger and output
// streams for one check command invocation.
type Environment struct {
	ConfigsDir string
	RulesDir   string
	Logger     *audit.Logger
	Stdout     io.Writer
	Stderr     io.Writer
}

// RunCLI parses the check subcommand arguments, runs the check and returns the
// command exit status: 0 fine, 1 something to look at, 2 the check could not
// run.
func RunCLI(args []string, env Environment) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	host, asJSON, ok := parseCLI(args, env.Stderr)
	if !ok {
		return 2
	}
	if host == nil {
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	report, err := Run(ctx, Options{
		ConfigsDir: env.ConfigsDir,
		RulesDir:   env.RulesDir,
		HostAlias:  *host,
		Logger:     env.Logger,
	})
	if err != nil {
		_, _ = fmt.Fprintf(env.Stderr, "check could not run: %v\n", err)
		return 2
	}
	var writeErr error
	if asJSON {
		writeErr = WriteJSON(env.Stdout, report)
	} else {
		writeErr = WriteText(env.Stdout, report)
	}
	if writeErr != nil {
		_, _ = fmt.Fprintf(env.Stderr, "check could not write its report: %v\n", writeErr)
		return 2
	}
	return ExitCode(report)
}

// parseCLI returns the host flag (nil for help) and the JSON flag.  ok is false
// when the invocation is invalid and exit code 2 is due.
func parseCLI(args []string, stderr io.Writer) (host *string, asJSON bool, ok bool) {
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(stderr)
	hostValue := ""
	jsonValue := false
	flags.StringVar(&hostValue, "host", "", "check only the host with this alias")
	flags.BoolVar(&jsonValue, "json", false, "write the report as JSON")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(stderr, "Usage: aegis-ssh-mcp check [--host <alias>] [--json]\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, false, true
		}
		return nil, false, false
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return nil, false, false
	}
	return &hostValue, jsonValue, true
}
