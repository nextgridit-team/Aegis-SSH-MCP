package ruleadmin

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/rulerequest"
	"aegis-ssh-mcp/internal/rules"
)

type approveOptions struct {
	requestID string
	rule      string
	ruleSet   bool
	yes       bool
}

// approvalPlan is the validated change an approve command is about to make.
type approvalPlan struct {
	request     rulerequest.Request
	profileName string
	profilePath string
	finalRule   string
	oldData     []byte
	newData     []byte
	header      string
	preview     preview
}

// profileChange holds the validated profile edit and the inputs used to judge
// the requested command against it.
type profileChange struct {
	profilePath string
	finalRule   string
	oldData     []byte
	newData     []byte
	current     *rules.Profile
	candidate   *rules.Profile
	parsed      *command.Parsed
}

// runApprove previews the rule change, asks for confirmation unless --yes is
// given, writes the profile file and records the decision.
func runApprove(args []string, env Environment) int {
	opts, err := parseApproveArgs(args)
	if err != nil {
		_, _ = fmt.Fprintf(env.Stderr, "usage: aegis-ssh-mcp requests approve <request-id> [--rule <pattern>] [--yes]\n%v\n", err)
		return 2
	}
	if err := rulerequest.ValidateOperator(env.Operator); err != nil {
		return failf(env.Stderr, "approval refused: %v\n", err)
	}
	store, err := openStore(env)
	if err != nil {
		return failf(env.Stderr, "requests approve could not run: %v\n", err)
	}
	plan, err := prepareApproval(store, opts, env)
	if err != nil {
		return failf(env.Stderr, "approval refused: %v\n", err)
	}

	writeApprovalPreview(env.Stdout, plan.header, plan.preview)
	if !opts.yes {
		prompt := fmt.Sprintf("\nWrite this rule to %s? [y/N]: ", profileLabel(env.RulesDir, plan.profilePath))
		ok, err := confirm(env.Stdout, env.Stdin, prompt)
		if err != nil {
			return failf(env.Stderr, "\nconfirmation failed: %v\n", err)
		}
		if !ok {
			return failf(env.Stderr, "\nnot approved; the request is still pending (pass --yes to approve without a prompt)\n")
		}
	}
	if err := applyApproval(store, env, plan); err != nil {
		return failf(env.Stderr, "approval failed: %v\n", err)
	}
	edited := ""
	if plan.finalRule != plan.request.Rule {
		edited = " (edited rule)"
	}
	_, _ = fmt.Fprintf(
		env.Stdout,
		"\nApproved request %s: rule %s written to %s%s. The gateway reloads the profile when the file changes.\n",
		plan.request.ID, displayText(plan.finalRule), profileLabel(env.RulesDir, plan.profilePath), edited,
	)
	return 0
}

// parseApproveArgs accepts the request ID anywhere among the options, a
// --rule value, and --yes.
func parseApproveArgs(args []string) (approveOptions, error) {
	var opts approveOptions
	for i := 0; i < len(args); i++ {
		next, err := parseApproveArg(args, i, &opts)
		if err != nil {
			return approveOptions{}, err
		}
		i = next
	}
	if opts.requestID == "" {
		return approveOptions{}, errors.New("a request ID is required")
	}
	if opts.ruleSet && strings.TrimSpace(opts.rule) == "" {
		return approveOptions{}, errors.New("--rule requires a non-empty pattern")
	}
	return opts, nil
}

// parseApproveArg consumes the argument at index i and returns the index of
// the last argument it used.
func parseApproveArg(args []string, index int, opts *approveOptions) (int, error) {
	arg := args[index]
	switch {
	case arg == "--yes":
		opts.yes = true
	case arg == "--rule":
		if index+1 >= len(args) {
			return index, errors.New("--rule requires a pattern")
		}
		opts.rule = args[index+1]
		opts.ruleSet = true
		return index + 1, nil
	case strings.HasPrefix(arg, "--rule="):
		opts.rule = strings.TrimPrefix(arg, "--rule=")
		opts.ruleSet = true
	case strings.HasPrefix(arg, "-"):
		return index, fmt.Errorf("unknown option %q", arg)
	case opts.requestID == "":
		opts.requestID = arg
	default:
		return index, fmt.Errorf("unexpected argument %q", arg)
	}
	return index, nil
}

// prepareApproval validates everything an approval needs before anything is
// written: the rule pattern, the profile file, the whole rules directory
// reload, and that the rule admits the requested command.
func prepareApproval(store *rulerequest.Store, opts approveOptions, env Environment) (approvalPlan, error) {
	request, err := lookupRequest(store, opts.requestID)
	if err != nil {
		return approvalPlan{}, err
	}
	finalRule := request.Rule
	if opts.ruleSet {
		finalRule = opts.rule
	}
	host, err := findHostConfig(env.ConfigsDir, request.Host)
	if err != nil {
		return approvalPlan{}, err
	}
	change, err := prepareRuleChange(env.RulesDir, host.RuleProfile, request, finalRule)
	if err != nil {
		return approvalPlan{}, err
	}

	plan := approvalPlan{
		request:     request,
		profileName: host.RuleProfile,
		profilePath: change.profilePath,
		finalRule:   finalRule,
		oldData:     change.oldData,
		newData:     change.newData,
		preview: buildPreview(previewInput{
			parsed:      change.parsed,
			derivedRule: request.Rule,
			rule:        finalRule,
			profileName: host.RuleProfile,
			current:     change.current,
			candidate:   change.candidate,
		}),
	}
	plan.header = approvalHeader(env.RulesDir, plan)
	return plan, nil
}

func lookupRequest(store *rulerequest.Store, id string) (rulerequest.Request, error) {
	request, ok, err := store.Lookup(id)
	if err != nil {
		return rulerequest.Request{}, fmt.Errorf("read rule request state: %w", err)
	}
	if !ok {
		return rulerequest.Request{}, fmt.Errorf("no pending rule request with id %q", id)
	}
	return request, nil
}

// prepareRuleChange validates the rule addition and the requested command
// against the current and candidate profiles.
func prepareRuleChange(rulesDir, profileName string, request rulerequest.Request, finalRule string) (profileChange, error) {
	profilePath, currentProfile, err := rules.ProfileFileForProfile(rulesDir, profileName)
	if err != nil {
		return profileChange{}, err
	}
	//nolint:gosec // the profile path comes from the operator's rules directory
	oldData, err := os.ReadFile(profilePath)
	if err != nil {
		return profileChange{}, fmt.Errorf("read rule profile %s: %w", profilePath, err)
	}
	parsed, err := command.Parse(request.Command)
	if err != nil {
		return profileChange{}, fmt.Errorf("stored request command cannot be parsed: %w", err)
	}
	if result := rules.ValidateWithProfile(profileName, currentProfile, parsed); result.Passed {
		return profileChange{}, fmt.Errorf(
			"the requested command is already allowed by rule profile %q; no rule was written (deny the request to remove it)",
			profileName,
		)
	}
	newData, candidate, err := rules.PrepareProfileWithRule(rulesDir, profilePath, oldData, finalRule)
	if err != nil {
		return profileChange{}, err
	}
	if result := rules.ValidateWithProfile(profileName, candidate, parsed); !result.Passed {
		return profileChange{}, fmt.Errorf("the rule does not allow the requested command: %s", result.Reason)
	}
	return profileChange{
		profilePath: profilePath,
		finalRule:   finalRule,
		oldData:     oldData,
		newData:     newData,
		current:     currentProfile,
		candidate:   candidate,
		parsed:      parsed,
	}, nil
}

func approvalHeader(rulesDir string, plan approvalPlan) string {
	lines := []string{
		fmt.Sprintf("Rule request %s", plan.request.ID),
		fmt.Sprintf("  Host:          %s", displayText(plan.request.Host)),
	}
	if plan.request.TargetHost != "" {
		lines = append(lines, fmt.Sprintf("  Target host:   %s", displayText(plan.request.TargetHost)))
	}
	lines = append(lines,
		fmt.Sprintf("  Command:       %s", displayText(plan.request.Command)),
		fmt.Sprintf("  Derived rule:  %s", displayText(plan.request.Rule)),
		fmt.Sprintf("  Rule profile:  %s (%s)", plan.profileName, profileLabel(rulesDir, plan.profilePath)),
	)
	if plan.finalRule != plan.request.Rule {
		lines = append(lines, fmt.Sprintf("  Edited rule:   %s", displayText(plan.finalRule)))
	}
	return strings.Join(lines, "\n") + "\n"
}

// findHostConfig loads the host config whose alias is alias.
func findHostConfig(configsDir, alias string) (*config.HostConfig, error) {
	cfgs, err := config.ScanConfigDir(configsDir)
	if err != nil {
		return nil, fmt.Errorf("read host configs in %s: %w", configsDir, err)
	}
	for _, cfg := range cfgs {
		if cfg.Alias == alias {
			return cfg, nil
		}
	}
	return nil, fmt.Errorf("host %q is not configured in %s; restore its config or deny the request", alias, configsDir)
}

// profileLabel names the profile file relative to the rules directory for
// messages.
func profileLabel(rulesDir, profilePath string) string {
	rel, err := filepath.Rel(rulesDir, profilePath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.Base(profilePath)
	}
	return filepath.Join("rules", rel)
}

// applyApproval writes the updated profile atomically and records the
// approval.  The write happens only while the profile still holds the bytes
// the plan was prepared from: an edit made during the confirmation prompt
// (another approval, a manual change) refuses the approval instead of being
// overwritten, and the request stays pending.  When recording fails the
// previous profile content is restored.
func applyApproval(store *rulerequest.Store, env Environment, plan approvalPlan) error {
	mode := fileMode(plan.profilePath)
	if err := replaceProfileIfUnchanged(plan.profilePath, plan.oldData, plan.newData, mode); err != nil {
		return err
	}
	if _, err := store.Approve(plan.request.ID, env.Operator, plan.finalRule); err != nil {
		if restoreErr := replaceProfileIfUnchanged(plan.profilePath, plan.newData, plan.oldData, mode); restoreErr != nil {
			return fmt.Errorf("record the approval: %w; restoring the profile also failed: %w", err, restoreErr)
		}
		return fmt.Errorf("record the approval: %w; the profile was restored", err)
	}
	return nil
}

// replaceProfileIfUnchanged writes data to path only while the file on disk
// still holds expected.  A profile that changed after the plan was prepared
// is refused with an error naming the command to run again, so neither an
// approval nor its rollback overwrites another change.
func replaceProfileIfUnchanged(path string, expected, data []byte, mode os.FileMode) error {
	//nolint:gosec // path is the profile file inside the operator's rules directory
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read rule profile %s: %w", path, err)
	}
	if !bytes.Equal(current, expected) {
		return fmt.Errorf("rule profile %s changed while the approval was being confirmed; nothing was written; run the command again", path)
	}
	return writeProfileFile(path, data, mode)
}

// writeProfileFile replaces path atomically with data: a temporary file in the
// same directory is written, given mode and renamed over path.
func writeProfileFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".rule-profile-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary rule profile in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if err := finishProfileWrite(tmp, tmpName, path, data, mode); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func finishProfileWrite(tmp *os.File, tmpName, target string, data []byte, mode os.FileMode) error {
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set rule profile mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write rule profile %s: %w", target, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close rule profile %s: %w", target, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("replace rule profile %s: %w", target, err)
	}
	return nil
}
