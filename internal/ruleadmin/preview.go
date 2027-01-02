package ruleadmin

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/rules"
)

const maxPreviewNeighbours = 5

// preview describes what a rule allows and which neighbouring commands it
// still refuses.
type preview struct {
	command  string
	rule     string
	edited   bool
	allows   []string
	refusals []string
}

// previewInput carries the rule change being previewed.
type previewInput struct {
	parsed      *command.Parsed
	derivedRule string
	rule        string
	profileName string
	current     *rules.Profile
	candidate   *rules.Profile
}

// buildPreview evaluates the requested command and its nearest neighbours
// against the candidate profile and the current profile using the same rule
// validation a live call uses.  A neighbour the candidate allows but the
// current profile refuses is listed under allows; a neighbour the candidate
// refuses is listed under refusals.
func buildPreview(in previewInput) preview {
	result := preview{
		command: in.parsed.Normalized,
		rule:    in.rule,
		edited:  in.rule != in.derivedRule,
		allows:  []string{in.parsed.Normalized},
	}
	for _, neighbour := range neighbourCandidates(in.parsed) {
		candidateResult := rules.ValidateWithProfile(in.profileName, in.candidate, neighbour.parsed)
		if !candidateResult.Passed {
			result.refusals = append(result.refusals, neighbour.normalized)
			continue
		}
		currentResult := rules.ValidateWithProfile(in.profileName, in.current, neighbour.parsed)
		if !currentResult.Passed {
			result.allows = append(result.allows, neighbour.normalized)
		}
	}
	return result
}

type neighbourCandidate struct {
	normalized string
	parsed     *command.Parsed
}

// neighbourCandidates returns up to maxPreviewNeighbours small edits of the
// requested single command: an extra operand, an unknown option, a help flag,
// the command without its last argument and the command with its last argument
// replaced.  Candidates must parse and differ from the requested command.
func neighbourCandidates(parsed *command.Parsed) []neighbourCandidate {
	if parsed.HasPipes || len(parsed.Segments) != 1 {
		return nil
	}
	tokens := parsed.Segments[0].Tokens
	raws := []string{
		command.FormatTokens(append(append([]string(nil), tokens...), "extra")),
		command.FormatTokens(append(append([]string(nil), tokens...), "-x")),
		command.FormatTokens(append(append([]string(nil), tokens...), "--help")),
	}
	if len(tokens) > 1 {
		raws = append(raws, command.FormatTokens(tokens[:len(tokens)-1]))
		replaced := append([]string(nil), tokens[:len(tokens)-1]...)
		replaced = append(replaced, "extra")
		raws = append(raws, command.FormatTokens(replaced))
	}

	seen := map[string]bool{parsed.Normalized: true}
	out := make([]neighbourCandidate, 0, maxPreviewNeighbours)
	for _, raw := range raws {
		if len(out) >= maxPreviewNeighbours {
			break
		}
		candidate, err := command.Parse(raw)
		if err != nil || seen[candidate.Normalized] {
			continue
		}
		seen[candidate.Normalized] = true
		out = append(out, neighbourCandidate{normalized: candidate.Normalized, parsed: candidate})
	}
	return out
}

// writeApprovalPreview prints what the rule allows, its nearest refusals and,
// when the rule was edited, both rule patterns.
func writeApprovalPreview(w io.Writer, header string, p preview) {
	_, _ = fmt.Fprint(w, header)
	if p.edited {
		_, _ = fmt.Fprintf(w, "  Rule to write: %s (edited)\n", displayText(p.rule))
	}
	_, _ = fmt.Fprint(w, "\nWhat this rule allows:\n")
	for index, allowed := range p.allows {
		suffix := ""
		if index > 0 {
			suffix = "  (neighbouring command now allowed by this rule)"
		}
		_, _ = fmt.Fprintf(w, "  - %s%s\n", displayText(allowed), suffix)
	}
	_, _ = fmt.Fprint(w, "Nearest commands this rule still refuses:\n")
	if len(p.refusals) == 0 {
		_, _ = fmt.Fprint(w, "  (none of the checked neighbouring commands; the rule is broader than the request)\n")
		return
	}
	for _, refused := range p.refusals {
		_, _ = fmt.Fprintf(w, "  - %s\n", displayText(refused))
	}
}

// confirm asks the operator to accept the rule write.  Only y or yes accepts;
// an empty answer, end of input or anything else declines.
func confirm(promptWriter io.Writer, stdin io.Reader, prompt string) (bool, error) {
	_, _ = fmt.Fprint(promptWriter, prompt)
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

// fileMode returns the mode of an existing profile file, or 0644 when it
// cannot be read.
func fileMode(path string) os.FileMode {
	info, err := os.Stat(path)
	if err != nil {
		return 0o644
	}
	return info.Mode().Perm()
}
