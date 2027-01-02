package rulerequest

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

var operatorPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// ValidateOperator checks that name is a usable operator label: 1 to 32
// letters, digits, dots, underscores or hyphens.
func ValidateOperator(name string) error {
	if !operatorPattern.MatchString(name) {
		return fmt.Errorf("operator name %q must be 1 to 32 letters, digits, dots, underscores or hyphens", name)
	}
	return nil
}

func validateOperator(name string) error {
	return ValidateOperator(name)
}

// Approve records an operator's approval of the pending request with the
// given ID and removes it from the pending list.  finalRule is the rule the
// operator approved (the derived rule, or the edited rule when changed).  The
// decision record is queued for the gateway audit log and returned.
func (s *Store) Approve(id, operator, finalRule string) (Decision, error) {
	if err := ValidateOperator(operator); err != nil {
		return Decision{}, err
	}
	if err := validateDecisionInput(finalRule); err != nil {
		return Decision{}, err
	}

	var decision Decision
	err := s.withState(func(st *stateFile) (bool, error) {
		request, ok := findRequest(st.Requests, id)
		if !ok {
			return false, ErrRequestNotFound
		}
		if len(st.Decisions) >= MaxPendingDecisions {
			return false, ErrDecisionQueueFull
		}
		decisionID, err := s.newID(st)
		if err != nil {
			return false, err
		}
		decision = Decision{
			ID:               decisionID,
			Decision:         DecisionApproved,
			Host:             request.Host,
			TargetHost:       request.TargetHost,
			RequestID:        request.ID,
			RequestedCommand: request.Command,
			DerivedRule:      request.Rule,
			Operator:         operator,
			DecidedAt:        s.now(),
		}
		if finalRule != request.Rule {
			decision.ApprovedRule = finalRule
		}
		st.Requests = removeRequest(st.Requests, id)
		st.Decisions = append(st.Decisions, decision)
		return true, nil
	})
	if err != nil {
		return Decision{}, err
	}
	return decision, nil
}

// Deny records an operator's denial of the pending request with the given ID,
// removes it from the pending list and remembers the denied command shape for
// DenialCooldown.  The decision record is queued for the gateway audit log
// and returned.
func (s *Store) Deny(id, operator string) (Decision, error) {
	if err := ValidateOperator(operator); err != nil {
		return Decision{}, err
	}

	var decision Decision
	err := s.withState(func(st *stateFile) (bool, error) {
		request, ok := findRequest(st.Requests, id)
		if !ok {
			return false, ErrRequestNotFound
		}
		if len(st.Decisions) >= MaxPendingDecisions {
			return false, ErrDecisionQueueFull
		}
		now := s.now()
		decisionID, err := s.newID(st)
		if err != nil {
			return false, err
		}
		decision = Decision{
			ID:               decisionID,
			Decision:         DecisionDenied,
			Host:             request.Host,
			TargetHost:       request.TargetHost,
			RequestID:        request.ID,
			RequestedCommand: request.Command,
			DerivedRule:      request.Rule,
			Operator:         operator,
			DecidedAt:        now,
		}
		active, _ := pruneDenials(st.Denials, now)
		st.Denials = append(active, Denial{
			Host:       request.Host,
			TargetHost: request.TargetHost,
			Command:    request.Command,
			Rule:       request.Rule,
			RequestID:  request.ID,
			Operator:   operator,
			DeniedAt:   now,
			ExpiresAt:  now.Add(DenialCooldown),
		})
		st.Requests = removeRequest(st.Requests, id)
		st.Decisions = append(st.Decisions, decision)
		return true, nil
	})
	if err != nil {
		return Decision{}, err
	}
	return decision, nil
}

func validateDecisionInput(finalRule string) error {
	if finalRule == "" {
		return errors.New("approved rule must not be empty")
	}
	if len([]rune(finalRule)) > MaxTextLength {
		return ErrTextTooLong
	}
	return nil
}

func removeRequest(requests []Request, id string) []Request {
	kept := make([]Request, 0, len(requests))
	for _, request := range requests {
		if request.ID == id {
			continue
		}
		kept = append(kept, request)
	}
	return kept
}

// Remaining reports how much of a denial cooldown is left at now.
func (d Denial) Remaining(now time.Time) time.Duration {
	if !now.Before(d.ExpiresAt) {
		return 0
	}
	return d.ExpiresAt.Sub(now)
}
