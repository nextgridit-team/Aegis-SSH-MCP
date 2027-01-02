package mcp

import (
	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/rulerequest"
)

// decisionAuditEntry renders an operator's rule request decision as an audit
// record linked to the request's filed record through request_id.  The
// deciding operator is carried in actor as "operator:<name>"; approval is
// decision PASS and denial is decision FAIL.
func decisionAuditEntry(decision rulerequest.Decision) audit.Entry {
	operationClass := "rule_request_denial"
	verdict := "FAIL"
	if decision.Decision == rulerequest.DecisionApproved {
		operationClass = "rule_request_approval"
		verdict = "PASS"
	}
	return audit.Entry{
		Actor:            "operator:" + decision.Operator,
		ConfiguredHost:   decision.Host,
		OperationClass:   operationClass,
		Decision:         verdict,
		RequestID:        decision.RequestID,
		RequestedCommand: decision.RequestedCommand,
		DerivedRule:      decision.DerivedRule,
		ApprovedRule:     decision.ApprovedRule,
		TargetHost:       decision.TargetHost,
		RuleDecision:     decision.Decision,
	}
}

// flushRuleRequestDecisions writes every queued operator decision to the
// audit log and acknowledges it in the shared state file.  It runs at start,
// when the state file changes and on stop; a record is written again rather
// than lost when acknowledging fails.
func (a *AegisServer) flushRuleRequestDecisions() {
	decisions, err := a.ruleRequests.PendingDecisions()
	if err != nil {
		a.logger.System("rule_request_decision", "ERROR", err.Error())
		return
	}
	if len(decisions) == 0 {
		return
	}
	ids := make([]string, 0, len(decisions))
	for _, decision := range decisions {
		a.logger.Log(decisionAuditEntry(decision))
		ids = append(ids, decision.ID)
	}
	if err := a.ruleRequests.AcknowledgeDecisions(ids); err != nil {
		a.logger.System("rule_request_decision", "ERROR", err.Error())
	}
}
