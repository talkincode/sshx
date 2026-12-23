package app

import (
	"github.com/talkincode/sshx/internal/execution"
	"github.com/talkincode/sshx/internal/sshclient"
)

// deviceReply shares run's evidence projection while keeping the serial and
// Android v1 payloads (including their different exit-code semantics) intact.
type deviceReply struct {
	execution.Metadata
	Plan        *execution.Plan `json:"plan,omitempty"`
	Schema      string          `json:"schema_version"`
	Action      string          `json:"action"`
	Success     bool            `json:"success"`
	DryRun      bool            `json:"dry_run"`
	ErrorKind   string          `json:"error_kind,omitempty"`
	Error       string          `json:"error,omitempty"`
	Status      string          `json:"status"`
	Phase       string          `json:"phase"`
	Completion  string          `json:"completion"`
	AuditStatus string          `json:"audit_status"`
}

func newDeviceReply(c *sshclient.Config, schema, action string) deviceReply {
	r := deviceReply{
		Metadata: execution.NewMetadata(nil, c.ExecutionID),
		Schema:   schema, Action: action, DryRun: c.DryRun,
		Phase: execution.PhaseAdmission, Completion: execution.CompletionNotStarted,
		AuditStatus: "disabled",
	}
	r.Risk, r.Effects, _ = auditLocalManagementEffects(c)
	return r
}

// Dispatch alone does not establish whether a device accepted the operation.
func (r *deviceReply) dispatch(phase string) {
	r.Phase = phase
	r.Completion = execution.CompletionUnknown
}

func (r *deviceReply) observeCondition(kind string, matched bool, protocolOnly bool) {
	if r.DryRun || r.Completion == execution.CompletionNotStarted {
		return
	}
	status := "unknown"
	r.Verification = "unknown"
	if matched {
		status = "passed"
		if protocolOnly {
			r.Verification = "protocol_verified"
		} else {
			r.Verified = true
			r.Verification = "passed"
		}
	}
	// Never capture expected text, selectors, received bytes or screen data.
	r.Postconditions = []execution.Condition{{Kind: kind, Status: status}}
}

func (r *deviceReply) finish(c *sshclient.Config, audit *auditRecorder, err error) {
	code := 0
	r.Success = err == nil
	switch {
	case err != nil:
		code = -1
		r.Status = execution.StatusFailed
		r.Error = err.Error()
		c.ReportedErrorKind = r.ErrorKind
		c.ReportedError = c.Mode + " operation failed (" + r.ErrorKind + ")"
	case r.DryRun:
		r.Status = execution.StatusSkipped
	default:
		r.Status = execution.StatusSucceeded
		r.Phase = execution.PhaseComplete
		r.Completion = execution.CompletionCompleted
	}
	if r.Completion != execution.CompletionNotStarted {
		if r.Risk == execution.RiskRead {
			r.ChangeState = "unchanged"
			if len(r.Postconditions) == 0 {
				r.Verification = "not_required"
			}
		} else if r.Success && (r.Action == "add" || r.Action == "remove") {
			r.ChangeState = "changed"
		} else if r.Verification == "not_performed" && len(r.Postconditions) == 0 {
			r.Verification = "unsupported"
		}
	}
	r.ObserveContext(c.Context)
	if r.CancellationCause == "" {
		switch r.ErrorKind {
		case "timeout":
			r.CancellationCause = "deadline_exceeded"
		case "canceled", execution.ErrorKindCancelled:
			r.CancellationCause = execution.ErrorKindCancelled
		}
	}
	r.Finish(r.Status, r.Phase, r.Completion, code, r.ErrorKind)
	if audit != nil {
		audit.event.Metadata = r.Metadata
		audit.event.CancellationCause, audit.event.DeadlineScope = r.CancellationCause, r.DeadlineScope
		audit.event.Completion, audit.event.Phase = r.Completion, r.Phase
		audit.event.ExitCode = &code
		r.AuditStatus = "written"
		if audit.finish(c, err) != nil {
			r.AuditStatus = "failed"
		}
	}
}
