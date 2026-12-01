package api

import "github.com/agentsh/agentsh/internal/piprotocol"

const maxPiProtocolRelevantLineBytes = piprotocol.MaxRelevantLineBytes

// piProtocolReducer preserves the API's private outcome types while sharing
// the stream reducer with host-side subagents.
type piProtocolReducer struct {
	*piprotocol.Reducer
}

func newPiProtocolReducer() *piProtocolReducer {
	return &piProtocolReducer{Reducer: piprotocol.NewReducer()}
}

func (r *piProtocolReducer) outcome() subagentProtocolOutcome {
	outcome := r.Outcome()
	var diagnostics []subagentProtocolDiagnostic
	for _, diagnostic := range outcome.Diagnostics {
		diagnostics = append(diagnostics, subagentProtocolDiagnostic{
			Kind:  diagnostic.Kind,
			Event: diagnostic.Event,
			Bytes: diagnostic.Bytes,
		})
	}
	return subagentProtocolOutcome{
		Final:        outcome.Final,
		Completed:    outcome.Completed,
		FailureKind:  subagentFailureKind(outcome.FailureKind),
		StopReason:   outcome.StopReason,
		ErrorMessage: outcome.ErrorMessage,
		Settled:      outcome.Settled,
		Diagnostics:  diagnostics,
	}
}

func parsePiSubagentProtocol(stdout string) subagentProtocolOutcome {
	reducer := newPiProtocolReducer()
	_, _ = reducer.Write([]byte(stdout))
	return reducer.outcome()
}
