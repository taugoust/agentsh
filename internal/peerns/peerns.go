// Package peerns tells whether the peer of a Unix socket connection runs in
// a deeper pid namespace than this process. Every strict command jail does,
// so agentsh listeners that serve or forward the supervisor API use it to
// refuse jailed commands.
package peerns

// Verdict says whether a Unix socket peer may use the endpoint.
type Verdict struct {
	Refused bool
	Reason  string
}

// Options tune the classification.
type Options struct {
	// AllowNested accepts peers in a deeper pid namespace, for example
	// clients in a flatpak or bubblewrap terminal or a container. It also
	// accepts strict command jails, so it removes this boundary for them.
	AllowNested bool
}

func refused(reason string) Verdict {
	return Verdict{Refused: true, Reason: reason}
}
