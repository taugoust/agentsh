//go:build !linux || !cgo

package signalrelay

import "errors"

// Install reports that the siginfo-aware relay needs Linux and cgo.
func Install() error {
	return errors.New("signal relay requires linux and cgo")
}

// Starting is a no-op without the relay.
func Starting() {}

// SetChild is a no-op without the relay.
func SetChild(int) {}
