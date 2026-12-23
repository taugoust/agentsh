//go:build linux

package goalresource

func CurrentHostBootID() (string, error) { return hostBootID() }
