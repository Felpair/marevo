//go:build !linux

package tun

// Open is not implemented outside Linux yet; the binaries still build on
// macOS for development, but the tunnel runs in Linux VMs.
func Open(Config) (Device, error) { return nil, ErrUnsupported }
