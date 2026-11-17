//go:build !linux

package agent

import "os"

func openEntry(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
