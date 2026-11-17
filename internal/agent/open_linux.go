package agent

import (
	"os"
	"syscall"
)

func openEntry(root *os.Root, name string) (*os.File, error) {
	// Avoid waiting for a FIFO writer before checking the descriptor's type.
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
