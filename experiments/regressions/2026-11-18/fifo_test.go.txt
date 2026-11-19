package agent

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestFIFOsRejectedWithoutWaitingForWriter(t *testing.T) {
	for _, operation := range []struct {
		name string
		run  func(*Files, string) error
		want error
	}{
		{"read", func(f *Files, name string) error { _, err := f.ReadFile(name); return err }, ErrNotRegular},
		{"list", func(f *Files, name string) error { _, err := f.ListDir(name); return err }, nil},
	} {
		for _, name := range []string{"pipe", "link"} {
			t.Run(operation.name+"/"+name, func(t *testing.T) {
				root := t.TempDir()
				pipe := filepath.Join(root, "pipe")
				if err := syscall.Mkfifo(pipe, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("pipe", filepath.Join(root, "link")); err != nil {
					t.Fatal(err)
				}
				f, err := OpenFiles(root, DefaultMaxReadBytes, DefaultMaxEntries)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				done := make(chan error, 1)
				go func() { done <- operation.run(f, name) }()
				select {
				case err := <-done:
					if err == nil || operation.want != nil && !errors.Is(err, operation.want) {
						t.Fatalf("FIFO was not rejected: %v", err)
					}
				case <-time.After(time.Second):
					// Release a blocking FIFO open so a regression leaves no reader behind.
					writer, err := os.OpenFile(pipe, os.O_RDWR|syscall.O_NONBLOCK, 0)
					if err != nil {
						t.Fatal(err)
					}
					defer writer.Close()
					select {
					case <-done:
					case <-time.After(2 * time.Second):
						t.Fatal("FIFO reader did not exit after cleanup writer connected")
					}
					t.Fatal("FIFO rejection waited for a writer")
				}
			})
		}
	}
}
