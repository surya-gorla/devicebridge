package demodevice

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestOnlyMarkedTemporaryFixtureMayBeRead(t *testing.T) {
	fixture, err := CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fixture)
	if _, err := ValidateFixture(fixture); err != nil {
		t.Fatalf("valid synthetic fixture rejected: %v", err)
	}
	// A real documents directory, even if it exists, is never an allowed root.
	if _, err := ValidateFixture(t.TempDir()); err == nil {
		t.Fatal("unmarked directory accepted")
	}
	if _, err := ValidateFixture(""); err == nil {
		t.Fatal("empty root accepted")
	}
	if _, err := ValidateFixture("."); err == nil {
		t.Fatal("relative root accepted")
	}
	if err := os.Remove(filepath.Join(fixture, MarkerFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFixture(fixture); err == nil {
		t.Fatal("fixture without marker accepted")
	}
}

func TestRootSymlinkCannotBypassTempFixtureGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows may require symlink privilege")
	}
	fixture, err := CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fixture)
	outside := t.TempDir()
	alias := filepath.Join(fixture, "alias")
	if err := os.Symlink(outside, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFixture(alias); err == nil {
		t.Fatal("root escaping temp via symlink accepted")
	}
}

func TestDemoURLRefusesExternalTargets(t *testing.T) {
	for _, u := range []string{
		"ws://127.0.0.1:8092/devices/connect",
		"ws://[::1]:8092/devices/connect",
		"ws://localhost:8092/devices/connect",
	} {
		if !ValidDemoURL(u) {
			t.Errorf("valid local URL rejected %q", u)
		}
	}
	for _, u := range []string{
		"ws://evil.example:8092/devices/connect",
		"wss://localhost:8092/devices/connect",
		"ws://0.0.0.0:8092/devices/connect",
		"ws://127.0.0.1:8092/command",
		"ws://localhost:8092/devices/connect?command=run",
		"ws://localhost:8092/devices/connect#fragment",
		"ws://token@localhost:8092/devices/connect",
	} {
		if ValidDemoURL(u) {
			t.Errorf("unsafe URL accepted: %q", u)
		}
	}
}

func TestRunDeniesNoTokenOrBadRootBeforeAnyConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", "short", "/"); err == nil {
		t.Fatal("weak credential accepted")
	}
	if err := Run(ctx, "ws://evil.example:8092/devices/connect", strings.Repeat("z", 40), "/"); err == nil {
		t.Fatal("external target accepted")
	}
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", strings.Repeat("z", 40), "/"); err == nil {
		t.Fatal("unmarked root accepted")
	}
}
