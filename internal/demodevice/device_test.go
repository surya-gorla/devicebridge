package demodevice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/opauth"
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

func TestRunDeniesNoVerifierNoTokenExternalHostOrBadRoot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := opauth.Identity{
		Tenant: "demo-tenant", Owner: "demo-owner",
		Device: "demo-device", Workspace: "ws-0123456789abcdef0123456789abcdef",
	}
	memoryVerifier, err := opauth.NewVerifier(pub, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	privateDir, err := os.MkdirTemp(t.TempDir(), "private-state-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := opauth.OpenBoltReplayStore(filepath.Join(privateDir, "permissions.db"), pub, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	verifier, err := opauth.NewDurableVerifier(pub, identity, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("z", 40)
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", token, "/", memoryVerifier); err == nil {
		t.Fatal("device accepted memory-only verifier")
	}
	if err := RunWithReconnect(ctx, "ws://127.0.0.1:8092/devices/connect", token, "/", memoryVerifier); err == nil {
		t.Fatal("reconnecting device accepted memory-only verifier")
	}
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", token, "/", nil); err == nil {
		t.Fatal("missing owner verifier accepted")
	}
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", "short", "/", verifier); err == nil {
		t.Fatal("weak connection credential accepted")
	}
	if err := Run(ctx, "ws://evil.example:8092/devices/connect", token, "/", verifier); err == nil {
		t.Fatal("external broker accepted")
	}
	if err := Run(ctx, "ws://127.0.0.1:8092/devices/connect", token, "/", verifier); err == nil {
		t.Fatal("unmarked root accepted")
	}
}

func TestSyntheticFixturesHaveDifferentWorkspaceIDs(t *testing.T) {
	first, err := CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(first)
	second, err := CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(second)
	a, err := DemoIdentity(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DemoIdentity(second)
	if err != nil {
		t.Fatal(err)
	}
	if a.Workspace == b.Workspace {
		t.Fatal("independent fixtures received identical IDs")
	}
	if a.Tenant != b.Tenant || a.Owner != b.Owner {
		t.Fatal("unexpected tenant identifiers")
	}
	if err := os.WriteFile(filepath.Join(first, WorkspaceIDFile), []byte("tampered\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DemoIdentity(first); err == nil {
		t.Fatal("accepted tampered workspace ID")
	}
}

func TestSyntheticMetadataSymlinkCannotEscapeRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink privileges vary")
	}
	fixture, err := CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fixture)
	outside := t.TempDir()
	external := filepath.Join(outside, "marker.txt")
	if err := os.WriteFile(external, []byte(MarkerContent), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(fixture, MarkerFile)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFixture(fixture); err == nil {
		t.Fatal("accepted fixture marker symlink outside allowed folder")
	}
}
