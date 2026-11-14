// Command demo-device is a synthetic, loopback-only file agent.
// It requires explicitly enrolled on-disk permission state before starting;
// it refuses to recreate missing, corrupt, revoked or mismatched permission
// records. This is not real customer pairing, OAuth or consent UI.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demoowner"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

func main() {
	fixtureOnly := flag.Bool("create-fixture", false, "create disposable file fixture and exit")
	initState := flag.Bool("init-state", false, "explicitly enroll NEW private permission database and exit")
	revokeState := flag.Bool("revoke-state", false, "persist local owner revocation while device is stopped")
	root := flag.String("root", "", "absolute synthetic file fixture under OS temp")
	ownerDir := flag.String("owner-dir", "", "temporary owner key folder containing pinned public key")
	stateDir := flag.String("state-dir", "", "private synthetic on-disk permission state directory")
	endpoint := flag.String("url", "ws://127.0.0.1:8092/devices/connect", "loopback demo broker")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	if *fixtureOnly {
		if *initState || *revokeState || *root != "" || *ownerDir != "" || *stateDir != "" {
			log.Fatal("-create-fixture cannot be combined with other options")
		}
		dir, err := demodevice.CreateFixture()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(dir)
		return
	}
	if *initState && *revokeState {
		log.Fatal("cannot initialize and revoke at the same time")
	}
	if *root == "" || *ownerDir == "" {
		log.Fatal("-root synthetic fixture and -owner-dir owner public key are required")
	}
	identity, err := demodevice.DemoIdentity(*root)
	if err != nil {
		log.Fatal(err)
	}
	pub, err := demoowner.ReadOwnerPublic(*ownerDir)
	if err != nil {
		log.Fatal(err)
	}
	if *initState {
		if *stateDir != "" {
			log.Fatal("-init-state must not specify an existing state directory")
		}
		dir, err := demodevice.CreateStateDir()
		if err != nil {
			log.Fatal(err)
		}
		newStore, err := opauth.OpenBoltReplayStore(filepath.Join(dir, demodevice.StateDatabaseFile), pub, identity)
		if err != nil {
			_ = os.RemoveAll(dir)
			log.Fatal(err)
		}
		if err := newStore.Close(); err != nil {
			log.Fatal(err)
		}
		fmt.Println(dir)
		return
	}
	if *stateDir == "" {
		log.Fatal("-state-dir from explicit -init-state is required")
	}
	path, err := demodevice.ValidateStateDir(*stateDir)
	if err != nil {
		log.Fatal(err)
	}
	store, err := opauth.OpenExistingBoltReplayStore(
		filepath.Join(path, demodevice.StateDatabaseFile), pub, identity,
	)
	if err != nil {
		log.Fatal("permission history unavailable or mismatched: ", err)
	}
	defer store.Close()
	if *revokeState {
		if err := store.Revoke(); err != nil {
			log.Fatal("cannot persist owner revocation: ", err)
		}
		fmt.Println("SYNTHETIC_DEVICE_OWNER_REVOCATION_PERSISTED")
		return
	}
	verifier, err := opauth.NewDurableVerifier(pub, identity, nil, store)
	if err != nil {
		log.Fatal(err)
	}
	if _, revoked, err := store.State(); err != nil || revoked {
		log.Fatal("device refuses to connect: permission state unavailable or revoked")
	}
	token := os.Getenv("DEVICEBRIDGE_DEMO_DEVICE_TOKEN")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := demodevice.RunWithReconnect(ctx, *endpoint, token, *root, verifier); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
