// Command demo-device connects outbound to the local synthetic MCP broker.
// It accepts only a marked disposable fixture under the operating-system
// temp directory, never real Documents or customer data.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demoowner"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

func main() {
	fixtureOnly := flag.Bool("create-fixture", false, "create a disposable synthetic fixture and exit")
	root := flag.String("root", "", "absolute path to a synthetic fixture under OS temp")
	ownerDir := flag.String("owner-dir", "", "temporary owner key folder containing pinned public key")
	url := flag.String("url", "ws://127.0.0.1:8092/devices/connect", "loopback demo broker address")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	if *fixtureOnly {
		if *root != "" || *ownerDir != "" {
			log.Fatal("-create-fixture cannot specify -root or -owner-dir")
		}
		d, err := demodevice.CreateFixture()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(d)
		return
	}
	if *root == "" || *ownerDir == "" {
		log.Fatal("-root synthetic fixture and -owner-dir are required")
	}
	id, err := demodevice.DemoIdentity(*root)
	if err != nil {
		log.Fatal(err)
	}
	public, err := demoowner.ReadOwnerPublic(*ownerDir)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := opauth.NewVerifier(public, id, nil)
	if err != nil {
		log.Fatal(err)
	}
	token := os.Getenv("DEVICEBRIDGE_DEMO_DEVICE_TOKEN")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := demodevice.RunWithReconnect(ctx, *url, token, *root, verifier); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
