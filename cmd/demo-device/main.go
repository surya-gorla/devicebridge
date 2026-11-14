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
)

func main() {
	fixtureOnly := flag.Bool("create-fixture", false, "create a disposable synthetic fixture and exit")
	root := flag.String("root", "", "absolute path to a synthetic fixture under OS temp")
	url := flag.String("url", "ws://127.0.0.1:8092/devices/connect", "loopback demo broker address")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	if *fixtureOnly {
		if *root != "" {
			log.Fatal("-create-fixture cannot be combined with -root")
		}
		d, err := demodevice.CreateFixture()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(d)
		return
	}
	if *root == "" {
		log.Fatal("-root synthetic fixture is required")
	}
	token := os.Getenv("DEVICEBRIDGE_DEMO_DEVICE_TOKEN")
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := demodevice.RunWithReconnect(ctx, *url, token, *root); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
