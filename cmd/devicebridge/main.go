// Command devicebridge runs the explicitly configured private TLS service.
// It creates no identity provider, certificate, account, owner key or daemon.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/surya-gorla/devicebridge/internal/runtimehost"
)

var errUsage = errors.New("invalid arguments; run devicebridge help")

const usage = `DeviceBridge private TLS runtime

devicebridge config-directory --path ABSOLUTE_NEW_DIRECTORY
devicebridge import-file --directory PRIVATE_DIRECTORY --name FILE --source ABSOLUTE_INPUT
devicebridge init --config ABSOLUTE_PRIVATE_CONFIG
devicebridge serve --config ABSOLUTE_PRIVATE_CONFIG

Supply real provider policy and trusted TLS material in the private profile.
init provisions new durable state once. serve opens existing state only.
The service stays on literal loopback. The device runtime uses a separately
enrolled Windows identity and a marked disposable workspace; each operation
also needs a separate explicit owner approval. No public release is enabled.
`

func options(args []string, allowed ...string) (map[string]string, error) {
	known := map[string]bool{}
	for _, key := range allowed {
		known[key] = true
	}
	values := map[string]string{}
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "--") {
			return nil, errUsage
		}
		key, value, inline := strings.Cut(strings.TrimPrefix(args[i], "--"), "=")
		if !known[key] || values[key] != "" {
			return nil, errUsage
		}
		if !inline {
			i++
			if i >= len(args) {
				return nil, errUsage
			}
			value = args[i]
		}
		if value == "" {
			return nil, errUsage
		}
		values[key] = value
	}
	if len(values) != len(known) {
		return nil, errUsage
	}
	return values, nil
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		_, err := io.WriteString(out, usage)
		return err
	}
	switch args[0] {
	case "config-directory":
		values, err := options(args[1:], "path")
		if err != nil {
			return err
		}
		if err := runtimehost.InitializeConfigDirectory(values["path"]); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]bool{"private_directory_created": true})
	case "import-file":
		values, err := options(args[1:], "directory", "name", "source")
		if err != nil {
			return err
		}
		if err := runtimehost.ImportPrivateFile(values["source"], values["directory"], values["name"]); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]bool{"private_file_created": true})
	case "init", "serve":
		values, err := options(args[1:], "config")
		if err != nil {
			return err
		}
		cfg, err := runtimehost.LoadConfig(values["config"])
		if err != nil {
			return err
		}
		if args[0] == "init" {
			if err := runtimehost.InitializeState(cfg); err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]bool{"runtime_state_initialized": true})
		}
		host, err := runtimehost.Start(ctx, cfg)
		if err != nil {
			return err
		}
		defer host.Close()
		if err := json.NewEncoder(out).Encode(map[string]string{"state": "serving_private_tls", "account_authentication": "required_for_each_request"}); err != nil {
			return err
		}
		err = host.Wait(ctx)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	default:
		return errUsage
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "devicebridge:", err)
		os.Exit(1)
	}
}
