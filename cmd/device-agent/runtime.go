package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/runtimehost"
)

func runPrivateDevice(args []string) error {
	if len(args) == 0 {
		return runtimehost.ErrDevice
	}
	if args[0] == "prepare-workspace" {
		if len(args) != 1 {
			return runtimehost.ErrDevice
		}
		root, err := demodevice.CreateFixture()
		if err != nil {
			return runtimehost.ErrDevice
		}
		identity, err := demodevice.DemoIdentity(root)
		if err != nil {
			return runtimehost.ErrDevice
		}
		// Deliberate operator output for the newly created disposable fixture.
		// No account, key, enrollment or permission is created by this command.
		return json.NewEncoder(os.Stdout).Encode(map[string]string{
			"profile": "disposable-test-workspace", "workspace_directory": root, "workspace_id": identity.Workspace,
		})
	}
	values := map[string]string{}
	for i := 1; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "--") {
			return runtimehost.ErrDevice
		}
		key, value, inline := strings.Cut(strings.TrimPrefix(args[i], "--"), "=")
		if key != "config" && key != "acknowledge" || values[key] != "" {
			return runtimehost.ErrDevice
		}
		if !inline {
			i++
			if i >= len(args) {
				return runtimehost.ErrDevice
			}
			value = args[i]
		}
		if value == "" {
			return runtimehost.ErrDevice
		}
		values[key] = value
	}
	if values["config"] == "" || args[0] == "run" && len(values) != 1 || args[0] == "init-runtime" &&
		(len(values) != 2 || values["acknowledge"] != "bind-this-enrolled-device-and-owner") {
		return runtimehost.ErrDevice
	}
	cfg, err := runtimehost.LoadDeviceConfig(values["config"])
	if err != nil {
		return err
	}
	if args[0] == "init-runtime" {
		if err := runtimehost.InitializeDeviceState(cfg); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]bool{"private_device_state_initialized": true})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = runtimehost.RunDevice(ctx, cfg)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

const privateUsage = `DeviceBridge device commands

device-agent prepare-workspace
device-agent init-runtime --config ABSOLUTE_PRIVATE_CONFIG --acknowledge bind-this-enrolled-device-and-owner
device-agent run --config ABSOLUTE_PRIVATE_CONFIG
device-agent -root ABSOLUTE_DIRECTORY -read RELATIVE_FILE
device-agent -root ABSOLUTE_DIRECTORY -list RELATIVE_DIRECTORY

prepare-workspace creates a new marked disposable test directory under the OS
temporary directory and reports its public workspace ID. It does not select an
existing personal directory, enroll a device, initialize keys or issue permission.
init-runtime binds new durable permission state to an already enrolled Windows
identity and owner pin. run opens existing state and stays in the foreground.
The private network profile accepts only the marked disposable workspace.
The separate -root utility performs one explicit local read or listing.
`
