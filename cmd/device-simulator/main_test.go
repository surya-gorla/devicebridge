package main

import "testing"

func TestOnlyLoopbackDeviceBrokerTargetsAllowed(t *testing.T) {
	for _, u := range []string{
		"ws://127.0.0.1:8090/devices/connect",
		"ws://localhost:8090/devices/connect",
		"ws://[::1]:8090/devices/connect",
	} {
		if !localBrokerURL(u) {
			t.Errorf("expected loopback target allowed: %s", u)
		}
	}
	for _, u := range []string{
		"wss://example.com/devices/connect",
		"ws://example.com/devices/connect",
		"ws://8.8.8.8/devices/connect",
		"ws://0.0.0.0:8090/devices/connect",
		"ws://127.0.0.1:8090/other",
		"ws://127.0.0.1:8090/devices/connect?cmd=run",
		"ws://127.0.0.1:8090/devices/connect#fragment",
		"ws://token@127.0.0.1:8090/devices/connect",
		"http://127.0.0.1:8090/devices/connect",
	} {
		if localBrokerURL(u) {
			t.Errorf("unsafe target accepted: %s", u)
		}
	}
}
