package main

import "testing"

func TestLoopbackOnlyListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8082", "[::1]:8082", "localhost:8082"} {
		if !loopbackAddress(addr) {
			t.Errorf("expected local %s", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:8082", "[::]:8082", "8.8.8.8:8082", "evil.example:8082", "127.0.0.1", "127.0.0.1:", ""} {
		if loopbackAddress(addr) {
			t.Errorf("accepted non-loopback/invalid %q", addr)
		}
	}
}
