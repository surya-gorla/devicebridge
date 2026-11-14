package main

import (
	"net/http/httptest"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/gateway"
)

func TestLoopbackTargets(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8080/mcp",
		"http://localhost:8081/mcp",
		"http://[::1]:8080/mcp",
	}
	for _, target := range valid {
		if err := validateTarget(target, false); err != nil {
			t.Errorf("%q should be permitted: %v", target, err)
		}
	}
	invalid := []string{
		"https://external.example/mcp",
		"http://0.0.0.0:8080/mcp",
		"http://127.0.0.1:8080/admin",
		"file:///etc/passwd",
		"http://user:secret@localhost:8080/mcp",
	}
	for _, target := range invalid {
		if err := validateTarget(target, false); err == nil {
			t.Errorf("%q should be rejected", target)
		}
	}
}

func TestPercentiles(t *testing.T) {
	data := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if got := percentile(data, 0.5); got != 5 {
		t.Fatalf("p50 got %f", got)
	}
	if got := percentile(data, 0.95); got != 10 {
		t.Fatalf("p95 got %f", got)
	}
	if got := percentile(nil, 0.95); got != 0 {
		t.Fatalf("empty sample got %f", got)
	}
}

func TestLocalRateControlledRun(t *testing.T) {
	server := httptest.NewServer(gateway.NewHandler())
	defer server.Close()
	result := run(server.URL+"/mcp", 10, 1, 2)
	if result.Completed < 5 || result.Completed > 12 {
		t.Fatalf("expected about ten successful requests: %+v", result)
	}
	if result.Failed != 0 || result.Dropped != 0 {
		t.Fatalf("unexpected failures: %+v", result)
	}
}
