package runtimehost

import (
	"encoding/json"
	"math"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

type measurementLatency struct {
	Count    int     `json:"count"`
	MinMS    float64 `json:"min_ms"`
	MedianMS float64 `json:"median_ms"`
	P95MS    float64 `json:"p95_ms"`
	MaxMS    float64 `json:"max_ms"`
	MeanMS   float64 `json:"mean_ms"`
}

func measuredLatency(values []int64) measurementLatency {
	ordered := append([]int64(nil), values...)
	slices.Sort(ordered)
	var total int64
	for _, value := range ordered {
		total += value
	}
	n := len(ordered)
	median := float64(ordered[n/2])
	if n%2 == 0 {
		median = (float64(ordered[n/2-1]) + median) / 2
	}
	return measurementLatency{Count: n, MinMS: float64(ordered[0]) / 1e6, MedianMS: median / 1e6,
		P95MS: float64(ordered[int(math.Ceil(0.95*float64(n)))-1]) / 1e6,
		MaxMS: float64(ordered[n-1]) / 1e6, MeanMS: float64(total) / float64(n) / 1e6}
}

type measurementSample struct {
	Index                   int   `json:"index"`
	PermissionPreparationNS int64 `json:"permission_preparation_ns"`
	SubmitNS                int64 `json:"submit_ns"`
	TotalNS                 int64 `json:"total_ns"`
	IntrospectionCalls      int64 `json:"introspection_calls"`
}

// Opt-in, fixed-size acceptance observation, not a benchmark/load generator.
// The result file is created exclusively and contains no account IDs, paths,
// tokens, grants, operation IDs or file contents. The caller separately pins
// its exact source and can capture process CPU/RSS around the compiled test.
func TestMeasurePrivateRuntimeSequential(t *testing.T) {
	if os.Getenv("DEVICEBRIDGE_MEASURE_PRIVATE_RUNTIME") != "1" {
		t.Skip("explicit bounded private-runtime measurement was not selected")
	}
	if runtime.GOOS != "linux" {
		t.Skip("this measurement profile is the Linux ephemeral-key control")
	}
	filename := os.Getenv("DEVICEBRIDGE_MEASUREMENT_OUTPUT")
	if !canonicalPath(filename) {
		t.Fatal("measurement requires an explicit new absolute JSON output file")
	}
	if _, err := os.Lstat(filename); !os.IsNotExist(err) {
		t.Fatal("measurement output must not replace an existing file")
	}
	h, client := newOwnerClientRuntime(t)
	h.startDevice(t)
	const count = 16
	samples := make([]measurementSample, 0, count)
	preparation := make([]int64, 0, count)
	submit := make([]int64, 0, count)
	total := make([]int64, 0, count)
	var first ownerclient.SubmitRequest
	var before, completed, finished runtime.MemStats
	runtime.ReadMemStats(&before)
	goroutinesBefore := runtime.NumGoroutine()
	providerBefore := h.provider.calls.Load()
	started := time.Now()
	for index := range count {
		callStart := time.Now()
		request := ownerRequest(t, h)
		prepared := time.Now()
		if index == 0 {
			first = request
		}
		providerCalls := h.provider.calls.Load()
		result, err := ownerSubmit(t, client, h.ownerToken, request)
		returned := time.Now()
		ownerRead(t, result, err, request.OperationID)
		sample := measurementSample{Index: index + 1, PermissionPreparationNS: prepared.Sub(callStart).Nanoseconds(),
			SubmitNS: returned.Sub(prepared).Nanoseconds(), TotalNS: returned.Sub(callStart).Nanoseconds(),
			IntrospectionCalls: h.provider.calls.Load() - providerCalls}
		samples = append(samples, sample)
		preparation = append(preparation, sample.PermissionPreparationNS)
		submit = append(submit, sample.SubmitNS)
		total = append(total, sample.TotalNS)
	}
	completedDuration := time.Since(started)
	providerCompleted := h.provider.calls.Load()
	runtime.ReadMemStats(&completed)
	duplicateStart := time.Now()
	duplicate, err := ownerSubmit(t, client, h.ownerToken, first)
	duplicateDuration := time.Since(duplicateStart)
	if err != nil || !duplicate.Duplicate || duplicate.Content != nil || duplicate.Bytes != nil || duplicate.Entries != nil ||
		duplicate.Operation == nil || duplicate.Operation.State != operationlog.Completed {
		t.Fatal("measurement duplicate was not a metadata-only completed outcome")
	}
	providerDuplicate := h.provider.calls.Load()
	statusStart := time.Now()
	status, err := ownerStatus(t, client, h.ownerToken, h.enrolled.DeviceID, first.OperationID)
	statusDuration := time.Since(statusStart)
	if err != nil || status.State != operationlog.Completed || status.ID != first.OperationID {
		t.Fatal("measurement status did not recover the completed operation")
	}
	providerStatus := h.provider.calls.Load()
	runtime.ReadMemStats(&finished)
	goroutinesAfter := runtime.NumGoroutine()
	h.stopDevice(t)
	consumed := h.consumed(t)
	if consumed != count {
		t.Fatal("measurement completed/duplicate/status accounting did not match sixteen grants")
	}
	data := map[string]any{
		"schema": 1, "kind": "private-runtime-bounded-sequential-observation",
		"go_version": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"gomaxprocs": runtime.GOMAXPROCS(0), "gomemlimit": os.Getenv("GOMEMLIMIT"),
		"profile":              "loopback HTTPS and WSS; fixture introspection; Linux ephemeral signing keys",
		"completed_operations": count, "duplicate_requests": 1, "status_requests": 1,
		"consumed_owner_grants": consumed, "content_bytes_per_completed_operation": 46,
		"completed_loop_wall_ns":         completedDuration.Nanoseconds(),
		"permission_preparation_latency": measuredLatency(preparation), "submit_latency": measuredLatency(submit), "total_operation_latency": measuredLatency(total),
		"duplicate_latency_ns": duplicateDuration.Nanoseconds(), "status_latency_ns": statusDuration.Nanoseconds(),
		"provider_introspection_calls": map[string]int64{"completed": providerCompleted - providerBefore,
			"duplicate": providerDuplicate - providerCompleted, "status": providerStatus - providerDuplicate},
		"go_allocations": map[string]any{
			"completed_total_alloc_bytes": completed.TotalAlloc - before.TotalAlloc, "completed_mallocs": completed.Mallocs - before.Mallocs,
			"all_three_phases_total_alloc_bytes": finished.TotalAlloc - before.TotalAlloc, "all_three_phases_mallocs": finished.Mallocs - before.Mallocs,
			"heap_alloc_bytes_before": before.HeapAlloc, "heap_alloc_bytes_after": finished.HeapAlloc,
			"goroutines_before": goroutinesBefore, "goroutines_after": goroutinesAfter,
		},
		"samples": samples,
		"scope": []string{
			"Setup/enrollment/readiness are excluded from latency and allocation windows; no warmup call is discarded.",
			"Permission preparation includes random operation ID generation, public-key copying and owner-grant signing.",
			"Each Submit and Status includes ownerclient creating a fresh official SDK session; HTTP/TLS connection reuse remains enabled.",
			"Process-wide Go allocations include concurrent service/provider work and test bookkeeping; heap values are not RSS.",
			"Exactly sixteen sequential 46-byte fixture reads plus one duplicate and one status; no concurrency, load, capacity or production cost claim.",
			"Synthetic provider and programmatic acknowledgement; no real login/human consent, native Windows run or customer traffic.",
			"Record the exact source pin and any process CPU/RSS separately in the caller's execution record.",
		},
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		t.Fatal("measurement JSON encoding failed")
	}
	encoded = append(encoded, '\n')
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("measurement output was not created exclusively")
	}
	n, writeErr := file.Write(encoded)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || n != len(encoded) || syncErr != nil || closeErr != nil {
		t.Fatal("measurement output did not complete durably")
	}
	t.Log("wrote bounded metadata-only measurement JSON to the explicitly selected new file")
}
