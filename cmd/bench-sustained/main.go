// Command bench-sustained runs bounded, rate-controlled MCP benchmark traffic.
// It uses the same JSON-RPC request and response shape for Go and Rust.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type sample struct {
	latency time.Duration
}

type report struct {
	Target         string  `json:"target"`
	Rate           int     `json:"requested_rps"`
	Expected       int     `json:"expected_requests"`
	SchedulingSecs float64 `json:"scheduling_seconds"`
	Seconds        int     `json:"requested_seconds"`
	Workers        int     `json:"workers"`
	Sent           int64   `json:"sent"`
	Completed      int64   `json:"completed"`
	Failed         int64   `json:"failed"`
	Dropped        int64   `json:"dropped"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	CompletedRPS   float64 `json:"completed_rps"`
	P50MS          float64 `json:"p50_ms"`
	P95MS          float64 `json:"p95_ms"`
	P99MS          float64 `json:"p99_ms"`
}

func validateTarget(raw string, allowRemote bool) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return errors.New("invalid benchmark URL")
	}
	if u.Path != "/mcp" {
		return errors.New("only the /mcp endpoint can be benchmarked")
	}
	ip := net.ParseIP(u.Hostname())
	if !allowRemote && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return errors.New("non-loopback target requires -allow-remote")
	}
	return nil
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	position := int(math.Ceil(p*float64(len(values)))) - 1
	if position < 0 {
		position = 0
	}
	if position >= len(values) {
		position = len(values) - 1
	}
	return values[position]
}

func run(target string, rate, seconds, workers int) report {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        workers * 2,
			MaxIdleConnsPerHost: workers * 2,
			MaxConnsPerHost:     workers * 2,
			IdleConnTimeout:     10 * time.Second,
		},
	}
	jobs := make(chan int, workers*2)
	latencies := make(chan sample, rate*seconds)
	var sent, failed, dropped int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				body, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0", "id": id, "method": "tools/list",
				})
				req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
				if err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				start := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				bounded, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				var value struct {
					ID     json.RawMessage `json:"id"`
					Result json.RawMessage `json:"result"`
					Error  json.RawMessage `json:"error"`
				}
				if err != nil || resp.StatusCode != http.StatusOK ||
					json.Unmarshal(bounded, &value) != nil ||
					string(value.ID) != fmt.Sprint(id) ||
					len(value.Result) == 0 || string(value.Error) != "" {
					atomic.AddInt64(&failed, 1)
					continue
				}
				latencies <- sample{latency: time.Since(start)}
			}
		}()
	}

	// Schedule in 5 ms batches to avoid relying on sub-millisecond
	// timer ticks for local 500-2000 RPS tests. Track scheduler lag separately:
	// an overloaded load generator is NOT proof of gateway saturation.
	const ticksPerSecond = 200
	ticker := time.NewTicker(time.Second / ticksPerSecond)
	defer ticker.Stop()
	start := time.Now()
	issued := 0
	for tick := 1; tick <= seconds*ticksPerSecond; tick++ {
		<-ticker.C
		goal := rate * tick / ticksPerSecond
		for issued < goal {
			issued++
			select {
			case jobs <- issued:
				atomic.AddInt64(&sent, 1)
			default:
				atomic.AddInt64(&dropped, 1)
			}
		}
	}
	schedulingSeconds := time.Since(start).Seconds()
	close(jobs)
	wg.Wait()
	close(latencies)

	values := make([]float64, 0, rate*seconds)
	for v := range latencies {
		values = append(values, float64(v.latency.Microseconds())/1000)
	}
	sort.Float64s(values)
	elapsed := time.Since(start).Seconds()
	completed := int64(len(values))
	return report{
		Target: target, Rate: rate, Expected: rate * seconds, SchedulingSecs: schedulingSeconds, Seconds: seconds, Workers: workers,
		Sent: sent, Completed: completed, Failed: failed, Dropped: dropped,
		ElapsedSeconds: elapsed,
		CompletedRPS:   float64(completed) / elapsed,
		P50MS:          percentile(values, 0.50),
		P95MS:          percentile(values, 0.95),
		P99MS:          percentile(values, 0.99),
	}
}

// Even a user opting into a remote target cannot exceed the 200-RPS provider
// safety ceiling. Higher-rate mode is permitted ONLY for local loopback tests.
func validateLimits(rate, seconds, workers int, allowRemote bool) error {
	maxRate := 2000
	if allowRemote {
		maxRate = 200
	}
	if rate < 1 || rate > maxRate || seconds < 1 || seconds > 120 ||
		workers < 1 || workers > 100 || rate*seconds > 24000 {
		return errors.New("benchmark rate/duration/worker safety limits exceeded")
	}
	return nil
}

func main() {
	target := flag.String("url", "http://127.0.0.1:8080/mcp", "MCP endpoint")
	rate := flag.Int("rate", 25, "target operations per second, max 2000 on loopback; max 200 if -allow-remote")
	seconds := flag.Int("seconds", 10, "test duration, max 120")
	workers := flag.Int("workers", 20, "concurrent workers, max 100")
	allowRemote := flag.Bool("allow-remote", false, "explicitly allow external target after provider approval")
	flag.Parse()

	if err := validateLimits(*rate, *seconds, *workers, *allowRemote); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := validateTarget(*target, *allowRemote); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	r := run(*target, *rate, *seconds, *workers)
	if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if r.Failed != 0 || r.Dropped != 0 || r.SchedulingSecs > float64(*seconds)*1.05 {
		os.Exit(1)
	}
}
