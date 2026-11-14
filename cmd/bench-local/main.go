// Command bench-local makes bounded MCP requests to an explicitly permitted target.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	target := flag.String("url", "http://127.0.0.1:8080/mcp", "MCP endpoint")
	total := flag.Int("requests", 200, "request count (max 10000)")
	concurrency := flag.Int("concurrency", 10, "workers (max 100)")
	remote := flag.Bool("allow-remote", false, "explicitly authorize non-loopback target")
	flag.Parse()
	if *total < 1 || *total > 10000 || *concurrency < 1 || *concurrency > 100 {
		fmt.Fprintln(os.Stderr, "unsafe benchmark limits")
		os.Exit(2)
	}
	parsed, err := url.Parse(*target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		fmt.Fprintln(os.Stderr, "invalid url")
		os.Exit(2)
	}
	host := parsed.Hostname()
	ip := net.ParseIP(host)
	if !*remote && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		fmt.Fprintln(os.Stderr, "remote targets require -allow-remote")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	tasks := make(chan int)
	latency := make(chan time.Duration, *total)
	var failed int64
	var wg sync.WaitGroup
	start := time.Now()
	for range *concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range tasks {
				payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/list"})
				begin := time.Now()
				req, err := http.NewRequest(http.MethodPost, *target, bytes.NewReader(payload))
				if err == nil {
					req.Header.Set("Content-Type", "application/json")
					req.Header.Set("Accept", "application/json, text/event-stream")
				}
				var resp *http.Response
				if err == nil {
					resp, err = client.Do(req)
				}
				if err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				var decoded struct {
					Result any `json:"result"`
					Error  any `json:"error"`
				}
				if resp.StatusCode != 200 || readErr != nil || json.Unmarshal(body, &decoded) != nil || decoded.Result == nil || decoded.Error != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				latency <- time.Since(begin)
			}
		}()
	}
	for i := 0; i < *total; i++ {
		tasks <- i + 1
	}
	close(tasks)
	wg.Wait()
	close(latency)
	samples := make([]float64, 0, *total)
	for d := range latency {
		samples = append(samples, float64(d.Microseconds())/1000)
	}
	sort.Float64s(samples)
	duration := time.Since(start).Seconds()
	pct := func(p float64) float64 {
		if len(samples) == 0 {
			return 0
		}
		i := int(float64(len(samples)-1) * p)
		return samples[i]
	}
	fmt.Printf("target=%s requests=%d ok=%d failed=%d duration=%.3fs throughput=%.2f RPS p50=%.2fms p95=%.2fms p99=%.2fms\n",
		parsed.Host, *total, len(samples), failed, duration, float64(len(samples))/duration, pct(.50), pct(.95), pct(.99))
	if failed > 0 {
		os.Exit(1)
	}
}
