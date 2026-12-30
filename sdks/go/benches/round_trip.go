// Command benches measures the round trip of a decision between Go and the
// gateway, which is another process.
//
//	AGENTTAINT_BIN=$PWD/../../target/release go run ./benches
//
// It prints p50 and p99 and fails when p99 misses the target. The same as
// crates/gateway/benches/sdk.rs for Rust.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	agenttaint "agenttaint"
)

const target = 10 * time.Millisecond

func measure(count int) ([]time.Duration, error) {
	folder, err := os.MkdirTemp("", "")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(folder)
	program, err := agenttaint.FindProgram("agenttaint-gateway")
	if err != nil {
		return nil, err
	}
	home, socket := filepath.Join(folder, "g"), filepath.Join(folder, "s")
	if err := exec.Command(program, "init", home).Run(); err != nil {
		return nil, err
	}
	config, options := filepath.Join(home, "agenttaint.json"), agenttaint.Options{Task: "Pay DE99GOOD"}
	listener, err := agenttaint.ServeInterceptors(config, socket, options)
	if err != nil {
		return nil, err
	}
	defer listener.Close()

	guard := agenttaint.NewInterceptor(socket)
	payment := agenttaint.Action{
		Operation: agenttaint.MCPTool, Target: "sql.pay",
		Arguments: map[string]string{"account": "DE99GOOD", "note": "rent"},
		Kinds:     map[string]agenttaint.ArgumentKind{"account": "opaque"},
	}
	times := make([]time.Duration, count)
	for i := range times {
		var checked map[string]string
		started := time.Now()
		err := guard.Decide(context.Background(), payment, &checked)
		times[i] = time.Since(started)
		if err != nil {
			return nil, err
		}
	}
	return times, nil
}

func main() {
	count := 3_000
	if _, short := os.LookupEnv("AGENTTAINT_BENCH_SHORT"); short {
		count = 300
	}
	times, err := measure(count)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	slices.Sort(times)
	ms := func(d time.Duration) string { return fmt.Sprintf("%.3f ms", d.Seconds()*1e3) }
	p99 := times[count*99/100]
	fmt.Printf("%d decisions, Go: p50 %s, p99 %s, max %s\n",
		count, ms(times[count/2]), ms(p99), ms(times[count-1]))
	verdict := "met"
	if p99 > target {
		verdict = "MISSED"
	}
	fmt.Printf("target: %-40s%16s%18s  %s\n", "SDK round trip, Go, p99", ms(p99), "<= "+ms(target), verdict)
	if p99 > target {
		os.Exit(1)
	}
}
