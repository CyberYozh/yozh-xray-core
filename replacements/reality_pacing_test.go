package replacements_test

import (
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/xtls/reality"
)

func TestTheBucketIsTheForksOwn(t *testing.T) {
	// Test binaries carry no module list, so ask the go command.
	out, err := exec.Command("go", "list", "-m", "-json", "github.com/juju/ratelimit").Output()
	if err != nil {
		t.Fatalf("go list failed: %v", err)
	}
	var module struct {
		Replace *struct{ Path string }
	}
	if err := json.Unmarshal(out, &module); err != nil {
		t.Fatalf("cannot read the go list output: %v", err)
	}
	if module.Replace == nil || module.Replace.Path != "./replacements/ratelimit" {
		t.Fatalf("github.com/juju/ratelimit is not replaced by ./replacements/ratelimit: %s", out)
	}
}

func TestRealityFallbackIsPacedByTheBucket(t *testing.T) {
	const (
		total     = 8 << 20
		chunkSize = 32 << 10
		rate      = 4 << 20
	)
	writerEnd, readerEnd := net.Pipe()
	defer writerEnd.Close()
	defer readerEnd.Close()

	go func() {
		chunk := make([]byte, chunkSize)
		for sent := 0; sent < total; sent += chunkSize {
			if _, err := writerEnd.Write(chunk); err != nil {
				return
			}
		}
		writerEnd.Close()
	}()

	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		limited := reality.NewRatelimitedConn(readerEnd, &reality.LimitFallback{
			BytesPerSec:      rate,
			BurstBytesPerSec: rate,
		})
		n, err := io.Copy(io.Discard, limited)
		done <- result{n, err}
	}()

	select {
	case r := <-done:
		elapsed := time.Since(start)
		if r.err != nil {
			t.Fatalf("copy failed: %v", r.err)
		}
		if r.n != total {
			t.Fatalf("read %d bytes, want %d", r.n, total)
		}
		if elapsed < 900*time.Millisecond {
			t.Fatalf("8 MiB through a 4 MiB/s limit took %v, want at least 900ms", elapsed)
		}
	case <-time.After(20 * time.Second):
		writerEnd.Close()
		readerEnd.Close()
		t.Fatal("the paced copy did not finish within 20s")
	}
}
