package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/takehaya/xdperf/pkg/check"
	"github.com/urfave/cli"
)

// runCheck runs "xdperf check ..." and returns its output and exit status.
func runCheck(t *testing.T, args ...string) (string, int, error) {
	t.Helper()
	clearConfigEnv(t)
	status := 0
	exiter := cli.OsExiter
	cli.OsExiter = func(code int) { status = code }
	t.Cleanup(func() { cli.OsExiter = exiter })
	var out bytes.Buffer
	app := newApp("test")
	app.Writer, app.ErrWriter = &out, &out
	err := app.Run(append([]string{"xdperf", "check"}, args...))
	return out.String(), status, err
}

func writeCapture(t *testing.T, path string, frames ...[]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCheckArrivalCommand(t *testing.T) {
	dir := t.TempDir()
	expect := filepath.Join(dir, "expect.json")
	const e = `{"key": {"offset": 0, "length": 1}, "flows": [
		{"name": "a", "key": "01", "at": ["x"], "count": 1}, {"name": "b", "key": "02", "at": ["y"], "count": 1}]}`
	if err := os.WriteFile(expect, []byte(e), 0o600); err != nil {
		t.Fatal(err)
	}
	a, b := filepath.Join(dir, "a.pcap"), filepath.Join(dir, "b.pcap")
	writeCapture(t, a, []byte{1, 0})
	writeCapture(t, b, []byte{2, 0})

	out, status, err := runCheck(t, "arrival", "--expect", expect, "--capture", "x="+a, "--capture", "y="+b)
	if err != nil || status != 0 || !strings.Contains(out, "arrival:     ok") {
		t.Errorf("intended: status %d, err %v\n%s", status, err, out)
	}
	// The same frames at the other port: the counts match, the place does not.
	out, status, err = runCheck(t, "arrival", "--expect", expect, "--capture", "x="+b, "--capture", "y="+a, "--json")
	if err == nil || status != 1 || !strings.Contains(out, `"wrong_place": 2`) {
		t.Errorf("exchanged: status %d, err %v\n%s", status, err, out)
	}
	for _, args := range [][]string{
		{"arrival", "--capture", "x=" + a},
		{"arrival", "--expect", expect},
		{"arrival", "--expect", expect, "--capture", a},
		{"arrival", "--expect", expect, "--capture", "x=" + a},
		{"arrival", "--expect", a, "--capture", "x=" + a, "--capture", "y=" + b},
	} {
		if _, _, err := runCheck(t, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}

func TestCheckTimingCommand(t *testing.T) {
	out, _, err := runCheck(t, "timing", "--header")
	if err != nil || strings.TrimSpace(out) != check.TimingHeader {
		t.Errorf("--header: %q, %v", out, err)
	}
	for _, args := range [][]string{
		{"timing"},
		{"timing", "--device", "lo", "--count", "many"},
		{"timing", "--device", "lo", "--port", "0"},
		{"timing", "--device", "lo", "--clock", "wall"},
		{"timing", "--device", "lo", "--schedule", "{"},
		{"timing", "--device", "no-such-device"},
	} {
		if _, _, err := runCheck(t, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
