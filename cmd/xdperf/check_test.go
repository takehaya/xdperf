package main

import (
	"bytes"
	"strings"
	"testing"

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
