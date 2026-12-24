package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/takehaya/xdperf/pkg/check"
	"github.com/takehaya/xdperf/pkg/xdperf"
	"github.com/urfave/cli"
)

// checkCommand groups the receiver-side checks: each compares what arrived
// with what the sender was meant to send.
func checkCommand() cli.Command {
	return cli.Command{
		Name:    "check",
		Aliases: []string{"c"},
		Usage:   "Compare what arrived with what was meant to be sent",
		Subcommands: []cli.Command{
			{
				Name:  "timing",
				Usage: "Record when each packet arrives and compare with the intended schedule",
				Flags: []cli.Flag{
					cli.StringFlag{
						Name:   "device, d",
						EnvVar: "XDPERF_DEVICE",
						Usage:  "receiving interface",
					},
					cli.UintFlag{
						Name:   "port",
						EnvVar: "XDPERF_PORT",
						Value:  5678,
						Usage:  "UDP destination port to record; only untagged IPv4/UDP without IP options is recorded, other traffic passes",
					},
					cli.StringFlag{
						Name:   "clock",
						EnvVar: "XDPERF_CLOCK",
						Value:  "auto",
						Usage:  "timestamp source: hw, sw or auto",
					},
					cli.StringFlag{
						Name:   "count, c",
						EnvVar: "XDPERF_COUNT",
						Usage:  "packets the sender sends (e.g., 100k, 1m); needed for the err_* columns",
					},
					cli.StringFlag{
						Name:   "schedule",
						EnvVar: "XDPERF_SCHEDULE",
						Usage:  "intended schedule (JSON, the plugin's schedule setting)",
					},
					cli.StringFlag{
						Name:   "raw",
						EnvVar: "XDPERF_RAW",
						Usage:  "also write the sorted arrival times to this file (little-endian uint64, ns)",
					},
					cli.BoolFlag{
						Name:   "drop-only",
						EnvVar: "XDPERF_DROP_ONLY",
						Usage:  "drop matching packets without recording or counting them; cannot be combined with --count",
					},
					cli.BoolFlag{
						Name:   "header",
						EnvVar: "XDPERF_HEADER",
						Usage:  "print the CSV column names and exit",
					},
				},
				Action: checkTiming,
			},
			{
				Name:  "arrival",
				Usage: "Compare captures with where each flow may arrive and the bytes it must carry",
				Flags: []cli.Flag{
					cli.StringFlag{
						Name:   "expect",
						EnvVar: "XDPERF_EXPECT",
						Usage:  "expectation file (JSON)",
					},
					cli.StringSliceFlag{
						Name:   "capture",
						EnvVar: "XDPERF_CAPTURE",
						Usage:  "frames one receiving port saw, as <name>=<pcap file>; repeat for every port",
					},
					cli.BoolFlag{
						Name:   "json, j",
						EnvVar: "XDPERF_JSON",
						Usage:  "output the report in JSON format",
					},
				},
				Action: checkArrival,
			},
		},
	}
}

func checkTiming(ctx *cli.Context) error {
	if ctx.Bool("header") {
		_, err := fmt.Fprintln(ctx.App.Writer, check.TimingHeader)
		return err
	}
	if ctx.String("device") == "" {
		return fmt.Errorf("--device is required")
	}
	count, err := xdperf.ParseCount(ctx.String("count"))
	if err != nil {
		return fmt.Errorf("invalid count value: %w", err)
	}
	return check.Timing(check.TimingOptions{
		Device:   ctx.String("device"),
		Port:     ctx.Uint("port"),
		Clock:    ctx.String("clock"),
		Count:    count,
		Schedule: ctx.String("schedule"),
		Raw:      ctx.String("raw"),
		DropOnly: ctx.Bool("drop-only"),
		Out:      ctx.App.Writer,
	})
}

func checkArrival(ctx *cli.Context) error {
	if ctx.String("expect") == "" || len(ctx.StringSlice("capture")) == 0 {
		return fmt.Errorf("--expect and at least one --capture are required")
	}
	data, err := os.ReadFile(ctx.String("expect"))
	if err != nil {
		return err
	}
	expectation, err := check.ParseExpectation(data)
	if err != nil {
		return fmt.Errorf("%s: %w", ctx.String("expect"), err)
	}
	var captures []check.Capture
	for _, arg := range ctx.StringSlice("capture") {
		name, path, ok := strings.Cut(arg, "=")
		if !ok || name == "" || path == "" {
			return fmt.Errorf("--capture %q is not <name>=<pcap file>", arg)
		}
		c, err := check.ReadCapture(name, path)
		if err != nil {
			return err
		}
		captures = append(captures, c)
	}
	report, err := check.CheckArrival(expectation, captures)
	if err != nil {
		return err
	}
	if ctx.Bool("json") {
		enc := json.NewEncoder(ctx.App.Writer)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else if _, err := fmt.Fprint(ctx.App.Writer, report.Text()); err != nil {
		return err
	}
	if report.Result != check.ResultOK {
		// The report says what differs; only the exit status is left to set.
		return cli.NewExitError("", 1)
	}
	return nil
}
