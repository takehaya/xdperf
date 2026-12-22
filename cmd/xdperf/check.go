package main

import (
	"fmt"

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
