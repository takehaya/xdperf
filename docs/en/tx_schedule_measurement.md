# Measuring departure times

This page describes how to check that `--pps` and a plugin's `schedule` send packets at the intended times.
For how sending works, see [Design: departure-time scheduling](design_tx_schedule.md). For the settings, see [Departure times](../../plugins/README.md#departure-times).

## What to expect and what to measure

| What to check | Expected result | Values to look at |
|---|---|---|
| `--pps` sends at even intervals | The median gap is `10^9 / pps` ns, with no clumps | `gap_p50_ns`, `max_per_10ms` |
| Each packet leaves at its scheduled time | The error from the scheduled time stays within what the test can tolerate | `err_p50_ns`, `err_p99_ns`, `err_max_ns` |
| Bursts and Poisson arrivals keep their shape | The spread of the gaps is close to the ideal value | `gap_cv` and `ideal_cv` |
| The specified `--pps` is reached | Close to 1.0 up to the ceiling. Lower beyond the ceiling | `achieved` |
| Adding workers does not break it | Errors stay at the same level, and the ceiling rises | Each value above, per worker count |
| It improved over an earlier version | Fewer clumps and smaller errors under the same conditions | The `base` and `new` rows |

Where to draw the pass/fail line depends on the use.
For example, in a test that studies queue depth, `err_p99_ns` must be much smaller than the length of the bursts you want to study.

These measurements do not tell you:

- The processing performance of the receiving device or application
- The packet spacing of runs with TCP flows, which schedules do not cover
- Differences caused by the packet length or the diff contents, since the script always sends 64 B UDP packets

## Choosing a method

| Method | Requires | Tells you |
|---|---|---|
| [examples/tx-schedule](../../examples/tx-schedule/) | One Linux host | Whether the sending has the right shape. Also runs in CI |
| [scripts/bench_pacing.sh](../ja/scripts/bench_pacing.sh) | Two directly connected hosts | Precision on a real NIC, and the `--pps` ceiling |
| Using `xdperf check timing` directly | Anything | Checking your own `schedule` |

Results on veth use software timestamps and also depend on how busy the CPUs are. Do not use them as precision figures.

## Measuring with two hosts

### Requirements

- The root user on the sender can connect to the receiver over SSH with key authentication
- `sudo` works without a password on the receiver. If it does not, pass another way to run commands as root in `RX_SUDO`
- The link under test is used only for the measurement, and SSH traffic goes over another NIC
- The sender's NIC is mlx5, because `rate` reads `tx_packets_phy`
- To use NIC receive timestamps, the receiver runs kernel 6.3 or later, and its driver supports providing receive timestamps to XDP

### Running

```bash
make build

# Short test
sudo RX_HOST=rx.example TX_DEV=eth1 RX_DEV=eth1 DST_MAC=02:00:00:00:00:02 \
  GAP_PPS=100000 GAP_WORKERS=1 RATE_PPS=10000000 RATE_WORKERS=8 ROUNDS=1 \
  ./docs/ja/scripts/bench_pacing.sh

# All conditions (3 runs each by default)
sudo RX_HOST=rx.example TX_DEV=eth1 RX_DEV=eth1 DST_MAC=02:00:00:00:00:02 \
  ./docs/ja/scripts/bench_pacing.sh
```

In the `gap.csv` from the short test, check that `clock` is `hw` and `status` is `ok`, and then measure all conditions.
To compare with another version, pass that version's binary in `XDPERF_BASE`.

| Variable | Default | Description |
|---|---|---|
| `XDPERF_BASE` | None | `xdperf` from another build, to compare against |
| `TESTS` | `gap rate` | Measurements to run |
| `ROUNDS` | `3` | Number of runs per condition. Use 5 or more to show the spread |
| `CPU_MODE` | `auto` | Value passed to `xdperf --cpu-mode` |
| `GAP_CLOCK` | `auto` | Value passed to `xdperf check timing --clock` in `gap`. See the note below the table |
| `GAP_PPS`, `GAP_WORKERS` | See the script | Conditions of the gap measurement. `GAP_PPS` must divide 10^9 evenly |
| `PATTERN_PPS` | `100000` | Average rate of the burst and Poisson patterns |
| `RATE_PPS`, `RATE_WORKERS` | See the script | Conditions of the measurement that finds the rate ceiling |
| `KEEP_RAW` | `1` | Save the arrival time of every packet in `raw/` |
| `RX_SSH` | `ssh -o BatchMode=yes` | Command that connects to the receiver. Change it to use a jump host or ControlMaster |
| `RX_SUDO` | `sudo -n` | String put in front of commands run as root on the receiver |
| `RX_DIR` | `/tmp` | Directory on the receiver for the copy of `xdperf` and temporary files |

With `GAP_CLOCK=auto`, `xdperf check timing` chooses `hw` if the NIC accepts the receive timestamp setting.
Some drivers accept the setting but do not pass receive timestamps to XDP.
Then every packet is counted in `missing_ts`, `arrived` is 0, and `status` is `lost`.
In that case, `xdperf check timing` writes a warning to `logs/xdperf-gap.log`. If the warning appears, measure again with `GAP_CLOCK=sw`.

`rate` sends packets at the maximum rate on the link under test.
The receiver drops only the packets to UDP destination port 5678 and passes other traffic.
The NIC receive timestamp setting is changed only during the measurement and restored at the end.

### Output

The measurement conditions and the environment are recorded in `env.txt`. Rows that are not `ok` are also written to `not-ok.txt`.

The main columns of `gap.csv`:

| Column | Description |
|---|---|
| `xdp_late_mean_ns`, `xdp_late_max_ns` | Delay at the point where XDP decided to send. Values that `xdperf` itself recorded |
| `clock` | `hw` is the NIC receive time, `sw` is the time XDP ran |
| `arrived`, `missing_ts` | Packets whose arrival time was recorded, and packets for which no NIC receive time was available |
| `gap_p1_ns` … `gap_max_ns` | Distribution of the arrival gaps |
| `gap_cv`, `ideal_cv` | Coefficient of variation of the arrival gaps (standard deviation ÷ mean), measured and ideal |
| `max_per_10ms` | Largest number of packets that arrived in any 10 ms window |
| `err_p50_ns`, `err_p99_ns`, `err_max_ns` | Absolute error from the scheduled time |
| `clock_ppm` | Difference in clock rate between the sender and the receiver |

To compute the error, a straight line is fitted to arrival time against scheduled time, and each arrival's difference from the line is corrected by the median of those differences.
The fit removes the clock rate difference between the two hosts and any constant delay. So a delay that affects all packets equally does not show in the error.
If even one packet is lost, arrivals can no longer be matched to scheduled times, so the error columns are left empty.

`achieved` in `rate.csv` is the actual pps divided by the specified pps.
`avg_frame` is the average frame length including the FCS, and its value is 68.

| `status` | Meaning |
|---|---|
| `lost` | The number of packets received does not match the number sent. The receiver may not be keeping up |
| `paused` | The receiver sent PAUSE frames, which held back the sender. `ethtool -A <IF> rx off tx off` disables PAUSE |
| `no_tx`, `exited_early`, `exit_N` | Sending failed. Check `logs/` |
| `slow_stop` | After the measurement, the sender did not exit within 15 seconds of receiving SIGTERM, so it was killed |

The `status` of `gap` does not take into account whether the actual rate reached the specified rate.
Even if the specified rate is above the ceiling, the status is `ok` as long as every packet arrives. Check `rate_pps` and `xdp_late_mean_ns` as well.

## Checking your own schedule

Start `xdperf check timing` on the receiver, and then send the packets.
Once it is receiving, `xdperf check timing` prints one line, `ready <clock>`. When the number of packets given by `--count` has arrived, it prints one CSV row on the line after `ready` and exits.

```bash
xdperf check timing --header
sudo xdperf check timing --device eth1 --count 100000 \
  --schedule '{"pattern": "burst", "burst_size": 32, "gap_ns": 1000, "idle_ns": 500000}'
```

`--schedule` takes the same JSON as the `schedule` of `simpleudp.go`.
For a plugin that returns `gaps_ns` directly, pass `{"pattern": "gaps", "gaps_ns": [...]}`.
To do your own analysis, save the arrival time of every packet with `--raw <file>`.

`xdperf check timing` records only IPv4/UDP packets with no VLAN tag and no IP options whose destination port matches the port given by `--port` (default 5678).
`xdperf check timing` drops the packets it records and passes all other packets.

`xdperf check timing` exits when the number of packets given by `--count` has arrived, when it reads a line from stdin, when it reaches the end of stdin, or when it receives SIGINT, SIGTERM, SIGHUP or SIGQUIT.
When it is started with `&` in a script or under `nohup`, its stdin is `/dev/null`, so `xdperf check timing` exits right after it starts.
To run it in the background, give `xdperf check timing` a stdin that stays open, and close it to stop it. In bash:

```bash
exec 3> >(exec sudo xdperf check timing --device eth1 --count 100000 --schedule "$SCHEDULE" > gap.out)
GAP_PID=$!
# send here
exec 3>&-   # close stdin to stop it; if the --count packets have arrived, xdperf check timing has already exited
wait "$GAP_PID"   # wait for it to exit before reading gap.out
```

With `--drop-only`, `xdperf check timing` drops the matching packets without recording or counting them.
It then does not stop when the packet count reaches the `--count` value, so `--drop-only` cannot be combined with `--count`.

## Example with ConnectX-7 on two VMs

These results were measured with `bench_pacing.sh` on 2026-12-23. Each condition was measured only once, and the spread was not evaluated.

- The sender and the receiver are both KVM guests. Each has 64 vCPUs (Xeon 6746E), runs kernel 6.17.0-41 (voluntary preemption), and uses the kvm-clock clocksource.
- The NICs are ConnectX-7 (mlx5_core 26.01), and the sender and the receiver are connected directly at 400GbE. There are 63 queues, and PAUSE was disabled for both sending and receiving in the `rate` measurement.
- Arrival times are NIC receive timestamps: `clock` is `hw` and `missing_ts` is 0.
- In every condition, the number of packets sent matched the number received.
- Nothing was measured on physical machines.

### Even spacing (`--pps`)

`main` is v0.24.1, and "this version" is the version that introduced departure-time scheduling. Errors are in µs.

| `--pps` | Workers | Version | Median gap (ns) | `max_per_10ms` | Error p50 | Error p99 | Max error |
|---:|---:|---|---:|---:|---:|---:|---:|
| 1,000 | 1 | main | 4,756 | 100 | 24,858 | 49,597 | 53,746 |
| 1,000 | 1 | this version | 999,996 | 12 | 0.21 | 1.0 | 1,159 |
| 1,000 | 4 | this version | 999,996 | 11 | 0.14 | 0.8 | 17 |
| 10,000 | 1 | main | 4,544 | 1,000 | 23,642 | 46,961 | 50,710 |
| 10,000 | 1 | this version | 99,996 | 117 | 0.20 | 3.5 | 1,676 |
| 10,000 | 4 | this version | 99,998 | 106 | 0.17 | 0.6 | 520 |
| 100,000 | 1 | main | 2,120 | 7,395 | 18,175 | 49,312 | 54,334 |
| 100,000 | 1 | this version | 9,988 | 1,171 | 0.32 | 2.0 | 1,705 |
| 100,000 | 4 | this version | 9,998 | 1,045 | 0.17 | 2.9 | 440 |
| 1,000,000 | 4 | main | 24 | 29,020 | 12,734 | 30,151 | 39,058 |
| 1,000,000 | 4 | this version | 868 | 10,305 | 0.64 | 6.6 | 304 |

`main` sends 100 ms worth of packets back to back, so its median error is 12 to 25 ms. With this version, the median is under 1 µs and p99 is under 7 µs.

The maximum error was 0.02 to 1.7 ms. With one worker this value matches `xdp_late_max_ns`, which shows that it corresponds to the time the sending worker was stalled.
Stalls of the same size also happen in builds from before the renewal about once a second was introduced. Measuring each build 8 times at 100,000 pps with one worker, `xdp_late_max_ns` was 0.7 to 1.6 ms for the build without renewals and 1.0 to 1.7 ms for the build with renewals.
The cause of the stalls has not been isolated; the VM's vCPUs may have been stopped.

At 1,000,000 pps, the median error is 0.6 µs against a 1 µs gap. The average rate and the packets per 10 ms match the setting, but the gaps between individual arrivals vary, with a `gap_cv` of 0.98.
With one worker and 1,000,000 pps specified, the actual rate stayed at 0.74 Mpps. [The `--pps` ceiling](#the---pps-ceiling) explains why.

### Bursts and Poisson arrivals

The average rate is 100,000 pps. A burst sends 32 packets 1 µs apart and sends nothing for the rest of the time.

| Pattern | Workers | `gap_cv` | `ideal_cv` | Error p50 (µs) | Error p99 (µs) |
|---|---:|---:|---:|---:|---:|
| Burst | 1 | 4.89 | 5.01 | 1.09 | 13.9 |
| Burst | 4 | 5.00 | 5.01 | 0.63 | 3.0 |
| Poisson | 1 | 0.986 | 0.999 | 0.43 | 5.2 |
| Poisson | 4 | 0.998 | 0.999 | 0.24 | 2.5 |

With one worker, the 1 µs gap inside a burst is shorter than the 1.4 µs gap at the one-worker rate ceiling (about 0.7 Mpps). So the later a packet comes in the burst, the later it presumably leaves, and the larger its error.

With a schedule that sends 4 packets 1 ms apart and then stays idle for 500 ms (40 packets, one worker), `gap_cv` was 1.8101 against an ideal value of 1.8100, the median error was 1.1 µs, and the maximum was 12 µs. Even when the worker slept through a wait longer than 200 ms, the next packet left within 12 µs of its scheduled time. This condition was measured with a build from before the renewal timing was fixed.

### The `--pps` ceiling

The measured rates when the `rate` measurement specified 100 Mpps. They were measured with the build before the final one, from before details of the renewal were fixed.

| Workers | main (Mpps) | This version (Mpps) |
|---:|---:|---:|
| 1 | 0.85 | 0.61 |
| 4 | 2.96 | 3.43 |
| 8 | 11.14 | 10.07 |
| 16 | 22.19 | 19.82 |

With 8 and 16 workers, the ceiling of this version is about 10% lower than that of `main`.
With 1 and 4 workers, the values change from run to run, and the difference between the two versions is not consistent. In other measurements, this version reached 0.73 to 0.76 Mpps with one worker, and `main` reached 3.6 to 5.4 Mpps with 4 workers.
When the specified rate was below the ceiling, packets were sent at the specified rate. In measurements with a build from before renewals were introduced, at specified rates of 1 to 20 Mpps, `achieved` was 0.99 to 1.00 in the conditions where the specified rate was below the ceiling.

Without `--pps`, the maximum speed is 5.5 to 5.8 Mpps with one worker and 32 to 34 Mpps with 8 workers. There was no difference between `main` and this version in 2 runs each.
The rate ceiling with `--pps` is only 1/9 to 1/3 of the maximum speed because packets go out one at a time (batch size 1). The same holds for `--pps` in `main`.

### Other results

- **CPU**: Sending with `--pps 1000` and one worker for 20 seconds, the process used 8.2 seconds of user time and 22.9 seconds of sys time. `main` used 10.0 seconds of user time and 2.0 seconds of sys time. Both figures include compiling the plugin. A worker uses one core even while it waits.
- **Stopping**: A SIGINT sent during sending at `--pps 100` made the process exit with code 0 after 2.0 seconds, and no XDP program was left behind.
- **Count and duration**: `--pps 5000 --count 12345` (3 workers) sent 12,345 packets, and `--pps 10000 --duration 5s` (2 workers) sent 50,000 packets.
- **RCU**: During sending, `synchronize_rcu()` took at most 0.32 seconds to return, against 0.02 seconds when not sending. The build from before renewals gave the same result: this kernel showed no long stalls. Measurements on kernel 7.0 (lazy preemption) are in the [design](design_tx_schedule.md#why-a-call-cannot-run-long).

The CPU, stopping, count and duration, and RCU items were measured with a build from before the renewal timing was fixed. The tables for even spacing, bursts and Poisson arrivals show measurements of the final build.
