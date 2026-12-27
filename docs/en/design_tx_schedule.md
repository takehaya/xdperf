# Design: departure-time scheduling

This page explains how XDPerf controls departure times when a run sends only packets and no TCP flows.
The measurement procedure is in the [measurement guide](tx_schedule_measurement.md).
For usage, see [`--pps` in the CLI reference](../cli.md#--pps) and [Departure times in the plugin guide](../../plugins/README.md#departure-times).

## Background

Previously, with `--pps`, XDPerf sent 100 ms worth of packets in one `BPF_PROG_RUN` call and then waited for the next period.
The average rate matched the setting, but in practice the packets went out in one batch every 100 ms.
So it could not be used for tests where the spacing between packets matters, and it could not express bursts or Poisson arrivals.

## Approach

Just as Diff precomputes the contents of packets, the gaps between packets are also precomputed and passed in as a table.
A new pattern needs only a different table, so the BPF code does not have to change.

On each iteration, `xdp_tx_paced` compares the current time with the next scheduled departure time.

- Before the scheduled time, it returns `XDP_DROP`. The live frames page is reused, and nothing is sent to the device.
- Once the scheduled time is reached, it advances the scheduled time to that of the next packet and tail calls the existing `xdp_tx`.

The next scheduled time is the current scheduled time plus the gap. It is not based on the actual send time, so delays do not accumulate and the average rate holds.
Times are kept in picoseconds. Integer nanoseconds would give a 0.1% error at 3 Mpps (a 333.3 ns gap).

`xdp_tx` is unchanged. A run at maximum speed does not load `xdp_tx_paced` and takes the same path as before.
How a maximum-speed run is stopped partway is described in "[Stopping a maximum-speed run and counting sent packets](#stopping-a-maximum-speed-run-and-counting-sent-packets)".

## Splitting the schedule across workers

The gaps are defined by one schedule shared by all workers.
With N workers, worker w sends packets w, w+N, w+2N and so on, each at the time the original schedule gives it.
Each entry of a worker's table is the sum of N adjacent gaps of the original table.
The table length is `lcm(L, N) / N`, which does not exceed the original table length L.
All workers share the start time.

## Where the calls are split

A worker waits for the departure time inside `BPF_PROG_RUN` and sends the packet. Two properties of the kernel decide where the calls are split.

### Why the calls cannot be short

The kernel calls `bpf_prog_change_xdp()` when a live frames run starts and when it ends.
If no other call is running the same program, the XDP dispatcher is rewritten and the kernel waits for `synchronize_rcu()` to return.
With one worker, sending stops for 10 to 30 ms each time `BPF_PROG_RUN` is called again; the measured stops were 10 to 27 ms.
A prototype that split the call every 50 ms, measured on a VM sending at 1,000 pps, had a mean delay of 4.1 ms. Without splitting the call, it was 0.1 ms.

So a worker keeps sending within one call, and a separate goroutine checks its progress every 10 ms.
When `SIGURG` is sent to the sending thread, the kernel ends the call and returns `EINTR`.
cilium/ebpf's `Program.Run` starts over when it gets `EINTR`, so `coreelf.RunLiveUntilSignal` makes the system call directly.

### Why a call cannot run long

The kernel holds the RCU read lock during the run loop and releases it only when `need_resched()` is true.
Because the worker keeps its CPU busy, `need_resched()` is rarely true on a kernel with lazy or full preemption.
Meanwhile, no RCU grace period can end anywhere in the system.
Sending with `--pps 1000` for 90 seconds on kernel 7.0 (lazy), `synchronize_rcu()` did not return for 88.8 seconds, and the kernel reported an RCU stall.
In this state, everything that waits for `synchronize_rcu()` to return, such as deleting a network device or replacing a BPF program, is blocked for as long as sending goes on.
On kernel 6.17 with voluntary preemption, under the same conditions, `synchronize_rcu()` returned in about 0.3 seconds even during sending.

### Renewing the call about once a second

Each worker therefore ends its `BPF_PROG_RUN` call about once a second (`paceCallMax`) and calls it again at once.
Ending the call releases the RCU read lock, and grace periods can progress.
To keep sending from stopping during a renewal, the workers follow three rules.

- The workers renew at different times. With N workers, worker w renews `w/N` seconds after the start time. The other workers are still running, so the dispatcher is not rewritten.
- When no other worker is running, a helper thread (the keeper) runs on a spare CPU. This is the case when there is only one worker, or when the other workers are asleep in a long wait. The worker confirms that the keeper has woken up, waits at least another 2 ms, and then ends its call. The keeper runs the same program for 40 ms only, which keeps the dispatcher from being rewritten. The keeper's scheduled departure time is set to infinity, so it sends no packets. Without a spare CPU the keeper does not run, and each renewal stops sending for 10 to 30 ms. With one worker, XDPerf prints a warning about this.
- A worker renews right after it sends a packet, when at least 0.3 ms remain until the next send. Noticing the send takes about 0.1 ms, so the gap must be about 0.4 ms or more. If the wait until the next send is 10 ms or less, the worker waits up to 10 ms for a send that meets this condition and then ends the call. So it does not renew in the middle of a burst but waits for the pause after it. Go timers can fire about 1 ms late, so from 2 ms before the scheduled time XDPerf reads the map that records the state over and over, and ends the call as soon as it sees the send. Between reads it sleeps for 20 µs. This keeps the thread that reads the map from taking the worker's CPU when no CPU is spare.

A renewal takes about 0.25 ms: 45 µs in the kernel's exit path, 130 to 170 µs in user space and 30 µs in the entry path.
In a schedule without gaps of about 0.4 ms or more, the packets due during a renewal leave late and go out together after it. When `late_policy` is `shift`, the rest of the schedule moves later.
Sending at 1,000 pps with one worker on veth for 20 seconds, with 20 renewals, the maximum delay at the point where XDP decided to send was 3 to 110 µs. A build that does not renew gave 5 to 107 µs, so the renewals made no visible difference. A prototype that waited for the send with a timer had 156 µs.
A prototype that waited only 2 ms without confirming that the keeper had woken up stopped sending for 22 to 32 ms in 2 of 9 runs, sending at 100,000 pps with one worker on a VM. Since the worker started confirming the wakeup, no stall has occurred in any of 8 runs.
With renewals in place, the time for `synchronize_rcu()` to return on kernel 7.0 became 1.5 to 3.4 seconds at most.

### When a worker stalls, the other workers end their calls at once

When something else on the host rewrites the XDP dispatcher, the kernel waits for `synchronize_rcu()` to complete while holding the dispatcher mutex.
This wait lasts until every worker that was running when the rewrite started has ended its call once.
Meanwhile, the first worker to renew waits for the same mutex in the exit path of its call.
The workers' renewal times are spread over one second, so without a countermeasure the first worker stays stalled until the last worker renews. By calculation, the stall can last up to about (N-1)/N seconds plus the time the dispatcher rewrite takes.

To avoid this, when there are two or more workers, a watchdog goroutine (`paceWatchdog`) reads the state of every worker every 5 ms.
If a worker has a packet past its scheduled time but sends no packet at all for 20 ms (`paceStallAfter`), the watchdog decides that the worker is stalled.
The elapsed time is counted in 5 ms checks, so in practice the watchdog detects the stall 15 to 25 ms after the scheduled time. If the worker sent a packet by the last check before the scheduled time, the first check after the scheduled time is not counted, so detection comes one check (5 ms) later. Below, this is written as "20 ms".
A worker waiting in the exit path of its call and one waiting in the entry path both meet this condition.
The following cases do not:

- An overloaded worker still keeps increasing its send count while it is behind.
- A worker asleep outside a call and a worker waiting for the start time have no packets past their scheduled times.
- A worker that has finished sending has no packets left.
- When the whole host stops, the watchdog stops too. Each check adds at most 10 ms, so most of the time the watchdog itself was stopped is not counted in a worker's stall time.

If reading the state fails, the watchdog prints a warning the first time only and keeps watching.

When it finds a stalled worker, it reacts in this order.

1. It asks the keeper to start a call. The dispatcher mutex is acquired roughly in the order the waiters started waiting, so the keeper's entry path is expected to go ahead of the exit paths of the other workers that come after it. In that case, the program stays in the dispatcher even after every worker has ended its call.
2. It ends the other workers' calls without waiting for them to send a packet. The grace period then ends, and the rewrite by the other process completes.
3. Each worker renews as usual. The next renewal times do not change and stay offset by `w/N` seconds per worker.

The stalled worker gets no signal. If a worker waiting in the entry path got one, its call would end right after it acquired the mutex.
A running keeper call is not ended either. The keeper's call ends 40 ms after it was asked to start, and these 40 ms include the time spent waiting in the entry path. There is no way to tell whether the keeper is waiting in the entry path or already running. Ending its call while it waits would add two dispatcher rewrites.
If no other worker is in a call, there is no call to end, so nothing is done. This is the case with only one worker.

The reaction runs only once per worker stall.
It runs again for the same worker only after that worker has sent a packet or has left the call in which it was stalled.
Leaving the call counts too, because the worker can stall again in the entry path of its next call while it waits for a later rewrite.
If no call is ended, the reaction is not counted.
Reactions are at least 100 ms (`paceStallEvery`) apart, including when a different worker stalls.

#### Longer stalls, and cases the countermeasure does not cover

This countermeasure assumes that rewrites by other processes come one at a time, that a spare CPU is available for the keeper, and that no other process stays in `BPF_PROG_RUN` for a long time.
In the following cases, stalls are longer, or the countermeasure does not work.
Values given below as "model" values come from a unit-test model that assumes a 5 ms grace period. They are not kernel measurements. A longer real grace period gives longer stalls.

- A process making a second rewrite starts waiting for the mutex before the workers renew. The second rewrite waits up to 40 ms for the keeper's call to end, and the workers wait in the entry path meanwhile. The model gave a 63 ms stall. When only some of the workers have finished renewing, the next reaction waits for the 100 ms interval, and the model gave a 174 ms stall.
- Rewrites follow each other closely. The wait that keeps reactions at least 100 ms apart and the wait of up to 50 ms for the keeper to leave its previous call are added. The model used in the review gave stalls of 82 to 106 ms.
- No CPU is spare and the keeper is not running. The program is removed from the dispatcher and registered again, and each time this waits for a grace period. The stall under this condition has not been measured. A prototype that did not ask the keeper to start first stalled for 54 to 71 ms with 4 workers on veth with kernel 7.0.
- Another process stays in `BPF_PROG_RUN` for a long time. Another `xdperf` that uses a departure schedule is such a process. The grace period lasts until that process's call ends, and this run cannot end that call. Sending stays stopped all that time. The keeper's 40 ms can also run out first, and the program then drops out of the dispatcher. The model used in the review gave stalls of 0.5 to 1 second.

On a kernel with lazy or full preemption, only one run with a departure schedule per host is supported.

The reaction can also run when sending stops for a reason unrelated to the dispatcher, for example when other work takes the CPU for 20 ms or more.
In that case the keeper starts running at once, so the dispatcher is presumably not rewritten, and each worker only renews one extra time. The model confirmed that a 500 ms stall triggers only one reaction and that the program stays in the dispatcher, but this has not been measured on a kernel.

#### Measurements

On veth with kernel 7.0, another XDP program was attached once and detached right away while sending at 1,000 pps. The table shows the maximum send delay over 3 runs of 20 seconds per condition.
A spare CPU was available for the keeper, and no other `xdperf` with a departure schedule was running.

| Workers | Before the countermeasure | After the countermeasure | Reactions after the countermeasure |
|---|---|---|---|
| 2 | 523 to 540 ms | 33 to 41 ms | 2 |
| 4 | 779 to 793 ms | 36 to 38 ms | 2 |
| 8 | 868 to 874 ms | 31 to 38 ms | 2 |

With 4 workers and 5 seconds between the attach and the detach, the maximum delay went from 773 to 788 ms before the countermeasure down to 33 to 39 ms after it.
A run with only one worker is outside the scope of this countermeasure. With the same operation, sending stopped for 25 to 34 ms with or without the countermeasure.

The number of reactions in 20-second runs where nothing rewrote the dispatcher was as follows.
Only runs with two or more workers are shown. With only one worker, the reaction never runs.

| Condition | Runs | Reactions |
|---|---|---|
| 1,000 pps, 2 workers | 3 | 0 |
| 1,000 pps, 4 workers | 3 | 0 |
| 10,000 pps, 4 workers | 3 | 0 |

Each reaction logs a warning and is counted in `pacing.stall_reactions` in the summary.
This value counts reactions, not stalls.
With only one worker, or when the other workers are asleep or have finished sending, a stall causes no reaction.
A value of 0 does not mean that there was no stall. Use `late_max_ns` to check for stalls.

### Long waits and the batch size

When the wait exceeds 200 ms, the worker ends the call and sleeps, as before.

The batch size is 1. With a larger batch, a packet whose send has been decided does not leave until the whole batch has been processed.

## Stopping a maximum-speed run and counting sent packets

Without `--pps` or a schedule, one `BPF_PROG_RUN` call sends up to 4,294,967,295 packets, or 1,048,576 with `--infinite`.
This call also uses `coreelf.RunLiveUntilSignal`. When the run is canceled, XDPerf keeps sending `SIGURG` to the worker's thread until the call returns.

An unrelated signal during the run also ends the call partway.
The kernel does not report at which iteration it stopped, so XDPerf reads the value for that CPU from `tx_stats_map` before and after the call, takes the difference as the number of packets sent, and sends the rest.
`xdp_tx`, `xdp_tx_csum_diff` and `xdp_tx_csum_recalc` always increment this value exactly once, right before returning `XDP_TX`.
An iteration that returns `XDP_ABORTED` sends no packet and does not add to the send count.
So the send count equals `--count` only when no iteration returns `XDP_ABORTED`.
For a call that ended partway, the iterations that returned `XDP_ABORTED` are included in the rest and sent again.
For a call that ran to the end, they are counted as sent too.

There is one such value per CPU.
The CPU list of `--cpu-mode` cannot name the same CPU twice, so only one worker runs on each CPU, and the value equals that worker's send count.

If no other call is running, each new call rewrites the XDP dispatcher and waits 10 to 30 ms for the RCU grace period to end.
If the signals come at shorter intervals than this wait, each call gets through only about one batch.

## Limitations

- Waiting also uses CPU. Even at a low rate, each worker occupies one core.
- `late_mean_ns` and `late_max_ns` show the delay at the point where XDP decides to send. They do not include the packet spacing in the driver, in the NIC or on the wire.
- A run with TCP flows and `--pps` still sends in 10 ms units, as before.
- About once a second, each worker stops sending for about 0.25 ms to call `BPF_PROG_RUN` again. If no gap between a worker's packets is about 0.4 ms or longer, the packets due during that time leave late.
- On kernels with lazy or full preemption, `synchronize_rcu()` can take up to a few seconds to return during sending.
- On a kernel with lazy or full preemption, workers stop sending when something else on the host rewrites the XDP dispatcher during sending. Attaching or detaching an XDP program, starting or ending another `xdperf`, and another `xdperf` calling `BPF_PROG_RUN` repeatedly (`--infinite`) all do this. TCP and mixed runs rewrite it only when they start and end, but without `CAP_SYS_ADMIN` they behave like `--infinite`. One attach and detach stopped sending for 31 to 41 ms on veth with kernel 7.0, at 1,000 pps with 2 to 8 workers and a spare CPU for the keeper. Cases where the stall is longer are described in "[Longer stalls, and cases the countermeasure does not cover](#longer-stalls-and-cases-the-countermeasure-does-not-cover)". When sending resumes, the workers send the delayed packets back to back. For tests where the spacing matters, do not do these things during sending. Use `late_max_ns` to check for stalls. A `pacing.stall_reactions` of 0 does not mean that there was no stall.
- On such kernels, only one run with a departure schedule per host is supported.
- One CPU cannot be assigned to two workers.
- When `late_sum_ns` reaches the u64 limit, the summary gets `late_overflow`, and `late_mean_ns` becomes a lower bound.
- The u64 value that holds times in picoseconds wraps around after 213 days.
