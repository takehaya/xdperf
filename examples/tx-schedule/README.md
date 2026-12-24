# tx-schedule — departure times over veth

Checks that packets leave when they should. Each case sends 2000 packets, and
`xdperf check timing` in the receiver netns records when each one arrives.

| Case | Sent as | Expected |
|------|---------|----------|
| `--pps` | `--pps 1000` | Evenly spaced: the median gap is about 1 ms |
| burst | 20 packets 10 us apart, then 20 ms idle | The 99th percentile gap is an idle gap of about 20 ms |
| poisson | Poisson arrivals, 1000 pps on average | The median gap is about 0.69 ms (ln 2 times the mean) |

Every case also expects all packets to arrive.

The limits are loose, and maxima are not checked, because a shared machine can
stall for milliseconds. Timestamps come from software, so the numbers say
nothing about precision. For that, use two hosts with a real NIC: see the
[measurement guide](../../docs/ja/tx_schedule_measurement.md) (Japanese).

## Run

```bash
# At the repository root, beforehand:
make build

sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## Parameters (environment variables)

| Variable | Default | Description |
|----------|---------|-------------|
| `PACKETS` | `2000` | Number of packets per case |
| `PAYLOAD_SIZE` | `256` | UDP payload size |
| `DST_PORT` | `10001` | Destination port |
