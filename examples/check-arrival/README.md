# check-arrival — did every flow reach the right place?

Sends 16 UDP flows through a forwarding "DUT" namespace that steers them to two
receivers by source port, captures at both receivers, and compares the captures
with [expect.json](expect.json) using `xdperf check arrival`.

It then exchanges the two destinations in the DUT and sends again. Nothing is
lost, so the number of frames still matches, in total and per flow. Only the
arrival level of the comparison reports the error.

| Case | DUT | `total` | `flow_counts` | `arrival` |
|------|-----|---------|---------------|-----------|
| intended | source ports 2000-2007 to x, 2008-2015 to y | ok | ok | ok |
| exchanged | the two destinations exchanged | ok | ok | fail |

## Topology

```mermaid
flowchart LR
    gen["ns: xdperf-arr-gen<br/>arr-tx 10.0.1.1<br/>xdperf run"]
    subgraph dut["ns: xdperf-arr-dut (ip_forward=1)"]
        rules["ip rule: UDP source port<br/>2000-2007 -> table 101<br/>2008-2015 -> table 102"]
    end
    x["ns: xdperf-arr-x<br/>arr-x 10.0.2.2<br/>tcpdump"]
    y["ns: xdperf-arr-y<br/>arr-y 10.0.3.2<br/>tcpdump"]
    gen ==>|veth| dut
    dut ==>|"table 101"| x
    dut ==>|"table 102"| y
```

- Every packet goes to 10.0.9.9, an address neither receiver owns. The DUT
  picks the receiver from the UDP source port, as a load balancer would.
- The receivers only capture. `tcpdump` writes one pcap file per receiver, and
  `xdperf check arrival` reads them afterwards.
- expect.json is a fixed file. It says which receiver each source port belongs
  to, how many frames to expect, and three fields of the forwarded frame (TTL
  63, destination address, destination port). It is not generated from the
  DUT's rules: an expectation derived from the configuration under test would
  follow it into the same mistake.

## Run

```bash
# At the repository root, beforehand:
make build

sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

To read a report yourself after `test.sh`:

```bash
sudo ../../out/bin/xdperf check arrival --expect expect.json \
  --capture x=/run/xdperf-examples/check-arrival/exchanged-x.pcap \
  --capture y=/run/xdperf-examples/check-arrival/exchanged-y.pcap
```

```
total:       ok      1600 frames, expected 1600
flow counts: ok      0 of 16 flows differ
arrival:     fail    16 flows at the wrong place, 0 with wrong bytes
  sport-2000: 100 frames (expected 100) at [y=100], expected at [x]
  ...
```

## Parameters (environment variables)

| Variable | Default | Description |
|----------|---------|-------------|
| `PPS` | `2000` | Send rate |
| `PLUGIN` | `simpleudp.go` | Plugin; it must sweep the source port |

Addresses, ports and the packet count are fixed in `common.sh`, because
expect.json is written for them.
