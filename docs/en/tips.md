# Troubleshooting and performance tuning

The performance numbers and logs in the first half are records of investigations into the implementation of that time. They do not guarantee current performance.
For TCP on its own as it is today, see the [TCP guide](tcp_stream.md). For mixed mode, see the [mixed transmission guide](mixed_variants.md).

## Packets are not sent for some reason
### No dummy XDP program is attached
If you run it without any preparation, you can see it fail like this. Below is the output of `trace-cmd`.
```shell
$ sudo trace-cmd stream -e xdp
Hit Ctrl^C to stop recording
^C           <...>-386962 [000]1134275821948249: bpf_trace_printk:     tx packet len=1066, iface=3
           <...>-386962 [000]1134275821952317: xdp_redirect_err:     prog_id=401 action=REDIRECT ifindex=3 to_ifindex=3 err=-95 map_id=2147483647 map_index=0
           <...>-386962 [000]1134275821961487: mem_disconnect:       mem_id=27 mem_type=PAGE_POOL allocator=0xffff8cfb0164b000
```
This happens because no XDP TX queue is allocated. To save memory, many NIC drivers (virtio_net, ixgbe, ena and others) do not allocate the transmit resources for XDP (TX queue/ring) until an XDP program is actually attached.
`BPF_PROG_RUN` only runs the program once through bpf(2), so this alone does not make the driver prepare to send XDP packets. Sending therefore fails with an error.

Attaching a dummy program that only returns `XDP_PASS` solves this problem.

The result then looks right:
```shell
$ sudo trace-cmd stream -e xdp
Hit Ctrl^C to stop recording
^C           <...>-389361 [000]1135399003823858: bpf_trace_printk:     tx packet len=1066, iface=3
           <...>-389361 [000]1135399003826791: xdp_redirect:         prog_id=409 action=REDIRECT ifindex=3 to_ifindex=3 err=0 map_id=2147483647 map_index=0
           <...>-389361 [000]1135399003835812: xdp_devmap_xmit:      ndo_xdp_xmit from_ifindex=3 to_ifindex=3 action=REDIRECT sent=1 drops=0 err=0
           <...>-386613 [000]1135400018427418: mem_disconnect:       mem_id=29 mem_type=PAGE_POOL allocator=0xffff8cfb0164b000
```

Looking at the statistics is also a good way to check whether it is working.
```shell
$ sudo ethtool -S ens4
NIC statistics:
     rx_queue_0_packets: 2
     rx_queue_0_bytes: 158
     rx_queue_0_drops: 0
     rx_queue_0_xdp_packets: 0
     rx_queue_0_xdp_tx: 0
     rx_queue_0_xdp_redirects: 0
     rx_queue_0_xdp_drops: 0
     rx_queue_0_kicks: 1
```

## Performance tuning (virtio-net)
If the generator cannot put enough packet load on the target in the first place, it is of little use, so let's check that.
The goal is to see whether the output performance is high enough. The environment is a VM on the virtio-net driver.

### Looking at the baseline
```shell
$ sudo ./out/bin/xdperf run --device=ens4 --count 100k --parallelism 15 --infinite --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1500}'
// omitted
6,460,859 xmit/s, 19,273.75 Mbps
4,769,462 xmit/s, 14,223.81 Mbps
5,761,387 xmit/s, 17,177.78 Mbps
6,106,471 xmit/s, 18,151.25 Mbps
6,096,178 xmit/s, 18,196.34 Mbps
```

The baseline is roughly 6Mpps and 20GbE.

### Adding batching
```shell
$ sudo ./out/bin/xdperf run --device=ens4 --count 100k --parallelism 15 --infinite --batch-size 64 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1500}'
// omitted
12,291,417 xmit/s, 36,921.00 Mbps
11,160,965 xmit/s, 33,526.75 Mbps
12,733,755 xmit/s, 38,266.04 Mbps
12,455,024 xmit/s, 37,396.23 Mbps
```
I enabled the batch mode of XDP_LIVE_FRAME and ran it in batches of 64. This should lower the system call overhead.
As a result, it reached about 12Mpps (about twice as much).

https://github.com/cilium/ebpf/pull/1914
As an aside, cilium/ebpf was missing the batch parameter for some reason, so I sent this PR.

### Optimizing memcpy
The memory copy done in XDP is probably the weak spot, so let's make it a bulk copy.
`bpf_xdp_store_bytes` should work well for this.
```shell
ubuntu@takehaya-main:~/private/xdperf$ sudo ./out/bin/xdperf run --device=ens4 --count 10k --parallelism 19 --infinite --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200}' --batch-size 64
// omitted
43,207,038 xmit/s, 113,437.72 Mbps
40,140,974 xmit/s, 105,328.41 Mbps
40,542,491 xmit/s, 106,130.42 Mbps
42,450,419 xmit/s, 111,791.40 Mbps
43,017,559 xmit/s, 112,440.86 Mbps
41,467,995 xmit/s, 107,784.49 Mbps
```
It now reaches about 43Mpps.

### Optimizing lookups
We use something called xdpcap, so there should be overhead on output.
So let's bypass it.

```shell
$ sudo ./out/bin/xdperf run --device=ens4 --count 10k --parallelism 15 --infinite --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200}' --batch-size 64
// omitted (middle part)
49,158,284 xmit/s, 122,799.44 Mbps
47,584,312 xmit/s, 118,875.64 Mbps
48,632,159 xmit/s, 121,524.72 Mbps
47,035,791 xmit/s, 117,617.69 Mbps
50,044,908 xmit/s, 124,941.08 Mbps
45,897,239 xmit/s, 114,771.17 Mbps
44,258,582 xmit/s, 110,253.30 Mbps
49,253,583 xmit/s, 123,073.99 Mbps
49,308,601 xmit/s, 122,573.57 Mbps
49,486,269 xmit/s, 123,342.60 Mbps
48,850,954 xmit/s, 122,464.80 Mbps
51,566,601 xmit/s, 128,884.97 Mbps
50,532,993 xmit/s, 126,293.31 Mbps
50,901,081 xmit/s, 127,582.12 Mbps
49,099,353 xmit/s, 123,009.10 Mbps
43,683,748 xmit/s, 108,397.95 Mbps
41,833,397 xmit/s, 103,661.99 Mbps
45,113,523 xmit/s, 112,254.67 Mbps
```
The numbers are about the same, but the peak reaches about 50Mpps.

### Summary of the improvements
| Optimization stage | Performance | Improvement |
|-----------|------|--------|
| Before optimization | 5–6.5 Mpps (14–19 Gbps) | Baseline |
| batch-size=64 added | 11–12.7 Mpps (33–38 Gbps) | +100% (2x) |
| bpf_xdp_store_bytes applied | 40–43 Mpps (105–113 Gbps) | +560% |
| xdpcap bypassed | 45–51 Mpps (115–129 Gbps) | +700% |

> Note: Later, the xdpcap hook (`RETURN_ACTION` / `xdpcap_hook`) was removed from the XDP program entirely, and capture moved to the non-intrusive [xdp-ninja](https://github.com/takehaya/xdp-ninja). With the branch gone from the hot path, performance equal to the "bypassed" row of the table above is now the normal default.

Per core, by the way, the performance was about 3Mpps.

```shell
ubuntu@takehaya-main:~/private/xdperf$ sudo ./out/bin/xdperf run --device=ens4 --count 1k --parallelism 1 --infinite --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1500}' --batch-size 64
// omitted
3,556,608 xmit/s, 10,249.85 Mbps
3,586,404 xmit/s, 10,335.56 Mbps
3,342,812 xmit/s, 9,633.70 Mbps
3,334,248 xmit/s, 9,608.88 Mbps
3,283,589 xmit/s, 9,463.06 Mbps
3,374,481 xmit/s, 9,724.83 Mbps
3,373,207 xmit/s, 9,721.27 Mbps
3,411,755 xmit/s, 9,832.30 Mbps
3,358,134 xmit/s, 9,677.79 Mbps
3,372,807 xmit/s, 9,720.08 Mbps
3,416,713 xmit/s, 9,846.65 Mbps
3,358,174 xmit/s, 9,677.87 Mbps
```
According to the developer, about 8Mpps per core is possible, so my impression is that there is likely more room for optimization.
cf. https://blog.tohojo.dk/2023/05/the-xdp-traffic-generator.html
cf. https://drive.google.com/file/d/1e7JWfHt2GKucZ8YZaQhXN3ehHcoNxOT6/view

### Other things that help
- Make the values stored in the map smaller
```shell
ubuntu@takehaya-main:~/private/xdperf$ sudo ./out/bin/xdperf run --device=ens4 --count 15 --parallelism 15 --infinite --batch-size 64 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200}'
// omitted
50,576,340 xmit/s, 82,065.71 Mbps
55,577,100 xmit/s, 81,185.65 Mbps
52,759,999 xmit/s, 90,257.40 Mbps
53,575,053 xmit/s, 88,963.45 Mbps
55,315,762 xmit/s, 81,972.27 Mbps
55,143,170 xmit/s, 80,380.75 Mbps
51,576,616 xmit/s, 74,317.45 Mbps
52,080,944 xmit/s, 79,093.37 Mbps
53,885,907 xmit/s, 89,294.70 Mbps
59,130,213 xmit/s, 94,118.83 Mbps
57,850,993 xmit/s, 96,557.89 Mbps
54,618,676 xmit/s, 77,691.19 Mbps
56,565,368 xmit/s, 84,988.42 Mbps
59,225,493 xmit/s, 100,117.31 Mbps
58,396,611 xmit/s, 99,576.44 Mbps
57,447,319 xmit/s, 95,174.94 Mbps
```
That is about 59Mpps, which is impressive.

### Going further?
```shell
=== NIC IRQs ===
ubuntu@takehaya-main:~/private/xdperf$ ethtool -g ens4
Ring parameters for ens4:
Pre-set maximums:
RX:                     256
RX Mini:                n/a
RX Jumbo:               n/a
TX:                     256
TX push buff len:       n/a
Current hardware settings:
RX:                     256
RX Mini:                n/a
RX Jumbo:               n/a
TX:                     256
RX Buf Len:             n/a
CQE Size:               n/a
TX Push:                off
RX Push:                off
TX push buff len:       n/a
TCP data split:         n/a
```
If the NIC environment shown here, such as the ring sizes, were better, there might be a chance of going further.

Trying different batch-size values may also be worth it.
### Aside
This implementation writes arbitrary packets into an eBPF map in advance and sends packets fast by overwriting them.
Let's see what happens when that modification is deliberately commented out.
#### 1core
It reaches roughly 5Mpps.
```shell
ubuntu@takehaya-main:~/private/xdperf$ sudo ./out/bin/xdperf run --device=ens4 --count 1 --parallelism 1 --infinite --batch-size 64 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200}'
// omitted
5,242,880 xmit/s, 60,000.00 Mbps
5,154,193 xmit/s, 58,985.06 Mbps
5,133,179 xmit/s, 58,744.57 Mbps
5,169,797 xmit/s, 59,163.63 Mbps
5,200,144 xmit/s, 59,510.93 Mbps
5,159,632 xmit/s, 59,047.30 Mbps
5,109,120 xmit/s, 58,469.24 Mbps
5,062,048 xmit/s, 57,930.54 Mbps
5,164,911 xmit/s, 59,107.72 Mbps
5,178,880 xmit/s, 59,267.58 Mbps
```

#### Multicore
The peak is roughly 69Mpps.
```shell
ubuntu@takehaya-main:~/private/xdperf$ sudo ./out/bin/xdperf run --device=ens4 --count 15 --parallelism 15 --infinite --batch-size 256 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200}'
// omitted
67,429,179 xmit/s, 771,666.21 Mbps
56,420,664 xmit/s, 645,682.77 Mbps
46,106,056 xmit/s, 527,641.94 Mbps
62,397,043 xmit/s, 714,077.49 Mbps
65,086,239 xmit/s, 744,852.89 Mbps
60,040,537 xmit/s, 687,109.42 Mbps
55,475,055 xmit/s, 634,861.62 Mbps
68,667,683 xmit/s, 785,839.27 Mbps
67,937,393 xmit/s, 777,481.76 Mbps
66,590,419 xmit/s, 762,066.87 Mbps
69,617,474 xmit/s, 796,708.76 Mbps
```

This shows that the rewrite costs about 2Mpps on one core and up to about 10Mpps with multiple cores.

## Performance tuning (Intel ice) 20260322
In short, this is about tuning on a bare-metal server.
Doing the following is a good start.

```shell
# First, iommu=pt (passthrough) bypasses DMA address translation and removes the lock contention.
# It bypasses DMA address translation and the device uses physical addresses directly, so no IOTLB flush is needed, and as a result the spinlock contention goes away.
GRUB_CMDLINE_LINUX_DEFAULT="mitigations=off iommu=pt"
sudo sed -i 's/mitigations=off/mitigations=off iommu=pt/' /etc/default/grub
sudo update-grub
sudo reboot

# making the tx ring larger means it no longer fits in the cache, so it is better to lower it
sudo ethtool -G enp138s0f0np0 tx 256
```

Below are actual before and after results. Note that this implementation does no packet randomization at all, so treat it only as a reference for a microbenchmark.

### 1core(before)
```shell
$ sudo ./out/bin/xdperf run --plugin=simpleudp.go --device=enp138s0f0np0 --plugin-path="./out/bin" --count 1 --parallelism 1 --infinite --batch-size 64 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200, "is_arp_resolve":false}'
2026-03-21T22:52:26Z    INFO    xdperf wasm plugin loader initialized
2026-03-21T22:52:26Z    INFO    calculated map sizes    {"tx_override_map_size": 2, "diff_map_size": 2}
2026-03-21T22:52:26Z    INFO    xdperf xdp code loader initialized
2026-03-21T22:52:26Z    INFO    start client mode
2026-03-21T22:52:26Z    INFO    testing simple plugin communication
[PLUGIN] [1] plugin initialized!: msg ->{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200, "is_arp_resolve":false}
[PLUGIN] [1] plugin version: dev, commit: none, date: unknown
2026-03-21T22:52:26Z    INFO    plugin initialized successfully
2026-03-21T22:52:26Z    INFO    calling plugin  {"merged_config": {"count":1,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0","dst_ip":"192.168.1.2","dst_port":10001,"is_arp_resolve":false,"payload_size":1200,"src_ip":"192.168.1.1"}}
[PLUGIN] [1] plugin_process called with input: {"src_ip":"192.168.1.1","dst_ip":"192.168.1.2","dst_mac":"ff:ff:ff:ff:ff:ff","is_arp_resolve":false,"src_port":1234,"dst_port":10001,"payload_size":1200,"count":1,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0"}
[METRIC] gen resp count 1.000000 time=2026-03-21T22:52:26.745770481Z
[PLUGIN] [1] response sent
2026-03-21T22:52:26Z    INFO    after GenerateTemplate success
2026-03-21T22:52:26Z    INFO    received response       {"pattern": "sequential", "raw_packet_template_count": 0, "variable_packet_template_count": 1}
2026-03-21T22:52:26Z    INFO    plugin call successful
2026-03-21T22:52:26Z    INFO    packet entries generated        {"template_type": "variable", "num_bases": 1, "num_entries": 1, "total_checksums": 2}
2026-03-21T22:52:26Z    INFO    packet distribution calculated  {"total_entries": 1, "num_bases": 1, "parallelism": 1, "num_cpus": 64, "counts_per_cpu": [1]}
2026-03-21T22:52:26Z    INFO    base packet maps initialized    {"num_bases": 1}
2026-03-21T22:52:26Z    INFO    diff map populated      {"num_entries": 1, "num_cpus": 64, "max_count_per_cpu": 1}
2026-03-21T22:52:26Z    INFO    checksum meta maps initialized  {"num_bases": 1, "total_checksums": 2}
2026-03-21T22:52:26Z    INFO    BPF maps initialized
2026-03-21T22:52:26Z    INFO    TX packet processing started (infinite) {"parallelism": 1, "packet_pool_size": 1, "target_pps": 0, "repeat_per_batch": 1048576, "batch_size": 64, "total_batches_per_cpu": 0, "batch_interval": "0s", "infinite_mode": true}
1,694,193 xmit/s, 827.24 Mbps
1,688,832 xmit/s, 824.62 Mbps
1,714,800 xmit/s, 837.30 Mbps
1,682,897 xmit/s, 821.73 Mbps
1,704,149 xmit/s, 832.10 Mbps
1,728,537 xmit/s, 844.01 Mbps
1,688,219 xmit/s, 824.33 Mbps
1,719,123 xmit/s, 839.42 Mbps
```

### 1core(after)
```shell
$ sudo ./out/bin/xdperf run --plugin=simpleudp.go --device=enp138s0f0np0 --plugin-path="./out/bin" --count 1 --parallelism 1 --infinite --batch-size 256 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200, "is_arp_resolve":false}'
2026-03-21T23:51:10Z    INFO    xdperf wasm plugin loader initialized
2026-03-21T23:51:10Z    INFO    calculated map sizes    {"tx_override_map_size": 2, "diff_map_size": 2}
2026-03-21T23:51:10Z    INFO    xdperf xdp code loader initialized
2026-03-21T23:51:10Z    INFO    start client mode
2026-03-21T23:51:10Z    INFO    testing simple plugin communication
[PLUGIN] [1] plugin initialized!: msg ->{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200, "is_arp_resolve":false}
[PLUGIN] [1] plugin version: dev, commit: none, date: unknown
2026-03-21T23:51:10Z    INFO    plugin initialized successfully
2026-03-21T23:51:10Z    INFO    calling plugin  {"merged_config": {"count":1,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0","dst_ip":"192.168.1.2","dst_port":10001,"is_arp_resolve":false,"payload_size":1200,"src_ip":"192.168.1.1"}}
[PLUGIN] [1] plugin_process called with input: {"src_ip":"192.168.1.1","dst_ip":"192.168.1.2","dst_mac":"ff:ff:ff:ff:ff:ff","is_arp_resolve":false,"src_port":1234,"dst_port":10001,"payload_size":1200,"count":1,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0"}
[METRIC] gen resp count 1.000000 time=2026-03-21T23:51:10.677664812Z
[PLUGIN] [1] response sent
2026-03-21T23:51:10Z    INFO    after GenerateTemplate success
2026-03-21T23:51:10Z    INFO    received response       {"pattern": "sequential", "raw_packet_template_count": 0, "variable_packet_template_count": 1}
2026-03-21T23:51:10Z    INFO    plugin call successful
2026-03-21T23:51:10Z    INFO    packet entries generated        {"template_type": "variable", "num_bases": 1, "num_entries": 1, "total_checksums": 2}
2026-03-21T23:51:10Z    INFO    packet distribution calculated  {"total_entries": 1, "num_bases": 1, "parallelism": 1, "num_cpus": 64, "counts_per_cpu": [1]}
2026-03-21T23:51:10Z    INFO    base packet maps initialized    {"num_bases": 1}
2026-03-21T23:51:10Z    INFO    diff map populated      {"num_entries": 1, "num_cpus": 64, "max_count_per_cpu": 1}
2026-03-21T23:51:10Z    INFO    checksum meta maps initialized  {"num_bases": 1, "total_checksums": 2}
2026-03-21T23:51:10Z    INFO    BPF maps initialized
2026-03-21T23:51:10Z    INFO    TX packet processing started (infinite) {"parallelism": 1, "packet_pool_size": 1, "target_pps": 0, "repeat_per_batch": 1048576, "batch_size": 256, "total_batches_per_cpu": 0, "batch_interval": "0s", "infinite_mode": true}
2,335,807 xmit/s, 22,133.43 Mbps
2,382,658 xmit/s, 22,577.37 Mbps
2,386,800 xmit/s, 22,616.62 Mbps
2,344,430 xmit/s, 22,215.13 Mbps
2,384,529 xmit/s, 22,595.10 Mbps
2,385,075 xmit/s, 22,600.27 Mbps
2,336,158 xmit/s, 22,136.75 Mbps
```

### 50core(after)
```shell
$ sudo ./out/bin/xdperf run --plugin=simpleudp.go --device=enp138s0f0np0 --plugin-path="./out/bin" --count 50 --parallelism 50 --infinite --batch-size 64 --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 64, "is_arp_resolve":false}'
2026-03-21T23:15:37Z    INFO    xdperf wasm plugin loader initialized
2026-03-21T23:15:37Z    INFO    calculated map sizes    {"tx_override_map_size": 2, "diff_map_size": 2}
2026-03-21T23:15:38Z    INFO    xdperf xdp code loader initialized
2026-03-21T23:15:38Z    INFO    start client mode
2026-03-21T23:15:38Z    INFO    testing simple plugin communication
[PLUGIN] [1] plugin initialized!: msg ->{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 64, "is_arp_resolve":false}
[PLUGIN] [1] plugin version: dev, commit: none, date: unknown
2026-03-21T23:15:38Z    INFO    plugin initialized successfully
2026-03-21T23:15:38Z    INFO    calling plugin  {"merged_config": {"count":50,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0","dst_ip":"192.168.1.2","dst_port":10001,"is_arp_resolve":false,"payload_size":64,"src_ip":"192.168.1.1"}}
[PLUGIN] [1] plugin_process called with input: {"src_ip":"192.168.1.1","dst_ip":"192.168.1.2","dst_mac":"ff:ff:ff:ff:ff:ff","is_arp_resolve":false,"src_port":1234,"dst_port":10001,"payload_size":64,"count":50,"device_mac_addr":"QKa3laLQ","device_name":"enp138s0f0np0"}
[METRIC] gen resp count 1.000000 time=2026-03-21T23:15:38.104877516Z
[PLUGIN] [1] response sent
2026-03-21T23:15:38Z    INFO    after GenerateTemplate success
2026-03-21T23:15:38Z    INFO    received response       {"pattern": "sequential", "raw_packet_template_count": 0, "variable_packet_template_count": 1}
2026-03-21T23:15:38Z    INFO    plugin call successful
2026-03-21T23:15:38Z    INFO    packet entries generated        {"template_type": "variable", "num_bases": 1, "num_entries": 50, "total_checksums": 2}
2026-03-21T23:15:38Z    INFO    packet distribution calculated  {"total_entries": 50, "num_bases": 1, "parallelism": 50, "num_cpus": 64, "counts_per_cpu": [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]}
2026-03-21T23:15:38Z    INFO    base packet maps initialized    {"num_bases": 1}
2026-03-21T23:15:38Z    INFO    diff map populated      {"num_entries": 50, "num_cpus": 64, "max_count_per_cpu": 1}
2026-03-21T23:15:38Z    INFO    checksum meta maps initialized  {"num_bases": 1, "total_checksums": 2}
2026-03-21T23:15:38Z    INFO    BPF maps initialized
2026-03-21T23:15:38Z    INFO    TX packet processing started (infinite) {"parallelism": 50, "packet_pool_size": 50, "target_pps": 0, "repeat_per_batch": 1048576, "batch_size": 64, "total_batches_per_cpu": 0, "batch_interval": "0s", "infinite_mode": true}
110,505,244 xmit/s, 89,367.34 Mbps
113,027,996 xmit/s, 91,407.53 Mbps
108,708,027 xmit/s, 87,913.90 Mbps
107,752,480 xmit/s, 87,141.13 Mbps
107,804,080 xmit/s, 87,182.86 Mbps
107,955,753 xmit/s, 87,305.53 Mbps
107,731,458 xmit/s, 87,124.13 Mbps
107,816,944 xmit/s, 87,193.27 Mbps
107,567,108 xmit/s, 86,991.22 Mbps
107,738,984 xmit/s, 87,130.22 Mbps
107,794,842 xmit/s, 87,175.39 Mbps
107,690,096 xmit/s, 87,090.68 Mbps
107,477,386 xmit/s, 86,918.66 Mbps
```

### Taking a perf profile
This seems to be a way to get kernel performance data.
```shell
# start this while the run is going
sudo perf record -g -a -- sleep 5

# looking at the output with these tells you a lot
sudo perf report --sort=symbol --no-children | head -30
```

## Performance tuning (Intel ice) 20260413
Want even more performance? So I try to skip the redundant copies of the base packet.

## NUMA-aware CPU selection (--cpu-mode)
On a multi-socket machine (two or more sockets), when the NUMA node the NIC is attached to differs from the node of the CPUs that run the worker threads, things get somewhat slower, which is easy to miss.
This is because accesses to packet buffers and BPF maps become cross-node memory accesses.
Placing the workers on CPUs of the NIC-local node therefore helps. `--cpu-mode` controls this (default `auto`).

Even on a single NUMA node, an explicit CPU list is used as given.
If the NIC has no NUMA affinity, `auto` and `local` fall back to the first N CPUs.

### First, look at your own layout
```shell
# which NUMA node the NIC is attached to (-1 means no affinity or a single node)
cat /sys/class/net/enp138s0f0np0/device/numa_node

# which CPUs are on each node
lscpu | grep NUMA
# or
numactl --hardware
```
For example, if `numa_node` is `1` and node 1 shows CPUs 24-47, you want the workers in that range.

### Modes at a glance
| Mode | Behavior |
|--------|------|
| `auto` (default) | Prefers the NIC-local node. If `--parallelism` exceeds the number of local cores, the rest spill over to other nodes |
| `local` | Only the NIC-local node. If `--parallelism` exceeds the number of cores on that node, XDPerf exits with an error (fail fast) |
| `balanced` | Spreads the workers evenly over all nodes in round-robin |
| `node:<N>` | Pins the workers to the CPUs of node N |
| `0,2,4,6` and so on | Gives the CPU numbers directly. In this case `--parallelism` is ignored, and the number of entries in the list is the thread count |

### Which mode to use
- Normally you can leave it at `auto`, and the workers go to the NIC-local node. This is fine for everyday use.
- To bind strictly and notice when the workers spill out of the local node, use `local`, which turns a spill into an error.
- To pin by hand, for example to use only one hyperthread of each core, give a CPU list directly (for example `--cpu-mode 8,10,12,14`).
- To compare against a spread-out placement, use `balanced`.

```shell
# put 8 workers on the NIC-local node (error if they spill over)
sudo ./out/bin/xdperf run --plugin=simpleudp.go --device=enp138s0f0np0 --plugin-path="./out/bin" \
  --count 10k --parallelism 8 --infinite --batch-size 64 --cpu-mode local \
  --cfg '{"dst_port": 10001, "src_ip": "192.168.1.1", "dst_ip": "192.168.1.2", "payload_size": 1200, "is_arp_resolve":false}'
```

### Checking that it works
The startup log has a `CPU selection` line. Check that `selected_cpus` lists CPU numbers of the node you wanted.
```
INFO  CPU selection  {"mode": "local", "selected_cpus": [24,25,26,27,28,29,30,31], "parallelism": 8}
```
Also note that if `auto`/`local` picks a device with `numa_node=-1` (no affinity), the workers cannot be placed on the local node and fall back to the first N cores. A physical NIC should normally have the affinity, but veth and similar devices may not.


## Choosing the XDP attach mode (--xdp-mode) 20260720

`--xdp-mode` controls the attach mode of the XDP program (default `auto`).

| Mode | Behavior |
|--------|------|
| `auto` (default) | Attach without flags (native if the driver supports it). On failure, log a warning and fall back to generic (SKB) mode |
| `native` | Force driver (native) mode. Error if it is not supported (fail fast) |
| `generic` | Force generic (SKB) mode |

In environments where native attach fails, such as ContainerLab veths, `auto` falls back to generic and keeps working.
Conversely, to avoid finding out that a performance measurement ran in generic mode without your knowing, set `native` so that a failure tells you.
Generic mode is a slow path through skbs, so performance drops a lot. When the fallback happens, XDPerf logs a warning
(`default XDP attach failed; fell back to generic (SKB) mode ...`), so do not miss it.

When receiving on veth in generic mode, the peer's NAPI does not run, unlike with a native attach,
so frames sent with live frames are dropped silently. You need to enable NAPI with `ethtool -K <dev> gro on` on the receiving
device (see [examples/simpleudp-xdp-generic](../../examples/simpleudp-xdp-generic/)).

## veth can be multi-queue (throughput in container-like environments) 20260713

A veth has 1 queue by default, and then XDP receive processing (NAPI) is serialized onto one core.
However much you raise parallelism on the sending side, there is only one way in, so throughput levels off and even degrades from enqueue contention.

```shell
# can only be set at creation (recreate an existing pair; within the limit set at creation, ethtool -L can raise or lower it)
ip link add veth0 numtxqueues 8 numrxqueues 8 type veth peer name veth1 numtxqueues 8 numrxqueues 8
```

The ndo_xdp_xmit of veth spreads frames over the RX queues by sending CPU, so with multiple queues
the parallelism of the workers carries straight over to NAPI parallelism on the receiving side.

Measured (kernel 7.2, Xeon 8362, netns pair, XDPerf 64B/1500B one-way, recv/s on the receiving side):

| Setup | 64B | 1500B |
|---|---:|---:|
| 1 queue (default), peak at par=2 | 7.4 Mpps | 4.6 Mpps (55Gbps) |
| 8 queues, par=16 | 61.3 Mpps (8.2x) | 36.7 Mpps (≈440Gbps equivalent) |

par sweep (8 queues, 64B): par2=14.9 / par4=29.8 / par8=59.5 / par16=60.9 → nearly saturated once par reaches the queue count (8).
Throughput scales almost linearly with the number of queues.

- The queue limit is 4096. This is not specific to veth but the generic rtnetlink limit, the
  `num_tx_queues > 4096` check in `net/core/rtnetlink.c`. In practice the limit is the number of cores.
- What this means for Kubernetes: almost every CNI creates the veths of real Pods with 1 queue by default, so
  XDP performance between Pods is capped by the veth settings the CNI uses, not by the kernel.
  The answer to "Does 61Mpps also happen in real Pods?" is "if the CNI creates multi-queue veths."

### Symptoms and tuning in TCP mode (--tcp) 20261019 (removed)

Frames sent with live frames go into the xdp_ring of an RX queue of the peer veth, chosen by the CPU used to send them.
The xdp_ring holds 256 frames.
When several workers send at a high rate to a veth with 1 queue, they compete for the same ring and the ring overflows.
Frames that overflow are dropped, and in TCP mode this causes retransmissions.
The number of workers is set with --parallelism.

You can recognize this symptom as follows.

- `tx_queue_N_xdp_xmit_errors` grows in `ethtool -S` on the sending side
- `rtx` grows in the per-second XDPerf output, and adding workers does not raise the speed
- When the number of workers exceeds the RX queues in use on the veth, XDPerf warns at startup. You can count the queues in use with `/sys/class/net/<dev>/queues/rx-*`. At a low send rate the ring does not overflow, so the warning can appear even when no frames are dropped

As a fix, create the veth with at least as many queues as workers.
The queue is chosen by the sending CPU number modulo the number of RX queues of the peer, so depending on which CPU numbers you choose, workers can collide even with enough queues.
The startup warning uses the RX queues in use on the sending veth as a stand-in for the peer, and does not check the queue count of a peer in another netns.
For the veths in examples, you can set the number of queues with `VETH_QUEUES`.

```shell
sudo VETH_QUEUES=8 examples/tcpstream/setup.sh
```

The measurement used veth without Cilium and native XDP, with 64 flows and MSS 1448.
The send rate was 8.7 Gbps with 1 worker on 1 queue and 81.8 Gbps with 8 workers on 8 queues, with no retransmissions in either case.
With more workers than queues, 16 workers on 8 queues, the ring overflowed again and many retransmissions occurred.

### Pods (veths created by the CNI) 20261019

The Pod veth created by Cilium 1.20.3 in veth mode had a queue limit of 32 set at creation, and actually used 1 queue.
`ip -d link` on eth0 of the Pod showed `numtxqueues 32 numrxqueues 32`, but `/sys/class/net/eth0/queues` had only `rx-0 tx-0`.

Within that limit, you can raise the number of queues in use with `ethtool -L` without recreating the veth.
Make the change on both eth0 inside the Pod and the lxc device on the host.
Changing it inside the Pod requires NET_ADMIN.

```shell
# inside the Pod
ethtool -L eth0 rx 4 tx 4
# on the host (node)
ethtool -L <lxc name> rx 4 tx 4
```

The table below shows the results of one run each on kind with Cilium 1.20.3, generic XDP and 64 flows.
On kind, the Cilium datapath limits the speed, so adding queues has little effect.
Even with 1 queue, no retransmissions occurred at this rate.

| Queues | 1 worker | 4 workers |
|---|---:|---:|
| 1 (as Cilium created it) | 83,488 segs/s | 306,372 segs/s |
| 4 (ethtool -L) | 84,528 segs/s | 339,691 segs/s |

If the CNI keeps the setting that uses only 1 queue, receive processing concentrates on that queue when you send at a high rate from inside a Pod.
How far more queues help in a setup with real NICs has not been checked yet.
