# Changelog

## [0.25.2](https://github.com/takehaya/xdperf/compare/v0.25.1...v0.25.2) (2026-12-28)


### 🐛 Bug Fixes

* **tcp:** warn when grids reuse tuples while ports sit idle ([#230](https://github.com/takehaya/xdperf/issues/230)) ([d8b0891](https://github.com/takehaya/xdperf/commit/d8b0891605ce5a18813031b4396c98b430750db3))

## [0.25.1](https://github.com/takehaya/xdperf/compare/v0.25.0...v0.25.1) (2026-12-27)


### 🐛 Bug Fixes

* **coreelf:** retry mixed and paced loads with the verifier log in debug mode ([#228](https://github.com/takehaya/xdperf/issues/228)) ([34cecd5](https://github.com/takehaya/xdperf/commit/34cecd55fcded03fdba5d1812eb1396a1a5f2750))


### 📝 Documentation

* **cli:** match the CLI reference to the code ([#225](https://github.com/takehaya/xdperf/issues/225)) ([4c04310](https://github.com/takehaya/xdperf/commit/4c043109d38ef933de18699f921a980a58d8ba0e))
* departure-time pages in both languages, English links from English files ([#227](https://github.com/takehaya/xdperf/issues/227)) ([70085fe](https://github.com/takehaya/xdperf/commit/70085feb3fefeffcae07f582e14781f331c7468b))
* drop an empty tips section, flag an unverifiable startup value ([#229](https://github.com/takehaya/xdperf/issues/229)) ([c4255c7](https://github.com/takehaya/xdperf/commit/c4255c7d791caf1d1c82ff77da82847ebc7ece45))

## [0.25.0](https://github.com/takehaya/xdperf/compare/v0.24.1...v0.25.0) (2026-12-27)


### 🎉 Features

* **check:** add "xdperf check" with timing and arrival ([#175](https://github.com/takehaya/xdperf/issues/175)) ([eb489e4](https://github.com/takehaya/xdperf/commit/eb489e46931f6d8e843a13e7c435a3b531816f5d))
* schedule departure times with --pps and plugin schedules ([#171](https://github.com/takehaya/xdperf/issues/171)) ([74b7f79](https://github.com/takehaya/xdperf/commit/74b7f79cf2387af847ac1222ba11e6d7e2c1c828))
* **tcp-server:** answer requests with fixed single-segment responses ([#209](https://github.com/takehaya/xdperf/issues/209)) ([b6fcaa1](https://github.com/takehaya/xdperf/commit/b6fcaa1a37fba2941ad018ee242b92b7ec93a574))
* **tcp-server:** serialize per-flow state with atomic trylock ([#178](https://github.com/takehaya/xdperf/issues/178)) ([9551d37](https://github.com/takehaya/xdperf/commit/9551d374a46326ab408cef5094e38d33972c1783))
* **tcp-server:** support multi-port listen and RFC 7323 timestamps ([#179](https://github.com/takehaya/xdperf/issues/179)) ([022518f](https://github.com/takehaya/xdperf/commit/022518fe145c21622ea897d6c7217b129678e94f))
* **tcp-server:** support symmetric tunnels and defer BPF load ([#180](https://github.com/takehaya/xdperf/issues/180)) ([c20c119](https://github.com/takehaya/xdperf/commit/c20c1193b138ac4bea2727ef561118e38d3a3f89))
* **tcp-server:** validate responder options and export responder counters ([#211](https://github.com/takehaya/xdperf/issues/211)) ([1ecd869](https://github.com/takehaya/xdperf/commit/1ecd8692e3aa9263381b5f4bb4e9b4c1aee3dfbc))
* **tcp-server:** warn when --tcp-respond may run out of tailroom ([#213](https://github.com/takehaya/xdperf/issues/213)) ([56d61ac](https://github.com/takehaya/xdperf/commit/56d61acb4cbc4bc9156b7a0ae8f9d367ff72c6f1))
* **tcp:** allow --infinite for TCP and mixed variants ([#172](https://github.com/takehaya/xdperf/issues/172)) ([28e0052](https://github.com/takehaya/xdperf/commit/28e0052a62f26647ae73cd754a222f0fcc94fe4b))
* **tcp:** let workers sleep between TX runs ([#200](https://github.com/takehaya/xdperf/issues/200)) ([968c087](https://github.com/takehaya/xdperf/commit/968c087f5b2952ec26f062ac54fafaa6e5f030c2))
* **tcp:** stream --tcp-flow-report via BPF ringbuf on port reuse ([#177](https://github.com/takehaya/xdperf/issues/177)) ([ce43a9c](https://github.com/takehaya/xdperf/commit/ce43a9ce56f59e663075d1c364edf27c02d87433))
* **tcp:** support multi-variant connections, packet mixing, and --count ([#174](https://github.com/takehaya/xdperf/issues/174)) ([5e2b5e1](https://github.com/takehaya/xdperf/commit/5e2b5e1c5c596242859e615e39f7463d9fec8a52))
* **tcp:** unlock 2D source-IP x port reuse for high-CPS scaling ([#176](https://github.com/takehaya/xdperf/issues/176)) ([8c583dc](https://github.com/takehaya/xdperf/commit/8c583dc9a1a0f27ee3e76c119d0ff32fc81c51c5))


### 🐛 Bug Fixes

* release scheduled workers stuck behind an XDP dispatcher update ([#183](https://github.com/takehaya/xdperf/issues/183)) ([1ba4ee3](https://github.com/takehaya/xdperf/commit/1ba4ee34ba1069f566b9647cf3cd3e7a2145a2de))
* **scripts:** compare function and map BTF in compare_bpf_objects ([#195](https://github.com/takehaya/xdperf/issues/195)) ([1c56fc5](https://github.com/takehaya/xdperf/commit/1c56fc5ac6b5be43fd721dc66b465221e5bbe164))
* **srv6:** drop the JSON quotes from the default segment list ([#187](https://github.com/takehaya/xdperf/issues/187)) ([918670f](https://github.com/takehaya/xdperf/commit/918670f8c60ebd1e09e0d6c28659da617d8006df))
* **tcp-server:** answer stripped QinQ and keyed GRE, count unsupported tunnels ([#218](https://github.com/takehaya/xdperf/issues/218)) ([bb2a76f](https://github.com/takehaya/xdperf/commit/bb2a76f6e435285c71093396d3213579cd827bdc))
* **tcp-server:** keep debug-retry loads, preserve flow reports, key full tunnel endpoints, hand contended resets to the owner ([#220](https://github.com/takehaya/xdperf/issues/220)) ([ba12216](https://github.com/takehaya/xdperf/commit/ba122162203b35cffa060f1e875ac43bd93dec78))
* **tcp-server:** refuse --tcp-listen ranges that would cut host TCP connections ([#215](https://github.com/takehaya/xdperf/issues/215)) ([fd79b18](https://github.com/takehaya/xdperf/commit/fd79b18e041e2ba11d280ccba37f900b5acdd82a))
* **tcp-server:** split MTU, timestamp and window counters; align TCP docs with the code ([#221](https://github.com/takehaya/xdperf/issues/221)) ([045a23e](https://github.com/takehaya/xdperf/commit/045a23ed761d23648c2b4e4aa5a9267c131ab0ae))
* **tcp:** keep one-worker runs at their target rate ([#199](https://github.com/takehaya/xdperf/issues/199)) ([7df6a3c](https://github.com/takehaya/xdperf/commit/7df6a3c62e630c1b31f67de9fa32af1b204e82c3))
* **tcp:** return idle count reservations during port quarantine ([#217](https://github.com/takehaya/xdperf/issues/217)) ([82d429e](https://github.com/takehaya/xdperf/commit/82d429eb722786553ad62eb51003be4e20354f07))
* **tcp:** size maps from the plan, check run bounds before loading, hand off freed grid ports ([#219](https://github.com/takehaya/xdperf/issues/219)) ([4a8c3c2](https://github.com/takehaya/xdperf/commit/4a8c3c2950c88baf3dcd43fb9076a9152dd350da))
* **xdperf:** stop unpaced packet runs on a signal and keep --count exact ([#184](https://github.com/takehaya/xdperf/issues/184)) ([8199f36](https://github.com/takehaya/xdperf/commit/8199f36938e18f89d07a25bb0e582d0b70794253))


### 📝 Documentation

* add an mdBook documentation site published to GitHub Pages ([#181](https://github.com/takehaya/xdperf/issues/181)) ([aff1600](https://github.com/takehaya/xdperf/commit/aff1600a6065a05b27091fb1ae860cc0eafd0690))
* English and Japanese versions of every site page ([#224](https://github.com/takehaya/xdperf/issues/224)) ([6fa04bc](https://github.com/takehaya/xdperf/commit/6fa04bc5b4b6291cce8a80962e75e81a54b7210a))
* write the product name as XDPerf ([#223](https://github.com/takehaya/xdperf/issues/223)) ([b6d1fbb](https://github.com/takehaya/xdperf/commit/b6d1fbbb0bc193aa4c25d7073ea4e55148c6646d))


### ♻️ Code Refactoring

* **bpf:** split the send path functions of xdp_prog.c into helpers ([#191](https://github.com/takehaya/xdperf/issues/191)) ([87a01d7](https://github.com/takehaya/xdperf/commit/87a01d77a6bc8f3459a785d12d9afaf6c2247bd2))
* **bpf:** split the TCP client state machine of xdp_tcp.h into helpers ([#194](https://github.com/takehaya/xdperf/issues/194)) ([819a46f](https://github.com/takehaya/xdperf/commit/819a46fd38a49d59d22af5a12fd62ce195d15f89))
* **bpf:** split the TCP responder program and its reply builders ([#205](https://github.com/takehaya/xdperf/issues/205)) ([1b5a4f1](https://github.com/takehaya/xdperf/commit/1b5a4f150d47982ef36ccefb1da19934258d5df9))
* **bpf:** split the TCP responder's tunnel and option parsers ([#204](https://github.com/takehaya/xdperf/issues/204)) ([399ddd1](https://github.com/takehaya/xdperf/commit/399ddd1c2122bcda2bb7b4448e908953170cd25c))
* **bpf:** split the TCP template, encapsulation and mixed RX functions into helpers ([#197](https://github.com/takehaya/xdperf/issues/197)) ([b7483c2](https://github.com/takehaya/xdperf/commit/b7483c278c8cc0018789656d6880e4cc5b1da208))
* **bpf:** split the TCP TX decision template into per-state helpers ([#198](https://github.com/takehaya/xdperf/issues/198)) ([64c895b](https://github.com/takehaya/xdperf/commit/64c895b407ed93eb78965063cbffca77542435fa))
* **bpf:** walk the TCP decap layers with shared per-header helpers ([#192](https://github.com/takehaya/xdperf/issues/192)) ([440b190](https://github.com/takehaya/xdperf/commit/440b19013dc3f1df3830e701b325679175d78677))
* bring packetdefs-gen and the mixed RX check script under cccc limits ([#185](https://github.com/takehaya/xdperf/issues/185)) ([93cebca](https://github.com/takehaya/xdperf/commit/93cebca61f5b52901a43b3931f2aaf5b7030f30a))
* **coreelf:** split the mixed RX program rewrites into phases ([#190](https://github.com/takehaya/xdperf/issues/190)) ([21475e4](https://github.com/takehaya/xdperf/commit/21475e49ec9afdd9df015e8c1d9c67ed5791ec6f))
* **plugins:** split plugin_process of gtpv1u, srv6 and vxlan into phases ([#188](https://github.com/takehaya/xdperf/issues/188)) ([2f5892c](https://github.com/takehaya/xdperf/commit/2f5892cd71fba9a29110f1d48fffcaed149d9cab))
* split CheckArrival, the sink's main and the pace watchdog loop ([#193](https://github.com/takehaya/xdperf/issues/193)) ([ede8cea](https://github.com/takehaya/xdperf/commit/ede8cea42fe4b8e5bf35251b494c84809f5acbca))
* **tcp:** factorize per-flow source IPs out of tcp_template_map ([#173](https://github.com/takehaya/xdperf/issues/173)) ([2f6c64d](https://github.com/takehaya/xdperf/commit/2f6c64dbec65aef4b675aafd39f51d0a8f729163))
* **tcp:** split parseTCPEncapsulation into per-header parsers ([#186](https://github.com/takehaya/xdperf/issues/186)) ([03ead34](https://github.com/takehaya/xdperf/commit/03ead34da819199af0578d99eeaa551dec3d61cc))
* **xdperf:** split diff entry generation and diff_map writes into steps ([#189](https://github.com/takehaya/xdperf/issues/189)) ([024b19f](https://github.com/takehaya/xdperf/commit/024b19f6a04fadc8535be1e139e181109e07ed78))
* **xdperf:** split prepareMixed and parseTCPExchange by phase ([#196](https://github.com/takehaya/xdperf/issues/196)) ([5563804](https://github.com/takehaya/xdperf/commit/5563804f146c4445c42580cafbb687a2cfdb9306))
* **xdperf:** split readCollection, NewXdperf and runTXPacket into phases ([#203](https://github.com/takehaya/xdperf/issues/203)) ([22b78d9](https://github.com/takehaya/xdperf/commit/22b78d902cd6a07f02b71a1ce43f73d5694e456f))
* **xdperf:** split runTCP and the TCP map setup into phases ([#201](https://github.com/takehaya/xdperf/issues/201)) ([51bcbe0](https://github.com/takehaya/xdperf/commit/51bcbe044ac5f0b91ea688c3bd0f73d238257be3))
* **xdperf:** split Validate, resolveTCPListen and sweepTCPServerFlows ([#206](https://github.com/takehaya/xdperf/issues/206)) ([49fd8fd](https://github.com/takehaya/xdperf/commit/49fd8fd360de0773c5493560aef3c5ac1422882f))

## [0.24.1](https://github.com/takehaya/xdperf/compare/v0.24.0...v0.24.1) (2026-11-20)


### 📝 Documentation

* add a summary and netkit-l2/l3 results to the netkit and veth I/O benchmark ([#170](https://github.com/takehaya/xdperf/issues/170)) ([e4eb97e](https://github.com/takehaya/xdperf/commit/e4eb97e77e84bf072b783c5648574b076f3c4239))
* record multi-queue veth scaling (301.5 Mpps / 225.7 Gbps), dynamic ethtool -L, and cgroup CPU limit verifications ([#168](https://github.com/takehaya/xdperf/issues/168)) ([8d5c3ac](https://github.com/takehaya/xdperf/commit/8d5c3ac04851b63f96de0f78c96984d55c2275af))

## [0.24.0](https://github.com/takehaya/xdperf/compare/v0.23.1...v0.24.0) (2026-11-19)


### 🎉 Features

* add netkit live-frame TX guardrail, fastpath helper, and E2E scenario ([#161](https://github.com/takehaya/xdperf/issues/161)) ([25d4a2a](https://github.com/takehaya/xdperf/commit/25d4a2ae84c586cde20d40843d6dd55dd823c7b8))
* **bpf:** request/response rounds for the TCP client ([#163](https://github.com/takehaya/xdperf/issues/163)) ([32abf13](https://github.com/takehaya/xdperf/commit/32abf13d88312eee36bf6212f5d94e1cb90554ef))
* **tcp:** request/response rounds from the plugin API ([#164](https://github.com/takehaya/xdperf/issues/164)) ([8a5e230](https://github.com/takehaya/xdperf/commit/8a5e230a97e28cba8430a29e3bf7749ea4d4727e))


### 🐛 Bug Fixes

* **xdperf:** check post-attach NDO_XMIT for NICs enabling XDP TX dynamically ([#162](https://github.com/takehaya/xdperf/issues/162)) ([1173b5e](https://github.com/takehaya/xdperf/commit/1173b5e8a9d020859b7b277f73d18aa3b694eb02))


### ⚡ Performance Improvements

* **bpf:** verify the GENEVE option walk and outer header fixups once ([#165](https://github.com/takehaya/xdperf/issues/165)) ([1f45fe9](https://github.com/takehaya/xdperf/commit/1f45fe92f51028decbbc5ab476ea14539e88123f))


### 📝 Documentation

* record 400G ConnectX-7 results ([#154](https://github.com/takehaya/xdperf/issues/154)) ([29aa302](https://github.com/takehaya/xdperf/commit/29aa3027942107ca61d64391f9f0c4b977fc9975))
* record veth 8-way packet I/O comparison and netkit 100G/400G benchmark results ([#166](https://github.com/takehaya/xdperf/issues/166)) ([0c4e141](https://github.com/takehaya/xdperf/commit/0c4e141e3155afc9f1fa7fe6796e79e95fb78507))
* **tcp:** document request/response rounds and add the tcp-exchange example ([#167](https://github.com/takehaya/xdperf/issues/167)) ([7c42a96](https://github.com/takehaya/xdperf/commit/7c42a967ae2c1c80ad84a233728cd47c488c0203))

## [0.23.1](https://github.com/takehaya/xdperf/compare/v0.23.0...v0.23.1) (2026-11-18)


### 🐛 Bug Fixes

* **examples:** gate scenarios on kernel live-frames support, not veth readiness ([#158](https://github.com/takehaya/xdperf/issues/158)) ([19a6081](https://github.com/takehaya/xdperf/commit/19a6081a9893a8b80bd9c7b46b3485bf2b570140))
* initialize every packet buffer before applying diffs ([#155](https://github.com/takehaya/xdperf/issues/155)) ([b2b7dbf](https://github.com/takehaya/xdperf/commit/b2b7dbf6f231999a5d3cf428c49f69de7befdd74))


### ⚡ Performance Improvements

* **cli:** default --batch-size to 256 ([#157](https://github.com/takehaya/xdperf/issues/157)) ([b5fb69f](https://github.com/takehaya/xdperf/commit/b5fb69f4c5370ed46b921cbc2cf78803ca4f945d))
* streamline fixed-size UDP packet transmission ([#156](https://github.com/takehaya/xdperf/issues/156)) ([a78fc1e](https://github.com/takehaya/xdperf/commit/a78fc1e9b86a7ec0cc9313782de64c59f7267606))

## [0.23.0](https://github.com/takehaya/xdperf/compare/v0.22.0...v0.23.0) (2026-10-23)


### 🎉 Features

* open TCP connections at a target rate and reuse source ports after a quarantine ([#152](https://github.com/takehaya/xdperf/issues/152)) ([9e66b63](https://github.com/takehaya/xdperf/commit/9e66b6339edd2ae13c8239f434ee326597a24016))

## [0.22.0](https://github.com/takehaya/xdperf/compare/v0.21.0...v0.22.0) (2026-10-23)


### 🎉 Features

* add JSON summaries for final run statistics ([#148](https://github.com/takehaya/xdperf/issues/148)) ([c4f5930](https://github.com/takehaya/xdperf/commit/c4f5930bac9642ce8029d7d7c6a5579e642425ea))
* repeat TCP connections and report achieved CPS ([#149](https://github.com/takehaya/xdperf/issues/149)) ([fff25fd](https://github.com/takehaya/xdperf/commit/fff25fd421ebc65c4a61904cc3dd4c12304580e4))


### 🐛 Bug Fixes

* probe XDP capabilities without reconfiguring NICs ([#150](https://github.com/takehaya/xdperf/issues/150)) ([7100a5e](https://github.com/takehaya/xdperf/commit/7100a5ed57062ca7e681b2d274ffc20130080531))


### 📝 Documentation

* clarify sequential parameter combinations ([#146](https://github.com/takehaya/xdperf/issues/146)) ([c4b776e](https://github.com/takehaya/xdperf/commit/c4b776e90c26ba4d68930ddc2b0fdf9ec18f0bcd))
* explain what window_stalls counts in TCP statistics ([#147](https://github.com/takehaya/xdperf/issues/147)) ([d8ea3ea](https://github.com/takehaya/xdperf/commit/d8ea3eaa4e493b3e494e63fffb09f836619a901e))

## [0.21.0](https://github.com/takehaya/xdperf/compare/v0.20.0...v0.21.0) (2026-10-22)


### ⚠ BREAKING CHANGES

* remove --tcp and client-only TCP flags. Explicit MSS, RTO and VLAN flags now require --tcp-server, including environment values. Use tcpflow.go plugin settings for TCP senders.

### 🎉 Features

* configure mixed TCP flow knobs from plugins ([#143](https://github.com/takehaya/xdperf/issues/143)) ([1ccd6e3](https://github.com/takehaya/xdperf/commit/1ccd6e334da7ac189d7937f6834e2f1b766d234b))
* remove the standalone TCP client ([#144](https://github.com/takehaya/xdperf/issues/144)) ([99151d3](https://github.com/takehaya/xdperf/commit/99151d34859a57bf0a74c06ecf773d800e307d3b))


### ⚡ Performance Improvements

* scan up to eight owned flows per mixed TCP opportunity ([#141](https://github.com/takehaya/xdperf/issues/141)) ([48e36ad](https://github.com/takehaya/xdperf/commit/48e36ad13e99a108013cbca6fab263ea88625fd7))


### 📝 Documentation

* explain TCP responder VLAN flags and refresh stale comments ([#145](https://github.com/takehaya/xdperf/issues/145)) ([c463012](https://github.com/takehaya/xdperf/commit/c4630121864bdf07c918db80dd0c9a0146b927ee))

## [0.20.0](https://github.com/takehaya/xdperf/compare/v0.19.2...v0.20.0) (2026-10-22)


### ⚠ BREAKING CHANGES

* mixed --count now limits packet and TCP worker frames, including handshake, retransmission and probe frames, instead of only sizing the packet pool. Mixed counts must fit int64.

### 🎉 Features

* allow TCP-only plugin variant sets ([#137](https://github.com/takehaya/xdperf/issues/137)) ([a3bc8c4](https://github.com/takehaya/xdperf/commit/a3bc8c4934e5bbc1190e5767fba70841befa54c3))
* count mixed worker frames with shared budgets ([#139](https://github.com/takehaya/xdperf/issues/139)) ([dbb398c](https://github.com/takehaya/xdperf/commit/dbb398c089d813c07fc9aeeb8310a00b3728c4b3))
* **plugins:** add minimal TCP and TCP/UDP examples ([#138](https://github.com/takehaya/xdperf/issues/138)) ([ef4a98a](https://github.com/takehaya/xdperf/commit/ef4a98a3cb159ff9fd1ec09c263d5ce26f2efcd5))


### 🔧 Miscellaneous Chores

* keep breaking changes on minor bumps before 1.0 ([#140](https://github.com/takehaya/xdperf/issues/140)) ([0133dbd](https://github.com/takehaya/xdperf/commit/0133dbd3657e778ff17038114b921106c83df3e3))


### ♻️ Code Refactoring

* **examples:** standardize TCP scenarios and extract Python helpers ([#135](https://github.com/takehaya/xdperf/issues/135)) ([bbfc831](https://github.com/takehaya/xdperf/commit/bbfc831ffc7225bb15096e87ac772700ffe48cb8))

## [0.19.2](https://github.com/takehaya/xdperf/compare/v0.19.1...v0.19.2) (2026-10-21)


### 🐛 Bug Fixes

* preserve packet count across PPS batches and workers ([#133](https://github.com/takehaya/xdperf/issues/133)) ([11737cd](https://github.com/takehaya/xdperf/commit/11737cd25a73d44e1c1f342a7f5d64e1196add3a))


### 📝 Documentation

* record the Cilium datapath plugin check for shared VXLAN definitions ([#132](https://github.com/takehaya/xdperf/issues/132)) ([14c235a](https://github.com/takehaya/xdperf/commit/14c235a2296348011acf8c274c02365388faa5c1))

## [0.19.1](https://github.com/takehaya/xdperf/compare/v0.19.0...v0.19.1) (2026-10-20)


### 🐛 Bug Fixes

* **release:** include mixed Go and C VXLAN plugins ([#130](https://github.com/takehaya/xdperf/issues/130)) ([f56c9c1](https://github.com/takehaya/xdperf/commit/f56c9c1a5f794548e185afb2a403d2f6ede6e3a9))

## [0.19.0](https://github.com/takehaya/xdperf/compare/v0.18.0...v0.19.0) (2026-10-20)


### 🎉 Features

* add XDP TCP stream client (--tcp) and TCP responder (--tcp-server) ([#114](https://github.com/takehaya/xdperf/issues/114)) ([5b5fc55](https://github.com/takehaya/xdperf/commit/5b5fc5571140e2e3480e1c34242e00e96aae39b2))
* generate guest packet definitions from shared C headers ([#127](https://github.com/takehaya/xdperf/issues/127)) ([23228c6](https://github.com/takehaya/xdperf/commit/23228c6902a21dc4c4ec25f824634b3a8e6eea92))
* **mixed:** mix weighted TCP flow variants, packet templates and tunnels into packet generation ([#120](https://github.com/takehaya/xdperf/issues/120)) ([7b16bbc](https://github.com/takehaya/xdperf/commit/7b16bbcb9dfc01922d1a43e4f5307360b6c5a259))
* **plugins:** add a C VXLAN Wasm generator and CI integration ([#119](https://github.com/takehaya/xdperf/issues/119)) ([782ad15](https://github.com/takehaya/xdperf/commit/782ad155c19117943256d4c3d26c05211e790922))
* **tcp:** add a per-flow ledger and --tcp-flow-report ([#117](https://github.com/takehaya/xdperf/issues/117)) ([34c5d9f](https://github.com/takehaya/xdperf/commit/34c5d9fc7e7c12b52e3532b2c17120e7662dac3b))
* **tcp:** add timestamps and per-flow payload templates ([#126](https://github.com/takehaya/xdperf/issues/126)) ([fd1ae02](https://github.com/takehaya/xdperf/commit/fd1ae020af669acdfa02ffce05f9c3aa18849e10))
* **tcp:** parse tunneled replies by the inner flow tuple ([#125](https://github.com/takehaya/xdperf/issues/125)) ([beff4d8](https://github.com/takehaya/xdperf/commit/beff4d80cc905c451d79e7e79d13fa9a17847149))
* **veth:** warn about queue contention and support multiqueue examples ([#118](https://github.com/takehaya/xdperf/issues/118)) ([942913f](https://github.com/takehaya/xdperf/commit/942913f9031766bbfd1f9eec4aabaeafcd42db64))


### 🐛 Bug Fixes

* **cli:** honor XDPERF environment variables ([#129](https://github.com/takehaya/xdperf/issues/129)) ([535c5a7](https://github.com/takehaya/xdperf/commit/535c5a7267e567022318c5a3f17b1d5e0b8528b4))
* **tcp:** give every connection its own IPv4 ID counter ([#116](https://github.com/takehaya/xdperf/issues/116)) ([9d0bb03](https://github.com/takehaya/xdperf/commit/9d0bb039ec69ffc2dc914cab10b97616323dcf74))


### ⚡ Performance Improvements

* **mixed:** specialize TCP builders before verification ([#124](https://github.com/takehaya/xdperf/issues/124)) ([04a8a68](https://github.com/takehaya/xdperf/commit/04a8a68cde588e0d147ae5a8082a5f7814dfe974))


### 📝 Documentation

* synchronize mixed traffic guides with main ([#128](https://github.com/takehaya/xdperf/issues/128)) ([008bb3d](https://github.com/takehaya/xdperf/commit/008bb3d2f671ad01eaf486219636da9b2c83e0f0))

## [0.18.0](https://github.com/takehaya/xdperf/compare/v0.17.0...v0.18.0) (2026-07-26)


### 🎉 Features

* **plugins:** add srv6 plugin (RFC 8754) ([#112](https://github.com/takehaya/xdperf/issues/112)) ([65310ee](https://github.com/takehaya/xdperf/commit/65310eeb96b532a4f992e13127942cb8e9452c97))

## [0.17.0](https://github.com/takehaya/xdperf/compare/v0.16.0...v0.17.0) (2026-07-21)


### 🎉 Features

* add --rx-device to split TX and RX devices in one process ([#109](https://github.com/takehaya/xdperf/issues/109)) ([c4ee3a6](https://github.com/takehaya/xdperf/commit/c4ee3a6fea521f2ac44dd619b740aa6f8b305926))


### 📝 Documentation

* **xdp:** fix ipv6_find_transport comment to say segment[0] ([#111](https://github.com/takehaya/xdperf/issues/111)) ([93f6f2b](https://github.com/takehaya/xdperf/commit/93f6f2b0bd863bf930d72d6e2cad57198f7927d4))

## [0.16.0](https://github.com/takehaya/xdperf/compare/v0.15.0...v0.16.0) (2026-07-20)


### 🎉 Features

* **examples:** OTLP metrics export scenario ([#105](https://github.com/takehaya/xdperf/issues/105)) ([b70665f](https://github.com/takehaya/xdperf/commit/b70665f90564753d615db9d9a479c46c8ce6e0cf))
* **examples:** veth-based end-to-end test scenarios with CI ([#96](https://github.com/takehaya/xdperf/issues/96)) ([06f3fc2](https://github.com/takehaya/xdperf/commit/06f3fc268a30fd1cb393cea13b750745cb581feb))
* **metrics:** OTLP push export for TX/RX and NIC statistics ([#98](https://github.com/takehaya/xdperf/issues/98)) ([5556084](https://github.com/takehaya/xdperf/commit/5556084cef5ba26d1d9f8cf51bc8902a6425de31))
* **plugins:** configurable simpleudp sweep range; docs: kernel 7.2 benchmark addendum ([#106](https://github.com/takehaya/xdperf/issues/106)) ([a37437c](https://github.com/takehaya/xdperf/commit/a37437cbcaebe933d8c47a9c4579b343c2333310))
* XDP attach mode selection (--xdp-mode) with generic fallback ([#107](https://github.com/takehaya/xdperf/issues/107)) ([2f5b9fc](https://github.com/takehaya/xdperf/commit/2f5b9fcfc3bf2b13ebb16f89544ecee6d1aae66d))


### 🐛 Bug Fixes

* **bpf:** load on kernel 7.2+ by keeping subprogs within 5 register args; CI coverage for rc kernels ([#104](https://github.com/takehaya/xdperf/issues/104)) ([2e49b97](https://github.com/takehaya/xdperf/commit/2e49b9739f5be13c6776110be36bd0d3af080f47))
* **ci:** reference prod_count output in bpf generate auto-commit gate ([#99](https://github.com/takehaya/xdperf/issues/99)) ([4ac2158](https://github.com/takehaya/xdperf/commit/4ac215807d5fcc4ba17d6c52f104d053143d264e))


### 📝 Documentation

* **examples:** convert topology diagrams to mermaid ([#108](https://github.com/takehaya/xdperf/issues/108)) ([1f33f15](https://github.com/takehaya/xdperf/commit/1f33f155224880db958181c71b8ffbabed2205ff))
* **tips:** veth multi-queue for container-grade throughput ([1c8260e](https://github.com/takehaya/xdperf/commit/1c8260e477cdc5eadd043c99b85c0a235507642f))

## [0.15.0](https://github.com/takehaya/xdperf/compare/v0.14.0...v0.15.0) (2026-06-29)


### 🎉 Features

* **plugins:** optional outer 802.1Q VLAN tag for simpleudp ([#92](https://github.com/takehaya/xdperf/issues/92)) ([7038a87](https://github.com/takehaya/xdperf/commit/7038a8725f73d8d54a461a07aea9fb2502141c03))

## [0.14.0](https://github.com/takehaya/xdperf/compare/v0.13.0...v0.14.0) (2026-06-29)


### 🎉 Features

* **plugins:** optional outer 802.1Q VLAN tag for vxlan ([#89](https://github.com/takehaya/xdperf/issues/89)) ([2041144](https://github.com/takehaya/xdperf/commit/20411448ec1d8331a20cc47a60f48216829af796))

## [0.13.0](https://github.com/takehaya/xdperf/compare/v0.12.0...v0.13.0) (2026-06-29)


### 🎉 Features

* GTPv1-U traffic plugin + capture via xdp-ninja (drop in-tree xdpcap) ([aecbe16](https://github.com/takehaya/xdperf/commit/aecbe16c83c041430b833ceeac923c2f7f348f47))
* **plugins:** add gtpv1u GTP-U (5G/4G) traffic plugin ([b400189](https://github.com/takehaya/xdperf/commit/b400189a20b1be7ba88b9bf250638419bafe9875))
* **plugins:** add VXLAN (RFC 7348) traffic plugin ([6880802](https://github.com/takehaya/xdperf/commit/6880802f52eaa9ba802ae9da9dbaa746c1bd61c3))
* **plugins:** add VXLAN (RFC 7348) traffic plugin ([236b2f3](https://github.com/takehaya/xdperf/commit/236b2f38f296cf9307e17414d41a4d087ce15a20))
* VM-to-VM lab and 100G real-NIC XDP benchmark ([#84](https://github.com/takehaya/xdperf/issues/84)) ([e1e8a8d](https://github.com/takehaya/xdperf/commit/e1e8a8d05fb176a20f9d385c7d5c60c0fe81983c))


### 🐛 Bug Fixes

* **plugins:** address gtpv1u review feedback ([ff9aec2](https://github.com/takehaya/xdperf/commit/ff9aec22ba608373ea64f0adb311fe078db4f0c8))
* **plugins:** reject reversed gtpv1u ranges, sweep inner port from inner_src_port ([07e703a](https://github.com/takehaya/xdperf/commit/07e703af4a77f4c18d946ef3d0ccef605aa507e4))
* **plugins:** validate gtpv1u pdu_type and inner_proto ([f388808](https://github.com/takehaya/xdperf/commit/f388808d663aa49164fe483c0a639f5ccc6a56dd))


### ⚡ Performance Improvements

* **cli:** default --batch-size to 64 ([693b97c](https://github.com/takehaya/xdperf/commit/693b97c8a3584c7778593879e5547e1f02c6166b))


### 📝 Documentation

* AGENTS.md を本体化 + --cpu-mode/xdp-ninja 反映、リポ運用ファイル追跡 ([#87](https://github.com/takehaya/xdperf/issues/87)) ([9501581](https://github.com/takehaya/xdperf/commit/9501581a36c6c78878a787415356c18b48fedef9))


### ♻️ Code Refactoring

* **bpf:** drop the in-tree xdpcap hook, capture via xdp-ninja ([2d72782](https://github.com/takehaya/xdperf/commit/2d727821aeebaa496015bfe1888d2c4200972db8))
* **plugins:** simplify vxlan plugin internals ([1fdc3c0](https://github.com/takehaya/xdperf/commit/1fdc3c0fdf20ea0c0da508c17faf139187e74738))

## [0.12.0](https://github.com/takehaya/xdperf/compare/v0.11.3...v0.12.0) (2026-06-24)


### 🎉 Features

* add NUMA-aware CPU selection ([df67635](https://github.com/takehaya/xdperf/commit/df6763538b56c37ab32d5a6425f6e0c98f60272e))
* add NUMA-aware CPU selection for worker threads ([443e4f9](https://github.com/takehaya/xdperf/commit/443e4f95650282c6ffb211c2e7a19bb1d1df64f2))


### 🐛 Bug Fixes

* address code review findings (cpu-mode validation, diff_map cap, plugin safety) ([b781696](https://github.com/takehaya/xdperf/commit/b7816966d11a8788e5ef6428fa6dddbc1db5ab78))
* honor payload_size in simpleudp.tinygo plugin ([c8c28bc](https://github.com/takehaya/xdperf/commit/c8c28bc8797d277a927e88c6d07432dc177d4a93))
* split len_changed checksum path to fit BPF verifier limit on Linux 7.x ([5e095f6](https://github.com/takehaya/xdperf/commit/5e095f6516422c4008a3bcfb48dad3708b5e442d))
* split len_changed checksum path to fit BPF verifier limit on Linux 7.x ([a52af4c](https://github.com/takehaya/xdperf/commit/a52af4cc7c19d21d616c5fce87efaa7e63eabff8))


### 📝 Documentation

* fix inaccurate comments flagged in Copilot review ([93e2b3a](https://github.com/takehaya/xdperf/commit/93e2b3ac5a315888a5849363600ef51d2058d72c))


### ♻️ Code Refactoring

* address code review suggestions (shared checksum helper, ctx, plugin cleanups) ([3f08caa](https://github.com/takehaya/xdperf/commit/3f08caab1a36a2c248428194ebc429dcdef7bdb7))

## [0.11.3](https://github.com/takehaya/xdperf/compare/v0.11.2...v0.11.3) (2026-04-13)


### 🐛 Bug Fixes

* prevent csum_cached on partial cache or len_changed entries ([80c2a6c](https://github.com/takehaya/xdperf/commit/80c2a6caa3bc9d693b2488588713bcd08ac9cfa0))


### ⚡ Performance Improvements

* enable checksum caching for len_changed entries (IMIX support) ([8bccded](https://github.com/takehaya/xdperf/commit/8bccded4f444bb952a1629d2e1f297fd7d622f10))
* optimize XDP TX path with copy skip, checksum caching, and pre-computed bitmasks ([1fc3b1f](https://github.com/takehaya/xdperf/commit/1fc3b1f543037f560ac4650ab1564ed8e082a97c))
* optimize XDP TX with copy skip and checksum caching ([b6189ef](https://github.com/takehaya/xdperf/commit/b6189efbfd86a66d95246740bd864021de752370))


### ♻️ Code Refactoring

* replace cache_one_diff switch cases with CACHE_DIFF_CASE macro ([f6f01fb](https://github.com/takehaya/xdperf/commit/f6f01fbb31689c9ddaf950525dd885e16ce7c97a))

## [0.11.2](https://github.com/takehaya/xdperf/compare/v0.11.1...v0.11.2) (2026-04-11)


### 🐛 Bug Fixes

* address PR review — propagate bpf_loop callback error and simplify nil guards ([e3c4589](https://github.com/takehaya/xdperf/commit/e3c4589a3aa77b2ef151a09aa09aba425e47a2bc))
* use bpf_loop for incremental checksum diff to avoid verifier limit ([44eff76](https://github.com/takehaya/xdperf/commit/44eff7682a02fc45a578353bfd8393cba23b44ab))
* verfier BPF program is too large error ([39c8cd1](https://github.com/takehaya/xdperf/commit/39c8cd15d8286c395ca0ffe9eeb6efaf1161f93a))


### ⚡ Performance Improvements

* add wazero CompilationCache for faster WASM plugin startup ([e0fb3c5](https://github.com/takehaya/xdperf/commit/e0fb3c572bd1fb1f947fa32177a82fb0611860c8))
* add wazero CompilationCache for faster WASM plugin startup ([7e6a1b4](https://github.com/takehaya/xdperf/commit/7e6a1b4b84d39b1f1a341216f4db0c91de3cf312))

## [0.11.1](https://github.com/takehaya/xdperf/compare/v0.11.0...v0.11.1) (2026-03-24)


### ⚡ Performance Improvements

* optimize BPF program for verifier compatibility and reduced states ([b6e5081](https://github.com/takehaya/xdperf/commit/b6e50817cb522d3ad348e0c6a30e0a50bb20e994))


### 📝 Documentation

* add multi-kernel test instructions to README ([a6dd94e](https://github.com/takehaya/xdperf/commit/a6dd94ecc8337feb402f1ed292300bbcc475c13e))


### 🔧 Miscellaneous Chores

* modify text ([eba1731](https://github.com/takehaya/xdperf/commit/eba17319f0cf72ba788d5f1043ae94289fbc61df))
* modify text ([5a1621d](https://github.com/takehaya/xdperf/commit/5a1621de5b8f314a8628e7fcbedbba6394367b2e))
* tuning xdperf docs and verifier log ([c2486d9](https://github.com/takehaya/xdperf/commit/c2486d96c7107f47295c30b0ce885e813b670f16))
* tuning xdperf docs and verifier log ([4a28a78](https://github.com/takehaya/xdperf/commit/4a28a78542e12faaec36bffccfad3345b6e89738))


### ♻️ Code Refactoring

* simplify verifier log to debug-only mode to prevent OOM ([27b7321](https://github.com/takehaya/xdperf/commit/27b7321ee2a7edb239152dc4a9d64834c468f7a5))

## [0.11.0](https://github.com/takehaya/xdperf/compare/v0.10.0...v0.11.0) (2026-02-27)


### 🎉 Features

* add checksum and diff entry structures ([9204839](https://github.com/takehaya/xdperf/commit/9204839b3ed5d823664e3214d7753c8256bdb242))
* add checksum and diff entry structures ([3f761c9](https://github.com/takehaya/xdperf/commit/3f761c98ada47f78d6ebe263504fe31a44c636f1))
* add diff calc logic to bpf ([de5bb2d](https://github.com/takehaya/xdperf/commit/de5bb2d36a7478d36d2db9853f660d7d73510af0))
* add helper functions for diff-based packet generation ([4611c45](https://github.com/takehaya/xdperf/commit/4611c45cdf22a6258a619b98e7d7de3f7647f121))
* add test e2e variety plugin ([2eb2f9b](https://github.com/takehaya/xdperf/commit/2eb2f9b69cd9791a9131ddfb8b8bcca69c2cbee6))
* add test e2e variety plugin ([61e3f5e](https://github.com/takehaya/xdperf/commit/61e3f5e23376fb482e879aec6d1a434778e129e1))
* diff based packet generation ([9cc5906](https://github.com/takehaya/xdperf/commit/9cc59062d2e4399378e3747f705f6186ad1e4cfa))
* implement geneator ([42e1deb](https://github.com/takehaya/xdperf/commit/42e1deb60e19af8f86545a4dc88ce22aab9c763d))
* implement geneator ([64670c4](https://github.com/takehaya/xdperf/commit/64670c46fa34fa72ba1d19919d24763957d2b89d))


### 🐛 Bug Fixes

* add boundary check ([caba0e4](https://github.com/takehaya/xdperf/commit/caba0e44b3fe4be612dd24868ce0529b3bf96511))
* add boundary checks for target length in update_packet_lengths function ([99ba6dc](https://github.com/takehaya/xdperf/commit/99ba6dc7568059f9de587df73a330419cd0e9384))
* add ICMPv4 checksum calculation support ([048c512](https://github.com/takehaya/xdperf/commit/048c512f0c40de94c2313f59c83e672852d74978))
* add packets incluiding payload to tcp example ([1276404](https://github.com/takehaya/xdperf/commit/12764046a2fbf8ed2ca399aca53e06fccfaf0be4))
* add start and end validation ([723d0af](https://github.com/takehaya/xdperf/commit/723d0afd521e3957008e87fe9f8ab23ebf15d28e))
* add TODO comments for unsupported IPv6 extension headers in checksum calculations ([ff3ad93](https://github.com/takehaya/xdperf/commit/ff3ad930b804d07269a567b75ec59f31e01f8f35))
* adjust SRH header size and loading logic in ipv6_find_transport ([751b0cf](https://github.com/takehaya/xdperf/commit/751b0cfacbfd6eae4209822970ffe7c573b5909d))
* build error ([b47477e](https://github.com/takehaya/xdperf/commit/b47477eb40c621dfd062c9b4dfc57c0d82055355))
* calc checksum algorithm ([e5ccdee](https://github.com/takehaya/xdperf/commit/e5ccdee31765321d93358b212b5236b2c835cc05))
* checksum calculation for diff sizes 4, 6, and 8 with offset handling ([c2b0428](https://github.com/takehaya/xdperf/commit/c2b04284729e2711900ec380c095bbe3d47586e9))
* delete pragma unroll ([12a4397](https://github.com/takehaya/xdperf/commit/12a4397a61cf6141c248687662f4daba7d9d2122))
* diff based packet generation bpf encap ([d7e29e0](https://github.com/takehaya/xdperf/commit/d7e29e03cdf24b5a306537fb8902b57cb815315b))
* icmpv4 checksum ([2dd36ac](https://github.com/takehaya/xdperf/commit/2dd36ac85ae9707be12ff52c07642be3eb88fca4))
* introduce isAllowedByteSize function ([00411c9](https://github.com/takehaya/xdperf/commit/00411c937b5ed09bab20e47c7c0014c875595beb))
* make checksum metadata to PERCPU array ([c5854e9](https://github.com/takehaya/xdperf/commit/c5854e9b4e522c5abaa8d5d5654ff92a3224b063))
* make initChecksumMetaMaps PER CPU ARRAY ([2b5d348](https://github.com/takehaya/xdperf/commit/2b5d348076cddbafb8c2c4a4f841c8e910a8226e))
* modify apply_diff function to handle sizes 6 and 8 with proper error handling ([afca2cc](https://github.com/takehaya/xdperf/commit/afca2ccd69d2544534f92498223051426ab23557))
* modify to define magic numbers as const ([b5fd8c0](https://github.com/takehaya/xdperf/commit/b5fd8c022aa72c336412800f13b26f08fe7426c7))
* refactor apply_diff function to validate diff sizes to reduce redundancy ([e858836](https://github.com/takehaya/xdperf/commit/e858836882faca535ad96e740d73439cf836bdc6))
* refactor recalc_checksum and diff_affects_checksum functions to check whether it is ipv4 header or not ([d1ead1a](https://github.com/takehaya/xdperf/commit/d1ead1ad23cb3572749dbd58655bb7eab9ddb782))
* remove unreachable code ([187ef7f](https://github.com/takehaya/xdperf/commit/187ef7f339010e98639d0a730bb727a36391f9e4))
* rename MAX_TEMPLATE_SIZE to MAX_PACKET_SIZE ([5d419fa](https://github.com/takehaya/xdperf/commit/5d419fa9c58639472480d8dd2e2e66e507609bf9))
* revert dstMAC update ([84bc27a](https://github.com/takehaya/xdperf/commit/84bc27aff169e64fc2549c4e34bb040079835b91))
* srv6 checksum handling ([809bc93](https://github.com/takehaya/xdperf/commit/809bc93124aaa74c66a363a47432181964efe2c2))
* update Go version to 1.26.0 ([dd77162](https://github.com/takehaya/xdperf/commit/dd7716201f603a7624ebf54018c46e49b7f1a497))
* update goreleaser to release new plugins ([69d982f](https://github.com/takehaya/xdperf/commit/69d982faaa4ad4e0cd15b0bfa4202b544cbf1503))
* update isAllowedByteSize function to use slices.Contains for validation ([60b1c26](https://github.com/takehaya/xdperf/commit/60b1c2690786cfb981d051ca50b3b333f58404ac))
* update other plugins ([d86ce11](https://github.com/takehaya/xdperf/commit/d86ce11c47165df1944f33988a19de93826c68bf))
* update other plugins ([bafd3fa](https://github.com/takehaya/xdperf/commit/bafd3fa03c2f87d749005dd04948caba77b3218c))
* update return values in apply_diff and recalc_checksum functions for better error handling ([b3c11ed](https://github.com/takehaya/xdperf/commit/b3c11edf13bd0ed4baa9757a6b55351bc5b29f13))
* update TODO for IPv4 header checksum for IP options ([51adfdd](https://github.com/takehaya/xdperf/commit/51adfdd37a7ea859c923af32578379ababff107c))
* update unnatural packet generation ([d71a58e](https://github.com/takehaya/xdperf/commit/d71a58ed513ad533b76260be78c4ad3a63818c3f))
* use bpf_loop in ICMPv4 checksum calculation ([bd66b10](https://github.com/takehaya/xdperf/commit/bd66b1069d8566060da393f26ad20ff09be562ea))
* use go releaaser v2.13.3 ([e584d2f](https://github.com/takehaya/xdperf/commit/e584d2fd4b9c4d64388d2dfc555fd07e8a7be98b))
* use IPv4ToUint64 for readability ([4d7826a](https://github.com/takehaya/xdperf/commit/4d7826aa58687774d80351078f32ce2fa321df21))
* use istrings.EqualFold for "all" param ([c2eb750](https://github.com/takehaya/xdperf/commit/c2eb7505dcd9f57c6c7fa0e8b286070fe8854923))
* use lower in GetProtocolsToInclude ([d067428](https://github.com/takehaya/xdperf/commit/d067428063ac77517d7e592e2350c44aab71d86a))
* validate l3_offset after VLAN parsing in update_packet_lengths function ([70546a2](https://github.com/takehaya/xdperf/commit/70546a2004e03d86c87103bf5f219da051bd7cc9))


### 🔧 Miscellaneous Chores

* add blank line ([d51ff3a](https://github.com/takehaya/xdperf/commit/d51ff3ac288fc52c1f0bd784800a05121b4b5857))
* add comments for supported checksum types ([80cbef2](https://github.com/takehaya/xdperf/commit/80cbef213f10effc32430b09060f70c127e8bbe4))
* add README for test_e2e_variety.go ([72cb33e](https://github.com/takehaya/xdperf/commit/72cb33e2e6ba4f630f3919b5a78055b5bbef621e))
* add unit tests ([937f7ce](https://github.com/takehaya/xdperf/commit/937f7ceb0d3833827efac6354ddbf020078a4374))
* fix format ([266c665](https://github.com/takehaya/xdperf/commit/266c665c9b83f88710efebabe9bd96bb46a37d79))
* fix format ([f25b014](https://github.com/takehaya/xdperf/commit/f25b01434fccd2770492530dcc430bfd84ae9eec))
* fix logging format in main ([f81e9f2](https://github.com/takehaya/xdperf/commit/f81e9f2cf31592e925781c082247e2f523a6584c))
* modify not to use magic numbers ([364bdee](https://github.com/takehaya/xdperf/commit/364bdee2f3845ee4971127f271948cbd44ca9189))
* remove mpls ([8146cb3](https://github.com/takehaya/xdperf/commit/8146cb349f34e5fadd5bdfe02d794c1b41f1efdb))
* remove obvious comments ([d8c2192](https://github.com/takehaya/xdperf/commit/d8c2192dd98fc4fb5ece3db7aebc83e0873084f2))
* remove simple srv6 ([84993a0](https://github.com/takehaya/xdperf/commit/84993a09fa3a63632d60d3e178779759bcb6307d))
* update comments ([0eef67e](https://github.com/takehaya/xdperf/commit/0eef67e8ee1fa93183af5b36bc290182e8b3e716))
* update go to 1.25.5 ([3e0d85f](https://github.com/takehaya/xdperf/commit/3e0d85fefcc77622a8d827147dc0e1e88c090e3a))
* update incorrect comments ([0820d22](https://github.com/takehaya/xdperf/commit/0820d22942225ba9bf4e86d52efcec7498190f50))
* use fixed seed for generator_test.go ([7dabde7](https://github.com/takehaya/xdperf/commit/7dabde7fe4769f2a52eaafe736092f0ddd9f6932))


### ♻️ Code Refactoring

* load consts dynamically ([9852446](https://github.com/takehaya/xdperf/commit/98524469db3ddc76e8540306d007a6d24ccedd84))
* replace full packet copy with base + diff approach ([0c8c55a](https://github.com/takehaya/xdperf/commit/0c8c55a67aac368ff32f15f3e73b9843d63bc2c1))
* split vpn.go to 2 files ([f3ea1d2](https://github.com/takehaya/xdperf/commit/f3ea1d20baeda5b4dd6c144626787b378eda73fe))
* use bool instead of macro ([a249a30](https://github.com/takehaya/xdperf/commit/a249a30776321ff7896bb5a0cf84eef4a302dc6d))
* use builtin memcpy for simplification ([85ef8a1](https://github.com/takehaya/xdperf/commit/85ef8a1c9ac9e11be716fa32c7f5b8e0da16f554))
* use calc_ipv4_header_csum ([ec0348b](https://github.com/takehaya/xdperf/commit/ec0348bf7153372dbf328bdef6a6f372800970a5))
* use table based implementation ([4b4a7fe](https://github.com/takehaya/xdperf/commit/4b4a7fe9c9ecc4221a357b26ac4ba54de8a7e00b))
* xdperf packet generation and XDP program ([d079630](https://github.com/takehaya/xdperf/commit/d07963087f139909cc32f843c84a11e53a786cba))

## [0.10.0](https://github.com/takehaya/xdperf/compare/v0.9.0...v0.10.0) (2025-12-18)


### 🎉 Features

* add imix pattern plugin ([736168a](https://github.com/takehaya/xdperf/commit/736168adff96b6c6d225e6d14753369a6fddac92))


### 📝 Documentation

* inspired by ref ([24d313b](https://github.com/takehaya/xdperf/commit/24d313b8178a5925585d8396c81bf954cc3d1bfe))
* inspired by ref ([33c0ca4](https://github.com/takehaya/xdperf/commit/33c0ca493e4083e91d1556c6b06f6a6c5b25baea))


### 🔧 Miscellaneous Chores

* remove imix case ([ef3a1d9](https://github.com/takehaya/xdperf/commit/ef3a1d98e3433b09a802a41f8f42de02865c6d02))

## [0.9.0](https://github.com/takehaya/xdperf/compare/v0.8.0...v0.9.0) (2025-12-06)


### 🎉 Features

* skip arp lookup and dstmac intent ([7196f55](https://github.com/takehaya/xdperf/commit/7196f554409f720906c7ee0bba2bf01e4ac19a1e))
* skip arp lookup and dstmac intent ([6d89fbb](https://github.com/takehaya/xdperf/commit/6d89fbbf1a9b898ba9554549c4e13c074d30bafd))

## [0.8.0](https://github.com/takehaya/xdperf/compare/v0.7.1...v0.8.0) (2025-12-03)


### 🎉 Features

* add batch size params ([b472015](https://github.com/takehaya/xdperf/commit/b472015060d5e58c1caa3feee8f82943da52a423))
* add blast mode and map size compaction ([3a7b336](https://github.com/takehaya/xdperf/commit/3a7b33622dfb4c1f1a9edeca0c732ee6c3ffd662))
* add enable xdpcap ([7e4254f](https://github.com/takehaya/xdperf/commit/7e4254f4d6d34fedf7301ae7d54f1dfb86e73b8f))
* add memcpy optimize ([ed14bb7](https://github.com/takehaya/xdperf/commit/ed14bb738a05734d5c72bb67ed631fd7d55d3a8d))
* add support probe ([a043580](https://github.com/takehaya/xdperf/commit/a0435805039a872a324b14adece8edd74a392fc6))
* add xdperf.pdf ([1451c94](https://github.com/takehaya/xdperf/commit/1451c940b3b55890b743915a9c0a89817815d06b))
* blast mode and perf tuning ([068ec99](https://github.com/takehaya/xdperf/commit/068ec99459609b915348ec4da1381f8e02f30629))


### 📝 Documentation

* add perf report ([12ec4ce](https://github.com/takehaya/xdperf/commit/12ec4cebe48f43a27fec9da38aade41f085f1c94))
* add xdperf logo ([3e47b70](https://github.com/takehaya/xdperf/commit/3e47b70c7923a953efec62f4bb5cb925cb41e15d))
* add xdperf logo ([62595c8](https://github.com/takehaya/xdperf/commit/62595c8ba4c6f9ba392aba5cfbb90235e754c31d))
* modify readme ([9fdf8c4](https://github.com/takehaya/xdperf/commit/9fdf8c4a4acce63c6b219768266464be9452f5b9))
* modify readme ([4573d19](https://github.com/takehaya/xdperf/commit/4573d19f8de4e009f00159ac83807fe838c49260))
* modify readme ([0346a46](https://github.com/takehaya/xdperf/commit/0346a461ebf5a43abe4e8ef10a6b9aef336866d0))
* modify readme ([3f5fb5b](https://github.com/takehaya/xdperf/commit/3f5fb5b799fb267c10fdea26a35cb4ec7de3a0f1))
* modify readme ([7904efb](https://github.com/takehaya/xdperf/commit/7904efbe0b19b5d2c45c369e7af9a0513de5ce8a))
* modify readme ([c929ca9](https://github.com/takehaya/xdperf/commit/c929ca9df6681ca90979c76b8a0897fda14eb261))
* modify readme ([fefb643](https://github.com/takehaya/xdperf/commit/fefb643cfd9b909c8e641146d4c898611aa3505a))
* modify readme ([ccf8353](https://github.com/takehaya/xdperf/commit/ccf8353d552f3652fdb19e7c96c6e96d001d1263))
* remove noise docs ([dec14df](https://github.com/takehaya/xdperf/commit/dec14dfe217ad55df1f759008ad3aebb663b14f5))
* remove noise docs ([94d5b14](https://github.com/takehaya/xdperf/commit/94d5b145f413b7f59757ddd1fca77aa5d56d3f12))
* update docs ([5ac7bdf](https://github.com/takehaya/xdperf/commit/5ac7bdf8c8ff20f911aaf00dd30212dc4547e3c8))
* update tips perf ([1658b5a](https://github.com/takehaya/xdperf/commit/1658b5a805c5a5c70c968258379f93c9b8ddd7bb))
* update tips perf ([4584cdb](https://github.com/takehaya/xdperf/commit/4584cdbd35e77502a0036f6fc64246a88d2e42d8))


### 🔧 Miscellaneous Chores

* add test tips ([1fa41d4](https://github.com/takehaya/xdperf/commit/1fa41d4556f793b5c7b6a41a7cb6037b9304cef3))
* update go version ([3017202](https://github.com/takehaya/xdperf/commit/30172022eb8d0171b6ab8d98077794386a9ceb7f))


### ♻️ Code Refactoring

* rename to infinite ([1964f49](https://github.com/takehaya/xdperf/commit/1964f490b1a22cf08a8802b71f6d7db1f95befa7))

## [0.7.1](https://github.com/takehaya/xdperf/compare/v0.7.0...v0.7.1) (2025-11-30)


### 🐛 Bug Fixes

* argument validation for receiver mode ([08187b6](https://github.com/takehaya/xdperf/commit/08187b608b194e45f85bd322d381bab160fa5e24))
* argument validation for receiver mode ([e36afba](https://github.com/takehaya/xdperf/commit/e36afbaaf7400a42cf5d9a2f8f6b4f02e7f7ed0f))

## [0.7.0](https://github.com/takehaya/xdperf/compare/v0.6.0...v0.7.0) (2025-11-30)


### 🎉 Features

* add option to show NIC-level statistics ([adbd5f7](https://github.com/takehaya/xdperf/commit/adbd5f77ac9f6a63b7e0f2bf573e72120ba6e22e))
* add pps param ([3feb04e](https://github.com/takehaya/xdperf/commit/3feb04e3328579a2875e380dc3fdabf91e7d2267))
* fix count and pps parsing and validation ([5f274d4](https://github.com/takehaya/xdperf/commit/5f274d48a0657a196534ae79a50e4b1a44b0454d))
* specify pps ([5088e16](https://github.com/takehaya/xdperf/commit/5088e1653f5361d26e464f4a177e7ebf93a957f0))


### 🐛 Bug Fixes

* remove redundant args ([6a8ce43](https://github.com/takehaya/xdperf/commit/6a8ce4353999a879a63706ba876735b3c19a9670))
* use pprintf in stats.go ([66390cd](https://github.com/takehaya/xdperf/commit/66390cd8036ffd6b502c5054149db7de4a470b39))


### 🔧 Miscellaneous Chores

* delete unneccesary default value ([849de3c](https://github.com/takehaya/xdperf/commit/849de3c91797771736e4e57fcd621094523fdea2))
* fix inproper error handling ([de3a19d](https://github.com/takehaya/xdperf/commit/de3a19dc1e99cb55b9a78bea76ffee6dc826355f))
* update readme ([0cd347b](https://github.com/takehaya/xdperf/commit/0cd347b47a42facbd6d9cfa02950d482df9fb425))
* update README ([1af1994](https://github.com/takehaya/xdperf/commit/1af19940f81819e4738209b77763c3be92e984cf))

## [0.6.0](https://github.com/takehaya/xdperf/compare/v0.5.2...v0.6.0) (2025-11-30)


### 🎉 Features

* add send/recv counter mode ([cef982a](https://github.com/takehaya/xdperf/commit/cef982adb67b161387d0ee88d069a2f3140e9abf))


### 🐛 Bug Fixes

* add xdp_utils ([24b047d](https://github.com/takehaya/xdperf/commit/24b047d16a08e1616b1241860da19cfb29323e70))
* add xdp_utils ([61f1c6c](https://github.com/takehaya/xdperf/commit/61f1c6c0151dfd16eef5d90f340e38750ab595ee))


### 🔧 Miscellaneous Chores

* add server mode ([798d750](https://github.com/takehaya/xdperf/commit/798d7503548d8990fe3823132300d54599724571))
* add server mode ([b13b011](https://github.com/takehaya/xdperf/commit/b13b01115e585b5f59894f26ca6b2f16ccdb2c4e))
* modify install script ([0ed91ed](https://github.com/takehaya/xdperf/commit/0ed91ed5de6911d74306ad4ad8a0cd07e1d39c73))
* modify install script ([253e8a8](https://github.com/takehaya/xdperf/commit/253e8a89613c1e5cad30e57f3f8e214432102c7e))
* when run server mode, wasm plugin is ignore ([343fe57](https://github.com/takehaya/xdperf/commit/343fe57460638ece5095dd0217a6d7b23ed977d3))

## [0.5.2](https://github.com/takehaya/xdperf/compare/v0.5.1...v0.5.2) (2025-11-30)


### 🐛 Bug Fixes

* pkt entry size and lookup mac logic ([9755f5c](https://github.com/takehaya/xdperf/commit/9755f5ca7c2cea7d2ef86e40be2739a1a7d2b8cf))
* pkt entry size and lookup mac logic ([35b7d63](https://github.com/takehaya/xdperf/commit/35b7d6353bc199e6a2e0ead3818c7a7155352f09))

## [0.5.1](https://github.com/takehaya/xdperf/compare/v0.5.0...v0.5.1) (2025-11-29)


### 🐛 Bug Fixes

* ci code ([67e7cc8](https://github.com/takehaya/xdperf/commit/67e7cc8ffe46862239f0e565b5f18fc6d7576f90))
* ci code ([7fd7ce3](https://github.com/takehaya/xdperf/commit/7fd7ce3a2a087c4ff0c36175c4a6c1fb07f7d320))

## [0.5.0](https://github.com/takehaya/xdperf/compare/v0.4.0...v0.5.0) (2025-11-29)


### 🎉 Features

* implement variable template feature ([7ba8a49](https://github.com/takehaya/xdperf/commit/7ba8a49b74c5e18d931e9582a85366b2f6c45803))

## [0.4.0](https://github.com/takehaya/xdperf/compare/v0.3.0...v0.4.0) (2025-11-29)


### 🎉 Features

* add guest lib for neighborResolveFunc ([4274423](https://github.com/takehaya/xdperf/commit/4274423e0b88766e2b6d48840475829cf0505dfa))
* add guest lib for neighborResolveFunc ([3d84ee7](https://github.com/takehaya/xdperf/commit/3d84ee7c4850ba8806c76cb59b3cbbadf7fd5219))

## [0.3.0](https://github.com/takehaya/xdperf/compare/v0.2.0...v0.3.0) (2025-11-29)


### 🎉 Features

* add a new plugin iface define ([79efb50](https://github.com/takehaya/xdperf/commit/79efb500d452b67c1f8121d4e9a748ac31a57def))
* add debug log option ([e1274b8](https://github.com/takehaya/xdperf/commit/e1274b8796771c1739a0261d41eec0c2c34a1055))
* add debug log option ([830e0ec](https://github.com/takehaya/xdperf/commit/830e0ec70c27d3c167ae5c1731909b09710d8e10))
* add go plugin type ([c310c71](https://github.com/takehaya/xdperf/commit/c310c717d2a1c6716766f179e3905c1835b85629))
* add template engine ([c1ad24c](https://github.com/takehaya/xdperf/commit/c1ad24cc94231661e241d20d9a5e34a6532b2120))
* use go plugin ([4e77c6a](https://github.com/takehaya/xdperf/commit/4e77c6ae8c89a6acf4591e33462857d232deee20))


### 🐛 Bug Fixes

* add param for go plugin case ([8dd2474](https://github.com/takehaya/xdperf/commit/8dd247462cb1cc2b8c8a315a24ee064c4a20f05c))
* add param for go plugin case ([1762274](https://github.com/takehaya/xdperf/commit/1762274689f68a5e7fe3e77b1aee4d357c5f9bf5))


### 🔧 Miscellaneous Chores

* remove release for bpf build ([21a2b34](https://github.com/takehaya/xdperf/commit/21a2b344c0eefc10aea2d153547f8ff33e6813dc))


### ♻️ Code Refactoring

* modify all logic ([6ac791b](https://github.com/takehaya/xdperf/commit/6ac791b354129099b114340845cc4201fa901f6d))
* modify plugin call logic ([1307a61](https://github.com/takehaya/xdperf/commit/1307a61de4c986cd00f6063e71e1e74215a6d4e1))
* move to guest api file ([cde4193](https://github.com/takehaya/xdperf/commit/cde4193fdc2c02e4be91eb4c86afc597c7be8fc2))

## [0.2.0](https://github.com/takehaya/xdperf/compare/v0.1.3...v0.2.0) (2025-11-25)


### 🎉 Features

* add dummy xdp prog attach and add tips ([5432b76](https://github.com/takehaya/xdperf/commit/5432b767dd8bdcff06c1a6b782b04d5a08d3c8b4))
* add dummy xdp prog attach and add tips ([99b4576](https://github.com/takehaya/xdperf/commit/99b45763a1f2e66bde62e680184432af24a5f6cb))


### 🐛 Bug Fixes

* bpf verifyer bug fix ([40efd63](https://github.com/takehaya/xdperf/commit/40efd63b6d29cd12051e65bdc4a7dabb39ebe770))


### 🔧 Miscellaneous Chores

* add debug print option for bpf ([66a7622](https://github.com/takehaya/xdperf/commit/66a7622fdea8a805dff667e94b9114c0e2914190))
* add output iface ([3882a46](https://github.com/takehaya/xdperf/commit/3882a46611543b559c473ed7b1b121f2d5762f24))
* apply lint ([7bb26f7](https://github.com/takehaya/xdperf/commit/7bb26f72ae913edbb107f2cbc33fd3cabd0e36c4))
* out bpf gen ([e3937f6](https://github.com/takehaya/xdperf/commit/e3937f6fc8c505e04562c775a4d804bd1d2e5cc5))
* split target options ([f4da01b](https://github.com/takehaya/xdperf/commit/f4da01b598b885afc5427b77e08e6918c984997e))
* split target options ([d6af8a0](https://github.com/takehaya/xdperf/commit/d6af8a0c9a87dca008484d9f61bf390a868fce51))
* tiny fix ([18f0fb8](https://github.com/takehaya/xdperf/commit/18f0fb8a8ae6e32186845eaa8e4295a8c72929ab))


### ♻️ Code Refactoring

* add clang-fmt conf and fmt ([4fd4a40](https://github.com/takehaya/xdperf/commit/4fd4a402e3c7c7ad57a027c27ebe3a3ea2a2b1d9))
* add clang-fmt conf and fmt ([02a9c31](https://github.com/takehaya/xdperf/commit/02a9c31e3be6138288dfa35b1351c48b0d73ee21))

## [0.1.3](https://github.com/takehaya/xdperf/compare/v0.1.2...v0.1.3) (2025-11-22)


### 🐛 Bug Fixes

* add build flag ([ffcb237](https://github.com/takehaya/xdperf/commit/ffcb237faef6482f78a7247fdb9921f29762010c))
* add build flag ([df7d2a8](https://github.com/takehaya/xdperf/commit/df7d2a83f34092599703b7016d14d554f7b4d612))

## [0.1.2](https://github.com/takehaya/xdperf/compare/v0.1.1...v0.1.2) (2025-11-22)


### 🐛 Bug Fixes

* bpf gen build ([f985283](https://github.com/takehaya/xdperf/commit/f985283658d80a23d4297fe0d948a6437ea1b451))
* bpf gen build ([a10c1b3](https://github.com/takehaya/xdperf/commit/a10c1b3ae65047a9e514686676157d96b697a78f))

## [0.1.1](https://github.com/takehaya/xdperf/compare/v0.1.0...v0.1.1) (2025-11-03)


### 🔧 Miscellaneous Chores

* add xdperf installer script and docs ([bbc63e6](https://github.com/takehaya/xdperf/commit/bbc63e6a65cd46bb7b6d76f281d4ddef52b78e15))
* add xdperf installer script and docs ([b07d26e](https://github.com/takehaya/xdperf/commit/b07d26e3e7bc10299c9372015d09338e234cc1dc))

## [0.1.0](https://github.com/takehaya/xdperf/compare/v0.0.1...v0.1.0) (2025-11-03)


### 🎉 Features

* add cli base code ([c75e0f3](https://github.com/takehaya/xdperf/commit/c75e0f3c45bcfc803f0a9508c4ee40bacc0f52b4))
* add ebpf load and run ([f700f8e](https://github.com/takehaya/xdperf/commit/f700f8e609be86ee38b53d54231b37fb0ede9193))
* add logger pkg ([5441112](https://github.com/takehaya/xdperf/commit/5441112379d9503641b313459fceb49e5916fd6f))
* add plugin docs and sdk ([f4af483](https://github.com/takehaya/xdperf/commit/f4af483124c89d60c90e87c6a5174919d548b403))
* add plugin docs and sdk ([d5b744a](https://github.com/takehaya/xdperf/commit/d5b744ab8eb3ff986a94c60f98ef5e5e98a0677d))
* add simpleudp pkt plugin ([5210058](https://github.com/takehaya/xdperf/commit/5210058ca364718e6f08002d6e9df809b46a5a0b))
* add wasm plugin system ([ed1fdd8](https://github.com/takehaya/xdperf/commit/ed1fdd80166c2cdc58171ce07053d3800f52d527))
* add wasm plugin system ([232ff76](https://github.com/takehaya/xdperf/commit/232ff767795cb9845cfb283d82e8a3838b6e11eb))
* base code ([39fac19](https://github.com/takehaya/xdperf/commit/39fac198ddf8787d93f9ef46e6de1784288af3c2))
* init bpf build code ([4e78b54](https://github.com/takehaya/xdperf/commit/4e78b542ff3f32735b92ca4d5c580e4e482e2a99))
* use BPF_F_TEST_XDP_LIVE_FRAMES ([5ea70d7](https://github.com/takehaya/xdperf/commit/5ea70d7e1da19bf4433eadb539dba554ad0d70e1))


### 🔧 Miscellaneous Chores

* add dev and lint tool install ([5166bcc](https://github.com/takehaya/xdperf/commit/5166bcce428fae051961b682f3097c40bce4e643))
* add editor config ([08db875](https://github.com/takehaya/xdperf/commit/08db87532ddeb05d18478572a55da57450ce61f2))
* add flags ([f7ae442](https://github.com/takehaya/xdperf/commit/f7ae44229c15c5211b880e2dbb244fbd85301f74))
* add gitignore ([41ad219](https://github.com/takehaya/xdperf/commit/41ad219b462756f9061d6b0dc475eb6e242d7976))
* add goreleaser ([bcad2e3](https://github.com/takehaya/xdperf/commit/bcad2e354739eb673a3f47232c66afd589d814ac))
* add lefthook ([f7dabf1](https://github.com/takehaya/xdperf/commit/f7dabf1aa0abcbcddc4238e3459bc1c83c1c1dfe))
* add lint ([d771327](https://github.com/takehaya/xdperf/commit/d771327f0490ee6af1133b3b4a13729a93699114))
* add parse json ([40ed9a1](https://github.com/takehaya/xdperf/commit/40ed9a1235e13fd27d7050ded313ef22585c779c))
* add readme ([488bf12](https://github.com/takehaya/xdperf/commit/488bf12d1812b69621d9ff7cafa345544831e567))
* fmt c code ([611d077](https://github.com/takehaya/xdperf/commit/611d077ea69d17b2b2c6e7698b8a828a21a2d68b))
* modify pkg ([308e3a1](https://github.com/takehaya/xdperf/commit/308e3a1329ee103487ccf903c33a2630772cb40e))
* modify readme ([6bf901a](https://github.com/takehaya/xdperf/commit/6bf901a8233f2f112f356dda9121f645d41eabcb))
* remark wip ([4dcb3df](https://github.com/takehaya/xdperf/commit/4dcb3df6512a34bd185dbcd30a4766e9336b9f42))
* rename snapshot version template ([76e7fa8](https://github.com/takehaya/xdperf/commit/76e7fa87aaa9b82f5c87cdb6f097751b6d3713d5))
* set init version for 0.0.1 ([d8097ec](https://github.com/takehaya/xdperf/commit/d8097ec925770ecf8e8acd44d3c42ad2765de9db))
* set init version for 0.0.1 ([8415619](https://github.com/takehaya/xdperf/commit/8415619ff5032297aad3306ccde08c4f90ba00c9))
* tiny update ([028e941](https://github.com/takehaya/xdperf/commit/028e94127a87a3c4c420e4709e5a0199de65dbc4))
* update go version and refactor ([89b1d1d](https://github.com/takehaya/xdperf/commit/89b1d1da60dbb845a565f1b13b11436a7a6148e7))
