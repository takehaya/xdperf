# AGENTS.md

このファイルは、AI コーディングエージェント (Claude Code / Codex / Cursor / Aider 等) がこのリポジトリで作業する際の共通ガイダンスです。Claude Code 固有の設定は [CLAUDE.md](CLAUDE.md) を参照してください。

**回答・コミットメッセージ以外のやり取りは基本的に日本語で行ってください。**

## プロジェクト概要

XDPerfは、XDP (eXpress Data Path) を活用したカーネルレベルのパケット処理による高性能ネットワークトラフィックジェネレータです。アプリケーション層にGo、カーネルネットワーキングにeBPF/XDP Cプログラム、拡張可能なパケット生成にWASMベースのプラグイン (wazero経由) を組み合わせています。単一バイナリで、クライアント (送信) とサーバー (受信) の2モードを提供します。

## ビルド・開発コマンド

```bash
make build              # バイナリ (out/bin/xdperf) + WASMプラグインをビルド
make build-plugins      # WASMプラグインのみビルド (Go、TinyGo、利用可能ならC)
make bpf-gen            # Docker経由でeBPFオブジェクトを再生成 (pkg/coreelf/elf.goのgo generateを実行)
make test               # 全テスト実行: go test -v -exec sudo -race ./...
make test-runnable      # バイナリがパニックせず初期化できることを検証
make examples           # vethベースのend-to-end exampleシナリオを一括実行 (examples/, sudo必要)
make lint               # lefthookによるpre-commitチェック (golangci-lint, clang-format, yamllint等)
make complexity         # cccc で Go と C の関数ごとの認知的複雑度と循環的複雑度を検査 (上限は cccc.toml で 30)
make packetdefs-gen     # C共有ヘッダからguest用のGo型、定数、codecを再生成 (LLVM 22)
make packetdefs-check   # 生成物の差分確認 (作業ファイルは変更しない)
make packetdefs-test    # 再生成確認とGo/TinyGo fixture、guest、VXLANの検証
make install-dev-tools  # 開発依存パッケージのインストール
make install-build-tools # ビルドツールのインストール (TinyGo等)
make install-lint-tools # Lintツールのインストール
make site               # Docker でドキュメントサイトを out/site/ にビルド (mdBook、目次は docs/OUTLINE*.md)
make site-local         # ローカルの mdbook 0.4.43 で同じサイトをビルド
make site-image         # make site で使う Docker イメージをビルド
```

テストには**sudo**が必要 (eBPF/ネットワーク操作のため)。単一テストの実行:
```bash
go test -v -exec sudo -race ./pkg/xdperf/ -run TestName
```

## アーキテクチャ

### データフロー

```
CLI (cmd/xdperf/main.go) → 設定パース → Xdperf初期化
  ├── クライアント:
  │   WASMプラグイン読込 → GeneratorProcessResponse取得
  │   ├── Variableモード: ベースパケット + Diff生成 → BPFマップ書込
  │   └── Rawモード: 生パケットをラウンドロビンDiffエントリに変換
  │   → NUMA考慮でworker CPUを選択 (--cpu-mode) → eBPFアタッチ → XDP経由でTX
  │   TCPフローを含むVariable応答の場合:
  │   → packetとtcp_flowの混合集合を検証 → 必要な混合専用BPFプログラムを追加ロード
  │   → packetのDiffとTCPグループ別/フロー別テンプレートをマップへ書込
  │   → xdp_tx_mixedで重み付きの送信機会を配分 → packet TX / TCP TXへtail call
  │   → xdp_rx_mixed / xdp_rx_tcp_mixedでトンネル内側のTCP応答を照合
  │   → 全TCPフロー完了、count上限、duration、シグナルで終了 (count到達は短いlinger、duration/シグナルのdrain中はTCPだけを駆動)
  └── サーバー: eBPF読込 → 受信、オプションでswap応答

(tcpflow.go 使用時) プラグインが宛先とフロー設定を返す → Go が経路からテンプレートを生成
  → 混合 TCP の xdp_rx_mixed / xdp_tx_mixed で SYN/データ/FIN/再送を処理

(--tcp-server 指定時) tcp_srv_cfg マップ初期化 → xdp_rx_tcp_server を attach (worker 無し)
  → SYN/データ/FIN に XDP_TX で応答、フロー状態は tcp_srv_flow_map (LRU_HASH) → Go のスイーパが古いエントリを回収

(共通・オプション) --otlp-endpoint 指定時: TX/RX統計とNICカウンタをOTLP/gRPCでpush (pkg/telemetry)
```

### 主要パッケージ

- **cmd/xdperf/** — urfave/cliを使用したCLIエントリポイント。`run` (トラフィック生成/受信)、`probe` (XDP機能検出)、`check` (受信側の照合。`check.go`) の3コマンド。
- **cmd/xdperf-sink/** — TCP/UDP を受信し、コネクション数・バイト数を数える小さなシンク。TCP フローの送信先や Kubernetes 上のバックエンド Pod として使う。`-respond Q:R` を指定すると、Q バイトのリクエストごとに R バイトを返し、往復通信 (`response_bytes`) の相手になる。veth 向けに pass-through XDP を attach する `-xdp-pass-dev` を備える。
- **pkg/check/** — `xdperf check` の本体。送信側の予定や期待と、受信側で見えたものを比べる。`timing.go` は到着時刻を記録して予定した送信時刻と比べる（NIC の受信時刻かソフトウェア時刻。BPF は `src/xdp_gap.c`。測定手順は [docs/ja/tx_schedule_measurement.md](docs/ja/tx_schedule_measurement.md)）。`arrival.go` は受信口ごとの pcap を期待ファイルと比べ、総数、フロー別の数、到着先とバイト列の3段階で判定する（[docs/cli.md](docs/cli.md#check-command)）。
- **pkg/xdperf/** — コアロジック: `Xdperf`構造体がライフサイクル全体を管理。設定バリデーション、eBPFアタッチ、Diff生成、PPSレート制限、統計収集。
  - `generator.go` — Diffベースパケット生成のコア。プラグインからの`PacketVariantSet`をBPF用の`DiffEntry`に変換。Sequential/Mixedの2つのバリアント選択モード、重み付き分配をサポート。
  - `bpf.go` — BPFマップ初期化 (`initBasePacketMaps`, `initDiffMap`, `initChecksumMetaMaps`, `initPktStateMap`)。エントリをCPUごとに分配。
  - `stats.go` — リアルタイム統計表示。diff_errorsとchecksum_errorsの追跡を含む。
  - `tcp.go` — プラグインの TCP フロー送信。XDP だけで TCP クライアントを実装する (SYN/データ/再送/FIN)。テンプレート生成、`tcp_*` マップ初期化、worker 駆動、統計。設計は [docs/ja/design_xdp_tcp.md](docs/ja/design_xdp_tcp.md)、使い方は [docs/ja/tcp_stream.md](docs/ja/tcp_stream.md)。
  - `mixed.go`、`tcp_template.go`、`tcp_encap.go`、`tcp_flow_params.go`：混合バリアントの検証、配分、TCPひな型、外側ヘッダ修正、フロー別送信元IPを管理。`timestamps` と `payload_pattern` を指定した場合は拡張TCP入口を選択する。使い方は [docs/ja/mixed_variants.md](docs/ja/mixed_variants.md)。
  - `dispatcher_pin.go`：TCP の送信プログラムを、新しい network namespace の `lo` に取り付けて XDP dispatcher に残す。ないと、1 worker の実行は `BPF_PROG_RUN` を呼び直すたびに約 10 ms 止まる。
  - `tcp_poll.go`：`--tcp-poll-interval`。TCP worker が送信の合間に眠る設定の検証と、1回に送る反復数、後追いの上限の計算。
  - `tcp_flowreport.go`：`--tcp-flow-report` でTCPのフロー別記録をCSVへ出力する。
  - `tx_pace.go`：パケット専用送信の送信時刻を管理。`--pps` またはプラグインの `schedule` から worker ごとの間隔表を作り、`xdp_tx_paced` を `BPF_PROG_RUN` の中で回し続ける。RCU を止めないよう、呼び出しは約1秒ごとに呼び直す。ほかの処理による XDP dispatcher の書き換えで worker が止まると、`paceWatchdog` がほかの worker の呼び出しを終わらせて解放する。設計は [docs/ja/design_tx_schedule.md](docs/ja/design_tx_schedule.md)。
  - `veth.go`：worker数が送信側vethの使用中RXキュー数を超えると警告する。examplesは `VETH_QUEUES` でキュー数を設定できる。
  - `tcp_server.go` — XDP TCP レスポンダ (`--tcp-server`)。UDP の `--swap-resp` の TCP 版で、待ち受けアドレスの解釈、`tcp_srv_cfg` 初期化、統計、古い LAST_ACK / SYN_RCVD エントリを回収するスイーパ。設計は design_xdp_tcp.md の 12 節。
  - `tcp_listen_guard.go` — `--tcp-server` attach 前に `/proc` の TCP 状態・積層リンクアドレス・`ip_local_port_range` を照合し、ホストの通信中コネクション切断を拒否・警告する。
  - `metrics.go` — OTLPメトリクス送信の計装。`ObservableCounter` のコールバックでBPF統計マップとNIC sysfsカウンタを累積値として読む (stdout表示系とは独立)。
- **pkg/numa/** — NUMA対応のworker CPU選択 (`--cpu-mode`)。`DetectTopology`/`DetectNICNode`でNICのNUMAノードを検出し、`SelectCPUs`/`ParseCPUMode`/`ParseCPUList`で`auto`/`local`/`balanced`/`node:<N>`/CPUリストを解決。マルチソケット機でNICローカルノードにworkerを寄せ、クロスノードメモリアクセスを削減する。
- **pkg/coreelf/** — cilium/ebpfによるeBPFオブジェクト読込。`go:generate`ディレクティブで`bpf2go`を実行し`src/xdp_prog.c` と `src/xdp_gap.c` をコンパイル。`ReadCollection()`がdiff_mapサイズを動的に調整。
- **pkg/plugin/** — wazeroランタイムによるWASMプラグインマネージャ。`.wasm`バイナリを読込、ホスト関数 (ログ、メトリクス、ARP解決) を公開、プラグインライフサイクル (init → process → cleanup) を管理。ホスト・ゲスト間はJSONベースで通信。
- **cmd/packetdefs-gen/**、**internal/packetdefs/**：C共有ヘッダとmanifestからBTFを抽出し、bpfel/bpfeb/wasm32のレイアウトを照合する。生成先は `pkg/guest/packetdefs/vxlan/`。`make packetdefs-gen` で更新し、通常のプラグインビルドではコミット済み生成物を使う。設計は [docs/ja/design_c_to_go_shared_defs.md](docs/ja/design_c_to_go_shared_defs.md)。
- **pkg/guest/** — WASMプラグインがインポートするSDK。`PacketVariantSet`、`PacketVariant`、`ChecksumSpec`、`VariableParams`等の型を提供。プラグインは`//go:wasmexport`で`plugin_init`、`plugin_process`、`plugin_cleanup`をエクスポートする必要あり。
- **pkg/probe/** — ネットワークデバイスごとのXDP機能検出 (native, generic, offloadモード)。
- **pkg/telemetry/** — OTLP/gRPC pushによるメトリクス送信 (`--otlp-endpoint` 指定時のみ有効)。otel SDK / gRPC依存をこのパッケージに閉じ込め、MeterProviderの組み立てとshutdown (最終フラッシュ、5sタイムアウト) を担当。使い方は [docs/ja/otlp_metrics.md](docs/ja/otlp_metrics.md) を参照。
- **pkg/logger/** — zapベースの構造化ロギング。

### Diffベースパケット生成 (コアメカニズム)

全パケットをコピーする代わりに、ベースパケット + 差分 (Diff) のみをBPFに渡すメモリ効率の高い方式:

1. **プラグイン** が `PacketVariantSet` を返す (ベースパケット + 可変パラメータ + チェックサム仕様)
2. **generator.go** がGoホスト側で全バリエーションを事前計算し、コンパクトな `DiffEntry` に変換
3. **BPFマップ** に書込:
   - `base_packet_map` — PERCPU_ARRAY、バリアントごとのベースパケット (最大16)
   - `diff_map` — PERCPU_ARRAY、事前計算されたDiffエントリ (最大131072)
   - `checksum_meta_map` — PERCPU_ARRAY、チェックサム再計算のメタデータ
   - `pkt_state_map` — PERCPU_ARRAY、CPUごとのラウンドロビン状態
4. **XDPプログラム** (`xdp_tx`) がDiffをベースパケットに適用し送信、`xdp_tx_checksum`から長さに応じて `xdp_tx_csum_diff` / `xdp_tx_csum_recalc` にtail callしてチェックサムを計算する。キャッシュ済みのDiffは `xdp_tx` 内で完了する

### eBPF/XDPレイヤー

Cソースは`src/`に配置:
- `xdp_prog.c` — メインXDPプログラム (`xdp_tx`, `xdp_tx_checksum`)。tail callでBPF verifierの命令数制限を回避。
- `xdp_prog.h` — XDPプログラム共通の定義・マップ宣言。
- `xdp_packet.h` — データ構造定義 (`base_packet`, `diff_entry`, `diff_value`, `checksum_meta`, `pkt_state`)
- `xdp_pace.h` — 送信時刻のゲート `xdp_tx_paced`。時刻前は `XDP_DROP`、時刻になれば `xdp_tx` へ tail call する。使う実行でだけロードする。
- `xdp_gap.c` — `xdperf check timing` 用の独立した受信プログラム。`xdp_prog.c` とは別のオブジェクト（`bpf_gap_*`）になる。
- `xdp_checksum.h` — IPv4/IPv6/TCP/UDP/ICMPv6チェックサム計算。`bpf_loop`とsafeコールバックでverifier制約を回避。
- `xdp_utils.h` — ユーティリティマクロ
- `xdp_tcp.h` — TCP ストリームモードのデータ構造・マップと `xdp_tx_tcp_mixed` プログラムと共有状態機械。フロー状態は `tcp_flow_map` (ARRAY + `bpf_spin_lock`) に置き、TX/RX 間で共有する。
- `xdp_mixed.h`：混合送信の配分テーブルとtail call先マップ。入口の `xdp_tx_mixed` / `xdp_rx_mixed` は `xdp_prog.c` にある。
- `xdp_tcp_template.h`、`xdp_tcp_template_rx.h`：混合TCPのテンプレート生成とRX照合。`xdp_tcp_encap.h` は外側ヘッダの長さとチェックサムを更新する。
- `xdp_tcp_decap.h`：VXLAN、GENEVE、SRv6、GTP-U、GRE、IPIP、MPLSの受信解析。
- `xdp_tcp_template_ext.h`、`xdp_tcp_timestamp.h`、`xdp_tcp_payload.h`：Timestampsと繰り返しペイロードを扱う拡張経路。
- `xdp_mixed_rx_stats.h`：混合RXの未照合理由と不正TCPを分類する。ロード時の診断ブロック追加は `pkg/coreelf/mixed_rx.go` が担当する。
- `xdp_tcp_server.h` — XDP TCP レスポンダ `xdp_rx_tcp_server` (`--tcp-server`、オンデマンド遅延ロード) と `tcp_srv_reply_inner` / `tcp_srv_write_payload` / `tcp_srv_reply_outer`。複数ポート待ち受けビットマップ・RFC 7323 Timestamps / PAWS・`--tcp-tunnel` 対称カプセル化応答 (QinQ/VXLAN/GENEVE/GTP-U/GRE/IPIP/MPLS、外側 IPv6 UDP LCO)・単一セグメント固定レスポンス (`--tcp-respond Q:R` / `--tcp-close-after` / `--tcp-respond-file`、`tcp_srv_resp_map` の O(1) チェックサム加算と `TS_FIN_WAIT`/`TS_TIME_WAIT`) を持ち、フロー状態は `tcp_srv_flow_map` (LRU_HASH、内側 4-tuple + `encap_kind`/`encap_id` がキー、エントリ単位の `busy` atomic trylock で直列化)。

コンパイルはDocker (`Dockerfile.bpf`) 経由でclang → bpf2go → `pkg/coreelf/bpf_bpf{el,eb}.go`を生成。Cソース変更後: `make bpf-gen`。

> **パケットキャプチャについて:** `xdperf run` はXDPで送信し、自身ではpcapを書き出さない。生成トラフィックのキャプチャは、非侵襲にアタッチでき内側ヘッダ (GTP-U/VXLAN/MPLS/SRv6等) まで辿れる [xdp-ninja](https://github.com/takehaya/xdp-ninja) を使う。旧来の in-tree な xdpcap フックはホットパスから撤去済み。

### プラグインシステム

WASMプラグインがパケットテンプレートを生成。`plugins/`にリファレンス実装:
- `simpleudp.tinygo/` — TinyGoでビルド (`tinygo build -target=wasip1 -buildmode=c-shared`)
- `simpleudp.go/` — Goでビルド (`GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared`)
- `imixudp.go/` — IMIXトラフィックパターン
- `gtpv1u.go/` — GTP-U (5G/4G) トラフィック。外側UDP/GTP-Uヘッダ + 内側IP/UDPを生成し、内側ポートをスイープ可能。
- `vxlan.go/` — VXLAN (RFC 7348) トラフィック。外側UDP(4789)/VXLANヘッダ + 内側Ethernetフレーム(IPv4/UDP)を生成し、VNI・内側ポート・内側IP・外側ポートをスイープ可能。任意で外側802.1Q VLANタグ(vlan_id、不要なら0で省略)。外側UDPチェックサムは0固定。
- `srv6.go/` — SRv6 (RFC 8754) トラフィック。外側 IPv6 + SRH を生成し、`mode` で内側を選択 (`l3vpn_ipv4`: IPv4/UDP、`l2vpn_eth`: Ethernet+IPv4/UDP、`ipv6`: IPv6/UDP)。セグメントリスト可変 (1〜127)、flow label・SRHタグ・内側ポート・内側IPをスイープ可能。外側 IPv6 にチェックサムはなく、内側チェックサムのみ再計算。
- `tcpflow.go/`：TCPだけの最小Goプラグイン。宛先、フロー数、バイト数を指定し、ひな型はホストが経路から生成する。
- `tcpudp.go/`：固定IPv4/UDPパケットと1本のTCPフローを2つの重みで混合する最小Goプラグイン。
- `mixed.go/`：DNS形式のUDPパケットと大小のTCPフローを混合する。`tcp_base`、`tcp_encapsulation`、`timestamps`、`payload_pattern`、`flow_variable_params` を指定できる。
- `vxlan.c/`：libc/WASI不要のC製WASMプラグイン。外側ヘッダを固定して内側UDPポートを変える。`vxlan_shared.h` はGo定義生成の正本でもある。
- `test_e2e_variety.go/` — 全プロトコルE2Eテスト (IPv4/IPv6/VLAN/QinQ/ICMP/TCP/ARP/EAPOL/LLDP/SRv6/MPLS)

プラグインは `GeneratorProcessResponse` を返す。2つのテンプレートタイプ:
- **Raw**: 生パケットバイト列のリスト (ラウンドロビンで送信)
- **Variable**: `PacketVariantSet`。`kind` が省略または `packet` ならベースパケット、`VariableParams`、`ChecksumSpec` を使い、Sequential/Mixedで選択する。`kind: "tcp_flow"` を含める場合は `pattern: "mixed"` に限定する。packetは省略でき、TCPフローだけの集合も使用できる。重みはTXイテレーションの配分であり、実際のパケット数やバイト数の比率ではない。TCPのbase_packetは省略可能で、明示する場合はTCP固定ヘッダまでとし、seq、ack、flags、送信元ポート、長さ、チェックサムはエンジンが所有する。

## コード規約

- **コミットメッセージ:** Conventional Commits準拠 (feat/fix/docs/chore/perf等)
- **Go:** lefthook経由のgolangci-lint
- **C/Hファイル:** clang-formatで整形
- **複雑度:** Go と C の関数は、認知的複雑度と循環的複雑度をどちらも 30 以下に保つ (cccc、設定は `cccc.toml`、pre-commit フックと CI の lint ジョブで検査)。超えたら上限を上げず、処理の段階や場合ごとに関数を分ける。テストと bpf2go の生成物は対象外。
- **設定:** CLIフラグと `XDPERF_` 環境変数に対応。環境変数名はフラグの正式名を大文字にし、ハイフンをアンダースコアへ置き換える (例: `--tcp-flow-report` → `XDPERF_TCP_FLOW_REPORT`)。優先順位は CLIフラグ > 環境変数 > 既定値。ロガー専用の `XDPERF_LOGGERCONFIG_*` は `envconfig` で読み込む。詳細は [docs/cli.md](docs/cli.md#environment-variables) を参照。
- **Goバージョン:** 1.25.5 (go.modで指定)
- **ドキュメント:** サイトのページは日本語版と英語版を対にして更新する。`docs/ja/<path>.md` と `docs/en/<path>.md`、英語の `docs/cli.md` と日本語の `docs/ja/cli.md` が対になる。見出し、表、コードブロックの並びを揃える。見出しとコードブロックの並びは `python3 docs/website/parity.py` で確かめられる。

<!-- OCR:START -->
## Open Code Review Instructions

These instructions are for AI assistants handling code review in this project.

Always open `.ocr/skills/SKILL.md` when the request:
- Asks for code review, PR review, or feedback on changes
- Mentions "review my code" or similar phrases
- Wants multi-perspective analysis of code quality
- Asks to map, organize, or navigate a large changeset

Use `.ocr/skills/SKILL.md` to learn:
- How to run the 8-phase review workflow
- How to generate a Code Review Map for large changesets
- Available reviewer personas and their focus areas
- Session management and output format

Keep this managed block so `ocr init` can refresh the instructions.
<!-- OCR:END -->
