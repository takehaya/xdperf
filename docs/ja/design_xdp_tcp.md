# 設計: XDP TCP ストリームモード (`--tcp`)

ステータス: M1/M2 実装済み (veth で IPv4 / IPv6 / VLAN の各ケースが通る、`examples/tcpstream`)。XDP レスポンダ (`--tcp-server`、12 節) 実装済み。コードレビュー (OCR round 1) の指摘対応を 13 節に記載。実機 100G での検証 (M3) は未実施。
使い方は [tcp_stream.md](tcp_stream.md)。
1〜11 節の単独 `--tcp` の CLI と送受信手順は初期設計の記録である。現在のクライアントは 17 節の混合経路に統合した。
3 節のマップ表と 12 節の `--tcp-server` は現在の実装を示す。初期の状態機械への修正は 13〜15 節に記載する。
混合モードでは QinQ、複数宛先、トンネル、Timestamps、ペイロードパターン、フロー別送信元 IP を別の入口で扱う。
現在の混合 API は [利用ガイド](mixed_variants.md) と [ひな型設計](design_tcp_flow_template.md) を参照する。

## 1. 目的と範囲

iperf3 のように、**実在する Linux の TCP スタック (任意の TCP シンク) を相手に** 複数の TCP コネクションを張り、
一方向にデータを流し、FIN で閉じるまでをすべて XDP (BPF_PROG_RUN live frames + XDP_TX) で行う。
カーネルの TCP ソケットは一切使わない。

得たい指標:

- 確立したコネクション数、完了 (FIN 完了) したコネクション数、失敗数 (RST / SYN タイムアウト)
- ACK 済みバイト数から算出する goodput (bps)、送信セグメント数、再送回数
- 既存の TX/RX 統計との並記 (pps、Mbps)

### スコープ (最初のスパイク)

| 項目 | 範囲 |
|---|---|
| L3 | IPv4 と IPv6 (フローごとではなく実行ごとにどちらか一方) |
| L2 | Ethernet、任意で 802.1Q シングルタグ (`--tcp-vlan-id`)。QinQ は対象外 |
| 方向 | クライアント→サーバの一方向データ。サーバからのデータは ACK するだけで捨てる |
| 制御 | 固定ウィンドウ (飛行中セグメント数 N と相手の受信ウィンドウの小さい方)。輻輳制御なし |
| 再送 | RTO タイムアウトと重複 ACK 3 回。再送は `snd_una` からの go-back-N |
| オプション | SYN で MSS と Window Scale を送る。受信側は SYN-ACK の MSS と Window Scale を解釈する。SACK と Timestamps は使わない |
| ペイロード | 全ゼロ (チェックサム計算を O(1) にするため。後述) |
| 相手 | 標準の Linux TCP スタック上の任意のシンク (`socat`, 付属の `xdperf-sink`, iperf3 ではない)、または XDP レスポンダ `xdperf run --tcp-server` (12 節) |
| デバイス | `--device` 1 枚に TX (live frames) と RX (XDP attach) を同居させる。`--rx-device` 分離は対象外 |
| 次ホップ解決 | IPv4 は ARP、IPv6 は NDP。いずれもカーネルの近隣キャッシュを netlink で引く (既存 `pkg/plugin` の実装を再利用) |

### 非目標 (今回やらない)

QinQ、SACK、動的ウィンドウ/輻輳制御、双方向データ、keep-alive 上の複数リクエスト、
iperf3 制御プロトコル互換、プラグイン (WASM) からの TCP パケットの直接定義、`--rx-device` 分離。
Wasm によるひな型と送信量の指定は混合モードとして実装済みであり、第16節に記載する。
この非目標の範囲は単独 `--tcp` に限る。
これらは後続で検討する。特に「クローズ後に新しいポートで再接続し続ける」モード (接続レート測定) は、
本設計の状態機械にそのまま足せるので第 2 段階とする。

## 2. 全体構造

```
Go (pkg/xdperf/tcp.go)
  ├── テンプレートフレーム生成 (Eth/IPv4 または IPv6/TCP + ゼロペイロード mss バイト)
  ├── tcp_cfg_map / tcp_flow_map / tcp_cpu_state_map 初期化
  ├── xdp_rx_tcp を --device に attach
  ├── worker CPU ごとに bpf_prog_run(xdp_tx_tcp, live frames) をループ
  └── 統計表示、完了判定、drain (FIN 送出) 指示

XDP
  ├── xdp_tx_tcp : live frames で 1 回呼ばれるごとに「自 CPU が担当するフロー」を 1 つ選び、
  │               状態に応じて SYN / データ / FIN / 再送 のいずれかを組み立てて XDP_TX。
  │               送るものが無ければ XDP_DROP (フレームは送られない)。
  └── xdp_rx_tcp : 実験フローに属する受信パケットだけを処理し、フロー状態を更新。
                   応答 (ACK) が必要なら受信フレームを書き換えて XDP_TX、不要なら XDP_DROP。
                   実験フロー以外は XDP_PASS (他の通信に影響しない)。
```

設計上の要点は次の 3 つ。

1. **タイマーを持たない。** クライアントの動作はすべて「TX ループの 1 イテレーション」か「受信パケット 1 つ」を契機にする。
   タイムアウト判定は TX ループ側が `bpf_ktime_get_ns()` と `last_send_ns` の差で行う。
2. **カーネル TCP スタックに実験パケットを見せない。** `xdp_rx_tcp` は実験フローの受信パケットを必ず TX か DROP で消費する。
   PASS するとソケットの無いカーネルが RST を返してサーバ側コネクションを壊す。
3. **フロー状態は共有 ARRAY マップに置き、`bpf_spin_lock` で TX/RX 間の更新を直列化する。**
   ロック区間では状態の読み書きだけを行い、パケット操作ヘルパはロック解放後に呼ぶ。

## 3. データ構造 (src/xdp_tcp.h)

構造体とマップの正本は [src/xdp_tcp.h](../../src/xdp_tcp.h) である。
初期設計の構造体抜粋は、現在の ABI と異なるため以下の対応表に置き換える。

| 構造体またはマップ | 現在の役割 |
| --- | --- |
| `tcp_flow` / `tcp_flow_map` | ARRAY、最大 2,097,152 フロー。spin lock、状態、seq と 64 bit の送信量、フロー別 IPv4 ID、混合用 template_id、Timestamp 状態、送受信の記録を保持する |
| `tcp_cfg` / `tcp_cfg_map` | ARRAY 1。アドレス、port_base、MSS、再送設定、drain/abort、vlan_id/vlan_pcp、pseudo_sum、L2/IP の hdr_tmpl を保持する |
| `tcp_cpu_state` / `tcp_cpu_state_map` | PERCPU_ARRAY 1。first、stride、count、cursor と共有 IPv4 ID カウンターを保持する |
| `tcp_stats` / `tcp_stats_map` | PERCPU_ARRAY 1。SYN、データ、ACK、再送、終了、失敗、生成エラー等の集計を保持する |
| `tcp_template` / `tcp_template_map` | グループ別のひな型。ARRAY 16 エントリ |
| `tcp_src_ip_map` | グループ内で重複を除いた送信元 IP と擬似ヘッダ和。`src_ip_id` が 0 のときはひな型の値を使う |
| `tcp_port_group_map` / `tcp_rx_ip_map` | 2 次元グループを含む実行で、受信した内側の宛先ポートからグループを選び、2 次元グループでは宛先 IP も使ってフローを引く |
| `tcp_payload` / `tcp_payload_map` | 混合用のグループ別パターンと部分和。16 エントリ |

`bpf_spin_lock` は PERCPU マップに置けないので `tcp_flow_map` は共有 ARRAY にする。
`tcp_flow` は 224 バイトで、最大の 2,097,152 エントリでは値領域が 448 MiB になる。
`TF_SKIPPED` は drain/abort 開始までに接続しなかったフローを示す。
`tx_pkts`、`tx_data`、`tx_rtx`、`rx_pkts`、`rx_replies` は `--tcp-flow-report` の記録に使う。

反復接続では `tcp_slot_map` を使い、各 worker が担当する枠から現在のフロー添字を引く。
反復しない場合は `flow_idx = first + cursor * stride` でフローを選ぶ。parallelism が P なら CPU スロット k は
`k, k+P, k+2P, ...` を担当する。フローの所有権は TX 側だけにあり、RX は NAPI が動く任意の CPU で
ロックを取って更新する。

## 4. 送信プログラム `xdp_tx_tcp`

live frames の入力フレームは、Go が作るテンプレートを最大データ/SYN フレーム長より 1 バイト大きく確保する。
毎回サイズ調整が必要になるようにし、再利用ページの以前の長さが残る問題を避ける。
MAC、IP アドレス、宛先ポート、TTL 等はテンプレートの値をそのまま使い、以下のフィールドだけ毎回書く。

| 書くフィールド | 理由 |
|---|---|
| TCP src port, seq, ack, flags, doff, window, checksum | フローと状態で変わる |
| TCP オプション領域 (l4_off+20 .. +27) | SYN では MSS+NOP+WS、それ以外ではゼロ (後述の「バッファ再利用」のため明示的に消す) |
| IPv4: total length, id, header checksum | 長さが変わる |
| IPv6: payload length | 長さが変わる。IPv6 ヘッダにチェックサムは無い |

手順:

1. `tcp_cfg`、`tcp_cpu_state`、`tcp_stats` を取得。
2. 担当フローを最大 `TX_SCAN` (8) 個まで順に見て、送るものがある最初のフローを選ぶ。全部送るものが無ければ `idle_iters++` して XDP_DROP。
3. フローをロックして動作を決め、状態を更新し、送信に必要な値 (seq, ack, flags, len) をスタックにコピーしてアンロック。

   | 状態 | 条件 | 動作 |
   |---|---|---|
   | CLOSED | drain でない | SYN を送る。`iss` は flow_idx と起動時乱数から決める。state=SYN_SENT |
   | SYN_SENT | now - last_send > rto | SYN 再送。`syn_retries++`、上限超過で FAILED |
   | ESTABLISHED | `rtx_pending` または (snd_una != snd_nxt かつ now - last_send > rto) | `snd_nxt = snd_una` にして再送 (go-back-N の先頭セグメント)。`rtx_segs++` |
   | ESTABLISHED | 残りバイトあり かつ in_flight + len <= min(window_segs*mss, snd_wnd) | データセグメント。len = min(mss, 残り)。`snd_nxt += len` |
   | ESTABLISHED | 残りバイト無し (または drain) かつ snd_una == snd_nxt | FIN+ACK。`snd_nxt += 1`、state=FIN_WAIT_1 |
   | FIN_WAIT_1 | now - last_send > rto | FIN 再送 |
   | それ以外 | | 何もしない (次のフローへ) |

4. `bpf_xdp_adjust_tail` でフレーム長を `hdr_len + len` (+ SYN ならオプション 8B) に合わせる。
5. ヘッダフィールドを `bpf_xdp_store_bytes` で書く。
6. チェックサム:
   - IPv4 ヘッダ: 20B をアンロールして加算 (`bpf_loop` 不要)。IPv6 では不要。
   - TCP: 擬似ヘッダ (IPv4: 12B、IPv6: 40B) + TCP ヘッダ 20B (+ オプション 8B) をアンロールして加算。**ペイロードは全ゼロなので寄与 0**。
     擬似ヘッダのアドレス部分は実行中不変なので、Go 側で事前計算した部分和を `tcp_cfg.pseudo_sum` に置き、BPF ではポート/長さ/ヘッダだけ加算する。
     これにより既存の `xdp_tx` が持つ「初回フル計算→キャッシュ」の仕組みが不要になり、全セグメントを O(1) で組み立てられる。
7. 統計を更新して XDP_TX。

### ペイロードをゼロにする理由と、バッファ再利用の注意

live frames はフレームプールを再利用するため、前のイテレーションで書いた内容が残る (既存 `xdp_tx` がベースパケットを毎回コピーし直すのはこのため)。
一方 `bpf_xdp_adjust_tail` は伸長時に新しい末尾をゼロ埋めする。したがって

- ペイロード領域 (l4_off+28 以降) は「テンプレート時点でゼロ」かつ「以降一度も非ゼロを書かない」ので常にゼロ。
- l4_off+20 .. +27 だけは SYN のオプションを書くため、データ/FIN セグメントでは明示的にゼロで上書きする。

混合モードの payload_pattern は実装済みであり、Go が周期の部分和を用意してチェックサムを求める。
単独 `--tcp` は引き続きゼロペイロードを使う。

## 5. 受信プログラム `xdp_rx_tcp`

`--tcp` 時は `xdp_pass_dummy` の代わりにこれを `--device` に attach する。

1. `cfg.vlan_id` が非 0 なら一致する VID のタグ、または RX offload でタグを除去されたフレームを受け付ける。0 ならタグ無しだけを扱う。その上で Eth の次が `cfg.ip_version` と一致する IPv4/IPv6 で、かつ上位が TCP でなければ XDP_PASS。IPv6 は拡張ヘッダ無し (next header が直接 TCP) の場合だけ扱う。
   カーネル自身が出す IPv6 の NS/NA/RS などはここで PASS されるので、NDP はカーネルに任せられる。
2. `daddr == cfg.src_ip && saddr == cfg.dst_ip && sport == cfg.dst_port && port_base <= dport < port_base + flow_count` でなければ XDP_PASS。
   (これが Cilium 測定で必要だった「対象外トラフィックを変更せず通す受信フィルタ」そのものになる。)
3. `flow = tcp_flow_map[dport - port_base]`。flags、seq、ack、window、payload_len (IPv4: tot_len - ihl*4 - doff*4、IPv6: payload_len - doff*4) を読む。
   SYN-ACK のときだけオプションを走査して Window Scale を取る (上限 40B、有界ループ)。
4. ロックして状態遷移:

   | 状態 | 受信 | 処理 | 応答 |
   |---|---|---|---|
   | 任意 | RST | state=FAILED、`rst_rcvd++` | なし |
   | SYN_SENT | SYN+ACK, ack == iss+1 | rcv_nxt=seq+1、snd_una=iss+1、snd_wnd=win (SYN-ACK の窓はスケールしない、RFC 7323)、state=ESTABLISHED | ACK |
   | ESTABLISHED / FIN_WAIT_1 | ACK, snd_una < ack <= snd_nxt | snd_una=ack、bytes_acked 加算、dup_acks=0、snd_wnd 更新 | (データ/FIN が無ければ) なし |
   | ESTABLISHED | ACK, ack == snd_una, payload 0, SYN/FIN なし | dup_acks++。3 で `rtx_pending=1`、`rtx_dupack++` | なし |
   | ESTABLISHED / FIN_WAIT_x | payload > 0 | rcv_nxt += payload (データは捨てる) | ACK |
   | ESTABLISHED / FIN_WAIT_x | FIN | rcv_nxt += 1、peer_fin=1 | ACK |
   | FIN_WAIT_1 | ack == snd_nxt (自分の FIN が ACK された) | state = peer_fin ? DONE : FIN_WAIT_2 | |
   | FIN_WAIT_2 | FIN | state=DONE、`done++` | ACK |
   | その他 | | `unexpected++` | なし |

   seq 比較は `(s32)(a - b)` で行う (wrap 対応)。
5. アンロック。応答が必要なら受信フレームをその場で ACK に書き換える:
   MAC/IP/ポートを入れ替え、seq=snd_nxt、ack=rcv_nxt、flags=ACK、doff=5、`adjust_tail` で `hdr_len` に切り詰め、
   IP 長フィールドと IPv4 ヘッダ/TCP チェックサムを (ヘッダのみ) 再計算して XDP_TX。不要なら XDP_DROP。

TIME_WAIT は持たない。DONE になったフローのポートに遅延パケットが来ても DROP するだけで害はない。

## 6. Go 側 (pkg/xdperf/tcp.go)

この節のクライアント CLI 表は歴史的記録であり、PR4 で単独 `--tcp` を廃止した。移行先は末尾の第 17 節を参照。

### CLI フラグ

| フラグ | 既定 | 意味 |
|---|---|---|
| `--tcp` | off | TCP ストリームモード。プラグイン不要 |
| `--tcp-dst ip:port` | 必須 | 接続先。`[2001:db8::2]:5201` の形で IPv6 も指定できる。アドレスファミリはここで決まる |
| `--tcp-src-ip` | 経路の preferred source | 送信元 IP。デバイスに付いている必要がある (ARP/NDP 応答はカーネルに任せる) |
| `--tcp-flows` | 1 | 同時コネクション数 (<= 65536) |
| `--tcp-port-base` | 10000 | 送信元ポートの先頭。`port_base + flows <= 65536` (13 節で 40000 から変更) |
| `--tcp-window` | 32 | 飛行中セグメント数上限 (フローごと) |
| `--tcp-mss` | 1448 (IPv4) / 1428 (IPv6) | セグメントのペイロード長。フレーム長 hdr_len+mss <= MTU+14 かつ <= MAX_PACKET_SIZE |
| `--tcp-bytes` | 0 | フローごとの送信バイト数。0 なら `--duration` まで流して drain |
| `--tcp-rto` | 200ms | 再送タイムアウト |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 / 0 | 802.1Q タグ。vlan-id が 0 ならタグ無し。既存 UDP プラグインの `vlan_id`/`vlan_pcp` と同じ意味 |
| `--tcp-dst-mac` | ARP/NDP | ネクストホップ MAC の上書き |
| `--tcp-ip-id` | flow | コネクション別の採番。shared は TX CPU 別のカウンター |
| `--tcp-flow-report` | 無効 | 終了時のフロー別 CSV。混合 TCP でも使用できる |

既存フラグの扱い: `--parallelism` は worker CPU 数 (フローを分配)。`--duration` は終了時刻 (0 なら全フロー DONE まで)。
`--pps` はイテレーション数の上限 (= セグメント送出レートの上限) として既存の ticker ループを使う。
`--count`、`--infinite` は `--tcp` と併用不可 (Validate で弾く)。
`--tcp` と明示的な `--plugin` の併用は拒否する。
第16節の混合送信は `--plugin` だけで選択する。

### 処理の流れ

1. テンプレートフレーム生成: gopacket で Eth(src=デバイス MAC, dst=ネクストホップ MAC)[/Dot1Q]/IPv4(DF, ttl 64) または IPv6(hop limit 64)/TCP(win 65535)/ゼロペイロード。
   VLAN 指定時は、ネクストホップ解決を `--device` 上の VLAN サブインターフェース (あれば) で行い、フレームは親デバイスからタグ付きで送る。受信 ACK の書き換えはタグをそのまま残す。
   ネクストホップは netlink の route lookup で引き、MAC は `pkg/plugin` の `resolveNeighbor`/`lookupNeighborCache` (IPv4/IPv6 両対応) を再利用して解決する。
2. マップ初期化: `tcp_cfg`、`tcp_flow_map[0..flows)` (state=CLOSED, src_port, bytes_target)、worker CPU ごとの `tcp_cpu_state`。
3. `xdp_rx_tcp` を attach (既存 `attachXDP`)。
4. worker ごとに `run()` と同じループで `xdp_tx_tcp` を `bpf_prog_run` する。
   `Repeat` は 4096 × worker 数 (最大 65536。送信プログラムを dispatcher に残せないときは常に 65536、`--pps` では 10 ms 分)、`Data` はテンプレート、`BPF_F_TEST_XDP_LIVE_FRAMES`。
   - 呼び出しの間は RCU の読み取りロックが続くため、長くするとホスト全体の猶予期間が延び、相手のサーバが `synchronize_rcu` で止まる。間を置かずに呼び直すだけでは猶予期間が進まないので、合間に `sched_yield` を呼ぶ。
   - 呼び出しごとに、カーネルは page pool を作って壊す。その一部はホスト全体で1つのロックを取るため、worker が増えたら1回を長くして、合計の呼び出し回数を増やさない。
   - 送信プログラムは、実行中だけ新しい network namespace の `lo` に取り付ける (`dispatcher_pin.go`)。こうしないと、1 worker の実行では呼び直すたびに XDP dispatcher が書き換わり、約 10 ms 止まる。UDP の送信スケジュールは同じ目的で keeper を使う ([design_tx_schedule.md](design_tx_schedule.md))。
   - `--tcp-poll-interval` を指定すると、合間に眠る (`tcp_poll.go`)。眠りの間に来た開始機会は `tcp_cfg.start_burst` 個まで残し、`tcp_start_permit` が1反復に1つずつ渡す。空き枠が見つからなかった反復の機会も残す。使い方は [tcp_stream.md](tcp_stream.md#送信の合間に眠る---tcp-poll-interval)。
5. 監視 goroutine: 1 秒ごとに `tcp_stats_map` を集計して表示。`done + failed == flows` で ctx をキャンセル。
   `--duration` 到達で `cfg.drain=1` を書き、`127*rto + 1s` を基本期限として drain し、完了しなければ abort する。
   完了後の `2*rto` は FIN 再送に ACK を返す linger であり、drain 期限とは異なる。
6. 終了時サマリ: 確立/完了/失敗数、ACK 済みバイト、goodput Gbps、再送数、セグメント数、平均フレーム長。

### 表示例

```
tcp: est 100/100 done 0 fail 0 | 2.41 Gbps acked, 208,113 segs/s, rtx 0/s
```

## 7. テストと検証 (examples/tcpstream)

veth + netns の既存基盤 (`examples/common`) を使う。

```
ns xdperf-tx (xdp-tx 192.168.100.1)  <-veth->  ns xdperf-rx (xdp-rx 192.168.100.2)
   xdperf run --tcp --device xdp-tx ...            xdperf-sink -listen :5201   (カーネル TCP で受けてバイト数を数える)
```

- `cmd/xdperf-sink`: TCP/UDP を受けてコネクション数・受信バイト数を数える小さな Go プログラム。
  Cilium 測定のバックエンド Pod にもそのまま使う前提で作る。
- IPv4 と IPv6 の両方、さらに VLAN タグ付き (受信 ns 側に VLAN サブインターフェースを作る、`simpleudp-vlan` と同じ構成) を回す (veth に両ファミリのアドレスを付ける。IPv6 のカーネル自発パケットは `xdp_rx_tcp` が PASS するので計数に影響しない)。
- 合格条件 (test.sh): フロー数 F、`--tcp-bytes` B として、
  XDPerf 側 `done == F`、`bytes_acked == F*B`、シンク側 `accepted == closed == F`、`bytes == F*B` を照合する。
  再送を許すケースとレスポンダ相手の再送率上限は [現在の examples](../../examples/tcpstream/README.md) に従う。
- 受信側の XDP_TX 経路のために、既存の UDP シナリオと同じく受信 ns 側にも NAPI が必要 (シンク側 veth に GRO on か dummy attach)。
  `examples/simpleudp-no-rx-attach` の知見を流用する。

veth で通ったら、実機 100G (E810) での確認はご本人の環境で行う。見るべき点は、
XDP_TX の戻り経路が native で動くこと、RX の NAPI と TX worker の CPU 競合、`--tcp-window` と RTT による 1 フロー上限。

## 8. カーネル要件と verifier 上の注意

- live frames (5.18+)、`bpf_xdp_load_bytes/store_bytes` (5.18+)、`bpf_spin_lock` (5.1+)、`bpf_loop` は使わない。
- ロック区間で helper を呼ばない。状態をスタックにコピーしてから組み立てる。
- オプション走査は固定回数 (最大 10 回) の有界ループ。
- パケット書き換えは全て `bpf_xdp_store_bytes` の定数長呼び出し (既存 `apply_diff` と同じ方針、6.1 系の verifier 対策)。
- `xdp_rx_tcp` は既存 `xdp_rx` とは別プログラムにし、既存の UDP 経路の verifier 負荷を変えない。

## 9. 段階

| 段階 | 内容 | 完了条件 |
|---|---|---|
| M1 | 状態機械、TX/RX プログラム、Go 配線、シンク | veth で F フロー × B バイトが完走し、両側の数が一致する |
| M2 | 再送 (RTO/重複 ACK)、drain、統計表示、examples/tcpstream、docs | `make examples` に組み込まれて通る。再送を人為的に起こして回復する |
| M3 | 実機 100G 検証 (ご本人)、CPU 競合と window 調整 | 片方向 TCP の Gbps を既存 UDP ベンチと同じ表で出せる |
| M2.5 | XDP レスポンダ `--tcp-server` (12 節) | veth で `--tcp` と Linux クライアント (socat) の両方から受けて数が一致する |
| 第 2 段階 | クローズ後に再接続する接続レートモード、`--rx-device` 分離、QinQ、IPv6 拡張ヘッダ | 別設計で扱う |

## 10. 実装で分かったこと (veth 検証時)

| 事象 | 原因 | 対処 |
|---|---|---|
| 最後のフローの最終 ACK だけが相手に届かず、相手が LAST-ACK で残る | veth の `veth_xdp_flush` は、対向に XDP プログラムが無いと XDP_TX したフレームを積んだ ring の NAPI を起こさない (GRO で NAPI があっても)。後続トラフィックが無い最終 ACK だけ ring に残る | veth では対向にも XDP プログラムを付ける (`xdperf-sink -xdp-pass-dev`)。加えて、最後のフローが閉じたあと `2*rto` の linger を入れ、DONE 状態でも再送 FIN に ACK を返す。実 NIC では起きない |
| VLAN 指定時に SYN-ACK がカーネルに PASS され RST される | 対向カーネルは 802.1Q を hwaccel (skb メタデータ) で付けるため XDP からはタグ無しに見える。実 NIC の rx-vlan-offload でも同じ | VLAN 指定時はタグ無しフレームも受け付け、返す ACK には `bpf_xdp_adjust_head` でタグを押し戻す |
| VLAN 指定時に約 3 割のデータセグメントが壊れて届く (ethertype 不正) | live frames のフレームは再利用され、同一ホストの受信側 (veth) はそのページ上に skb を作って `skb_vlan_untag` が MAC ヘッダを 4 バイト memmove する。TX 側は IP/TCP ヘッダしか書き直していなかった | TX は毎回 L2+IP ヘッダを `tcp_cfg.hdr_tmpl` から書き直す。フレームの残骸に一切依存しない |
| `bpf_prog_run` の戻り値が常に 0 | live frames モードはプログラムのアクションを返さない | 既存クライアントと同じく 0 を成功とみなす |
| 1000 フロー同時で再送の嵐、一部フローが失敗 | veth の xdp_ring (256) がバーストで溢れ、go-back-N がロスを増幅。SYN/FIN の固定 RTO 5 回では足りない | 重複 ACK 3 回は先頭セグメントのみ再送 (巻き戻さない)、RTO 時だけ go-back-N。SYN/FIN 再送は指数バックオフ 6 回 |
| `store_zero_small` の switch が verifier に拒否される | clang が各 case を可変長の 1 呼び出しにまとめ、長さが定数でなくなる | 短いセグメントは「いったん伸ばして 8 バイトをゼロ化してから縮める」方式にし、可変長の store を無くした |

## 11. 未決事項

- ISN の決め方: 起動時乱数 + flow_idx * 定数 で十分か (同じポートの再利用は第 2 段階まで無い)。
- `--pps` の意味を「イテレーション上限」とするか、bps 指定を別に設けるか。
- drain 時に相手が FIN を返さない場合の打ち切り時間 (現状は `127*rto + 1s`、FIN 再送バックオフ 1+2+...+64 の合計をカバー。超えたら RST で abort。13 節)。
- 送信元 IP をデバイスに付けない運用 (ARP を XDP で応答) を将来やるか。Cilium 測定では送信専用ホストなので当面は不要。

## 12. XDP レスポンダ `--tcp-server`

### 12.1 目的

`--recv --swap-resp` (UDP エコー) の TCP 版。受信側でもカーネル TCP を使わず、XDP だけで
SYN に SYN-ACK を返し、データを捨てて ACK を返し、FIN に FIN で応える。これで

- DUT (Cilium の NodePort 等) を挟んで **両端を XDPerf にする** 構成が取れる。受信側カーネル TCP の処理能力が
  ボトルネックにならないので、経路そのものの TCP 容量を測れる。
- `xdperf-sink` (カーネル TCP) と差し替えて同じ表に並べれば、「経路の限界」と「バックエンド TCP スタックの限界」を切り分けられる。

DPDK 系のステートフル負荷ツール (TRex ASTF、WARP17、dperf) はいずれもサーバ側もツール自身がエミュレートしており、
本節は dperf のサーバ側 (SYN→SYN-ACK、データ→ACK、FIN→FIN+ACK、TIME_WAIT の即時再利用) を XDP に写したものに相当する。
相手は `tcpflow.go` クライアントでも、一方向に送って閉じる普通の Linux TCP クライアント (socat、nc) でもよい。
さらに `--tcp-respond Q:R` を指定すれば単一セグメントの固定レスポンス (`1 <= R <= min(effective_mss - 12, 2048)`) を返せるため、単一セグメント応答の `tcpflow.go` (`response_bytes` / `rounds`) や `--tcp-close-after 1 --tcp-respond-file` と組み合わせた `curl --http1.0` の対向にも使える。複数セグメント応答や制御コネクションを持つ `iperf3 -c` には `xdperf-sink` を使う。

### 12.2 範囲

| 項目 | 範囲 |
|---|---|
| L3 / L2 | IPv4 または IPv6、任意で 802.1Q / 802.1ad。受信側 NIC の rx-vlan-offload / veth hwaccel でタグが剥がれたフレームも受け付け、返信にタグを押し戻す。`--tcp-tunnel` 指定時は対称トンネル (QinQ, VXLAN, GENEVE, GTP-U, GRE v0（対称キーは任意）, IPIP/SIT, 単一ラベル MPLS) の内側 TCP にも応答する (SRv6 等の非対称トンネルは `XDP_PASS`) |
| 待ち受け | `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]`（64K ビットのポートビットマップで単一・複数・範囲ポートに対応）。IP を省略 (`:5201`) すると IPv4 の全アドレス、`[::]:5201` で IPv6 の全アドレス。`--tcp-listen 10.0.0.2:80,443,5201-5216` のように指定すれば宛先アドレスも一致条件に入る |
| 方向 | 既定はクライアント→サーバの一方向データ (受けたデータは捨てて ACK のみ返す)。`--tcp-respond Q:R` 指定時はリクエスト `Q` バイトごとに単一セグメントの固定レスポンス `R` バイト (`1 <= R <= min(effective_mss - 12, 2048)`) を返し、`--tcp-close-after N` で N 回目の応答に FIN を相乗りできる |
| ACK | 既定は 1 セグメントごとに ACK (`--tcp-ack-every 1`)。N を指定すると N セグメントごと。PSH / FIN 付き、順序外、重複セグメント、および `FIN_WAIT` 中のデータには即 ACK |
| ウィンドウ | SYN-ACK / ACK で常に 65535 を広告。クライアントが SYN で Window Scale を提示していれば WS=7 (約 8MB) を返す。データは捨てるので実質無制限 |
| オプション | SYN の MSS・Window Scale・RFC 7323 Timestamps を解析 (MSS 未提示時、または長さ 4 以外の MSS オプション無視時の送信上限は RFC 9293 に従い IPv4=536 / IPv6=1220)。SYN-ACK に MSS と (提示があれば) Window Scale / Timestamps を付与し、Timestamps 交渉時は非 RST 応答へエコーして PAWS (`paws_drops`) を検査する。SACK は返さない |
| 再送 | 自前のタイマーを持たない。SYN-ACK と FIN+ACK は相手の SYN / FIN 再送で再送する。単一セグメント応答は 1 リクエストずつの逐次処理とし、応答が未確認 (`resp_in_flight > 0`) の間は次のリクエストのバイトを受理しない: 先にセグメントの `ack` を処理して未確認応答が確認されれば次の `Q` 境界 (`resp_too_large` 時はセグメント全体) までデータを受理し、依然として応答が未確認で新規データを伴う場合は `rcv_nxt`・`bytes_rcvd`・`req_bytes` を進めずに `ack = rcv_nxt` を載せた未確認応答 (`FIN` 相乗り済みなら `+FIN`) を再送して `resp_retransmits` に数える (相手側で未確認のまま残ったデータは後の再送時に受理される)。順序外データ (`seq > rcv_nxt`) には高速再送のためペイロード無しの重複 ACK を返す。`ESTABLISHED` の `seq >= rcv_nxt` 純 ACK は通常再送せず DROP するが、`< R` の受信ウィンドウへ応答を送出したか `< R` の窓で再送を抑止した印 (`resp_wnd_blocked`) がある場合は窓が `R` 以上へ開いた最初の純 ACK で 1 回だけ再送し、重複データ・`seq < rcv_nxt` の keepalive・FIN 送出後の純重複 ACK はスケール後の受信ウィンドウが `R` 以上のとき未確認応答を再送する。自分の FIN または応答が未確認の間は異常系 (PAWS 棄却・challenge 応答・`ack > snd_nxt`) を含め相手の全送信分を確認する裸の ACK を返さない |
| 状態の寿命 | LRU_HASH。受動クローズ (`LAST_ACK`) は最終 ACK で削除し、能動クローズ (`--tcp-close-after` の `FIN_WAIT`) は両方向の FIN 完了で `TIME_WAIT` に遷移して相手の再送 FIN に ACK を返す。Go 側のスイーパが 1 秒ごとに表を舐め、`--tcp-sweep-after` (既定 `max(65 * rto, 2s)`、13 節) より古い `LAST_ACK` と `FIN_WAIT` は `closed_implicit` として数えて削除、古い `SYN_RCVD` は `syn_timeouts` として削除、古い `TIME_WAIT` は `closed` 計上済みのため加算せず削除する。それ以外の滞留は LRU 追い出し、`rcv_nxt` 一致の RST、または同じタプルからの新しい SYN による in-place 再利用で消える |
| CPU | attach のみ (worker 不要)。処理は NIC の RSS が振った CPU で行う |

### 12.3 データ構造 (src/xdp_tcp_server.h)

```c
struct tcp_srv_key {            // (内側 4-tuple + テナント識別子)。IPv4 は [0] のみ
    __u32 addr[4];
    __u32 local[4];             // 待ち受けがワイルドカードでも宛先 IP ごとに別フロー
    __u32 outer_src[4], outer_dst[4]; // 外側 IP の送信元と宛先
    __u32 encap_id;             // VNI / TEID / MPLS ラベル / GRE キー
    __u32 vlan_pair;            // 外側 VID << 12 | 内側 VID
    __u16 port;
    __u16 local_port;           // 複数ポート待ち受け時にポート単位で分離
    __u8 encap_kind, outer_ip_ver, outer_vlans, pad;
};

enum tcp_srv_state { TS_SYN_RCVD = 1, TS_ESTABLISHED, TS_LAST_ACK, TS_FIN_WAIT, TS_TIME_WAIT };

struct tcp_srv_flow {
    __u64 busy;           // 0=空き、1=処理中、(seq << 32) | 2=処理中に RST を受信
    __u8  state;
    __u8  wscale_ok;      // クライアントが SYN で WS を提示した
    __u8  ts_ok;          // クライアントが SYN で RFC 7323 Timestamps を提示した
    __u8  fin_sent;       // 自分の FIN を送出済み
    __u16 unacked_segs;   // 最後に ACK を返してから受けたデータセグメント数 (ack_every 用)
    __u16 resp_in_flight; // 未確認の単一セグメント応答長 (0 または cfg->resp_bytes、高々 1 応答)
    __u32 iss, snd_una, snd_nxt, rcv_nxt;
    __u32 ts_recent;      // 直近の相手 TSval (RFC 7323 4.3)
    __u32 ts_clock;       // 単調増加 1ms クロック
    __u32 req_bytes;      // 次回レスポンスまでの累積リクエストバイト数 (< cfg->req_bytes)
    __u32 resps_sent;     // 実際に送出したレスポンス回数 (--tcp-close-after 用)
    __u16 peer_mss;        // SYN の相手 MSS (未提示時は IPv4=536 / IPv6=1220)
    __u8  peer_wscale;     // SYN の相手 Window Scale シフト量 (0..14、未提示時は 0)
    __u8  resp_wnd_blocked; // 未確認応答を < R の窓へ送出したか、< R の窓で再送を抑止した印
    __u64 bytes_rcvd;
    __u64 last_ns;
}; // 72B (_Static_assert)

struct tcp_srv_cfg {
    __u16 vlan_id, mss, mtu, resp_bytes; // SYN-ACK 広告 MSS、トンネル動的クランプ用 MTU、単一セグメント応答長
    __u32 req_bytes;      // Q バイト受信ごとに R バイト応答 (0=無効)
    __u32 close_after;    // N 回目のレスポンスに FIN を相乗り (0=維持)
    __u8  vlan_pcp, ip_version, ack_every, any_addr, tunnel, vlan_ad, infer_qinq, pad;
    __u32 listen_ip[4];
    __u32 listen_ports[2048]; // 65536-bit ポートビットマップ
};

struct tcp_srv_stats {  // PERCPU
    __u64 syn_rcvd, synack_sent, accepted, data_segs, bytes_rcvd, acks_sent, dup_acks_sent, out_of_order,
          fin_rcvd, fin_sent, closed, rst_rcvd, recycled, table_full, stray, unexpected, build_errors,
          rst_sent, reset_est, recycled_est, bad_len, challenge_acks, busy_drops, paws_drops,
          mtu_drops, ts_missing, responses_sent, bytes_sent, resp_too_large, resp_retransmits,
          resp_wnd_suppressed, vlan_mismatch, tunnel_unsupported;
};
```

マップ: `tcp_srv_flow_map` (LRU_HASH、`--tcp-max-conns`、既定 262144。`--tcp-server` 以外のモードでは 1 に縮める)、
`tcp_srv_cfg_map` (ARRAY 1)、`tcp_srv_stats_map` (PERCPU_ARRAY 1)、`tcp_srv_reply_map` (PERCPU_ARRAY 1、応答パラメータ・オプション解析結果・ステージングした統計加算値 `rep->d`・および既存フローのロールバック用スナップショット `rep->new_flow` のスクラッチ)、
`tcp_srv_resp_map` (ARRAY 1、`--tcp-respond` 用の応答バイト列と事前計算した O(1) プレフィックスチェックサム `csum_prefix[2049]`)。

フローキーは 80 バイト。既定の 262144 エントリでキーが 20 MiB、値が 18 MiB を占める（LRU やハッシュ表の管理領域を除く）。
`--tcp-tunnel` では外側 IPv4 / IPv6 の両端を省略せずに格納する。同じ内側 4 タプル、同じ VNI でも、外側のアドレスか VLAN が異なれば別の接続になる。
VLAN タグの枚数と VID は設定したタグの復元後の値を使う。PCP と外側 UDP ポートは照合しない。

クライアント側 (`tcp_flow_map`) と違い `bpf_spin_lock` は LRU_HASH に置けないため、
各エントリの `busy` に対する non-blocking な atomic `cmpxchg` trylock で同一フローへの並列更新を防ぐ。
別の CPU が処理中のフローに届いたパケットは、下記の RST を除き、スピンせず `XDP_DROP` として `busy_drops` に数える。
データや FIN は再送されるが、単独の ACK と RST は再送されない。

RST もまずロックを取り、取得できれば 12.4 節の規則で処理する。
競合した場合は、別の CPU がデータや FIN を処理する間に受信位置が変わり得るため、ロック解放時に `rcv_nxt` と照合する。
RST を受信した CPU は `cmpxchg` で `busy` が 1 ならシーケンス番号と保留の印を書き込む。
この時点ですでに RST が 1 件あれば後続の RST は `busy_drops` に数える。

`cmpxchg` の時点でロックが解放されていた場合は、atomic exchange で番号と印を書き込む。
交換前の値が 0 なら受信した CPU 自身が解放処理を行う。
この 2 操作の間に別の CPU がロックを取り、さらに別の RST が保留されると、その番号は交換時に上書きされる。
どちらの方法でも、保留した RST は `rst_rcvd` に数える。

通常の解放は `cmpxchg(1, 0)` で行う。
RST の印があれば、応答の確定または巻き戻し後の `rcv_nxt` と番号が一致した場合だけ接続を削除する。
例えば受信位置が 101 のときに 50 バイトのデータと番号 151 の RST が続けて届くと、50 バイトを受理した場合は接続を削除し、受信位置を 101 に戻した場合は RST を破棄する。
削除に成功した確立済みの接続（`LAST_ACK`、`FIN_WAIT` を含む）を `reset_est` に数える。

判定中の統計カウンタ増分は `rep->d` にステージングし、応答フレームの組み立て (`tcp_srv_build_reply`、サイズ調整・最大 2 KB の応答ペイロード書き込み・外側ヘッダ更新を含む) が成功した後にのみ (`TCP_SRV_DROP` / `TCP_SRV_DELETE` で応答フレームを組み立てない場合はその場で) `tcp_srv_commit_stats` により `tcp_srv_stats_map` へ反映する。構築失敗時はステージングした増分を破棄して `build_errors++` のみを加算し (統計カウンタが減少することはない)、既存フローの状態を受信前のスナップショット (`rep->new_flow`) へ巻き戻すため、`tcp_srv_send_reply` はフレーム構築完了まで `busy` を保持してから解放する（同一フローのパケットが複数 CPU に散る環境では、このクリティカルセクションの分だけ `busy_drops` の競合窓が広くなる）。新規 SYN は `BPF_NOEXIST` で挿入し `-EEXIST` を `busy_drops++` として数え、
既存エントリの再利用 (fast recycle) はロックを保持したまま in-place で書き換える。

削除時は `busy != 0` のまま `bpf_map_delete_elem` を呼ぶ (delete poisoning)。
すでに同じエントリを参照している別の CPU がロックを取れないのは、LRU がその領域を再利用するまでに限られる。

- CPU A がキー K1 を検索してからロックを取るまでの間に、CPU B が K1 を削除し、別の SYN が同じ領域に K2 を `busy = 0` で挿入することがある。A は古い参照で K2 のロックを取り、K1 のパケットで K2 の状態を書き換え得る。
- LRU の追い出しは `busy` を参照しない。稼働中のスイーパも削除直前に `busy == 0` と状態、ISN、最終受信時刻の一致を確認するが、再検索と削除は別のシステムコールである。その間に XDP がロックを取り、再接続用に初期化したエントリをスイーパが削除すると、次の ACK は該当フローを見つけられず RST が返る。保持中の領域が別のキーに再利用されると、元の CPU の書き込みやロック解放が別のフローに及ぶこともある。
- 同じ間に `SYN_RCVD` が `ESTABLISHED` に進むと、XDP は `accepted`、スイーパは `syn_timeouts` に数える。削除した接続が `active` に残る。

ロック取得後にキーを再照合しても、照合直後の追い出しや削除は防げない。エントリの寿命をロックと連動させるには、マップの管理方法とスイーパの削除手順を合わせて変更する必要がある。

### 12.4 受信プログラム `xdp_rx_tcp_server`

1. VLAN とカプセル化を解析してから、IP バージョン、宛先 IP（`any_addr` なら省略）、TCP、`listen_ports` ビットマップの宛先ポートを照合する。
   トンネルでは `--tcp-listen` を内側の宛先に適用し、外側の宛先 IP は待ち受け条件に含めない。
   未対応の外側ヘッダや待ち受け条件に合わないパケットは `XDP_PASS` とする。
   混合クライアントの RX と異なり、レスポンダはトンネル種別と VNI、TEID、MPLS ラベルなどの識別子もフローキーに含める。
2. IP の申告長 (IPv4 `tot_len` / IPv6 `payload_len`) がフレームに収まり、TCP ヘッダ長 (`doff`) が IP の申告長に収まること、
   各 TCP オプションの長さがヘッダ内に収まることを確認する。TSopt は長さ 10 で重複を許さない。
   違反時は状態を変えずに `XDP_DROP`（`bad_len++`）とする。フレーム末尾の Ethernet パディングは許す。
   オプション自体の境界が正しければ、長さ 4 以外の MSS と長さ 3 以外の Window Scale はそのオプションだけを無視する。
3. 内側の 4 タプル、カプセル化の種別と識別子、外側 IP のバージョンと送受信アドレス、外側の VLAN タグ数と VID 対で `tcp_srv_flow_map` を引く。

   エントリがあれば最初に trylock でロックの取得を試みる。
   競合した場合、最初の RST のシーケンス番号をロックの保持者に引き渡す（12.3 節）。
   ロックを解放する CPU は、応答の確定または巻き戻し後の `rcv_nxt` とその番号が一致した場合だけ接続を削除する。
   競合したセグメント自体には応答しない。

   競合しなければ RST、ACK のない SYN、エントリなし、既存エントリの ACK 処理の順に判定する。
   ACK 処理では ACK フラグと SYN_RCVD の確認番号、TSopt と PAWS、確認番号の上限、古い純 ACK の順に検査する。
   TIME_WAIT を除き、確認番号を処理してから未確認応答の有無で処理を分ける。
   応答の一部だけを確認する ACK では `snd_una` を進めず、応答全体を未確認のままにする。
   データと FIN が同乗する場合は、受理したデータの末尾に FIN が続くかどうかで扱いが変わる。
   SYN-ACK の TCP ヘッダは MSS と WS 枠（WS 未提示なら NOP）を含めて 28 バイト、TS も付けると 40 バイトになる。
   SYN の処理に入ると `syn_rcvd` の加算を予約する。trylock の競合はその前、`BPF_NOEXIST` の競合はその後に起きる。
   通常の再送判定で相手の受信窓が R 未満なら、再送を見送るたびに `resp_wnd_suppressed` を 1 増やす。初回送信や異常系の応答にはこの判定を適用しない。

   | 受信 | エントリ | 処理 | 応答 |
   |---|---|---|---|
   | RST | あり、trylock 失敗、保留に成功 | `rst_rcvd++`、`XDP_DROP`。解放時に `seq == rcv_nxt` なら削除。ESTABLISHED / LAST_ACK / FIN_WAIT の削除に成功すれば `reset_est++` | なし（番号が異なっても challenge ACK は返さない） |
   | RST 以外、または別の RST を保留中に届いた RST | あり、trylock 失敗 | `busy_drops++`、`XDP_DROP` | なし |
   | RST | なし | `rst_rcvd++` のみ、`XDP_DROP` | なし |
   | RST, `seq == rcv_nxt` | あり | 削除、`rst_rcvd++` (ESTABLISHED / LAST_ACK / FIN_WAIT なら `reset_est++` も。TIME_WAIT は `closed` 計上済みのため加算しない) | なし |
   | RST, `seq != rcv_nxt` | あり | `rst_rcvd++`。RFC 5961 3.2。SYN_RCVD なら捨てる。それ以外は `challenge_acks++` | SYN_RCVD ならなし。それ以外で未確認応答があれば `ack = rcv_nxt` の未確認応答 (`fin_sent` なら `+FIN`、`resp_retransmits++`、`acks_sent++`)、自分の FIN のみ未確認なら `FIN+ACK` (`seq = snd_nxt-1`)、いずれも無ければ裸の challenge ACK |
   | SYN (ACK なし) | あり、ESTABLISHED | RFC 5961 4.2。遅れて届いた重複 SYN で生きた転送を壊さない (`challenge_acks++`)。再起動した相手は `ack = rcv_nxt` の応答に `rcv_nxt` の RST を返し、SYN を再送してくる | 未確認応答があれば `ack = rcv_nxt` の未確認応答 (`resp_retransmits++`、`acks_sent++`)、無ければ裸の challenge ACK |
   | SYN (ACK なし)、`--tcp-tunnel` で MTU からヘッダ分を引くと 64 バイト未満 | ESTABLISHED 以外（エントリなしを含む） | `mtu_drops++`、作成も再利用もせず `XDP_DROP` | なし |
   | SYN (ACK なし) | なし | 作成 (`BPF_NOEXIST`): SYN_RCVD、`iss = prandom`、`snd_una = snd_nxt = iss+1`、`rcv_nxt = seq+1`、MSS (未提示時は 536 / 1220)・WS・TS を記録。`-EEXIST` は `busy_drops++`、その他失敗は `table_full++` | 成功時のみ SYN-ACK（MSS、提示された WS と TS） |
   | SYN (ACK なし) | あり、SYN_RCVD、`rcv_nxt == seq+1` | 同じ SYN の再送。MSS、WS、`ts_ok`、`ts_recent`、`last_ns` を更新 | 同じ ISN で SYN-ACK を再送。TS があれば送信時の時計から TSval を求め、受信した TSval をエコー |
   | SYN (ACK なし) | あり、それ以外 (別 ISN の SYN_RCVD、LAST_ACK、FIN_WAIT、TIME_WAIT) | dperf の fast recycle。ロックを保持したまま in-place で初期化し `recycled++` (LAST_ACK または FIN_WAIT なら `recycled_est++` も。TIME_WAIT は加算しない) | SYN-ACK（MSS、提示された WS と TS） |
   | RST と ACK なしの SYN を除くすべて | なし | `stray++` | RST (ACK 付きなら `seq = SEG.ACK`、無ければ `RST\|ACK`) |
   | RST と SYN を含まず ACK なし | あり | `unexpected++`、`XDP_DROP` | なし |
   | ACK, `ack != snd_nxt` | SYN_RCVD | `unexpected++` | RST (`seq = SEG.ACK`) |
   | ACK, `ts_ok` なのに TSopt 欠落 | あり | RFC 7323 3.2。`ts_missing++` | なし |
   | ACK, `ts_ok` で `TSval < ts_recent` (PAWS) | あり | RFC 7323 5.2 (24 日以上アイドルなら除外)。`paws_drops++` | 未確認応答があれば `ack = rcv_nxt` の未確認応答 (`fin_sent` なら `+FIN`、`resp_retransmits++`、`acks_sent++`)、自分の FIN のみ未確認なら `FIN+ACK` (`seq = snd_nxt-1`)、いずれも無ければ裸の ACK (`acks_sent++`、TSopt 付き) |
   | ACK, `ack == snd_nxt` | SYN_RCVD | ESTABLISHED、`accepted++`。同乗データや FIN があれば続けて処理。順序外でも確立し、下の「穴」の行に従う | データと FIN による |
   | ACK, `ack > snd_nxt` | ESTABLISHED / LAST_ACK / FIN_WAIT / TIME_WAIT | 未送信 seq の ACK (RFC 9293 3.10.7.4)。データ・FIN を破棄し `unexpected++` | 未確認応答があれば `ack = rcv_nxt` の未確認応答 (`fin_sent` なら `+FIN`、`resp_retransmits++`、`acks_sent++`)、自分の FIN のみ未確認なら `FIN+ACK` (`seq = snd_nxt-1`)、いずれも無ければ裸の ACK (`acks_sent++`) |
   | 純 ACK (データなし、FIN なし), `ack < snd_una` | ESTABLISHED / LAST_ACK / FIN_WAIT / TIME_WAIT | 古い重複純 ACK (RFC 9293 3.10.7.4)。無視して DROP | なし |
   | データ, `seq <= rcv_nxt < seq+len` (新規データあり) | ESTABLISHED / FIN_WAIT / LAST_ACK (`resp_in_flight > 0`、`snd_una` 未前進) | 先に `ack` を処理しても応答が依然として未確認の間は次のリクエストを受理しない: `rcv_nxt`・`bytes_rcvd`・`req_bytes` (および同乗 FIN) を進めず破棄し、`(win << peer_wscale) >= R` なら `resp_wnd_blocked = 0`、`resp_retransmits++`、`acks_sent++`、`< R` なら `resp_wnd_blocked = 1` | `(win << peer_wscale) >= R` なら `ack = rcv_nxt` を載せて未確認応答 `[snd_una, snd_una + resp_in_flight)` を再送 (`PSH\|ACK`、`fin_sent` なら `+FIN`)、未満ならなし |
   | データ, `seq <= rcv_nxt < seq+len` (順序どおり・一部重複) | ESTABLISHED (`resp_in_flight == 0`、`resp_bytes == 0` または `req_bytes + n < Q`) | `n = seq+len - rcv_nxt` を受理 (`rcv_nxt += n`、`bytes_rcvd += n`、`data_segs++`、`unacked_segs++`、`resp_bytes > 0` なら `req_bytes += n`) | 同乗 FIN があれば FIN+ACK (`seq = snd_nxt`) で LAST_ACK へ。それ以外で `unacked_segs >= ack_every`、PSH、一部重複なら裸の ACK |
   | データ, `seq <= rcv_nxt < seq+len`、`req_bytes + n >= Q` (次の Q 境界に到達・超過) | ESTABLISHED (`resp_in_flight == 0`、`resp_bytes > 0`) | `R + tcp_opt_len <= peer_mss` かつ応答フレーム長が `cfg->mtu` に収まる場合 (`tcp_srv_resp_fits`)、次の Q 境界までの `need = Q - req_bytes` バイトのみを受理 (`rcv_nxt += need`、`bytes_rcvd += need`、`data_segs++`、`req_bytes = 0`) し、超過分 `n - need` とその末尾の同乗 FIN は未受理のまま残して `snd_nxt += R`、`resp_in_flight = R`、`resp_wnd_blocked = ((win << peer_wscale) < R)`、`resps_sent++`、`responses_sent++`、`bytes_sent += R` (`n == need` で同乗 FIN があれば LAST_ACK、それ以外で `close_after > 0` かつ `resps_sent >= close_after` なら FIN_WAIT)。`peer_mss` または `cfg->mtu` 超過時は Q 境界で切り詰めずセグメント全体 `n` を受理 (`rcv_nxt += n`、`bytes_rcvd += n`、`data_segs++`、`req_bytes = 0`、`resp_too_large++`) | 収まれば `seq = snd_nxt` (加算前)、`ack = rcv_nxt`（Q 境界まで。同乗 FIN を受理した場合はさらに 1 加算）の R バイト `PSH\|ACK` (`n == need` の同乗 FIN または `close_after` 到達なら `+FIN`)。サイズ超過時は同乗 FIN があれば FIN+ACK (LAST_ACK へ)、無ければ `ack = rcv_nxt` の裸の ACK |
   | データ, `seq <= rcv_nxt < seq+len` | FIN_WAIT (`resp_in_flight == 0`) | `n = seq+len - rcv_nxt` を受理 (`rcv_nxt += n`、`bytes_rcvd += n`、`data_segs++`)。自分の FIN 送出後なので新たなレスポンスは発火しない | 同乗 FIN があれば下の FIN_WAIT + FIN の行に従う。同乗 FIN が無ければ、自分の FIN が未確認 (`snd_una != snd_nxt`) の間は現在の `ack` を載せた FIN+ACK を再送 (`seq = snd_nxt-1`)、FIN 確認済み (`snd_una == snd_nxt`) なら裸の ACK |
   | ACK, `ack == snd_nxt`（順序外の穴がない FIN を除く） | LAST_ACK | 同乗データを受理せず削除し、`closed++`。データが順序外なら `out_of_order++` も加算 | なし |
   | データ, `seq <= rcv_nxt < seq+len` | LAST_ACK (`resp_in_flight == 0`、自分の FIN が未確認) | 相手の FIN 後のデータは無視 | FIN+ACK を再送 (`seq = snd_nxt-1`、現在の `rcv_nxt`) |
   | 重複データ / keepalive / 純 ACK / 再送 FIN（下の順序どおりの FIN を除く） | ESTABLISHED / LAST_ACK / FIN_WAIT、`resp_in_flight > 0` | 窓が R 未満なら `resp_wnd_blocked = 1` として再送を見送る。窓が R 以上でも ESTABLISHED の `seq >= rcv_nxt` の純 ACK は、印がある最初の 1 回だけ再送する | 再送時は印を消し、未確認応答（`fin_sent` なら FIN 付き）を返す。`resp_retransmits++`、`acks_sent++` |
   | データ, `seq+len <= rcv_nxt`（重複、`resp_in_flight == 0`。順序どおりの FIN や LAST_ACK の最終 ACK を除く） | ESTABLISHED / FIN_WAIT / LAST_ACK | 重複分を捨てる | 自分の FIN が未確認なら FIN+ACK (`seq = snd_nxt-1`)、それ以外なら裸の ACK (`dup_acks_sent++`) |
   | データまたは FIN, `seq > rcv_nxt` (順序外の穴) | ESTABLISHED / FIN_WAIT / LAST_ACK | 捨てる (データがあれば `out_of_order++`、同乗 FIN も破棄。`len == 0` かつ FIN 無しのインウィンドウ純 ACK は `ESTABLISHED`、および `FIN_WAIT` / `LAST_ACK` で `resp_in_flight == 0` かつ下の未確認 FIN 再送条件に当たらない場合は DROP) | 高速再送を促すペイロード無しの純粋な重複 ACK (`seq = snd_nxt`、`ack = rcv_nxt`、`dup_acks_sent++`。ただし `FIN_WAIT` で `resp_in_flight == 0` かつ `ack == snd_nxt - 1` の未確認 FIN 再送条件に当たる場合を除く) |
   | FIN, 順序どおり (`seq+len == rcv_nxt`、重複データ `len > 0` 同乗) | ESTABLISHED / FIN_WAIT (`resp_in_flight > 0`) | 合体再送されたリクエスト末尾 + FIN。`(win << peer_wscale) < R` なら `resp_wnd_blocked = 1` として DROP。`>= R` なら FIN を受理 (`rcv_nxt += 1`、LAST_ACK、`fin_rcvd++`、ESTABLISHED なら `fin_sent = 1`、`snd_nxt += 1`、`fin_sent++`) し `resp_retransmits++`、`acks_sent++` | `(win << peer_wscale) >= R` なら未確認応答 + 自分の FIN (`seq = snd_una`、`ack = rcv_nxt`、`FIN\|PSH\|ACK`)、未満ならなし |
   | FIN, 順序どおり（`len == 0`、または未確認応答がなく重複データが同乗） | ESTABLISHED | `rcv_nxt += 1`、LAST_ACK、`fin_rcvd++`、`fin_sent = 1` (飛行中の応答は重複送出しない) | FIN+ACK (`seq = snd_nxt`、`snd_nxt += 1`、`fin_sent++`) |
   | FIN, 順序どおり (`len == 0`、または `resp_in_flight == 0` の順序どおり FIN) | FIN_WAIT | `rcv_nxt += 1`、`fin_rcvd++`。`ack == snd_nxt` なら TIME_WAIT へ遷移し `closed++`、`ack < snd_nxt` (同時クローズ) なら LAST_ACK へ遷移 | `ack == snd_nxt` なら ACK、`ack < snd_nxt` (自分の FIN 未確認) なら相手 FIN を含めた `ack` を載せた FIN+ACK を再送 (`seq = snd_nxt-1`) |
   | ACK (FIN なし), `ack == snd_nxt - 1` かつ `snd_una != snd_nxt` | FIN_WAIT (`resp_in_flight == 0`) | 相手が応答データのみ ACK し自分の FIN が未確認 | FIN+ACK を再送 (`seq = snd_nxt-1`) |
   | 純 ACK, `ack == snd_nxt` | FIN_WAIT | 自分の FIN が確認された (FIN_WAIT_2 相当)。相手の FIN 待ちのまま維持 | `seq < rcv_nxt` の keepalive には ACK、それ以外はなし |
   | FIN（順序外の穴を除く） | LAST_ACK | 自分の FIN+ACK がロスした (相手の FIN 再送。`resp_in_flight > 0` で `snd_una` 未前進なら上の重複行で応答+FIN を再送) | FIN+ACK を再送 (`seq = snd_nxt-1`) |
   | 空 ACK, `ack == snd_nxt - 1` | LAST_ACK | 相手の FIN_WAIT_2 プローブ (自分の FIN 未確認) | FIN+ACK を再送 (`seq = snd_nxt-1`) |
   | FIN | TIME_WAIT | 相手の FIN 再送 (`closed` は加算しない) | ACK (現在の `snd_nxt` / `rcv_nxt`、`acks_sent++`) |
   | FIN 以外の ACK | TIME_WAIT | すでにクローズ済み | なし |

   `--tcp-respond Q:R` で 1 セグメントが次の `Q` 境界を超えて (`req_bytes + n > Q`、`2*Q` 以上の合体再送を含む) 届いた場合の扱い: XDP の受信経路は 1 受信フレームにつき最大 1 フレームしか `XDP_TX` できず、また Linux は再送時に未確認の小さなセグメントを 1 セグメントへ合体 (`tcp_retrans_collapse`、既定で有効) するため、もし `2*Q` セグメントを丸ごと `ack` して応答を 1 回だけ返すと後続リクエストの応答が失われる。そこで `ESTABLISHED` で応答が相手 MSS と MTU に収まる場合 (`tcp_srv_resp_fits`) は、次の `Q` 境界までの `Q - req_bytes` バイトだけを受理して `req_bytes = 0` とし、`ack = 境界` を載せた応答を返して残りのバイト (および末尾に同乗していた `FIN`) を未受理のまま残す (`tcp_srv_resp_fits` を満たさない `resp_too_large` のフローでは応答が出ないため Q 境界で切り詰めず、`--tcp-respond` 無効時と同様にセグメント全体を受理する)。相手側に未確認として残った後続バイトは損失回復または RTO で再送され、1 リクエスト (`Q` バイト) ずつ漏れなく応答される (`Q` が 1 リクエストセグメントより小さい場合も、`Q` 境界を超えた残りのバイトは相手の再送を待って受理されるため、`Q` はリクエストサイズに合わせて設定する)。また境界までの残りバイト数は減算 `Q - req_bytes` で比較するため、`Q` が `UINT32_MAX` 付近でも 32bit ラップアラウンドは起きない。

   1 リクエストずつの逐次処理と再送規則: レスポンダは自前の再送タイマーを持たないため、ロスした応答は相手からのセグメント到着を契機にしか再送できない。もし自分の応答や FIN が未確認のまま相手の送信データを全て確認する裸の ACK を返すと、相手側に未確認データが無くなって再送が止まり、接続が停滞する。そこで次の規則を採る。(1) 1 度に扱うリクエストは 1 つだけとし、応答が未確認 (`resp_in_flight > 0`) の間は次のリクエストのバイトを受理しない (応答確認後のセグメントも `tcp_srv_resp_fits` を満たす限り次の `Q` 境界までしか受理しない)。先に受信セグメントの `ack` を処理し、それで未確認応答が確認されれば次の `Q` 境界までデータを受理する。依然として応答が未確認でセグメントが新規データを運ぶ場合は、`rcv_nxt`・`bytes_rcvd`・`req_bytes` を進めず、`ack = rcv_nxt` を載せた未確認応答 (`FIN` 相乗り済みなら `+FIN`) を再送して `resp_retransmits` に数える。パイプラインされた追加リクエストは直前の応答が確認される前に届くと受理されず相手の再送で 1 件ずつ処理されるため、単一セグメントの追加リクエスト 1 件につき相手の RTO 約 1 回分の待ちが生じる (3 回以上の重複 ACK で高速再送に入る複数セグメントの連続送信では、SACK 非交渉のため NewReno の損失回復エピソードごとに 1 リクエスト `Q` ずつ進む)。応答を毎回待って次を送るクライアント (`response_bytes` を指定した `tcpflow.go`、`xdperf-sink` 型の往復通信、`curl --http1.0`) には影響しない。(2) 自分の FIN または応答が未確認の間、相手の全送信分を確認する裸の ACK は返さない: 応答未確認中に重複データと同乗した順序どおりの FIN (合体再送されたリクエスト末尾 + FIN、`seq+len == rcv_nxt` かつ `len > 0`) を受けた場合は FIN を受理して未確認応答 + 自分の FIN (`seq = snd_una`、`ack = rcv_nxt`) で即座に回復し、データ無しの順序どおりの FIN (`len == 0`) を受けた場合は通常ハーフクローズでの重複応答を避けるため FIN を受理して応答直後の `FIN+ACK` (`ESTABLISHED` では `seq = snd_nxt`、`FIN_WAIT` では `seq = snd_nxt-1`) を返す (データ無しハーフクローズ FIN が応答ロスと交差した場合、相手は順序外の `FIN+ACK` に対して即座に重複 ACK を 1 回返して応答再送を引き起こすため 1 パケットロスからは回復するが、その重複 ACK または再送応答も失われる二重ロスでは双方にタイマーが無くスイープ待ちとなる。また本ブランチ以前からの挙動として、`FIN_WAIT` から同時クローズで入った `LAST_ACK` は `ack == snd_nxt` でエントリを削除するため、相手 FIN を確認する自分の `FIN+ACK` が失われたまま相手の `CLOSING` ACK が先に届くと、後続の相手 FIN 再送には `RST` が返る)。応答未確認中に新規データと同乗した FIN は規則 1 により受理しない。(3) 順序外データ (`seq > rcv_nxt`) にはペイロード無しの純粋な重複 ACK を返して高速再送を促す (`FIN_WAIT` で応答データのみ確認済みかつ自分の FIN が未確認の `ack == snd_nxt - 1` セグメントでは `FIN+ACK` 再送が優先される)。(4) `ack < snd_una` の古い純 ACK (データなし、FIN なし) は RFC 9293 3.10.7.4 に従い無視して DROP し、`ESTABLISHED` で `seq >= rcv_nxt` に届く純 ACK も通常は再送を引き起こさず DROP する (これにより、1 度生じた重複応答への遅延 ACK が次の応答飛行中に届いても連鎖的な不要再送を起こさない)。ただし、相手のスケール後受信ウィンドウが `R` 未満の状態で応答を送出した場合、または `R` 未満のウィンドウにより再送を抑止した場合はフローに印 (`resp_wnd_blocked = 1`) を付け、`ESTABLISHED` で応答が未確認のままウィンドウを `R` 以上へ開く最初の純 ACK が届いたときに 1 回だけ応答を再送して印を消す (ゼロウィンドウ等の相手が応答の `ack` のみを受理してペイロードを破棄した場合、相手には未確認データが残らないため後続のウィンドウ更新純 ACK で回復させる)。重複データや `seq < rcv_nxt` の keepalive、および自分の FIN を送出済みの `FIN_WAIT` と `LAST_ACK` での純重複 ACK は、スケール後ウィンドウが `R` 以上のとき再送する。また異常経路 (PAWS 棄却、確立後の重複 SYN や `seq != rcv_nxt` の RST に対する challenge 応答、`ack > snd_nxt` 応答) でも、応答または自分の FIN が未確認の間は古い重複パケットでリクエストが確認済みになって停滞するのを防ぐため、裸の ACK と同じ `ack = rcv_nxt` を載せた未確認応答 (`+FIN`) または自分の `FIN+ACK` を返し、未確認のものが無いときだけ裸の ACK を返す。

   レスポンス長 `R` と相手 MSS・MTU の検査および統計ステージングとロールバック: どの相手も SYN で RFC 7323 Timestamps (応答の TCP オプション +12B) を交渉し得るため、起動時に実効 MSS (広告 MSS とデバイス MTU から定まる上限の小さい方) から 12B を引いた `min(effective_mss - 12, 2048)` を超える `R` を拒否する。`--tcp-tunnel` 併用時は、有効なトンネル種別ごとの最悪ケースのオーバーヘッド + Timestamps (12B) + `R` がデバイス MTU を超える種別名を挙げ、最悪ケース前提である旨と各種別で収まる最大の `R` (`max_resp_bytes_by_kind`) を起動時に警告出力する (失敗にはしない)。実行時には SYN の相手 MSS (`peer_mss`、オプション未提示時や長さ 4 以外の MSS オプション無視時は RFC 9293 に従い IPv4=536 / IPv6=1220) とパケットごとの外側トンネル / QinQ オーバーヘッドを `tcp_srv_resp_fits` で検査し、`R + tcp_opt_len > peer_mss` または応答 L3 長 `> cfg->mtu` の場合は `resp_too_large++` に計上する。サイズ検査を通過して返信フレームを構築 (`tcp_srv_build_reply` から `tcp_srv_reply_inner`、`tcp_srv_write_payload`、`tcp_srv_reply_outer`、外側 IPv6 UDP LCO を呼び出し) する際、各統計カウンタの増分は `rep->d` にステージングしておき構築成功後にのみ `tcp_srv_commit_stats` で加算する。構築が失敗した場合はステージング分を適用せず `build_errors++` だけを増やし (カウンタが巻き戻って減少することはなく、`--tcp-respond` 無効時の通常経路に統計スナップショットのコピー負荷もかからない)、既存フローの状態 (`rep->new_flow`、新規 SYN で `BPF_NOEXIST` 挿入された `SYN_RCVD` エントリを除く) を受信前へ戻してセグメントを DROP することで、相手の再送で同じセグメントがそのまま再試行されるようにする。

4. 応答は受信フレームをその場で書き換えて XDP_TX する。フレーム長の伸縮には `bpf_xdp_adjust_tail` を使うため、`R` がリクエストを完了させたセグメントのペイロード長を超えるときは、受信バッファにその差分の tailroom が要る。veth や generic XDP での tailroom 制約は 12.8 節を参照。`tcp_srv_reply_map` (PERCPU_ARRAY 1) に応答パラメータを書き、
   global `__noinline` 関数 `tcp_srv_build_reply` から `tcp_srv_reply_inner` / `tcp_srv_write_payload` / `tcp_srv_reply_outer` (および外側 IPv6 UDP 用の `tcp_srv_outer_udp6_lco`) を呼ぶことで verifier 検証を 1 回に抑えつつ累積スタックを 512B 未満に保つ。
   MAC / IP / ポートの入れ替え、長さ、IPv4 ヘッダチェックサム、TCP チェックサムを再計算し、
   オプション込みの TCP ヘッダ長は定数サイズ 20 / 28 / 32 / 40B (`TCP_SRV_OPT_NONE` / `SYN` / `TS` / `SYN_TS`) で書き込む。
   `resp_len > 0` のときは `tcp_srv_reply_inner` が `tcp_srv_resp_map.csum_prefix[resp_len]` を O(1) で TCP チェックサムに折り込み、`tcp_srv_write_payload` が 64B 定数チャンクと 2 のべき乗長の重複ストアで `1..2048` バイトのペイロードを書き込む。
   設定した外側 VLAN タグが剥がれているときは、`tcp_srv_reply_outer` の最後で `bpf_xdp_adjust_head` によりタグを復元する。
   `--tcp-tunnel` で `infer_qinq` が有効な場合に限り、設定 VID と異なる C タグが 1 枚だけ見えたら内側のタグとみなす。フレームのオフセットは受信時のまま、フローキーと MTU 検査には復元後の VLAN 対を使う。

クライアントは、一方向の転送では最後のデータセグメントに、往復通信では各リクエストの最後のセグメントに PSH を付ける。
途中でも、送信後のウィンドウに次の 1 MSS 分が収まらなければ PSH を付ける。
これにより、`--tcp-ack-every N` で受信数が N に届かなくても、レスポンダは末尾とウィンドウの区切りで直ちに ACK を返す。
高速再送でも RTO 満了時の再送でも、最初に再送するセグメントには常に PSH を付ける。
その後の go-back-N 再送では、再送範囲の末尾か、次の 1 MSS 分が収まらない場合に PSH を付ける。

### 12.5 Go 側 (pkg/xdperf/tcp_server.go)

| フラグ | 既定 | 意味 |
|---|---|---|
| `--tcp-server` | off | XDP レスポンダ。`--recv` を含意し `--send` を無効にする。`--swap-resp`、`--rx-device`、`--count`、`--infinite` とは併用不可 |
| `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]` | `:5201` | 待ち受け（複数ポート・範囲指定可）。トンネルでは内側の宛先 IP とポートを指定する。IP 無しは IPv4 any、`[::]:...` は IPv6 any |
| `--tcp-max-conns` | 262144 | フローテーブルの大きさ (LRU) |
| `--tcp-ack-every` | 1 | N セグメントごとに ACK |
| `--tcp-mss` | 1448 / 1428 (VLAN 時 -4)、MTU 上限 | SYN-ACK で広告する MSS |
| `--tcp-sweep-after` | `max(65 * --tcp-rto, 2s)` | この時間より古い `LAST_ACK` / `FIN_WAIT` / `TIME_WAIT` / `SYN_RCVD` エントリを回収する |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 | 外側 VID と復元時の PCP |
| `--tcp-vlan-proto` | `802.1q` | 復元するタグの TPID。`802.1q` (0x8100) または `802.1ad` (0x88a8)。大文字・小文字は区別しない |
| `--tcp-tunnel` | off | 対称カプセル化 (QinQ, VXLAN, GENEVE, GTP-U, GRE v0（対称キーは任意）, IPIP/SIT, 単一ラベル MPLS) 内側の TCP へ応答。外側 UDP ポートは保持し、外側 IPv6 UDP チェックサムは LCO で O(1) 計算、SYN-ACK MSS は MTU から動的にクランプする |
| `--tcp-respond Q:R` | off | リクエスト Q バイトごとに単一セグメントの固定レスポンス R バイト (`1 <= R <= min(effective_mss - 12, 2048)`、`k`/`m`/`g`・`K`/`M`/`G` 接尾辞対応) を返す。RFC 7323 Timestamps 用の 12B を起動時に確保し、`--tcp-tunnel` 指定時は最悪ケースのトンネルオーバーヘッドで MTU を超え得る種別と各種別で収まる最大の `R` を起動時に警告する。リクエストは 1 つずつ逐次処理し (応答未確認中の後続リクエストデータは受理せず未確認応答を再送し、相手の再送時に受理する)、ペイロードチェックサムは `tcp_srv_resp_map.csum_prefix[R]` で O(1) 合算、未確認応答・FIN の再送 (`resp_retransmits`) と `--tcp-close-after` による能動クローズ (`TS_FIN_WAIT` / `TS_TIME_WAIT`) を扱う |
| `--tcp-close-after N` / `--tcp-respond-file PATH` | 0 / off | N 回目の送出応答 (`0..4294967295`) に FIN を相乗りさせる設定と、応答ペイロードのファイル指定 (`--tcp-respond` 必須。`os.Stat` で通常ファイルかつ厳密に R バイトであることを確認してから読み込む) |
| `--duration` | | 指定時間で終了。無指定なら SIGINT / SIGTERM まで |

処理: 待ち受けアドレスと応答サイズ・応答ファイルの検証 (`--tcp-tunnel` 時の MTU 警告を含む) → ホスト TCP 状態 (`/proc/thread-self/net/tcp{,6}` と `ip_local_port_range`) との衝突検査 → `tcp_srv_cfg_map` (および `resp_bytes > 0` のときは `tcp_srv_resp_map`) 書込 → `xdp_rx_tcp_server` を `--device` に attach → 1 秒ごとに受信統計表示と
スイーパ (`BatchLookup` で表を舐め、古い `LAST_ACK` と `FIN_WAIT` を `closed_implicit`、古い `SYN_RCVD` を `syn_timeouts` として削除し、古い `TIME_WAIT` は `closed` 計上済みのため加算せず削除) →
detach 後に経過時間無制限で最終スイープを実行し、`tcp server final statistics` と `--summary-json` (`tcp_server`) に `accepted` / `closed` (`closed + closed_implicit`) / `bytes` / `responses` / `response_bytes` / `resp_too_large` / `resp_retransmits` / `build_errors` 等を出力する (`accepted` / `closed` / `bytes` は `xdperf-sink` の JSON と同じ意味)。
attach 前の衝突検査 (`pkg/xdperf/tcp_listen_guard.go`) では、待ち受けアドレス（ワイルドカード時は `--device` 自身、bridge / bond / team のマスター連鎖、およびそれらの上に積まれた同一 netns 内の任意の VID の VLAN・macvlan・ipvlan 等のアドレスを再帰的に収集）上の通信中コネクション (`ESTABLISHED` / `SYN_SENT` / `SYN_RECV` / `CLOSE_WAIT`、および所有プロセスのあるクローズ待ち状態) のローカルポートが `--tcp-listen` に含まれる場合に既存接続への stray `RST` 送出を防ぐためエラー終了し（リスト構文でのポート除外やエフェメラル範囲除外・専用アドレス利用を案内）、所有プロセスのないクローズ待ち状態 (`FIN_WAIT1` / `FIN_WAIT2` / `CLOSING` / `LAST_ACK`)・ホストの `LISTEN` ソケット・`ip_local_port_range` との重複（および `/proc` や netlink が読めない場合。ただし IPv6 無効で `/proc/net/tcp6` が存在しない場合を除く）は警告する。別の network namespace 内のソケット（macvlan 上の Pod や bridge 配下のコンテナ等）、Open vSwitch ブリッジ（`ovs-system`）配下のアドレス、`--tcp-tunnel` 時の VXLAN・GENEVE・下位デバイス未指定 GRE/IPIP トンネルの内側アドレス、および転送トラフィックは検査しない。
`--tcp-respond` を指定すると、1 秒ごとの表示行と `--summary-json` の `tcp_server` に、`responses`、`response_bytes`、`resp_retransmits`、`resp_too_large`、`resp_wnd_suppressed` の累積値を 0 でも出力する。
指定しない場合はこの 5 項目を省略する。
`mtu_drops` と `ts_missing` は応答設定にかかわらず最終統計と JSON に出す。
1 秒ごとの表示では `busy_drops` と `paws_drops` のいずれかが増えたときに両方の増分を出す。

表示例:

```
tcp-server: active 64 accepted 64 closed 0 | 9.401 Gbps rcvd, 811,922 segs/s, 811,922 acks/s, ooo 0/s, rst 0/s
```

### 12.6 検証 (examples/tcpstream に追加)

- `v4srv` / `v6srv` / `v4vlansrv` / `v6vlansrv`: 受信 ns で `xdperf run --tcp-server` を動かし、`tcpflow.go` クライアントから流す。
  合格条件は送信側 `done == F`、`bytes_acked == F*B`、サーバ側 `accepted == closed == F`、`bytes_rcvd == F*B`。
- `v4ack2srv`: `--tcp-ack-every 2` で同じことをする (末尾 PSH の確認)。
- `linux4` / `linux6`: 送信 ns で Linux の TCP クライアント (`socat`) から `/dev/zero` を B バイト流し、サーバ側の
  `accepted == closed == 1`、`bytes_rcvd == B` を確認する。実スタックとの相互運用性の確認。veth では送信側 veth にも
  XDP プログラムが必要 (10 節の NAPI の件) なので、`xdperf-sink -xdp-pass-dev` を pass 専用に動かす。
- `v4respsrv` / `v6respsrv`: `--tcp-server --tcp-respond Q:R` (既定 `128:521`) に対し `tcpflow.go` (`response_bytes` / `rounds`) から IPv4・IPv6 で往復させ、送信側 `done == F`・`rounds_done == F*K`・`response_bytes == F*K*R` とサーバ側 `--summary-json` の `accepted == closed == F`・`bytes == F*K*Q`・`responses == F*K`・`response_bytes == F*K*R`・`resp_too_large == 0`・`build_errors == 0` を確認する (ペイロードは全ゼロかつ XDP クライアントは RX チェックサムを検証しないため、フレーム伸長・長さ・往復計上の検証)。
- `linux4respsrv`: `--tcp-server --tcp-respond Q:R --tcp-close-after 1 --tcp-respond-file <file>` (既定 `128:95`) に対し `socat` (`shut-none` + `timeout`) で N 本直列に `Q` バイト送り、サーバ側の能動クローズ (FIN) で終了すること、受信バイト列がファイルと `cmp` で完全一致すること (カーネル RX の TCP チェックサム検証を含む)、ソケットが全て回収されること、および `accepted == closed == responses == fin_sent == fin_rcvd == N`・`closed_implicit == 0`・`response_bytes == N*R`・`build_errors == 0` を確認する。veth 上のカーネル TCP 送信 skb のコピー先バッファ tailroom 制約 (12.8 節) により `R` をリクエスト最終セグメントのペイロード長以下とする必要があり、1 セグメントのリクエスト (`Q = 128`) に対して `R <= Q` を事前検査で保証する。

### 12.7 実装で分かったこと (veth、1000 フロー同時)

| 事象 | 原因 | 対処 |
|---|---|---|
| フローごとに 1 回ずつ `unexpected` が出て、RTO 待ちで遅くなる | SYN バーストで veth の ring が溢れ、ハンドシェイク ACK と先頭データが落ちた後に 2 番目以降のデータが SYN_RCVD で届く。seq が合わないので捨てていた | Linux と同じく「ack 番号が合えば確立」にし、seq のずれは通常の穴扱い (重複 ACK → 高速再送) にした |
| 1000 フローのうち数個が LAST_ACK に残り `closed` が足りない | クライアントの最終 ACK が ring で落ちる。クライアントは DONE なので何も再送せず、レスポンダにはタイマーが無い | Go 側のスイーパが閾値 (当初 `4 * rto`、13 節で変更) 後に `closed_implicit` として回収。`xdperf-sink` (カーネル TCP) なら FIN を再送してクライアントが再 ACK するので起きない |
| socat が Connection refused になる (テストのみ) | BPF ロードに約 2 秒かかり、attach 前にクライアントが SYN を送ってカーネルが RST した | テストはログの `TCP responder started` を待ってからクライアントを起動する。実運用でも attach 前は RST が返る点に注意 |

### 12.8 制約

- `--tcp-tunnel` と 0 以外の VID を指定したとき、veth では外側の TPID にかかわらず `infer_qinq` を有効にする。それ以外では、起動時に `--tcp-vlan-proto` に対応する受信オフロードが有効な場合に限る。`802.1q` は `rx-vlan-hw-parse`（`ethtool -k` では `rx-vlan-offload`）、`802.1ad` は `rx-vlan-stag-hw-parse` を確認する。機能の取得に失敗した場合も含め、判定理由は `infer_qinq_reason` に記録する。
- 推定が無効な場合、タグが 2 枚見える場合、S タグだけが見える場合は、外側 VID が設定と異なれば `XDP_PASS` とし、`vlan_mismatch` に数える。推定が有効な場合、別の VLAN の C タグ 1 枚と内側だけが残った QinQ を区別できない。内外が同じ VID なら両タグをフレーム内に残す。設定 VID に一致するタグは通常モードでも TPID と PCP を保持する。
- GRE v0 はオプションなし、またはキーのみ（`ikey == okey`）に対応する。32 ビットのキーは変更せず返信する。ip6gre / ip6tnl では外側 IPv6 直後の [Linux の encap limit](https://github.com/torvalds/linux/blob/master/net/ipv6/ip6_tunnel.c#L965-L976)（8 バイトの Destination Options、オプション種別 4、長さ 1 とパディング）を 1 個だけ保持する。
- GRE のチェックサム (C)、ルーティング (R)、シーケンス (S)、外側 IPv4 のオプション・フラグメント、上記以外の外側 IPv6 拡張ヘッダは `XDP_PASS`。GRE・IPIP・IPv6 カプセル化のプロトコル番号または対象 UDP ポートで識別できた場合に `tunnel_unsupported` を加算する。診断のためにたどる IPv6 拡張ヘッダは最大 4 個で、後続断片の UDP ポートは推測しない。どちらのカウンタも内側 TCP の照合前に数え、最終統計と `--summary-json` の `tcp_server` に出す。
- トンネルの解析は 1 段までで、GRE の中の VXLAN や多段の GTP-U は `XDP_PASS` とする。L2 トンネル内の ARP と IPv6 ND もカーネルへ渡す。内側の近隣解決にはカーネル側のトンネルインターフェースか、対向の静的な近隣エントリが必要になる。
- SRv6、GTP-U 拡張ヘッダ、多段 MPLS、内側 IPv6 の拡張ヘッダも `XDP_PASS`。
- 自前の再送タイマーが無いので、相手が再送してこない限り SYN-ACK / FIN+ACK は再送されない。Linux クライアントは
  SYN / FIN を再送するので実用上は問題ない。
- `--tcp-listen` でカンマ区切り・範囲指定による複数ポートを 1 プロセスで待ち受けできる (`listen_ports[2048]`)。
- 複数セグメント応答 (`R > effective_mss - 12` または `R > 2048`、1 RX = 最大 1 XDP_TX の制約による遅延 ACK / 2 セグメント目ロス時の停滞回避)、SACK は未対応。複数セグメント応答には `xdperf-sink -respond` を使う。相手の SYN MSS (`peer_mss - tcp_opt_len`) またはトンネルオーバーヘッド込みのデバイス MTU に収まらないパケットでは、応答を送らず `resp_too_large` に数えて受信データへの ACK のみを返す。
- `--tcp-close-after` による能動クローズでは `TIME_WAIT` エントリが `--tcp-sweep-after` (既定 13 秒、スイープ周期 1 秒) まで表に残るため、LRU 追い出しを起こさずに維持できる接続レートはおおむね `tcp-max-conns / sweep-after` (既定 `262144 / 13s ≈ 20,165 CPS`) が上限になる。
- `--tcp-respond Q:R` は応答を発火させた受信セグメントのフレームを `bpf_xdp_adjust_tail` でその場で伸縮するため、`R - Q` ではなく「`R` − リクエストを完了させたセグメントのペイロード長」分の tailroom が受信バッファに要る (窓開放の純 ACK やデータ無し FIN を契機とする再送ではペイロード 0B のフレームを `R` まで伸ばす)。実 NIC の native XDP の RX バッファや `BPF_PROG_RUN` live frames (`tcpflow.go`) は 2 KiB〜ページ単位の余裕があるが、generic XDP では tailroom がドライバに依存し (クローン済み・非線形・headroom 256B 未満の skb はパケット長に合わせて再確保される)、veth の native XDP でもカーネル TCP スタック (`socat`、`curl` など) が送るクローン済み skb は `skb_pp_cow_data` でパケット長に合わせた `page_pool` 断片 (`SKB_HEAD_ALIGN(len)` + headroom 256B) へコピーされるため、ページの末尾断片が割り当たった場合を除き tailroom は通常 64B 未満になる。必要な伸長量がこの tailroom を超えると `build_errors` となって応答を送出できないため、複数セグメントに分割されたリクエストでは `R <= Q` でも失敗し得る (例: veth で `2k:1k`、MSS 1448 の最終セグメントが 600B なら +424B が必要。1 セグメント送信の実測でも `128:160` [+32B] は成功、`128:256` [+128B] は初回 `build_errors` の後 RTO 再送が偶然末尾断片に入って完了、`128:521` [+393B] と generic XDP `82:521` [+439B] は停滞)。veth 上でカーネルクライアントと組み合わせる場合や generic XDP では、`R` をリクエスト最終セグメントのペイロード長以下 (1 セグメントのリクエストなら `R <= Q`) にするか、実 NIC の native XDP を使うか、`xdperf-sink -respond` を使う。
  veth または generic XDP で `R` が 64B を超える場合は、`--xdp-mode auto` で generic になった場合も含め、XDP の attach 直後に 1 回だけ警告を出す。
- 受信した TCP / IPv4 ヘッダのチェックサムは検証しない (クライアント RX も同じ)。ペイロード全体の和を XDP で取ると
  100G でのレスポンダのコストが数倍になるため。壊れたセグメントを ACK すると相手は再送しないので、バイト数は
  「届いたと主張された量」になる。NIC の RX チェックサムオフロード結果を XDP から読めるようになれば
  (`bpf_xdp_metadata_rx_*` に checksum が入れば) そこで落とす。
- 同じフローのパケットが複数の CPU で同時に到着した場合は、`busy` の atomic trylock で直列化し、後着の競合パケットは
  保留した RST を除いて `busy_drops` として落とす（12.3 節）。単独の ACK は再送されない。実 NIC では RSS が 4-tuple で同じキューに振るため通常
  `busy_drops` は 0 になる。RSS が効かない環境や veth で複数キューに散る場合に `busy_drops` が増えれば送信キュー配置を見直す。
- LRU による追い出し (テーブル満杯) は検出できないので、表示上の active には残る。`table_full` が 0 でなければ
  `--tcp-max-conns` を増やす。

## 13. コードレビュー (OCR round 1) への対応

ブロッカー 2 件と要修正 10 件を直した。修正計画は別モデル (Fable) のレビューを受け、その指摘 (下表の「計画レビュー」) も取り込んだ。

| 指摘 | 対応 |
|---|---|
| `--tcp-bytes` >= 4GiB で FIN に到達しない (32bit の seq 差で送信済みバイトを計算) | 64bit の `bytes_acked` から残りを計算する |
| 前回中断したコネクションが相手に残ると再接続できない | SYN_SENT で自分の SYN を確認しない ACK (challenge ACK) を受けたら `<SEQ=SEG.ACK><CTL=RST>` を返し、SYN を 1 回だけ即再送 (`syn_rst`)。2 回目以降は通常のバックオフで再送回数を消費する (計画レビュー: 無限ループ防止)。SYN_SENT の RST は自分の SYN を ACK するものだけ受理する (RFC 9293 3.10.7.3)。FAILED/CLOSED/SKIPPED のフロー宛ての ACK にも RST を返す。中断 (`cfg.abort`) 時は開いているフローに `RST|ACK seq=snd_max` を送る (計画レビュー: snd_nxt は巻き戻し後に相手の RCV.NXT より小さいことがある) |
| レスポンダの状態無しセグメントを黙って捨てる | RFC 9293 3.10.7.1 どおり RST を返す。SYN_RCVD で ack が合わない場合も RST |
| スイーパの snapshot → delete 競合、二重計上 | 削除直前に再 lookup し state/iss/last_ns が同じときだけ削除、削除成功時だけ数える。周期スイーパの終了を待ってから最終スイープ。再送 SYN で `last_ns` を更新 |
| スイーパ閾値 `4 * rto` が相手の FIN 再送間隔より短い (計画レビュー) | `--tcp-sweep-after` を新設、既定 `max(65 * rto, 2s)`。終了時は経過時間に関係なく回収 |
| RTO の巻き戻し後、`snd_nxt` を超える ACK を捨てる | `snd_max` を追加。ACK は `(snd_una, snd_max]` で受理し、`snd_nxt` を追い越したら追従。巻き戻し区間の送信は `rtx_segs` に数える。drain 中も巻き戻し区間は送る (計画レビュー: そうしないと FIN に到達しない)。FIN 送出時も `snd_max` を更新 |
| drain タイムアウトが FIN バックオフより短い、再送に上限が無い | drain タイムアウトを `127 * rto + 1s` に。データの RTO 再送に指数バックオフと上限 (連続 8 回で RST)。FIN_WAIT_2 では `rto << n` ごとに純 ACK で相手の FIN+ACK 再送を促し (レスポンダは LAST_ACK で自分の FIN を含まない ACK を受けたら FIN+ACK を再送)、6 回で RST。drain/abort 開始時に未接続のフローは SKIPPED として閉じた扱い。2 回目の SIGINT と drain タイムアウトで abort し、最大 500ms で終了 |
| `stray` が合算されない | 統計の合算を reflect で全 uint64 フィールドに対して行う (`sumPerCPU`)。全フィールドを検査する単体テスト付き |
| 毎秒表示の `est` が uint64 でアンダーフロー | BPF に `failed_est` (確立後の失敗) を追加し `established - done - failed_est` |
| 相手の MSS を無視 | SYN-ACK の MSS オプションを読み、フローごとに `min(自分の MSS, 相手の MSS)` を使う。オプションが無ければ自分の MSS |
| `--tcp-ack-every N` とクライアントウィンドウ < N で停滞 | クライアントはフロー最後に加えて「次のセグメントがウィンドウに入らない」ときも PSH を付ける (計画レビュー: `==` 判定は MSS が変わると成立しない) |
| ドキュメントが iperf3 / curl と相互運用できると書いている | 一方向に送って閉じるクライアント (socat, nc) に限ると修正 |
| 既定の送信元ポート 40000 がエフェメラル範囲と重なる | 既定を 10000 に変更し、`ip_local_port_range` と重なれば警告 |
| データプレーンの単体テストが無い | `pkg/coreelf/xdp_tcp_test.go` (非 live BPF_PROG_RUN、20 テスト) と `pkg/xdperf/tcp_server_test.go` を追加。example にロスありケース (`v4loss`, `linux4loss`) とレスポンダ相手の再送率上限を追加 |

実装後に Fable が再レビューし「必ず直すべきもの無し」。改善点のうち次を反映: SYN-ACK の窓をスケールしない (RFC 7323)、ESTABLISHED で再送 SYN-ACK に ACK を返す、abort の猶予を `--pps` に合わせて延ばす、レスポンダの active を確立済みフローへの RST (`reset_est`) だけで減らす。ゼロウィンドウプローブ、レスポンダの RST/SYN の seq 検査 (RFC 5961)、シグナル以外の ctx キャンセル時の drain は見送り。

その他: 重複 ACK の判定からウィンドウ更新を除外 (RFC 5681)、相手の FIN は seq の位置が合うときだけ受理、ACK が進んだら高速再送フラグも消す、VLAN 押し戻しの自己代入を削除、`--tcp-window` の上限を 65535 に。

ロス注入の注意: XDP_TX と live frames は qdisc を通らないので、XDP 側の veth に netem を付けても落ちない。カーネルが送る側 (egress netem) と受ける側 (XDP_PASS 後の tc ingress の gact random drop) に入れる。

見送り: 実行ごとに送信元ポートをずらす方式 (RST を落とす中間装置向け)、Suggestions 区分の指摘 (パース処理の共通化、TCP マップの常時ロード、OTLP 対応など)。

## 14. Copilot レビュー (PR #114) への対応

| 指摘 | 対応 |
|---|---|
| xdperf-sink の `-read-buf` が 0 だと空読みで CPU を回し、負数だと panic | 起動時に `> 0` を検査してエラー終了 |
| xdperf-sink に `-v` が無く、`make test-runnable` (CI) が失敗する | `-v` でバージョンを表示して終了 |
| 単体テストが `LastSendNs = 0` と RTO 1e15ns (約 11.6 日) を前提にしており、稼働時間が長いホストで RTO が発火する | 既定の RTO を `1 << 56` ns (約 2.3 年、`<< 6` しても 64bit に収まる) に |
| レスポンダの active が、新しい SYN による確立済みフローの置き換えを反映しない | `recycled_est` を追加して active から引く。LRU の追い出しは検出できないので制約に明記 |
| レスポンダのキーに宛先 IP が無く、ワイルドカード待ち受けで同じ送信元 (IP, ポート) から別の宛先 IP への接続が衝突する | キーに自分の IP (`local`) を追加 |
| IP / TCP の申告長をフレーム長と照合していない | レスポンダとクライアント RX の両方で、状態更新前に検査して DROP |
| 受信チェックサムを検証していない | 見送り。コストの理由を 12.8 に記載 |
| 一部が重複するセグメント (再送で区切りが変わったもの) の新しい部分を捨てる | `rcv_nxt` より先の部分だけ受理する。クライアント RX も同様 |

長さ検査を入れたことで、クライアント送信側の不具合が見つかった。veth でレスポンダ相手に送ると、フルサイズのデータセグメントの一部が
「IP ヘッダは 1488 バイトを名乗るが、フレームは 54 バイト」で出ていた。それまでのレスポンダはこれを 1448 バイトの受信として数えていた。
そのため example のバイト数一致は見かけ上のもので、実際にはヘッダしか運んでいないセグメントがあった。

原因は live frames のフレーム長の扱い。カーネル (`xdp_test_run_batch`) は、プログラムが `data_end` を変えたときしか
`xdp_frame` の長さを更新しない。リサイクルされるページの再初期化 (`reset_ctx`) も、`data` と `flags` が変わったときしか行わない。
テンプレートが最大セグメント長ちょうどだと、フルサイズのセグメントはサイズ調整をしないので `data_end` が変わらない。
その結果、前回そのページを使った側の長さが残る。veth では、対向の XDP プログラムが同じページをその場で 54 バイトの ACK に縮めて返している。
対策として、live frames に渡すフレームを最大セグメント長 + 1 バイトにし、毎回 `bpf_xdp_adjust_tail` が走るようにした。
`tcpstream` のストリーム転送とリクエスト応答のテストでは、レスポンダの最終統計で `bad_length`、`unexpected`、`ts_missing`、`mtu_drops` がすべて 0 であることも確認する。

2 回目のレビュー:

| 指摘 | 対応 |
|---|---|
| example の停止処理が、再利用された PID の無関係なプロセスに root で signal を送り得る | signal を送る前に毎回 `/proc/<pid>/comm` を照合する (`pid_is`) |
| xdperf-sink の active 計算で、Accepted → Closed の順に読むとアンダーフローし得る | Closed を先に読む |
| MSS 7 では最大セグメント長 + 1 が SYN の長さと一致し、SYN でフレーム長が更新されない | live frame の長さを max(データ, SYN) + 1 にする |
| `--pps` が小さいと abort の猶予が worker の実行間隔より短く、RST を送れない | 1 worker が全フローを持つ最悪ケースで、必要な実行回数 + 1 回分の間隔の 2 倍を猶予にする |
| スイーパのテストが、起動直後 (1 分未満) のホストで unsigned 減算のアンダーフローを起こす | 起動後 2 分未満ならスキップ |
| 先頭の IPv4 断片 (MF=1, offset 0) を完全なセグメントとして扱う | 断片はすべて XDP_PASS (レスポンダとクライアント RX) |
| 順序外のペイロード無しセグメント (Linux の keepalive、データを追い越した FIN) に ACK を返さず、keepalive で切断される | 現在の `rcv_nxt` で ACK を返す。順序どおりの純 ACK には引き続き返さない |

3 回目のレビュー:

| 指摘 | 対応 |
|---|---|
| MSS 1〜5 では gopacket が 60 バイトまでパディングし、テンプレートの長さ検査で失敗する | `--tcp-mss` の下限を 64 にする (0 は既定値)。データフレームが常に 60 バイト以上かつ SYN オプションより長くなる |
| `--pps` が worker 数より小さいと各 worker に 1 pps が割り当てられ、合計が上限を超える | worker 当たりのレートを小数で持ち、1 pps 未満なら実行間隔を 1 秒より延ばす |
| レスポンダが最終スイープと統計取得の時点でまだ attach されたまま | 先に detach してから最終スイープと集計を行う (defer は早期 return 用に残す) |

4 回目のレビュー:

| 指摘 | 対応 |
|---|---|
| `--duration` と `--pps` から計算するリプレイ用の Count が TCP モードにも適用され、`--pps` < `--parallelism` で起動を拒否される | TCP モード (`--tcp` / `--tcp-server`) では Count の計算と検査をしない |
| example でログの切り詰めが子プロセス側で行われ、準備完了チェックが前のケースのログを読み得る | 起動前に親シェルでレスポンダとシンクのログを空にする |

## 15. codex レビューへの対応、CI での verifier 拒否

PR の CI (`test` と `examples`) は最初のコミットから落ちていた。GitHub の ubuntu-24.04 ランナーのカーネルが、
`xdp_tx_tcp` を「invalid read from stack R1 var_off (0x0; 0x1f)+16 size 1」で拒否していた。
`hdr + l3_off` (可変オフセットのスタックポインタ) 経由で IP ヘッダを編集していたのが原因。
同じオブジェクトに入っている UDP 側のプログラムも巻き添えで読み込めず、全シナリオが失敗していた。
手元のカーネル 7.0 と、vimto の 6.1〜7.2 では受理されていた。

IP ヘッダを専用のバッファに定数オフセット (l3_off は 14 か 18) でコピーして編集するようにした。
`bpftool -d prog loadall` の verifier ログで可変オフセットのフレームポインタ (`fp(off=...,var_off...)`) を数えると、
修正前 282 命令、修正後 0。CI の examples に socat を入れ、カーネル TCP クライアントのケース (linux4, linux6, linux4loss) も
SKIP せずに走らせる。BPF load test の vimto 実行に TCP データプレーンのテスト (`-run TestTcp`) を加えた。

codex (差分を標準入力で渡す形。この環境ではサンドボックスが起動しないため) のレビュー:

| 指摘 | 対応 |
|---|---|
| 相手のウィンドウが MSS 未満だと最初のセグメントを送れず、何も飛んでいないので RTO も働かず停止する。ゼロウィンドウでウィンドウ更新を落とすと永久に停止する | 何も飛んでいないときはウィンドウに収まる長さに縮めて送る。ウィンドウが閉じて何も飛んでいなければ、RTO ごとに古い seq (`snd_una - 1`) の純 ACK を送って相手に現在のウィンドウを返させる (persist。諦めない)。`window_probes` で数える |
| レスポンダで、確立済みフローに遅れて届いた重複 SYN がフローを作り直し、転送を壊す | ESTABLISHED への SYN には challenge ACK (RFC 5961 4.2)。LAST_ACK と別 ISN の SYN_RCVD は従来どおり作り直す |
| 確立後の RST を seq に関係なく受理する (クライアント、レスポンダとも) | `seq == rcv_nxt` だけ受理し、それ以外は challenge ACK (RFC 5961 3.2)。SYN_RCVD のレスポンダは捨てる。`challenge_acks` で数える |
| 古い ACK や `snd_max` を超える ACK が送信ウィンドウを上書きする | `snd_una <= ack <= snd_max` の ACK でだけウィンドウを更新する |
| 同じフローを複数 CPU が同時に処理するとレスポンダの状態更新が競合する | 当初は制約として明記 (12.8) していたが、後に各エントリの `busy` atomic trylock と `busy_drops` 計測で直列化済み (12.3) |
| 全フローが失敗しても終了コードが 0 | `failed > 0` ならエラーを返す (中断・再送断念・FIN_WAIT_2 タイムアウトの内訳つき) |
| 統計表示の goroutine の終了を待っていない | 終了を待ってから最終統計を出す (クライアント、レスポンダとも) |
| 最低対応カーネルで TCP データプレーンのテストを回していない | vimto の全カーネルで `-run TestTcp` を実行 |

## 16. パケットと TCP の混合送信

プラグインの PacketVariantSet に TCP フローの種類を追加する。
JSON、送信機会の重み、受信の振り分けは [混合バリアントの設計](design_mixed_variants.md) を参照。

TCP グループ別の base_packet、カプセル化、Timestamps、ペイロードパターン、フロー別 variable_params は実装済みである。
詳細は [TCP フローひな型の設計](design_tcp_flow_template.md)を参照。

## 17. 単独 `--tcp` の廃止と混合経路への統合

TCP 送信をプラグイン設定と混合エンジンへ統合し、単独クライアントと混合クライアントの実装重複を解消した。
`tcpflow.go` は宛先とフロー設定を返し、ホストが経路からテンプレートを生成する。
`xdp_tx_tcp`、`xdp_rx_tcp` と専用の `tcp_tx_build` は削除した。
`tcp_tx_run`、`tcp_rx_update`、`tcp_parse_syn_opts` は `xdp_tcp.h` に残し、responder の `tcp_srv_reply_inner` / `tcp_srv_reply_outer` は `xdp_tcp_server.h` に配置する。
count の共有予算と lease、完了フローの照合、duration とシグナルの drain は混合経路で維持する。
`--tcp-flow-report` は引き続きフロー別の CSV を出力する。

TCP 設定は `window_segs`、`mss`、`rto_ms`、`ip_id`、集合単位の `tcp_port_base` に移した。
既定値は順に 32、MTU に合わせて自動、200 ms、`flow`、10000 である。
`tcpflow.go` での設定名と使用例は [プラグイン README](../../plugins/tcpflow.go/README.md) を参照。
`--tcp-mss`、`--tcp-rto`、`--tcp-vlan-id`、`--tcp-vlan-pcp`、`--tcp-vlan-proto`、`--tcp-tunnel`、`--tcp-respond`、`--tcp-close-after`、`--tcp-respond-file` は `--tcp-server` 専用で、クライアントでの明示指定は環境変数も含めて拒否する。
送信側の VLAN は経路の 802.1Q VLAN 子から自動で決まる。
802.1ad などは自動生成では拒否し、詳細の固定は `base_packet` に指定する。
