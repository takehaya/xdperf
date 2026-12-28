# TCP ストリーム送信 (`tcpflow.go`)

`tcpflow.go` プラグインは、XDP で TCP 接続を開いてデータを送信します。
既定では一方向に送信しますが、`response_bytes` を指定すると、リクエストを送信して相手の応答を待つ往復動作になります。
SYN、データ、再送、FIN は `xdp_tx_mixed` から TCP テンプレート経路へ渡し、応答は同じデバイスの `xdp_rx_mixed` が処理します。
送信側ではカーネルの TCP ソケットを使いません。
単独 `--tcp` とクライアント用の `--tcp-*` フラグは廃止しました。
設計は [design_xdp_tcp.md](design_xdp_tcp.md)、プラグイン設定は [tcpflow.go](../../plugins/tcpflow.go/README.md) を参照してください。

## 使い方

```bash
# 受信側
xdperf-sink -listen 10.0.0.2:5201

# 64 接続 × 1 GB を 4 CPU で送信
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 4 --tcp-flow-report flows.csv \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":64,"bytes":"1000000000"}'

# IPv6、時間指定で無制限フローを閉じる (PPS は不要)
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin --duration 30s \
  --cfg '{"dst_ip":"fd00::2","tcp_port":5201,"flows":16,"bytes":"0"}'
```

送信元 IP と宛先 MAC は経路と近隣表から決まります。
経路が `--device` の 802.1Q VLAN 子を通る場合は VLAN ID を自動で付け、PCP は 0 にします。
802.1ad などの VLAN プロトコルでは宛先だけの自動生成を拒否するため、`base_packet` にヘッダを指定してください。
アドレス、MAC、VLAN の詳細を固定する場合は `base_packet` を返すプラグインを使います (`mixed.go` の `tcp_base` など)。
`bytes` は十進文字列で指定し、k/m/g 接尾辞は使えません。

### 設定と実行上限

| tcpflow.go の設定 | 既定 | 意味 |
|---|---|---|
| `window_segs` | 32 | フローごとの飛行中セグメント数の上限 (1..65535) |
| `mss` | 自動 | MTU とヘッダ長に収まる MSS。明示値は 64..65535 |
| `rto_ms` | 200 | 再送タイムアウト (ms) |
| `ip_id` | `flow` | IPv4 ID を接続別に増やす。`shared` は TX CPU 別 |
| `port_base` | 10000 | 集合全体の送信元ポート先頭。割り当てるポート数との和は 65536 以下 |

数値の 0 は既定値を使い、`ip_id` の空文字列は `flow` を使います。
全フローが有限なら `--count` と `--duration` は省略できます。
`bytes: "0"` を含む場合は、`--count`、`--duration`、または `--infinite` が必要です (`response_bytes` を指定したダウンロードを除きます)。
`--count` は SYN、再送、FIN を含む TX worker の総フレーム数の上限です。
全 TCP フローが先に完了すれば count 未満で終了します。
上限に達すると 2×RTO だけ待ち、未完了のフローが残っていれば警告を出します。
待機中にシグナルを受けると FIN で接続を閉じる drain に移り、drain 中にもう一度受けると開いている接続に RST を送ります。
未完了の警告だけなら終了コードは 0 です。
フローの失敗、応答の途中や最終往復前の切断、または `--tcp-flow-report` の逐次出力時に記録の欠落 (`tcp.ringbuf_drops`) があると、終了コードは非 0 になります。
`--duration` とシグナルでは drain で接続を閉じ、この終了処理のフレームは count の対象外です。
`--infinite` は `--pps` を無視して最高速で送信し (ただし `cps` 指定時は `--pps` 併用不可)、SIGINT/SIGTERM を受けるか全 TCP フローが完了するまで動作して接続を drain します (TCP のみの集合では `--count` を指定できません)。
`--pps` は待機を含む TX イテレーション数の上限で、TCP だけの duration 実行には不要です。
`--rx-device` と `--swap-resp` は TCP フローと併用できません。
`--tcp-mss`、`--tcp-rto`、`--tcp-vlan-id`、`--tcp-vlan-pcp`、`--tcp-vlan-proto`、`--tcp-tunnel`、`--tcp-respond`、`--tcp-close-after`、`--tcp-respond-file` は responder 専用で、`--tcp-server` がなければ明示指定を拒否します (環境変数も同様)。

### 出力

1 秒ごとに次の行を出します。

```
tcp: est 64 done 0 fail 0 | 9.413 Gbps acked, 812,501 segs/s, 406,114 acks/s, rtx 0/s, stalls 0/s
```

- `est` / `done` / `fail`: 確立中 / 正常終了 (相手の FIN まで ACK した) / 失敗 (RST 受信、SYN/FIN 再送上限) のフロー数
- `Gbps acked`: 直近 1 秒に相手が ACK したバイト数から求めた goodput (TCP ペイロードのみ)
- `rtx`: 再送セグメント数、`stalls`: 走査したフロー候補の次のデータがウィンドウ上限に収まらなかった回数

終了時に `tcp final statistics` として累積値 (syn_sent, established, done, failed, data_segments,
bytes_acked, retransmits (timeout / dupack 別), acks_rcvd, acks_sent, window_stalls など) をログに出します。

`window_stalls` は走査した候補ごとの観測数で、送信機会を失った回数ではありません。1 回の送信機会では最大 8 候補を走査し、途中の候補がウィンドウ上限でも後続の候補から送信できます。
全フローの完了で終わる実行では、実際に送れなかった機会の割合を `mixed final statistics` の `1 - tcp_tx / tcp_opportunities` で見られます。duration やシグナルで終わる実行では drain 中の送信も `tcp_tx` に入る (機会は `drain_opportunities` に別に数える) ため、この式は使えません。

### フローごとの記録 (`--tcp-flow-report`)

`--tcp-flow-report flows.csv` を付けると、失敗した接続も含めて 1 フロー 1 行の CSV に記録します。
ポートを再利用する場合は送信の準備が整ってからファイルを開き、再利用するエントリの記録を実行中に書き出し、残りを終了時に回収します。
ポートを再利用しない場合は終了時に書き出します。

```
flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked
0,20000,done,102,100,0,104,2,144800
```

- `tx_pkts`: 送信プログラムが送ったフレーム数。SYN、データ、FIN、再送、プローブ、RST を含みます
- `tx_data`: 新しいデータセグメント数 (初回送信)、`tx_rtx`: 再送したデータセグメント数
- `rx_pkts`: 相手から受け取ったフレーム数、`rx_replies`: 受信プログラムが返した ACK / RST の数
- `bytes_acked`: 相手が ACK したペイロードのバイト数

フローが送り出したフレームは `tx_pkts + rx_replies` です。フレームを組み立ててから数えるので、組み立てに失敗したフレームは含みません (`build_errors` に計上されます)。数えるのは XDP_TX に渡した時点なので、その後のドライバや経路での損失は含みません。

Datapath Plugin のような、経路上で観測するプログラムの計数を確かめる基準に使えます。kind 上で 16,384 フローに 0.5% の損失を入れて 8,387 回の再送が起きた実行でも、Pod の出口 (cil_from_container) のフローごとのカウンタと、この記録の `tx_pkts + rx_replies` は合計・分布とも一致しました。

## 動作の要点

- 送信は既存の live frames ループをペーサーに使い、1 イテレーションで担当グループの最大 8 フローを調べて送信可能な 1 つを選び
  SYN / データ / FIN / 再送のどれかを組み立てて XDP_TX します。送るものが無ければ XDP_DROP (フレームは出ない)。
- 受信プログラムは実験フロー (宛先 IP、送信元ポート範囲、相手のポートが一致) のパケットだけを処理し、
  必要なら ACK を XDP_TX で返します。それ以外は XDP_PASS なので同じ NIC 上の他の通信に影響しません。
  実験フローのパケットは絶対にカーネルへ PASS しません (ソケットが無いので RST を打たれるため)。
- 固定ウィンドウ、重複 ACK 3 回で先頭セグメントのみ再送、RTO で go-back-N。SACK / 輻輳制御はありません。Timestamps は対応プラグインから指定できます。
- ペイロードは全ゼロです。チェックサムは擬似ヘッダと TCP ヘッダだけで決まり、セグメントの組み立ては O(1) です。
- 最後のフローが閉じたあと `2 * rto` の間は受信プログラムを残し、相手が再送した FIN に ACK を返します。
- 相手が SYN-ACK で示した MSS が自分の MSS より小さければ、そのフローはそちらを使います (トンネル経路向け)。
- 終了処理: `--duration` か 1 回目の SIGINT で drain (新規データを止めて FIN)。drain が `127 * rto + 1s` で終わらないか、2 回目の SIGINT が来たら、開いているフローに RST を送って終了します。前回の実行が残したコネクションが相手にあっても、次の実行の SYN に返る古い ACK に RST を返して作り直します。

## XDP レスポンダ (`xdperf run --tcp-server`)

受信側もカーネル TCP を使わずに XDP だけで応答するモードです。UDP の `--recv --swap-resp` (エコー) の TCP 版で、
SYN には SYN-ACK、データには ACK (受信データは破棄)、FIN には FIN+ACK を返します。
相手は一方向に送信する `tcpflow.go` クライアントでも、
socat や nc のように「一方向に送って閉じる」普通の Linux TCP クライアントでも構いません。
`--tcp-respond Q:R` を指定すると、リクエスト `Q` バイトごとに単一セグメントの固定レスポンス `R` バイト (`1 <= R <= min(effective_mss - 12, 2048)`) を返せるため、
単一セグメント応答の `tcpflow.go` (`response_bytes` / `rounds`) や、`--tcp-close-after 1 --tcp-respond-file <path>` と組み合わせた `curl --http1.0` の対向にも使えます。
ただし veth でカーネル TCP クライアント (`curl`、`socat` など) を対向にする場合や generic XDP では、受信バッファの tailroom 制約により、`R` をリクエスト最終セグメントのペイロード長以下 (1 セグメントのリクエストなら `R <= Q`) にしてください (下の [制約と注意](#制約と注意) を参照)。
`R > effective_mss - 12` (または `R > 2048`) の複数セグメント応答や、制御コネクションを持つ iperf3 の対向には `xdperf-sink -respond` を使います。

```bash
# トンネルを使わない受信側: 10.0.0.2:5201 で待つ (10.0.0.2 は eth0 に付いていること。ARP/NDP はカーネルが答える)
sudo xdperf run --tcp-server --device eth0 --tcp-listen 10.0.0.2:5201

# IPv6 の全アドレスで待つ / VLAN タグ付き / 2 セグメントごとに ACK
sudo xdperf run --tcp-server --device eth0 --tcp-listen '[::]:5201'
sudo xdperf run --tcp-server --device eth0 --tcp-listen 10.0.100.2:5201 --tcp-vlan-id 100
sudo xdperf run --tcp-server --device eth0 --tcp-listen :5201 --tcp-ack-every 2
```

| フラグ | 既定 | 意味 |
|---|---|---|
| `--tcp-server` | | XDP レスポンダを有効にする (`--recv` を含意)。`--swap-resp`、`--rx-device` とは併用不可 |
| `--tcp-listen [ip]:<port\|lo-hi>[,<port\|lo-hi>...]` | `:5201` | 待ち受け。トンネル内の TCP では内側の宛先 IP とポートを指定します。カンマ区切りと `lo-hi` 範囲で複数ポート指定可（例: `:80,443,5201-5216`）。IP 無しは IPv4 の全アドレス、`[::]:...` は IPv6 の全アドレス |
| `--tcp-max-conns` | 262144 | フローテーブル (LRU) の大きさ |
| `--tcp-ack-every` | 1 | N 個の順序どおりのデータセグメントごとに ACK を返す。PSH / FIN 付き、重複、順序外のセグメントには常に即 ACK |
| `--tcp-mss` | 1448 / 1428 (VLAN 時 -4)、MTU 上限 | SYN-ACK で広告する MSS |
| `--tcp-sweep-after` | `max(65 * --tcp-rto, 2s)` | 完了しない `LAST_ACK` / `FIN_WAIT` / `SYN_RCVD` や待機中の `TIME_WAIT` のエントリを、最後のパケットからこの時間で片付ける (下記)。相手の FIN / SYN 再送間隔 (最大 `rto << 6`) より長くないと、生きているフローを消して RST を返してしまう |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | 0 | 外側の VLAN ID と復元時の PCP |
| `--tcp-vlan-proto` | `802.1q` | 復元する外側タグの TPID。値は `802.1q` または `802.1ad`（大文字・小文字を区別しません）。環境変数は `XDPERF_TCP_VLAN_PROTO` |
| `--tcp-tunnel` | off | 対称カプセル化 (QinQ, VXLAN, GENEVE, GTP-U, GRE v0（対称キーは任意）, IPIP/SIT, 単一ラベル MPLS) 内側の TCP に XDP でそのまま折り返し応答する。未対応の形式 (SRv6, C/R/S ビット付き GRE, GTP-U 拡張ヘッダ, 多段 MPLS) は `XDP_PASS` |
| `--tcp-respond Q:R` | off | 単一セグメントの固定レスポンスモード。リクエスト `Q` バイトごとに `R` バイトを返す (`1 <= R <= min(effective_mss - 12, 2048)`、RFC 7323 Timestamps 用の 12B を確保、`k`/`m`/`g`・`K`/`M`/`G` 接尾辞対応)。リクエストは 1 つずつ逐次処理し、複数セグメント応答には `xdperf-sink -respond` を使う |
| `--tcp-close-after N` | 0 | N 回目の送出レスポンス (`0..4294967295`) に `FIN` を相乗りさせてサーバ側から閉じる (`0` は相手から閉じるまで維持、`--tcp-respond` 必須) |
| `--tcp-respond-file PATH` | off | レスポンス本体として送るちょうど `R` バイトの通常ファイル（`os.Stat` で通常ファイルかつサイズ一致を確認してから読み込む。省略時は全ゼロ、`--tcp-respond` 必須） |
| `--duration` | | 指定時間で終了。無指定なら SIGINT / SIGTERM まで |

1 秒ごとの表示と、終了時の `tcp server final statistics` (`accepted` / `closed` / `bytes` は `xdperf-sink` の JSON と同じ意味):

```
tcp-server: active 64 accepted 64 closed 0 | 9.401 Gbps rcvd, 811,922 segs/s, 811,922 acks/s, ooo 0/s, rst 0/s
```

動作の要点:

- 待ち受けポート宛て以外は XDP_PASS なので、同じ NIC の他の通信や ARP / NDP には影響しません。対応する形式で宛先 IP とポートが待ち受け条件に一致した TCP は XDP 内で処理します。未対応のカプセル化では、内側の宛先が待ち受けポートでもカーネルへ渡します。起動時に `/proc` の TCP 状態と照合し、対象アドレス（全アドレス待ち受け時は `--device` および bridge / bond / team マスターや VLAN・macvlan・ipvlan 等の積層リンクのアドレス）上の通信中コネクション（`ESTABLISHED` / `SYN_SENT` / `SYN_RECV` / `CLOSE_WAIT`、およびプロセスが所有中の終了処理中ソケット）が `--tcp-listen` に含まれる場合は既存通信（SSH 等）の切断を防ぐため起動を拒否します（リスト構文で該当ポートやエフェメラルポート範囲を除外して回避します）。また、所有プロセスのない終了処理中ソケット（`FIN_WAIT*` / `CLOSING` / `LAST_ACK`）、ホストの `LISTEN` ソケット、エフェメラルポート範囲 (`ip_local_port_range`) と重なる場合は起動時に警告を出します。なお、積層リンクの走査では Open vSwitch ブリッジ配下のアドレス（`ovs-system` に接続されたデバイス）は見えず、`--tcp-tunnel` 指定時も VXLAN・GENEVE および下位デバイス未指定の GRE/IPIP トンネルの内側アドレスは検査しません。
- タイマーを持たないので、SYN-ACK や FIN+ACK の再送は「相手が SYN / FIN を再送してきたら応答する」形です。Linux クライアントは再送してくるので実用上の問題はありません。
- 相手の最終 ACK や FIN が来ずに `LAST_ACK` または `FIN_WAIT` に残ったフローは、Go 側のスイーパが `--tcp-sweep-after` 後に「閉じた」と数えて削除します (`closed_implicit`)。完了しない `SYN_RCVD` は `syn_timeouts` として削除し、`TIME_WAIT` は遷移時点で `closed` に計上済みのため加算せず削除します。終了時には経過時間に関係なく残りを回収します。
- `--tcp-respond Q:R` では、`ESTABLISHED` で順序どおりのリクエストバイトを蓄積し、次の `Q` バイト境界に達するたびに `R` バイト (`--tcp-respond-file` の内容、省略時は全ゼロ) の単一セグメント応答 (`PSH|ACK`) を 1 回返します。リクエストは 1 つずつ扱います: 応答が未確認 (`resp_in_flight > 0`) の間は次のリクエストのバイトを受理せず、また応答が相手 MSS と MTU に収まる場合に 1 セグメントが `Q` 境界を超えて (`req_bytes + n > Q`、Linux の `tcp_retrans_collapse` による合体再送や複数リクエストの合体送信を含む) 届いたときも次の `Q` 境界までの `Q - req_bytes` バイトのみを受理して `ack = 境界` の応答を返し、残りのバイト (および末尾の `FIN`) は未受理のまま残して相手の再送で 1 リクエストずつ受理します。`Q` は 1 リクエストのサイズに合わせて指定します (`Q` が 1 リクエストセグメントより小さい場合、セグメント内の `Q` 境界を超えた残りのバイトは相手の再送を待って受理されます)。受信セグメントの `ack` を先に処理し、未確認応答が確認されれば次の `Q` 境界までデータを受理しますが、応答が依然として未確認のまま新規データを運ぶセグメント (`FIN` 同乗を含む) が届いた場合は `rcv_nxt`・`bytes_rcvd`・`req_bytes` を進めず、`ack = rcv_nxt` を載せた未確認応答 (`FIN` 相乗り済みなら `+FIN`) を再送して `resp_retransmits` に数えます。パイプラインされた追加リクエストは前の応答が確認される前に届くと受理されず相手の再送で処理されるため、単一セグメントの追加リクエスト 1 件につき相手の再送タイムアウト (RTO) 約 1 回分の時間がかかります (3 回以上の重複 ACK で高速再送に入る複数セグメント連続送信では、SACK 非交渉のため NewReno の損失回復ごとに 1 リクエスト `Q` ずつ進みます)。各応答を待ってから次を送るクライアント (`response_bytes` を指定した `tcpflow.go`、`xdperf-sink` 型の往復通信、`curl --http1.0`) には影響しません。レスポンダにはタイマーが無いため、自分の応答や `FIN` が未確認の間は相手の全送信分を確認する裸の ACK を返しません: 応答未確認中に重複データと同乗した順序どおりの `FIN` (合体再送されたリクエスト末尾 + `FIN`) を受けた場合は `FIN` を受理して未確認応答 + 自分の `FIN` (`seq = snd_una`、`ack = rcv_nxt`) を返し、データ無しの順序どおりの `FIN` では `ESTABLISHED` は応答直後の seq に自分の `FIN+ACK` を出して `LAST_ACK` に移り、`FIN_WAIT` は相手 `FIN` を含めた `ack` を載せた `FIN+ACK` を再送します。PAWS 棄却、challenge 応答 (確立後の重複 SYN・`seq != rcv_nxt` の RST)、`ack > snd_nxt` の異常経路でも、応答または自分の `FIN` が未確認の間は同じ `ack = rcv_nxt` を載せた未確認応答 (`+FIN`) または自分の `FIN+ACK` を返し、未確認のものが無いときだけ裸の ACK を返します。順序外データ (`seq > rcv_nxt`) にはペイロード無しの純粋な重複 ACK を返して高速再送を促します (`FIN_WAIT` で応答データのみ確認され自分の `FIN` が未確認の `ack == snd_nxt - 1` セグメントでは `FIN+ACK` 再送が優先されます)。`ack < snd_una` の古い純 ACK (データなし、`FIN` なし) は無視し、`ESTABLISHED` で `seq >= rcv_nxt` に届く純 ACK も通常は再送せず捨てて相手の完了セグメント再送や keepalive (`seq < rcv_nxt`) で回復しますが、応答送出時のスケール後受信ウィンドウが `R` 未満だった場合や `R` 未満の窓で再送を抑止した場合はフローに印を残し、未確認応答が残っている間にスケール後ウィンドウを `R` 以上へ開く最初の純 ACK で 1 回だけ応答を再送して印を消します (相手がゼロウィンドウ等で応答の `ack` だけを受理しペイロードを捨てた後のウィンドウ更新で回復するため。`R` 未満の窓を広告する間は再送せずフローを維持し、自分の `FIN` 送出後の `FIN_WAIT` / `LAST_ACK` では窓が `R` 以上であれば純重複 ACK でも再送します)。SYN の相手 MSS を解析し (未提示時、および長さ 4 以外の MSS オプション無視時は RFC 9293 に従い IPv4=536 / IPv6=1220)、`R` と送信 TCP オプションの和が相手 MSS を超える場合や、トンネルオーバーヘッド込みのフレーム長がデバイス MTU を超える場合は、`Q` 境界で切り詰めずにセグメント全体を受理したうえで応答を送らず `resp_too_large` に数えます (`--tcp-tunnel` 併用時は、各トンネル種別の最悪ケースのオーバーヘッド + Timestamps + `R` が MTU を超える種別名と、その種別で収まる最大の `R` を起動時に警告します)。統計カウンタ増分は返信フレームの構築成功後にのみ反映されるため、組み立てに失敗した場合は既存フローの状態と `accepted` を含む他の全統計カウンタを一切変更せず (カウンタが減少することもなく) `build_errors` のみを数えて破棄し、相手の再送で同じセグメントがそのまま再試行されます。
- `--tcp-close-after N` は実際に送出した応答数を数え、N 回目の送出応答に `FIN` を相乗りさせて `FIN_WAIT` に入ります。`FIN_WAIT` 中に届いた順序どおりのデータも受理しますが新たな応答は出さず (自分の `FIN` が未確認の間は `FIN+ACK`、確認済みなら `ACK` を返し、同時クローズの相手 `FIN` にも `FIN+ACK` を返します)、相手の `FIN` と自分の `FIN` への `ACK` が揃った時点で `TIME_WAIT` (`closed++`) に移り、相手の再送 `FIN` には `ACK` を返します。`TIME_WAIT` エントリは `--tcp-sweep-after` (既定 `max(65 * 200ms, 2s) = 13s`、スイープ周期 1 秒) まで表に残るため、`--tcp-close-after` 使用時に LRU 追い出しを起こさずに維持できる接続レートはおおむね `tcp-max-conns / sweep-after` が上限になります (既定値では `262144 / 13s ≈ 20,165 CPS`、スイープ周期込みで `262144 / (13s + 1s) ≈ 18,725 CPS`。より高い CPS では `tcp-max-conns >= CPS * (sweep-after + 1s)` となるよう `--tcp-max-conns` を増やすか `--tcp-sweep-after` を短くします)。
  終了時の `tcp server final statistics` には `responses`、`response_bytes`、`resp_retransmits`、`resp_too_large`、`resp_wnd_suppressed` が含まれます。
  `resp_wnd_suppressed` は、スケール適用後の受信窓が未確認応答の長さに満たず、再送を見送った回数です。
  小さい窓に初回の応答を送っても、この値は増えません。
  `--tcp-respond` を指定すると、1 秒ごとの表示行と `--summary-json` の `tcp_server` にも、この 5 項目の累積値を 0 でも出力します。
  指定しない場合は、表示行と JSON からこの 5 項目を省略します。
- フローが見つからない場合、RST は破棄し、ACK のない SYN には通常の接続処理を行います。それ以外のセグメントには RST を返します。Linux クライアントは固まらずにすぐエラーになります。
- `--tcp-ack-every N` は PSH の無いセグメントを N 個ためてから ACK します。`tcpflow.go` クライアントはフロー最後とウィンドウが埋まるセグメントに PSH を付けるので停滞しませんが、PSH を付けない送信者が N 個未満で送信を止めると、相手の RTO まで ACK が出ません。N は 2〜4 程度に留めてください。
- SYN に RFC 7323 Timestamps が付いていれば SYN-ACK と以降の非 RST 応答でエコーし、PAWS 検査を行います（古い TSval は `paws_drops` に数え、未確認の応答や自分の `FIN` があればそれを、無ければ現在の ACK を返します）。SACK は返しません。広告ウィンドウは 65535、相手が Window Scale を提示していれば WS=7 を返します (受けたデータは捨てるので実質無制限)。
- フロー状態は LRU_HASH に置き、各エントリの `busy` に対する non-blocking な atomic trylock で同一フローへの並列更新を防ぎます。
  別の CPU が同じフローを処理している間に RST が届くと、シーケンス番号を 1 件だけ保留します。
  ロックを解放する CPU は、処理の確定または巻き戻し後の受信位置と番号が一致した場合だけ接続を削除します。
  保留できなかった RST やその他の競合パケットは待たずに落とし、`busy_drops` に数えます。
  データや FIN は再送されますが、単独の ACK や RST は再送されません。

`xdperf-sink` (カーネル TCP) と差し替えて同じ表に並べれば、「経路 (例: Cilium の NodePort) の限界」と「バックエンドの TCP スタックの限界」を切り分けられます。

`--tcp-tunnel` でトンネル内の TCP に応答するときは、`--tcp-listen` に**内側の宛先 IP とポート**を指定します。
例えば VXLAN の外側が `10.0.0.2`、内側が `192.168.0.2:5201` なら、`--tcp-listen 192.168.0.2:5201` とします。
外側の宛先 IP は待ち受け条件に含めませんが、外側の送信元 IP とともにフローの識別に使います。
内側の IP が外側のデバイスにない場合は警告が出ますが、内側のアドレス解決は別途確認してください。
L2 トンネル内の ARP や IPv6 ND はカーネルに渡すため、カーネル側に応答できるトンネルインターフェースを用意するか、相手に静的な近隣エントリを設定します。

`--tcp-tunnel` では明示した MSS が大きい場合も、SYN ごとにヘッダ長と MTU に合わせて広告値を制限します。
ヘッダを引いた残りが 64 バイト未満なら SYN を破棄し、`mtu_drops` に数えます。
Timestamps の交渉後に ACK で TSopt が欠けている場合は `ts_missing`、TSopt の長さが 10 以外の場合や重複している場合は `bad_length` に数えます。
これらは最終統計と `--summary-json` の `tcp_server` で確認できます。
`busy_drops` と `paws_drops` は、どちらかが増えたときに 1 秒ごとの表示にも増分が出ます。

### VLAN 越しの応答 (`--tcp-vlan-id` / `--tcp-vlan-pcp` / `--tcp-vlan-proto`)

レスポンダの相手が VLAN の先にいる場合は、`--tcp-vlan-id 100` のように相手の VID を指定します。
XDP は `eth0` などの親デバイスに付くため、レスポンダ自身が VLAN タグを扱います。
veth では、相手が VLAN サブインターフェースから送ると、802.1Q タグはフレーム内ではなく skb のメタデータ (hwaccel) に入り、XDP からはタグなしに見えます。
実 NIC の rx-vlan-offload でも同じことが起きます。
応答は受信フレームをその場で書き換えて XDP_TX で返すため、タグを補わないとタグなしの応答が出て相手に届きません。
veth やコンテナで VLAN を使う場合、この指定は事実上必須です。

タグが残っていれば TPID と PCP を含めてそのまま返します。タグが剥がれていれば、指定した VID と `--tcp-vlan-pcp`（既定 0）でタグを復元します。
復元する TPID は既定で 802.1Q（0x8100）です。単一の 802.1ad タグでも、S タグを復元するには `--tcp-vlan-proto 802.1ad`（0x88a8）を指定します。
自動設定する広告 MSS からはタグの 4 バイトを引きます。
VID が 0 のときはタグを補いません。タグ付きフレームに応答するには `--tcp-tunnel` が必要です。

たとえば、外側が S タグ 100、内側が C タグ 200 の QinQ では、次のように指定します。

```bash
xdperf run --device eth0 --tcp-server --tcp-tunnel --tcp-vlan-id 100 --tcp-vlan-proto 802.1ad --tcp-listen 10.0.200.2:5201
```

`10.0.200.2` を `eth0.100.200` に設定していると、起動時に内側の ARP/NDP を確認するよう警告が出ることがあります。
待ち受けアドレスの確認対象が `eth0` とその直下の VLAN に限られ、2 段目のアドレスを検出できないためです。

この例で XDP に C タグ 200 だけが届いたとき、外側に S タグ 100 を補うのは、veth か、起動時に `rx-vlan-stag-hw-parse` が有効なデバイスだけです。
外側が `802.1q` なら、veth 以外では `rx-vlan-hw-parse`（`ethtool -k` では `rx-vlan-offload`）が必要です。
起動ログの `vlan_proto` は復元するタグのプロトコル、`infer_qinq` と `infer_qinq_reason` はこの推定の有無と理由を示します。機能を取得できなければ推定を無効にします。
推定が無効な場合、タグが 2 枚とも見える場合、S タグだけが見える場合は、外側の VID が設定と異なるフレームをカーネルへ渡し、`vlan_mismatch` に数えます。

推定が有効な場合、別の VLAN の C タグ 1 枚と外側タグが剥がれた QinQ を区別できません。外側と内側の VID が同じときも判別できないので、両タグをフレーム内に残してください。

`--tcp-tunnel` では、VXLAN（UDP 4789）、GENEVE（UDP 6081、オプション最大 64 バイト）、GTP-U（UDP 2152）、GRE v0、IPIP、SIT、単一ラベル MPLS の内側の TCP 宛先を照合します。
トンネルは 1 段だけ解析し、GRE 内の VXLAN などはカーネルへ渡します。
GRE キーはそのまま返すため、両方向で同じ値を使います。キーが違えば別フローです。ip6gre と ip6tnl では Linux が付ける encap limit も保持します。
GRE の C/R/S ビット、外側 IPv4 のオプションや断片化、その他の外側 IPv6 拡張ヘッダは `XDP_PASS` です。トンネルと識別できた場合は `tunnel_unsupported` に数えます。
どちらのカウンタも最終統計と `--summary-json` の `tcp_server` に出力します。

相手の設定を変えられる場合は、送信側で `ethtool -K <dev> txvlan off` としてタグをフレーム内に入れる方法もあります (`--tcp-tunnel` を使わない場合はレスポンダ側の VID 指定も必要です)。
送信側 (`tcpflow.go` などのプラグイン) の VLAN は、経路が 802.1Q の子を通れば自動で付き、それ以外は `base_packet` で指定します。

## 制約と注意

- 送信元 IP は `--device` (または VLAN サブインターフェース) に付いている必要があります。ARP/NDP への応答はカーネルに任せます。
- 混合 RX は内側 TCP のアドレスとポートで照合し、外側の VLAN ID は照合条件に含めません。
- veth の対向では、live frames から作られた skb にフローハッシュが付かないため、全フローが GRO の同じバケットに入る。1 バケットに保持できるのは 8 フロー (`MAX_GRO_SKBS`) までなので、`ip_id: "flow"` でも 9 フロー以上はまとめられない (kind で 8 フローは 8 セグメント/skb、9 フローは 1)。RSS でハッシュが付く実 NIC ではこの制限は無い。
- TCP フローでは `--rx-device` の分離には未対応です。
  QinQ と各種トンネルの対応範囲は [混合送信ガイド](mixed_variants.md) を参照してください。
  `--tcp-server --tcp-respond` のレスポンスは単一セグメント (`1 <= R <= min(effective_mss - 12, 2048)`) に限られ、それを超える複数セグメント応答には `xdperf-sink -respond` を使います。
- `--tcp-server --tcp-respond Q:R` はリクエストを完了させた受信セグメントのフレームを `bpf_xdp_adjust_tail` で伸縮してその場で応答を組み立てるため、`R` がそのセグメントのペイロード長を超えるときは、`R - Q` ではなく「`R` − リクエスト完了セグメントのペイロード長」分の tailroom が受信バッファに必要です。実 NIC の native XDP の RX バッファ (2 KiB〜ページ単位) や `tcpflow.go` の live frames には十分な余裕がありますが、generic XDP では tailroom がドライバに依存し、また veth でカーネル TCP クライアント (`curl`、`socat` など) が送ったクローン済み skb はパケット長に合わせたバッファへコピーされて tailroom が 64 バイト未満になります。不足時はフレーム構築失敗 (`build_errors`、応答未送出。再送が偶然大きい断片に入ったときだけ応答が届く) になるため、複数セグメントに分割されたリクエストでは `R <= Q` でも失敗し得ます (例: veth で `2k:1k` の最終セグメントが 600B の場合)。veth 上でカーネルクライアントと組み合わせる場合や generic XDP では、`R` をリクエスト最終セグメントのペイロード長以下 (1 セグメントのリクエストなら `R <= Q`。[examples/tcpstream](../../examples/tcpstream/README.md) の `linux4respsrv`) にするか、実 NIC の native XDP を使うか、`xdperf-sink -respond` を使ってください。
  veth または generic XDP (`--xdp-mode auto` で generic になった場合を含む) では、`R` が 64 バイトを超えると起動時に 1 回だけ警告を出します。
- veth 上で試す場合は [examples/tcpstream](../../examples/tcpstream/README.md) の注意 (対向側に XDP プログラムが必要、ring が小さいので再送が出る) を参照してください。

## 検証 (veth)

```bash
make build
sudo examples/tcpstream/setup.sh
sudo examples/tcpstream/test.sh      # IPv4 / IPv6 / VLAN、受信側は xdperf-sink と --tcp-server の両方、socat → --tcp-server、--tcp-respond の往復とファイル応答も
sudo examples/tcpstream/teardown.sh
```

## UDP と TCP の混合送信

`--plugin mixed.go` は UDP パケットと TCP フローを同じバリアント集合として返します。
使い方と設定項目は [混合送信ガイド](mixed_variants.md)、配分の設計は [混合バリアントの設計](design_mixed_variants.md)、動作確認は [E2E サンプル](../../examples/mixed/README.md) を参照してください。
混合モードは QinQ と各種トンネル、Timestamps、繰り返しペイロード、フロー別送信元 IP に対応しています。
`tcpflow.go` は全ゼロペイロードを使います。
`mixed.go` では `payload_pattern` と `timestamps` を指定できます。
`--tcp-flow-report` は混合送信でも TCP フローのみを CSV に記録します。

### 混合モードの RX 診断

`mixed final statistics` に次の累積値を表示する。全 CPU を合算したパケット数であり、正常に照合できた応答は含めない。
各パケットは以下のいずれか一つに入る。

| フィールド | 意味 |
| --- | --- |
| `rx_parse_failed` | 内側 TCP に到達できない。未対応トンネル、解析上限、長さ不整合、IPv4 オプションや断片等を含む |
| `rx_port_outside` | 内側 TCP の宛先ポートが XDPerf のフロー範囲外。SSH 等の無関係な通信もここに入る |
| `rx_tuple_mismatch` | 宛先ポートはフロー範囲内だが IP の版、アドレス、送信元ポート等がひな型と一致しない。終了時に警告する |
| `rx_neighbor` | 外側・内側の ARP または IPv6 ND (ICMPv6 type 133–137) を PASS した数 |
| `rx_other` | 通常の UDP や ICMP 等、TCP 以外の通信 |
| `rx_invalid_tcp` | フローと照合後、TCP ヘッダ長、IP 長、Timestamp オプションの形式検査で DROP した数 |

`rx_tuple_mismatch` が増えた場合は、まずフローレポートと対照し、対向の待ち受けポート、IPv4/IPv6、送受信アドレス、NAT による書き換え、同じ宛先ポートを使う別通信を確認する。
応答が不足している場合は `rx_parse_failed` と `rx_invalid_tcp` も確認し、未対応トンネルやヘッダ形式、MTU による断片化、対向のトンネル設定を調べる。
これらの値だけで応答の取りこぼしや損失とは断定できない。
特に解析失敗からは、TCP や対象フローかどうかを判断できない。
`rx_parse_failed`、`rx_port_outside`、`rx_tuple_mismatch`、`rx_other` は TCP 照合を外れた時点の分類であり、既存の外側 UDP 受信処理に渡されて DROP される場合もある。
TCP チェックサムや ARP/ND 全体の妥当性を検証するカウンタではない。
ND は直接 ICMPv6 に到達できる形式が対象で、未対応の拡張ヘッダを挟むものは解析失敗に含まれる。

`--otlp-endpoint` 指定時は混合モードで `xdperf.mixed.rx` を出力する (単位 `{packet}`、累積単調増加カウンタ)。
`reason` 属性はフィールド名から `rx_` を除いた `parse_failed`、`port_outside`、`tuple_mismatch`、`neighbor`、`other`、`invalid_tcp`。
このメトリクスはプラグインを検証して混合モードを選択した後に登録する。

## 接続の繰り返しと達成 CPS

`tcpflow.go` の `connections` は、バリアント全体で試行する接続数です。
省略すると従来どおり各フローを一度実行し、正数 M を指定すると最大 M 回を試行します。
`flows` の要素数 N が同時実行枠数になり、各枠は接続の完了または失敗後に、同じ `bytes` とテンプレートで次の接続を開始します。
失敗も1回の試行として消費します。

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 1 --tcp-flow-report connections.csv \
  --cfg '{"dst_ip":"192.0.2.2","flows":4,"bytes":"1024","connections":1000}'
```

`connections: 0` は `--duration`、`--count`、または `--infinite` が必須です。
時間またはシグナルでは新規接続を止め、開始済みの接続を既存の drain 処理で閉じます。
`--count` に達すると、通常は 2×RTO の待機後に終了し、未完了の接続や残りの試行があれば警告を出します。
待機中のシグナルで FIN による終了処理に移り、その処理中にもう一度シグナルを受けると RST を送ります。
これらの途中終了は、最終ログの `reason` (`duration elapsed` / `count reached` / `signal`) で、予定数の完了 (`all flows closed`) と区別できます。
packet バリアントとの混合、複数 TCP バリアントとの併用、`--count` との併用も利用でき、各 TCP バリアントで個別に `connections`・`cps`・`port_reuse_delay_ms` を設定できます (`bytes: "0"` との併用は不可)。
複数 TCP バリアントを併用する場合、送信元ポート空間 `65536 - port_base` は非反復グループのフロー数を先に確保し、残りを反復グループへ均等配分 (有限 `connections` が均等枠以下のグループはその数だけ確保) します。
この配分で 2 次元に展開するグループを決めます。送信元 IP が K 個、接続回数が M 回のグループには最大で M/K を切り上げた数のポートを割り当て、余りをほかの反復グループに均等に配り直します。
全体のフロー数の上限 (2,097,152) で 2 次元のポート数がさらに減る場合は、空いたポートを 1 次元の反復グループにだけ配ります。
追加したポートにも 1 つずつフローが必要なので、上限に収まるように 2 次元の配分も再計算します。
ほかの 2 次元グループでポートが足りなくても、そのグループには空いたポートを配りません。
2 次元グループでは、1 ポート増やすごとに送信元 IP の数だけフローを使います。
上限に収めるには、ほかのグループのフロー数を減らさなければならない場合があります。
どのグループのフロー数を減らすかを指定する設定がないため、XDPerf はこの配分を維持します。

たとえば、`port_base: 10000` で、送信元 IP を 4 個使うグループ (`connections: 200000`) と 256 個使うグループ (`connections: 0`) に 55,536 ポートを 27,768 ポートずつ配ります。
フロー数の上限で後者の割り当ては 7,758 ポートに減り、差の 20,010 ポートは未使用のままです。
前者が使える送信元 IP とポートの組み合わせは 111,072 通り (4 × 27,768) なので、残りの 88,928 回の試行では `port_reuse_delay_ms` で指定した隔離期間が終わってから同じ組み合わせを再利用します。

フロー数の上限で未使用のポートが残り、`connections` が送信元 IP とポートの組み合わせの数を超えると、XDPerf は該当する 2 次元グループごとに 1 回警告を出します。
この例では、最初のグループの警告に、再利用が必要な試行回数 (`reuse_attempts`) が 88,928 回、未使用のポート数 (`idle_ports`) が 20,010 と表示されます。

`connections` 指定時は、終了したポートを隔離後に再利用できます。
`port_reuse_delay_ms` は省略または0で60000ms、明示指定は1000ms以上です。
FAILED も隔離し、DONE への有効な再送 FIN には ACK を返して隔離期限を延ばします。
隔離中のポートは同時実行枠を占有しませんが、枠間でポートの貸借は行いません。

1 次元構成でグループに割り当てられたポート容量を `P` (最大 `65536 - port_base`)、先頭添字を `flow_first`、実効枠数を `N` とすると、グループ内枠 s は `flow_first + s, flow_first + s + N, ... < flow_first + P` の map 添字を循環します。
グループの先頭ポートを `port_first` とすると、64 ビットの接続番号 `j = s + k*N` に対応する送信元ポートは `port_first + s + (k mod Qs)*N` です。ここで `Qs = 1 + floor((P-1-s)/N)` は枠 s が使うポート数です。
2 次元のグループは、K 個の送信元 IP で P 個のポートを共有し、送信元 IP とポートの組でフローを区別します。
このグループの次では、`flow_first` は K×P だけ、`port_first` は P だけ進みます。
したがって、後続の 1 次元グループでも `port_base + flow_first` から先頭ポートを求めることはできません。
状態のメモリ量は総接続数に比例しません。
再利用時の実効枠数の上限は、1 次元では P、2 次元では K×P です。
有限の `connections` がこの上限以下なら、全接続の状態を保持します。

60秒は実用上の保守的な既定値です。
短い隔離では、対向や経路上の CT/NAT に残る状態、遅延パケットの影響を確認してください。
隔離状態は実行終了時に失われるため、実行をまたぐ同じ tuple の再利用は保護しません。
再実行には専用 netns、未使用のポート範囲、別の送信元 IP のいずれかを使ってください。
接続枠数は対向の TIME_WAIT や LB の conntrack 残留数を制限しません。

`started` は初回 SYN の構築に成功した接続数で、再送を含む `syn_sent` とは別の値です。
周期表示の CPS は、開始・確立・正常完了の各カウンタ差分を実測経過秒で割ります。
最終ログの `started_cps`、`established_cps`、`done_cps` は負荷投入期間だけの値で、`load_seconds` と `drain_linger_seconds` を分けて表示します。
`--tcp-flow-report` は開始済み接続ごとに 1 行を出力します。ポート再利用を伴う設定 (`connections: 0` または総試行数が展開済みポート空間を超える場合) では、隔離後に再利用されるエントリを BPF ringbuf (`tcp_flow_rb`、16 MiB) 経由で実行中に CSV へ逐次書き出し、終了時に残存エントリを回収します。1D 非再利用時の `flow` 列は `src_port - port_base`、ポート再利用または 2D 展開時は単一 TCP グループで接続番号 `j`、複数グループで `<group>:<j>` です。ringbuf が溢れてレコードを落とした場合は `ringbuf_drops` に記録し、CSV と summary JSON を出力した後に非 0 で終了します。

`cps` に目標接続開始数/秒を指定できます。
省略または0は従来の閉ループで、完了を待って接続を補充します。
veth から送る場合、すべてのバリアントに `cps` を指定すると、`--batch-size` の既定値は 256 ではなく 8 になります。大きいデータを送るなら、`--batch-size 64` のほうが速くなります。
正数は `connections` が必須で、`--pps` と併用できません。
送信元 IP の `variable_params` (`tcpflow.go` では `src_ip` / `src_ip_count` / `dst_mac`) は `cps` やポート再利用と併用できます。`connections: 0` またはグループの割当ポート数を超える `connections` のときに、最大 256 個/グループの送信元 IP (K 個) と割当ポート P の 2 次元空間 (`K×P`、全グループ合計で最大 2,097,152 フロー) へ展開し、60 秒隔離のまま 1 IP のポート上限を超える高 CPS を持続できます (割当ポート数以下の有限 `connections` は 1D のままで各枠の送信元 IP を使います)。2D 展開時にグループあたりの連番 IP 数が 256 を超える場合は設定エラーになります。
`--tcp-flow-report` はポート再利用や 2 次元展開と併用できます (再利用時は BPF ringbuf 経由で逐次書き出します)。

```bash
sudo out/bin/xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --parallelism 1 --duration 120s --summary-json cps.json \
  --cfg '{"dst_ip":"192.0.2.2","flows":128,"bytes":"1024","connections":0,"cps":3000,"port_reuse_delay_ms":10000}'
```

初回 SYN の開始機会を worker ごとに等間隔で配分し、位相をずらします。
開始許可の蓄積は1回までで、逃した機会は破棄し、後からまとめて送信しません。例外は [`--tcp-poll-interval`](#送信の合間に眠る---tcp-poll-interval) を指定したときです。
再送、データ、FIN は CPS ゲートを通りません。
枠不足や隔離待ちで破棄しても接続試行数を消費せず、duration も延長しません。
隔離時間 H 秒、接続寿命 L 秒では、持続可能な目安は `P/(H+L)` CPS 以下です。

最終ログと summary JSON の `tcp` に次を記録します。
`started`、`established`、`done`、`failed` は再利用前も含む累積値です。

| フィールド | 意味 |
|---|---|
| `target_cps` | 設定した目標 CPS |
| `poll_interval_us` | `--tcp-poll-interval` の値。0 は眠らない (summary JSON) |
| `cps_unmet` | 開始機会を破棄したか、許可後の SYN 構築が未完了だった場合に true |
| `port_reuse_delay_ms` | 隔離時間 (summary JSON) |
| `start_opportunities` | 期限切れも含む開始機会数 |
| `start_permits` | 初回 SYN の状態遷移に与えた許可数 |
| `start_dropped_late` | worker の遅れで期限切れになった機会 |
| `start_dropped_busy` | 所有枠を一巡したが空きがなかった機会 |
| `start_dropped_quarantine` | 探索した所有枠の次ポートが隔離中だった機会 |
| `start_dropped_scan` | 8枠の探索上限で開始先を見つけられなかった機会 |
| `start_dropped_service` | SYN が連続する場合に既存接続の処理を優先して破棄した機会 |
| `slots_in_use` / `peak_slots_in_use` | SYN_SENT から FIN_WAIT までの使用枠数と実行中の最大値 |
| `port_reuses` | 同じポートで再び初回 SYN の構築に成功した回数 |

隔離による破棄は所有枠での不足を示し、全ポートの枯渇とは断定しません。
`port_exhausted` は互換性のため残りますが、このモードでは false です。
フローが失敗した場合も summary JSON を書き、非ゼロで終了します。

### 送信の合間に眠る (`--tcp-poll-interval`)

既定では、worker は送るものがない間もフローを見続けるため、目標 CPS が低くても worker ごとに CPU を1コア使い切ります。
`--tcp-poll-interval 300us` のように指定すると、worker は送信処理を1回 (128 反復以上) 終えるごとに、指定した時間だけ眠ります。
眠っている間に来た開始機会は、起きた後にまとめて送ります。
起きるのが 5 ms を超えて遅れた場合など、古くなりすぎた機会は破棄し、`start_dropped_late` に数えます。

- **遅延**：接続の各段階 (要求の送信、FIN) は、指定した時間だけ遅れることがあり、SYN は等間隔でなくなります。起きるのが遅れた分も加わります。接続の所要時間を測るときや、開始間隔を揃えたいときは指定しないでください。
- **`flows`**：1本の接続が枠を使う時間が延びるので、`flows` を増やしてください。1往復の短い接続なら `cps` × 30 ms 分 (50,000 CPS で 1,500) が目安です。往復の回数やデータが多い接続では、さらに要ります。足りないと `peak_slots_in_use` が `flows` と同じになり、開始機会が `start_dropped_late` (`flows` が worker あたり 8 以下なら `start_dropped_busy`) に数えられます。
- **使える条件**：すべての TCP バリアントに `cps` が必要で、パケットのバリアントとは併用できません。`CAP_SYS_ADMIN` も必要です。
- **範囲**：worker 数 × 250us から 10ms までです。目標 CPS が 1 worker で足りるなら、`--parallelism 1` のほうが CPU を使いません。
- **大きい転送**：1回の送信処理で送れるのは 4096 フレームまでです。目標 CPS に足りないと見積もったときは、開始時に警告を出します。再送や相手の小さい MSS は見積もりに入りません。
- **記録**：summary JSON の `tcp.poll_interval_us` に残ります。終了の直前に来て送れなかった開始機会 (指定した時間 + 5 ms 分まで) は、`start_opportunities` にも `cps_unmet` にも数えません。

次の表は、1 worker、256 枠、要求 64 バイト、応答 1,024 バイトの短い接続を、同じ VM (カーネル 7.0) の veth 越しに 3 秒ずつ1回送ったときの値です。
CPU は受信側のサーバも含む VM 全体の使用量をコア数に換算したもので、所要時間は SYN から FIN までの中央値と 99 パーセンタイルです。

| 目標 CPS | 既定 CPU | 既定 所要時間 (us) | 300us CPU | 300us 所要時間 (us) | 1ms CPU | 1ms 所要時間 (us) |
|---|---|---|---|---|---|---|
| 1,000 | 1.0 | 28 / 79 | 0.15 | 122 / 526 | 0.07 | 206 / 1,338 |
| 5,000 | 1.0 | 31 / 74 | 0.23 | 104 / 511 | 0.14 | 410 / 1,558 |
| 20,000 | 1.2 | 28 / 81 | 0.47 | 130 / 512 | 0.42 | 436 / 1,555 |
| 50,000 | 1.5 | - | 1.0 | - | 1.0 | - |

50,000 CPS の所要時間は、測定に使うパケット捕捉の負荷で枠が埋まり、結果が変わるため載せていません。
20,000 CPS の 1ms と 50,000 CPS の 300us、1ms では、捕捉がなくても一時的に 256 枠すべてが埋まり、開始機会の 1% 未満を破棄しました。`flows` を 2048 にすると、破棄は 0 になりました。

## リクエストとレスポンスの往復

`response_bytes` を指定すると、各接続は `bytes` バイトのリクエストを送信し、相手から `response_bytes` バイトの応答を受信するまで待ちます。
これを `rounds` 回繰り返してから接続を閉じます。
応答をすべて受信するまで次のリクエストを送信せず、応答待ちの間は FIN も送信しません。
ただし、`--duration` の終了時やシグナルによる drain では、応答待ちでもすぐに FIN を送信します。
その後に届いた応答も数えますが、相手には最後のリクエストが途中で途切れたように見えることがあります。
`xdperf-sink -respond Q:R` は、Q バイトのリクエストごとに R バイトを返す対向プログラムです。

```bash
# 受信側: 1000 バイトのリクエストごとに 4000 バイトを返す
xdperf-sink -listen 10.0.0.2:5201 -respond 1000:4000

# 送信側: 8 接続 × 10 往復
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":8,"bytes":"1000","response_bytes":"4000","rounds":10}'
```

| tcpflow.go の設定 | 既定 | 意味 |
|---|---|---|
| `response_bytes` | 省略 | リクエスト 1 回あたりの応答バイト数です。0 より大きい十進文字列で指定します。指定すると、`bytes` はリクエスト 1 回あたりのバイト数になります |
| `rounds` | 1 | 1 接続あたりの往復回数です。0 の場合は `--duration`、`--count`、または `--infinite` (シグナル停止) まで繰り返します。`response_bytes` が必要です |
| `close` | `client` | `client` は最後の応答を受信したあとに FIN を送信し、`server` は相手の FIN を待ちます |
| `response_until_fin` | `false` | リクエストを 1 回送信し、相手の FIN までを応答として扱います (HTTP/1.0 形式) |
| `response_timeout_ms` | 10000 | 応答待ちの間 (`close: "server"` では相手の FIN を待つ間も)、指定時間にわたってデータも FIN も受信しなかったフローを RST で失敗扱いにします |

ほかにも、次の使い方があります。

| 形 | プラグインの設定 | xdperf-sink |
|---|---|---|
| ダウンロード | `"bytes":"0","response_bytes":"1000000"` | `-respond 0:1000000` (接続時に 1 回送信) |
| HTTP/1.0 形式 | `"bytes":"1000","response_until_fin":true` | `-respond 1000:65536 -close-after 1` |
| 相手が接続を閉じる | `...,"rounds":10,"close":"server"` | `-respond 1000:4000 -close-after 10` |
| 指定時間まで繰り返す | `...,"rounds":0` と `--duration 30s` | `-respond 1000:4000` |

ダウンロードではリクエストを送信せず、往復は 1 回だけです。
`rounds: 0` は `close: "server"` や `connections` と併用できません。
`rounds: 0` で `--count` に達し、待機中にシグナルを受けずに終了すると、対向に接続が残ります。
`connections` を指定すると、各接続が同じ回数だけ往復します。
`close` と `response_timeout_ms` は、`response_bytes` または `response_until_fin` を指定したときだけ使用できます。
`xdperf-sink -close-after N` は N 回応答したあとに送信を終了し、残りの受信データを読み捨ててから接続を閉じます。
そのため、送信中のリクエストに RST は返しません。

最終ログの `tcp final statistics` と `--summary-json` の `tcp` に、次の値が追加されます。

| フィールド | 意味 |
|---|---|
| `rounds_done` | 完了した往復の数 |
| `response_bytes` | 応答として受信したバイト数 |
| `response_timeouts` | 応答待ちのタイムアウトで失敗したフロー数 |
| `short_responses` | 応答の途中で相手が FIN を送信したフロー数 |
| `peer_closed_early` | すべての往復が終わる前に、応答の区切りで相手が FIN を送信したフロー数 |

`short_responses` と `peer_closed_early` に該当するフローは正常に閉じますが、どちらかが 1 以上の場合、実行の終了コードは非ゼロになります。
応答タイムアウトもフローの失敗とみなし、非ゼロで終了します。
いずれの場合も、`--summary-json` は書き出してから終了します。
xdperf-sink の JSON 要約には `responses`、`response_bytes`、`respond_errors` が追加されます。

`--pps` を指定すると、worker はおよそ 10 ms ごとにまとめて動作します (worker あたり 100 pps 未満では、間隔がさらに長くなります)。
各フローは応答を受け取るたびに次の動作タイミングを待つため、veth では往復の間隔が 8〜16 ms 以上になりました。
`--pps` も `--tcp-poll-interval` も指定しない場合、フロー数が少なければ、応答の受信から次のリクエストの送信までの間隔は数マイクロ秒以内です。
veth 上ですべての使い方を確認する例は、[examples/tcp-exchange](../../examples/tcp-exchange/README.md) にあります。

## 実行結果を JSON に保存する

`--summary-json result.json` を指定すると、終了時の統計を 1 つの JSON オブジェクトとして保存します。
環境変数は `XDPERF_SUMMARY_JSON` です。
通常の送信、受信サーバー、`--tcp-server` のいずれでも使えます。

```bash
sudo xdperf run --device eth0 --plugin tcpflow.go --plugin-path out/bin \
  --summary-json result.json \
  --cfg '{"dst_ip":"10.0.0.2","tcp_port":5201,"flows":4,"bytes":"1000000"}'
```

`tcp` に `flows`、`started`、`done`、`failed`、`port_exhausted`、`retransmits`、`window_stalls` などの最終値が入り、`mixed` に送信配分や RX 診断の統計が入ります。
`--tcp-server` では `tcp_server` に完了数や受信ペイロードのバイト数などが入ります。
トップレベルの送受信数と平均 PPS/bps は既存のパケット統計マップの値で、TCP フローの送信数やバイト数は含みません。
混合 RX は外側 UDP のみを数え、TCP サーバーモードではトップレベルのパケット統計は 0 です。
`tcp` の `reason`、`load_seconds`、`drain_linger_seconds`、`started_cps`、`established_cps`、`done_cps` は最終ログと同じ値です。
各 CPS は負荷投入期間のカウンタを `load_seconds` で割り、drain 中の確立・完了は含めません。
`flows` は同時実行枠数、`started` は開始した接続の総数です。
`elapsed_seconds` は初期化後から終了処理までの秒数で、TCP の drain 時間を含みます。
数値は数値型、キーは snake_case です。

正常終了時と SIGINT/SIGTERM による終了時に書きます。
TCP フローの失敗、往復の途中や最終往復前の切断、または逐次出力中の記録欠落 (`tcp.ringbuf_drops`) があっても、JSON を書いてから非ゼロで終了します。
初期化、worker、最終統計、CSV 出力でエラーが発生した場合は書かず、以前のファイルを残します。
JSON の読み取りや書き込みに失敗した場合は非ゼロで終了し、書き込み途中のファイルが残る場合があります。
保存先の親ディレクトリは事前に作成してください。
既存ファイルは上書きし、`-` は通常のファイル名として扱います。
全フィールドの範囲は [CLI ドキュメント](cli.md#--summary-json) を参照してください。
