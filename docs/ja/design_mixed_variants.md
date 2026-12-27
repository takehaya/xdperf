# パケットと TCP フローの混合バリアント

> 単独 `--tcp` と `xdp_tx_tcp` / `xdp_rx_tcp` は廃止済み。現在は `tcpflow.go` などのプラグインで混合経路を使用し、TCP 設定の 0 は既定値を使う。以下の単独入口と CLI 設定の記述は設計時点の記録である。

この文書は混合配分の設計を示す。
現在の SDK の使い方は [混合送信ガイド](mixed_variants.md)、ひな型とトンネルの詳細は [TCP フローひな型](design_tcp_flow_template.md) を参照する。
ひな型、複数宛先、Timestamps、ペイロードパターン、フロー別 variable_params は実装済みである。

## JSON と互換性

`template_type: "variable"` の `PacketVariantSet` に種類を追加する。
`kind` の省略または `packet` は既存の base_packet / variable_params / checksums を使う。
`kind: "tcp_flow"` は `tcp_flow: {"destination":"192.0.2.2:5201","flows":[{"bytes":"65536"},{"bytes":"67108864"}]}` を持つ。
bytes は uint64 の十進文字列で、0 は count、duration、または infinite を指定した無制限フローである。
フローの配列順が送信記録の flow 番号に対応する。
TCP バリアントを複数指定した場合はバリアント順に連結する。

weight は送信 worker の TX イテレーションを配分する正の整数である。
TCP の待機中も機会を消費し、パケット側に振り替えない。
TCP を含む混合集合は pattern=mixed を要求し、TCP バリアント間とパケット全体の選択には整数の重み付き乱数を使う。
パケット側の内部選択は既存の重み付き diff プールを使うため、有限プールによる丸めがある。
既存のパケット専用 JSON と raw テンプレートは引き続き使用でき、従来の未知フィールドも許容する。
TCP フローを含む応答では未知フィールドと重複キーを拒否し、32 MiB の応答上限とフロー配列の要素数を SDK 型へのデコード前に検査する。
旧ホストでの新 TCP バリアントの実行はサポートしない。
独立した TCP シナリオのテンプレートと専用リクエストは使用できない。
--tcp とプラグインの併用も受け付けない。

## 現在の対応範囲

混合送信は --plugin だけで選択し、--tcp は従来の CLI 指定による TCP 専用送信として残す。
TCP 宛先はグループごとに IP リテラルとポートを指定できる。
base_packet を省略したグループは Go が経路と近隣情報を解決してヘッダを作る。
指定したグループはプラグインの Ethernet から TCP 固定ヘッダまでを使い、destination は省略できる。
ひな型の構造、送信デバイスの MTU、MSS、固定オプション、カプセル化の修正表を検証する。
variable_params は内側送信元 IP のフロー別変更だけを許し、checksums は受け付けない。
seq、ack、flags、window、送信元ポート、長さ、チェックサムはエンジンが所有し、IPv4 ID はグループ別の `ip_id` に従う。

TCP バリアントは 1 種類以上とし、パケットバリアントは省略できる。
バリアント数は最大 16、重み合計は uint32 の範囲内とする。
グループ間で重ならないように `tcp_port_base` から 65535 までの送信元ポートを割り当てる。
2 次元グループでは K 個の送信元 IP と P 個のポートで K×P 個のフロー状態を持てる。全グループを合わせた上限は 2,097,152 エントリである。
`--infinite` を使わずに明示した `--count` は packet と TCP の TX worker 送信フレーム総数の上限とする。
`--infinite` では packet を含む場合に限って `--count` が必要で、Diff プール長を決める。
反復接続では `--duration` と `--pps` から算出した件数もフレーム上限には使わない。
全 TCP フローが先に完了すれば count 未満で終了する。

共有の送信予算は CPU ごとに小分けで借用し、TCP だけの集合では担当フローがすべて閉じた worker の残りを返却する。
TCP だけの反復接続に `--count` で上限を設けた場合、共有予算が尽きると idle の worker も借用分の残りを返却する。
これにより、ほかの worker がポート再利用の隔離時間を待たずに上限まで送信できる。
フロー数が worker 数より少ない場合は Warn を出し、担当のない worker は予算を借りない。
混合の `--count` の上限は 9223372036854775807 とする。
時間切れやシグナルで drain / abort する際の閉鎖用フレームは、`--count` の制限に含めない。

上限に達すると 2×RTO の linger に入る。この間にシグナルを受けると FIN による drain に切り替わり、drain 中の再度のシグナルで RST を送る。
未完了フローだけなら警告を出して正常終了する。
フローの失敗、短い応答、最終往復前の切断、`--tcp-flow-report` の逐次出力時の記録欠落 (`tcp.ringbuf_drops`) は非 0 終了となる。
RX 側の ACK/RST、idle、build 失敗は予算に含めない。
`--rx-device`、`--swap-resp` は拒否する。
--recv を指定するとパケット側の応答も統計に含める。

## BPF の送信構成

送信 worker は xdp_tx_mixed を毎回実行する。
小さな配分テーブルからパケットまたは TCP バリアントを選び、既存の xdp_tx または TCP 共通処理を使う xdp_tx_tcp_mixed に tail call する。
TCP だけの集合もこの混合入口を使う。
混合の入口は選択されたグループの担当フローを最大 8 本調べ、送信可能な最初のフローから最大 1 フレームを送る。
drain 時は TCP 入口が worker 全体のカーソルを使い、同じく最大 8 本を調べる。
要求と応答の往復を使う場合は、専用の TX 入口 `xdp_tx_tcp_mixed_xchg` (拡張入口に往復の処理を加えたもの) を読み込む。往復を使わない入口には往復の処理が入らないため、古いカーネルでの verifier の負担は変わらない。
パケットのチェックサム用 tail call は維持する。
分岐を独立プログラムに置くことで既存の checksum と TCP の verifier 状態空間を結合しない。

TCP バリアントごとに CPU が担当するフローをラウンドロビンで調べ、待機中と完了済みのフローをスキップする。
同じフローを複数の TX worker が駆動しないよう、反復接続ではスロット番号、それ以外ではフロー番号を worker 数で分割する。
担当フローがない CPU の TCP 機会は idle になる。
再送と FIN も同じ配分を使う。
終了処理中はパケット送信を止め、TCP の drain / abort を優先する。
全 TCP フローが閉じた場合もパケット送信を止め、相手の FIN 再送に応答するための受信待機だけを続ける。
PPS 制限時の drain 期限には、worker ごとの全フロー走査時間を FIN と ACK probe の再試行回数分加算する。
完了済みフローが多い場合でも、残ったフローを再訪する前に期限切れになることを防ぐ。
この機会は drain_opportunities に別計上し、通常の重み配分の分母に含めない。

live frame はパケットと TCP 双方の最大サイズより大きく確保する。
TCP が書き換えたフレームをパケット側が再利用するので、混合送信ではパケット側のベースコピー省略を無効にする。
TCP 側では固定ヘッダまで縮小してから拡張し、パケット側の内容が TCP ペイロードに残らないようゼロ化する。

## Stage 2 の走査と計測

`selected_flow` を `selected_group` に置き換え、通常送信はグループのカーソル、drain は worker 全体のカーソルを TCP 入口で進める。
どちらも `cs->stride` を使い、テンプレートは各フローの `template_id` から選ぶ。
予算処理は drain、完了 worker の lease 返却、lease 取得、通常配分の順序を維持し、構築成功時だけ予算を減らす。
lease は TCP の状態遷移より前に確保する。
`--count` で送信数を制限した TCP だけの反復接続では、TCP 入口で idle と判定した時点で共有予算が 0 以下なら未使用分を返却する。
8 本走査をインライン化した拡張入口は verifier の合計スタック上限を超えた（544 バイト）。
混合専用の判断関数を `__noinline` に分離して解消し、通常入口と拡張入口の両方で 8 本走査を維持した。
ただし static な関数は、呼び出し元の状態ごとに検証し直される。6.1 では走査 8 回分の検証が重なり、全拡張を有効にした往復入口が 954k 命令に達した (上限は 100 万)。
そこで走査 1 回分 (フロー参照、スロット解決、テンプレート参照、判定) を global 関数 `tcp_tx_step*` にまとめ、スロット解決も global 関数 `tcp_slot_resolve` にした。global 関数は 1 回だけ検証されるので、6.1 でも 4 万命令未満に収まる。
6.1 の global 関数はスカラと、NULL を取りうる固定長メモリへのポインタしか引数に取れない。そのため、フローはポインタではなく番号で渡し、フレームを組む前に番号から引き直す。
走査ループから static な関数を呼ぶと、この効果が失われる。`TestBpfMixedSpecializations` は、TX 入口が 8 万命令を超えたら失敗する。

RX でも同じ理由で命令数が増えていた。
GENEVE オプションを走査する `tcp_geneve_options` と外側ヘッダを修正する `tcp_encap_patch` は static 関数であり、decap の層や呼び出し元の状態ごとに再検証されるため、6.1 の RX 入口の命令数は 220k〜278k だった。
この 2 つを global 関数にすると、6.1 では 73k〜108k 命令に減った。
削減の大半は `tcp_geneve_options` の変更によるもので、`tcp_encap_patch` の変更では外側ヘッダを入れ子にした場合だけ 15k〜37k 命令減る。
`tcp_encap_patch` は TX 入口からも呼ばれるため、6.1 では TX の命令数が 1k〜5k 増えるが、TX の予算には十分な余裕がある。
`tcp_encap_patch` はテンプレートへのポインタを受け取るため、関数の先頭で NULL かどうかを確認する。
`TestBpfMixedSpecializations` は、RX 入口の命令数が 12.5 万を超えた場合にも失敗する。
どちらか一方を static に戻すと、6.1 で予算を超える。

2026-10-22、Linux 7.0.0-38-generic の veth と netns で、main の B、PR2 の A、PR2 の B を各 1 回、逐次実行した。
対向は RX netns の `xdperf-sink -listen 192.168.110.2:5201 -interval 0 -xdp-pass-dev tcp-rx` とした。
A は単独 `--tcp`、B は `tcpflow.go` とし、16 フロー、各 67108864 バイト、window 32、parallelism 1、worker CPU 4、MTU 1500、使用中 RX/TX キュー各 1、MSS 1460、RTO 200 ms に揃えた。
時間は `TCP stream started` から `tcp final statistics` までの転送＋終了処理時間であり、起動やプラグイン処理の時間を含まない。
A/B はログ受信時の monotonic clock で測定した。

| 指標 | A（単独 TCP） | B（tcpflow.go） |
|---|---:|---:|
| 転送＋終了処理時間 | 4.337 s | 4.519 s |
| done / failed | 16 / 0 | 16 / 0 |
| bytes_acked | 1073741824 | 1073741824 |
| sink accepted / closed | 16 / 16 | 16 / 16 |
| sink 受信バイト | 1073741824 | 1073741824 |
| 再送 | 0 | 0 |
| window_stalls | 29 | 27037 |
| CPU 4 の sys / softirq | 11.84% / 77.07% | 17.70% / 61.92% |

B/A は 1.042 で、D8 の閾値 1.10 を満たした。
CPU 内訳は同じ走行の `mpstat -P ALL 1` から、開始秒より後、最終統計秒までの CPU 4 の標本を平均した（境界の標本は一部が計測区間外）。
softirq の割合が sys より高く、veth の受信処理も送信 CPU 上で走るため、受信処理の影響が大きい構成での退行検査とする。
この結果だけから TX エンジン単体の同等性や律速箇所を断定しない。
main（5ceb456）の B はログ時刻差 5 s（秒精度）、PR2 の B は 4.519 s で表示上の差は −0.481 s だが、基準値の精度上、改善の有無や厳密な改善率は判定しない。

## 受信構成

混合 RX の入口は TCP と既知のトンネル候補を混合 TCP RX に tail call し、内側 TCP を解析して照合する。
VXLAN、GENEVE、SRv6、GTP-U、GRE、IPIP、MPLS とカプセル化なしの応答を扱う。
ACK/RST は送信テンプレートから再構築し、外側経路やカプセル化の対称性は要求しない。
TCP のフロー照合と ACK 処理を優先し、対象外の TCP は既存どおりカーネルへ渡す。
ARP と ND の既存処理を妨げない。
パケット応答の計測は --recv 時だけ有効にする。
TCP に照合しなかった外側 UDP は --recv 時のパケット RX に渡す。
トンネル内の ARP/ND はホストへ PASS し、UDP 計測から除く。
RX の未照合理由と不正 TCP は [診断カウンター](tcp_stream.md#混合モードの-rx-診断) に分類する。
パケット専用モードの既存 RX は変更しない。

## 統計と送信記録

パケット側の送信数とバイト数は既存の tx_stats_map に置く。
TCP は既存の tcp_stats_map とフローの ledger を使う。
混合統計にはそれぞれの送信機会、実際のパケット送信数、TCP TX フレーム数、TCP RX が返した ACK 数、実際の TCP TX フレーム比率を表示する。
比率の分母はパケット TX と TCP worker TX の合計であり、RX が即座に返す ACK は別表示する。
これらは XDP_TX を返した回数であり、NIC や対向の受信数は E2E で別に照合する。
--tcp-flow-report は TCP のみの CSV として維持し、UDP を擬似フローに変換しない。

## 実装順序と検証

1. 独立シナリオ API を削除し、バリアント JSON と入力検証へ置き換える。
2. BPF の配分、RX の振り分け、既存 TCP ライフサイクルへの接続を実装する。
3. DNS 風 UDP と大小の TCP フローを混ぜるサンプルを追加する。
4. JSON 境界値、配分比率、マップ初期化、veth での TCP 完了と UDP 受信数を検証する。
5. 既存の全テスト、OCR、Copilot レビュー、CI を通す。

上記は初期実装の手順である。
base_packet、複数宛先、固定オプション、トンネル RX、Timestamps、ペイロードパターン、フロー別 variable_params は実装済みである。
バリアント別の詳細統計は未実装であり、現在の送信統計は packet/TCP の集計と TCP フロー記録を使う。

## 実行例

```bash
(cd plugins/mixed.go && GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o ../../out/bin/mixed.go.wasm .)
sudo out/bin/xdperf run --send --recv --device eth0 --plugin mixed.go --plugin-path out/bin \
  --plugin-config '{"src_ip":"192.0.2.1","dst_ip":"192.0.2.2","dst_mac":"02:00:00:00:00:02"}' \
  --count 100000 --pps 2000 --parallelism 1 --tcp-flow-report flows.csv
sudo examples/mixed/setup.sh
sudo examples/mixed/test.sh
sudo examples/mixed/teardown.sh
```

サンプルは DNS 形式の UDP 問い合わせと 4 本の TCP フローを返す。
既定の TCP 送信量は 3 本が 65,536 バイト、1 本が 67,108,864 バイトである。
E2E は実行時間を抑えるため最後の 1 本を 262,144 バイトにし、対向 TCP シンクと UDP エコーサーバーで受信を照合する。
送信機会をパケット 3、TCP 1 に配分しても、TCP の ACK 待ちや完了済みフローの選択により実際の TCP フレーム比率は 25% 未満になる場合がある。
この例の `--count` は送信上限であり、packet の Diff プール長もこの値から決める。
有限の TCP だけの集合では count と duration を省略でき、TCP だけなら duration に pps は不要である。
packet を含む集合で --duration を使う場合は --count を省略して --pps を指定する。
