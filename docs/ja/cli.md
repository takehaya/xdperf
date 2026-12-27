# CLI オプションリファレンス

## コマンド

```shell
xdperf <command> [options]
```

| コマンド | 別名 | 説明 |
|---------|-------|-------------|
| `run` | `r` | トラフィックジェネレータを送信モードまたは受信モードで実行します |
| `probe` | `p` | ネットワークデバイスの XDP 機能を調べます |
| `check` | `c` | 実際に届いた内容と送信予定だった内容を比べます |

## 環境変数

`run`、`probe`、`check` で定義されたすべてのオプションは、環境変数でも指定できます。
長いオプション名を大文字にし、ハイフンをアンダースコアに置き換えて、先頭に `XDPERF_` を付けます。
短い別名も、長いオプションと同じ環境変数を使います。
値の優先順位は、CLI フラグ > 環境変数 > 既定値 の順です。
`--device` のような必須オプションも、環境変数で指定できます。

| オプション | 環境変数 | 設定値の例 |
|--------|----------------------|---------------|
| `--device`、`-d` | `XDPERF_DEVICE` | `eth0` |
| `--plugin`、`-p` | `XDPERF_PLUGIN` | `simpleudp.go` |
| `--count`、`-c` | `XDPERF_COUNT` | `100k` |
| `--send`、`-s` | `XDPERF_SEND` | `false` |
| `--duration`、`-t` | `XDPERF_DURATION` | `10s` |
| `--tcp-flow-report` | `XDPERF_TCP_FLOW_REPORT` | `flows.csv` |
| `--tcp-poll-interval` | `XDPERF_TCP_POLL_INTERVAL` | `300us` |
| `--summary-json` | `XDPERF_SUMMARY_JSON` | `result.json` |
| `--otlp-interval` | `XDPERF_OTLP_INTERVAL` | `5s` |
| `--json`、`-j`（`probe`）、`--json`（`check arrival`） | `XDPERF_JSON` | `true` |
| `--expect`（`check arrival`） | `XDPERF_EXPECT` | `expect.json` |

値には、回数や PPS の接尾辞および Go の時間形式を含め、CLI フラグと同じ形式と検証が適用されます。
真偽値には `true` または `false` を設定します。環境変数に `true` が設定されていても、`--recv=false` のような CLI フラグで上書きできます。
`XDPERF_CAPTURE` にはカンマで区切って複数のキャプチャを渡すため、カンマを含むパスは `--capture` で指定します。
`--tcp-mss`、`--tcp-rto`、`--tcp-vlan-id`、`--tcp-vlan-pcp`、`--tcp-vlan-proto`、`--tcp-tunnel`、`--tcp-respond`、`--tcp-close-after`、`--tcp-respond-file` を明示的に指定するには、`XDPERF_TCP_*` で渡す場合も含めて `--tcp-server` が必須です。
0 や既定値を明示した場合でも、レスポンダが有効でなければ拒否されます。

```shell
# Set variables in the privileged process so sudo does not filter them out.
sudo env XDPERF_DEVICE=eth0 XDPERF_COUNT=100k xdperf run

# A flag overrides the environment: send 1m packets through eth0.
sudo env XDPERF_DEVICE=eth0 XDPERF_COUNT=100k xdperf run --count 1m
```

この規則と異なる旧来のフィールド名に基づく環境変数（`XDPERF_PLUGINNAME`、`XDPERF_PLUGINPATH`、`XDPERF_SENDER` など）には対応していません。以前の版では、これらの値は CLI の既定値で上書きされていました。
代わりに `XDPERF_PLUGIN`、`XDPERF_PLUGIN_PATH`、`XDPERF_SEND` を使ってください。
ロガー専用の環境変数（`XDPERF_LOGGERCONFIG_JSON`、`XDPERF_LOGGERCONFIG_NOCOLOR`、`XDPERF_LOGGERCONFIG_VERBOSE`、`XDPERF_LOGGERCONFIG_QUIET`、`XDPERF_LOGGERCONFIG_ADDCALLER`）は引き続き利用できます。
ロガー設定の既定値はすべて `false` または `0` です。`--debugmode` に 0 より大きい値を指定すると、ロガーの詳細度が `1` に設定されます。

## probe コマンドのオプション

| オプション | 短縮形 | 必須 | 既定値 | 説明 |
|--------|-------|----------|---------|-------------|
| `--device` | `-d` | はい | - | 調べるネットワークインターフェース名を指定します |
| `--json` | `-j` | いいえ | `false` | 結果を JSON 形式で出力します |

Linux 6.3 以降では、`probe` は `netdev` generic netlink ファミリ経由で `xdp-features` を読み取ります。
BPF プログラムのロードやアタッチ、NIC キューの再設定、テストパケットの送信は行いません。
すでにアタッチされている XDP プログラムの ID とアタッチモードはそのまま表示します。

| 結果 | 機能フラグ |
|--------|---------|
| `xdp_driver_mode` | `NETDEV_XDP_ACT_BASIC` |
| `xdp_generic_mode` | 常に `true`（カーネルの generic XDP） |
| `xdp_offload_mode` | `NETDEV_XDP_ACT_HW_OFFLOAD` |
| `live_frame_mode` | `NETDEV_XDP_ACT_NDO_XMIT` |

live frame の `XDP_TX` は、[カーネルの実装](https://github.com/torvalds/linux/blob/v6.3/net/bpf/test_run.c#L291-L305) にあるとおり、デバイスの `ndo_xdp_xmit` コールバックを使います。
veth では、対向側で XDP または GRO が有効な場合にのみ `NDO_XMIT` が広告されます。
これらの結果はデバイスが広告している機能を示すものであり、パケット配送の成否や BPF 権限の有無までは検証しません。
JSON 出力には、カーネルから取得した符号なし 64 ビットの機能マスク生値の `xdp_features`（0 を含みます）が追加されます。
各ビットの値は BASIC=1、REDIRECT=2、NDO_XMIT=4、XSK_ZEROCOPY=8、HW_OFFLOAD=16、RX_SG=32、NDO_XMIT_SG=64 です。

`netdev` ファミリが存在しない場合にのみ、`probe` は一時的なパスプログラムを native モードと generic モードでアタッチする代替処理に切り替えます。
各アタッチとデタッチは次の操作へ進む前に同期的に完了するため、ドライバの応答が遅いとコマンドが止まったまま待たされることがあります。
この代替処理には root 権限が必要であり、NIC キューを再設定する可能性があるため、通信していない検証用インターフェースでのみ使ってください。
代替処理での live frame 確認は、ループバック上で未アタッチの `XDP_DROP` プログラムを実行します。パケットは一切送信せず、対象デバイスの `ndo_xdp_xmit` 機能ではなく、カーネルの live frames API への対応だけを調べます。
代替処理では `xdp_features` は出力されず、すでにオフロード済みプログラムがアタッチされている場合を除き、ハードウェアオフロード対応は検出できません。
機能属性の欠落を含むその他の netlink エラーが発生した場合は、アタッチを試みずにそのままエラーを返します。

## check コマンド

`xdperf check <kind>` は受信側で実行し、実際に届いた内容と送信側が送る予定だった内容を比べます。

| 種別 | 比較対象 | 必要なもの |
|------|----------|-------|
| `timing` | 各パケットの到着時刻と予定していたスケジュールを比べます | XDP をアタッチするデバイス（root 権限） |
| `arrival` | 各フローが到着した場所とフレームが運ぶバイト列を期待ファイルと比べます | 各受信ポートのパケットキャプチャ |

### `check timing`

IP オプションのないタグなし IPv4/UDP パケットのうち、指定した 1 つの宛先ポートに届いたものの到着時刻をすべて記録して破棄します。それ以外のトラフィックはそのまま通します。
受信状態に入ると `ready <clock>` を出力します。
`--count` 個のパケットが届いたとき、標準入力に 1 行または入力終端が届いたとき、あるいは SIGINT、SIGTERM、SIGHUP、SIGQUIT を受けたときに停止し、CSV を 1 行出力します。

スクリプト内で `&` を付けて起動した場合や `nohup` 配下で起動した場合は、標準入力が `/dev/null` になるため、起動直後に停止します。
bash の `exec 3> >(xdperf check timing ...)` のように開いたままの標準入力を渡し、停止したいときにそのファイル記述子を閉じてください。
各列の意味は [送信時刻の測定ガイド](tx_schedule_measurement.md) を参照してください。

| オプション | 短縮形 | 既定値 | 説明 |
|--------|-------|---------|-------------|
| `--device` | `-d` | - | 受信インターフェースを指定します（`--header` を指定しない限り必須です） |
| `--port` | - | `5678` | 記録する UDP 宛先ポートを指定します |
| `--clock` | - | `auto` | タイムスタンプの取得元を `hw`（NIC の受信時刻）、`sw`、`auto`（`hw` を優先）から選びます |
| `--count` | `-c` | - | 送信側が送るパケット数を指定します（例：`100k`）。`err_*` 列の計算に必要です |
| `--schedule` | - | - | 予定していたスケジュールを、プラグインの `schedule` 設定と同じ JSON で指定します |
| `--raw` | - | - | 昇順に並べた到着時刻もこのファイルへ書き出します（リトルエンディアン uint64、ナノ秒） |
| `--drop-only` | - | `false` | 一致したパケットを記録も計数もせず破棄します。`--count` とは併用できません |
| `--header` | - | `false` | CSV の列名だけを表示して終了します |

### `check arrival`

各受信ポートのキャプチャと期待ファイルを読み込み、3 段階で照合します。後ろの段階ほど判定が厳しくなります。

| 段階 | 合格条件 |
|-------|-------------|
| `total` | 総フレーム数が、期待されるフレーム数の合計と一致します |
| `flow_counts` | 到着した場所にかかわらず、すべてのフローが期待どおりのフレーム数を持ちます |
| `arrival` | すべてのフレームがそのフローに許可されたキャプチャへ届き、期待されたバイト列を運んでいます |

いずれかの段階が失敗すると、コマンドは非 0 で終了します。
2 つのフローの宛先を入れ替えてしまう装置は、`total` と `flow_counts` には合格しますが `arrival` で失敗します。

| オプション | 短縮形 | 既定値 | 説明 |
|--------|-------|---------|-------------|
| `--expect` | - | - | 期待ファイルを指定します（必須） |
| `--capture` | - | - | 1 つの受信ポートで観測したフレームを `<name>=<pcap file>` の形式で指定します。全ポート分を繰り返して指定します。少なくとも 1 つが必須です（pcap または pcapng、フレーム全体） |
| `--json` | `-j` | `false` | レポートを JSON 形式で出力します |

期待ファイルでは各フローの名前を定義します。`key` はフレーム内でフローを識別するバイト列の位置を示します。試験対象の装置はこのバイト列を書き換えてはいけません。
オフセットはキャプチャの先頭バイトから数えます。`"from": "end"` を指定すると、フレーム末尾から逆方向に数えます。

```json
{
  "key": {"offset": 34, "length": 2},
  "flows": [
    {"name": "sport-2000", "key": "07d0", "at": ["x"], "count": 100, "bytes": [
      {"name": "IPv4 destination", "offset": 30, "hex": "0a 00 09 09"}]},
    {"name": "sport-2008", "key": "07d8", "at": ["y"], "count": 100}
  ]
}
```

- `at` には、そのフローが到着してよいキャプチャ名を列挙します。
- `count` には、期待するフレーム数を指定します。省略すると、そのフローには少なくとも 1 フレームが必要となり、`total` は `skipped` になります。
- `bytes` には、そのフローのすべてのフレームが持つべきバイト列を列挙します。`key` と同じ階層に置いた `bytes` リストはすべてのフローに適用されます。

どのフローにも属さないキーを持つフレームは `unknown_frames` として報告され、検査の失敗にはなりません。除外したい場合はキャプチャ側で絞り込んでください。
期待ファイルはトラフィックを生成または転送するコードからではなく、仕様と意図した経路制御から記述してください。実装コードから期待値を作ると、そのコードの誤りをそのまま再現してしまいます。
具体例は [examples/check-arrival](../../examples/check-arrival/) を参照してください。

## run コマンドの動作モード

パケットトラフィックでは、`xdperf run` は次のモードで動作します。
`--tcp-server` とプラグイン駆動の TCP トラフィックには追加の規則があり、[TCP および混合モード](#tcp-%E3%81%8A%E3%82%88%E3%81%B3%E6%B7%B7%E5%90%88%E3%83%A2%E3%83%BC%E3%83%89) で説明しています。

| モード | フラグ | 説明 |
|------|-------|-------------|
| クライアントモード | `--send=true`（既定） | WASM プラグインを使ってパケットを送信します |
| サーバーモード | `--send=false --recv=true` | パケットを受信して計数します |
| 送受信モード | `--send=true --recv=true` | パケットを送信し、受信したパケットも計数します |

クライアントモードは WASM プラグインを読み込んでパケットテンプレートを生成し、eBPF マップに書き込んで XDP 経由でパケットを送信します。PPS によるレート制限と並列実行に対応しています。

サーバーモードは NIC に XDP プログラムをアタッチして受信パケットを計数します。`--swap-resp` を付けると、MAC と IP を入れ替えて送り返すエコーサーバーとして動作します。プラグインは不要です。

| `--send` | `--recv` | `--swap-resp` | 動作 |
|----------|----------|---------------|----------|
| true | false | - | 送信のみを行います（既定） |
| true | true | false | 送信と受信計数を行います |
| true | true | true | 送信と受信エコーを行います |
| false | true | false | 受信計数のみを行います |
| false | true | true | エコーサーバーとして動作します |

## オプション一覧

| オプション | 短縮形 | 必須 | 既定値 | 説明 |
|--------|-------|----------|---------|-------------|
| `--device` | `-d` | はい | - | ネットワークインターフェース名を指定します（例：`eth0`、`ens4`） |
| `--rx-device` | - | いいえ | 送信と同じ | パケットクライアント専用です。別デバイスで受信計数を行い、`--recv` を暗黙に有効にします |
| `--xdp-mode` | - | いいえ | `auto` | アタッチモードを `auto`（generic への切り替えあり）、`native`、`generic` から選びます |
| `--wasm-cache-dir` | - | いいえ | ユーザーキャッシュ + `xdperf/wasm` | WASM コンパイルキャッシュのディレクトリを指定します |
| `--count` | `-c` | 条件付き | - | TX worker のフレーム数上限を指定します（例：`1000`、`100k`、`1m`） |
| `--duration` | `-t` | 条件付き | - | パケットを送信する時間を指定します（例：`10s`、`1m`、`500ms`） |
| `--pps` | - | いいえ | 無制限 | 目標とする 1 秒あたりのパケット数を指定します（例：`100k`、`1m`） |
| `--parallelism` | `-l` | いいえ | `1` | 並列送信スレッド数を指定します |
| `--cpu-mode` | - | いいえ | `auto` | NUMA を考慮した CPU 固定を `auto`、`local`、`balanced`、`node:<N>`、または CPU リスト（例：`0,2,4,6`）で指定します |
| `--send` | `-s` | いいえ | `true` | 送信モードで実行します |
| `--recv` | `-r` | いいえ | `false` | 受信モードで実行します |
| `--swap-resp` | `--swap` | いいえ | `false` | 応答パケットの送信元と宛先を入れ替えます（エコーサーバー向け） |
| `--show-nic-stats` | - | いいえ | `false` | NIC レベルの統計を表示します |
| `--summary-json` | - | いいえ | 無効 | 最終統計を JSON ファイルへ書き出します |
| `--plugin` | `-p` | いいえ | `simpleudp.tinygo` | `<name>.<language>` 形式でプラグイン名を指定します |
| `--plugin-path` | `-P` | いいえ | `/usr/local/share/xdperf/plugins` | プラグインファイルを格納するディレクトリを指定します |
| `--plugin-language` | `-L` | いいえ | 自動検出 | プラグインの言語（`go`、`tinygo`、`c`）を指定します |
| `--plugin-config` | `--cfg` | いいえ | - | プラグイン設定を JSON 文字列で渡します |
| `--plugin-config-path` | `--cfgpath` | いいえ | - | JSON 設定ファイルのパスを指定します |
| `--debugmode` | `-D` | いいえ | `0` | デバッグ出力を指定します（0 は無効、1 以上は有効です） |
| `--infinite` | - | いいえ | `false` | 中断されるまで送信を続けます。プラグインがスケジュールを設定しない限り最高速で送信します |
| `--batch-size` | - | いいえ | `256`（veth で `cps` 付き TCP の場合は `8`） | システムコールのバッチサイズを調整します |
| `--otlp-endpoint` | - | いいえ | - | メトリクスを送信する OTLP gRPC エンドポイント（`host:port`）を指定します。空の場合は無効です |
| `--otlp-interval` | - | いいえ | `10s` | OTLP メトリクスの送信間隔を指定します |
| `--otlp-insecure` | - | いいえ | `false` | OTLP 送信に暗号化なしの平文 gRPC 接続を使います |
| `--otlp-attributes` | - | いいえ | - | 追加の OTLP リソース属性（`key=value,key=value`）を指定します |

## TCP および混合モード

TCP 送信には、`--plugin tcpflow.go` または `kind: "tcp_flow"` を返すプラグインを使います。
TCP のみの集合とパケットと TCP の混合集合は、同じ混合エンジンを共有します。
単独の `--tcp` とそのクライアント用フラグは廃止されました。
`--tcp-server` はプラグインや TX worker を使わずに受信と応答を行います。
ウィンドウ、MSS、RTO、IP ID、送信元ポートの既定値は [tcpflow.go の設定](../../plugins/tcpflow.go/README.md) を参照してください。

| オプション | 既定値 | 意味 |
|--------|---------|---------|
| `--tcp-flow-report` | 無効 | 各 TCP フローの最終記録を書き出す CSV パスを指定します。ポート再利用時は準備完了後に逐次書き出しを始め、それ以外の実行では終了時に書き出します |
| `--tcp-poll-interval` | `0` | 送信側専用です。フローを連続してポーリングする代わりに、TX 実行の間を worker 数 × 250us 以上 10ms 以下の指定した時間だけ待機します。最大値未満の接続レートで CPU 使用率を抑えられますが、接続の各段階がこの時間だけ待たされる可能性があり、`flows` を増やす必要があります（短い接続ではおおむね `cps` × 30 ms です）。すべての TCP バリアントに `cps` が必要で、パケットバリアントは含められず、`CAP_SYS_ADMIN` が必要です |
| `--tcp-server` | `false` | XDP レスポンダを有効にします。受信専用モードを暗黙に指定します |
| `--tcp-listen` | `:5201` | レスポンダの待ち受けアドレスを `[ip]:<port\|lo-hi>[,<port\|lo-hi>...]` で指定します。IP を省略すると任意の IPv4、`[::]:...` は任意の IPv6 になります。対象アドレス（省略時または `[::]` の場合は `--device` とその上に積層された bridge、bond、team マスター、VLAN、macvlan、ipvlan の各リンク）上で通信中のホスト TCP 接続（`ESTABLISHED`、`SYN_SENT`、`SYN_RECV`、`CLOSE_WAIT`、およびプロセスが所有中の終了処理中ソケット）が待ち受けポートを使っている場合は起動が失敗します。リストの範囲指定で通信中のポートを除外してください。所有プロセスのない終了処理中ソケット、`LISTEN` ソケット、`net.ipv4.ip_local_port_range` との重複については起動時の警告を確認してください。この積層リンクの走査では Open vSwitch ブリッジ配下のアドレス（`ovs-system` に接続されたデバイス）は見えず、`--tcp-tunnel` モードでは VXLAN、GENEVE、および下位デバイス未指定の GRE/IPIP トンネルの内側アドレスは検査しません |
| `--tcp-max-conns` | `262144` | レスポンダの LRU フローテーブルの大きさを指定します |
| `--tcp-sweep-after` | `max(65*rto, 2s)` | 通信がないまま残っている `SYN_RCVD`、`LAST_ACK`、`FIN_WAIT`、`TIME_WAIT` のエントリを回収します |
| `--tcp-ack-every` | `1` | 順序どおりのデータセグメント N 個ごと（1..255）に ACK を返します。PSH、FIN、順序外のセグメントには即座に ACK を返します |
| `--tcp-mss` | MTU に合わせた値（IPv4 は 1448、IPv6 は 1428） | レスポンダ専用です。広告する MSS を指定します（最小 64） |
| `--tcp-rto` | `200ms` | レスポンダ専用です。古いフローの保持期限を計算する基準時間を指定します |
| `--tcp-vlan-id` / `--tcp-vlan-pcp` | `0` / `0` | 外側 VID と、復元するタグの PCP を指定します。VID に 0 以外を指定すると、タグなしフレームへの応答にもタグを付けます（veth や RX オフロード向け）。VID が 0 のときは、`--tcp-tunnel` を指定しない限りタグ付きフレームをカーネルへ渡します |
| `--tcp-vlan-proto` | `802.1q` | 剥がれた外側タグを復元する際の TPID を `802.1q`（0x8100）または `802.1ad`（0x88a8）で指定します。`XDPERF_TCP_VLAN_PROTO` を含め大文字と小文字を区別しません。フレーム内に残っているタグは元の TPID と優先度をそのまま保ちます |
| `--tcp-tunnel` | `false` | QinQ、VXLAN、GENEVE、GTP-U、任意の対称キー付き GRE v0、IPIP/SIT、または単一ラベル MPLS の内側にある TCP 宛先に応答します。未対応のカプセル化形式はカーネルへ渡します |
| `--tcp-respond` | 無効 | レスポンダ専用です。単一セグメント応答モード `Q:R` を有効にします（リクエスト `Q` バイトごとに `R` バイトを返します。RFC 7323 Timestamps 用の 12 バイトを確保するため `1 <= R <= min(effective_mss - 12, 2048)` で、大文字小文字を区別しない `k`/`m`/`g` 接尾辞が使えます。リクエストは 1 つずつ処理し、`responses`、`response_bytes`、`resp_too_large`、`resp_retransmits`、`resp_wnd_suppressed` を報告します。これより大きい応答には `xdperf-sink -respond` を使ってください。カーネル TCP の相手と通信する veth 上や generic モードでは、`R` を最後のリクエストセグメントのペイロード長以下に保ってください。1 セグメントのリクエストなら `R <= Q` です。下記および [design_xdp_tcp.md](design_xdp_tcp.md) の 12 節を参照してください） |
| `--tcp-close-after` | `0` | レスポンダ専用です。N 回目に送出した応答へ `FIN` を相乗りさせます（`0..4294967295`、`0` は相手から閉じるまで維持、`--tcp-respond` が必須です）。こちらから閉じたフローは `--tcp-sweep-after` まで `TIME_WAIT` に留まるため、LRU の追い出しを起こさずに維持できる接続レートはおおむね `tcp-max-conns / sweep-after` が上限になります（下記参照） |
| `--tcp-respond-file` | 無効 | レスポンダ専用です。応答ペイロードとして送るちょうど `R` バイトの通常ファイルを指定します（読み込み前に `os.Stat` で検証します。既定は全ゼロで、`--tcp-respond` が必須です） |

オフロードされた S タグ（VID 100）とフレーム内に見える C タグ（VID 200）から成る QinQ では、`--tcp-server --tcp-tunnel --tcp-vlan-id 100 --tcp-vlan-proto 802.1ad` を指定します。
0 以外の VID と `--tcp-tunnel` を組み合わせると、レスポンダは異なる VID を持つ単独の C タグを内側タグとして扱えます。
veth ではどちらの外側プロトコルでも動作します。その他のデバイスでは、起動時に対応する RX オフロードが有効である必要があります。
`802.1q` の場合はログの `rx-vlan-hw-parse`（`ethtool -k` では `rx-vlan-offload`）を、`802.1ad` の場合は `rx-vlan-stag-hw-parse` を確認してください。
起動ログの `vlan_proto`、`infer_qinq`、`infer_qinq_reason` を確認します。
機能の検出に失敗した場合、レスポンダはこの推定を無効にします。
推定が無効なとき、2 枚のタグが両方見えているとき、または見えているタグが S タグだけのときは、外側 VID が一致しないフレームはカーネルへ渡され、`vlan_mismatch` が増えます。

推定が有効なとき、別の VLAN から届いた単独の C タグは、外側タグが剥がれた QinQ と見分けが付きません。
外側と内側の VID が同じ場合は、両方のタグをフレーム内に残してください。
`eth0.100.200` のような 2 段目の積層 VLAN に付いたアドレスでは、近隣解決が正常に機能していても ARP/NDP の警告が出ることがあります。
アドレスの確認対象が、デバイス自身とその直下の VLAN 子に限られるためです。

トンネル内の TCP では、`--tcp-listen` に内側の宛先 IP とポートを指定します。レスポンダは両方の外側 IP アドレスをフローの区別に使いますが、どちらのアドレスも待ち受けのフィルタ条件ではありません。
たとえば、`10.0.0.2` の VXLAN エンドポイントが `192.168.0.2:5201` 宛ての SYN を運ぶ場合は、`--tcp-listen 192.168.0.2:5201` を使います。
内側アドレスは外側のデバイスに付いていなくても構いません。L2 トンネルでは、レスポンダは内側の ARP と IPv6 ND をカーネルへ渡します。
これらに応答できるカーネルのトンネルインターフェースを用意するか、対向側に静的な近隣エントリを設定してください。
レスポンダが解析するトンネルは 1 層だけです。GRE の内側にある VXLAN のような入れ子トンネルはカーネルへ渡します。

GRE の応答ではキーをそのまま折り返すため、両方向で同じキーを使ってください。
Linux の ip6gre と ip6tnl は、8 バイトのカプセル化制限 Destination Options ヘッダを 1 つ含むことがあります。
チェックサム・ルーティング・シーケンスの各フラグが付いた GRE、外側 IPv4 のオプションや断片化、その他の外側 IPv6 拡張ヘッダは、待ち受けポート宛てであっても `XDP_PASS` になります。
最終統計と `--summary-json` の `tcp_server` 配下には、`vlan_mismatch` と `tunnel_unsupported` が含まれます。
後者は、内側 TCP ポートを照合する前の段階で、トンネルプロトコルまたは UDP トンネルポートを識別できた未対応のカプセル化形式を数えます。
`--tcp-tunnel` 指定時、XDP は各 SYN に対してヘッダ長に収まるよう広告 MSS を制限します。
MTU からヘッダ長を引いた残りが 64 バイト未満になる場合、レスポンダはその SYN を破棄して `mtu_drops` を増やします。
タイムスタンプの交渉後に、それ以外は正当な ACK でタイムスタンプが欠落していると `ts_missing` が増えます。
タイムスタンプオプションが重複している場合や長さが 10 以外の場合は、`bad_length` として計上します。

レスポンダは PPS なしの `--duration` を受け付け、`--swap-resp`、`--rx-device`、`--count`、`--infinite` を拒否します。
状態表示行は、`busy_drops` または `paws_drops` が増えたときに 1 秒あたりの増分を表示します。
`--tcp-respond` 指定時は、`responses`、`response_bytes`、`resp_retransmits`、`resp_too_large`、`resp_wnd_suppressed` の累積合計も 0 を含めて表示します。
最初の 2 つの合計は新しい応答を 1 回ずつ数え、再送は含めません。
`resp_wnd_suppressed` は、スケール適用後の受信ウィンドウが未確認応答より小さいために再送を見送った回数を数えます。
初回の応答は小さいウィンドウに対しても送出でき、このカウンタは増えません。

`--tcp-respond Q:R` と `--tcp-tunnel` を併用すると、有効な各トンネル種別の最悪ケースのオーバーヘッドに Timestamps を加えた値をもとに起動時に検査し、デバイスの MTU を超える種別名と、それぞれの種別で収まる最大の `R` を警告します。
実行時には、`R` と送出する TCP オプションの合計が相手の SYN MSS（省略時や不正な長さの MSS オプションを無視したときの既定値は IPv4 で 536、IPv6 で 1220）に収まり、かつ応答フレーム全体がデバイスの MTU に収まる必要があります。収まらない場合、そのセグメントは全体を受理したうえで応答を送らず、`resp_too_large` を計上します。
リクエストは 1 つずつ処理します。応答が未確認の間は新しいリクエストバイトを受理せず、`ack = rcv_nxt` を載せた未確認応答を再送します。応答がサイズ上限に収まる状態で、受理したセグメントが `Q` の境界をまたぐ場合は、その境界までのバイトだけを受理して確認応答を返します。これにより、まとめられたリクエストや合体したリクエストも相手の再送ごとに `Q` 単位で 1 つずつ応答します（追加の単一セグメントリクエスト 1 件につき相手の RTO おおむね 1 回分、複数セグメントのストリームでは高速再送および NewReno 回復ごとに 1 `Q` 進みます）。一方、各応答を待ってから次を送るクライアント（`response_bytes` を使う `tcpflow.go`、`xdperf-sink` の往復通信、`curl --http1.0`）には影響しません。
`Q` は 1 リクエストの大きさに合わせて設定してください。`Q` が 1 リクエストセグメントより小さいと、残りの部分は相手の再送を待つことになります。
順序外のデータには純粋な重複 ACK を返します（ただし `FIN_WAIT` のセグメントが応答データのみを確認し、`FIN+ACK` の再送を促す場合は除きます）。応答が未確認の状態で重複データと同乗した順序どおりの `FIN` を受けた場合は、未確認応答とこちらの `FIN` を合わせて返します。また、PAWS 棄却、チャレンジ ACK、`ack > snd_nxt` といった異常時の応答でも、応答またはこちらの `FIN` が未確認の間は裸の ACK ではなく未確認応答またはこちらの `FIN` を載せて返します。
`snd_una` より前の純粋な ACK は無視します。`ESTABLISHED` で `seq >= rcv_nxt` に届く純粋な ACK は、未確認応答をスケール後ウィンドウ `< R` の状態へ送出したか再送を見送った場合を除き再送を行いません（その場合は、ウィンドウを `>= R` へ開く最初の純粋な ACK で 1 回だけ再送します）。重複データ、`seq < rcv_nxt` のキープアライブ、および `FIN_WAIT` や `LAST_ACK` での純粋な重複 ACK は、スケール後ウィンドウが `>= R` のときに再送します（`resp_retransmits`）。
カウンタの加算は応答フレームの構築が完了するまで保留するため、構築に失敗しても既存フローの状態は変わらず、`build_errors` 以外のカウンタも変化しません。詳細は [design_xdp_tcp.md](design_xdp_tcp.md) の 12 節を参照してください。
応答はその場で構築します。リクエストを完了させたセグメントのフレームを `bpf_xdp_adjust_tail` で伸縮するため、`R` がそのセグメントのペイロード長を超える場合、受信バッファには `R - Q` ではなく `R` からその完了セグメントのペイロード長を引いた分の tailroom が必要です。物理 NIC の native XDP モードにおける受信バッファ（2 KiB またはページサイズ）や `BPF_PROG_RUN` の live frames には十分な余裕がありますが、generic XDP モードでの tailroom はドライバに依存します。また veth では、カーネルスタック（`curl` や `socat`）から送られたクローン済み TCP セグメントをカーネルがパケット長に合わせたバッファへコピーするため、tailroom は 64 バイト未満になります。利用可能な tailroom を超えて拡張しようとすると `build_errors` で失敗します（再送が偶然大きいバッファに入った場合のみ応答が届きます）。そのため、複数セグメントに分かれたリクエストでは `R <= Q` でも失敗することがあります（たとえば veth 上で `2k:1k` を指定し、最後のセグメントが 600 B を運ぶ場合などです）。カーネル TCP クライアントを使う veth 上や generic XDP モードでは、`R` を最後のリクエストセグメントのペイロード長以下（1 セグメントのリクエストなら `R <= Q`）に抑えるか、物理 NIC の native XDP を使うか、`xdperf-sink -respond` を使ってください。
veth または generic XDP モード（`--xdp-mode auto` で選択された場合も含みます）では、`R` が 64 バイトを超えると起動時に 1 回だけ警告を出します。
`--tcp-close-after` を使うと、完了した各接続はスイーパが `--tcp-sweep-after`（既定は `max(65*rto, 2s)`、`--tcp-rto 200ms` で `13s`、1 秒ごとに確認）後に回収するまで `TIME_WAIT` エントリとして残ります。そのため、LRU の追い出しを起こさずに維持できる接続レートはおおむね `tcp-max-conns / sweep-after` で制限されます（既定値では `262144 / 13s ≈ 20,165 CPS`、1 秒のスイープ間隔を含めると `262144 / (13s + 1s) ≈ 18,725 CPS` です。こちらから閉じる接続でより高い CPS を出すには、`--tcp-max-conns >= CPS * (sweep-after + 1s)` となるよう増やすか、`--tcp-sweep-after` を短くしてください）。

`--infinite` を使わない場合、明示的な `--count` はパケットと TCP を合わせた TX worker のフレーム数を制限します。SYN、データ、FIN、再送、プローブ、RST がすべて含まれます。
RX の応答フレーム、アイドル反復、構築失敗は予算を消費しません。
混合モードの `--count` 上限は最大 9223372036854775807 です。
`--duration` やシグナルに伴う drain、あるいは強制終了時に送る終了用フレームは、この回数上限の対象外です。
すべての TCP フローが先に完了すると、上限未満で実行を終了します。
フレーム上限に達した場合、送信側は 2×RTO だけ待機し、未完了のフローが残っていれば警告を出します。
この待機中にシグナルを受けると FIN による drain を開始します。drain 中に 2 回目のシグナルを受けると、開いているフローを RST でリセットします。
未完了のフローがあるだけでは終了ステータスは変わりません。
失敗したフロー、短い応答、相手側からの早期切断、および `--tcp-flow-report` の逐次書き出しでの記録欠落（`tcp.ringbuf_drops`）があると、非 0 で終了します。
有限の TCP のみの集合では `--count` も `--duration` も不要であり、TCP のみの `--duration` 実行には PPS も不要です。
0 バイト（無制限）のフローを含む場合は、`--count`、`--duration`、または `--infinite` が必要です。
パケットを含む集合では、`--count`、`--duration`、または `--infinite`（この場合 `--count` はパケット Diff プールの大きさになります）が必要です。パケットを含む `--duration` 実行には PPS が必要です。
`--infinite` は、SIGINT/SIGTERM を受けるかすべての TCP フローが完了するまで最高速で実行し（`--pps` は無視しますが、`cps` が設定されている場合は `--pps` を拒否します）、開いている TCP フローを正常に drain します。TCP のみの集合では `--count` を拒否します。
PPS は、何も送らない TCP の反復も含めて TX 反復回数を制限します。
混合モードでは `--rx-device` と `--swap-resp` を拒否します。
パケット Diff プールの大きさは従来どおり `min(count, 131072 × parallelism)` であり、`--count` を指定する場合は `--parallelism` 以上でなければなりません。
宛先、フロー数、目標バイト数、TCP の調整パラメータはプラグインが供給します。
パケット応答を計数するには `--recv` を使います。TCP 応答は常に処理されます。

CSV の列は `flow,src_port,state,tx_pkts,tx_data,tx_rtx,rx_pkts,rx_replies,bytes_acked` です。
`tx_pkts + rx_replies` は下流での損失が起きる前に XDP_TX へ渡したフレーム数を数え、`tx_data + tx_rtx` は再送を含むデータセグメント数を数えます。
UDP はこの記録には含まれません。詳細は [TCP ガイド](tcp_stream.md) を参照してください。

`base_packet`、カプセル化、タイムスタンプ、ペイロードパターン、およびフローごとの可変パラメータについては [混合トラフィックガイド](mixed_variants.md) を参照してください。
遅延 BPF ロードと起動コストについても同ガイドで説明しています。
[RX 診断表](tcp_stream.md#混合モードの-rx-診断) では、`rx_parse_failed`、`rx_port_outside`、`rx_tuple_mismatch`、`rx_neighbor`、`rx_other`、`rx_invalid_tcp` の各カウンタを説明しています。これらは分類であり、失われた応答の測定値ではありません。

## オプションの詳細

以下の回数、時間、PPS に関する制約は、プラグインを使うパケット送信モードおよび混合送信モードに適用されます。受信専用モードと TCP のみのモードには上記の規則が適用されます。

### `--device`、`-d`（必須）

パケットを送信するネットワークインターフェースを指定します。

```shell
sudo xdperf run --device eth0 --count 1000
```

### `--count`、`-c` / `--duration`、`-t`

フレーム数の上限または実行時間を指定します。明示的な `--count` と `--duration` は併用できません。
有限の TCP のみの集合では両方を省略できますが、パケットを含む集合ではどちらか一方が必要です。

`--count` は TX worker の合計フレーム数上限を指定します（混合 TCP ではそれより早く終了することがあります）。次の接尾辞が使えます。
- `k` は 1,000 を表します（例：`100k` = 100,000）。
- `m` は 1,000,000 を表します（例：`1m` = 1,000,000）。
- `g` は 1,000,000,000 を表します（例：`2g` = 2,000,000,000）。

接尾辞は大文字と小文字を区別しません。

注意：`--infinite` を指定した場合、`--count` は送信する総パケット数ではなく、パケットプール（パケットテンプレート）の数を指定します。

有限のパケットモードでは、合計数は worker 間で正確に保たれ、`--pps` を使う TCP および混合実行でも最終バッチの端数を含めて PPS バッチ全体で保たれます。
パケットのみの実行（TCP フローなし）では、SIGINT または SIGTERM を受けると予算を使い切る前でも直ちに停止し、最終統計とサマリには実際に送信したパケット数が表示されます。
このような実行で、BPF 実行に割り込む他のシグナルが発生しても合計数は変わりません。XDPerf は送信済みパケット数を読み取り、残りを続けて送信します。
こうした割り込みが起きるたびに、worker は次の実行へ入り直す間だけ一時停止します（veth では最大数十ミリ秒かかります）。
どの反復も中断（`XDP_ABORTED`）されない限り送信数は正確です。割り込みを受けた呼び出しでは中断された反復を送り直しますが、完了した呼び出しではそれらを消費済みとして数えます。
混合 TCP では、バッチの再試行を含めて BPF 内でフレーム予算を管理します。`--duration` やシグナルの drain および強制終了では、予算外で終了用フレームを送ることがあります（上記参照）。

```shell
# Send 100,000 packets
sudo xdperf run --device eth0 --count 100k

# Send 1 million packets
sudo xdperf run --device eth0 --count 1m

# Infinite mode: 10k packet pools, send continuously until Ctrl-C
sudo xdperf run --device eth0 --count 10k --infinite
```

`--duration` はパケットを送信する時間を指定します。Go の時間形式を使います（例：`10s`、`1m`、`500ms`）。

注意：集合にパケットバリアントが含まれる場合、`--duration` には `--pps` が必須です。
TCP のみの実行では、PPS なしで `--duration` を使えます。
PPS を指定した場合、CLI は引き続き時間と PPS から回数を算出します。反復なしの混合モードではそのフレーム上限を適用しますが、反復 TCP の `connections` を含む混合集合では、算出した回数をパケット Diff プールのサイズ決めにのみ使い、停止は `--duration` で行います。

パケットモードでの送信予算は `floor(PPS × 秒単位の時間)` パケットです。
この予算は worker とバッチへ分割しても保たれます。
予算が 0 パケットになる設定や、uint64 の範囲を超える設定は拒否されます。

```shell
# Send packets at 100k pps for 10 seconds
sudo xdperf run --device eth0 --duration 10s --pps 100k
```

制約：`--count` と `--duration` は同時に指定できません。

```shell
# Error: cannot specify both --count and --duration
sudo xdperf run --device eth0 --count 1000 --duration 10s
```

### `--pps`

目標とする 1 秒あたりのパケット数を指定します。`--count` と同じ接尾辞（`k`、`m`、`g`）が使えます。
指定しない場合、パケットは最高速で送信されます。

パケットのみの実行では、パケットを等間隔に配置します。複数の worker を使う場合、各 worker は共通のスケジュールから N 個おきのパケットを送信します。
worker は XDP プログラムの中で待機するため、低レートであっても 1 worker あたり CPU を 1 コア丸ごと消費します。スリープするのは間隔が 200 ms を超える場合だけです。
カーネルの RCU 猶予期間が完了できるように、各 worker はおよそ 1 秒に 1 回 `bpf_prog_run` の呼び出しを終えて新しい呼び出しに入り直します。worker ごとに時期をずらしてこれを行います。
呼び出しは、直後に約 0.4 ms 以上の間隔が続くパケットの直後で終了します（送出を検知した時点で 0.3 ms 以上残っている必要があります）。これにより、約 0.25 ms かかる更新処理の時間を吸収できます。スケジュールにそのような間隔がない場合、更新中に予定時刻を迎えたパケットは遅れて送出されます（連続して送出されるか、`late_policy: "shift"` の場合はスケジュール全体がずれます）。
呼び出しを実行中の worker が 1 つだけの場合（worker が 1 つの実行、または他の worker が長い間隔でスリープ中の場合）は、予備の CPU 上で動くヘルパースレッドを使って更新します。予備の CPU がないと、更新のたびに送信が 10 から 30 ms ほど止まります。
lazy preemption または full preemption が有効なカーネルでは、実行中にホスト上の他の処理が XDP dispatcher を書き換えると worker が停止します。これには XDP のアタッチやデタッチ、別の XDPerf 実行の開始や終了、`bpf_prog_run` へ繰り返し入る実行（`--infinite`）が含まれます。TCP 実行と混合実行が書き換えるのは開始時と終了時だけです（ただし `CAP_SYS_ADMIN` がない場合を除きます）。
2 つ以上の worker を使う実行では、パケットの予定時刻を過ぎているにもかかわらず約 20 ms のあいだ何も送出できていない worker（予定時刻から 15 から 25 ms 経過）が出ると、他の worker に即座に呼び出しを終了させて書き換えを完了させます。その間に予定時刻を過ぎたパケットは、まとめて遅れて送出されます。この動作が起きるたびに警告がログに記録され、サマリの `pacing.stall_reactions` が増えます。
アタッチ 1 回とデタッチ 1 回が続いた場合、パケットの遅延は 0.5 から 0.9 秒ではなく最大 31 から 41 ms に抑えられました（kernel 7.0 の veth 上で、ヘルパースレッド用の予備 CPU がある環境にて 2 から 8 worker、1000 pps で測定しました）。
2 つ目の書き換えがすでに待機している場合、書き換えが短い間隔で連続する場合、または予備 CPU がない場合は停止時間が長くなります（ヘルパースレッドを使わない検証用ビルドでは 54 から 71 ms でした）。
別のスケジュール付き XDPerf のように `bpf_prog_run` に長時間留まる別プロセスが存在すると、こちらの実行からはそのプロセスの呼び出しを終了させられないため、停止が 1 秒程度まで延びることがあります。こうしたカーネルでは、ホストあたり 1 つのスケジュール付き実行のみに対応します。
送信間隔の精度が重要なスケジュール付き実行の横では、XDP プログラムを変更したり別の XDPerf を起動したりせず、実行後に `pacing.late_max_ns` を確認してください。
実行は準備完了の約 100 ms 後に開始し、`bpf_prog_run` へ入るための余裕を確保します。
バーストやポアソン到着などのパターンを送るには、プラグインからスケジュールを返します。詳細は [Departure times](../../plugins/README.md#departure-times) を参照してください。
実際の送信間隔を確認する手順は [送信時刻の測定ガイド](tx_schedule_measurement.md) を参照してください。
TCP フローバリアントを含む実行は引き続きバッチ単位で送信し、そこでは `--pps` が TX 反復回数を制限します。

注意：パケットを含む集合では、`--pps` とともに `--count` または `--duration` が必要です。
有限の TCP のみの集合では、`--pps` だけを指定して TX 反復回数を制限できます。

```shell
# Send at 50,000 packets per second
sudo xdperf run --device eth0 --count 1m --pps 50k

# Maximum speed (no rate limit)
sudo xdperf run --device eth0 --count 1m

# Error: --pps alone is not allowed
sudo xdperf run --device eth0 --pps 100k  # requires --count or --duration
```

### `--parallelism`、`-l`

パケット送信に使う並列スレッド数を指定します。各スレッドは別々の CPU コアに固定されます。

制約事項は次のとおりです。
- 正の整数でなければなりません。
- 利用可能な CPU コア数を超えることはできません。
- `--count` は `--parallelism` 以上でなければなりません。

```shell
# Use 4 parallel threads
sudo xdperf run --device eth0 --count 100k --parallelism 4
```

無効な実行例は次のとおりです。
```shell
# Error: parallelism exceeds CPU count (on 8-core machine)
sudo xdperf run --device eth0 --count 100k --parallelism 16

# Error: count must be >= parallelism
sudo xdperf run --device eth0 --count 5 --parallelism 10
```

### `--cpu-mode`

並列送信スレッドをどの CPU コアに固定するかを制御します。既定（`auto`）では、XDPerf が NIC の NUMA ノードを検出し、そのノード上の CPU に worker スレッドを固定することで、マルチソケットサーバーでのノード間メモリアクセスを減らします。

明示的な CPU リストを使う場合を除き、どのモードでも選択される CPU 数は `--parallelism` で決まります。

| モード | 動作 |
|------|----------|
| `auto`（既定） | まず NIC のローカル NUMA ノードに固定し、`--parallelism` がローカル CPU 数を超える分は他のノードへ割り当てます |
| `local` | NIC のローカル NUMA ノードにのみ固定します。`--parallelism` がそのノードの CPU 数を超えるとエラーになります |
| `balanced` | すべての NUMA ノードへラウンドロビンでスレッドを分散します |
| `node:<N>` | NUMA ノード `N` 上の CPU に固定します（例：`node:1`）。ノードが存在しないか CPU 数が不足しているとエラーになります |
| `<cpu list>` | Linux の cpulist 形式で明示した CPU 集合に固定します（例：`0,2,4,6`、`8-15`）。同じ CPU を重複指定することはできず、`0,0` や `0-2,1` は拒否されます。この指定は `--parallelism` を上書きし、スレッド数は列挙した CPU 数になります |

注意：単一ノード（非 NUMA）システムの場合、または NIC が NUMA アフィニティを報告しない場合（`numa_node` = `-1`）、`auto` と `local` は先頭から `--parallelism` 個の CPU を使います。

NIC の NUMA ノードは次のコマンドで確認できます。

```shell
# NUMA node the NIC is attached to (-1 means no affinity / single-node system)
cat /sys/class/net/eth0/device/numa_node

# CPUs belonging to each NUMA node
lscpu | grep NUMA
# or
numactl --hardware
```

実行例は次のとおりです。

```shell
# Auto (default): pin to the NIC's local node
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite

# Force NIC-local node only (fails fast if the node has fewer than 8 CPUs)
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --cpu-mode local

# Pin to a specific NUMA node
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --cpu-mode node:1

# Explicit CPU list: parallelism is taken from the list (4 threads on CPUs 8,10,12,14)
sudo xdperf run --device eth0 --count 10k --infinite --cpu-mode 8,10,12,14

# Spread evenly across all nodes
sudo xdperf run --device eth0 --count 10k --parallelism 16 --infinite --cpu-mode balanced
```

### `--send`、`-s` / `--recv`、`-r`

送信モードと受信モードを制御します。既定では `--send` が有効で、`--recv` は無効です。

| モード | `--send` | `--recv` | 説明 |
|------|----------|----------|-------------|
| 送信のみ | `true`（既定） | `false`（既定） | パケットの送信のみを行います |
| 送信 + 受信 | `true` | `true` | パケットを送信し、受信したパケットも計測します |
| 受信のみ | `false` | `true` | サーバーモードとして受信トラフィックを計測します |

```shell
# Send only (default)
sudo xdperf run --device eth0 --count 1m

# Send and receive
sudo xdperf run --device eth0 --count 1m --recv

# Receive only (server mode)
sudo xdperf run --device eth0 --send=false --recv
```

### `--swap-resp`、`--swap`

有効にすると、応答パケットの送信元と宛先を入れ替えます。エコーサーバー構成で役立ちます。

```shell
sudo xdperf run --device eth0 --send=false --recv --swap-resp
```

### `--plugin`、`-p`

プラグイン名は `<name>.<language>` の形式で指定する必要があります。

| 形式 | 説明 |
|--------|-------------|
| `simpleudp.tinygo` | TinyGo 製のプラグインです（既定で、バイナリが小さくなります） |
| `simpleudp.go` | 標準 Go 製のプラグインです |
| `mixed.go` | パケットバリアントと TCP フローバリアントを混合する Go プラグインです |
| `vxlan.c` | TinyGo 形式のバッファ ABI を使う独立型 C プラグインです |

```shell
# Using TinyGo plugin (default)
sudo xdperf run --device eth0 --count 1000 --plugin simpleudp.tinygo

# Using Go plugin
sudo xdperf run --device eth0 --count 1000 --plugin simpleudp.go
```

### `--plugin-language`、`-L`

プラグインの言語を明示的に指定します。省略した場合は、プラグイン名の接尾辞から自動で判定されます。

ホストは `go` に対して Go アダプタを使い、`tinygo` や `c` を含むその他の言語にはバッファ ABI を使います。このフラグを明示する必要があるのは、プラグイン名から言語が判別できない場合か、自動判定を上書きしたい場合だけです。

```shell
# Explicit language specification
sudo xdperf run --device eth0 --count 1000 --plugin myplug --plugin-language go
```

### `--plugin-config`、`--cfg`

プラグイン設定を JSON 文字列として渡します。利用可能なパラメータはプラグインによって異なります。

プラグイン固有の設定項目については、[プラグイン開発ガイド](../../plugins/README.md#simpleudp-plugin-configuration) を参照してください。

### `--plugin-config-path`、`--cfgpath`

JSON ファイルからプラグイン設定を読み込みます。

```shell
# config.json:
# {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 9999}

sudo xdperf run --device eth0 --count 1m --cfgpath ./config.json
```

注意：`--plugin-config` と `--plugin-config-path` の両方を指定した場合は、`--plugin-config` が優先されます。

### `--summary-json`

`--summary-json result.json`（または `XDPERF_SUMMARY_JSON=result.json`）を指定すると、終了時に 1 つの JSON オブジェクトを書き出します。
クライアント、受信サーバー、`--tcp-server` のいずれでも動作します。
既存のファイルは上書きされ、親ディレクトリは事前に存在している必要があります。
`-` は標準出力の省略記法ではなく、そのままファイル名として扱われます。

```shell
sudo xdperf run --device eth0 --count 10k --summary-json result.json
sudo xdperf run --device eth0 --send=false --recv --summary-json receive.json
sudo xdperf run --device eth0 --tcp-server --duration 10s --summary-json tcp-server.json
```

すべてのカウンタとレートの値は、snake_case のキーを持つ JSON 数値です。
`elapsed_seconds` は終了処理完了までの実稼働時間（TCP の drain を含み、プラグインの初期化と JSON ファイルの書き出しを除く）を計測します。
`tx_packets`、`tx_bytes`、`rx_packets`、`rx_bytes`、`diff_errors`、`checksum_errors` は既存のパケット統計マップを使います。
`tx_pps`、`rx_pps`、`tx_bps`、`rx_bps` はそれぞれの `elapsed_seconds` にわたる平均値です。bps は 1024 ではなく 10 進のビット毎秒を使います。
カウンタの対象範囲は既存の統計と同じです。パケット TX には TCP フローのトラフィックを含まず、混合 RX は外側の UDP パケットを数えます。
TCP の回線上の合計バイト数は計測しません。

TCP フロークライアントでは、`tcp` に最終 TCP カウンタ（`flows`、`done`、`failed`、`retransmits`、`window_stalls`、ペイロードバイト数の `data_bytes_sent` など）が含まれます。
リクエスト/レスポンスの往復フローでは、`rounds_done`、`response_bytes`（応答で受信したバイト数）、`response_timeouts`、`short_responses`、`peer_closed_early` が追加されます。
応答タイムアウトはそのフローを失敗させ、短い応答や早期切断は実行全体を失敗させます。いずれの場合も、ファイルを書き出してから非 0 で終了します。
`tcp.started` は初回 SYN を構築した接続数を数え、`tcp.flows` は同時実行枠数を表します。
`tcp.target_cps` は要求された接続レート、`tcp.poll_interval_us` は `--tcp-poll-interval` の値を記録し、`tcp.port_reuses` は再利用ポートでの開始成功回数を数えます。
`tcp.start_dropped_*` カウンタは、遅延した worker、使用中の所有枠、隔離待機、上限付き走査制限、および既存接続向けに確保された処理枠を区別します。
`tcp.port_exhausted` は常に false のままです。反復実行はポート枯渇で停止する代わりに送信元ポートの隔離解除を待ちます。
`--tcp-flow-report` は、追い出された記録を 16 MiB の BPF ringbuf 経由で逐次書き出すことでポート再利用および 2 次元の複数送信元 IP グリッドに対応します（ringbuf のあふれは `tcp.ringbuf_drops` に報告され、CSV とサマリ JSON を書き出したあとに実行が失敗終了します）。
`tcp.reason`、`tcp.load_seconds`、`tcp.drain_linger_seconds`、`tcp.started_cps`、`tcp.established_cps`、`tcp.done_cps` は最終の接続レートログと一致します。
CPS は負荷投入期間の集計値を `load_seconds` で割った値であり、drain 中の確立や完了は含めません。
`mixed` には既存の振り分け、パケット/TCP 送信、RX 応答、および RX 診断のカウンタが含まれます。
`--tcp-server` では、`tcp_server` に最終カウンタ（`accepted`、`closed`、`closed_implicit`、`active`、受信ペイロードの `bytes`、`mtu_drops`、`ts_missing` など）が含まれます。
`--tcp-respond` を指定した場合にのみ、`responses`、`response_bytes`、`resp_too_large`、`resp_retransmits`、`resp_wnd_suppressed` が 0 を含めて追加されます。
このモードでは別の統計マップを使うため、最上位のパケットカウンタとレートは 0 になります。
`pacing` は、`--pps` またはプラグインスケジュールを使うパケットのみの実行に含まれます。`late_mean_ns` と `late_max_ns` は、XDP 内で各パケットを送出した時刻と予定時刻を比べた値であり、ドライバ、NIC、経路上の遅延は含みません。
`pacing.late_overflow` は遅延の合計が上限に達した場合（達成可能なレートを大きく超えた実行）にのみ出力され true になります。その場合、`late_mean_ns` は下限値になります。
`pacing.stall_reactions` は、停止した worker によって他の worker の呼び出しを終了させた回数を数えます（[`--pps`](#--pps) を参照してください）。0 より大きい場合、実行中にホストの XDP dispatcher が書き換えられたか worker が CPU を失っており、パケットが遅れて送出されています。
これは停止回数そのものではなく対処回数を数えるため、0 であっても妨害がなかった証明にはなりません。worker が 1 つの実行や、他の worker がスリープ中または終了済みの実行では対処が起きないためです。送信が止まったかどうかを確認するには `pacing.late_max_ns` を使います。
`nic` はパケットクライアントで `--show-nic-stats` を指定した場合に含まれ、最終ログと同じインターフェース全体のカウンタを持ちます。
該当しないセクションは省略されますが、含まれるセクション内の値が 0 のカウンタは出力されます。

ファイルは、処理された SIGINT/SIGTERM やコンテキストのキャンセルを含め、正常終了後に書き出されます。
失敗した TCP フロー、短い応答、相手側からの早期切断、逐次フローレポートの欠落（`tcp.ringbuf_drops`）がある場合でも、非 0 で終了する前にサマリを出力します。
初期化エラー、worker エラー、最終統計やレポートのエラーが発生した場合は JSON 出力を省略し、既存のファイルは変更しません。
SIGKILL やクラッシュではサマリを出力できません。
JSON 統計の読み取りまたはファイル書き出しに失敗すると非 0 の終了ステータスを返します。ファイル書き出しに失敗した場合は不完全なファイルが残ることがあります。

### `--show-nic-stats`

実行中に NIC レベルの統計を表示します。これらの統計には、同じインターフェース上の他のトラフィックが含まれる場合がある点に注意してください。

```shell
sudo xdperf run --device eth0 --count 1m --show-nic-stats
```

### `--debugmode`、`-D`

デバッグ出力レベルを設定します。

| レベル | 説明 |
|-------|-------------|
| `0` | デバッグ出力を無効にします（既定） |
| `1` 以上 | デバッグログを有効にし、基本のプログラムまたは `--tcp-server` のレスポンダのロードに失敗したときは verifier ログも出力します。`1` より大きい値を指定しても `1` と同じ動作になります |

```shell
sudo xdperf run --device eth0 --count 100 --debugmode 1
```

### `--infinite`

無限モードを有効にします。このモードでは、プラグインがスケジュールを返す場合はその時刻に従って、返さない場合は最高速でパケットを連続送信し、Ctrl-C（SIGINT）または SIGTERM を受けると直ちに実行を停止します。
TCP フローバリアントを含む実行（TCP のみまたは混合）では、1 回目のシグナルで代わりに drain を開始します。パケットバリアント、新規 TCP 接続、新規 TCP データを止め、開いている各 TCP フローは未確認データが確認され次第 FIN で閉じます。
最後のフローが閉じてから 2×RTO 後に実行が自動で終了します。
127 × RTO + 1 秒（RTO は最大の `rto_ms` で既定 200 ms のため約 26 秒）経過しても開いているフローが残っているか、2 回目のシグナルが届いた場合は、開いているフローを RST でリセットし、約 0.5 秒後に終了します。3 回目のシグナルを受けると直ちに終了します。
この方法でリセットされたフローは失敗として数えられるため、終了ステータスは 1 になります。

制約事項は次のとおりです。
- `--send` モード（既定で有効）が必要です。
- パケットバリアントを含む場合は、パケットプールの大きさを指定する `--count` が必要です。TCP のみの集合では `--count` が拒否されます。
- `--duration` とは併用できません。
- プラグインがスケジュールを設定しない場合は `--pps` が無視されます。プラグインのスケジュールはそのまま適用されて送信間隔を制御します（このとき `--pps` は拒否されます）が、TCP フローバリアントを含む集合ではスケジュール自体が拒否されます。`cps` を持つ TCP バリアントでも引き続き `--pps` は拒否されます。
- TCP モードおよび混合モードでは、すべての有限 TCP フローが完了すると途中で終了します。SIGINT/SIGTERM まで動かし続けるには、無制限の TCP フロー（`bytes: "0"`、`rounds: 0`、または `connections: 0`）を含めてください。

```shell
# Infinite mode with 10k packet pool and 4 parallel threads
sudo xdperf run --device eth0 --count 10k --parallelism 4 --infinite

# High-performance infinite mode with batch optimization
sudo xdperf run --device eth0 --count 10k --parallelism 8 --infinite --batch-size 256
```

### `--batch-size`

`bpf_prog_run` のシステムコールバッチサイズを調整します（無限モードと最高速モードに適用されます。`--pps` またはプラグインスケジュールを使うパケットのみの実行では常に 1 を使いますが、TCP 実行と混合実行ではこの設定値を保ちます）。veth 上ですべてのバリアントが `cps` 目標を持つ TCP フローの場合、フラッシュ中に開始時刻を迎えた接続が失われるため、既定値は 256 ではなく 8 になります。大きい値ほどシステムコールのオーバーヘッドが減りますが、遅延が増える場合があります。カーネルは 256 を超える値を拒否します。

| 値 | 説明 |
|-------|-------------|
| `256` | veth で `cps` 付き TCP を使う場合以外の既定値です。カーネルの上限値であり、高スループット向けに調整されています |
| `64` | 以前の既定値です。100G NIC ではコアあたりの pps が最大で約 17% 低くなります |
| `8` | veth で `cps` 付き TCP を使う場合の既定値です。`64` にすると大きな転送は約 15% 速くなりますが、短い接続には 2 倍の時間がかかります |
| `1` | システムコール 1 回につき 1 パケットを処理します（最小遅延になりますが、pps は大幅に下がります） |

```shell
# Use a smaller batch to reduce latency
sudo xdperf run --device eth0 --count 1m --batch-size 64

# Combined with infinite mode for maximum throughput
sudo xdperf run --device eth0 --count 10k --infinite --batch-size 256 --parallelism 8
```

### `--otlp-endpoint` / `--otlp-interval` / `--otlp-insecure` / `--otlp-attributes`

実行時の統計を OTLP/gRPC 経由で OpenTelemetry Collector に送信します。
`--otlp-endpoint` を指定したときだけ有効になります。指定しない場合、OTel SDK のコードは一切動かず、以前の版と同じ動作になります。メトリクスの送信は、送信モードと受信モードのどちらでも動作し、終了時に最終の累積値がフラッシュされます。

送信されるメトリクスは次のとおりです（すべて単調増加する累積合計です。レートは PromQL の `rate()` などを使ってバックエンド側で計算します）。

| メトリクス | 単位 | 属性 | 取得元 |
|--------|------|------------|--------|
| `xdperf.packets` | `{packet}` | `network.io.direction` = `transmit` / `receive` | XDP の TX/RX 統計マップから取得します |
| `xdperf.bytes` | `By` | `network.io.direction` = `transmit` / `receive` | XDP の TX/RX 統計マップから取得します |
| `xdperf.errors` | `{error}` | `error.type` = `diff` / `checksum` | XDP の TX 統計マップから取得します |
| `xdperf.mixed.rx` | `{packet}` | `reason` = `parse_failed`、`port_outside`、`tuple_mismatch`、`neighbor`、`other`、`invalid_tcp` | 混合 RX 診断から取得します。混合モードが選択された後にのみ登録されます |
| `xdperf.tcp_server.connections` | `{event}` | `event` = `accepted` / `closed` | 接続の確立と終了の回数から取得します |
| `xdperf.tcp_server.errors` | `{error}` | `error.type` = `build_errors` / `mtu_drops` / `ts_missing` / `resp_too_large` / `resp_wnd_suppressed` | SYN-ACK や ACK を含む応答構築の失敗、MTU 不足による SYN 破棄、交渉済みタイムスタンプの欠落を記録します。`--tcp-respond` 指定時のみ、上限を超える応答と受信ウィンドウ不足で見送った再送が加わります |
| `xdperf.tcp_server.responses` | `{response}` | なし | `--tcp-respond` で送信した新しい応答の数です |
| `xdperf.tcp_server.retransmits` | `{segment}` | なし | `--tcp-respond` で再送した応答セグメントの数（`resp_retransmits`）です |
| `xdperf.tcp_server.bytes` | `By` | `network.io.direction` = `receive` / `transmit` | 受信した TCP ペイロード（`bytes`）と、`--tcp-respond` 指定時の応答ペイロード（`response_bytes`）です |
| `xdperf.nic.packets` | `{packet}` | `network.io.direction` = `transmit` | `/sys/class/net/<dev>/statistics/tx_packets` から取得します |
| `xdperf.nic.dropped` | `{packet}` | `network.io.direction` = `transmit` | `/sys/class/net/<dev>/statistics/tx_dropped` から取得します |

`xdperf.packets`、`xdperf.bytes`、`xdperf.errors` はパケットエンジンのマップを読み取るため、TCP エンジンのフレームや ACK 済みバイト数は含みません。

`--tcp-server` 指定時、XDPerf はパケットエンジンのメトリクスを省略し、全 CPU の `tcp_srv_stats_map` を合計します。
`xdperf.tcp_server.*` を送信するのはこのモードだけです。`event` を横断して合計すると確立と終了の両方が数えられるため、開いて閉じた接続 1 本につきイベントが 2 つ加算されます。
最終 JSON サマリと同様に、`closed` にはスイーパが回収した `LAST_ACK` と `FIN_WAIT` のフロー（`closed_implicit`）が含まれます。
再送は `xdperf.tcp_server.retransmits` を増やし、応答数や送信ペイロードバイト数には加算しません。

NIC メトリクスはすべてのモードで利用でき、同じインターフェース上の他のトラフィックを含む場合があります（`--show-nic-stats` と同じ注意点です）。リソース属性には `service.name=xdperf`、`service.version`、`host.name`、`network.interface.name`、`xdperf.mode`（`client` / `server` / `both`）に加え、`--otlp-attributes` で指定した項目が含まれます。

Collector に到達できない場合でもトラフィック生成は止まりません。エクスポータは遅延接続を行い、送信に失敗しても警告をログに出して次の間隔で再試行します。また終了時のフラッシュは 5 秒のタイムアウトで制限されます。

```shell
# Export metrics every 10s to a local collector (plaintext gRPC)
sudo xdperf run --device eth0 --count 1m \
  --otlp-endpoint localhost:4317 --otlp-insecure

# Tag a benchmark run for later lookup in Grafana
sudo xdperf run --device eth0 --duration 60s --pps 1m \
  --otlp-endpoint collector.example.com:4317 \
  --otlp-interval 5s --otlp-attributes test.run.id=run42,site=lab1
```

検証用の簡易ローカル Collector は次のように起動できます（受信したメトリクスをログに出力します）。

```shell
docker run --rm --network host \
  -v $(pwd)/otelcol.yaml:/etc/otelcol/config.yaml \
  otel/opentelemetry-collector:latest
```

```yaml
# otelcol.yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
```

### 送信パケットのキャプチャ（xdp-ninja）

`xdperf run` は XDP 経由で送信するため、自身では pcap を書き出しません。生成したトラフィックをキャプチャするには、[xdp-ninja](https://github.com/takehaya/xdp-ninja) を使います。これは XDP 時点で非侵襲にアタッチできるキャプチャツールであり（XDPerf 側の変更も実行時コストも不要です）、tcpdump の cBPF とは違って GTP-U、VXLAN、MPLS、SRv6 などのカプセル化された内側ヘッダまでたどって処理できます。

```shell
# While `xdperf run` is sending on eth0, in another terminal:
sudo xdp-ninja -i eth0 -w capture.pcap

# Or pipe straight into tcpdump, filtering on the inner GTP-U headers:
sudo xdp-ninja -i eth0 "eth/ipv4/udp/gtp/ipv4/udp" | tcpdump -n -r -
```

DSL フィルタの構文とキャプチャモードの全容については、[xdp-ninja README](https://github.com/takehaya/xdp-ninja) を参照してください。

## オプション制約の一覧

以下はプラグイン送信時の制約です。TCP およびレスポンダの例外は [TCP および混合モード](#tcp-%E3%81%8A%E3%82%88%E3%81%B3%E6%B7%B7%E5%90%88%E3%83%A2%E3%83%BC%E3%83%89) にまとめています。

| 制約 | 説明 |
|------------|-------------|
| `--device` が必須です | 有効なネットワークインターフェースを指定する必要があります |
| `--count` または `--duration` が必要です | パケットを含む集合ではどちらか一方が必要です。有限の TCP のみの集合では両方を省略できます。両方を明示的に組み合わせることはできません |
| `--duration` には `--pps` が必要です | パケットを含む集合では必須です。TCP のみの集合では任意です |
| `--pps` には `--count` または `--duration` が必要です | パケットを含む集合では実行の上限指定が必要です |
| `--count` >= `--parallelism` | 合計パケット数はスレッド数以上でなければなりません |
| `--parallelism` <= CPU コア数 | 利用可能な CPU コア数を超えることはできません |
| `--cpu-mode local`/`node:<N>` はノードの CPU 数に収める必要があります | `--parallelism` は対象 NUMA ノードの CPU 数を超えてはいけません |
| `--cpu-mode <cpu list>` は `--parallelism` を上書きします | スレッド数は列挙した CPU 数になります |
| `--cpu-mode <cpu list>` には各 CPU を 1 回だけ指定します | 同じ CPU を重複指定できません。範囲の重なり（`0-2,1`）も不可です |
| プラグイン名の形式を守る必要があります | `--plugin-language` を指定しない限り `<name>.<language>` 形式でなければなりません |
| プラグインのスケジュールは `--pps` と `--duration` と併用できません | レートはスケジュールで決まります。実行の上限を `--count` で指定するか、`--infinite` を使ってください |
| `--infinite` と `--count` の関係に注意が必要です | パケットを含む集合ではパケットプールの大きさとして `--count` が必要です。TCP のみの集合では `--count` が拒否されます |
| `--infinite` では `--duration` を使えません | 無限モードでは実行時間を指定できません |
