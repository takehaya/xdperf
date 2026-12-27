<div class="docs-home">
<div class="docs-hero">

<img src="../website/logo.png" width="240" alt="">

# XDPerf <span>ドキュメント</span>

XDPerf は XDP（eXpress Data Path）からパケットを送信するトラフィックジェネレータです。DPDK は使わず、Go で書かれた単一のバイナリで動作します。
WebAssembly プラグインで、UDP パケットの送信やトンネル経由の送信のほか、実際に TCP 接続を確立してデータを送信するフローも指定できます。

[インストール](#インストール)
[CLI リファレンス](cli.md)

</div>

## 最初に読むページを選ぶ

<div class="guide-grid">

- <i class="fa fa-exchange" aria-hidden="true"></i> [TCP ストリームを送信する](tcp_stream.md)\
  `tcpflow.go` で XDP から TCP 接続を確立し、XDP レスポンダで応答します。
- <i class="fa fa-random" aria-hidden="true"></i> [パケットと TCP フローを混ぜて送信する](mixed_variants.md)\
  `mixed.go` を使って、1 回の実行で UDP パケットと TCP フローを送信します。
- <i class="fa fa-line-chart" aria-hidden="true"></i> [メトリクスを OTLP で送る](otlp_metrics.md)\
  実行中に送受信の統計情報を OpenTelemetry Collector に送ります。
- <i class="fa fa-tachometer" aria-hidden="true"></i> [実機で性能を確かめる](benchmark_realnic.md)\
  100G NIC で片方向と往復のスループットを測定した結果と、同じ測定を行う手順を紹介します。

</div>
</div>

## インストール

あらかじめ `jq` をインストールしてください。
スクリプトは、XDPerf の最新版または `--version` で指定したバージョンを `/usr/local/bin` に、プラグインを `/usr/local/share/xdperf/plugins` にインストールします。

```shell
# 最新のリリース
curl -fsSL https://raw.githubusercontent.com/takehaya/xdperf/main/scripts/install_xdperf.sh | sudo bash

# バージョンを指定する
curl -fsSL https://raw.githubusercontent.com/takehaya/xdperf/main/scripts/install_xdperf.sh | sudo bash -s -- --version vX.Y.Z
```

`vX.Y.Z` は、[リリースの一覧](https://github.com/takehaya/xdperf/releases) から選んだバージョンに置き換えます。

ソースからビルドする手順は、リポジトリの README の [For Developers](../../README.md#for-developers) にあります。

## コマンド

| コマンド | 説明 |
|---------|------|
| `run` | トラフィックを生成する（送信または受信） |
| `probe` | ネットワークデバイスが XDP に対応しているか調べる |

```shell
# デバイスが XDP に対応しているか確認する
sudo xdperf probe --device eth0

# 既定のプラグイン simpleudp.tinygo で 10,000 パケットを送信する
sudo xdperf run --device eth0 --count 10k

# 4 スレッド、100k pps で 30 秒間送信する
sudo xdperf run --device eth0 --duration 30s --pps 100k --parallelism 4

# 受信のみを行う
sudo xdperf run --device eth0 --send=false --recv
```

オプションの一覧は [CLI リファレンス](cli.md) を参照してください。
プラグインの作り方は [プラグイン開発ガイド（英語）](../../plugins/README.md) を参照してください。

<div class="docs-home">

## ガイドの一覧

### 使い方

- [CLI リファレンス](cli.md)
- [TCP ストリームの送信](tcp_stream.md)
- [パケットと TCP フローの混合送信](mixed_variants.md)
- [OTLP によるメトリクスの送信](otlp_metrics.md)
- [送信時刻の測定](tx_schedule_measurement.md)
- [トラブルシューティングと性能チューニング](tips.md)

### 設計

- [eBPF/XDP プログラムの構成](src_architecture.md)
- [XDP TCP ストリームモードの設計](design_xdp_tcp.md)
- [パケットと TCP フローの混合バリアント](design_mixed_variants.md)
- [TCP フローのひな型とカプセル化](design_tcp_flow_template.md)
- [混合モードの起動時間の短縮](design_mixed_startup.md)
- [C の共有ヘッダからの Go 定義の生成](design_c_to_go_shared_defs.md)
- [送信時刻のスケジュールの設計](design_tx_schedule.md)

### ベンチマーク

- [100G NIC 実機での片方向と往復のスループット](benchmark_realnic.md)
- [ConnectX-7 400G での実測（M3）](benchmarks/m3-realnic/README.md)
- [veth と netkit での送出性能の比較](benchmarks/netkit-and-veth-io/README.md)

### 設計資料で使用した測定データ

- [混合モードの起動時間の集計](benchmarks/mixed-startup/README.md)
- [TCP の追加機能を使わない場合の性能比較](benchmarks/tcp-flow-payload/README.md)
- [受信時のトンネル解析の比較](benchmarks/tcp-rx-tunnels/README.md)
- [Cilium Datapath Plugin の検証データ（段階 6）](benchmarks/stage6-cilium/README.md)

</div>

[English documentation](../en/README.md)
