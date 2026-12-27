# XDPerf ドキュメント構成

<!--
各項目は「- [タイトル](パス) | 概要」の形式で書く。
Part、章、項目は docs/OUTLINE.en.md と同じ順に並べ、同じ位置の項目が同じページの日本語版と英語版に対応するようにする。
日本語版と英語版で同じ位置にある項目は、docs/ja/ または docs/en/ に続くパスを同じにする（例: docs/ja/tips.md と docs/en/tips.md）。ビルダーは、ビルド時にこの部分が一致するかを確認する。
一方の言語にしかないページについては、サイトでは、対応するページの代わりにもう一方の言語のページへのリンクが表示される。
-->

[はじめに](docs/ja/README.md)

## Part 1: 使い方

- [CLI リファレンス](docs/ja/cli.md) | `run`、`probe`、`check` のオプション、環境変数、送受信モード
- [TCP ストリームの送信](docs/ja/tcp_stream.md) | `tcpflow.go` で XDP から TCP 接続を確立する手順、XDP レスポンダ、接続の繰り返し、往復通信
- [パケットと TCP フローの混合送信](docs/ja/mixed_variants.md) | `mixed.go` のサンプル、SDK での応答の記述方法、TCP のひな型、トンネル、終了条件
- [OTLP によるメトリクスの送信](docs/ja/otlp_metrics.md) | 統計情報を OpenTelemetry Collector に送るための設定、メトリクスの一覧、Prometheus と Grafana への接続
- [送信時刻の測定](docs/ja/tx_schedule_measurement.md) | 期待する結果と見る値、測定方法の選び方、2 台での `bench_pacing.sh`、自作スケジュールの確認、ConnectX-7 での測定例
- [トラブルシューティングと性能チューニング](docs/ja/tips.md) | パケットが送信されない原因、virtio-net と ice での調整、NUMA、XDP のアタッチモード、veth のマルチキュー

## Part 2: 設計

- [eBPF/XDP プログラムの構成](docs/ja/src_architecture.md) | `src/` のファイル構成、Diff によるパケット生成、BPF マップ、verifier への対策
- [XDP TCP ストリームモードの設計](docs/ja/design_xdp_tcp.md) | TCP の状態機械、送受信プログラム、XDP レスポンダ、レビューを受けて修正した点
- [パケットと TCP フローの混合バリアント](docs/ja/design_mixed_variants.md) | JSON の互換性、BPF の送信側と受信側の構成、統計情報と送信記録
- [TCP フローのひな型とカプセル化](docs/ja/design_tcp_flow_template.md) | フィールドの所有権、修正表、受信側での照合、段階ごとの測定記録
- [混合モードの起動時間の短縮](docs/ja/design_mixed_startup.md) | 起動時間を短縮するための設計、測定で判明した性能の回帰とその修正、最終結果
- [C の共有ヘッダからの Go 定義の生成](docs/ja/design_c_to_go_shared_defs.md) | BTF からの型生成、レイアウトの照合、VXLAN プラグインへの適用
- [送信時刻のスケジュールの設計](docs/ja/design_tx_schedule.md) | 送信間隔の表、worker への分配、`BPF_PROG_RUN` の呼び直し、XDP dispatcher の書き換えによる停止への対策

## Part 3: ベンチマーク

### 1. 実機と仮想デバイスでの性能

- [100G NIC 実機での片方向と往復のスループット](docs/ja/benchmark_realnic.md) | 送信コア数とフレーム長を変えた測定、再現手順、kernel 7.2 での追試
- [ConnectX-7 400G での実測（M3）](docs/ja/benchmarks/m3-realnic/README.md) | UDP、TCP、CPS の測定結果と既知の制約
- [veth と netkit での送出性能の比較](docs/ja/benchmarks/netkit-and-veth-io/README.md) | 8 種類の送出機構の比較、veth と netkit の比較、測定時の推奨構成

### 2. 設計資料で使用した測定データ

- [混合モードの起動時間の集計](docs/ja/benchmarks/mixed-startup/README.md) | 起動時間を短縮する変更の前後を比較した集計結果と検算用スクリプト
- [TCP の追加機能を使わない場合の性能比較](docs/ja/benchmarks/tcp-flow-payload/README.md) | 段階 4 の変更前後で既存の経路の性能を比較した集計結果
- [受信時のトンネル解析の比較](docs/ja/benchmarks/tcp-rx-tunnels/README.md) | 段階 3 で追加した受信時のトンネル解析の性能比較と機能検証
- [Cilium Datapath Plugin の検証データ（段階 6）](docs/ja/benchmarks/stage6-cilium/README.md) | VXLAN の共有定義を外部の観測側と照合したデータ
