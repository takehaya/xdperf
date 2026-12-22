# 送信時刻の測定ガイド

`--pps` とプラグインの `schedule` が、期待どおりの時刻に送っているかを確かめる手順をまとめる。
送信の仕組みは [送信時刻のスケジュール](design_tx_schedule.md)、設定方法は [Departure times](../../plugins/README.md#departure-times) を参照する。

## 何を期待し、何を測るか

| 確かめたいこと | 期待する結果 | 見る値 |
|---|---|---|
| `--pps` が等間隔で送る | 間隔の中央値が `10^9 / pps` ns になり、塊ができない | `gap_p50_ns`、`max_per_10ms` |
| 各パケットが予定時刻に出る | 予定時刻とのずれが、目的の試験で許せる範囲に収まる | `err_p50_ns`、`err_p99_ns`、`err_max_ns` |
| バーストやポアソンの形が保たれる | 間隔のばらつきが理想値に近い | `gap_cv` と `ideal_cv` |
| 指定した `--pps` に届く | 上限までは 1.0 に近い。上限を超えると下がる | `achieved` |
| worker を増やしても崩れない | ずれが同程度で、上限が上がる | worker 数ごとの上の各値 |
| 以前の版より改善した | 同じ条件で塊とずれが減る | `base` と `new` の行 |

合否の線引きは用途で決める。
たとえばキューの深さを調べる試験では、`err_p99_ns` が調べたいバーストの長さより十分小さい必要がある。

次のことは、この測定では分からない。

- 受信側の装置やアプリケーションの処理性能
- TCP フローを含む実行の送信間隔（スケジュールの対象外）
- パケット長や diff の内容による違い（スクリプトは 64 B の UDP に固定）

## 測り方を選ぶ

| 方法 | 必要なもの | 分かること |
|---|---|---|
| [examples/tx-schedule](../../examples/tx-schedule/) | Linux 1台 | 送信の形が正しいか。CI でも実行する |
| [scripts/bench_pacing.sh](scripts/bench_pacing.sh) | 直結した2台 | 実 NIC での精度と、`--pps` の上限 |
| `xdperf-gap` を直接使う | 任意 | 自作の `schedule` の確認 |

veth の結果はソフトウェア時刻によるもので、CPU の混雑にも左右される。精度の値としては使わない。

## 2台で測る

### 準備

- 送信側の root から受信側へ、鍵で SSH できること
- 受信側で、パスワードなしの `sudo` が使えること
- 測定するリンクが専用で、SSH は別の NIC を通ること
- 送信側 NIC が mlx5 であること（`rate` が `tx_packets_phy` を読むため）
- NIC の時刻を使うには、受信側のカーネルが 6.3 以降で、ドライバが XDP の受信時刻に対応していること

### 実行

```bash
make build

# 短い試験
sudo RX_HOST=rx.example TX_DEV=eth1 RX_DEV=eth1 DST_MAC=02:00:00:00:00:02 \
  GAP_PPS=100000 GAP_WORKERS=1 RATE_PPS=10000000 RATE_WORKERS=8 ROUNDS=1 \
  ./docs/ja/scripts/bench_pacing.sh

# 全条件（既定では各条件3回）
sudo RX_HOST=rx.example TX_DEV=eth1 RX_DEV=eth1 DST_MAC=02:00:00:00:00:02 \
  ./docs/ja/scripts/bench_pacing.sh
```

短い試験の `gap.csv` で、`clock` が `hw`、`status` が `ok` になることを確認してから、全条件を測る。
別の版と比べるときは、そのバイナリを `XDPERF_BASE` に渡す。

| 変数 | 既定値 | 内容 |
|---|---|---|
| `XDPERF_BASE` | なし | 比較する別ビルドの `xdperf` |
| `TESTS` | `gap rate` | 実行する測定 |
| `ROUNDS` | `3` | 各条件の回数。ばらつきを示すなら 5 以上にする |
| `CPU_MODE` | `auto` | `xdperf --cpu-mode` に渡す値 |
| `GAP_PPS`、`GAP_WORKERS` | スクリプト参照 | 間隔を測る条件。`GAP_PPS` は 10^9 を割り切る値にする |
| `PATTERN_PPS` | `100000` | バーストとポアソンの平均レート |
| `RATE_PPS`、`RATE_WORKERS` | スクリプト参照 | 上限を調べる条件 |
| `KEEP_RAW` | `1` | 全パケットの到着時刻を `raw/` に残す |

`rate` は測定リンクに最大レートで流す。
受信側では宛先が UDP 5678 番のパケットだけを破棄し、ほかの通信は通す。
NIC の受信時刻の設定は測定中だけ変え、終了時に戻す。

### 出力

条件と環境は `env.txt`、`ok` 以外の行は `not-ok.txt` にも残る。

`gap.csv` の主な列を示す。

| 列 | 内容 |
|---|---|
| `xdp_late_mean_ns`、`xdp_late_max_ns` | XDP が送信を決めた時点の遅れ。`xdperf` 自身の記録 |
| `clock` | `hw` は NIC の受信時刻、`sw` は XDP が動いた時刻 |
| `arrived`、`missing_ts` | 記録した数と、NIC の時刻がなかった数 |
| `gap_p1_ns` … `gap_max_ns` | 到着間隔の分布 |
| `gap_cv`、`ideal_cv` | 間隔の変動係数（標準偏差 ÷ 平均）。実測と理想 |
| `max_per_10ms` | 任意の 10 ms に届いた最大数 |
| `err_p50_ns`、`err_p99_ns`、`err_max_ns` | 予定時刻とのずれの絶対値 |
| `clock_ppm` | 送受信の時計の速さの差 |

ずれは、到着時刻と予定時刻の関係を直線で近似し、直線からの差を中央値で補正して求める。
2台の時計の速さの差と一定の遅延は、この近似で除かれる。そのため、全体が一様に遅れても値には出ない。
パケットが1個でも失われると予定時刻と対応が取れないため、空欄になる。

`rate.csv` の `achieved` は、実際の pps を指定した pps で割った値である。
`avg_frame` は FCS を含む平均フレーム長で、68 になる。

| `status` | 意味 |
|---|---|
| `lost` | 届いた数が送った数と違う。受信側が追いついていない可能性がある |
| `paused` | 受信側から PAUSE が届き、送信が抑えられた。`ethtool -A <IF> rx off tx off` で止められる |
| `no_tx`、`exited_early`、`exit_N` | 送信に失敗した。`logs/` を確認する |

## 自作のスケジュールを確かめる

受信側で `xdperf-gap` を起動してから送る。`-count` の数が届くと終了し、CSV を1行出力する。

```bash
xdperf-gap -header
sudo xdperf-gap -dev eth1 -count 100000 \
  -schedule '{"pattern": "burst", "burst_size": 32, "gap_ns": 1000, "idle_ns": 500000}'
```

`-schedule` には `simpleudp.go` の `schedule` と同じ JSON を渡す。
`gaps_ns` を直接返すプラグインでは、`{"pattern": "gaps", "gaps_ns": [...]}` とする。
自分で集計する場合は、`-raw <file>` で全パケットの到着時刻を保存する。
