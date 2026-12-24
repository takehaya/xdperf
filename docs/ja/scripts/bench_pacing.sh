#!/bin/bash
# docs/ja/scripts/bench_pacing.sh
# 2台のホストで、送信時刻の精度 (gap) と、指定した --pps に届くか (rate) を測る。
# 送信ホストで root 実行する。測る内容、期待する結果、使い方は
# docs/ja/tx_schedule_measurement.md を参照。
set -euo pipefail

: "${RX_HOST:?}" "${TX_DEV:?}" "${RX_DEV:?}" "${DST_MAC:?}"
REPO_ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
XDPERF_BIN="${XDPERF_BIN:-$REPO_ROOT/out/bin/xdperf}"
XDPERF_BASE="${XDPERF_BASE:-}" # 比較する別ビルドの xdperf。空なら省略
# 受信ホストへ送って `check timing` を実行する xdperf
XDPERF_RX="${XDPERF_RX:-$XDPERF_BIN}"
PLUGIN_PATH="${PLUGIN_PATH:-$REPO_ROOT/out/bin}"
SRC_IP="${SRC_IP:-192.168.20.2}"
DST_IP="${DST_IP:-192.168.20.1}"
CPU_MODE="${CPU_MODE:-auto}"
# 受信ホストへの SSH と、受信ホストで root になるコマンド。受信ホストの一時ファイルは RX_DIR に置く
RX_SSH="${RX_SSH:-ssh -o BatchMode=yes}"
RX_SUDO="${RX_SUDO-sudo -n}" # 受信側に root で入るなら空にする
RX_DIR="${RX_DIR:-/tmp}"
TESTS="${TESTS:-gap rate}"
ROUNDS="${ROUNDS:-3}"

# gap: 到着間隔の精度
GAP_PPS="${GAP_PPS:-1000 10000 100000 1000000 5000000}" # 10^9 を割り切る値にする
GAP_WORKERS="${GAP_WORKERS:-1 4}"
GAP_SECONDS="${GAP_SECONDS:-5}"
GAP_MAX_PACKETS="${GAP_MAX_PACKETS:-4000000}" # check timing の上限は 4194304
KEEP_RAW="${KEEP_RAW:-1}"
GAP_CLOCK="${GAP_CLOCK:-auto}" # check timing の --clock。NIC が XDP に時刻を渡さないときは sw にする
PATTERN_PPS="${PATTERN_PPS:-100000}" # バーストとポアソンの平均レート (1000000 未満)

# rate: 指定した --pps に届くか
RATE_PPS="${RATE_PPS:-1000000 5000000 10000000 20000000 50000000 100000000}"
RATE_WORKERS="${RATE_WORKERS:-1 4 8 16}"
RATE_WARMUP="${RATE_WARMUP:-1}" # 送信開始を確認してから待つ秒数
RATE_SECONDS="${RATE_SECONDS:-5}"

OUT="${OUT:-pacing-$(date +%Y%m%d-%H%M%S)}"
WASM_CACHE="${WASM_CACHE:-$OUT/wasm-cache}"
RXTOOL=$RX_DIR/xdperf-gap.$$
RXRAW=$RX_DIR/xdperf-gap.$$.raw
GEN='' RXPID=''

die() { echo "エラー: $*" >&2; exit 1; }
rx() { $RX_SSH "$RX_HOST" "$@"; }

cleanup() {
    trap - EXIT
    [ -z "$GEN" ] || gen_stop || true
    [ -z "$RXPID" ] || rx_end 2>/dev/null || true
    rx "$RX_SUDO rm -f $RXTOOL $RXRAW" 2>/dev/null || true
}
trap cleanup EXIT
trap '' PIPE
trap 'exit 130' INT TERM

# ---- 事前確認 ----
[ "$(id -u)" = 0 ] || die "root で実行してください"
for b in "$XDPERF_BIN" "$XDPERF_RX" ${XDPERF_BASE:+"$XDPERF_BASE"}; do
    command -v "$b" >/dev/null || die "$b がありません（make build を実行してください）"
done
[ -f "$PLUGIN_PATH/simpleudp.go.wasm" ] || die "$PLUGIN_PATH/simpleudp.go.wasm がありません"
rx "$RX_SUDO true" || die "$RX_HOST へのSSH、または $RX_SUDO での root 実行ができません"
mkdir -p "$OUT/logs" "$OUT/raw"
rx "cat > $RXTOOL && chmod +x $RXTOOL" <"$XDPERF_RX"

{
    date -Is; "$XDPERF_BIN" --version; [ -z "$XDPERF_BASE" ] || "$XDPERF_BASE" --version
    echo "--- TX"; uname -a; cat /proc/cmdline; lscpu
    ethtool -i "$TX_DEV"; ethtool -l "$TX_DEV"; ethtool -g "$TX_DEV"; ethtool -a "$TX_DEV"; ethtool -T "$TX_DEV"
    lspci -vv -s "$(ethtool -i "$TX_DEV" | awk '/bus-info/{print $2}')" | grep -E 'ConnectX|LnkSta:'
    echo "--- RX"; rx "uname -a; lscpu; for o in -i -l -a -T -c; do $RX_SUDO ethtool \$o $RX_DEV; done"
} >"$OUT/env.txt" 2>&1 || true

# ---- 部品 ----
rx_start() { # xdperf check timing の引数
    local line args
    args=$(printf '%q ' "$@")
    rm -f "$OUT/rx.out"
    # shellcheck disable=SC2086
    exec {TORX}> >(exec $RX_SSH "$RX_HOST" "$RX_SUDO $RXTOOL check timing --device $RX_DEV --port 5678 $args" >"$OUT/rx.out" 2>>"$OUT/logs/xdperf-gap.log")
    RXPID=$!
    for _ in $(seq 150); do
        line=$(head -1 "$OUT/rx.out" 2>/dev/null || true)
        case "$line" in ready*) return 0 ;; esac
        kill -0 "$RXPID" 2>/dev/null || break
        sleep 0.2
    done
    tail -5 "$OUT/logs/xdperf-gap.log" >&2
    die "受信ツールが起動しません"
}

rx_end() { # 受信ツールに改行を送って止め、終了を待つ
    local rc=0
    { echo >&"$TORX"; } 2>/dev/null || true # 全部届いて先に終了していることがある
    exec {TORX}>&-
    wait "$RXPID" || rc=$?
    RXPID=''
    return "$rc"
}

rx_stop() { # 受信を終え、集計行を RESULT に入れる
    rx_end || die "受信ツールが失敗しました ($OUT/logs/xdperf-gap.log)"
    RESULT=$(sed -n 2p "$OUT/rx.out")
}

cfg() { # schedule の JSON（空なら --pps を使う）
    printf '{"src_ip":"%s","dst_ip":"%s","dst_mac":"%s","is_arp_resolve":false,"payload_size":22%s}' \
        "$SRC_IP" "$DST_IP" "$DST_MAC" "${1:+,\"schedule\":$1}"
}

bin_of() { if [ "$1" = base ]; then echo "$XDPERF_BASE"; else echo "$XDPERF_BIN"; fi; }

gen() { # 版 worker数 ログ schedule 追加の引数...  （xdperf に置き換わる）
    local v=$1 w=$2 log=$3 s=$4
    shift 4
    exec {TORX}>&- # 送信側が受信ツールの標準入力を開いたままにしないようにする
    exec "$(bin_of "$v")" run --device "$TX_DEV" --plugin simpleudp.go --plugin-path "$PLUGIN_PATH" \
        --wasm-cache-dir "$WASM_CACHE" --parallelism "$w" --cpu-mode "$CPU_MODE" \
        --cfg "$(cfg "$s")" "$@" </dev/null >"$log" 2>&1
}

# 送信側を止める。バックグラウンドの xdperf は送信を始めるまで SIGINT を無視するので、
# TERM を送る（送信中の TERM は SIGINT と同じく正常な終了になる）。15秒で止まらなければ KILL し、1 を返す
gen_stop() {
    local rc=0
    kill -TERM "$GEN" 2>/dev/null || true
    for _ in $(seq 150); do kill -0 "$GEN" 2>/dev/null || break; sleep 0.1; done
    if kill -KILL "$GEN" 2>/dev/null; then rc=1; fi
    wait "$GEN" 2>/dev/null || true
    GEN=''
    return "$rc"
}

late() { # summary JSON → XDP が送信を決めた時点の遅れ "平均,最大"
    local m x
    m=$(grep -oE '"late_mean_ns": *[0-9.e+-]+' "$1" 2>/dev/null | grep -oE '[0-9][0-9.e+-]*$' || true)
    x=$(grep -oE '"late_max_ns": *[0-9]+' "$1" 2>/dev/null | grep -oE '[0-9]+$' || true)
    echo "$m,$x"
}

run_gap() { # 版 パターン名 pps worker数 回
    local v=$1 pat=$2 pps=$3 w=$4 r=$5 id count sched ideal rc=0 status=ok
    id="gap-$v-$pat-$pps-w$w-r$r"
    count=$((pps * GAP_SECONDS))
    [ "$count" -le "$GAP_MAX_PACKETS" ] || count=$GAP_MAX_PACKETS
    sched='' ideal="{\"pattern\":\"constant\",\"gap_ns\":$((1000000000 / pps))}"
    case "$pat" in
    burst) # 1 µs 間隔で32個、残りは休む
        sched="{\"pattern\":\"burst\",\"burst_size\":32,\"gap_ns\":1000,\"idle_ns\":$((32 * 1000000000 / pps - 31000))}" ;;
    poisson) sched="{\"pattern\":\"poisson\",\"pps\":$pps,\"seed\":$r}" ;;
    esac
    [ -z "$sched" ] || ideal=$sched
    # shellcheck disable=SC2046
    rx_start --clock "$GAP_CLOCK" --count "$count" --schedule "$ideal" $([ "$KEEP_RAW" = 1 ] && echo --raw "$RXRAW")
    if [ -n "$sched" ]; then set -- ; else set -- --pps "$pps"; fi
    (gen "$v" "$w" "$OUT/logs/$id.log" "$sched" --count "$count" --summary-json "$OUT/logs/$id.json" "$@") &
    GEN=$!
    wait "$GEN" || rc=$?
    GEN=''
    rx_stop
    if [ "$rc" != 0 ]; then status="exit_$rc"; tail -2 "$OUT/logs/$id.log" >&2; fi
    if [ "$status" = ok ] && [ "$(cut -d, -f2 <<<"$RESULT")" != "$count" ]; then status=lost; fi
    if [ "$KEEP_RAW" = 1 ]; then rx "$RX_SUDO cat $RXRAW" | gzip -1 >"$OUT/raw/$id.u64.gz" || true; fi
    echo "$v,$pat,$pps,$w,$r,$count,$(late "$OUT/logs/$id.json"),$RESULT,$status" | tee -a "$OUT/gap.csv"
    if [ "$v" = new ] && [ "$rc" = 0 ] && ! grep -q late_mean_ns "$OUT/logs/$id.json"; then
        die "$XDPERF_BIN は送信スケジュールに対応していません（summary に pacing がありません）"
    fi
}

snap() { # 時刻µs 送信数 バイト数 受信PAUSE（取得の前後の時刻の中央を使う）
    local a b s
    a=${EPOCHREALTIME//[!0-9]/}; s=$(ethtool -S "$TX_DEV"); b=${EPOCHREALTIME//[!0-9]/}
    awk -v t="$(((a + b) / 2))" '{gsub(":","",$1); v[$1]=$2}
        END {if (!("tx_packets_phy" in v)) exit 1
             printf "%s %.0f %.0f %.0f\n", t, v["tx_packets_phy"], v["tx_bytes_phy"], v["rx_pause_ctrl_phy"]}' <<<"$s"
}

run_rate() { # 版 pps worker数 回
    local v=$1 pps=$2 w=$3 r=$4 id a b status=ok
    id="rate-$v-$pps-w$w-r$r"
    rx_start --drop-only
    # 測定窓より十分長い個数を指定し、測り終えたら止める
    (gen "$v" "$w" "$OUT/logs/$id.log" '' --count "$((pps * 3600))" --pps "$pps") &
    GEN=$!
    for _ in $(seq 300); do
        if grep -q 'TX packet processing started' "$OUT/logs/$id.log" 2>/dev/null; then break; fi
        kill -0 "$GEN" 2>/dev/null || { tail -2 "$OUT/logs/$id.log" >&2; break; }
        sleep 0.2
    done
    sleep "$RATE_WARMUP"
    a=$(snap) || die "tx_packets_phy が読めません（$TX_DEV は mlx5 ですか）"
    sleep "$RATE_SECONDS"
    b=$(snap)
    kill -0 "$GEN" 2>/dev/null || status=exited_early
    gen_stop || status=${status/ok/slow_stop}
    rx_stop
    awk -v p="$v,$pps,$w,$r" -v pps="$pps" -v a="$a" -v b="$b" -v s="$status" 'BEGIN {
        split(a,A," "); split(b,B," "); n=B[2]-A[2]; sec=(B[1]-A[1])/1e6; got=n/sec
        if (s=="ok" && n==0) s="no_tx"; else if (s=="ok" && B[4]>A[4]) s="paused"
        printf "%s,%.0f,%.4f,%.1f,%.0f,%s\n", p, got, got/pps, n?(B[3]-A[3])/n:0, B[4]-A[4], s}' | tee -a "$OUT/rate.csv"
}

# ---- 計測 ----
VERSIONS=new
[ -z "$XDPERF_BASE" ] || VERSIONS="base new"
jobs_list() {
    local v p w
    case " $TESTS " in *" gap "*)
        for p in $GAP_PPS; do for w in $GAP_WORKERS; do for v in $VERSIONS; do echo "gap $v cbr $p $w"; done; done; done
        for w in $GAP_WORKERS; do echo "gap new burst $PATTERN_PPS $w"; echo "gap new poisson $PATTERN_PPS $w"; done ;;
    esac
    case " $TESTS " in *" rate "*)
        for p in $RATE_PPS; do for w in $RATE_WORKERS; do for v in $VERSIONS; do echo "rate $v $p $w"; done; done; done ;;
    esac
}
[ "$PATTERN_PPS" -lt 1000000 ] || die "PATTERN_PPS は 1000000 未満にしてください"
for p in $GAP_PPS $PATTERN_PPS; do [ $((1000000000 % p)) = 0 ] || die "レート $p は 10^9 を割り切りません"; done

echo "version,pattern,target_pps,workers,round,sent,xdp_late_mean_ns,xdp_late_max_ns,$("$XDPERF_RX" check timing --header),status" >"$OUT/gap.csv"
echo "version,target_pps,workers,round,tx_pps,achieved,avg_frame,rx_pause,status" >"$OUT/rate.csv"
total=$(($(jobs_list | wc -l) * ROUNDS)) i=0
for r in $(seq "$ROUNDS"); do
    mapfile -t todo < <(jobs_list | shuf) # 時間帯の偏りが特定の条件に乗らないようにする
    for job in "${todo[@]}"; do
        i=$((i + 1))
        read -r kind args <<<"$job"
        echo "[$i/$total] $job (round $r)" >&2
        # shellcheck disable=SC2086
        "run_$kind" $args "$r"
    done
done
rm -rf "${OUT:?}/wasm-cache" "$OUT/rx.out"
grep -v ',ok$' "$OUT/gap.csv" "$OUT/rate.csv" | grep -v 'status$' >"$OUT/not-ok.txt" || true
tar czf "$OUT.tar.gz" "$OUT"/{gap.csv,rate.csv,env.txt,not-ok.txt,logs}
echo "完了: $OUT/gap.csv、$OUT/rate.csv（生データを除くまとめは $OUT.tar.gz）。ok 以外: $(wc -l <"$OUT/not-ok.txt") 件"
