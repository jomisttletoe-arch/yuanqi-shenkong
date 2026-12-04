#!/usr/bin/env bash
# bench.sh — reproducible localhost benchmark for 元启深空
# (Yuanqi Shenkong), from the WeChat public account 「元启深空」.
#
# Measures tunnel latency/throughput and desktop frame encoding on
# this machine over loopback (see examples/bench.rs for method).
# Record the machine + this output together; numbers are only
# comparable under the same conditions. YQ_BENCH_QUICK=1 shrinks
# the workloads for a smoke run.
#
# 基准脚本：在本机回环上测隧道延迟/吞吐与桌面帧编码（方法见
# examples/bench.rs）。记录结果时连同机器配置一起记；不同机器的
# 数字不可直接比较。YQ_BENCH_QUICK=1 为缩小版冒烟跑。
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== machine =="
uname -a || true
if [ -r /proc/cpuinfo ]; then
    grep -m1 'model name' /proc/cpuinfo || true
    echo "logical CPUs: $(nproc 2>/dev/null || echo unknown)"
fi
if [ -r /proc/meminfo ]; then
    grep -m1 'MemTotal' /proc/meminfo || true
fi
cargo --version
rustc --version
echo "== bench (release, loopback) =="
cargo run --release --example bench
