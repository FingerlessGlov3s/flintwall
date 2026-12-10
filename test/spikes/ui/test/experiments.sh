#!/bin/sh
# Why is a grid slow? Each line changes one thing. Results go to fps-experiments.jsonl.
# Software canvases are the default now, so gpucanvas is the older behaviour.
out=test/results/fps-experiments.jsonl
rm -f "$out"
run() {
  # variant, tag, query
  node test/fps.mjs --runs=2 --secs=6 --combos=1 --windows=20 --rates=4 --metrics=1 --suite=main,throttle,windows \
    --only="$1" --tag="$2" --query="$3" --out="$out"
}
run antd gpucanvas gpucanvas
run antd softcanvas ""
run antd nospark nospark
run antd-tanstack gpucanvas "gpucanvas&overscan=6"
run antd-tanstack softcanvas overscan=6
run antd-tanstack nospark "nospark&overscan=6"
run antd-tanstack softcanvas+overscan2 overscan=2
run antd-tanstack softcanvas+overscan0 overscan=0
run antd-tanstack gpucanvas+overscan2 "gpucanvas&overscan=2"
