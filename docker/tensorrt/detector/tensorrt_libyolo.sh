#!/bin/bash

set -euxo pipefail

SCRIPT_DIR="/usr/local/src/tensorrt_demos"

# Clone tensorrt_demos repo at pinned commit (branch: conditional_download)
TENSORRT_DEMOS_COMMIT="f2f8832cc3c443739d7cdfb38165f55f2ecbe5ab"
git init tensorrt_demos
git -C tensorrt_demos remote add origin https://github.com/NateMeyer/tensorrt_demos.git
git -C tensorrt_demos fetch --depth 1 origin "${TENSORRT_DEMOS_COMMIT}"
git -C tensorrt_demos checkout FETCH_HEAD

# Build libyolo
if [ ! -e /usr/local/cuda ]; then
    ln -s /usr/local/cuda-* /usr/local/cuda
fi
cd ./tensorrt_demos/plugins && make all -j$(nproc) computes="${COMPUTE_LEVEL:-}"
cp libyolo_layer.so /usr/local/lib/libyolo_layer.so

# Store yolo scripts for later conversion
cd ../
mkdir -p ${SCRIPT_DIR}/plugins
cp plugins/libyolo_layer.so ${SCRIPT_DIR}/plugins/libyolo_layer.so
cp -a yolo ${SCRIPT_DIR}/
