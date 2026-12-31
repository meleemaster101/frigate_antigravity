#!/bin/bash

set -euxo pipefail

mkdir -p /trt-wheels

if [[ "${TARGETARCH}" == "arm64" ]]; then

  # NVIDIA supplies python-tensorrt for python3.10, but frigate uses python3.11,
  # so we must build python-tensorrt ourselves.

  # Get python-tensorrt source at pinned commit (branch: release/8.6)
  TENSORRT_COMMIT="a0215c1a16c6413c7ac566a498871a4fa36f6f62"
  mkdir -p /workspace
  cd /workspace
  git init TensorRT
  git -C TensorRT remote add origin https://github.com/NVIDIA/TensorRT.git
  git -C TensorRT fetch --depth 1 origin "${TENSORRT_COMMIT}"
  git -C TensorRT checkout FETCH_HEAD

  # Collect dependencies
  EXT_PATH=/workspace/external && mkdir -p $EXT_PATH
  pip3 install pybind11==2.13.6 && ln -s /usr/local/lib/python3.11/dist-packages/pybind11 $EXT_PATH/pybind11
  ln -s /usr/include/python3.11 $EXT_PATH/python3.11
  ln -s /usr/include/aarch64-linux-gnu/NvOnnxParser.h /workspace/TensorRT/parsers/onnx/

  # Build wheel
  cd /workspace/TensorRT/python
  EXT_PATH=$EXT_PATH PYTHON_MAJOR_VERSION=3 PYTHON_MINOR_VERSION=11 TARGET_ARCHITECTURE=aarch64 TENSORRT_MODULE=tensorrt /bin/bash ./build.sh
  mv build/bindings_wheel/dist/*.whl /trt-wheels/

fi
