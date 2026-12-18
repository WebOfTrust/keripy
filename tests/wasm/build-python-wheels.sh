#!/usr/bin/env bash
set -euo pipefail

MSGPACK_PUREPYTHON=1 PYYAML_FORCE_LIBYAML=0 python -m pip wheel --no-deps --no-build-isolation --require-hashes \
    --only-binary=:all: --no-binary=hio,msgpack,pyyaml -r "$(dirname "$0")/requirements.txt" -w "${1:?Usage: bash build-python-wheels.sh OUTPUT_DIR}"
