#!/usr/bin/env bash
# Quick build script for csd-miner-standalone.
#
# Usage:
#   ./build.sh              # release build (CPU-only)
#   ./build.sh debug        # debug build
#   ./build.sh cuda         # release with CUDA
#   ./build.sh opencl       # release with OpenCL
#   ./build.sh all          # release with CUDA + OpenCL
set -euo pipefail

PROFILE="${1:-release}"
FEATURES=""

case "$PROFILE" in
    cuda)   FEATURES="--features cuda"; PROFILE="release" ;;
    opencl) FEATURES="--features opencl"; PROFILE="release" ;;
    all)    FEATURES="--features cuda,opencl"; PROFILE="release" ;;
    debug)  PROFILE="dev" ;;
    release) ;;
    *)      echo "Usage: $0 [release|debug|cuda|opencl|all]"; exit 1 ;;
esac

echo "═══════════════════════════════════════════════════════"
echo "  csd-miner-standalone build"
echo "  profile:   $PROFILE"
echo "  features:  ${FEATURES:-none (CPU-only)}"
echo "═══════════════════════════════════════════════════════"

cargo build --profile "$PROFILE" $FEATURES

if [ "$PROFILE" = "release" ]; then
    BIN="target/release/csd-miner"
else
    BIN="target/debug/csd-miner"
fi

SIZE=$(du -h "$BIN" | cut -f1)
echo ""
echo "✅ Build complete: $BIN ($SIZE)"
echo ""
echo "Run with:"
echo "  source .env"
echo "  ./$BIN"
