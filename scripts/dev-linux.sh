#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
exec env -u GTK_PATH \
  -u GTK_EXE_PREFIX \
  -u GIO_MODULE_DIR \
  -u GDK_PIXBUF_MODULE_FILE \
  -u LD_LIBRARY_PATH \
  -u LD_PRELOAD \
  cargo tauri dev
