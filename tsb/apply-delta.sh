#!/bin/bash
# 用法: ./apply-delta.sh <基准tsb目录>
set -u
[ $# -ge 1 ] || { echo "用法: $0 <基准tsb目录>"; exit 1; }
DEST="$1"; SRC="$(cd "$(dirname "$0")" && pwd)"
[ -d "$DEST/kernel" ] || { echo "错误: $DEST 不是 tsb 基准目录"; exit 1; }
echo "基准: $DEST"
cp -r "$SRC/kernel/." "$DEST/kernel/"
cp -f "$SRC/build_tsb.sh" "$DEST/" 2>/dev/null
chmod +x "$DEST/build_tsb.sh" "$DEST/kernel/srv" 2>/dev/null
chmod +x "$DEST"/kernel/*/*.sh 2>/dev/null
echo "完成: cd $DEST && ./build_tsb.sh"
