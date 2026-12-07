#!/bin/bash
# 备份全部数据库：./scripts/backup_db.sh   （或 bash install.sh backup）
#   方式：SQLite 在线备份 API，WAL 下也安全，不需要停服务
#   位置：data/backups/<时间戳>/{locks,accounts,estate,residents,devices,tasks}.db
#         同名 zip 便于下载，「数据库维护台 → 备份」页面也能直接看到并下载
#   保留：最近 30 份，更早的自动删除
set -e
cd "$(dirname "$0")/.."
DIR="$(pwd)"
STAMP=$(date +%Y%m%d-%H%M%S)
KEEP=30

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

IN_CONTAINER=0
if $SUDO docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^shuaifu-web$'; then
  IN_CONTAINER=1
  DATA_IN="/app/data"
else
  DATA_IN="$DIR/data"
fi
OUT_IN="$DATA_IN/backups/$STAMP"
ZIP_IN="$DATA_IN/backups/$STAMP.zip"

run_py() {   # run_py <代码> <参数...>：容器内优先，否则用宿主机 python3
  local code="$1"; shift
  if [ "$IN_CONTAINER" -eq 1 ]; then
    printf '%s' "$code" | $SUDO docker exec -i shuaifu-web python - "$@"
  else
    command -v python3 >/dev/null 2>&1 || { echo "缺少 python3，无法在线备份" >&2; exit 1; }
    printf '%s' "$code" | python3 - "$@"
  fi
}

PY_BACKUP='
import glob, json, os, sqlite3, sys, time
out, data = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
files, total = [], 0
for src in sorted(glob.glob(os.path.join(data, "*.db"))):
    name = os.path.basename(src)
    dst = os.path.join(out, name)
    sc = sqlite3.connect(src, timeout=15)
    try:
        sc.execute("PRAGMA busy_timeout=10000")
        dc = sqlite3.connect(dst)
        try:
            sc.backup(dc); dc.commit()
        finally:
            dc.close()
    finally:
        sc.close()
    size = os.path.getsize(dst)
    total += size
    files.append({"file": name, "size": size})
    print("      %-14s %8.1f KB" % (name, size / 1024.0))
if not files:
    print("      （没有找到任何 .db 文件，可能是全新安装、尚未启动过服务）")
with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump({"stamp": os.path.basename(out), "created_at": int(time.time()),
               "source": data, "files": files, "total": total}, f,
              ensure_ascii=False, indent=2)
'

PY_ZIP='
import os, sys, zipfile
root, zpath = sys.argv[1], sys.argv[2]
base = os.path.basename(root)
with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
    for fn in sorted(os.listdir(root)):
        p = os.path.join(root, fn)
        if os.path.isfile(p):
            z.write(p, arcname="%s/%s" % (base, fn))
'

if [ "$IN_CONTAINER" -eq 1 ]; then
  echo "[1/3] 容器内在线备份全部数据库 ..."
  $SUDO docker exec shuaifu-web mkdir -p "$OUT_IN"
else
  echo "[1/3] 服务未运行，直接备份宿主机数据库文件 ..."
  mkdir -p "$OUT_IN"
fi
run_py "$PY_BACKUP" "$OUT_IN" "$DATA_IN"

echo "[2/3] 打包 zip ..."
run_py "$PY_ZIP" "$OUT_IN" "$ZIP_IN"

echo "[3/3] 清理旧备份（保留最近 $KEEP 份）..."
ls -1dt "$DIR"/data/backups/*/ 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -rf 2>/dev/null || true
ls -1t  "$DIR"/data/backups/*.zip 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f 2>/dev/null || true

echo
echo "✅ 备份完成：data/backups/$STAMP.zip  ($(du -sh "$DIR/data/backups/$STAMP" 2>/dev/null | cut -f1))"
echo "   恢复方法：停服 → 解压覆盖 data/ 下的同名 .db → 启动（见《部署说明》第 8 节）"
