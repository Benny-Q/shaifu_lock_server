#!/bin/bash
# 清空数据库（恢复出厂）：./scripts/reset_db.sh --yes   （或 bash install.sh reset --yes）
# ⚠️ 危险操作：删除全部设备/账号/房源/入住/记录，重启后自动重建 admin/admin123
# 安全措施：清库前自动做一次完整备份，备份留在 data/backups/
set -e
cd "$(dirname "$0")/.."
DIR="$(pwd)"

if [ "$1" != "--yes" ]; then
  echo "⚠️  此操作会删除全部数据（设备、账号、授权、记录、房源、入住），且不可恢复！"
  echo "如确认执行，请运行: ./scripts/reset_db.sh --yes"
  exit 1
fi

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

COMPOSE=""
if $SUDO docker compose version >/dev/null 2>&1; then
  COMPOSE="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE="docker-compose"
else
  echo "未找到 docker compose，请先安装 Docker"; exit 1
fi

# 端口（跟随 .env）
WEB_PORT=8900
if [ -f .env ]; then
  # shellcheck disable=SC1091
  set -a; . ./.env >/dev/null 2>&1 || true; set +a
  WEB_PORT="${WEB_PORT:-8900}"
fi

echo "[1/4] 清库前先备份 ..."
bash "$DIR/scripts/backup_db.sh"

echo "[2/4] 停止服务 ..."
$SUDO $COMPOSE -f docker-compose.yml stop web tcp dbadmin >/dev/null 2>&1 || $SUDO $COMPOSE -f docker-compose.yml stop >/dev/null 2>&1 || true

echo "[3/4] 删除全部数据库文件 ..."
for db in locks accounts estate residents devices tasks; do
  rm -f "$DIR/data/$db.db" "$DIR/data/$db.db-wal" "$DIR/data/$db.db-shm"
done
echo "      已删除 6 个库（备份保留在 data/backups/；旧的 locks.db.presplit 未动）"

echo "[4/4] 重新启动 ..."
# 人脸镜像已导入时保留 face 叠加配置，保证人脸服务不断开
FACE_FLAG=""
if $SUDO docker image inspect facefeature:latest >/dev/null 2>&1; then
  FACE_FLAG="-f docker-compose.face.yml"
fi
$SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG up -d
sleep 5
if command -v curl >/dev/null 2>&1; then
  curl -s -m 5 -o /dev/null -w "Web 状态: HTTP %{http_code}\n" "http://127.0.0.1:$WEB_PORT/" || echo "Web 尚未就绪，稍等片刻再试"
fi
echo "✅ 数据已清空并重启。管理员账号恢复为 admin / admin123（请立即改密）"
