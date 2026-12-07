#!/usr/bin/env bash
# =============================================================================
#  晒福智能锁管理平台 —— 服务器端一键部署 / 运维脚本
#
#  最常用：
#     sudo bash install.sh                 首次安装（或再次执行 = 更新到当前代码）
#     sudo bash install.sh status          查看容器与健康状态
#     sudo bash install.sh logs web        跟踪日志（web / tcp / dbadmin / nginx）
#     sudo bash install.sh restart         重启
#     sudo bash install.sh backup          备份全部数据库
#     sudo bash install.sh reset --yes     清空数据库（恢复出厂，会先自动备份）
#
#  可选开关：
#     --no-nginx   不启动 HTTPS 网关（内网测试、或没有证书时用）
#     --no-face    不叠加人脸算法容器（默认检测到 facefeature 镜像才叠加）
# =============================================================================
set -uo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
cd "$APP_DIR" || { echo "无法进入目录 $APP_DIR"; exit 1; }

if [ -t 1 ]; then
  C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'; C_END=$'\033[0m'
else
  C_OK=""; C_WARN=""; C_ERR=""; C_DIM=""; C_B=""; C_END=""
fi
info() { printf '%s\n' "$*"; }
ok()   { printf '%s[ OK ]%s %s\n' "$C_OK" "$C_END" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$C_WARN" "$C_END" "$*"; }
err()  { printf '%s[FAIL]%s %s\n' "$C_ERR" "$C_END" "$*"; }
step() { printf '\n%s==> %s%s\n' "$C_B" "$*" "$C_END"; }
die()  { err "$*"; exit 1; }

# ---------------------------------------------------------------- 参数解析
ACTION=install
NO_NGINX=0
NO_FACE=0
YES=0
FORCE=0
SERVICE_ARG=""
for arg in "$@"; do
  case "$arg" in
    install|update|status|logs|restart|stop|start|backup|reset) ACTION="$arg" ;;
    help|-h|--help)    ACTION="help" ;;
    --no-nginx)        NO_NGINX=1 ;;
    --no-face)         NO_FACE=1 ;;
    --yes|-y)          YES=1 ;;
    --force)           FORCE=1 ;;
    web|tcp|dbadmin|nginx|face) SERVICE_ARG="$arg" ;;
    *) warn "忽略未知参数：$arg" ;;
  esac
done

usage() {
  cat <<'EOF'
晒福智能锁管理平台 —— 部署脚本

  sudo bash install.sh [install|update] [--no-nginx] [--no-face] [--force]
        安装或更新：检查 Docker → 建数据目录 → 生成 .env → 构建镜像 → 启动 → 健康检查
        --force：本机已有别的目录在跑同名容器时，强制由当前目录接管
  sudo bash install.sh status                 容器状态 + 健康检查 + 磁盘占用
  sudo bash install.sh logs [web|tcp|dbadmin|nginx]   跟踪日志（Ctrl+C 退出）
  sudo bash install.sh restart | stop | start
  sudo bash install.sh backup                 备份全部数据库到 data/backups/
  sudo bash install.sh reset --yes            清空全部数据（先自动备份）

配置文件：.env（从 .env.example 复制，改端口/口令/微信参数）
EOF
}

# ---------------------------------------------------------------- 环境准备
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "请用 root 运行：su - 然后 bash install.sh"
  SUDO="sudo"
else
  SUDO=""
fi

COMPOSE=""
detect_compose() {
  if $SUDO docker compose version >/dev/null 2>&1; then COMPOSE="docker compose"; return 0; fi
  if command -v docker-compose >/dev/null 2>&1 && $SUDO docker-compose version >/dev/null 2>&1; then
    COMPOSE="docker-compose"; return 0
  fi
  return 1
}

install_docker() {
  step "未检测到 Docker，开始自动安装（首次约 1~3 分钟）"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    $SUDO apt-get update -y -qq || warn "apt-get update 失败，仍然继续尝试"
    $SUDO apt-get install -y -qq docker.io curl ca-certificates || die "Docker 安装失败，请手动安装后重试（见《部署说明》常见问题）"
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y docker docker-compose curl || die "Docker 安装失败，请手动安装后重试"
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y docker docker-compose curl || die "Docker 安装失败，请手动安装后重试"
  else
    die "无法识别系统包管理器，请手动安装 Docker 与 docker compose"
  fi
  ok "Docker 已安装"
}

install_compose() {
  step "安装 docker compose"
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    for pkg in docker-compose docker-compose-v2 docker-compose-plugin; do
      $SUDO apt-get install -y -qq "$pkg" >/dev/null 2>&1 && break
    done
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y docker-compose >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y docker-compose >/dev/null 2>&1 || true
  fi
  detect_compose || die "docker compose 安装失败，请手动安装 compose 插件后重试"
  ok "compose 就绪（$COMPOSE）"
}

ensure_docker() {
  command -v docker >/dev/null 2>&1 || install_docker
  if command -v systemctl >/dev/null 2>&1; then
    $SUDO systemctl enable --now docker >/dev/null 2>&1 || true
  fi
  $SUDO docker info >/dev/null 2>&1 || die "Docker 守护进程未运行，请执行：sudo systemctl start docker"
  detect_compose || install_compose
}

# ---------------------------------------------------------------- 配置
load_env() {
  if [ -f .env ]; then
    # shellcheck disable=SC1091
    set -a; . ./.env >/dev/null 2>&1 || warn ".env 里有语法问题，已忽略部分配置"; set +a
  fi
  WEB_PORT="${WEB_PORT:-8900}"
  TCP_PORT="${TCP_PORT:-9000}"
  DBADMIN_PORT="${DBADMIN_PORT:-8910}"
  HTTP_PORT="${HTTP_PORT:-80}"
  HTTPS_PORT="${HTTPS_PORT:-443}"
  HTTPS_ALT_PORT="${HTTPS_ALT_PORT:-18443}"
  DB_ADMIN_PASSWORD="${DB_ADMIN_PASSWORD:-Shuaifu@2026}"
}

prepare_files() {
  step "准备数据目录与配置"
  mkdir -p data data/firmware data/backups || die "创建 data 目录失败（当前目录：$APP_DIR）"
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null && ok "已按 .env.example 生成 .env（可修改端口/口令）" \
      || warn "未找到 .env.example，使用默认配置"
  else
    ok "沿用已有 .env"
  fi
  load_env
}

# ---------------------------------------------------------------- 服务组合
SERVICES=""
FACE_FLAG=""
NGINX_ON=0
detect_services() {
  SERVICES="tcp web dbadmin"
  NGINX_ON=1
  if [ "$NO_NGINX" -eq 1 ]; then
    NGINX_ON=0
    info "  · 按参数跳过 nginx（无 HTTPS）"
  elif ! ls deploy/nginx/certs/*.pem >/dev/null 2>&1; then
    NGINX_ON=0
    warn "未找到 HTTPS 证书 deploy/nginx/certs/*.pem，本次不启动 nginx"
  fi
  [ "$NGINX_ON" -eq 1 ] && SERVICES="$SERVICES nginx"

  if [ "$NO_FACE" -eq 0 ] && $SUDO docker image inspect facefeature:latest >/dev/null 2>&1; then
    FACE_FLAG="-f docker-compose.face.yml"
    SERVICES="$SERVICES face"
    info "  · 检测到 facefeature 镜像，启用内置人脸算法容器"
  fi
}

# ---------------------------------------------------------------- 冲突检查
# 同一台机器上若已有「别的目录」在跑同名容器，禁止静默接管：
# 否则容器会被重建，数据目录随之换成本目录的 data/，看起来像设备/账号全丢了。
check_conflict() {
  [ "$FORCE" -eq 1 ] && return 0
  local name wd found=""
  for name in shuaifu-web shuaifu-tcp shuaifu-dbadmin shuaifu-nginx; do
    $SUDO docker inspect "$name" >/dev/null 2>&1 || continue
    wd="$($SUDO docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$name" 2>/dev/null)"
    if [ -n "$wd" ] && [ "$wd" != "$APP_DIR" ]; then
      found="$found
  · $name  ←  $wd"
    fi
  done
  if [ -n "$found" ]; then
    err "本机已有同名的晒福容器，由其他目录在运行：$found"
    info ""
    info "一个容器名只能属于一个部署目录，直接继续会切换数据目录（设备/账号会看起来“消失”）。"
    info "若确认要由当前目录接管，任选一种："
    info "  1) 先停掉旧目录：cd <上面列出的目录> && docker compose down，再重跑本脚本"
    info "  2) 明确覆盖：bash install.sh --force   （容器重建，数据改用当前目录的 data/）"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------- 健康检查
http_code() {
  if command -v curl >/dev/null 2>&1; then
    curl -s -o /dev/null -m 3 -w '%{http_code}' "$1" 2>/dev/null
  else
    $SUDO docker exec shuaifu-web python -c \
      'import sys,urllib.request;print(urllib.request.urlopen(sys.argv[1],timeout=3).status)' "$1" 2>/dev/null
  fi
}

wait_healthy() {
  step "等待服务就绪"
  local i code
  for i in $(seq 1 60); do
    code="$(http_code "http://127.0.0.1:${WEB_PORT}/")"
    if [ "$code" = "200" ]; then
      ok "管理平台已就绪（HTTP 200）"
      return 0
    fi
    [ $((i % 10)) -eq 0 ] && info "  · 已等待 $((i * 2)) 秒，继续 ..."
    sleep 2
  done
  err "服务 2 分钟内未就绪"
  info ""
  info "── 最近 40 行 web 日志 ─────────────────────────────"
  $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG logs --tail=40 web 2>&1 | tail -40
  info "───────────────────────────────────────────────────"
  info "常见原因："
  info "  1) 镜像拉取/构建超时（国内网络）：见《部署说明》「构建慢/拉取失败」"
  info "  2) 端口被占用：改 .env 里的 WEB_PORT 后重试"
  info "  3) 磁盘满：df -h 检查，data 目录至少留 1GB"
  return 1
}

print_summary() {
  local ip dom
  ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
  [ -z "$ip" ] && ip="<服务器IP>"
  dom="$(grep -h -m1 -E '^[[:space:]]*server_name' deploy/nginx/conf.d/*.conf 2>/dev/null | awk '{print $2}')"
  [ -z "$dom" ] && dom="$ip"
  cat <<EOF

${C_B}================ 部署完成 ================${C_END}
  管理平台      http://${ip}:${WEB_PORT}
  数据库维护台  http://${ip}:${DBADMIN_PORT}   (口令见 .env → DB_ADMIN_PASSWORD)
  锁设备接入    ${ip}:${TCP_PORT}   ← 门锁/DTU 连接的端口，云安全组必须放行
EOF
  if [ "$NGINX_ON" -eq 1 ]; then
    cat <<EOF
  HTTPS         https://${dom}:${HTTPS_ALT_PORT}   (证书与站点配置见 deploy/nginx/)
EOF
  fi
  cat <<EOF
  默认账号      admin / admin123   ← 登录后请立即改密
  数据目录      ${APP_DIR}/data     备份：bash install.sh backup
  配置文件      ${APP_DIR}/.env
${C_B}==========================================${C_END}

接下来请确认：
  1. 云服务器「安全组/防火墙」已放行 ${TCP_PORT}/tcp（设备接入）与 ${WEB_PORT}/tcp（网页）；
     需要 https 时再放行 ${HTTPS_ALT_PORT}/tcp。
  2. 浏览器打开上面的管理平台地址，用 admin / admin123 登录并改密。
  3. 想让设备连过来，请在设备/DTU 里把服务器地址改成 ${ip}，端口 ${TCP_PORT}。
EOF
}

# ---------------------------------------------------------------- 动作
do_install() {
  info "${C_B}晒福智能锁管理平台 —— 部署目录 ${APP_DIR}${C_END}"
  ensure_docker
  prepare_files
  detect_services
  check_conflict || exit 1

  step "构建镜像并启动：$SERVICES"
  info "  （首次构建需要下载基础镜像与 Python 依赖，约 2~5 分钟）"
  if ! $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG up -d --build $SERVICES 2>&1 | tail -25; then
    err "docker compose 启动失败"
    info ""
    info "排查建议："
    info "  · 拉取镜像超时 → 给 Docker 配镜像加速，或在 .env 里换 PIP 源后重试"
    info "  · 端口被占用   → ss -ltnp | grep -E ':9000|:8900|:8910'，改 .env 端口"
    info "  · 查看详细日志 → bash install.sh logs web"
    exit 1
  fi

  wait_healthy || exit 1
  step "容器状态"
  $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG ps
  print_summary
}

do_status() {
  ensure_docker
  load_env
  detect_services
  step "容器状态"
  $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG ps
  step "健康检查"
  local code
  code="$(http_code "http://127.0.0.1:${WEB_PORT}/")"
  if [ "$code" = "200" ]; then ok "管理平台 HTTP 200"; else err "管理平台无响应（HTTP ${code:-超时}）"; fi
  code="$(http_code "http://127.0.0.1:${DBADMIN_PORT}/")"
  if [ -n "$code" ] && [ "$code" != "000" ]; then ok "数据库维护台 HTTP $code"; else warn "数据库维护台无响应"; fi
  if [ "$NGINX_ON" -eq 1 ]; then
    code="$(http_code "https://127.0.0.1:${HTTPS_ALT_PORT}/")"
    info "  HTTPS 自检：HTTP ${code:-超时}（证书域名不匹配时 curl 会报证书错误，属正常）"
  fi
  step "端口监听"
  (ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep -E ":(${WEB_PORT}|${TCP_PORT}|${DBADMIN_PORT})\b" || warn "未看到监听端口"
  step "磁盘占用"
  du -sh data 2>/dev/null || true
  df -h . | tail -1
}

do_logs() {
  ensure_docker
  load_env
  detect_services
  step "日志（Ctrl+C 退出）"
  if [ -n "$SERVICE_ARG" ]; then
    $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG logs -f --tail=120 "$SERVICE_ARG"
  else
    $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG logs -f --tail=80
  fi
}

do_restart() { ensure_docker; load_env; detect_services; $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG restart $SERVICES && ok "已重启：$SERVICES"; }
do_stop()    { ensure_docker; load_env; detect_services; $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG stop $SERVICES && ok "已停止：$SERVICES"; }
do_start()   { ensure_docker; load_env; detect_services; $SUDO $COMPOSE -f docker-compose.yml $FACE_FLAG up -d $SERVICES && ok "已启动：$SERVICES"; }

do_backup() {
  bash scripts/backup_db.sh
}

do_reset() {
  if [ "$YES" -ne 1 ]; then
    err "清空数据是危险操作，请确认后执行：sudo bash install.sh reset --yes"
    exit 1
  fi
  bash scripts/reset_db.sh --yes
}

case "$ACTION" in
  install|update) do_install ;;
  status)  do_status ;;
  logs)    do_logs ;;
  restart) do_restart ;;
  stop)    do_stop ;;
  start)   do_start ;;
  backup)  do_backup ;;
  reset)   do_reset ;;
  help)    usage ;;
  *) usage; exit 1 ;;
esac
