FROM python:3.11-slim

# 时区保持容器默认的 UTC（与现网一致，不做转换）。
# 如需改为北京时间：在 .env 里设 TZ=Asia/Shanghai 即可，compose 会注入到各服务。
ENV PYTHONUNBUFFERED=1 \
    LANG=C.UTF-8

WORKDIR /app

COPY requirements.txt .
# 使用清华 PyPI 镜像，国内服务器构建不再超时；换源：docker compose build --build-arg PIP_INDEX=...
ARG PIP_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple
RUN pip install --no-cache-dir -i "$PIP_INDEX" -r requirements.txt

COPY server ./server
COPY static ./static

RUN mkdir -p /app/data

EXPOSE 8900 9000 9001 8910

# 不写默认 CMD：同一镜像跑三种服务，启动命令由 docker-compose 按服务指定
# - web:     python -m uvicorn server.main:app --host 0.0.0.0 --port 8900
# - tcp:     python -m uvicorn server.tcp_main:app --host 0.0.0.0 --port 9001
# - dbadmin: python -m uvicorn server.dbadmin:app --host 0.0.0.0 --port 8910
