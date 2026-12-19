FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ufw \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY guard.py ./
COPY aiguard ./aiguard
COPY skills ./skills
ENV AIGUARD_AI=heuristic
EXPOSE 8787
# 容器里读的是宿主机的网络命名空间以外的视图；真要看本机连接请直接在宿主机跑 guard.py。
# 这里默认只提供面板与只读扫描。
CMD ["python", "guard.py", "serve", "--host", "0.0.0.0", "--port", "8787"]
