# ============================================================
# Dockerfile — eScan 漏洞扫描工具链
# 多阶段构建: frontend-builder → runtime
#
# 前端构建默认在容器内执行（npm ci + npm run build）。
# 若构建环境无法访问 npm registry，可预构建宿主 frontend/dist，
# 将下方 COPY 行切换为宿主产物（见注释）。
#
# nuclei 二进制在构建期预下载（ghfast.top 镜像回退，失败不阻断构建），
# entrypoint 启动时检测缺失才补下载。
# ============================================================

# ---- Stage 1: 前端构建 ----
FROM node:20-alpine AS frontend-builder

# 国内构建机可用 build args 换镜像源（compose 已接通 .env 的 NPM_REGISTRY/PIP_INDEX_URL）
ARG NPM_REGISTRY=https://registry.npmjs.org

WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --registry="${NPM_REGISTRY}"
COPY frontend/ ./
RUN npm run build

# ---- Stage 2: 运行时 ----
FROM python:3.11-slim

# 系统运行时依赖（仅 libpq5 — psycopg2-binary 为预编译 wheel，无需 gcc/libpq-dev）
# curl + unzip: entrypoint 运行时下载 nuclei
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python 依赖（利用 Docker 层缓存：先装依赖再拷代码）
# 注意：requirements.txt 由 uv export 生成、首行含 `-e .`（项目自引用），
# 此阶段刻意不拷贝源码/披项目元数据，运行时由 /app 下的 escan/ 目录直接导入，
# 因此构建时过滤掉 `-e .` 行再安装（改 requirements.txt 会被下次 export 覆盖）
COPY requirements.txt .
ARG PIP_INDEX_URL=https://pypi.org/simple
RUN grep -vE '^(-e[[:space:]]+)?\.[[:space:]]*$' requirements.txt > /tmp/requirements.docker.txt \
    && pip install --no-cache-dir -i "${PIP_INDEX_URL}" -r /tmp/requirements.docker.txt

# 应用代码
COPY escan/ escan/
COPY scripts/ scripts/

# 复制前端构建产物
# 标准模式：从容器内 frontend-builder 阶段复制（需构建环境能访问 npm registry）
COPY --from=frontend-builder /app/frontend/dist/ frontend/dist/
# 离线模式：构建环境无法访问 npm registry 时，宿主机先 `cd frontend && npm run build`，
# 并将下行替换为 `COPY frontend/dist/ frontend/dist/`，同时从 .dockerignore 移除 `frontend/dist/`

# 入口脚本：下载 nuclei（失败不阻断启动）
RUN chmod +x scripts/docker-entrypoint.sh scripts/download_nuclei.sh

# --- 非 root 运行 ---
# 命名卷（output/logs）首次挂载会继承镜像内目录属主，需预创建并 chown；
# nuclei 运行时下载安装到 /home/escan/.local/bin（escane 用户可写）
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin escan \
    && mkdir -p /app/output /app/logs \
    && chown -R escan:escan /app /home/escan

USER escan
ENV PATH="/home/escan/.local/bin:${PATH}" \
    NUCLEI_BIN="/home/escan/.local/bin/nuclei"

# --- 构建期预下载 nuclei（ARG 可传 NUCLEI_VERSION / NUCLEI_MIRROR_PREFIX 换源）---
# 以 escan 用户身份安装到 $HOME/.local/bin，与上方 ENV/NUCLEI_PATH 配置一致；
# 失败不阻断构建（国内网络 GitHub 偶发不可达），entrypoint 启动时会检测并重试
ARG NUCLEI_VERSION="3.4.1"
ARG NUCLEI_MIRROR_PREFIX="https://ghfast.top/"
ENV NUCLEI_VERSION="${NUCLEI_VERSION}" \
    NUCLEI_MIRROR_PREFIX="${NUCLEI_MIRROR_PREFIX}"
RUN sh scripts/download_nuclei.sh || echo "[build] nuclei 预下载失败，启动时将重试"

EXPOSE 5050

# 健康检查：python 标准库探活（不依赖镜像内是否安装 curl/wget）
# 端口与 CMD 固定的 5050 一致
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5050/api/health', timeout=5)"]

ENTRYPOINT ["scripts/docker-entrypoint.sh"]
CMD ["serve", "--host", "0.0.0.0", "--port", "5050"]
