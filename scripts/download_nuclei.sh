#!/bin/sh
# 运行时下载 nuclei 二进制（构建环境无法访问 github 时使用）
# 失败不阻断应用启动，仅记录警告（扫描功能不可用，其他功能正常）
set -e

NUCLEI_BIN="/usr/local/bin/nuclei"
NUCLEI_VERSION="${NUCLEI_VERSION:-3.4.1}"

# 已存在则跳过
if [ -f "$NUCLEI_BIN" ]; then
    echo "[nuclei] 已存在 ($NUCLEI_BIN)，跳过下载"
    exit 0
fi

# 检测架构
ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  NUCLEI_ARCH="amd64" ;;
    aarch64) NUCLEI_ARCH="arm64" ;;
    *) echo "[nuclei] 不支持的架构: $ARCH，跳过"; exit 0 ;;
esac

URL="https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip"
# GitHub 直连不通时用国内镜像（ghfast.top）作为 fallback
MIRROR_PREFIX="https://ghfast.top/"
echo "[nuclei] 下载: $URL"

# 尝试下载（最多 3 次，每次超时 60s；GitHub 失败后尝试镜像）
for i in 1 2 3; do
    DOWNLOAD_URL="$URL"
    # 第 2 次起切换到镜像
    if [ "$i" -ge 2 ]; then
        DOWNLOAD_URL="${MIRROR_PREFIX}${URL}"
        echo "[nuclei] 切换镜像: $DOWNLOAD_URL"
    fi
    if curl -fsSL --connect-timeout 30 --max-time 120 -o /tmp/nuclei.zip "$DOWNLOAD_URL" 2>&1; then
        if unzip -o /tmp/nuclei.zip -d /tmp/nuclei-extract 2>/dev/null; then
            find /tmp/nuclei-extract -name "nuclei" -type f -exec cp {} "$NUCLEI_BIN" \;
            chmod +x "$NUCLEI_BIN"
            rm -rf /tmp/nuclei.zip /tmp/nuclei-extract
            echo "[nuclei] 安装成功: $("$NUCLEI_BIN" -version 2>&1 | head -1)"
            exit 0
        fi
    fi
    echo "[nuclei] 第 $i 次尝试失败，重试..."
    sleep 2
done

echo "[nuclei] ⚠ 下载失败，nuclei 扫描功能不可用（其他功能不受影响）"
echo "[nuclei]   可在容器内手动安装: curl -fsSL $URL -o /tmp/n.zip && unzip /tmp/n.zip"
exit 0  # 不以错误退出，不阻断应用启动
