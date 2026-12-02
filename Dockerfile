FROM python:3.12-slim

# 运行期环境：不写 .pyc、日志直出、pip 不保留缓存
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DB_PATH=/data/crash_groups.db

WORKDIR /app

# 先装依赖，利用 Docker 层缓存
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 再拷应用代码
COPY app ./app

# SQLite 数据目录（compose 中挂载命名卷）
RUN mkdir -p /data

EXPOSE 8000

# 容器内健康检查：不依赖 curl，用标准库访问 /healthz
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=12 \
    CMD python -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2); sys.exit(0 if r.status==200 else 1)"

# 容器内以非 root 运行；/data 由镜像创建且属主可写
RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /data /app
USER appuser

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
