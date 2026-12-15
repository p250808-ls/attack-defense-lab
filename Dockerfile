# 本機練習環境：只給 docker compose 用，不推到任何映像檔倉庫、不部署
FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.9 /uv /bin/uv
WORKDIR /lab
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY app ./app
ENV PATH="/lab/.venv/bin:$PATH"
