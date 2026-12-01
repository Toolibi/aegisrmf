FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 AEGIS_DATA_DIR=/tmp/aegis-data
RUN useradd --create-home --uid 10001 aegis
WORKDIR /app
COPY pyproject.toml alembic.ini docker-entrypoint.sh ./
COPY aegisrmf ./aegisrmf
COPY alembic ./alembic
COPY tools ./tools
COPY tests/fixtures/synthetic ./tests/fixtures/synthetic
RUN pip install --no-cache-dir ".[oscal]" && chown -R aegis /app
USER 10001
EXPOSE 8000
ENTRYPOINT ["./docker-entrypoint.sh"]
