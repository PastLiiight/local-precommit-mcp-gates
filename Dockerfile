FROM python:3.12-slim-bookworm

LABEL org.opencontainers.image.title="Past Light Local Pre-Commit MCP Gates" \
      org.opencontainers.image.description="Zero-port offline stdio MCP server for pre-commit secret, SQL migration, PII/HIPAA/PCI, and reliability gates" \
      org.opencontainers.image.source="https://github.com/PastLiiight/local-precommit-mcp-gates" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN groupadd --gid 10001 mcp && \
    useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin mcp && \
    mkdir -p /app /workspace && \
    chown mcp:mcp /app /workspace

WORKDIR /workspace

COPY --chown=mcp:mcp --chmod=0555 mcp_server.py /app/mcp_server.py

USER mcp

ENTRYPOINT ["python", "/app/mcp_server.py"]
