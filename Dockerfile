# The shared packages come from the sibling checkout, passed as the build context "shared".
FROM scratch AS shared

FROM python:3.13-slim
WORKDIR /app
COPY --from=shared / /shared
RUN pip install --no-cache-dir /shared/agentonex-authz /shared/agentonex-contracts
COPY pyproject.toml ./
COPY src ./src
COPY migrations ./migrations
# Editable, so the code still finds ../../../migrations.
RUN pip install --no-cache-dir -e . "uvicorn>=0.30" && useradd --system app
USER app
EXPOSE 8006
CMD ["uvicorn", "agentonex_platform_api.main:app", "--host", "0.0.0.0", "--port", "8006"]
