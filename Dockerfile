FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY api ./api
RUN useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app
USER appuser
ENV PYTHONPATH=/app/src
EXPOSE 8094
CMD ["python", "-m", "tax_verifier.server", "--host", "0.0.0.0", "--port", "8094"]
