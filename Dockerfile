# syntax=docker/dockerfile:1
# The uv image is built on python:3.15-slim-trixie, so the virtual environment made in the first
# stage also works in the second. Keep the Python and Debian versions of both stages the same.
FROM ghcr.io/astral-sh/uv:0.13.6-python3.15-trixie-slim AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
# Dependencies first, in their own layer: code changes do not reinstall them.
COPY pyproject.toml uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project
COPY README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

FROM python:3.15-slim-trixie
COPY --from=build /app/.venv /app/.venv
ENV EWSGW_CONFIG=/etc/ewsgw/config.toml PYTHONDONTWRITEBYTECODE=1
# Any non-root user works: nothing in the image is written to. compose.yaml overrides this one.
USER 1000:1000
EXPOSE 1110 1025
# Not `uv run`: ewsgw must receive SIGTERM itself.
ENTRYPOINT ["/app/.venv/bin/ewsgw"]
