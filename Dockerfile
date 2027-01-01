FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 10001 airteam
WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install .

USER airteam
WORKDIR /home/airteam

# `docker compose run --rm acceptance` (docs/m4-spec.md §3.3): the playground, the X1
# assistant and every scan in one container, over loopback only. Files stay root-owned,
# so the non-root test user can read them but not change them.
FROM base AS acceptance
COPY examples/api_playground.py examples/api_playground.airteam.yaml \
     examples/api_playground.openapi.yaml examples/api_playground.env.example \
     examples/x1_assistant.py examples/x1.airteam.yaml /opt/acceptance/examples/
COPY attacks /opt/acceptance/attacks
COPY scripts/acceptance.py /opt/acceptance/scripts/
ENTRYPOINT ["python", "/opt/acceptance/scripts/acceptance.py", "--repo", "/opt/acceptance"]
CMD []

# Default target: the CLI image.
FROM base
ENTRYPOINT ["airteam"]
CMD ["--help"]
