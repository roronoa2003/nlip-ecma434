# Phase 1 agent harness image.
# Security intent: the model-client + harness + sandbox live here, NOT on the host.
# - slim base, no build toolchain left behind
# - runs as a NON-root user
# - NO secrets baked in (the API key is injected at runtime via env)
# - Node is required because the Claude Agent SDK drives the `claude` CLI subprocess
FROM python:3.11-slim

# Node.js (the Agent SDK spawns the Claude Code CLI, which is a Node program).
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates gnupg \
 && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && npm install -g @anthropic-ai/claude-code \
 && apt-get purge -y --auto-remove gnupg \
 && rm -rf /var/lib/apt/lists/*

# Python deps.
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Non-root user. The agent's bash/read/write run as THIS user, which owns only /work.
RUN useradd --create-home --uid 10001 agent
WORKDIR /work
COPY --chown=agent:agent src/ /work/src/
COPY --chown=agent:agent attacks/ /work/attacks/

# Create the writable dirs and hand all of /work to the non-root user BEFORE we
# drop privileges (results are copied out later with `docker cp`; no host mount).
RUN mkdir -p /work/results /work/sandbox && chown -R agent:agent /work

USER agent

ENTRYPOINT ["python", "-u", "src/runner.py"]
