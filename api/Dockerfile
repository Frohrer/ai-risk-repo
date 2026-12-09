FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
	&& npm install -g wrangler@4 && npm cache clean --force
ENV WRANGLER_SEND_METRICS=false
WORKDIR /api
CMD ["sh", "-c", "[ -f .dev.vars ] || cp .dev.vars.example .dev.vars; wrangler d1 migrations apply DB --local && wrangler dev --local --ip 0.0.0.0 --port 8789"]
