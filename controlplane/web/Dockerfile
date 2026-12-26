# syntax=docker/dockerfile:1
# The SvelteKit admin panel. Built and served by Node, not Bun: bun requires AVX2 on x86_64 and
# dies with SIGILL (exit 132) on older server CPUs, which turns a working panel into a failed
# build for no benefit - server.js is plain node:http and the panel is not CPU-bound.
#
# Debian slim rather than alpine on purpose: Tailwind 4 pulls native binaries (oxide/lightningcss)
# and the glibc builds are the well-trodden path, so this avoids a second class of musl surprises.
FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY package.json ./
# The repo ships bun.lock, not package-lock.json, so the ^ ranges are resolved here. The fallback
# keeps a peer-dependency conflict in SvelteKit's fast-moving tree from failing the whole build.
RUN npm install --no-audit --no-fund \
    || npm install --no-audit --no-fund --legacy-peer-deps

COPY . .
# `npm run build` runs the prebuild hook (svelte-kit sync) before vite build.
RUN npm run build

FROM node:22-bookworm-slim
WORKDIR /app

# 0.0.0.0 because the container has to accept connections from the compose network, not just
# its own loopback; CONTROLPLANE_UPSTREAM is overridden per-deployment when the service is not
# named "controlplane".
ENV NODE_ENV=production \
    CONTROLPLANE_WEB_HOST=0.0.0.0 \
    CONTROLPLANE_WEB_PORT=3000 \
    CONTROLPLANE_UPSTREAM=http://controlplane:8080

# build/handler.js is bundled, but it keeps its package dependencies external, so node_modules
# has to travel with it.
COPY --from=build /app/build ./build
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/server.js ./server.js
COPY --from=build /app/package.json ./package.json

EXPOSE 3000
CMD ["node", "server.js"]
