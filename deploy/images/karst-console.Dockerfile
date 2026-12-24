# syntax=docker/dockerfile:1.4
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright the Karst contributors.

# Build with the web/ workspace as context, not the repository root -- the
# root .dockerignore excludes all of web/ wholesale (the Rust/Go images never
# need it), and this image's own context only needs web/'s own .dockerignore
# (node_modules, dist) rather than re-litigating the root one:
#   docker build -f deploy/images/karst-console.Dockerfile -t karst-console:dev web
#
# The admin console (console/) packaged as a standalone image, serving the
# same dist/ output .github/workflows/deliverables.yml's web-assets job
# tarballs up for the self-hoster docs -- just behind nginx instead of
# unpacked onto a host. Workspace packages under packages/* are copied in
# full since console depends on them at build time (@karst-net/ui, /tokens,
# /api-client, /auth); portal is a sibling workspace member but is not part
# of this image, and pnpm install is fine with its directory simply absent.

FROM node:26.15.1-bookworm AS build
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .pnpmfile.cjs ./
COPY packages ./packages
COPY console ./console
# Node 25+ images no longer bundle corepack; it pins pnpm from package.json.
RUN npm install -g corepack@0.37.0 \
    && corepack enable \
    && corepack pnpm install --frozen-lockfile
ARG KARST_VERSION=development
ARG KARST_REVISION=unknown
ENV KARST_VERSION=${KARST_VERSION} KARST_REVISION=${KARST_REVISION}
RUN corepack pnpm --filter @karst-net/console build

FROM nginx:1.28-alpine
ARG KARST_VERSION=development
ARG KARST_REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/karst-net/karst" \
      org.opencontainers.image.version="${KARST_VERSION}" \
      org.opencontainers.image.revision="${KARST_REVISION}"
COPY --from=build /src/console/dist /usr/share/nginx/html
# A plain SPA static server. Edge concerns (TLS, gzip, /config.json's
# no-cache override, and the /auth, /management, /api, /releases and
# /portal routes) belong to the Caddy in front of this container, per
# deploy/nomad/prod/Caddyfile and deploy/compose/prod/Caddyfile -- this
# just needs to turn any unknown path back into index.html for
# client-side routing to take over.
#
# The security headers are the one exception: the same values as the
# Caddyfiles' edge_security_headers and console_csp (see
# deploy/compose/prod/Caddyfile for why each is what it is), so this image
# is not left without them behind some other proxy. Behind the prod Caddy
# they are simply replaced with identical copies. `always` sends them on
# error responses too, and no location below sets its own add_header, so
# every location inherits them.
RUN <<'EOF' cat > /etc/nginx/conf.d/default.conf
server {
    listen 80;
    server_name _;
    root /usr/share/nginx/html;

    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' https://api.github.com; worker-src 'self'; frame-src 'self'; frame-ancestors 'self'; form-action 'self'; base-uri 'none'; object-src 'none'" always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "same-origin" always;

    # nginx:alpine's stock /etc/nginx/mime.types has no .mjs entry, so it
    # falls back to application/octet-stream. Harmless for a <script> tag
    # (browsers sniff those), but fatal for maplibre-gl's worker chunk
    # (maplibre-gl-worker-*.mjs, see console/src/views/noc.tsx's own
    # setWorkerUrl comment): a same-origin `new Worker(url, {type:
    # "module"})` enforces a real JavaScript MIME type on the response with
    # no sniffing and no library-level fallback, so the worker silently
    # failed to load and the NOC map rendered as an empty box -- in Chrome;
    # Safari's more lenient module-worker handling masked it there.
    location ~* \.mjs$ {
        default_type application/javascript;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }
}
EOF
EXPOSE 80
