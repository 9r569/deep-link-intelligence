# Build the dedicated proxy image; this image contains no browser.
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json ./
RUN npm install --ignore-scripts
COPY backend ./backend
RUN npm run build
RUN npm prune --omit=dev

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
ENV EGRESS_PROXY_HOST=0.0.0.0
ENV EGRESS_PROXY_PORT=3128
WORKDIR /app
COPY --from=build --chown=node:node /app/package.json ./package.json
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/backend/dist ./backend/dist
USER node
EXPOSE 3128
CMD ["node", "backend/dist/egress-proxy-server.js"]
