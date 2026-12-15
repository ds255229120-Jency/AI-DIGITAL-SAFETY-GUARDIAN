# Container image for the backend + dashboard (Railway, Fly.io, a VPS, ...).
# Build:  docker build -t guardian .
# Run:    docker run -p 4000:4000 -e JWT_SECRET=$(openssl rand -hex 32) -v guardian-data:/data guardian
FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production DATA_DIR=/data PORT=4000
COPY engine ./engine
COPY backend/package*.json ./backend/
RUN cd backend && npm install --omit=dev
COPY backend ./backend
RUN mkdir -p /data && chown -R node:node /data
USER node
EXPOSE 4000
HEALTHCHECK CMD wget -qO- http://localhost:4000/api/health || exit 1
CMD ["node", "backend/src/server.js"]
