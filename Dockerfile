FROM node:24-slim AS build

WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

FROM node:24-slim

WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY package.json package-lock.json ./
COPY index.html server.js database.js ./
COPY backup.js restore-backup.js retention.js ./

RUN mkdir -p /data/backups && chmod 700 /data /data/backups

ENV NODE_ENV=production
ENV DB_PATH=/data/astra.db
ENV BACKUP_DEST_DIR=/data/backups

EXPOSE 3000
CMD ["node", "server.js"]
