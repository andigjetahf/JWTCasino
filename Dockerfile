FROM node:20-bookworm-slim

ENV NODE_ENV=production
ENV PORT=3000
ENV DB_PATH=/app/data/casino.db

WORKDIR /app

COPY backend/package.json ./backend/package.json
RUN npm --prefix ./backend install --omit=dev && npm cache clean --force

COPY backend/src ./backend/src
COPY frontend ./frontend

RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 3000

CMD ["node", "backend/src/server.js"]
