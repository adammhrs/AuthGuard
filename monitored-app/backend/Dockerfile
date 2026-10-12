FROM node:20

WORKDIR /app

COPY backend/package*.json ./

RUN npm install --omit=dev

COPY backend/ ./
COPY frontend/ ../frontend

EXPOSE 4000

CMD ["node", "server.js"]