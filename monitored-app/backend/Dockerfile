# Build context for this Dockerfile is ./monitored-app (see docker-compose.yml),
# so both backend/ and frontend/ are visible during the build.
FROM node:20-alpine
WORKDIR /app
COPY backend/package*.json ./
RUN npm install --omit=dev
COPY backend/ .
COPY frontend/ ../frontend
EXPOSE 4000
CMD ["node", "server.js"]
