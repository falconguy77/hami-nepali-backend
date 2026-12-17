FROM node:22-bookworm-slim

RUN apt-get update && apt-get install -y python3 make g++ && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package*.json ./

# Force clean native compilation for better-sqlite3 inside this container
RUN npm ci --omit=dev --build-from-source

COPY . .

RUN mkdir -p data uploads

EXPOSE 3010

CMD ["node", "server.js"]
