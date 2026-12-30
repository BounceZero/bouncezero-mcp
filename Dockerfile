FROM node:22-alpine
WORKDIR /app
COPY package.json index.js LICENSE ./
ENTRYPOINT ["node", "index.js"]
