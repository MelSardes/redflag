# Multi-stage frontend.backend.Dockerfile for frontend (build with Node, serve with nginx)
FROM node:24-alpine AS builder
WORKDIR /app
# Copy frontend sources
COPY frontend/package.json frontend/package-lock.json* ./
COPY frontend/ .
# Install dependencies and build
RUN npm ci && npm run build

# Production image using nginx
FROM nginx:stable-alpine
COPY --from=builder /app/dist /usr/share/nginx/html
# Copy nginx config if present (optional)
# EXPOSE default 80
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]

