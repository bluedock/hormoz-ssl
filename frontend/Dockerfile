# --- build stage ---
# Vite 7 needs Node 20.19 or newer; the image pins a known good release.
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
# The lock file decides the versions, so the image carries the same
# dependencies as the pipeline.
RUN npm ci --no-audit --no-fund
COPY . .
ARG VITE_API_BASE=/api/v1
ENV VITE_API_BASE=${VITE_API_BASE}
RUN npm run build

# --- runtime stage ---
FROM nginx:1.27-alpine
RUN apk add --no-cache curl
COPY --from=build /app/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY nginx-security-headers.conf /etc/nginx/security-headers.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
