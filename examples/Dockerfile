# Dockerfile — reverse proxy mode (works for any stack)
# Build from repo root:
#   docker build -f examples/Dockerfile -t powgate .
# Run (secret comes from the environment; there is no default):
#   docker run --rm -p 127.0.0.1:8787:8787 -e POWGATE_SECRET=$(openssl rand -hex 24) powgate
# Upstream defaults to http://host.docker.internal:3000. On Linux add:
#   --add-host=host.docker.internal:host-gateway
# or override by passing your own command after the image name.
FROM node:20-alpine
WORKDIR /opt/powgate
COPY package.json ./
COPY bin ./bin
COPY src ./src
ENV NODE_ENV=production
EXPOSE 8787
CMD ["node", "bin/powgate.js", "proxy", "--port", "8787", "--host", "0.0.0.0", "--upstream", "http://host.docker.internal:3000"]
