# Dockerfile — reverse proxy mode (works for any stack)
FROM node:20-alpine
WORKDIR /opt/powgate
COPY package.json bin bin
COPY src src
# Configure via environment:
#   POWGATE_SECRET=<long random string>
#   POWGATE_UPSTREAM=http://host.docker.internal:3000  (or your service name)
ENV POWGATE_SECRET=change-me-to-a-long-random-string
EXPOSE 8787
CMD ["node", "bin/powgate.js", "proxy", "--port", "8787", "--host", "0.0.0.0", "--upstream", "http://host.docker.internal:3000"]
