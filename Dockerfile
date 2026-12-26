FROM golang:1.22-alpine AS build
RUN apk add --no-cache git
RUN git clone https://github.com/tomnomnom/waybackurls /src \
 && cd /src && git checkout 8d27cf3e3031de01179e8ba9127e968eb01008e9 \
 && CGO_ENABLED=0 go build -o /waybackurls .

FROM python:3.12-slim
COPY --from=build /waybackurls /usr/local/bin/waybackurls
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY config ./config
COPY scripts ./scripts
RUN pip install --no-cache-dir . && useradd -r app && mkdir logs && chown app logs
USER app
ENV WBMCP_POLICY=/app/config/policy.yaml \
    WBMCP_AUDIT=/app/logs/audit.jsonl \
    WBMCP_BINARY=/usr/local/bin/waybackurls \
    WBMCP_ROLE=analyst
ENTRYPOINT ["waybackurls-mcp"]
