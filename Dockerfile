FROM golang:1.23-alpine AS citadel-builder

RUN apk add --no-cache git make
WORKDIR /build
RUN git clone https://github.com/TryMightyAI/citadel.git .
RUN go build -o citadel ./cmd/gateway

FROM python:3.12-slim

WORKDIR /app

# Copy Citadel binary
COPY --from=citadel-builder /build/citadel /usr/local/bin/citadel

# Install Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app code
COPY *.py .

# Start script runs both Citadel and the Python app
COPY start.sh .
RUN chmod +x start.sh

EXPOSE 5000 9090

CMD ["./start.sh"]
