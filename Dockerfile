FROM python:3.13-alpine AS builder
#RUN apt-get update; apt-get -y upgrade; apt-get clean; apt-get install binutils git -y
RUN apk add --no-cache \
     binutils \
     git \
     gcc \
     musl-dev \
     linux-headers \
     python3-dev \
     zlib-dev

# Default ENVS
ENV MAX_RETRY_COUNT=3 

RUN pip3 install --upgrade pip
RUN pip3 install --no-cache-dir PyInstaller loguru prometheus_client click pyyaml
RUN pip3 install git+https://github.com/almottier/TapoP100.git@main

COPY . /app
WORKDIR /app

RUN python3 -m PyInstaller main.py --onefile --hidden-import loguru --hidden-import prometheus_client --hidden-import PyP100

FROM python:3.13-alpine
COPY --from=builder /app/dist /app/dist
ENV PORT=9333
EXPOSE $PORT
CMD /app/dist/main --tapo-email=$TAPO_EMAIL --tapo-password=$TAPO_PASSWORD --config-file=/app/tapo.yaml --prometheus-port=$PORT
