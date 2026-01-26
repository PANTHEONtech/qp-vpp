FROM ubuntu:22.04

ARG VPP_VERSION=v23.06
ENV DEBIAN_FRONTEND=noninteractive

COPY cmd/qp-vpp/qp-vpp /bin/qp-vpp

RUN apt-get update && apt-get install -y \
    git \
    build-essential \
    ninja-build \
    cmake \
    python3 \
    python3-pip \
    python3-ply \
    libnuma-dev \
    libpcap-dev \
    libssl-dev \
    libelf-dev \
    iproute2 \
    ca-certificates \
    curl \
    vim \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt
RUN git clone https://github.com/FDio/vpp.git
WORKDIR /opt/vpp

RUN git checkout ${VPP_VERSION}
COPY wireguard.patch /opt/vpp/wireguard.patch
RUN git apply wireguard.patch

RUN ./configure
RUN ninja install

RUN mkdir -p /run/vpp /etc/vpp
COPY startup.conf /run/vpp/startup.conf
RUN export PATH=$PATH:/opt/vpp/build-root/build-vpp-native/vpp/bin

EXPOSE 5002

CMD ["vpp", "-c", "/run/vpp/startup.conf"]