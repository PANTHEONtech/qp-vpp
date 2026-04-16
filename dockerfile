FROM ubuntu:22.04

# v26.06-rc0~469-gde8c4c80c
ARG VPP_VERSION=de8c4c80ceeef631f85672fdf3f0ffe7c86de634
ENV DEBIAN_FRONTEND=noninteractive

COPY /bin/qp-vpp /bin/qp-vpp
COPY /resources  /etc/qrypt
COPY /qrypt-sdk/token  /etc/qrypt
COPY /qrypt-sdk/qrypt-security-0.11.23-ubuntu.tgz  /etc/qrypt

RUN echo "eefe28bd9d6e333ff903151baf0817d9d03c31cdcca98090ad9fb3d85336793d  /etc/qrypt/qrypt-security-0.11.23-ubuntu.tgz" | sha256sum -c -

WORKDIR /etc/qrypt
RUN tar -xzf qrypt-security-0.11.23-ubuntu.tgz && \
    cp -r qrypt-security-0.11.23-ubuntu/include/* /usr/local/include/ && \
    cp -r qrypt-security-0.11.23-ubuntu/lib/* /usr/local/lib/ && \
    rm -rf qrypt-security-0.11.23-ubuntu && \
    rm -rf qrypt-security-0.11.23-ubuntu.tgz

RUN apt-get update && apt-get install -y \
    git \
    build-essential \
    clang-12 \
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

ENV CC=clang-12
ENV CXX=clang++-12

WORKDIR /opt
RUN git clone https://github.com/FDio/vpp.git
WORKDIR /opt/vpp

RUN git checkout ${VPP_VERSION}
RUN git submodule update --init --recursive

RUN ./configure
RUN ninja install

RUN mkdir -p /run/vpp /etc/vpp
COPY startup.conf /run/vpp/startup.conf
RUN export PATH=$PATH:/opt/vpp/build-root/build-vpp-native/vpp/bin

EXPOSE 5002

CMD ["vpp", "-c", "/run/vpp/startup.conf"]
