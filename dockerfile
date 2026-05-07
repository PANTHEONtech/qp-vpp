FROM ubuntu:22.04

# v26.06-rc0~469-gde8c4c80c
ARG VPP_VERSION=de8c4c80ceeef631f85672fdf3f0ffe7c86de634
ENV DEBIAN_FRONTEND=noninteractive

COPY /bin/qp-vpp /bin/qp-vpp
COPY /resources  /etc/qrypt
COPY /qrypt-sdk/token  /etc/qrypt/token
COPY /qrypt-sdk/QryptSecurity-c-linux-x86_64.tar.gz  /tmp/qrypt-sdk.tar.gz

# Install Qrypt Security SDK to the rpath baked into /bin/qp-vpp
RUN mkdir -p /usr/local/lib/qrypt /usr/local/include/qrypt /tmp/qrypt-sdk && \
    tar -xzf /tmp/qrypt-sdk.tar.gz -C /tmp/qrypt-sdk && \
    cp -r /tmp/qrypt-sdk/linux-x86_64/c/lib/* /usr/local/lib/qrypt/ && \
    cp -r /tmp/qrypt-sdk/linux-x86_64/c/include/* /usr/local/include/qrypt/ && \
    rm -rf /tmp/qrypt-sdk /tmp/qrypt-sdk.tar.gz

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
