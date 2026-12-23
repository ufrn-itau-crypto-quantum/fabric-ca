#
# Copyright IBM Corp. All Rights Reserved.
#
# SPDX-License-Identifier: Apache-2.0
#

###############################################################################
# Build image
###############################################################################

# GO_IMAGE provides /usr/local/go: the official golang image by default, or the go-tlsext image of
# blockchain/src/go-tlsext, whose crypto/tls accepts registered signature schemes.
ARG GO_VER
ARG GO_IMAGE=golang:${GO_VER}
# LIBOQS_IMAGE provides /opt/liboqs, the liboqs of the Falcon BCCSP, see blockchain/src/liboqs.
ARG LIBOQS_IMAGE=liboqs:0.16.0
ARG UBUNTU_VER
FROM ${GO_IMAGE} AS go
FROM ${LIBOQS_IMAGE} AS liboqs

ARG UBUNTU_VER
FROM ubuntu:${UBUNTU_VER} AS builder

ARG TARGETARCH
ARG TARGETOS
ARG GO_VER
ARG GO_LDFLAGS
ARG GO_TAGS

RUN apt update && apt install -y \
    gcc \
    binutils-gold \
    git \
    curl \
    make \
    pkg-config

COPY --from=go /usr/local/go /usr/local/go
ENV GOBIN="/usr/local/go/bin" GOTOOLCHAIN=local
ENV PATH="$GOBIN:$PATH"
COPY --from=liboqs /opt/liboqs /opt/liboqs
ENV PKG_CONFIG_PATH=/build/fabric-ca/scripts/pkgconfig:/opt/liboqs/lib/pkgconfig

ADD . /build/fabric-ca
WORKDIR /build/fabric-ca

RUN go install \
    -tags "${GO_TAGS}" \
    -ldflags "${GO_LDFLAGS}" \
    github.com/hyperledger/fabric-ca/cmd/fabric-ca-server

RUN go install \
    -tags "${GO_TAGS}" \
    -ldflags "${GO_LDFLAGS}" \
    github.com/hyperledger/fabric-ca/cmd/fabric-ca-client


###############################################################################
# Runtime image
###############################################################################

ARG UBUNTU_VER
FROM ubuntu:${UBUNTU_VER}

RUN apt update
RUN DEBIAN_FRONTEND=noninteractive apt install -y tzdata

COPY --from=liboqs /opt/liboqs/lib /opt/liboqs/lib
RUN echo /opt/liboqs/lib > /etc/ld.so.conf.d/liboqs.conf && ldconfig

ENV FABRIC_CA_HOME /etc/hyperledger/fabric-ca-server
COPY --from=builder /usr/local/go/bin /usr/local/bin

EXPOSE 7054

CMD [ "fabric-ca-server", "start", "-b", "admin:adminpw" ]
