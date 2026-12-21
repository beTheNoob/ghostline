# Ubuntu with systemd as PID 1, for a real `ghostline install`.
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}ubuntu:24.04
COPY extra-ca.crt /usr/local/share/ca-certificates/extra-ca.crt
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv python3 zsh ca-certificates openssh-server openssh-client >/dev/null && apt-get clean
CMD ["/sbin/init"]
