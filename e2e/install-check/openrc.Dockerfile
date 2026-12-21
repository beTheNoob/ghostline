# Alpine with OpenRC as init, for a real `ghostline install`.
# Root's shell is set to bash: Ghostline captures bash and zsh, not ash.
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}alpine:3.20
COPY extra-ca.crt /tmp/extra-ca.crt
RUN cat /tmp/extra-ca.crt >> /etc/ssl/certs/ca-certificates.crt \
 && apk add --no-cache openrc bash zsh util-linux openssh python3 \
 && sed -i 's|^\(root:[^:]*:0:0:[^:]*:[^:]*:\).*|\1/bin/bash|' /etc/passwd \
 && sed -i 's/^#rc_sys=""/rc_sys="docker"/' /etc/rc.conf \
 && echo 'rc_provide="loopback net"' >> /etc/rc.conf
CMD ["/sbin/init"]
