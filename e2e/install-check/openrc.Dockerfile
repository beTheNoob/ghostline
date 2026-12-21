# Alpine with OpenRC as init, for a real `ghostline install`.
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}alpine:3.20
COPY extra-ca.crt /tmp/extra-ca.crt
RUN cat /tmp/extra-ca.crt >> /etc/ssl/certs/ca-certificates.crt \
 && apk add --no-cache openrc bash zsh util-linux \
 && sed -i 's/^#rc_sys=""/rc_sys="docker"/' /etc/rc.conf \
 && echo 'rc_provide="loopback net"' >> /etc/rc.conf
CMD ["/sbin/init"]
