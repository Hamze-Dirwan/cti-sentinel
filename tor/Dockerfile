FROM alpine:latest
RUN apk add --no-cache tor curl && \
    mkdir -p /var/lib/tor && \
    chown -R tor:tor /var/lib/tor && \
    chmod 700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER tor
EXPOSE 9050
HEALTHCHECK --interval=60s --timeout=15s --start-period=45s \
  CMD curl -sf --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip | grep -q '"IsTor":true' || exit 1
CMD ["tor", "-f", "/etc/tor/torrc"]