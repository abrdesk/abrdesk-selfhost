# The computers' firewall (firewall.sh): one nftables table on the host, and nothing else
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache nftables
COPY firewall.sh /firewall.sh
# The rules are on: the orchestrator waits for this before it starts any computer
HEALTHCHECK --interval=5s --timeout=3s --start-period=20s --start-interval=1s CMD test -f /run/firewall/firewall-on
ENTRYPOINT ["sh", "/firewall.sh"]
