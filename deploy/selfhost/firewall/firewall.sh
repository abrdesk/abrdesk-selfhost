#!/bin/sh
# What a computer may reach: the internet, and guacd's answers. Not this server, not the network it
# is in, not the cloud's metadata address (169.254.169.254).
#
# - One nftables table of our own on the host (compose: network_mode host). A drop here is final
#   whatever Docker's own rules say, so it is the same with iptables-nft, iptables-legacy and
#   Docker's nftables backend, and a Docker restart does not touch it.
# - The rules are for every bridge named abrd-* (orchestrator/templates.js bridgeName), so a new
#   computer needs no change here.
# - /run/firewall is the host's /run/abrdesk (memory: empty after a reboot). firewall-on in it says
#   the rules are on; Docker starts no computer without that file. dns (from the orchestrator)
#   holds the server's own resolvers: Docker asks them from inside the computer's network, so a
#   private one is let through, on port 53 only.
# - Every second the rules are compared with what was set, and set again if someone changed them.
#   While this does not run nobody does that, so the file goes with it: computers that run keep
#   running behind the rules, and none starts until it is back.
# ALLOW_LAN=on lets computers reach private addresses. Never this server or 169.254.0.0/16.
set -u
DIR=/run/firewall
MARK=$DIR/firewall-on
rm -f "$MARK"             # one left by a run that was killed says nothing
case ${ALLOW_LAN:-off} in
    on) lan= ;;
    off) lan='ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15 } drop' ;;
    *) echo "firewall: ABRDESK_ALLOW_LAN must be on or off" >&2; exit 1 ;;
esac

rules() {
    dns=$(grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$DIR/dns" 2>/dev/null | sort -u | paste -sd, -)
    dns=${dns:+"ip daddr { $dns } meta l4proto { tcp, udp } th dport 53 accept"}
    # "table" then "delete table": works whether it is there or not; nft -f is all or nothing
    cat <<EOF
table inet abrdesk
delete table inet abrdesk
table inet abrdesk {
    chain forward {
        type filter hook forward priority -10; policy accept;
        # guacd and its computer on one bridge pass here when br_netfilter is on; between two
        # bridges Docker's own isolation refuses
        iifname "abrd-*" oifname "abrd-*" accept
        # a port that a container of this server publishes
        iifname "abrd-*" ct status dnat drop
        $(echo "$dns" | sed 's/^./iifname "abrd-*" &/')
        # the computers' networks are IPv4 only; the server's neighbours may have public IPv6 addresses
        iifname "abrd-*" meta nfproto ipv6 drop
        iifname "abrd-*" ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } drop
        $(echo "$lan" | sed 's/^./iifname "abrd-*" &/')
    }
    chain input {
        type filter hook input priority -10; policy accept;
        $(echo "$dns" | sed 's/^./iifname "abrd-*" &/')
        iifname "abrd-*" drop
    }
}
EOF
}
now() { nft list table inet abrdesk 2>/dev/null; }

trap 'rm -f "$MARK"; exit 0' TERM INT      # the rules stay
want= is=
while :; do
    new=$(rules)
    if [ "$new" != "$want" ] || [ -z "$is" ] || [ "$(now)" != "$is" ]; then
        if echo "$new" | nft -f - && is=$(now) && [ -n "$is" ]; then
            want=$new
            echo "firewall: on (private network: ${ALLOW_LAN:-off})"
        else
            want= is=
            echo "firewall: the rules could not be set; no computer will start" >&2
        fi
    fi
    if [ -n "$is" ]; then [ -f "$MARK" ] || : > "$MARK"; else rm -f "$MARK"; fi
    sleep 1 & wait $!
done
