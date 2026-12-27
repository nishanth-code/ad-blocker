# GoDNS ad blocker

GoDNS is a small Go DNS server for experimenting with network-wide domain blocking.

## First milestone

- Serves DNS over UDP and TCP.
- Returns NXDOMAIN for domains in configs/blocked-domains.txt and their subdomains.
- Uses DNS-over-HTTPS to Cloudflare by default, or plain DNS when given a host:port.
- Binds to 127.0.0.1:5353 by default so it is only reachable on the local machine.

## Run

Use Go 1.26 or newer, then run from the repository root:

    go run ./cmd/godns

Try a normal lookup and a blocked lookup:

    dig @127.0.0.1 -p 5353 example.com
    dig @127.0.0.1 -p 5353 doubleclick.net

To use ordinary DNS upstream instead of DoH:

    go run ./cmd/godns -upstream 1.1.1.1:53

Change settings with flags:

    go run ./cmd/godns -listen 127.0.0.1:5353 -upstream https://cloudflare-dns.com/dns-query -blocklist configs/blocked-domains.txt

The blocklist is read at startup. Add one domain per line; a line beginning with # is a comment. Rules include subdomains.

## Network access

For a different listener address, pass -listen. Only expose the DNS port to trusted client addresses through the host firewall and cloud network rules. Do not leave this server reachable from the public internet as an unrestricted resolver.

DoH encrypts the upstream connection between GoDNS and the provider. Next steps can add caching, threat-list updates, query analytics, and device-specific policies.
