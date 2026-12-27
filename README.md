# GoDNS ad blocker

GoDNS is a small Go DNS server for experimenting with network-wide domain blocking.

## Features

- Serves DNS over UDP and TCP.
- Returns NXDOMAIN for domains in configs/blocked-domains.txt and their subdomains.
- Uses DNS-over-HTTPS to Cloudflare by default, or plain DNS when given a host:port.
- Caches successful upstream answers in a bounded in-memory LRU until their DNS TTL expires.
- Keeps a bounded, in-memory recent-query history.
- Provides a local web page for custom block and allow rules and base list refresh.
- Binds DNS and web listeners to localhost by default.

## Build and run

Use Go 1.26 or newer from PowerShell:

    Set-Location D:\goDns\ad-blocker
    go build -o .\godns.exe .\cmd\godns
    .\godns.exe

Open the rules page at http://127.0.0.1:8080. The page adds and removes custom block and allow rules, refreshes the base list, and shows cache metrics plus recent DNS queries. Allow rules override the imported base list and custom block rules. Changes apply immediately and persist in configs/custom-blocked-domains.txt and configs/allowed-domains.txt.

Recent query history is kept in memory, shows at most 500 requests by default, and clears when GoDNS restarts. Use -query-log-size to change the limit.

Cache capacity defaults to 25,000 entries. Set -cache-size 0 to disable caching.

The base blocklist is a local snapshot of StevenBlack Unified Hosts. Click Refresh StevenBlack blocklist in the web page to download, validate, and activate a newer snapshot without restarting GoDNS. A failed download or validation keeps the current list active. The loader accepts plain domain-per-line lists and hosts-file entries such as 0.0.0.0 ads.example, and deduplicates domains. The refresh source can be changed with -blocklist-url.

For a different listener address, pass -listen. To move the web page to another local port, pass -web-listen 127.0.0.1:8081. Pass -web-listen "" to disable the page.

## DNS lookup examples

In a second PowerShell window:

    nslookup
    server 127.0.0.1
    example.com
    doubleclick.net
    exit

example.com should resolve. doubleclick.net should return NXDOMAIN.

To use ordinary DNS upstream instead of DoH:

    .\godns.exe -upstream 1.1.1.1:53

The upstream timeout defaults to 8 seconds and can be changed with -timeout.

## Network access

The web page is bound to 127.0.0.1 by default. Keep it local. Later, on the Oracle VM, use an SSH tunnel to reach it. Do not expose the rules page or DNS service broadly to the internet. While Pi-hole is listening on port 53, GoDNS must use another DNS port.
