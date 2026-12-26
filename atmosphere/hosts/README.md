# Atmosphere hosts template

`emummc.txt.example` is a documentation-only template showing optional
telemetry-blocking entries.

When using `switch-ctest-proxy` on `127.0.0.1:18081`, configure the Wi-Fi proxy
in Switch System Settings rather than redirecting `ctest.cdn.n.nintendoswitch.cn`
through DNS MITM.

If you already have a DNS MITM file blocking `*nintendo*`, note that HTTPS
`CONNECT` requests still resolve hostnames through Switch DNS (`sfdnsres`), so
blocked domains will resolve to `127.0.0.1` and be refused by `is_public_ipv4()`
(returning `502 Bad Gateway` and logging `DNS failure` / connection failure).
