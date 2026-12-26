# Formal Verification (CBMC)

`cbmc_verify.c` provides [CBMC](https://www.cprover.org/cbmc/) bounded model
checking harnesses targeting `src/proxy_logic.c` directly (the exact code
compiled into the Nintendo Switch sysmodule).

## Properties Verified

1. **`verify_is_public_ipv4`** (exhaustive over all $2^{32}$ IPv4 addresses):
   - No RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
     unspecified (`0.0.0.0/8`), CGNAT (`100.64.0.0/10`), loopback
     (`127.0.0.0/8`), link-local (`169.254.0.0/16`), or multicast/reserved
     (`224.0.0.0+`) address is ever accepted.
2. **`verify_is_valid_hostname`** (bounded symbolic buffer):
   - Memory safety and bounds checks.
   - Any accepted hostname has length in `[1, 253]`, contains only
     `[A-Za-z0-9.-]`, has no leading/trailing `.` or `-`, and no `..`.
   - `NULL` and oversized (`254+`) inputs are always rejected.
3. **`verify_find_header_end`** (bounded symbolic buffer):
   - Memory safety, `len >= 4`, `end + 4 <= len`, and exact `\r\n\r\n` match.
4. **`verify_parse_proxy_request_arbitrary`** (bounded symbolic buffer):
   - Memory safety (bounds, pointers, signed/unsigned overflow).
   - Returned action matches `req.action` and is a valid `ProxyAction` value.
   - `req.trailing_offset <= len` always holds (`0` on invalid/incomplete).
   - `PROXY_ACTION_CHECK_GET` is only returned when the request starts with `GET`.
   - `PROXY_ACTION_CHECK_HEAD` is only returned when the request starts with `HEAD`.
   - `PROXY_ACTION_CONNECT_HTTPS` guarantees `connect_port == 443` and a
     NUL-terminated, valid hostname in `connect_host`.
   - `NULL` buffers/outputs and oversized requests are always rejected.
5. **`verify_connect_port_restriction`** (symbolic port bytes):
   - `CONNECT` requests never succeed with any port other than `443`.

## Running Locally

```sh
CBMC_FLAGS="--bounds-check --pointer-check --signed-overflow-check --unsigned-overflow-check --div-by-zero-check --memory-leak-check"

cbmc verification/cbmc_verify.c src/proxy_logic.c --function verify_is_public_ipv4 $CBMC_FLAGS
cbmc verification/cbmc_verify.c src/proxy_logic.c --function verify_is_valid_hostname --unwind 18 $CBMC_FLAGS
cbmc verification/cbmc_verify.c src/proxy_logic.c --function verify_find_header_end --unwind 26 $CBMC_FLAGS
cbmc verification/cbmc_verify.c src/proxy_logic.c --function verify_parse_proxy_request_arbitrary --unwind 26 $CBMC_FLAGS
cbmc verification/cbmc_verify.c src/proxy_logic.c --function verify_connect_port_restriction --unwind 32 $CBMC_FLAGS
```

These exact checks run automatically in `.github/workflows/ci.yml` on every
push and pull request.
