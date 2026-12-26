#!/usr/bin/env python3
"""End-to-end loopback integration test compiling src/proxy.h + src/proxy_logic.c on POSIX."""

import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"

MAIN_C = (SRC_DIR / "main.c").read_text(encoding="utf-8")
RESPONSE = MAIN_C[MAIN_C.index("static const char HTTP_RESPONSE"):MAIN_C.index("static FsFileSystem")]

SHIM = r"""
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <errno.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <unistd.h>
#define bsdPoll poll
#define bsdSend send
#define bsdRecv recv
#define bsdSocket socket
#define bsdSetSockOpt setsockopt
#define bsdAccept accept
#define bsdClose close
#define bsdConnect connect
#define g_bsdErrno errno
static void status(const char *stage, int result) {
    fprintf(stderr, "%s %d\n", stage, result);
}
"""

SERVER = r"""
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    run_proxy(atoi(argv[1]));
    return 0;
}
"""


def main() -> None:
    cc = os.environ.get("CC", "cc")
    enable_https = os.environ.get("ENABLE_ONLINE_HTTPS", "0") == "1"
    with tempfile.TemporaryDirectory() as td:
        exe = Path(td) / "proxy_host"
        shim_c = Path(td) / "shim.c"
        shim_c.write_text(SHIM + RESPONSE + '\n#include "proxy.h"\n' + SERVER, encoding="utf-8")
        subprocess.run(
            [
                cc,
                "-std=c17",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-I",
                str(SRC_DIR),
                str(shim_c),
                str(SRC_DIR / "proxy_logic.c"),
                "-o",
                str(exe),
            ],
            check=True,
        )
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(8)
            addr = listener.getsockname()
            child = subprocess.Popen(
                [str(exe), str(listener.fileno())],
                pass_fds=[listener.fileno()],
            )
            try:
                # 1. Valid GET connectivity check (absolute URI)
                with socket.create_connection(addr, 3) as client:
                    client.sendall(
                        b"GET http://ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\n"
                        b"Host: ctest.cdn.n.nintendoswitch.cn\r\n"
                        b"User-Agent: NX NIFM/00\r\n\r\n"
                    )
                    result = client.makefile("rb").read()
                    assert result.startswith(b"HTTP/1.1 200 OK") and result.endswith(b"\r\n\r\nok"), result
                print("GET absolute URI check OK")

                # 2. Valid HEAD connectivity check (origin-form)
                with socket.create_connection(addr, 3) as client:
                    client.sendall(
                        b"HEAD / HTTP/1.1\r\n"
                        b"Host: ctest.cdn.n.nintendoswitch.cn\r\n\r\n"
                    )
                    result = client.makefile("rb").read()
                    assert result.startswith(b"HTTP/1.1 200 OK") and result.endswith(b"\r\n\r\n"), result
                print("HEAD origin-form check OK")

                # 3. Spoofed Host header rejected with 403
                with socket.create_connection(addr, 3) as client:
                    client.sendall(
                        b"GET / HTTP/1.1\r\n"
                        b"Host: evil-ctest.cdn.n.nintendoswitch.cn\r\n\r\n"
                    )
                    result = client.makefile("rb").read()
                    assert result.startswith(b"HTTP/1.1 403 Forbidden"), result
                print("Spoofed Host header rejected (403)")

                # 4. Loopback CONNECT rejected with 502
                with socket.create_connection(addr, 3) as client:
                    client.sendall(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
                    result = client.recv(4096)
                    assert b"502 Bad Gateway" in result, result
                print("Loopback CONNECT rejected (502)")

                # 5. Non-443 CONNECT rejected (connection closed)
                with socket.create_connection(addr, 3) as client:
                    client.sendall(b"CONNECT example.com:80 HTTP/1.1\r\n\r\n")
                    assert client.recv(4096) == b""
                print("Non-443 CONNECT rejected")

                # 6. Optional live HTTPS tunnel test
                if enable_https:
                    host = "www.nintendo.com"
                    with socket.create_connection(addr, 8) as client:
                        client.sendall(
                            f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode("ascii")
                        )
                        reply = client.recv(4096)
                        assert b"200 Connection Established" in reply, reply
                        with ssl.create_default_context().wrap_socket(client, server_hostname=host) as tls:
                            tls.sendall(
                                f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
                            )
                            status_line = tls.recv(4096).splitlines()[0]
                            print("HTTPS response:", status_line.decode("latin1"))
            finally:
                child.terminate()
                child.wait(timeout=5)


if __name__ == "__main__":
    main()
