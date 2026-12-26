/*
 * Copyright 2024-2026 qwertycxz and switch-ctest-proxy contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/proxy_logic.h"

static uint32_t ipv4(unsigned a, unsigned b, unsigned c, unsigned d) {
	return ((uint32_t)a << 24U) | ((uint32_t)b << 16U) | ((uint32_t)c << 8U) | (uint32_t)d;
}

static void test_ipv4_boundaries(void) {
	/* Unspecified / 0.0.0.0/8 */
	assert(!is_public_ipv4(ipv4(0, 0, 0, 0)));
	assert(!is_public_ipv4(ipv4(0, 255, 255, 255)));

	/* Public before 10/8 */
	assert(is_public_ipv4(ipv4(1, 0, 0, 0)));
	assert(is_public_ipv4(ipv4(1, 1, 1, 1)));
	assert(is_public_ipv4(ipv4(9, 255, 255, 255)));

	/* RFC1918 10.0.0.0/8 */
	assert(!is_public_ipv4(ipv4(10, 0, 0, 0)));
	assert(!is_public_ipv4(ipv4(10, 255, 255, 255)));
	assert(is_public_ipv4(ipv4(11, 0, 0, 0)));

	/* CGNAT 100.64.0.0/10 */
	assert(is_public_ipv4(ipv4(100, 63, 255, 255)));
	assert(!is_public_ipv4(ipv4(100, 64, 0, 0)));
	assert(!is_public_ipv4(ipv4(100, 127, 255, 255)));
	assert(is_public_ipv4(ipv4(100, 128, 0, 0)));

	/* Loopback 127.0.0.0/8 */
	assert(is_public_ipv4(ipv4(126, 255, 255, 255)));
	assert(!is_public_ipv4(ipv4(127, 0, 0, 0)));
	assert(!is_public_ipv4(ipv4(127, 0, 0, 1)));
	assert(!is_public_ipv4(ipv4(127, 255, 255, 255)));
	assert(is_public_ipv4(ipv4(128, 0, 0, 0)));

	/* Link-local 169.254.0.0/16 */
	assert(is_public_ipv4(ipv4(169, 253, 255, 255)));
	assert(!is_public_ipv4(ipv4(169, 254, 0, 0)));
	assert(!is_public_ipv4(ipv4(169, 254, 1, 1)));
	assert(!is_public_ipv4(ipv4(169, 254, 255, 255)));
	assert(is_public_ipv4(ipv4(169, 255, 0, 0)));

	/* RFC1918 172.16.0.0/12 */
	assert(is_public_ipv4(ipv4(172, 15, 255, 255)));
	assert(!is_public_ipv4(ipv4(172, 16, 0, 0)));
	assert(!is_public_ipv4(ipv4(172, 31, 255, 255)));
	assert(is_public_ipv4(ipv4(172, 32, 0, 0)));

	/* RFC1918 192.168.0.0/16 */
	assert(is_public_ipv4(ipv4(192, 167, 255, 255)));
	assert(!is_public_ipv4(ipv4(192, 168, 0, 0)));
	assert(!is_public_ipv4(ipv4(192, 168, 0, 1)));
	assert(!is_public_ipv4(ipv4(192, 168, 255, 255)));
	assert(is_public_ipv4(ipv4(192, 169, 0, 0)));

	/* Multicast / Reserved / Broadcast >= 224.0.0.0 */
	assert(is_public_ipv4(ipv4(223, 255, 255, 255)));
	assert(!is_public_ipv4(ipv4(224, 0, 0, 0)));
	assert(!is_public_ipv4(ipv4(239, 255, 255, 255)));
	assert(!is_public_ipv4(ipv4(240, 0, 0, 0)));
	assert(!is_public_ipv4(ipv4(255, 255, 255, 255)));
}

static void test_hostname_validation(void) {
	assert(!is_valid_hostname(NULL, 0));
	assert(!is_valid_hostname(NULL, 5));
	assert(!is_valid_hostname("", 0));

	assert(is_valid_hostname("a", 1));
	assert(is_valid_hostname("example.com", 11));
	assert(is_valid_hostname("sub-1.example.co.jp", 19));
	assert(is_valid_hostname("127.0.0.1", 9));
	assert(is_valid_hostname("ctest.cdn.n.nintendoswitch.cn", 29));

	/* Leading/trailing dots and hyphens, empty labels, hyphen at label boundary */
	assert(!is_valid_hostname(".example.com", 12));
	assert(!is_valid_hostname("example.com.", 12));
	assert(!is_valid_hostname("-example.com", 12));
	assert(!is_valid_hostname("example.com-", 12));
	assert(!is_valid_hostname("example..com", 12));
	assert(!is_valid_hostname("foo.-bar.com", 12));
	assert(!is_valid_hostname("foo-.bar.com", 12));

	/* Illegal characters */
	assert(!is_valid_hostname("[::1]", 5));
	assert(!is_valid_hostname("exa mple.com", 12));
	assert(!is_valid_hostname("example.com/path", 16));
	assert(!is_valid_hostname("user@example.com", 16));
	assert(!is_valid_hostname("example.com:443", 15));
	assert(!is_valid_hostname("bad\rhost", 8));
	assert(!is_valid_hostname("bad\nhost", 8));
	assert(!is_valid_hostname("bad\0host", 8));
	assert(!is_valid_hostname("bad_host.com", 12));
	assert(!is_valid_hostname("caf\xc3\xa9.com", 9));

	/* Label length boundaries: 63 ok, 64 rejected */
	char label63[64];
	memset(label63, 'a', 63);
	label63[63] = '\0';
	assert(is_valid_hostname(label63, 63));
	char label64[65];
	memset(label64, 'a', 64);
	label64[64] = '\0';
	assert(!is_valid_hostname(label64, 64));

	/* Total length boundaries: 253 ok, 254 rejected */
	char host254[255];
	size_t pos = 0;
	for (int label = 0; label < 4; ++label) {
		if (label > 0) {
			host254[pos++] = '.';
		}
		memset(host254 + pos, 'a', 60);
		pos += 60;
	}
	host254[pos++] = '.';
	memset(host254 + pos, 'b', 10);
	pos += 10;
	assert(pos == 254);
	host254[254] = '\0';
	assert(is_valid_hostname(host254, 253));
	assert(!is_valid_hostname(host254, 254));
}

static ProxyAction parse_str(const char *s, ProxyRequest *out) {
	return parse_proxy_request(s, strlen(s), out);
}

static void test_http_connection_checks(void) {
	ProxyRequest req;

	/* Absolute URI GET & HEAD (with/without :80, mixed case) */
	assert(parse_str("GET http://ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_CHECK_GET);
	assert(parse_str("GET http://CTEST.CDN.N.NINTENDOSWITCH.CN:80/ HTTP/1.0\r\n\r\n", &req) == PROXY_ACTION_CHECK_GET);
	assert(parse_str("HEAD http://ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_CHECK_HEAD);
	assert(parse_str("HEAD http://ctest.cdn.n.nintendoswitch.cn:80/ HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_CHECK_HEAD);

	/* Origin-form + strict Host header (case-insensitive header name/value, OWS, optional :80) */
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\nUser-Agent: NX NIFM/00\r\n\r\n", &req) == PROXY_ACTION_CHECK_GET);
	assert(parse_str("GET / HTTP/1.1\r\nhost:\t CTEST.cdn.n.nintendoswitch.cn:80 \t\r\n\r\n", &req) == PROXY_ACTION_CHECK_GET);
	assert(parse_str("HEAD / HTTP/1.1\r\nHOST: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_CHECK_HEAD);

	/* Non-check hosts -> 403 */
	assert(parse_str("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("HEAD http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET /other HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("POST http://ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);

	/* Spoofed Host header bypass attempts -> MUST be 403! */
	assert(parse_str("GET / HTTP/1.1\r\nHost: evil-ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn.evil.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nX-Spoof: ctest.cdn.n.nintendoswitch.cn\r\nHost: evil.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\nHost: evil.com\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn:443\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn:8080\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET / HTTP/1.1\r\nHost: evil.com\r\nReferer: http://ctest.cdn.n.nintendoswitch.cn/\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET http://ctest.cdn.n.nintendoswitch.cn.evil.com/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET http://evil-ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("GET http://ctest.cdn.n.nintendoswitch.cn:8080/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
}

static void test_connect_and_malformed(void) {
	ProxyRequest req;

	/* Valid CONNECT with exact trailing bytes preservation */
	static const char connect_raw[] = "CONNECT www.nintendo.com:443 HTTP/1.1\r\nHost: www.nintendo.com:443\r\n\r\n\x16\x03\x01\x00\x05hello";
	const size_t connect_len = sizeof(connect_raw) - 1U;
	assert(parse_proxy_request(connect_raw, connect_len, &req) == PROXY_ACTION_CONNECT_HTTPS);
	assert(strcmp(req.connect_host, "www.nintendo.com") == 0);
	assert(req.connect_port == 443U);
	assert(req.trailing_offset == strlen("CONNECT www.nintendo.com:443 HTTP/1.1\r\nHost: www.nintendo.com:443\r\n\r\n"));
	assert(connect_len - req.trailing_offset == 10U);
	assert(memcmp(connect_raw + req.trailing_offset, "\x16\x03\x01\x00\x05hello", 10U) == 0);

	/* Valid CONNECT with binary NUL in trailing bytes (TLS ClientHello) */
	static const char connect_bin[] = "CONNECT example.com:443 HTTP/1.1\r\n\r\n\x00\x01\x02\x03";
	const size_t bin_len = sizeof(connect_bin) - 1U;
	assert(parse_proxy_request(connect_bin, bin_len, &req) == PROXY_ACTION_CONNECT_HTTPS);
	assert(strcmp(req.connect_host, "example.com") == 0);
	assert(req.trailing_offset == 36U);
	assert(bin_len - req.trailing_offset == 4U);

	/* CONNECT non-443 ports and bad hosts rejected */
	assert(parse_str("CONNECT example.com:80 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT example.com:4430 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT example.com HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT :443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT bad host:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT user@example.com:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT example.com:443:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT example.com:0443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("CONNECT .example.com:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);

	/* Truncated / incomplete requests */
	assert(parse_proxy_request("", 0, &req) == PROXY_ACTION_INCOMPLETE);
	assert(parse_str("GET / HTTP/1.1\r\nHost: ctest.cdn.n.nintendoswitch.cn\r\n", &req) == PROXY_ACTION_INCOMPLETE);
	assert(parse_str("CONNECT example.com:443 HTTP/1.1\r\n", &req) == PROXY_ACTION_INCOMPLETE);

	/* Oversized incomplete request -> INVALID */
	char big[PROXY_MAX_REQUEST_SIZE + 1U];
	memset(big, 'A', sizeof(big));
	assert(parse_proxy_request(big, PROXY_MAX_REQUEST_SIZE, &req) == PROXY_ACTION_INVALID);
	assert(parse_proxy_request(big, PROXY_MAX_REQUEST_SIZE + 1U, &req) == PROXY_ACTION_INVALID);

	/* Malformed request lines, versions, bare CR/LF, embedded NUL */
	assert(parse_proxy_request(NULL, 10, &req) == PROXY_ACTION_INVALID);
	assert(parse_proxy_request("GET / HTTP/1.1\r\n\r\n", 18, NULL) == PROXY_ACTION_INVALID);
	assert(parse_str(" / HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET  HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET / \r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET / HTTP/2.0\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET / HTTP/1.1 extra\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET / HTTP/1.1\nHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET / HTTP/1.1\rHost: ctest.cdn.n.nintendoswitch.cn\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	assert(parse_str("GET\t/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_INVALID);
	static const char embed_nul[] = "GET / HTTP/1.1\r\nHo\0st: ctest.cdn.n.nintendoswitch.cn\r\n\r\n";
	assert(parse_proxy_request(embed_nul, sizeof(embed_nul) - 1U, &req) == PROXY_ACTION_INVALID);

	/* Lowercase method not treated as GET/HEAD check */
	assert(parse_str("get http://ctest.cdn.n.nintendoswitch.cn/ HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
	assert(parse_str("connect example.com:443 HTTP/1.1\r\n\r\n", &req) == PROXY_ACTION_DENY_HTTP);
}

int main(void) {
	test_ipv4_boundaries();
	test_hostname_validation();
	test_http_connection_checks();
	test_connect_and_malformed();
	printf("All proxy_logic unit tests passed.\n");
	return 0;
}
