/*
 * CBMC bounded model checking harnesses for src/proxy_logic.c.
 *
 * Copyright 2024-2026 qwertycxz and switch-ctest-proxy contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../src/proxy_logic.h"

#ifndef __CPROVER__
#include <assert.h>
#define __CPROVER_assert(cond, msg) assert((cond) && (msg))
#define __CPROVER_assume(cond) ((void)(cond))
static uint32_t nondet_uint32(void) { return 0U; }
static size_t nondet_size_t(void) { return 0U; }
static char nondet_char(void) { return '\0'; }
#else
extern uint32_t nondet_uint32(void);
extern size_t nondet_size_t(void);
extern char nondet_char(void);
#endif

#ifndef CBMC_REQ_LEN
#define CBMC_REQ_LEN 24U
#endif

#ifndef CBMC_HOST_LEN
#define CBMC_HOST_LEN 16U
#endif

static bool is_allowed_host_byte(unsigned char c) {
	return (c >= (unsigned char)'a' && c <= (unsigned char)'z') || (c >= (unsigned char)'A' && c <= (unsigned char)'Z') || (c >= (unsigned char)'0' && c <= (unsigned char)'9') || c == (unsigned char)'.' || c == (unsigned char)'-';
}

/*
 * Exhaustive proof over all 2^32 IPv4 addresses (no loops).
 */
void verify_is_public_ipv4(void) {
	const uint32_t ip = nondet_uint32();
	const unsigned int first = (ip >> 24U) & 0xFFU;
	const unsigned int second = (ip >> 16U) & 0xFFU;

	if (is_public_ipv4(ip)) {
		__CPROVER_assert(first != 0U, "0.0.0.0/8 must be blocked");
		__CPROVER_assert(first != 10U, "10.0.0.0/8 must be blocked");
		__CPROVER_assert(!(first == 100U && second >= 64U && second <= 127U), "100.64.0.0/10 must be blocked");
		__CPROVER_assert(first != 127U, "127.0.0.0/8 must be blocked");
		__CPROVER_assert(!(first == 169U && second == 254U), "169.254.0.0/16 must be blocked");
		__CPROVER_assert(!(first == 172U && second >= 16U && second <= 31U), "172.16.0.0/12 must be blocked");
		__CPROVER_assert(!(first == 192U && second == 168U), "192.168.0.0/16 must be blocked");
		__CPROVER_assert(first < 224U, "224.0.0.0+ must be blocked");
	}
}

/*
 * Bounded symbolic proof for hostname validation.
 */
void verify_is_valid_hostname(void) {
	char host[CBMC_HOST_LEN];
	for (size_t i = 0U; i < CBMC_HOST_LEN; ++i) {
		host[i] = nondet_char();
	}
	const size_t len = nondet_size_t();
	__CPROVER_assume(len <= CBMC_HOST_LEN);

	if (is_valid_hostname(host, len)) {
		__CPROVER_assert(len >= 1U && len <= PROXY_MAX_HOST_LEN, "valid hostname length bounds");
		__CPROVER_assert(host[0] != '.' && host[0] != '-', "no leading dot or hyphen");
		__CPROVER_assert(host[len - 1U] != '.' && host[len - 1U] != '-', "no trailing dot or hyphen");
		for (size_t i = 0U; i < len; ++i) {
			__CPROVER_assert(is_allowed_host_byte((unsigned char)host[i]), "allowed hostname charset");
			if (i > 0U && host[i] == '.') {
				__CPROVER_assert(host[i - 1U] != '.', "no consecutive dots");
			}
		}
	}

	/* Null pointer and oversized length must always be rejected. */
	__CPROVER_assert(!is_valid_hostname(NULL, len), "NULL host rejected");
	__CPROVER_assert(!is_valid_hostname(host, PROXY_MAX_HOST_LEN + 1U), "oversized host rejected");
}

/*
 * Bounded symbolic proof for find_header_end.
 */
void verify_find_header_end(void) {
	char buf[CBMC_REQ_LEN];
	for (size_t i = 0U; i < CBMC_REQ_LEN; ++i) {
		buf[i] = nondet_char();
	}
	const size_t len = nondet_size_t();
	__CPROVER_assume(len <= CBMC_REQ_LEN);

	size_t end = 0U;
	if (find_header_end(buf, len, &end)) {
		__CPROVER_assert(len >= 4U, "header terminator requires >= 4 bytes");
		__CPROVER_assert(end + 4U <= len, "header end strictly within buffer");
		__CPROVER_assert(buf[end] == '\r' && buf[end + 1U] == '\n' && buf[end + 2U] == '\r' && buf[end + 3U] == '\n', "exact CRLFCRLF match");
	}
}

/*
 * Bounded symbolic proof for arbitrary request bytes in parse_proxy_request.
 */
void verify_parse_proxy_request_arbitrary(void) {
	char buf[CBMC_REQ_LEN];
	for (size_t i = 0U; i < CBMC_REQ_LEN; ++i) {
		buf[i] = nondet_char();
	}
	const size_t len = nondet_size_t();
	__CPROVER_assume(len <= CBMC_REQ_LEN);

	ProxyRequest req;
	const ProxyAction action = parse_proxy_request(buf, len, &req);

	__CPROVER_assert(action == req.action, "returned action matches struct field");
	__CPROVER_assert((int)action >= (int)PROXY_ACTION_INVALID && (int)action <= (int)PROXY_ACTION_CONNECT_HTTPS, "valid action enum");
	__CPROVER_assert(req.trailing_offset <= len, "trailing_offset never exceeds len");

	if (action == PROXY_ACTION_INVALID || action == PROXY_ACTION_INCOMPLETE) {
		__CPROVER_assert(req.trailing_offset == 0U, "no trailing offset on invalid/incomplete");
	}
	if (action == PROXY_ACTION_CHECK_GET) {
		__CPROVER_assert(len >= 3U && buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T', "CHECK_GET only for GET");
	}
	if (action == PROXY_ACTION_CHECK_HEAD) {
		__CPROVER_assert(len >= 4U && buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'D', "CHECK_HEAD only for HEAD");
	}
	if (action == PROXY_ACTION_CONNECT_HTTPS) {
		__CPROVER_assert(req.connect_port == PROXY_HTTPS_PORT, "CONNECT only allows port 443");
		size_t hlen = 0U;
		while (hlen <= PROXY_MAX_HOST_LEN && req.connect_host[hlen] != '\0') {
			++hlen;
		}
		__CPROVER_assert(hlen >= 1U && hlen <= PROXY_MAX_HOST_LEN, "CONNECT host NUL-terminated and non-empty");
		__CPROVER_assert(is_valid_hostname(req.connect_host, hlen), "CONNECT host passes hostname validation");
	}

	/* Defensive NULL and oversized length checks. */
	__CPROVER_assert(parse_proxy_request(NULL, len, &req) == PROXY_ACTION_INVALID, "NULL buf rejected");
	__CPROVER_assert(parse_proxy_request(buf, len, NULL) == PROXY_ACTION_INVALID, "NULL out rejected");
	__CPROVER_assert(parse_proxy_request(buf, PROXY_MAX_REQUEST_SIZE + 1U, &req) == PROXY_ACTION_INVALID, "oversized request rejected");
}

/*
 * Symbolic port check for CONNECT requests: any 4-byte port != ":443" must be rejected.
 */
void verify_connect_port_restriction(void) {
	/* "CONNECT a.b:XXXX HTTP/1.1\r\n\r\n" */
	char req_buf[29] = "CONNECT a.b:XXXX HTTP/1.1\r\n\r\n";
	req_buf[12] = nondet_char();
	req_buf[13] = nondet_char();
	req_buf[14] = nondet_char();
	req_buf[15] = nondet_char();

	ProxyRequest req;
	const ProxyAction action = parse_proxy_request(req_buf, sizeof(req_buf), &req);
	if (action == PROXY_ACTION_CONNECT_HTTPS) {
		__CPROVER_assert(req_buf[12] == '4' && req_buf[13] == '4' && req_buf[14] == '3' && req_buf[15] == ' ', "only port 443 allowed");
		__CPROVER_assert(req.connect_port == 443U, "struct connect_port is 443");
	}
}

/*
 * Entry point for standalone syntax checking.
 */
int main(void) {
	verify_is_public_ipv4();
	verify_is_valid_hostname();
	verify_find_header_end();
	verify_parse_proxy_request_arbitrary();
	verify_connect_port_restriction();
	return 0;
}
