/*
 * Copyright 2024-2026 qwertycxz and switch-ctest-proxy contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef PROXY_LOGIC_H
#define PROXY_LOGIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PROXY_CHECK_HOST "ctest.cdn.n.nintendoswitch.cn"
#define PROXY_MAX_REQUEST_SIZE 4096U
#define PROXY_MAX_HOST_LEN 253U
#define PROXY_MAX_LABEL_LEN 63U
#define PROXY_HTTPS_PORT 443U

typedef enum ProxyAction {
	PROXY_ACTION_INVALID = 0,
	PROXY_ACTION_INCOMPLETE = 1,
	PROXY_ACTION_CHECK_GET = 2,
	PROXY_ACTION_CHECK_HEAD = 3,
	PROXY_ACTION_DENY_HTTP = 4,
	PROXY_ACTION_CONNECT_HTTPS = 5,
} ProxyAction;

typedef struct ProxyRequest {
	ProxyAction action;
	char connect_host[PROXY_MAX_HOST_LEN + 1U];
	uint16_t connect_port;
	size_t trailing_offset;
} ProxyRequest;

/**
 * Return true iff a host-byte-order IPv4 address is publicly routable.
 * Blocks 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16,
 * 172.16.0.0/12, 192.168.0.0/16, and 224.0.0.0+ (multicast/reserved/broadcast).
 */
bool is_public_ipv4(uint32_t host_order_ip);

/**
 * Validate an ASCII hostname or dotted-quad IPv4 literal for CONNECT tunneling.
 * Requires length in [1, 253], allowed charset [A-Za-z0-9.-], labels in [1, 63],
 * and no leading/trailing dot or hyphen or empty label.
 */
bool is_valid_hostname(const char *host, size_t len);

/**
 * Locate the first "\r\n\r\n" terminator inside buf[0..len).
 * On success, stores the index of the first '\r' in *out_header_end and returns true.
 */
bool find_header_end(const char *buf, size_t len, size_t *out_header_end);

/**
 * Parse a raw HTTP/1.x proxy request buffer without mutating or assuming NUL termination.
 * Always initializes *out when non-NULL and guarantees:
 *   - out->trailing_offset <= len
 *   - PROXY_ACTION_CONNECT_HTTPS implies out->connect_port == 443 and valid NUL-terminated connect_host
 *   - PROXY_ACTION_CHECK_GET / CHECK_HEAD are only returned for valid GET / HEAD checks to PROXY_CHECK_HOST
 */
ProxyAction parse_proxy_request(const char *buf, size_t len, ProxyRequest *out);

#endif /* PROXY_LOGIC_H */
