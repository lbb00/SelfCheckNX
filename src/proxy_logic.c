/*
 * Copyright 2024-2026 qwertycxz and switch-ctest-proxy contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "proxy_logic.h"

static unsigned char ascii_lower(unsigned char c) {
	if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
		return (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'));
	}
	return c;
}

static bool is_host_char(unsigned char c) {
	return (c >= (unsigned char)'a' && c <= (unsigned char)'z') || (c >= (unsigned char)'A' && c <= (unsigned char)'Z') || (c >= (unsigned char)'0' && c <= (unsigned char)'9') || c == (unsigned char)'.' || c == (unsigned char)'-';
}

static bool is_tchar(unsigned char c) {
	if ((c >= (unsigned char)'a' && c <= (unsigned char)'z') || (c >= (unsigned char)'A' && c <= (unsigned char)'Z') || (c >= (unsigned char)'0' && c <= (unsigned char)'9')) {
		return true;
	}
	switch (c) {
	case '!':
	case '#':
	case '$':
	case '%':
	case '&':
	case '\'':
	case '*':
	case '+':
	case '-':
	case '.':
	case '^':
	case '_':
	case '`':
	case '|':
	case '~':
		return true;
	default:
		return false;
	}
}

static bool is_ows(unsigned char c) {
	return c == (unsigned char)' ' || c == (unsigned char)'\t';
}

static bool slice_eq_exact(const char *buf, size_t len, const char *lit, size_t lit_len) {
	if (len != lit_len) {
		return false;
	}
	for (size_t i = 0U; i < len; ++i) {
		if (buf[i] != lit[i]) {
			return false;
		}
	}
	return true;
}

static bool slice_eq_ci(const char *buf, size_t len, const char *lit, size_t lit_len) {
	if (len != lit_len) {
		return false;
	}
	for (size_t i = 0U; i < len; ++i) {
		if (ascii_lower((unsigned char)buf[i]) != ascii_lower((unsigned char)lit[i])) {
			return false;
		}
	}
	return true;
}

bool is_public_ipv4(uint32_t host_order_ip) {
	const unsigned int first = (host_order_ip >> 24U) & 0xFFU;
	const unsigned int second = (host_order_ip >> 16U) & 0xFFU;
	if (first == 0U || first >= 224U) {
		return false;
	}
	if (first == 10U || first == 127U) {
		return false;
	}
	if (first == 100U && second >= 64U && second <= 127U) {
		return false;
	}
	if (first == 169U && second == 254U) {
		return false;
	}
	if (first == 172U && second >= 16U && second <= 31U) {
		return false;
	}
	if (first == 192U && second == 168U) {
		return false;
	}
	return true;
}

bool is_valid_hostname(const char *host, size_t len) {
	if (host == NULL || len == 0U || len > PROXY_MAX_HOST_LEN) {
		return false;
	}
	if (host[0] == '.' || host[0] == '-' || host[len - 1U] == '.' || host[len - 1U] == '-') {
		return false;
	}
	size_t label_len = 0U;
	char prev = '\0';
	for (size_t i = 0U; i < len; ++i) {
		const char ch = host[i];
		if (!is_host_char((unsigned char)ch)) {
			return false;
		}
		if (ch == '.') {
			if (label_len == 0U || prev == '-') {
				return false;
			}
			label_len = 0U;
		} else {
			if (ch == '-' && label_len == 0U) {
				return false;
			}
			++label_len;
			if (label_len > PROXY_MAX_LABEL_LEN) {
				return false;
			}
		}
		prev = ch;
	}
	return label_len > 0U && prev != '-';
}

bool find_header_end(const char *buf, size_t len, size_t *out_header_end) {
	if (buf == NULL || out_header_end == NULL || len < 4U) {
		return false;
	}
	for (size_t i = 0U; i <= len - 4U; ++i) {
		if (buf[i] == '\r' && buf[i + 1U] == '\n' && buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
			*out_header_end = i;
			return true;
		}
	}
	return false;
}

static bool has_valid_check_host_header(const char *headers, size_t headers_len) {
	static const char host_name[] = "host";
	static const char check_host[] = PROXY_CHECK_HOST;
	static const char check_host_port[] = PROXY_CHECK_HOST ":80";

	bool seen_host = false;
	bool host_matched = false;
	size_t pos = 0U;

	while (pos < headers_len) {
		size_t eol = pos;
		while (eol < headers_len && headers[eol] != '\r') {
			++eol;
		}
		const size_t line_len = eol - pos;
		size_t colon = 0U;
		bool found_colon = false;
		for (size_t i = 0U; i < line_len; ++i) {
			if (headers[pos + i] == ':') {
				colon = i;
				found_colon = true;
				break;
			}
		}
		if (!found_colon) {
			return false;
		}
		if (slice_eq_ci(headers + pos, colon, host_name, sizeof(host_name) - 1U)) {
			if (seen_host) {
				return false;
			}
			seen_host = true;
			size_t val_start = colon + 1U;
			size_t val_end = line_len;
			while (val_start < val_end && is_ows((unsigned char)headers[pos + val_start])) {
				++val_start;
			}
			while (val_end > val_start && is_ows((unsigned char)headers[pos + val_end - 1U])) {
				--val_end;
			}
			const char *val = headers + pos + val_start;
			const size_t val_len = val_end - val_start;
			host_matched = slice_eq_ci(val, val_len, check_host, sizeof(check_host) - 1U) || slice_eq_ci(val, val_len, check_host_port, sizeof(check_host_port) - 1U);
		}
		if (eol == headers_len) {
			break;
		}
		pos = eol + 2U;
	}
	return seen_host && host_matched;
}

ProxyAction parse_proxy_request(const char *buf, size_t len, ProxyRequest *out) {
	if (out == NULL) {
		return PROXY_ACTION_INVALID;
	}
	out->action = PROXY_ACTION_INVALID;
	out->connect_host[0] = '\0';
	out->connect_port = 0U;
	out->trailing_offset = 0U;

	if (buf == NULL) {
		return PROXY_ACTION_INVALID;
	}
	if (len == 0U) {
		out->action = PROXY_ACTION_INCOMPLETE;
		return PROXY_ACTION_INCOMPLETE;
	}
	if (len > PROXY_MAX_REQUEST_SIZE) {
		return PROXY_ACTION_INVALID;
	}

	size_t header_end = 0U;
	bool found_end = false;
	for (size_t i = 0U; i < len; ++i) {
		if (buf[i] == '\0') {
			return PROXY_ACTION_INVALID;
		}
		if (len - i >= 4U && buf[i] == '\r' && buf[i + 1U] == '\n' && buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
			header_end = i;
			found_end = true;
			break;
		}
	}
	if (!found_end) {
		if (len == PROXY_MAX_REQUEST_SIZE) {
			return PROXY_ACTION_INVALID;
		}
		out->action = PROXY_ACTION_INCOMPLETE;
		return PROXY_ACTION_INCOMPLETE;
	}

	/* Validate header section has no bare CR/LF and locate end of request line. */
	size_t line_end = header_end;
	bool found_line_end = false;
	for (size_t i = 0U; i < header_end; ++i) {
		const unsigned char c = (unsigned char)buf[i];
		if (c == '\r') {
			if (i + 1U >= header_end || buf[i + 1U] != '\n') {
				return PROXY_ACTION_INVALID;
			}
			if (!found_line_end) {
				line_end = i;
				found_line_end = true;
			}
			++i;
		} else if (c == '\n') {
			return PROXY_ACTION_INVALID;
		}
	}

	/* Parse request line: METHOD SP TARGET SP VERSION */
	size_t sp1 = 0U;
	bool found_sp1 = false;
	for (size_t i = 0U; i < line_end; ++i) {
		const unsigned char c = (unsigned char)buf[i];
		if (c < 0x20U || c == 0x7FU) {
			return PROXY_ACTION_INVALID;
		}
		if (c == (unsigned char)' ') {
			sp1 = i;
			found_sp1 = true;
			break;
		}
		if (!is_tchar(c)) {
			return PROXY_ACTION_INVALID;
		}
	}
	if (!found_sp1 || sp1 == 0U) {
		return PROXY_ACTION_INVALID;
	}

	size_t sp2 = sp1 + 1U;
	bool found_sp2 = false;
	for (size_t i = sp1 + 1U; i < line_end; ++i) {
		const unsigned char c = (unsigned char)buf[i];
		if (c < 0x20U || c == 0x7FU) {
			return PROXY_ACTION_INVALID;
		}
		if (c == (unsigned char)' ') {
			sp2 = i;
			found_sp2 = true;
			break;
		}
	}
	if (!found_sp2 || sp2 == sp1 + 1U) {
		return PROXY_ACTION_INVALID;
	}

	const char *method = buf;
	const size_t method_len = sp1;
	const char *target = buf + sp1 + 1U;
	const size_t target_len = sp2 - (sp1 + 1U);
	const char *version = buf + sp2 + 1U;
	const size_t version_len = line_end - (sp2 + 1U);

	if (!slice_eq_exact(version, version_len, "HTTP/1.1", 8U) && !slice_eq_exact(version, version_len, "HTTP/1.0", 8U)) {
		return PROXY_ACTION_INVALID;
	}

	const size_t trailing_offset = header_end + 4U;
	const bool is_get = slice_eq_exact(method, method_len, "GET", 3U);
	const bool is_head = slice_eq_exact(method, method_len, "HEAD", 4U);

	if (is_get || is_head) {
		static const char check_uri[] = "http://" PROXY_CHECK_HOST "/";
		static const char check_uri_port[] = "http://" PROXY_CHECK_HOST ":80/";
		bool is_check = slice_eq_ci(target, target_len, check_uri, sizeof(check_uri) - 1U) || slice_eq_ci(target, target_len, check_uri_port, sizeof(check_uri_port) - 1U);
		if (!is_check && slice_eq_exact(target, target_len, "/", 1U) && line_end < header_end) {
			const size_t headers_start = line_end + 2U;
			is_check = has_valid_check_host_header(buf + headers_start, header_end - headers_start);
		}
		out->trailing_offset = trailing_offset;
		if (is_check) {
			out->action = is_get ? PROXY_ACTION_CHECK_GET : PROXY_ACTION_CHECK_HEAD;
		} else {
			out->action = PROXY_ACTION_DENY_HTTP;
		}
		return out->action;
	}

	if (slice_eq_exact(method, method_len, "CONNECT", 7U)) {
		if (target_len <= 4U) {
			return PROXY_ACTION_INVALID;
		}
		const size_t host_len = target_len - 4U;
		if (!slice_eq_exact(target + host_len, 4U, ":443", 4U)) {
			return PROXY_ACTION_INVALID;
		}
		if (!is_valid_hostname(target, host_len)) {
			return PROXY_ACTION_INVALID;
		}
		for (size_t i = 0U; i < host_len; ++i) {
			out->connect_host[i] = target[i];
		}
		out->connect_host[host_len] = '\0';
		out->connect_port = PROXY_HTTPS_PORT;
		out->trailing_offset = trailing_offset;
		out->action = PROXY_ACTION_CONNECT_HTTPS;
		return PROXY_ACTION_CONNECT_HTTPS;
	}

	out->trailing_offset = trailing_offset;
	out->action = PROXY_ACTION_DENY_HTTP;
	return PROXY_ACTION_DENY_HTTP;
}
