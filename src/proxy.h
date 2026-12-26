/*
 * Copyright 2024-2026 qwertycxz and SelfCheckNX contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include "proxy_logic.h"

/* HTTP connection checks and encrypted HTTPS tunnels on loopback only. */
static const char connected[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
static const char denied[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
static const char unavailable[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

static bool send_all(int fd, const char *data, size_t count) {
	while (count > 0U) {
		ssize_t n = bsdSend(fd, data, count, 0);
		if (n <= 0) {
			return false;
		}
		data += n;
		count -= (size_t)n;
	}
	return true;
}

static void set_timeout(int fd) {
	const struct timeval timeout = {
		.tv_sec = 3,
		.tv_usec = 0,
	};
	const int nodelay = 1;
	bsdSetSockOpt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
	bsdSetSockOpt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
	(void)bsdSetSockOpt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
}

static int open_https(const char *host) {
	const struct addrinfo hints = {
		.ai_family = AF_INET,
		.ai_socktype = SOCK_STREAM,
		.ai_protocol = IPPROTO_TCP,
	};
	struct addrinfo *addresses = NULL;
	int rc = getaddrinfo(host, "443", &hints, &addresses);
	if (rc != 0) {
		status("DNS failure", rc);
		return -1;
	}
	int fd = -1;
	for (const struct addrinfo *it = addresses; it != NULL; it = it->ai_next) {
		if (it->ai_family != AF_INET || it->ai_addr == NULL || it->ai_addrlen < sizeof(struct sockaddr_in)) {
			continue;
		}
		const struct sockaddr_in *addr = (const struct sockaddr_in *)it->ai_addr;
		if (!is_public_ipv4(ntohl(addr->sin_addr.s_addr))) {
			continue;
		}
		fd = bsdSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (fd < 0) {
			break;
		}
		set_timeout(fd);
		if (bsdConnect(fd, it->ai_addr, it->ai_addrlen) == 0) {
			break;
		}
		status("HTTPS connect failed", g_bsdErrno);
		bsdClose(fd);
		fd = -1;
	}
	freeaddrinfo(addresses);
	return fd;
}

static int respond(int client) {
	static char request[PROXY_MAX_REQUEST_SIZE];
	size_t used = 0U;
	size_t header_end = 0U;

	set_timeout(client);
	while (used < sizeof(request)) {
		ssize_t got = bsdRecv(client, request + used, sizeof(request) - used, 0);
		if (got <= 0) {
			return -1;
		}
		used += (size_t)got;
		if (find_header_end(request, used, &header_end)) {
			break;
		}
	}

	ProxyRequest parsed;
	const ProxyAction action = parse_proxy_request(request, used, &parsed);
	switch (action) {
	case PROXY_ACTION_CHECK_GET:
		status("connection check", send_all(client, HTTP_RESPONSE, HTTP_LENGTH) ? 200 : -1);
		return -1;
	case PROXY_ACTION_CHECK_HEAD:
		status("connection check", send_all(client, HTTP_RESPONSE, HTTP_LENGTH - 2U) ? 200 : -1);
		return -1;
	case PROXY_ACTION_DENY_HTTP:
		send_all(client, denied, sizeof(denied) - 1U);
		status("other HTTP", 403);
		return -1;
	case PROXY_ACTION_CONNECT_HTTPS: {
		int remote = open_https(parsed.connect_host);
		if (remote < 0) {
			send_all(client, unavailable, sizeof(unavailable) - 1U);
			return -1;
		}
		const size_t trailing = used - parsed.trailing_offset;
		if (!send_all(client, connected, sizeof(connected) - 1U) || (trailing > 0U && !send_all(remote, request + parsed.trailing_offset, trailing))) {
			bsdClose(remote);
			return -1;
		}
		status("HTTPS tunnel", 200);
		return remote;
	}
	case PROXY_ACTION_INCOMPLETE:
	case PROXY_ACTION_INVALID:
	default:
		return -1;
	}
}

static void run_proxy(int server) {
	static char data[8192];
	struct pollfd sockets[1 + MAX_TUNNELS * 2];
	sockets[0] = (struct pollfd) {
		.fd = server,
		.events = POLLIN,
	};
	for (int i = 1; i <= MAX_TUNNELS * 2; ++i) {
		sockets[i] = (struct pollfd) {
			.fd = -1,
			.events = POLLIN,
		};
	}
	while (bsdPoll(sockets, 1 + MAX_TUNNELS * 2, -1) >= 0) {
		for (int i = 1; i <= MAX_TUNNELS * 2; ++i) {
			if (sockets[i].fd < 0 || !sockets[i].revents) {
				continue;
			}
			int other = (i % 2) ? (i + 1) : (i - 1);
			if ((sockets[i].revents & POLLIN) != 0) {
				ssize_t n = bsdRecv(sockets[i].fd, data, sizeof(data), 0);
				if (n > 0 && send_all(sockets[other].fd, data, (size_t)n)) {
					continue;
				}
			}
			bsdClose(sockets[i].fd);
			bsdClose(sockets[other].fd);
			sockets[i].fd = -1;
			sockets[other].fd = -1;
		}
		if (!(sockets[0].revents & POLLIN)) {
			continue;
		}
		int client = bsdAccept(server, NULL, NULL);
		if (client < 0) {
			break;
		}
		int remote = respond(client);
		if (remote < 0) {
			bsdClose(client);
			continue;
		}
		int free_slot = 1;
		while (free_slot <= MAX_TUNNELS * 2 && sockets[free_slot].fd >= 0) {
			free_slot += 2;
		}
		if (free_slot > MAX_TUNNELS * 2) {
			bsdClose(client);
			bsdClose(remote);
			continue;
		}
		sockets[free_slot].fd = client;
		sockets[free_slot + 1].fd = remote;
	}
	for (int i = 1; i <= MAX_TUNNELS * 2; ++i) {
		if (sockets[i].fd >= 0) {
			bsdClose(sockets[i].fd);
		}
	}
}
