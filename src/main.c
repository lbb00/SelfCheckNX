/*
 * Copyright 2024-2026 qwertycxz and SelfCheckNX contributors
 * SPDX-License-Identifier: Apache-2.0
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <switch.h>
#include <switch/services/bsd.h>
#include <sys/time.h>
#include <threads.h>

/**
 * Exit the BSD and filesystem services when the application exits.
 */
void __appExit(void) {
	fsExit();
	bsdExit();
}

// clang-format off
/**
 * Response for connectivity test.
 * @see http://ctest.cdn.n.nintendoswitch.cn/
 */
static const char HTTP_RESPONSE[] =
	"HTTP/1.1 200 OK\r\n"
	"Content-Length: 2\r\n"
	"Content-Type: text/plain\r\n"
	"Cache-Control: max-age=0, no-cache, no-store\r\n"
	"Pragma: no-cache\r\n"
	"Connection: close\r\n"
	"X-Organization: Nintendo\r\n"
	"\r\n"
	"ok";
// clang-format on

/**
 * Constants.
 */
enum {
	ADDRESS_LENGTH = sizeof(struct sockaddr_in),
	BUFFER_LENGTH = 0x20000,
	PROXY_PORT = 18081,
	MAX_TUNNELS = 8,
	MAX_LOG_EVENTS = 32,
	HTTP_LENGTH = sizeof(HTTP_RESPONSE) - 1,
	PAGE_LENGTH = 0x1000,
};

typedef struct {
	const char *stage;
	int result;
} LogEntry;

static FsFileSystem sd;
static bool have_sd = false;
static unsigned int events = 0;
static s64 log_offset = 0;
static LogEntry seen_logs[MAX_LOG_EVENTS];
static const char log_path[] = "/atmosphere/logs/switch-ctest.log";

static void status(const char *stage, int result) {
	if (!have_sd || events >= MAX_LOG_EVENTS || stage == NULL) {
		return;
	}
	for (unsigned int i = 0U; i < events; ++i) {
		if (seen_logs[i].result == result && strcmp(seen_logs[i].stage, stage) == 0) {
			return;
		}
	}
	FsFile file;
	if (R_FAILED(fsFsOpenFile(&sd, log_path, FsOpenMode_Write | FsOpenMode_Append, &file))) {
		fsFsCreateFile(&sd, log_path, 0, 0);
		log_offset = 0;
		if (R_FAILED(fsFsOpenFile(&sd, log_path, FsOpenMode_Write | FsOpenMode_Append, &file))) {
			return;
		}
	}
	char line[96];
	int n = snprintf(line, sizeof(line), "%u %s %d\n", events, stage, result);
	if (n > 0 && n < (int)sizeof(line) && R_SUCCEEDED(fsFileWrite(&file, log_offset, line, (u64)n, FsWriteOption_Flush))) {
		log_offset += (s64)n;
		seen_logs[events].stage = stage;
		seen_logs[events].result = result;
		++events;
	}
	fsFileClose(&file);
}

#include "proxy.h"

/**
 * Listen only on the console loopback interface.
 * @return no return on success, and an errno value on failure.
 */
int main(void) {
	status("started", 0);
	int attempt = 0;
	do {
		const int server = attempt++ % 2 == 0 ? bsdSocketExempt(AF_INET, SOCK_STREAM, IPPROTO_TCP) : bsdSocket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (server < 0) {
			status("socket error", g_bsdErrno);
			continue;
		}

		struct sockaddr_in address = {
			.sin_len = ADDRESS_LENGTH,
			.sin_family = AF_INET,
			.sin_port = htons(PROXY_PORT),
		};

		const int reuse = 1;
		if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1 || bsdSetSockOpt(server, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) || bsdBind(server, (const struct sockaddr *const)&address, ADDRESS_LENGTH) || bsdListen(server, SOMAXCONN)) {
			status("listen error", g_bsdErrno);
			goto close;
		}
		status("listening", PROXY_PORT);
		run_proxy(server);

	close:
		bsdClose(server);
	} while (thrd_sleep(
				 &(const struct timespec) {
					 .tv_sec = 1,
				 },
				 nullptr
			 ) == 0);
	return errno;
}

/**
 * TCP transfer memory buffer for the BSD service.
 */
static alignas(PAGE_LENGTH) uint8_t transfer_buffer[BUFFER_LENGTH];

/**
 * Initialize the BSD service.
 */
void __appInit(void) {
	const auto manager = smInitialize();
	if (R_FAILED(manager)) {
		diagAbortWithResult(manager);
	}
	if (R_SUCCEEDED(fsInitialize()) && R_SUCCEEDED(fsOpenSdCardFileSystem(&sd))) {
		have_sd = true;
		fsFsDeleteFile(&sd, log_path);
		fsFsCreateFile(&sd, log_path, 0, 0);
		status("initializing", 0);
	}

	const auto bsd = bsdInitialize(
		&(BsdInitConfig) {
			.version = 2,
			.tmem_buffer = transfer_buffer,
			.tmem_buffer_size = BUFFER_LENGTH,
			.tcp_tx_buf_size = 0x4000,
			.tcp_rx_buf_size = 0x4000,
			.udp_tx_buf_size = 0x2400,
			.udp_rx_buf_size = 0xA500,
			.sb_efficiency = 1,
		},
		2,
		BsdServiceType_Auto
	);
	if (R_FAILED(bsd)) {
		status("bsd initialization error", (int)bsd);
		diagAbortWithResult(bsd);
	}
	/* Keep sm available for resolver calls while the service is running. */
}

/**
 * Fake heap for libnx.
 */
extern void *fake_heap_start;

/**
 * Fake heap end for libnx.
 */
extern void *fake_heap_end;

/**
 * Heap for DNS serialization and libnx services.
 */
static alignas(PAGE_LENGTH) uint8_t fake_heap[0x10000];

/**
 * Initialize the heap for libnx.
 */
void __libnx_initheap(void) {
	fake_heap_start = fake_heap;
	fake_heap_end = fake_heap + sizeof(fake_heap);
}

/**
 * Applet type. None.
 */
const uint32_t __nx_applet_type = AppletType_None;
