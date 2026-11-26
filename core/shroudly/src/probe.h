#ifndef SHROUDLY_PROBE_H
#define SHROUDLY_PROBE_H

#include "engine.h"

/* Try each preset strategy against `host:443` by performing a real TLS
 * handshake through the desync path and checking whether the server replies
 * with a genuine TLS ServerHello. Returns the index of the first working
 * preset, -2 if plain works without desync, or -1 if blocked. */
int probe_host(const char *host, const engine_config *cfg);

/* Fast zapret2 blockcheck2-style multi-host sweep across `hosts_csv`
 * (comma-separated, e.g. "www.youtube.com,www.instagram.com,discord.com").
 * Emits structured {"type":"blockcheck",...} JSON progress & summary events
 * and learns only in the captured network generation. */
int probe_blockcheck(const char *hosts_csv, const engine_config *cfg);

/* Non-blocking background launcher used by engine_main's control loop so
 * live STATS ticks and STOP commands never block behind a 5-10s scan. */
int  probe_blockcheck_async(const char *hosts_csv, const engine_config *cfg);
int probe_blockcheck_async_id(const char *hosts_csv, const engine_config *cfg, uint64_t request_id);
/* Absolute monotonic deadline, captured at scheduling, including queued time. */
int probe_blockcheck_scoped_id(const char *hosts_csv, const engine_config *cfg,
    const engine_net_context *ctx, uint64_t request_id, uint64_t deadline);
void probe_cancel_reset(void);
void probe_request_cancel(void);
void probe_wait_idle(int max_ms);
int  probe_is_busy(void);

/* Scheduling variant: preserve the snapshot taken before queuing the worker. */
int probe_blockcheck_scoped(const char *hosts_csv, const engine_config *cfg,
                            const engine_net_context *ctx);

#endif
