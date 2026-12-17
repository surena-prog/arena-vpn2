#ifndef SHROUDLY_DECEPTION_H
#define SHROUDLY_DECEPTION_H

#include "fake.h"
#include "strategy.h"

/* Independent VLESS TLS deception transaction, not the legacy first-write recipe.
 * Shroudly's parser supplies fake mode/TTL, semantic split markers and pre-SYN MSS.
 * Other operations are refused BEFORE sending, never silently ignored. */
int deception_strategy_supported(const strategy *st);
/* Accepts one complete ClientHello across one or more TLS handshake records, preserving
 * original wire framing. Returns payload length on release, -2 for unsupported input,
 * -1 for no-send platform refusal, -3 for possibly partial send (CLOSE, NEVER REPLAY). This does
 * not prove delivery or DPI bypass. TLS/WS validation and carrier DPI evidence
 * remain separate requirements. */
int deception_send_tls(sock_t socket, int family, const uint8_t *real, int length,
                       const strategy *st, uint64_t generation);
#endif
