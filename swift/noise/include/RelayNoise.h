#ifndef RELAY_NOISE_H
#define RELAY_NOISE_H

#include <stddef.h>
#include <stdint.h>

typedef struct RelayNoise RelayNoise;

// Fixed keys are 32 bytes. A null peer makes a responder. A null PSK selects IK.
// The SDK passes a null ephemeral key outside the deterministic vector journey.
RelayNoise *relay_noise_create(const uint8_t *key, const uint8_t *peer,
                               const uint8_t *psk, const uint8_t *ephemeral,
                               const uint8_t *prologue, size_t prologue_len);

typedef enum {
    RELAY_NOISE_WRITE,
    RELAY_NOISE_READ,
    RELAY_NOISE_PEER,
    RELAY_NOISE_SEAL,
    RELAY_NOISE_OPEN,
    RELAY_NOISE_OPEN_AT
} RelayNoiseOperation;

// A failed READ or OPEN_AT leaves the handle as it was.
// Other errors require aborting the handle.
int32_t relay_noise_run(RelayNoise *, RelayNoiseOperation,
                        const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len);
void relay_noise_free(RelayNoise *);

#endif
