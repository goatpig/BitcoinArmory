////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2018-2020, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

// An HKDF (RFC 5869) implementation based on the code available with libbtc. For now, the
// code assumes SHA-256 is being used. This functionality is global.

#ifndef HKDF_H
#define HKDF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Same results as libbtc's hmac_sha256 and hmac_sha512, but these don't keep
// their buffers in static memory, so several threads can call them at once.
void hmac_sha256_mt(const uint8_t *key, size_t ksize,
                    const uint8_t *msg, size_t msize,
                    uint8_t *result);
void hmac_sha512_mt(const uint8_t *key, size_t ksize,
                    const uint8_t *msg, size_t msize,
                    uint8_t *result);

void hkdf_sha256(uint8_t *result, size_t resultSize,
                const uint8_t *salt, size_t ssize,
                const uint8_t *key, size_t ksize,
                const uint8_t *info, size_t isize);

#ifdef __cplusplus
}
#endif

#endif // HKDF_H
