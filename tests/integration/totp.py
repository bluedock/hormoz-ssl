#!/usr/bin/env python3
"""Compute the current one-time code from a base32 secret.

The secret is read from standard input, which is how the integration suite
feeds it in without writing it to a file.
"""
import base64
import hashlib
import hmac
import struct
import sys
import time


def code(secret: str) -> str:
    secret = secret.strip().upper()
    secret += "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret)
    counter = int(time.time()) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return str(value).zfill(6)


if __name__ == "__main__":
    print(code(sys.stdin.read()))
