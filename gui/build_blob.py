#!/usr/bin/env python3
# Build the encrypted embedded payload (RCDATA 101) from the kernel helper image.
# Layout: [shareA 32][shareB 32][salt 32][len u32 LE][ciphertext]
# Runtime key: R = shareA ^ shareB ^ SHA256("SpufmeRuntime-v1" || salt)
#              RK = SHA256(R || salt || "spufme-blob-v1"); keystream = SHA256(RK || LE32(counter))
import hashlib, os, struct, sys

src = sys.argv[1] if len(sys.argv) > 1 else 'driver.bin'
dst = sys.argv[2] if len(sys.argv) > 2 else 'blob.bin'
drv = open(src, 'rb').read()
shareA = os.urandom(32)
salt = os.urandom(32)
R = os.urandom(32)
m = hashlib.sha256(b"SpufmeRuntime-v1" + salt).digest()
shareB = bytes(R[i] ^ shareA[i] ^ m[i] for i in range(32))
RK = hashlib.sha256(R + salt + b"spufme-blob-v1").digest()
nblk = (len(drv) + 31) // 32
ks = b''.join(hashlib.sha256(RK + struct.pack('<I', i)).digest() for i in range(nblk))[:len(drv)]
enc = bytes(a ^ b for a, b in zip(drv, ks))
blob = shareA + shareB + salt + struct.pack('<I', len(drv)) + enc
open(dst, 'wb').write(blob)
print("blob.bin bytes=%d payload=%d" % (len(blob), len(drv)))
