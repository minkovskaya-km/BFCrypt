# BFCrypt 1.0 — Миньковская К. М.
"""Самостоятельная реализация 16-раундового Blowfish."""
from struct import pack, unpack
from constants import WORDS

MASK = 0xffffffff


class Blowfish:
    def __init__(self, key):
        if not 4 <= len(key) <= 56:
            raise ValueError('Ключ должен содержать 4–56 байт.')
        self.p = list(WORDS[:18])
        self.s = [list(WORDS[i:i+256]) for i in range(18, 1042, 256)]
        # Циклическое наложение ключа и 521 шифрование нулевого блока.
        j = 0
        for i in range(18):
            v = 0
            for _ in range(4):
                v = (v << 8) | key[j]
                j = (j + 1) % len(key)
            self.p[i] ^= v
        l = r = 0
        for a in [self.p, *self.s]:
            for i in range(0, len(a), 2):
                l, r = self._crypt(l, r, self.p)
                a[i], a[i+1] = l, r

    def _crypt(self, l, r, p):
        s0, s1, s2, s3 = self.s
        for k in p[:16]:
            l ^= k
            f = (((s0[l >> 24] + s1[(l >> 16) & 255]) & MASK)
                 ^ s2[(l >> 8) & 255]) + s3[l & 255]
            l, r = r ^ (f & MASK), l
        return r ^ p[17], l ^ p[16]

    def encrypt(self, block):
        return pack('>II', *self._crypt(*unpack('>II', block), self.p))

    def decrypt(self, block):
        return pack('>II', *self._crypt(*unpack('>II', block), self.p[::-1]))


def selftest():
    vectors = [('0000000000000000', '0000000000000000', '4EF997456198DD78'),
               ('FFFFFFFFFFFFFFFF', 'FFFFFFFFFFFFFFFF', '51866FD5B85ECB8A'),
               ('3000000000000000', '1000000000000001', '7D856F9A613063F2'),
               ('1111111111111111', '1111111111111111', '2466DD878B963C9D')]
    for key, plain, expected in vectors:
        bf = Blowfish(bytes.fromhex(key))
        assert bf.encrypt(bytes.fromhex(plain)).hex().upper() == expected
        assert bf.decrypt(bytes.fromhex(expected)).hex().upper() == plain
    return len(vectors)
