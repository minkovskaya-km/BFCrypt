# BFCrypt 1.0 — Миньковская К. М.
import io
import os
import tempfile
import unittest
import subprocess
from pathlib import Path
from blowfish import Blowfish, selftest
from core import *
from keys import generate
from cli import rotate_file


class Tests(unittest.TestCase):
    def setUp(self): self.key=bytes(range(16))
    def test_vectors(self): self.assertEqual(selftest(),4)
    def test_boundaries(self):
        for n in (0,1,7,8,9,16,63,64,65,257):
            with self.subTest(n=n):
                data=bytes(i%256 for i in range(n)); c=encrypt_bytes(data,self.key)
                self.assertEqual(decrypt_bytes(c,self.key),data)
                self.assertEqual(len(c),38+(n+7)//8*8)
    def test_text(self):
        for t in ('Ё ё й ж щ ц ю Я','English 123 !','Первая\nВторая\n','😀\x00'):
            self.assertEqual(decrypt_bytes(encrypt_bytes(t.encode(),self.key),self.key).decode(),t)
    def test_binary(self):
        for d in (bytes(range(256)),b'abc\0\0',os.urandom(2048), 'Привет'.encode('cp1251'),'Привет'.encode('cp866')):
            self.assertEqual(decrypt_bytes(encrypt_bytes(d,self.key),self.key),d)
    def test_key_lengths(self):
        for n in (4,8,16,32,56):
            k=generate(n*8); self.assertEqual(len(k),n); self.assertEqual(decrypt_bytes(encrypt_bytes(b'abc',k),k),b'abc')
        for v in ('12','ZZ','AA'*57):
            with self.assertRaises(ValueError): parse_key(v)
        with self.assertRaises(ValueError): generate(33)
        with self.assertRaises(ValueError): Blowfish(b'1')
    def test_iv(self):
        values={encrypt_bytes(b'12345678',self.key)[22:30] for _ in range(32)}
        self.assertEqual(len(values),32)
    def test_wrong_key(self):
        with self.assertRaisesRegex(ValueError,'Неверный ключ'): decrypt_bytes(encrypt_bytes(b'abc',self.key),b'x'*16)
    def test_damage(self):
        c=encrypt_bytes(b'hello world',self.key)
        for i in (0,4,5,14,22,30,len(c)-1):
            bad=bytearray(c); bad[i]^=1
            with self.assertRaises(ValueError): decrypt_bytes(bad,self.key)
        for bad in (c[:-1],c+b'x',b''):
            with self.assertRaises(ValueError): decrypt_bytes(bad,self.key)
    def test_file(self):
        with tempfile.TemporaryDirectory() as t:
            a,b,c,d=[Path(t)/x for x in 'abcd']; a.write_bytes(os.urandom(65539))
            transform_file(a,b,self.key); transform_file(b,c,self.key,True); self.assertEqual(a.read_bytes(),c.read_bytes())
            with self.assertRaises(ValueError): transform_file(a,a,self.key)
            with self.assertRaises(ValueError): transform_file(a,b,self.key)
            with self.assertRaises(ValueError): transform_file(b,d,b'x'*16,True)
            self.assertFalse(d.exists()); self.assertEqual(len(list(Path(t).iterdir())),3)
            rotate_file(b,d,self.key,b'x'*16); self.assertEqual(decrypt_bytes(d.read_bytes(),b'x'*16),a.read_bytes())
    def test_invalid_length(self):
        with self.assertRaises(ValueError): encrypt_stream(io.BytesIO(b''),io.BytesIO(),MAX_FILE+1,self.key)
        with self.assertRaises(ValueError): encrypt_stream(io.BytesIO(b''),io.BytesIO(),1,self.key)
        with self.assertRaises(ValueError): encrypt_stream(io.BytesIO(b'x'),io.BytesIO(),0,self.key)
    def test_trace(self): self.assertIn('Добавлено: 8',trace(b'1234567'))
    def test_openssl(self):
        try:
            data=b'12345678ABCDEFGH'; c=encrypt_bytes(data,self.key)
            r=subprocess.run(['openssl','enc','-bf-cbc','-provider','legacy','-provider','default','-K',self.key.hex(),'-iv',c[22:30].hex(),'-nopad','-nosalt'],input=data,capture_output=True,check=True)
        except (OSError,subprocess.CalledProcessError): self.skipTest('OpenSSL legacy недоступен')
        self.assertEqual(c[30:-8],r.stdout)


if __name__=='__main__': unittest.main()
