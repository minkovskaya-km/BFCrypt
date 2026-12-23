# BFCrypt 1.0 — Миньковская К. М.
import argparse
import csv
import os
import subprocess
import time
import tempfile
from pathlib import Path
from core import transform_file
from blowfish import Blowfish


def main():
    p=argparse.ArgumentParser(); p.add_argument('--sizes',nargs='+',type=int,default=[1,10,100]); p.add_argument('--output',default='docs/benchmark.csv'); a=p.parse_args()
    key=bytes(range(16)) # Только открытый тестовый ключ, не пользовательский.
    start=time.perf_counter(); Blowfish(key); print('Расширение ключа:',time.perf_counter()-start,flush=True)
    with tempfile.TemporaryDirectory() as t, open(a.output,'w',newline='') as f:
        w=csv.writer(f); w.writerow(['MiB','encrypt_s','decrypt_s','encrypt_KiB_s','decrypt_KiB_s','openssl_s']); f.flush()
        for size in a.sizes:
            src,enc,dec=[Path(t)/x for x in ('input','enc','dec')]
            with src.open('wb') as out:
                for _ in range(size): out.write(os.urandom(1024**2))
            s=time.perf_counter(); transform_file(src,enc,key); e=time.perf_counter()-s
            s=time.perf_counter(); transform_file(enc,dec,key,True); d=time.perf_counter()-s
            with src.open('rb') as x,dec.open('rb') as y:
                while b:=x.read(65536): assert b==y.read(65536)
                assert not y.read(1)
            s=time.perf_counter(); r=subprocess.run(['openssl','enc','-bf-cbc','-provider','legacy','-provider','default','-K',key.hex(),'-iv','0000000000000000','-nopad','-nosalt','-in',str(src),'-out',os.devnull],capture_output=True); o=time.perf_counter()-s if r.returncode==0 else None
            row=[size,round(e,4),round(d,4),round(size*1024/e,2),round(size*1024/d,2),round(o,4) if o else '']; w.writerow(row); f.flush(); print(row,flush=True); enc.unlink(); dec.unlink()

if __name__=='__main__': main()
