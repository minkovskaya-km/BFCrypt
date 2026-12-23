# BFCrypt 1.0 — Миньковская К. М.
import argparse
import getpass
import os
import tempfile
from threading import Thread
from pathlib import Path
from core import parse_key, transform_file, decrypt_stream, encrypt_stream, read_header
from blowfish import selftest
import keys


def rotate_file(source, destination, old, new):
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve() or destination.exists():
        raise ValueError('Выберите новый выходной файл.')
    temp = None
    errors = []
    with source.open('rb') as src:
        total = os.fstat(src.fileno()).st_size
        size = read_header(src, total)[3]
        src.seek(0)
        rd, wr = os.pipe()
        def produce():
            try:
                with os.fdopen(wr, 'wb') as pipe:
                    decrypt_stream(src, pipe, total, old)
            except Exception as exc:
                errors.append(exc)
        thread = Thread(target=produce)
        thread.start()
        try:
            with os.fdopen(rd, 'rb') as plain, tempfile.NamedTemporaryFile(dir=destination.parent,delete=False) as out:
                temp=Path(out.name)
                encrypt_stream(plain,out,size,new)
            thread.join()
            if errors:
                raise errors[0]
            os.replace(temp,destination)
        finally:
            thread.join()
            if temp is not None and temp.exists(): temp.unlink()


def main():
    p=argparse.ArgumentParser(description='BFCrypt — учебный продукт, не сертифицированное СКЗИ')
    sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('encrypt','decrypt','rotate'):
        s=sub.add_parser(cmd); s.add_argument('source'); s.add_argument('destination'); s.add_argument('--key-id')
    g=sub.add_parser('genkey'); g.add_argument('--bits',type=int,default=128); g.add_argument('--store',action='store_true')
    sub.add_parser('selftest')
    a=p.parse_args()
    try:
        if a.cmd=='selftest': print(f'OK: {selftest()} вектора'); return 0
        if a.cmd=='genkey':
            k=keys.generate(a.bits); print(keys.save(k) if a.store else k.hex().upper()); return 0
        k=keys.load(a.key_id) if a.key_id else parse_key(getpass.getpass('Ключ HEX: '))
        if a.cmd=='rotate': rotate_file(a.source,a.destination,k,parse_key(getpass.getpass('Новый ключ HEX: ')))
        else: transform_file(a.source,a.destination,k,a.cmd=='decrypt')
        print('OK'); return 0
    except Exception as e: print('Ошибка:',e); return 1


if __name__=='__main__': raise SystemExit(main())
