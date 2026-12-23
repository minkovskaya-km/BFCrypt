# BFCrypt 1.0 — Миньковская К. М.
"""Формат BFC1, CBC, дополнение нулями, CBC-MAC с префиксом длины."""
import hashlib
import hmac
import io
import os
import secrets
import struct
import tempfile
from pathlib import Path
from blowfish import Blowfish

HEADER = struct.Struct('>4sBBIIQ8s')
MAX_FILE = 2 * 1024**3
CHUNK = 64 * 1024


def parse_key(value):
    try:
        key = bytes.fromhex(value)
    except ValueError:
        raise ValueError('Ключ должен быть в HEX.') from None
    if not 4 <= len(key) <= 56:
        raise ValueError('Ключ должен содержать 4–56 байт (32–448 бит).')
    return key


def key_id(key):
    return int.from_bytes(hashlib.sha256(b'BFC1/id' + key).digest()[:4], 'big')


def derive(key, purpose):
    return hmac.digest(key, b'BFC1/' + purpose, 'sha256')


def xor(a, b):
    return (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).to_bytes(8, 'big')


class Mac:
    def __init__(self, key, length):
        self.bf = Blowfish(derive(key, b'mac'))
        self.state = self.bf.encrypt(struct.pack('>Q', length))
        self.tail = b''

    def update(self, data):
        data = self.tail + data
        end = len(data) // 8 * 8
        for i in range(0, end, 8):
            self.state = self.bf.encrypt(xor(self.state, data[i:i+8]))
        self.tail = data[end:]

    def finish(self):
        # Префикс длины разделяет сообщения переменной длины.
        if self.tail:
            self.state = self.bf.encrypt(xor(self.state, self.tail.ljust(8, b'\0')))
        return self.state


def check_value(key):
    return int.from_bytes(Blowfish(derive(key, b'check')).encrypt(bytes(8))[:4], 'big')


def encrypt_stream(src, dst, size, key):
    if not 0 <= size <= MAX_FILE:
        raise ValueError('Размер файла превышает 2 ГиБ.')
    bf = Blowfish(key)
    iv = secrets.token_bytes(8)
    header = HEADER.pack(b'BFC1', 1, 1, key_id(key), check_value(key), size*8, iv)
    padded = (size + 7) // 8 * 8
    mac = Mac(key, HEADER.size + padded)
    dst.write(header)
    mac.update(header)
    prev = iv
    remaining = size
    while remaining:
        data = src.read(min(CHUNK, remaining))
        if len(data) != min(CHUNK, remaining):
            raise ValueError('Размер исходного файла изменился.')
        remaining -= len(data)
        data += bytes(-len(data) % 8)
        out = bytearray()
        for i in range(0, len(data), 8):
            prev = bf.encrypt(xor(data[i:i+8], prev))
            out.extend(prev)
        dst.write(out)
        mac.update(out)
    if src.read(1):
        raise ValueError('Размер исходного файла изменился.')
    dst.write(mac.finish())


def read_header(src, total):
    header = src.read(HEADER.size)
    if len(header) != HEADER.size:
        raise ValueError('Неполный заголовок BFC1.')
    magic, version, mode, kid, check, bits, iv = HEADER.unpack(header)
    if magic != b'BFC1' or version != 1 or mode != 1:
        raise ValueError('Неподдерживаемый формат BFC1.')
    if bits % 8 or bits // 8 > MAX_FILE:
        raise ValueError('Некорректная исходная длина.')
    size = bits // 8
    padded = (size+7)//8*8
    if total != HEADER.size + padded + 8:
        raise ValueError('Повреждённый или усечённый контейнер.')
    return header, kid, check, size, padded, iv


def decrypt_stream(src, dst, total, key):
    header, kid, check, size, padded, iv = read_header(src, total)
    if kid != key_id(key) or not hmac.compare_digest(check.to_bytes(4, 'big'), check_value(key).to_bytes(4, 'big')):
        raise ValueError('Неверный ключ.')
    mac = Mac(key, HEADER.size + padded)
    mac.update(header)
    # Проверяем MAC до выдачи открытых данных. Снимок шифртекста исключает
    # подмену исходного файла между проверкой и расшифрованием.
    with tempfile.TemporaryFile() as verified:
        left = padded
        while left:
            data = src.read(min(CHUNK, left))
            if not data:
                raise ValueError('Контейнер усечён.')
            left -= len(data)
            mac.update(data)
            verified.write(data)
        if not hmac.compare_digest(src.read(8), mac.finish()) or src.read(1):
            raise ValueError('Нарушена целостность: имитовставка не совпадает.')
        verified.seek(0)
        bf = Blowfish(key)
        prev = iv
        remaining = size
        while data := verified.read(CHUNK):
            out = bytearray()
            for i in range(0, len(data), 8):
                block = data[i:i+8]
                out.extend(xor(bf.decrypt(block), prev))
                prev = block
            count = min(remaining, len(out))
            dst.write(out[:count])
            remaining -= count


def encrypt_bytes(data, key):
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(data), out, len(data), key)
    return out.getvalue()


def decrypt_bytes(data, key):
    out = io.BytesIO()
    decrypt_stream(io.BytesIO(data), out, len(data), key)
    return out.getvalue()


def transform_file(source, destination, key, decrypt=False):
    source, destination = Path(source), Path(destination)
    if source.resolve() == destination.resolve():
        raise ValueError('Исходный и выходной файлы должны различаться.')
    if destination.exists():
        raise ValueError('Выходной файл уже существует. Выберите другое имя.')
    temp = None
    try:
        with source.open('rb') as src, tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as dst:
            temp = Path(dst.name)
            (decrypt_stream if decrypt else encrypt_stream)(src, dst, os.fstat(src.fileno()).st_size, key)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp, destination)
    finally:
        if temp is not None and temp.exists():
            temp.unlink()


def trace(data):
    n = -len(data) % 8
    sample = (data + bytes(n))[:8]
    return f'Длина UTF-8/файла: {len(data)*8} бит\nДобавлено: {n*8} нулевых бит\nБлоков: {(len(data)+n)//8}\nПервый блок: {" ".join(f"{b:08b}" for b in sample)}\nL: {sample[:4].hex().upper()} | R: {sample[4:].hex().upper()}'
