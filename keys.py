# BFCrypt 1.0 — Миньковская К. М.
"""Хранилище ключей ОС. Без доступного backend — явная ошибка."""
import secrets
from core import key_id, parse_key

SERVICE = 'BFCrypt-1'


def generate(bits=128):
    if bits % 8 or not 32 <= bits <= 448:
        raise ValueError('Длина ключа: 32–448 бит, кратная 8.')
    return secrets.token_bytes(bits // 8)


def backend():
    try:
        import keyring
        if keyring.get_keyring().priority <= 0:
            raise RuntimeError()
        return keyring
    except Exception:
        raise ValueError('Хранилище ОС недоступно. Установите keyring и настройте системное хранилище.') from None


def save(key):
    name = f'{key_id(key):08x}'
    backend().set_password(SERVICE, name, key.hex())
    return name


def load(name):
    value = backend().get_password(SERVICE, name.lower())
    if value is None:
        raise ValueError('Ключ с таким ID не найден.')
    return parse_key(value)


def remove(name):
    backend().delete_password(SERVICE, name.lower())
