"""Enkripsi dan dekripsi file dengan AES-256-GCM."""

import argparse
import getpass
import os
from pathlib import Path
import sys
import tempfile
import warnings

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Versi 1 menetapkan PBKDF2-HMAC-SHA256 dan tata letak header ini.
MAGIC = b"IMOETZ\x01"
ITERATIONS = 600_000
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS
    )
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt(data: bytes, passphrase: str) -> bytes:
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + salt + nonce
    cipher = AESGCM(derive_key(passphrase, salt))
    return header + cipher.encrypt(nonce, data, header)


def decrypt(data: bytes, passphrase: str) -> bytes:
    if len(data) < HEADER_SIZE + TAG_SIZE or not data.startswith(MAGIC):
        raise ValueError("Format file GCM tidak valid atau versinya tidak didukung.")
    header = data[:HEADER_SIZE]
    salt = header[len(MAGIC):len(MAGIC) + SALT_SIZE]
    nonce = header[-NONCE_SIZE:]
    cipher = AESGCM(derive_key(passphrase, salt))
    return cipher.decrypt(nonce, data[HEADER_SIZE:], header)


def save_new_file(destination: Path, data: bytes) -> None:
    # Publikasikan hasil lengkap sekaligus dan lindungi file yang sudah ada.
    temporary = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
    temporary_path = Path(temporary.name)
    try:
        with temporary:
            temporary.write(data)
        os.link(temporary_path, destination)
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operasi", choices=("encrypt", "decrypt"))
    parser.add_argument("input", type=Path, help="File sumber.")
    parser.add_argument("output", type=Path, help="Nama file baru untuk hasil.")
    args = parser.parse_args()

    try:
        if os.path.lexists(args.output):
            raise FileExistsError("File tujuan sudah ada. Pilih nama baru.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            passphrase = getpass.getpass("Passphrase: ")
            if not passphrase:
                raise ValueError("Passphrase tidak boleh kosong.")
            if args.operasi == "encrypt":
                confirmation = getpass.getpass("Ulangi passphrase: ")
                if passphrase != confirmation:
                    raise ValueError("Konfirmasi passphrase tidak cocok.")

        data = args.input.read_bytes()
        operation = encrypt if args.operasi == "encrypt" else decrypt
        result = operation(data, passphrase)
        save_new_file(args.output, result)
    except InvalidTag:
        print("Gagal: passphrase salah atau file terenkripsi telah berubah.", file=sys.stderr)
        return 1
    except (getpass.GetPassWarning, EOFError):
        print("Gagal: jalankan perintah pada terminal interaktif.", file=sys.stderr)
        return 1
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Gagal: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nDibatalkan.", file=sys.stderr)
        return 130

    print(f"Hasil tersimpan di {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
