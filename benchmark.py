"""Uji CBC OpenSSL dan GCM Python menggunakan dokumen sampel proyek."""

import argparse
import csv
import hashlib
import os
from pathlib import Path
import platform
from statistics import mean
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends.openssl.backend import backend

import gcm

ROOT = Path(__file__).resolve().parent
DEMO_PASSPHRASE = "passphrase-demo-khusus-eksperimen"
WRONG_PASSPHRASE = "passphrase-demo-yang-salah"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def openssl_cbc(source: Path, target: Path, passphrase: str, decrypt: bool):
    command = [
        "openssl", "enc", "-aes-256-cbc", "-salt", "-pbkdf2",
        "-iter", str(gcm.ITERATIONS), "-md", "sha256",
        "-in", str(source), "-out", str(target), "-pass", "stdin",
    ]
    if decrypt:
        command.append("-d")
    return subprocess.run(
        command, input=(passphrase + "\n").encode(), capture_output=True
    )


def transfer(mode: str, source: Path, target: Path, passphrase: str, decrypt=False):
    if mode == "CBC":
        result = openssl_cbc(source, target, passphrase, decrypt)
        if result.returncode:
            return f"Ditolak (OpenSSL {result.returncode})"
    else:
        operation = gcm.decrypt if decrypt else gcm.encrypt
        try:
            data = operation(source.read_bytes(), passphrase)
        except InvalidTag:
            return "Ditolak (tag tidak valid)"
        gcm.save_new_file(target, data)
    return "Berhasil"


def run_sample(sample: Path, mode: str, repetitions: int, temporary: Path):
    encrypted = temporary / f"{sample.name}.{mode.lower()}"
    restored = temporary / sample.name
    original_hash = sha256(sample)
    encrypt_times, decrypt_times = [], []
    for _ in range(repetitions):
        encrypted.unlink(missing_ok=True)
        restored.unlink(missing_ok=True)
        start = perf_counter()
        encrypted_status = transfer(mode, sample, encrypted, DEMO_PASSPHRASE)
        encrypt_times.append(perf_counter() - start)
        start = perf_counter()
        decrypted_status = transfer(mode, encrypted, restored, DEMO_PASSPHRASE, decrypt=True)
        decrypt_times.append(perf_counter() - start)
        if (encrypted_status, decrypted_status) != ("Berhasil", "Berhasil"):
            raise RuntimeError(f"Pemulihan {sample.name} dengan {mode} gagal.")
        if original_hash != sha256(restored):
            raise RuntimeError(f"Hash hasil pemulihan {sample.name} tidak sesuai.")

    summary = {
        "file": sample.name,
        "mode": mode,
        "ulangan": repetitions,
        "ukuran_asli_byte": sample.stat().st_size,
        "ukuran_terenkripsi_byte": encrypted.stat().st_size,
        "rata_rata_enkripsi_detik": f"{mean(encrypt_times):.6f}",
        "rata_rata_dekripsi_detik": f"{mean(decrypt_times):.6f}",
        "sha256_asli": original_hash,
        "sha256_pulih": sha256(restored),
    }

    tampered = temporary / "ciphertext-diubah"
    data = bytearray(encrypted.read_bytes())
    # Sampel melebihi 64 byte. Offset ini berada di ciphertext kedua format.
    data[48] ^= 1
    tampered.write_bytes(data)
    security = []
    target = temporary / "hasil-uji-keamanan"
    for scenario, source, passphrase in (
        ("passphrase_salah", encrypted, WRONG_PASSPHRASE),
        ("ciphertext_diubah", tampered, DEMO_PASSPHRASE),
    ):
        target.unlink(missing_ok=True)
        status = transfer(mode, source, target, passphrase, decrypt=True)
        matches = None
        if status == "Berhasil":
            matches = sha256(target) == original_hash
        if mode == "GCM" and (status == "Berhasil" or target.exists()):
            raise RuntimeError(f"GCM tidak menolak skenario {scenario}.")
        security.append({
            "file": sample.name,
            "mode": mode,
            "skenario": scenario,
            "status": status,
            "file_output_dibuat": target.exists(),
            "hash_sesuai": matches,
        })
    return summary, security, encrypted, restored


def write_csv(path: Path, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ulangan", type=int, default=3)
    parser.add_argument("--output", type=Path, default=Path("hasil-uji"))
    args = parser.parse_args()
    if args.ulangan < 1:
        parser.error("--ulangan minimal 1")

    try:
        openssl_version = subprocess.check_output(["openssl", "version"], text=True).strip()
        args.output.mkdir()
        evidence = args.output / "contoh-gcm"
        evidence.mkdir()
        summaries, security = [], []
        samples = sorted((ROOT / "sampel").glob("contoh-*"))
        if not samples:
            raise RuntimeError("Dokumen sampel tidak ditemukan.")
        with TemporaryDirectory() as directory:
            temporary = Path(directory)
            for sample in samples:
                for mode in ("CBC", "GCM"):
                    summary, cases, encrypted, restored = run_sample(
                        sample, mode, args.ulangan, temporary
                    )
                    summaries.append(summary)
                    security.extend(cases)
                    if mode == "GCM":
                        (evidence / encrypted.name).write_bytes(encrypted.read_bytes())
                        (evidence / restored.name).write_bytes(restored.read_bytes())
                    print(f"{sample.name} | {mode} | SHA-256 sesuai", flush=True)
        write_csv(args.output / "performa.csv", summaries)
        write_csv(args.output / "keamanan.csv", security)
        (args.output / "lingkungan.txt").write_text(
            f"Sistem: {platform.system()} {platform.release()} ({platform.machine()})\n"
            f"CPU logis: {os.cpu_count()}\n"
            f"Python: {platform.python_version()}\n"
            f"OpenSSL CLI: {openssl_version}\n"
            f"cryptography: {cryptography.__version__} ({backend.openssl_version_text()})\n"
            f"PBKDF2-HMAC-SHA256: {gcm.ITERATIONS} iterasi\n",
            encoding="utf-8",
        )
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"Gagal: {exc}", file=sys.stderr)
        return 1
    print(f"Laporan uji tersimpan di {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
