from datetime import datetime
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import benchmark

ROOT = Path(__file__).resolve().parent


def replicate(stamp):
    with TemporaryDirectory(dir=ROOT) as directory:
        stage = Path(directory) / "bukti"
        stage.mkdir()
        original = stage / "replikasi.txt"
        encrypted = stage / "replikasi.cbc"
        restored = stage / "replikasi.pulih.txt"
        shutil.copyfile(ROOT / "sampel" / original.name, original)
        password = (benchmark.DEMO_PASSPHRASE + "\n").encode()
        options = ["openssl", "enc", "-aes-256-cbc", "-salt", "-pass", "stdin"]
        subprocess.run(
            [*options, "-in", str(original), "-out", str(encrypted)],
            input=password, check=True,
        )
        subprocess.run(
            [*options, "-d", "-in", str(encrypted), "-out", str(restored)],
            input=password, check=True,
        )
        original_hash = benchmark.sha256(original)
        restored_hash = benchmark.sha256(restored)
        if original_hash != restored_hash:
            raise ValueError("Hash replikasi berbeda.")
        (stage / "replikasi-sha256.txt").write_text(
            f"{original_hash}  {original.name}\n{restored_hash}  {restored.name}\n",
            encoding="utf-8",
        )
        output = stage.rename(ROOT / f"hasil-replikasi-{stamp}")
    print(f"SHA-256 sesuai. Hasil: {output}")


def process(operation, mode, stamp):
    source = Path(input("Lokasi file: ").strip().strip('"').strip("'")).expanduser()
    if not source.is_file():
        raise ValueError(f"File tidak ditemukan: {source}")

    extension = "." + mode
    if operation == "encrypt":
        stem, suffix = source.stem, source.suffix + extension
    else:
        original = source
        if source.name.lower().endswith(extension) and source.stem not in (".", ".."):
            original = source.with_suffix("")
        stem, suffix = original.stem + "-pulih", original.suffix

    output = source.with_name(stem + suffix)
    if os.path.lexists(output):
        output = source.with_name(f"{stem}-{stamp}{suffix}")

    if mode == "gcm":
        subprocess.run(
            [sys.executable, str(ROOT / "gcm.py"), operation, str(source), str(output)],
            check=True,
        )
        return

    options = ["-pbkdf2", "-iter", "600000", "-md", "sha256"]
    if operation == "decrypt":
        setting = input("Enter untuk CBC biasa, 2 untuk replikasi jurnal: ").strip()
        if setting == "2":
            options = []
    with TemporaryDirectory(dir=output.parent) as directory:
        pending = Path(directory) / "hasil"
        command = ["openssl", "enc", "-aes-256-cbc", "-salt", *options,
                   "-in", str(source), "-out", str(pending)]
        if operation == "decrypt":
            command.append("-d")
        subprocess.run(command, check=True)
        os.link(pending, output)
    print(f"Hasil: {output}")


def main():
    print("1. Enkripsi GCM\n2. Dekripsi GCM\n3. Enkripsi CBC\n4. Dekripsi CBC\n"
          "5. Replikasi TXT\n6. Benchmark\n7. Cek integritas GCM\n0. Keluar")
    choice = input("Pilih menu: ").strip()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    modes = {"1": ("encrypt", "gcm"), "2": ("decrypt", "gcm"),
             "3": ("encrypt", "cbc"), "4": ("decrypt", "cbc")}

    if choice in modes:
        process(*modes[choice], stamp)
    elif choice == "5":
        replicate(stamp)
    elif choice == "6":
        subprocess.run(
            [sys.executable, str(ROOT / "benchmark.py"),
             "--output", str(ROOT / f"hasil-uji-{stamp}")],
            check=True,
        )
    elif choice == "7":
        from getpass import getpass, GetPassWarning
        from warnings import catch_warnings, simplefilter
        from cryptography.exceptions import InvalidTag
        from gcm import decrypt

        source = Path(input("Lokasi file GCM: ").strip().strip('"').strip("'")).expanduser()
        data = source.read_bytes()
        with catch_warnings():
            simplefilter("error", GetPassWarning)
            try:
                password = getpass("Passphrase: ")
            except (GetPassWarning, EOFError):
                raise ValueError("Jalankan menu dari terminal interaktif.") from None
        if not password:
            raise ValueError("Passphrase tidak boleh kosong.")
        try:
            decrypt(data, password)
        except InvalidTag:
            print("Verifikasi gagal. Passphrase mungkin salah atau file telah berubah.")
        else:
            print("Verifikasi berhasil. Tag autentikasi cocok.")
    elif choice != "0":
        print("Pilih angka 0 sampai 7.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError:
        print("Operasi gagal. Lihat pesan di atas.")
    except (OSError, ValueError) as error:
        print(f"Gagal: {error}")
