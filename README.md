# Pengamanan File AES-256 Tim Imoetz

Proyek ini mereplikasi eksperimen AES-256-CBC dengan OpenSSL, lalu menerapkan AES-256-GCM sebagai aplikasi terminal Python. Paket ini menyertakan enam dokumen sintetis (TXT, PDF, dan DOCX, masing-masing dua ukuran), hasil pengujian, dan skrip untuk mengulang pengujian.

## Persiapan

Siapkan Python 3.9 atau lebih baru dan OpenSSL 1.1.1 atau lebih baru. Buka terminal dari folder proyek. Pastikan `openssl version` dan `python --version` berjalan. Pada sistem yang memakai nama `python3`, ganti `python` dengan `python3`.

Buat lingkungan virtual dan aktifkan jika diperlukan.

```sh
python -m venv .venv
```

- Linux atau macOS — `source .venv/bin/activate`
- Windows Command Prompt — `.venv\Scripts\activate.bat`

```sh
python -m pip install -r requirements.txt
```

## 1. Replikasi AES-256-CBC

```sh
openssl enc -aes-256-cbc -salt -in sampel/replikasi.txt -out replikasi.cbc
openssl enc -d -aes-256-cbc -in replikasi.cbc -out replikasi.pulih.txt
```

Masukkan passphrase yang sama saat enkripsi dan dekripsi. Gunakan nama output baru karena OpenSSL dapat menimpa file tujuan. Bandingkan kedua hash dengan perintah berikut.

```sh
openssl dgst -sha256 sampel/replikasi.txt replikasi.pulih.txt
```

Perintah replikasi mempertahankan pengaturan dasar pada rancangan penelitian. OpenSSL dapat memperingatkan bahwa derivasi kuncinya sudah usang. Gunakan langkah ini untuk eksperimen replikasi dengan data sintetis. CBC dasar tidak menyediakan autentikasi bawaan. Untuk enkripsi file dengan pemeriksaan autentikasi, gunakan GCM.

## 2. CLI AES-256-GCM

```sh
python gcm.py encrypt sampel/contoh-kecil.pdf contoh-kecil.pdf.gcm
python gcm.py decrypt contoh-kecil.pdf.gcm contoh-kecil.pulih.pdf
openssl dgst -sha256 sampel/contoh-kecil.pdf contoh-kecil.pulih.pdf
```

CLI meminta passphrase tanpa menampilkannya. Pilih passphrase panjang dan unik, simpan di pengelola kata sandi, dan pakai passphrase yang sama saat dekripsi. Nama file tujuan ditentukan sendiri saat menjalankan perintah, termasuk ekstensi saat memulihkan file.

File terenkripsi versi 1 berisi penanda format dan versi (7 byte), salt (16 byte), nonce (12 byte), ciphertext, dan tag (16 byte). Salt digunakan bersama passphrase oleh PBKDF2-HMAC-SHA256 dengan 600.000 iterasi untuk menghasilkan kunci 256-bit. Header diverifikasi bersama ciphertext. Bila autentikasi gagal, perintah mengembalikan status gagal tanpa membuat file pemulihan.

Aplikasi membaca satu file penuh ke memori. Pilih file yang muat di RAM. Penyimpanan memakai hard link dalam direktori tujuan untuk menerbitkan hasil lengkap tanpa menimpa file yang sudah ada. Gunakan sistem berkas yang mendukung hard link seperti NTFS, APFS, atau ext4.

## 3. Jalankan eksperimen

```sh
python benchmark.py --ulangan 3 --output hasil-uji
```

Gunakan nama direktori output baru pada setiap pengulangan. Skrip menggunakan passphrase khusus eksperimen pada sampel bawaan. Salinan contoh yang sudah dienkripsi dalam paket bisa dibuka dengan passphrase demo `passphrase-demo-khusus-eksperimen`. Gunakan passphrase pribadi untuk file sendiri.

- `bukti/replikasi-sha256.txt` memuat hash file TXT asli dan hasil pemulihan CBC dari replikasi awal.
- `bukti/eksperimen/performa.csv` mencatat ukuran file sebelum dan sesudah enkripsi, waktu rata-rata, serta hash asli dan hasil pemulihan.
- `bukti/eksperimen/keamanan.csv` mencatat respons terhadap passphrase yang salah dan perubahan satu byte ciphertext. Untuk CBC, OpenSSL dapat membuat file output parsial atau kosong meski proses keluar dengan status gagal. Skrip menampung file hasil uji keamanan CBC di direktori sementara.
- `bukti/eksperimen/lingkungan.txt` mencatat versi perangkat lunak saat pengujian.
- `bukti/eksperimen/contoh-gcm/` memuat file terenkripsi dan file hasil pemulihan GCM. File aslinya tersedia di `sampel/`.

Pada perbandingan, kedua mode memakai PBKDF2-HMAC-SHA256 dengan 600.000 iterasi. Ukuran hasil mencakup metadata. Waktu yang dilaporkan adalah waktu proses menyeluruh pada perangkat yang sama, termasuk derivasi kunci dan I/O. Untuk CBC, waktu itu juga mencakup peluncuran proses OpenSSL dan derivasi IV. Gunakan hasil untuk membandingkan implementasi yang diuji.

## Referensi

Baso, Fadhlirrahman dan Natalia Anriani L. (2024). Implementasi Teknik Kriptografi dengan Metode AES 256 untuk Keamanan File. INTEC Journal, 3(3). [Artikel penelitian](https://journal.unm.ac.id/index.php/INTEC/article/view/5525)
