# NetMon — Pemantauan Jaringan Berkala Berbasis Nmap

NetMon adalah aplikasi web yang **memindai jaringan dengan Nmap secara otomatis setiap 30 menit**, **menyimpan setiap hasil scan**, lalu **mendeteksi anomali** dan **mengirim notifikasi** ke pihak yang bertanggung jawab (email, Telegram, atau webhook). Tujuannya agar masalah ditemukan dan ditangani sebelum berkembang menjadi lebih besar.

## Fitur

| Fitur | Keterangan |
|---|---|
| Scan terjadwal | Nmap dijalankan otomatis setiap N menit (bawaan 30). Ada tombol **Scan sekarang** untuk scan manual. |
| Penyimpanan riwayat | Setiap scan disimpan di SQLite: host, MAC/vendor, hostname, port, layanan + versi, dan XML mentah Nmap (bisa diunduh). |
| Deteksi anomali | Membandingkan scan terbaru dengan scan sebelumnya **dan** dengan inventaris aset (baseline). |
| Tingkat keparahan | `info`, `low`, `medium`, `high`, `critical`, dengan prioritas lebih tinggi untuk aset yang ditandai kritis. |
| Notifikasi | Email (SMTP), Telegram, dan webhook (Slack/Discord/Teams/SIEM). Ambang tingkat bisa diatur. |
| Tanpa spam | Anomali yang sama tidak dikirim ulang setiap 30 menit selama masih terbuka; hanya jumlah kemunculannya yang dicatat. |
| Alur penanganan | Anomali bisa ditandai **ditangani** / **selesai** beserta catatan dan nama petugasnya. Ada ekspor CSV untuk laporan. |
| Selesai otomatis | Host yang kembali online, port mencurigakan yang sudah ditutup, dsb. otomatis ditandai selesai. |
| Keamanan | Login dengan password ter-hash, proteksi CSRF, pembatasan percobaan login, validasi target & opsi Nmap (tanpa shell). |
| Aktivitas jaringan | Membaca log Suricata EVE JSON secara opsional; mencatat koneksi ke perangkat yang dikenal, alert IDS, pola port berulang, percobaan login NetMon, dan skor model perilaku tanpa supervisi. |

### Jenis anomali yang dideteksi

| Tipe | Arti | Tingkat bawaan |
|---|---|---|
| `UNKNOWN_DEVICE` | Perangkat yang tidak ada di inventaris aset muncul di jaringan | high |
| `SUSPICIOUS_PORT` | Port yang lazim dipakai backdoor terbuka (4444, 31337, 1337, 6667, 12345, …) | critical |
| `POLICY_VIOLATION` | Port terbuka di luar daftar "port diizinkan" sebuah aset | high |
| `NEW_PORT` | Port baru terbuka dibanding scan sebelumnya (port berisiko seperti Telnet, SMB, RDP, DB → high) | medium/high |
| `PORT_CLOSED` | Port yang tadinya terbuka kini tertutup (layanan mati?) | low / high untuk aset kritis |
| `SERVICE_CHANGE` | Layanan/versi pada port berubah (mis. nginx → Apache) | medium/high |
| `HOST_DOWN` | Host yang sebelumnya aktif tidak merespons | medium / critical untuk aset kritis |
| `NEW_HOST` | Host baru (saat inventaris aset belum diisi) | medium |
| `MAC_CHANGE` / `MAC_MISMATCH` | MAC address berubah atau tidak cocok dengan inventaris (indikasi konflik IP / ARP spoofing) | high |
| `DUPLICATE_MAC` | Satu MAC dipakai beberapa IP | medium |
| `HOST_ANOMALY` | Minimal dua jenis pemeriksaan berbeda memberi sinyal pada host yang sama; detail pemeriksaan dicantumkan agar dapat ditinjau | high / critical jika melibatkan port mencurigakan |
| `HOST_COUNT_SPIKE` | Jumlah host naik/turun drastis dibanding rata-rata 6 scan terakhir | medium |
| `SCAN_FAILED` | Scan gagal dijalankan (nmap error, timeout) | high |

## Kebutuhan

- Linux (disarankan Ubuntu/Debian) di dalam jaringan yang dipantau
- Python 3.10+
- Nmap (`sudo apt install nmap`)
- Flask (satu-satunya dependensi Python)

## Instalasi cepat

```bash
sudo apt install -y nmap python3-venv
cd netmon
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp config.example.json config.json      # sesuaikan target jaringan, mis. 10.10.0.0/24
export NETMON_ADMIN_PASSWORD='password-admin-yang-kuat'
sudo -E venv/bin/python run.py          # sudo agar nmap bisa membaca MAC address & deteksi OS
```

Buka `http://IP-SERVER:8080`, login sebagai `admin`. Scan pertama berjalan 5 detik setelah aplikasi menyala, lalu setiap 30 menit.

> Jika `NETMON_ADMIN_PASSWORD` tidak diisi, password acak dibuat dan ditampilkan **sekali** di log saat pertama kali dijalankan.

### Coba tanpa jaringan sungguhan (mode simulasi)

```bash
NETMON_MOCK=1 NETMON_ADMIN_PASSWORD=demo-password-123 python run.py
```

Mode ini membuat data scan contoh yang kadang berisi perangkat asing, port backdoor, host mati, dan lain-lain, sehingga seluruh fitur bisa dicoba.

Agar dashboard langsung berisi riwayat (grafik tren, anomali, inventaris aset), isi database dengan data demo 24 jam lebih dulu:

```bash
NETMON_ADMIN_PASSWORD=demo-password-123 python run.py --seed-demo
NETMON_MOCK=1 python run.py
```

## Basis data

NetMon memakai **SQLite**: satu file `data/netmon.db` (lokasi folder bisa diubah dengan `NETMON_DATA_DIR` atau `data_dir` di `config.json`). Tidak perlu server database terpisah. Tabel dibuat otomatis saat aplikasi pertama kali dijalankan.

| Tabel | Isi |
|---|---|
| `scans` | Satu baris per scan: waktu, status, target, opsi Nmap, ringkasan jumlah, XML mentah |
| `hosts` | Perangkat yang ditemukan per scan (IP, MAC, vendor, hostname, OS) |
| `ports` | Port per perangkat per scan (layanan, produk, versi) |
| `anomalies` | Temuan anomali beserta status penanganan, petugas, dan catatan |
| `assets` | Inventaris perangkat sah (baseline) dan port yang diizinkan |
| `alert_log` | Riwayat pengiriman notifikasi |
| `settings` | Pengaturan aplikasi (JSON) |
| `users` | Akun administrator (password ter-hash) |

- **Statistik & cadangan**: menu **Pengaturan → Basis data** menampilkan jumlah data dan ukuran file, serta tombol **Unduh cadangan** (salinan konsisten, aman diambil saat aplikasi berjalan).
- **Data demo**: `python run.py --seed-demo [--hours 24] [--reset]`. Perintah ini menolak berjalan bila sudah ada data scan, kecuali dengan `--reset`, yang **menghapus** scan, anomali, aset, dan log notifikasi lebih dulu. Akun dan pengaturan tidak dihapus.
- **Retensi**: scan yang lebih tua dari "Simpan riwayat selama (hari)" dihapus otomatis.

## Langkah setelah instalasi (disarankan)

1. **Pengaturan → Scan & jadwal**: isi satu atau beberapa target (satu per baris), lalu cek opsi Nmap. Target di jaringan berbeda tetap membutuhkan jalur yang bisa dirutekan dari server NetMon, misalnya lewat router atau VPN.
2. Tunggu scan pertama selesai saat jaringan diyakini **bersih**.
3. **Inventaris Aset → Jadikan scan terakhir sebagai baseline**. Setelah itu tinjau tiap aset: beri nama, penanggung jawab, tandai yang **kritis** (server, router, firewall), dan rapikan **port diizinkan**.
4. **Pengaturan → Notifikasi**: aktifkan email/Telegram/webhook, lalu tekan **Kirim notifikasi uji**.

Dengan baseline, NetMon tidak hanya melihat "apa yang berubah", tetapi juga "apa yang tidak seharusnya ada".

### Pantau percobaan koneksi dan port (opsional)

Nmap hanya mengambil gambaran port saat scan. Untuk mencatat koneksi dan alert yang terjadi di antaranya, NetMon dapat membaca file **Suricata EVE JSON**:

1. Jalankan Suricata pada gateway atau sensor yang dapat melihat trafik yang ingin dipantau. Log Suricata harus dapat dibaca oleh akun NetMon.
2. Pastikan output EVE JSON Suricata menulis jenis event `alert`, `flow`, `http`, dan `drop` ke `eve.json`.
3. Buka **Pengaturan → Pemantauan event jaringan** dan isi path EVE JSON, misalnya `/var/log/suricata/eve.json`.
4. Buka **Aktivitas jaringan** untuk melihat sumber, tujuan, port, dan keterangan event.

NetMon menandai alert IDS, paket yang diblokir, koneksi ke port di luar daftar port aset yang diizinkan, serta pola koneksi berulang (8 kombinasi perangkat-port atau 12 koneksi dari satu sumber dalam 60 detik). Percobaan login ke situs NetMon juga dicatat. Password dan isi paket tidak disimpan. Anggap temuan sebagai petunjuk untuk ditinjau, bukan bukti bahwa seseorang menyerang.

### Model perilaku (ML)

Model tanpa supervisi belajar dari riwayat event hingga 30 hari per IP sumber. Model membandingkan jumlah event, variasi port dan perangkat tujuan, login gagal, serta alert/drop per jendela waktu dengan median dan deviasi historis yang tahan terhadap outlier. Skor 70/100 atau lebih ditandai **Ditandai model**; model memakai baseline jaringan sementara sumber belum memiliki minimal 10 jendela data. Skor hanya membantu triase dan tidak memblokir koneksi. Event baru dinilai setelah model memiliki cukup data.

Jika NetMon berjalan dalam Docker, mount log Suricata sebagai read-only ke container, misalnya `/var/log/suricata:/logs/suricata:ro`, lalu gunakan path `/logs/suricata/eve.json` di Pengaturan. Sensor harus berada pada titik jaringan yang menerima trafik terkait; memasang Suricata di komputer lain saja belum tentu membuat seluruh trafik Wi‑Fi terlihat.

## Notifikasi

Rahasia **tidak** disimpan di database. Rahasia dibaca dari environment variable:

| Variabel | Untuk |
|---|---|
| `NETMON_SMTP_PASSWORD` | Password SMTP (untuk Gmail gunakan *App Password*) |
| `NETMON_TELEGRAM_TOKEN` | Token bot dari @BotFather. Chat ID grup diisi di halaman Pengaturan |
| `NETMON_ADMIN_PASSWORD` | Password admin awal |

Webhook mengirim JSON `{"text": ..., "content": ..., "anomalies": [...]}`, sehingga langsung kompatibel dengan Slack/Teams (`text`), Discord (`content`), maupun SIEM/sistem tiket (`anomalies`).

## Deploy sebagai layanan (systemd)

```bash
sudo useradd -r -s /usr/sbin/nologin netmon
sudo cp -r netmon /opt/netmon && cd /opt/netmon
sudo python3 -m venv venv && sudo venv/bin/pip install -r requirements.txt
sudo cp deploy/env.example .env && sudo nano .env && sudo chmod 600 .env
sudo cp config.example.json config.json && sudo nano config.json
sudo chown -R netmon:netmon /opt/netmon

# Beri nmap izin raw socket tanpa root penuh:
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(which nmap)"
#   lalu tambahkan "--privileged" pada opsi Nmap di halaman Pengaturan.

sudo cp deploy/netmon.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now netmon
journalctl -u netmon -f
```

## Deploy dengan Docker

```bash
cp config.example.json config.json && cp deploy/env.example .env   # sesuaikan isinya
docker compose up -d --build
```

`network_mode: host` dipakai agar Nmap bisa melihat MAC address perangkat di jaringan lokal.

## Perintah tambahan

```bash
python run.py --scan-once               # jalankan satu scan lalu keluar
python run.py --reset-password admin    # atur ulang password
python run.py --seed-demo               # isi database dengan riwayat scan contoh (24 jam)
python -m unittest tests/test_netmon.py # jalankan pengujian
```

## Struktur proyek

```
netmon/
├── run.py                  # titik masuk (web + penjadwal)
├── config.example.json     # contoh konfigurasi awal
├── netmon/
│   ├── __init__.py         # pembuatan aplikasi Flask & pengaturan bawaan
│   ├── scanner.py          # menjalankan nmap (-oX) & mengurai XML, validasi input
│   ├── anomaly.py          # aturan deteksi anomali
│   ├── service.py          # siklus scan, simpan, deteksi, notifikasi, penjadwal 30 menit
│   ├── alerts.py           # email, Telegram, webhook
│   ├── db.py               # skema & akses SQLite
│   ├── mock.py             # data simulasi
│   ├── seed.py             # pengisi database dengan riwayat demo
│   ├── views.py            # halaman web
│   ├── templates/          # tampilan (Bahasa Indonesia)
│   └── static/             # style.css (tema gelap) & app.js (animasi, interaksi)
├── tests/test_netmon.py
├── deploy/ (systemd, contoh .env)
├── Dockerfile, docker-compose.yml
```

## Catatan penting

- **Izin**: pindai hanya jaringan milik institusi Anda atau yang sudah diberi izin tertulis. Memindai jaringan pihak lain tanpa izin dapat melanggar hukum (UU ITE).
- **Durasi scan**: `-sV --top-ports 1000` pada subnet /24 biasanya selesai dalam 2–10 menit. Jika scan lebih lama dari interval, scan berikutnya otomatis menunggu karena tidak ada scan yang berjalan bersamaan. Untuk jaringan besar, kurangi `--top-ports`, naikkan `-T4`, atau perbesar interval.
- **Akses dashboard**: batasi hanya untuk jaringan admin/NOC (firewall). Untuk akses lewat internet, pasang di belakang reverse proxy HTTPS (nginx) dan set `"https": true` di `config.json`.
- **Retensi**: riwayat lebih tua dari 90 hari dihapus otomatis (bisa diubah di Pengaturan).
