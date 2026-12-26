# Silver Palace untuk delima-win

Shim Win32 ini meneruskan peluncuran ke `SilverPalaceClient.exe`. Game harus
sudah terpasang dan mutakhir. Login tetap dilakukan di dalam game.

## Pemasangan

Dari direktori ini, dengan `x86_64-w64-mingw32-gcc` dan toolchain Rust DELIMA terpasang, jalankan

```sh
make install
(cd ../../../delima && cargo build --release -p delima-win)
../../../delima/target/release/delima-win "/path/ke/install/SilverPalaceClient.exe"
```

Gunakan build delima-win yang mendukung shim ini. Pilih prefix khusus untuk
Silver Palace dan runner Proton dengan umu. Simpan profil untuk **klien**.
Profil launcher resmi tetap dapat digunakan untuk pembaruan.

`make install` menaruh helper di
`${XDG_DATA_HOME:-$HOME/.local/share}/delima-win/shims/silver-palace/sp-handoff.exe`.
Delima hanya memilihnya jika berkas itu ada dan target bernama
`SilverPalaceClient.exe`. Delima memakai ulang drive yang menunjuk langsung ke
folder instalasi atau membuat pemetaan pertama yang kosong dari D sampai Y.
Jika helper tidak ditemukan, Delima menampilkan lokasi pemasangan yang
dibutuhkan dan menghentikan peluncuran klien.

Untuk menambahkan ikon game, buka **Windows Apps → Add Game**, pilih
`SilverPalaceClient.exe`, lalu tekan **Save Profile** dengan **Add to DELIMA
launcher** aktif. Jika folder berpindah, buka **Edit / Launch** pada profil
yang sama dan gunakan **Browse…** untuk memperbarui target. Shortcut akan
mengikuti perubahan tersebut saat profil disimpan.

## Uji manual

Jika drive D pada prefix sudah mengarah ke direktori yang berisi klien,
gunakan environment umu yang sesuai untuk prefix dan runner tersebut.

```sh
umu-run ./sp-handoff.exe 'D:\SilverPalaceClient.exe' -windowed
```

Periksa `sp-handoff.log` di sebelah helper. Uji berhasil jika game melewati
Elementa dan mencapai pemeriksaan resource atau login. Kode keluar 0 saja
tidak membuktikan peluncuran berhasil.

## Perilaku

- Shim menyimpan DeviceUDID 36 digit heksadesimal per prefix di
  `HKCU\Software\Delima\SilverPalace` dan menyiapkan Ticket untuk setiap sesi.
- Shim mempertahankan mapping 2048 byte beserta view selama proses klien hidup.
  Payload menyertakan IpcPipeName. Shim tidak menjalankan server SPRC.
- Folder kerja dan HESDK_LAUNCHER_DIR menunjuk ke folder game. Klien menerima
  argumen Key dan ClickId, lalu argumen tambahan dari profil.
- Opsi manual meliputi `SP_SHIM_LOG`, `SP_SHIM_QUIET=1`, `SP_SHIM_UDID`,
  `SP_SHIM_CLICK_ID`, `SP_SHIM_ENV`, `SP_SHIM_MAC` dan `SP_SHIM_TICKET`.
  MAC kosong secara default. Hindari menyimpan tiket di profil atau log.
- Konstanta format handoff di main.c mengikuti versi launcher yang diuji.
  Jika format berubah setelah pembaruan, uji kembali hingga layar login.

Perbandingan implementasi menggunakan Nadare revisi
`7eb5247c997d630a7c54db64c400741c278b0cf4`, khususnya
[penyusunan payload](https://github.com/frostlinuxdev/Nadare/blob/7eb5247c997d630a7c54db64c400741c278b0cf4/src/nadare/core/silverpalace_direct.py)
dan [masa hidup mapping](https://github.com/frostlinuxdev/Nadare/blob/7eb5247c997d630a7c54db64c400741c278b0cf4/src/nadare/core/shim_src/sp_handoff.c).
