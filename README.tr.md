<p align="center">
  <img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/hawkopsec/assets/hawkopsec_mark.png" alt="HawkOpsec" width="380">
</p>

<h1 align="center">HawkOpsec</h1>

<p align="center"><b>Linux için tek tıkla OPSEC sertleştirme ve anonimlik aracı</b></p>

<p align="center"><a href="README.md">English</a></p>

Bir profil seçersin; HawkOpsec Tor'u başlatır, DNS'i şifreler, cihaz kimliğini değiştirir, çekirdeği
sertleştirir ve DNS / IP sızıntılarını test eder. **Sistemi sıfırla** her şeyi eski haline getirir.

## Kurulum

```bash
# Debian / Ubuntu / Kali / Mint
sudo apt install -y pipx tor nftables policykit-1 iproute2 rfkill
# Arch
sudo pacman -S --needed python-pipx tor nftables polkit iproute2 rfkill

pipx install hawkopsec
hawkopsec
```

HawkOpsec'i normal kullanıcınla çalıştır, `sudo` ile açma. İlk açılışta küçük bir sistem yardımcısı
kurmayı teklif eder. Sonrasında yalnızca sistemi değiştiren işlemler parola sorar.

İsteğe bağlı paketler: şifreli DNS için `systemd-resolved` (Debian ve Kali'de hazır gelmez), Tor
köprüleri için `obfs4proxy`, kapanışta RAM'i gerçekten silmek için `secure-delete`.

## Modlar

Her mod bir öncekinin üzerine eklenir. Mod değiştirince sistem önce sıfırlanır, sonra yeni mod kurulur.

### Varsayılan
- **Ne yapar:** Bütün korumaları kapatır, sistemi HawkOpsec'ten önceki haline döndürür.
- **Ne zaman:** İşin bitince ya da bir şey çalışmadığında.

### Güvenli
- **Ne yapar:** Çekirdeği sertleştirir, dışarıdan gelen bağlantıları engeller, DNS'i şifreler, IPv6'yı ve
  çökme raporlarını kapatır, sistem kayıtlarını yalnızca RAM'de tutar.
- **Neden gerekli:** İnternet sağlayıcın DNS sorgularını okuyamaz, ağdaki diğer cihazlar sana bağlanamaz.
- **Ne zaman:** Her gün, evde ve işte. IP adresini gizlemez.

### Halka Açık Ağ
- **Ne yapar:** Güvenli moda rastgele MAC adresi ekler, Bluetooth'u kapatır.
- **Neden gerekli:** Ağın sahibi cihazını bir sonraki gelişinde tanıyamaz.
- **Ne zaman:** Kafe, otel, havaalanı ve okul Wi-Fi'ında.

### Sertleştirilmiş
- **Ne yapar:** Makine adını ve makine kimliğini değiştirir, swap'ı kapatır, yeni takılan USB aygıtlarını engeller.
- **Neden gerekli:** Cihazın geride daha az iz bırakır, parolalar swap üzerinden diske yazılmaz.
- **Ne zaman:** Cihazın izlenebileceği ya da başkalarının dokunabileceği yerlerde. Az RAM'li bilgisayarda
  swap kapalıyken bellek dolabilir.

### Hayalet
- **Ne yapar:** Bütün trafiği Tor'dan geçirir. Tor koparsa ağ kesici bağlantıyı keser. Saat dilimini UTC
  yapar, kamerayı kapatır.
- **Neden gerekli:** Siteler gerçek IP adresini, internet sağlayıcın da hangi siteye girdiğini göremez.
- **Ne zaman:** IP adresinin gizli kalması gerektiğinde. İnternet yavaşlar; görüntülü görüşme ve oyunlar çalışmaz.

### Paranoya
- **Ne yapar:** Hayalet moduna kapanışta RAM silmeyi ekler.
- **Neden gerekli:** RAM'de kalan parola ve anahtarların okunmasını zorlaştırır.
- **Ne zaman:** Bilgisayarın kapandıktan sonra başkasının eline geçebileceği durumlarda.

**Unutma:** Tor IP adresini gizler, kim olduğunu değil. Kendi hesabınla giriş yaptığın site seni yine tanır.

## Araçlar

<p align="center"><img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/docs/network.tr.png" alt="Ağ sayfası" width="850"></p>

- **Yeni Tor devresi:** Tor'u kapatmadan yeni bir çıkış IP'si alır.
- **Tor köprüleri:** Tor'un engellendiği ağlarda bağlanmanı sağlar (obfs4 ve düz köprüler).
- **Uygulama başına Tor:** Yalnızca seçtiğin uygulamalar Tor kullanır. Tor koparsa bağlantıları kesilir.
- **Etkin profili açılışta uygula:** Seçili mod her açılışta yeniden kurulur (USB kilidi hariç).
- **Sızıntı bekçisi:** Tor modunda dakikada bir kontrol eder, sızıntı olursa bildirim gönderir.
- **Panik:** Ağı keser, tarayıcıları ve mesajlaşma uygulamalarını kapatır. Tekrar basınca biter.

Terminalden sızıntı testi:

```bash
hawkopsec-leaktest --lang tr      # tüm kontroller için --all ekle
```

## Kaldırma

```bash
hawkopsec-setup --remove && pipx uninstall hawkopsec
```

## Lisans

MIT, bkz. [LICENSE](LICENSE).
