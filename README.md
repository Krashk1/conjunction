# Conjunction

Kürelerin Birleşimi'nden adını alan; Witcher masaüstü rol yapma oyunu için tarayıcıda çalışan, Türkçe bir çevrim içi masa.

- **DM:** Siteyi açar, adını yazar ve "Yeni masa kur"a basar. Masa kodunu ya da bağlantıyı oyunculara gönderir.
- **Oyuncular:** Bağlantıyı açar, adlarını yazar ve "Masaya katıl"a basar. Ardından karakterlerini oluşturur.

Hesap ya da sunucu gerekmez. Masanın kaydı DM'in tarayıcısında tutulur. Mesajlar halka açık MQTT sunucuları (HiveMQ ve EMQX) üzerinden, masa kodundan türetilen bir anahtarla şifrelenerek taşınır.

Dosyalar: `index.html` (uygulama), `net.js` (bağlantı katmanı), `mqtt.min.js` (MQTT.js 5, MIT lisanslı).
