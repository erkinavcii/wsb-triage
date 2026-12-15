# Gelecek fikirler

Henüz yapılmamış, üzerinde konuşulmuş geliştirmeler. Son güncelleme: 15 Aralık 2026. Sıradaki iş "Doğrulanmamış olanlar" bölümü: gerçek örneklerle ölçüm ve canlı denemeler.

## Yapılanlar (Kasım – Aralık 2026)

Bu belgedeki eski fikirlerden yapılanlar, ayrıntıları commit mesajlarında:

| Fikir | Commit |
|---|---|
| Bellek dökümünde YARA, 1–10 puan, MITRE ATT&CK etiketleri | `8c8a456` |
| Zararlı ailesi / C2 ayarı çıkarma (CAPE ayrıştırıcıları), HTTPS çözme (mitmproxy) | `f4eb3e8`, `3cfe9f0` |
| Bağlantı (URL) analizi: Edge sandbox içinde açar, indirilenler çalıştırılmadan incelenir | `b18a0bf` |
| Örneğin bıraktığı dosyaların ve çalıştırdığı PowerShell'in (4104) incelenmesi | `93ad499` |
| Panel yeniden tasarımı: adım adım yeni analiz, sekmeli sonuçlar, sayfalama | `92a6c90` |
| FLOSS / capa, birleşik kurallar, süreç ağacı | `9959f4d` |
| Küçük düzeltmeler: zararsız adresler (Adobe içerik kimliği, usertrust, Passport.NET, Sentry telemetrisi), Edge kısayolu not oldu, yalnızca statik işte sandbox etiketleri gizlendi, capa / FLOSS Windows Job Object ile SafeBox'la birlikte kapanıyor, sandbox durum satırları Türkçe karakterli | `0c0987e` |
| Kod ↔ trafik karşılaştırması: kodda geçen ama bağlanılmayan ("uyuyan") adresler ve bağlanılan ama hiçbir dosyada geçmeyen adresler, Ağ sekmesinde ve raporda (bulgu değil, bilgi). DNS cevabı olan IP'ler ve düz metindeki sürüm numarası benzeri IP'ler sayılmıyor | `0c0987e` |
| Bağlantı analizinde "indirilen dosyayı da çalıştır" seçeneği (varsayılan kapalı): indirme bitince ilk çalıştırılabilir dosya açılır, örneğin ağacına girer, otomatik tıklama yalnızca onun pencerelerinde. Canlı denemede 7-Zip kurulumu indirildi, çalıştırıldı ve "Install"a basıldı | `fb3ccf1` |
| İzleyicide Türkçe "I" hatası: Windows PowerShell'in `-match`'i sistem diline göre çalıştığından Türkçe Windows'ta `'Install' -match '(?i)install'` yanlıştı. Otomatik tıklayıcı "Install" / "I Agree" düğmelerine hiç basamıyordu; `Invoke-Expression`, `IEX`, `Invoke-WebRequest` içeren komutlar şüpheli işaretlenmiyordu. Metin eşleşmeleri artık dilden bağımsız | `fb3ccf1` |
| İzleyicide PID yeniden kullanımı: kısa yaşayan bir süreç (canlı denemede örneğin `ping.exe`'si) PID'i başka sürece verilince kayıttan siliniyordu; eski kayıt artık korunuyor | `0c0987e` |
| Bellek dökümü YARA'sında yanlış alarm: resmi 7-Zip kurulumu kırmızı 10/10 çıkıyordu (LSASS, AMSI, pano, UAC kuralları). Döküm artık Windows'un kendi DLL'lerinin (System32, SysWOW64, WinSxS, .NET) kodunu almıyor (programın kendi görüntüsü her zaman alınır); ayrıca örnek başlamadan temiz `explorer.exe`'nin belleği taranıyor, orada da aynı metinlerle eşleşen kurallar kırmızı değil not. Canlı denemede 7-Zip dökümü 44 MB'tan 0,8 MB'a indi, eşleşme kalmadı, sonuç 4/10 | `bc1292e` |
| HTTPS çözmede mitmproxy'nin kendi `_MEI` klasöründeki WinDivert DLL'leri "örneğin bıraktığı dosya" diye dışarı alınıp capa / FLOSS'tan geçiriliyordu | `bc1292e` |
| İzleyicinin geri kalanı da Türkçe dil ayarından etkileniyordu: `-like`, `-match`, `-replace`, `Sort-Object` ve `ToLower()` sistem diline göre çalışıyor (`'PING.EXE'.ToLower()` → `pıng.exe`, `'.MSI'.ToLower()` → `.msı`, `'C:\WINDOWS' -like '*\windows*'` yanlış). İzleyici artık en başta ve FakeNet iş parçacıklarında dilden bağımsız (invariant) kültüre geçiyor. Canlı denemede uçtan uca çalıştı. Not: `@{}` sözlüklerinin metin anahtarları hâlâ dile bağlı, ama anahtarlar `ToLower()` ile yazıldığından sorun olmuyor | `bc1292e` |
| "Kurulumu kim ilerletecek?" seçimi (sihirbazda ve "Sandbox'ta tekrar çalıştır"da): SafeBox (otomatik tıklama) ya da kullanıcı (pencere öne gelir, tıklama kapalı, "Kurulumu bitirdim" izlemeyi 2 dk sonra bitirir). İzleyici süre sonunda örneğin açık kalan pencerelerini ve düğmelerini kaydediyor; hâlâ seçim bekleyen (Next / Install / Kabul) ya da yalnızca İptal düğmesi olan kurulum penceresi sonucu "Kurulum bitmedi" diye eksik işaretliyor (özette uyarı + "Kurulumu ben ilerleteceğim — tekrar çalıştır" düğmesi). Önceki kontrol yalnızca hiç başlamamış kurulumları görüyordu | `bc1292e` |

## Doğrulanmamış olanlar (önce bunlar)

Kod ve testler var, ama gerçek koşulda denenmedi:

1. **Yeni panelde sürükle-bırak yükleme denenmedi.** Canlı sandbox çalıştırması (demo paketi, canlı ekran, davranış, süreç ağacı) 8 Aralık'ta, panelden bağlantı analizi başlatma 9 Aralık'ta denendi.
2. **Birleşik kurallar gerçek bir zararlıda hiç tetiklenmedi.** Yedi kural (bilgi çalma zinciri, indirip çalıştırma, bıraktığını otomatik başlatma, .NET aracına enjeksiyon, sandbox'ı fark etme, gizli adrese bağlanma, fidye deseni) yalnızca testteki örnek verilerle doğrulandı. Yanlış alarm denemesi tek bir gerçek analizle (Photoshop.2026) yapıldı; hiçbiri tetiklenmedi. Aşağıdaki "Kıyaslama yöntemi" bunun için.
3. **CAPE ayar çıkarma gerçek zararlıda denenmedi.** Sentetik bir dosyada ve meşru programlarda (eşleşme yok) denendi.
4. **FLOSS'un gizli metinden C2 bulması** yalnızca testlerle doğrulandı; gerçek bir dosyada FLOSS yalnızca notepad'in tek yığın metnini buldu.

15 Aralık'ta canlı doğrulananlar: izleyicideki PID düzeltmesi (demo çalıştırmasında `cmd.exe` altında `PING.EXE` görünüyor), disk görüntüsünün sandbox kapanınca silinmesi ve masaüstünden açılan Edge'in yem dosya okumasının not olması.

## Triage (tria.ge) ile karşılaştırmadan kalanlar

[Triage](https://tria.ge/) (Recorded Future Sandbox) eksiklerimizi görmek için ölçüt olarak kullanıldı. İlk dört büyük fark (aile / ayar çıkarma, HTTPS çözme, bellek dökümü taraması, puan + ATT&CK) yapıldı. Kalanlar, önem sırasıyla:

1. **Triage'ı istihbarat kaynağı olarak eklemek.** MalwareBazaar / Hybrid Analysis gibi hash ile API sorgusu (ücretsiz kayıt + API anahtarı, `https://tria.ge/api/v0/`, resmi Python istemcisi `hatching/triage`). Başkası taratmışsa puan, aile ve C2 ayarı yükleme yapmadan rapora gelir. Kolay (mevcut `intel_client.py`'nin bir benzeri), getirisi orta: VirusTotal / MalwareBazaar / Hybrid Analysis zaten var.
2. **JA3 / JA4 (TLS istemci parmak izi).** tshark ile ağ kaydından kolayca çıkar, ama tek başına anlamı yok: bilinen zararlı parmak izleri listesiyle karşılaştırılması gerekir. Ayrıca **HTTPS çözme açıkken dışarı çıkan el sıkışması mitmproxy'nin kendisine ait olur**, örneğin değil; yani yalnızca HTTPS çözme kapalıyken anlamlı. En düşük öncelik.
3. **Linux, macOS, Android konukları:** kapsam Windows olduğu için eksik sayılmıyor.

### ⚠️ Triage'ı kullanırken dikkat

- Ücretsiz sürümde **yüklenen her dosya herkese açık ve silinemiyor**; gizli analiz için ücretli kurumsal sürüm gerekiyor. Kişisel/iş dosyası ya da başkasının telifli yazılımı yüklenmez.
- Güvenli kullanım **hash ile aramak**: `https://tria.ge/s?q=<sha256>`. Panelde her dosyanın altındaki "Triage ↗" bağlantısı bunu yapıyor. (Otomatik istekler zaman aşımı / 502 aldı; tarayıcıdan bakılmalı.)

### Bizde olup Triage'ın ücretsiz sürümünde olmayanlar (bilinçli tercihler)

Yerel ve gizli çalışma; crack'e özel turuncu sınıf ("crack'te beklenen davranış" ayrımı); yem dosyalar (honeyfile); ev ağı engeli; statik + VirusTotal + diğer istihbarat + davranış aynı raporda.

### Kıyaslama yöntemi

Herkese açık ve Triage'da analizi zaten bulunan **bilinen zararlı örnekleri** (ör. MalwareBazaar'dan, aile etiketli) bizim sandbox'ta çalıştırıp iki raporu yan yana koymak: "onlar buldu, biz bulamadık" listesi hiçbir şey yüklemeden çıkar. Gerçek zararlı indirildiği için yalnızca internet kapalıyken / ev ağı engeli açıkken, şifreli arşivden doğrudan sandbox'a verilerek yapılmalı. Birleşik kuralların ve CAPE ayar çıkarmanın gerçekte çalışıp çalışmadığı da böyle görülür.

## FLOSS / capa'nın sınırları

Ölçümler (iki araç aynı anda): notepad.exe 0,35 MB capa 34 sn / FLOSS 52 sn; Magnify.exe 1,3 MB capa 6 dk / FLOSS 10 dakikada bitmedi; 3,6 MB ve 7,6 MB'lık programlar 5 ve 19 dakikada bitmedi. Bu yüzden capa 2 MB, FLOSS 1 MB ile sınırlı; büyük kurulum dosyaları "incelenmedi" diye listeleniyor.

- **Hızlandırma:** İkisi de aynı dosya için ayrı ayrı vivisect çalışma alanı kuruyor. capa'nın `--backend` seçenekleri (Binary Ninja / IDA / Ghidra) daha hızlı ama ek kurulum ister. .NET dosyalarında capa ayrı ve hızlı bir arka uç kullanıyor; .NET için sınır yükseltilebilir (FLOSS .NET'i desteklemiyor zaten). Ölçülmedi.

## Statik analiz: kalan fikir

- **Crack yaması farkı:** Yamalanmış dosyayı (ör. bir Adobe DLL'i) orijinaliyle karşılaştırıp hangi baytların ve fonksiyonların değiştiğini göstermek. Crack'in yalnızca lisans kontrolünü mü kapattığını, yoksa koda başka bir şey mi eklediğini en net bu gösterir. Orijinal dosya: aynı sürümün resmi kurulumundan ya da hash ile VirusTotal/CIRCL'den.

## Küçük iyileştirmeler

- ~~**Yanlış alarm (Photoshop analizlerinden):**~~ Yapıldı (2026-12-15): kullanıcının sandbox içinde elle açtığı bir programın yem dosya okuması artık kırmızı değil not. Okuyan işlem örnek dosyanın işlem ağacının dışında, explorer.exe'den (masaüstü / görev çubuğu / Başlat) açılmış, Program Files ya da Windows altında, yeni yazılmış bir dosya değil, betik çalıştırıcı değil ve komut satırında tarayıcıyı uzaktan yöneten ya da gizleyen bir seçenek (`--remote-debugging-port`, `--load-extension`, `--headless` gibi) yoksa sayılır (`verdict._user_opened_honey_reads`). Yem dosyanın değiştirilmesi ve diğer her okuyucu kırmızı kalır.
- ~~**Disk kullanımı:**~~ Yapıldı (2026-12-15): "Açılan disk görüntüsünü sonra sil" seçeneği (`delete_image_root`, varsayılan kapalı). Sandbox kapanınca `image_root` silinir, ISO'daki çalıştırılabilir dosya listesi analiz kaydında kalır ("tekrar çalıştır" listesi dolu kalır, tekrar çalıştırınca görüntü yeniden açılır). Sandbox açık bırakıldıysa ya da kapatılamadıysa silinmez; yalnızca analizin kendi `image_root/<ad>` klasörü silinir, bağlantı (link/junction) üzerinden silinmez.
- **Özel çizilmiş butonlar:** Adobe kurulumu gibi web tabanlı pencerelerde otomatik tıklayıcı butonları göremiyor (Windows'a buton olarak bildirilmiyorlar). Ekran görüntüsünde butonu görsel olarak bulup tıklamak (OCR / görüntü eşleme) ile çözülebilir. Takılan kurulum artık "Kurulum bitmedi" diye işaretleniyor ve "Kurulumu ben ilerleteceğim" ile elle bitirilebiliyor; otomatik tıklama yine de bu düğmeleri göremiyor.
