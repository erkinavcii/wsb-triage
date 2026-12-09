# Gelecek fikirler

Henüz yapılmamış, üzerinde konuşulmuş geliştirmeler. Son güncelleme: 28 Kasım 2026, commit `9959f4d`. Proje bu noktada bir süre rafa kalkıyor; geri dönüldüğünde önce "Doğrulanmamış olanlar" bölümüne bakılmalı.

## Yapılanlar (Kasım 2026)

Bu belgedeki eski fikirlerden yapılanlar, ayrıntıları commit mesajlarında:

| Fikir | Commit |
|---|---|
| Bellek dökümünde YARA, 1–10 puan, MITRE ATT&CK etiketleri | `8c8a456` |
| Zararlı ailesi / C2 ayarı çıkarma (CAPE ayrıştırıcıları), HTTPS çözme (mitmproxy) | `f4eb3e8`, `3cfe9f0` |
| Bağlantı (URL) analizi: Edge sandbox içinde açar, indirilenler çalıştırılmadan incelenir | `b18a0bf` |
| Örneğin bıraktığı dosyaların ve çalıştırdığı PowerShell'in (4104) incelenmesi | `93ad499` |
| Panel yeniden tasarımı: adım adım yeni analiz, sekmeli sonuçlar, sayfalama | `92a6c90` |
| FLOSS / capa, birleşik kurallar, süreç ağacı | `9959f4d` |
| Küçük düzeltmeler: zararsız adresler (Adobe içerik kimliği, usertrust, Passport.NET, Sentry telemetrisi), Edge kısayolu not oldu, yalnızca statik işte sandbox etiketleri gizlendi, capa / FLOSS Windows Job Object ile SafeBox'la birlikte kapanıyor, sandbox durum satırları Türkçe karakterli | (bu commit) |
| Kod ↔ trafik karşılaştırması: kodda geçen ama bağlanılmayan ("uyuyan") adresler ve bağlanılan ama hiçbir dosyada geçmeyen adresler, Ağ sekmesinde ve raporda (bulgu değil, bilgi). DNS cevabı olan IP'ler ve düz metindeki sürüm numarası benzeri IP'ler sayılmıyor | (bu commit) |
| Bağlantı analizinde "indirilen dosyayı da çalıştır" seçeneği (varsayılan kapalı): indirme bitince ilk çalıştırılabilir dosya açılır, örneğin ağacına girer, otomatik tıklama yalnızca onun pencerelerinde. Canlı denemede 7-Zip kurulumu indirildi, çalıştırıldı ve "Install"a basıldı | (bu commit) |
| İzleyicide Türkçe "I" hatası: Windows PowerShell'in `-match`'i sistem diline göre çalıştığından Türkçe Windows'ta `'Install' -match '(?i)install'` yanlıştı. Otomatik tıklayıcı "Install" / "I Agree" düğmelerine hiç basamıyordu; `Invoke-Expression`, `IEX`, `Invoke-WebRequest` içeren komutlar şüpheli işaretlenmiyordu. Metin eşleşmeleri artık dilden bağımsız | (bu commit) |
| İzleyicide PID yeniden kullanımı: kısa yaşayan bir süreç (canlı denemede örneğin `ping.exe`'si) PID'i başka sürece verilince kayıttan siliniyordu; eski kayıt artık korunuyor | (bu commit) |

## Açık hata: bellek dökümü YARA'sında yanlış alarm (öncelikli)

Bağlantı analizinde "indirileni çalıştır" ile resmi 7-Zip kurulumu (`7z2501-x64.exe`) çalıştırıldı, otomatik tıklayıcı "Install"a bastı ve kurulum bitti. Sonuç **kırmızı 10/10** çıktı: kurulum sürecinin bellek dökümünde `SafeBox_LSASS_Credential_Dump` (kritik) ile AMSI/ETW, pano, UAC ve yama kuralları eşleşti. Aynı dökümde birbiriyle ilgisiz 5 kuralın eşleşmesi, metinlerin 7-Zip'ten değil, sürecin yüklediği Windows kabuk / COM bileşenlerinin bellekteki izlerinden geldiğini gösteriyor (boştaki `powershell.exe` de 6 kural eşleştirmişti). Bu, dosya analizinde de kurulum programlarında olabilir; 4. madde yalnızca görünür kıldı.

- **Önerilen çözüm:** Temel görüntü alınırken sandbox'taki temiz `explorer.exe`'nin de bellek dökümü alınır ve aynı kurallarla taranır. Temiz Explorer'da da eşleşen kurallar o çalıştırma için "ortam gürültüsü" sayılır; örnek süreçlerinde yalnızca bu kurallar eşleşiyorsa kırmızı değil not olur ("aynı metinler temiz Windows Gezgini'nin belleğinde de var").
- **Ek olarak:** Döküm şu an özel bellekle birlikte yüklenen tüm DLL'lerin çalıştırılabilir bölümlerini de alıyor; yalnızca programın kendi görüntüsü ve özel bellek alınabilir.
- Kanıt: `cases\20261209-121245_www.7-zip.org` (zaman çizelgesi ve `state.json` içindeki `MemoryYara`).

## Doğrulanmamış olanlar (önce bunlar)

Kod ve testler var, ama gerçek koşulda denenmedi:

1. **Yeni panelde bağlantı analizini başlatma ve sürükle-bırak yükleme denenmedi.** Canlı sandbox çalıştırması (demo paketi, canlı ekran, davranış, süreç ağacı) 8 Aralık'ta denendi.
2. **Birleşik kurallar gerçek bir zararlıda hiç tetiklenmedi.** Yedi kural (bilgi çalma zinciri, indirip çalıştırma, bıraktığını otomatik başlatma, .NET aracına enjeksiyon, sandbox'ı fark etme, gizli adrese bağlanma, fidye deseni) yalnızca testteki örnek verilerle doğrulandı. Yanlış alarm denemesi tek bir gerçek analizle (Photoshop.2026) yapıldı; hiçbiri tetiklenmedi. Aşağıdaki "Kıyaslama yöntemi" bunun için.
3. **CAPE ayar çıkarma gerçek zararlıda denenmedi.** Sentetik bir dosyada ve meşru programlarda (eşleşme yok) denendi.
4. **FLOSS'un gizli metinden C2 bulması** yalnızca testlerle doğrulandı; gerçek bir dosyada FLOSS yalnızca notepad'in tek yığın metnini buldu.
5. **İzleyicideki PID düzeltmesi canlı sandbox'ta denenmedi** (PowerShell sözdizimi / ASCII testleri geçiyor). Bir sonraki demo çalıştırmasında süreç ağacında `cmd.exe` altında `PING.EXE` görünmeli.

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

- **Yanlış alarm (Photoshop analizlerinden):** Yem dosyayı örnekle ilgisi olmayan, kullanıcının açtığı bir programın okuması (sandbox içinde Edge'i açınca Chrome'un "Local State" dosyasını ve masaüstündeki `wallet_keys.txt`'yi okuması) kırmızı değil not olsun. (Bağlantı analizinde Edge için yapıldı; dosya analizinde kullanıcının elle açtığı programlar için değil.)
- **Disk kullanımı:** Sandbox kapandıktan sonra açılmış disk görüntüsünü (`image_root`, Photoshop'ta ~5,7 GB) silme seçeneği. ISO'daki dosya listesi analiz kaydında saklanır ki "tekrar çalıştır" listesi boş kalmasın; "süre bitince açık bırak" seçiliyse silinmez. Şimdilik kullanıcı elle siliyor.
- **Özel çizilmiş butonlar:** Adobe kurulumu gibi web tabanlı pencerelerde otomatik tıklayıcı butonları göremiyor (Windows'a buton olarak bildirilmiyorlar). Ekran görüntüsünde butonu görsel olarak bulup tıklamak (OCR / görüntü eşleme) ile çözülebilir.
- **Profil README'si:** FLOSS / capa ve birleşik kurallar `erkinavcii` profil README'sindeki SafeBox bölümüne henüz eklenmedi.
