# FirmAE · IoT firmware emülasyonu

FirmAE, yönlendirici ve IP kamera yazılımlarını fiziksel cihaza gerek kalmadan QEMU üzerinde çalıştırır. Bu çatalda bir firmware dosyası yükleyebilir, hangi aşamada açıldığını görebilir ve seri konsol kayıtlarından eksik çevre birimlerini inceleyebilirsin. Web arayüzü Türkçe ve İngilizce kullanılabilir.

**Çatalın bakımını yapan:** Ahmet Salih Karğın

**Temel proje:** [KAIST SysSec Lab tarafından geliştirilen FirmAE](https://github.com/pr0v3rbs/FirmAE) · [MIT lisansı](LICENSE.txt)

## Web arayüzünü aç

Python 3.10 veya üzeriyle bu dalı indir. Aşağıdaki komutlar seni bu çatalın güncel dalına getirir.

```sh
git clone --branch refactor/hardening https://github.com/ahmetsalih-kargin/firmware---Emilayson-.git FirmAE
cd FirmAE
```

| Ortam | Proje dizininde çalıştır |
| --- | --- |
| Linux veya WSL2 | `python3 -m gui` |
| Windows PowerShell | `.\gui.bat` |

Panel başlarken terminale `http://127.0.0.1:5000/?token=…` biçiminde bir bağlantı yazar ve tarayıcıyı açar. Panele yalnızca bu bağlantıyla girilir. Tarayıcı açılmazsa bağlantının tamamını terminalden kopyala. Bağlantı panel kapanana kadar geçerlidir, başkalarıyla paylaşma. Panel Linux’ta root ile başlatıldığında (`sudo ./gui.sh`) tarayıcıyı kendisi açmaz. Panel Python standart kütüphanesiyle çalışır. Önceki koşuların kayıtlarını incelemek için paneli açman yeterlidir. Yeni bir emülasyon başlatmak için aşağıdaki Linux veya WSL2 ortamını hazırla.

## İlk emülasyon

Bu çatal WSL2 üzerinde Ubuntu 24.04 ve Python 3.12 ile sınandı. Tam emülasyon Linux, QEMU, PostgreSQL ve disk imajı ile ağ aygıtlarını hazırlamak için yönetici yetkisi gerektirir.

1. Linux veya WSL2 içinde proje dizininde `./download.sh` çalıştır. Betik 27 çalışma zamanı dosyasını indirir ve SHA-256 özetlerini [sabitlenen değerlerle](binaries.sha256) karşılaştırır.
2. `./install.sh` ile bağımlılıkları ve `firmae-extract`, `firmae-qemu`, `firmae-browser` hizmet hesaplarını kur. Ubuntu 24.04 sistem Python’una paket kurulumunu kısıtlar. Bu amaç için ayırdığın ortamda sistem Python’una kurulumu kabul ediyorsan `PIP_BREAK_SYSTEM_PACKAGES=1 ./install.sh` kullan. Ardından `./init.sh` ile PostgreSQL’i başlat. Analiz modunu kullanacaksan projeyi `firmae-browser` hesabının erişebildiği bir dizine yerleştir ([ayrıntı](#güncelleme-sonrası-davranış)).
3. Firmware dosyanı panelden yükle veya `firmwares/` altına kopyala. Panelde **Check** ile açılışı denetle. Komut satırından aynı denetim için aşağıdaki örnekte marka ve dosya yolunu kendi imajına göre değiştir.

```sh
sudo ./run.sh -c dlink firmwares/dlink/router.bin
```

Docker kullanıyorsan hazırlanmış Linux ortamında `./docker-init.sh` ile `fcore:24.04` imajını oluştur. Panelde Docker çalıştırıcısını seç. Windows’ta ilgili WSL2 dağıtımı için Docker Desktop bütünleştirmesi açık olmalıdır. PostgreSQL WSL2 içinde çalışıyorsa veritabanı adresini de [ayarla](#docker-desktop-ve-wsl2deki-postgresql). Panel, Docker yardımcısının `org.firmae.managed=true` etiketiyle oluşturduğu konteynerleri yönetir.

### Docker Desktop ve WSL2’deki PostgreSQL

Konteyner veritabanına varsayılan olarak `172.17.0.1` adresinden bağlanır. Docker Desktop kullanırken WSL2 içindeki PostgreSQL’e bu adresten ulaşılamaz. Adresi `FIRMAE_DOCKER_DB_HOST` ile ver. Aşağıdaki örnekte PostgreSQL 5433 portunu dinler.

```sh
sudo env FIRMAE_DOCKER_DB_HOST=host.docker.internal FIRMAE_DB_PORT=5433 \
  ./docker-helper.py -ec dlink firmwares/dlink/router.bin
```

- **Port** için kendi PostgreSQL sunucunun portunu yaz. Varsayılan `5432` ise `FIRMAE_DB_PORT` gerekmez. Yanlış port, Windows’taki başka bir PostgreSQL sunucusuna bağlanabilir.
- **Adres** tek bir IPv4 veya IPv6 adresi ya da tek bir ana makine adı olmalıdır. Diğer değerler konteyner başlamadan reddedilir. Ayar yalnızca konteyneri etkiler, doğrudan WSL2 koşuları değişmez.
- **Panelde** Docker çalıştırıcısı seçiliyken `FIRMAE_DOCKER_DB_HOST` alanı görünür.
- **Parola** bu kurulumda konteynerlere karşı tek engeldir. Varsayılan `firmadyne` parolasını değiştir ve yeni parolayı `FIRMAE_DB_PASSWORD` ile ver ([ayrıntı](SECURITY.md)).

## Kaynak sınırlarını ayarla

Linux üzerinde aynı anda en fazla iki iş çalıştırmak ve her QEMU sürecine 2 GiB bellek, 1,5 çekirdek ve 256 görev ayırmak için şu örneği kullanabilirsin. Bu değerler üst sınırdır. Varsayılan olarak bu sınırlar kapalıdır.

```sh
sudo env FIRMAE_MAX_PARALLEL=2 FIRMAE_SLOT_TIMEOUT=300 \
  FIRMAE_QEMU_MEM_MAX=2G FIRMAE_QEMU_CPU_QUOTA=150 FIRMAE_QEMU_TASKS_MAX=256 \
  ./run.sh -c dlink firmwares/dlink/router.bin
```

- **Eşzamanlı işler** için aynı `scratch/` dizinini paylaşan tüm çağrılarda aynı `FIRMAE_MAX_PARALLEL` değerini kullan (1–1024). Boş veya `0` sınırı kaldırır. `FIRMAE_SLOT_TIMEOUT` saniye cinsindendir. Boş veya `0` süresiz bekler. Örnekte 300 saniyede yer açılmazsa iş `75` (BUSY) koduyla döner.
- **QEMU** için systemd ve cgroup v2 gerekir. CPU değeri tek çekirdeğin yüzdesidir. Bellek sınırı verildiğinde takas kapatılır. Sınır açıkken QEMU SIGKILL ile sonlanırsa koşu, sınırın düşük olabileceğini bildirir. Sınır denetimi başarısız olursa QEMU başlatılmaz. Ayarları tek başına sınamak için yukarıdaki komutun son satırını `python3 -I firmae/limits.py check` ile değiştir.
- **Docker** yardımcısında konteyner başına `FIRMAE_DOCKER_MEMORY=2g`, `FIRMAE_DOCKER_CPUS=1.5` ve `FIRMAE_DOCKER_PIDS=256` kullan. Bellek sınırı en az 6 MiB olmalıdır. Yardımcı `FIRMAE_QEMU_*` sınırlarını reddeder. `FIRMAE_MAX_PARALLEL` her yardımcı sürecinin kendi işçi sayısını sınırlar. Ayrı yardımcılar ortak bir sıra kullanmaz.
- **Kilit temizliği** için `sudo python3 -m firmae prune-locks 7` en az yedi günlük boşta kalan firmware kilitlerini temizler. Gün sayısı verilmezse yedi gün kullanılır. Her iş başında otomatik temizlik için `FIRMAE_LOCK_PRUNE_DAYS` değerini 0–3650 arasında ayarla. `0` tüm boşta kalan kilitleri kapsar. Otomatik temizlik varsayılan olarak kapalıdır. Docker yardımcısı aynı ayarla `scratch/` altında kalan eski konteyner günlüklerini de siler. Günlükler için boş değer ve `0` hiçbir şey silmez.
- **Analiz adımları** için süre sınırı `FIRMAE_TIMEOUT_ANALYSIS_STEP` ile saniye cinsinden verilir. Varsayılan 14400 saniyedir (4 saat), `0` sınırı kaldırır. Süresi dolan adım durdurulur, `steps` dosyasına `124` koduyla yazılır ve sonraki adıma geçilir.

## Bir koşunun sonucunu oku

Panelde aşama çıktısını canlı izleyebilirsin. Her imajın sayısal bir kimliği (IID) vardır. Aynı kimlik kullanılarak sonuçlara diskten de ulaşılabilir.

| Bakılacak yer | Ne gösterir? |
| --- | --- |
| `scratch/<IID>/` | Koşunun seri konsol kayıtları, ağ sonuçları ve aşama çıktıları |
| `scratch/<IID>/hw_profile.json` | Firmware’in başvurduğu veya erişirken hata aldığı çevre birimleri |
| `scratch/<IID>/hostfwd` | QEMU kullanıcı ağı kullanıldığında misafir servislerine ayrılan yerel portlar |
| `scratch/<IID>/ended_early` | Web denetimi başarılı olmadan emülasyon kapandıysa `run.sh` çıkış durumu ve biliniyorsa nedeni |
| `scratch/<IID>/analysis_log/` | `steps` her analiz adımının çıkış kodunu içerir. `result` tüm adımlar başarılıysa `true`, yalnızca bazıları başarılıysa `partial`, hiçbiri başarılı değilse `false` olur. Emülasyon veya araçlar çalışamadığında `steps` dosyasında `emulation <kod>` satırı bulunur. Konuk analiz sırasında ağdan düştüyse `guest 50` satırı bulunur. Durdurulan analizde `result` oluşmaz |
| `scratch/<IID>.replaced-<tarih>-<saat>/` | Aynı kimliği daha önce kullanan başka bir firmware’in çıktıları ([ayrıntı](#kenara-alınan-çıktılar)) |
| `scratch/docker<n>_….log` | İmaj kimliği bilinmeyen Docker koşularının ve `-er` koşularının günlüğü. Yardımcı dosya yolunu başlarken yazar |
| [Çıkış kodları](firmae/errors.py) | Betiklerin çıkarım, imaj oluşturma veya ağ aşamasındaki başarısızlığı ayırt etmek için döndürdüğü kodlar |

## Kurulu bir kopyayı güncelliyorsan

Yeni konuk NVRAM kütüphanelerini kullanmak için çapraz derleyicilerin kurulu olduğu ortamda `make -C sources/libnvram guest` çalıştır ve ilgili konuk disk imajlarını yeniden oluştur. Komut kütüphaneleri `binaries/local/` altına yazar ve bunlar indirilen sürümlerden önce kullanılır. Bu dizinde daha önce derlenmiş kütüphaneler varsa güncelleme onları değiştirmez, komutu yeniden çalıştır. Eski Docker kurulumunda `./docker-init.sh` ile imajı yeniden derle. Eski Linux kurulumunda sistem Python’u için `python3-seccomp`, debug konsolu için `socat` paketini kur ve aşağıdaki hizmet hesaplarını kontrol et.

```sh
for account in firmae-extract firmae-qemu firmae-browser; do
    getent passwd "$account" >/dev/null || sudo useradd --system --user-group \
        --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
done
sudo apt install python3-seccomp socat
selenium_pin=$(grep -oE '^selenium==[0-9.]+' ./requirements.txt) &&
sudo env PIP_BREAK_SYSTEM_PACKAGES=1 python3 -m pip install --ignore-installed -c ./requirements.txt "$selenium_pin"
```

Son iki satırı analiz modunu kullanacaksan proje dizininde birlikte çalıştır. Komut, sabitlenen Selenium sürümünü `firmae-browser` hesabının da okuyabilmesi için sistem geneline kurar. Bağımlılıklar da `/usr/local` altına kurulur ve dağıtımın kopyalarından önce kullanılır. Dağıtımın kopyaları silinmez. `PIP_BREAK_SYSTEM_PACKAGES=1`, sistem Python’una kurulumu kabul ettiğin anlamına gelir ve dağıtımın Python paketlerini etkileyebilir. Dağıtımın sistem Python’una kurulumu kısıtlamıyorsa `env PIP_BREAK_SYSTEM_PACKAGES=1` bölümünü çıkar.

Varsayılan çıkarım çalışanı Linux Landlock ABI 3 veya üzerini ve kota uygulanmış bir `tmpfs` bağlayabilen bir ortamı gerektirir. Bu, Linux 6.2 veya üzeri bir çekirdek ve `/sys/kernel/security/lsm` listesinde `landlock` girdisi demektir. Ubuntu 22.04 GA (5.15), Debian 12 (6.1) ve eski WSL2 (5.15) çekirdeklerinde root olarak çıkarım `Cannot isolate extraction worker…` hatasıyla reddedilir. Girdi kopyası, geçici dosyalar ve çıkarılan arşiv aynı kotayı paylaşır. Varsayılan sınır 1024 MiB’dir. Büyük bir imaj için `FIRMAE_EXTRACT_TMP_MIB` değişkenini 1 ile 4096 arasında ayarlayabilirsin. Çıkarım süreçlerinin her biri en fazla 2048 MiB bellek kullanabilir. Belleği az olan makinelerde sınır, belleğin yarısına (en az 512 MiB) düşer. Çıkarım bu sınıra takılıp dosya sistemi bulamazsa hata iletisi `FIRMAE_EXTRACT_MEM_MIB` ayarını gösterir. Bu ayar 256 ile 65536 arasında değer alır. Docker yardımcısı iki ayarı da konteynere iletir. Kalıcı `images/` ve `scratch/` dizinleri ayrı disk alanı kullanır.

### Güncelleme sonrası davranış

- QEMU disk ve ağ hazırlığından sonra konuk kodunu `firmae-qemu` hesabıyla çalıştırır. Bu hesabın UID ve GID değerleri sıfırdan farklı olmalıdır. Hesap eksik veya geçersizse koşu, çıkarım başlamadan `3` koduyla durur. Ana işlem ve aygıt hazırlığı yönetici yetkisi gerektirir.
- Debug yalnızca her imajın özel seri konsoluna bağlanır. Ağ kabukları kaldırıldı. Güncellemeden önce çalışan eski emülasyonları kapat. İşlem hattı eski sürümden kalan `run.sh` betiğini kullanmaz. Bu betiği bulduğunda veya `emulation.conf` eksik olduğunda imajı yeniden oluşturur. **Check** modu, kayıtlı başarılı sonucu ve `image.raw` dosyası olan imajda bu denetime gelmeden biter. `image.raw` silinmişse imaj yeniden oluşturulur. Diğer eski imajların yeni konuk kütüphanelerini alması için onları sen yeniden oluştur. Çalışan bir emülasyona elle bağlanmak için `sudo ./debug.py <IID>` kullan.
- TAP için hem `iptables` hem `ip6tables` kuralları kurulmalıdır. Konuk ana makineye bağlantı açamaz ve IPv6 paketleri tümüyle düşürülür. Analiz sürerken konuğun adresine giden trafik yalnızca bu imajın TAP aygıtından çıkabilir. Her kurulumun TAP adları ve kuralları kendi diziniyle imaj numarasına bağlıdır. Eski isimli aygıtlar ve kurallar kendiliğinden silinmez. `./scripts/delete.sh <IID>` imajı silerken bu numaranın eski adlarını da kaldırır. Eski adlar kurulumları ayırt etmediğinden aynı numarayı kullanan eski bir kopyanın aygıtları da silinir.
- Docker yardımcısı tek bir boş loop aygıtı seçer. Uygun aygıt yoksa bir tane ekler. Eklenen aygıt sonraki koşularda da kullanılır. Proje ve firmware kaynakları salt okunur bağlanır. `scratch/` ve `images/` yazılabilir. `FIRMAE_DOCKER_PRIVILEGED=1` reddedilir.
- Chrome için root yetkisi ve `FIRMAE_CHROME_NO_SANDBOX=1` reddedilir. Sandbox başlatılamazsa tarayıcı aşaması başarısız olur.
- Analizdeki tarayıcı adımı `firmae-browser` hesabıyla çalışır. Bu hesap proje dizinine giden yoldaki her dizinden geçebilmeli (`x` izni), `analyses/initializer.py` dosyasını okuyabilmeli ve sistem genelinde kurulu Selenium paketini kullanabilmelidir. Proje başkalarına kapalı bir ev dizinindeyse (örneğin `0750`) tarayıcı başlatılmaz ve `steps` dosyasına `initializer 126` yazılır. Selenium bu hesapla yüklenemiyorsa konsolda nedeni gösterilir ve `initializer 1` yazılır.
- Ctrl-C veya SIGTERM koşuyu durdurur, ardından imajın kaynakları serbest bırakılır. Bu bir dakika kadar sürebilir. İkinci bir Ctrl-C temizliği yarıda kesmez.
- Docker yardımcısı, işlem hattının [çıkış kodunu](firmae/errors.py) iletir ve nedeni tek satırda yazar. Birden çok firmware’de ilk başarısız olanın koduyla biter ve başarısız olanları listeler. Beklemekten vazgeçerse `124` döner. Yanlış argüman ve bulunamayan firmware dosyası `2`, içinde firmware olmayan dizin veya liste `1` verir. `./run.sh` boş dizinde `2`, okunamayan dosyada `10` ile biter.
- Paneldeki **Durdur** düğmesi işe SIGTERM gönderir ve temizliğin bitmesini bekler. Süre dolarsa iş zorla kapatılır. Bu süre Docker işlerinde 200, imaj derlemesinde 10, diğer işlerde 330 saniyedir. Panel kapatılırken çalışan işler de aynı yolla durdurulur.

### Kenara alınan çıktılar

Bir imaj kimliği başka bir firmware’e geçebilir, örneğin veritabanı yeniden kurulduğunda. FirmAE çıktıların hangi firmware’e ait olduğunu `scratch/<IID>/firmware.md5` ve `images/<IID>.md5` dosyalarından anlar. Farklı bir firmware’in çıktılarını silmez, yeniden adlandırır ve bunu konsola yazar.

| Eski yer | Yeni yer |
| --- | --- |
| `scratch/<IID>/` | `scratch/<IID>.replaced-<tarih>-<saat>/` |
| `images/<IID>.tar.gz`, `.kernel`, `.md5` | `images/<IID>.replaced-<tarih>-<saat>.tar.gz`, `.kernel`, `.md5` |

- **Disk alanı.** Kenara alınan çıktıları hiçbir komut kendiliğinden silmez, `./scripts/delete.sh <IID>` de silmez. Aynı kimliği sırayla kullanan iki firmware her geçişte yeni bir kopya bırakır ve diski doldurabilir. İhtiyacın kalmayanları elle sil. Kenara alırken yalnızca `image.raw` ve arşivin `scratch/` altındaki kopyası silinir. Bunun için md5 kayıtları arşivin aynı firmware’e ait olduğunu göstermelidir. `image.raw` gerektiğinde arşivden yeniden oluşturulur.
- **Geri almak** için önce şimdiki `scratch/<IID>` dizinini ve `images/<IID>.*` dosyalarını başka bir yere taşı. Ardından `.replaced-<tarih>-<saat>` bölümünü adlardan çıkararak eski dizini ve dosyaları yerine koy. Bu yalnızca firmware’in o kimlikle kayıtlı olduğu veritabanıyla işe yarar. Başka bir veritabanıyla sonraki koşu onları yine kenara alır.
- **Eski çıktılar.** Bu sürümden önce oluşan çıktılarda md5 kaydı yoktur. Firmware adı aynıysa ve veritabanı çıkarımı tamamlanmış gösteriyorsa bu firmware’e ait sayılırlar. Aynı adlı başka bir firmware’in kayıtsız çıktıları bu yüzden ayırt edilemez.

### Bilinen sınırlar

- **Panelden debug** kullanılabilir bir konsol açmaz. İş seri konsola yaklaşık yarım saniye bağlanır ve başarılı görünerek biter. Debug modunu terminalde `sudo ./run.sh -d <marka> <firmware>` ile çalıştır.
- **ARM’da debug.** DIR-868L (`armel`) ile yapılan denemede `-d` konsolu açıldı ama komutlara yanıt vermedi. WNAP320 konsolu çalıştı.
- **Panel oturumu.** Tarayıcı çerezleri `127.0.0.1` adresinin tüm portlarında ortaktır. Bu makinedeki başka bir yerel web uygulaması panelin çerezini değiştirip oturumunu kapatabilir. Terminaldeki bağlantıyı yeniden aç.
- **Eksik analiz** çıkış kodunu değiştirmez. Adımlardan bazıları veya tümü başarısız olsa da, QEMU analiz sırasında kapansa da koşu `0` ile bitebilir. Koşu, emülasyon çalışmıyorsa veya web yanıt vermiyorsa `50`, analiz reddedilirse veya araçlar çalışamazsa `60` ile biter. Durumu `analysis_log/result` ve `analysis_log/steps` dosyalarından oku.
- **Aynı adresli gerçek cihaz.** Analiz sürerken ana makine, konukla aynı adresi (örneğin `192.168.0.1`) kullanan gerçek bir cihaza ulaşamaz. Koşu `SIGKILL` ile öldürülürse engel kalabilir. Aynı imajı yeniden çalıştırmak veya `./scripts/delete.sh <IID>` ile silmek onu kaldırır. Ana makinenin kendi ağı bu adresi kapsıyorsa emülasyon başlarken bir `Note:` satırı yazılır. Konuğa o durumda yalnızca FirmAE’nin web denetimi ulaşır ve analiz `60` ile reddedilir.
- **Analiz yalıtımı** yalnızca konuğun adresini kapsar. Kötü niyetli bir sayfa Chrome’u yerel servisler dahil başka adreslere yönlendirebilir. Güvenilmeyen firmware’i yalıtılmış bir makinede analiz et.
- **Yanıt vermeyen konuk.** Fuzzer konuğun ağ ayarını bozabilir. DIR-868L’de bu görüldü. Konuk en az iki dakika boyunca ne ping’e ne ARP’ye yanıt verirse analiz durdurulur ve `steps` dosyasına `guest 50` yazılır. Kalan adımlar çalışmaz, çıkış kodu değişmez.
- **Kesilen analiz.** Önceki koşunun `fuzzer_log_*` dosyaları `analysis_log/` altında kalabilir. Hangi adımların çalıştığını `steps` dosyası gösterir.
- **RouterSploit** `analyses/routersploit` alt modülüyle gelir. Alt modülün içeriği indirilmemişse `rsf` adımı `127` koduyla kaydedilir ve analiz eksik sayılır.
- **Zorla kapatılan Docker koşusu.** Docker yardımcısı SIGKILL ile öldürülürse konteynerler ve loop aygıtları kalabilir. `docker stop` tek başına loop aygıtını serbest bırakmaz. `./util/cleanup.sh` ikisini de temizler, ancak ana makinedeki tüm FirmAE konteynerlerini kaldırır ve bağlı tüm FirmAE imajlarını ayırır. Bu betiği başka koşu yokken kullan. Ctrl-C, SIGTERM veya SIGHUP alan yardımcı kendi konteynerlerini kaldırır. Bu, dizin ve `.list` koşuları için de geçerlidir. Docker konteyner oluşturulurken yanıt vermeyi bırakırsa yardımcı bu sinyalleri işleyemez ve yalnızca SIGKILL ile kapatılabilir.
- **Docker Desktop** otomatik algılanmaz. PostgreSQL WSL2 içindeyse ve `FIRMAE_DOCKER_DB_HOST` verilmemişse **Check** ve analiz koşuları veritabanı bağlantı hatasıyla `12` koduyla biter. Adresi [örnekteki gibi](#docker-desktop-ve-wsl2deki-postgresql) ayarla.
- **Terminalde Docker `-er`** emülasyon başlamasa da kabuğu açar. İşlem hattı kabuktan önce bittiyse nedeni ve çıkış kodunu ancak kabuk kapatılınca bildirir. Konuk yanıt vermiyorsa yardımcının başlarken yazdığı `scratch/docker<n>_….log` dosyasına bak.
- **Docker’da tarayıcı adımı** internet bağlantısı gerektirir. İmajda chromedriver yoktur ve Selenium Manager onu her analizde indirir. Sürüm sabitlenmez ve FirmAE indirilen dosyayı doğrulamaz. Bağlantı yoksa `initializer` adımı `1` koduyla başarısız olur. Selenium Manager `googlechromelabs.github.io` adresine, Chrome ayrıca Google sunucularına bağlanır. Selenium Manager’ın `plausible.io` adresine kullanım istatistiği göndermesi kapatılmıştır.
- **Windows’ta çalışan panel** işi WSL içinde SIGTERM ile durdurur. İşin süreç grubu bulunamazsa veya sinyal gönderilemezse `wsl` sürecini sonlandırır ve işin kalan çıktısı görünmez. Bu durumda konteynerin veya QEMU’nun kapandığını kontrol et. Panelin konsol penceresi kapatılırsa panel işleri en çok dört saniye bekler. Paneli Ctrl+C ile kapat.
- **Bellek sınırı uyarısı** kesin tanı değildir. SIGTERM’e 10 saniye yanıt vermeyen QEMU’yu FirmAE kendisi sonlandırdığında da `emulation.log` dosyasına sınırın düşük olabileceği yazılır.

## Doğrulama ve teknik belgeler

Önceki sürümde Docker’da D-Link DIR-868L için **Check** koşusu web servisine kadar tamamlandı. Konuk NVRAM yazma, okuma ve listeleme işlemleri ARM, MIPS big-endian ve MIPS little-endian firmware ortamlarında doğrulandı. Son NVRAM bellek ölçümü beş dakika sürdü. 24 Aralık 2026’da son inceleme düzeltmeleriyle WSL üzerinde WNAP320 emülasyonu web servisine ulaştı. WSL üzerindeki DIR-868L koşusu bu düzeltmelerin ilk haliyle başarılı oldu. Aynı akşam gerçek Docker’da WNAP320 ve DIR-868L **Check** koşuları ile WNAP320 analizi tamamlandı. Bu koşular geçici bir PostgreSQL konteyneri kullandı. RouterSploit indirilmediği için analiz sonucu `partial` oldu. Docker’daki DIR-868L analizi tamamlanmadı. Sonraki denemede WNAP320 **Check** koşusu Docker Desktop’tan WSL2 içindeki PostgreSQL’e bağlanarak tamamlandı. O denemede yeni bir imajın ilk koşusu son kodla yapılmadı. 25 Aralık 2026’da güvenlik düzeltmeleri WSL ve Docker üzerinde WNAP320 **Check** ve analiz koşularıyla, WSL üzerinde ayrıca DIR-868L **Check** koşusuyla denendi. Analizler RouterSploit indirilmediği için yine `partial` oldu. Bu koşulardan sonra dört küçük düzeltme daha yapıldı. Son kodla birim paketi, WSL ve Docker’da WNAP320 analizi ve Docker’da DIR-868L **Check** koşusu tamamlandı. WSL’deki DIR-868L analizi normal bitmedi, çünkü fuzzer konuğun ağ ayarını bozdu. Fuzzer adımları bu firmware’de sonuna kadar doğrulanmadı. 26 Aralık 2026’da orta ve düşük öncelikli düzeltmelerden sonra birim paketi ile WSL’deki WNAP320 ve DIR-868L **Check** ve analiz koşuları tamamlandı. İki analiz de `partial` oldu, çünkü RouterSploit indirilmemişti ve DIR-868L fuzzer sırasında ağdan düştü. Aynı gün Docker Desktop üzerinde iki firmware’in **Check** ve analiz koşuları da tamamlandı. Docker’daki analizler de aynı nedenlerle `partial` oldu. Bu turda Docker’da `-er`, `-ed`, sonuna kadar süren bir dizin veya `.list` koşusu ve paneldeki Docker işleri denenmedi. `.list` koşusu yalnızca başlatılıp durduruldu. 30 Aralık 2026’da son düzeltmelerden sonra birim paketi ve gerçek Docker’daki durdurma denemeleri yapıldı. Aynı gün kod temizlendi. Temizlikten sonraki sonuçlar test raporunun başındadır. Daha önceki genel regresyon ve GUI testlerinin sonuçları da tarihleriyle kayıtlıdır. [Test raporu](TEST_REPORT.md)

| Belge | İçerik |
| --- | --- |
| [Mimari](ARCHITECTURE.md) | Çıkarım çalışanı, imaj oluşturma ve QEMU aşamaları |
| [Güvenlik değerlendirmesi](SECURITY.md) | Yetki sınırları, düzeltilen bulgular ve kalan riskler |
| [Değişiklik geçmişi](CHANGELOG.md) | Davranış değişiklikleri ve sürüm geçiş notları |
| [NVRAM kütüphanesi](sources/libnvram/README.md) | Konuk kütüphanelerinin desteklediği mimariler ve derleme |

## Özgün çalışma ve atıf

FirmAE’nin özgün araştırması Mingeun Kim, Dongkwan Kim, Eunsoo Kim, Suryeon Kim, Yeongjin Jang ve Yongdae Kim tarafından ACSAC 2020’de yayımlandı. Akademik kullanım için [FirmAE makalesi](https://syssec.kaist.ac.kr/pub/2020/kim_acsac2020.pdf) ve [özgün değerlendirme sonuçları](https://github.com/pr0v3rbs/FirmAE#evaluation) bulunuyor.
