# AI Lab ve DevOps yol haritası

Başlangıçta bir koordinatör ve beş uzman rol yeterli. Model kullanımını yalnızca yorumlama gereken görevlerde açın. Ayrı ajan süreçlerine geçişi ölçülen ihtiyaçla belirleyin.

## Tamamlanan ilk kapsam

- Yerel statik kurallar, sınırlı dinamik kontrol, metin getirme ve isteğe bağlı yerel model açıklaması.
- Yapılandırılabilir politika kararı ve örnek güvenlik senaryolarını değerlendiren lab komutu.
- Web olay SDK'sı, Python CLI ve AI skill.
- Yerel model için sentetik işaretleyici kullanan üç AI güvenlik senaryosu. Bu kontroller isteğe bağlıdır ve geniş kapsamlı AI güvenlik değerlendirmesi gereksinimini karşılamaz.
- GitHub Actions güvenlik akışı ve sahibin başlatabildiği paket oluşturma akışı.

## Sonraki aşamalar

- Statik SQL injection adayları eklendi. Dinamik SQL injection testlerini genişlet. WSTG-INPV-05 ile eşleştirilen, yetkili staging ortamında çalışan ve yanlış pozitifleri doğrulayan testler tasarla.
- Yerel hız sınırı yardımcısı eklendi. DDoS ve kaynak tüketimi riskleri için ayrı çalışma planla. Oran sınırları, kuyruklar, maliyet koruması, trafik filtreleme ve gözlemleme kontrollerini değerlendir. Yük testlerini yalnızca açık kapsam ve güvenli trafik sınırlarıyla yürüt.

- Android ve iOS adaptörleri, sunucu tarafı platform attestation doğrulaması.
- Yetkili staging ortamlarında kapsamlı dinamik testler ve iş akışı testleri.
- Vektör arama seçeneği, dosya değişiklik izleme ve müşteri bazında erişim kontrolü.
- Kaynak kod değişiklikleriyle ilişkilendirilmiş doğrulama ve kontrollü düzeltme taslakları.
- Dağıtım ortamında build özeti doğrulama, imzalı paketler ve SBOM.
- Güvenlik kontrollerini gerçek projelerde değerlendirmek için ölçüm setleri ve yanlış pozitif takibi.
- Buy Me a Coffee ve GitHub Sponsors hesapları, yatırımcı iletişim sayfası.

## Sürüm yönetimi

Pull request güvenlik CI akışından geçer. `main` korumasında `security-ci` zorunlu olmalı. Release iş akışı sahibin `main` üzerinde manuel başlatmasıyla paket üretir. GitHub ortam koruması ayrıca yapılandırılmalıdır. İlk akış paketleri workflow çıktısına yükler, otomatik yayın veya üretim deploy yapmaz.
