# Mimari

İlk sürüm yerel çalışır. Altı mantıksal rol vardır. Statik analiz, dinamik kontrol, bilgi getirme, model destekli açıklama, politika ve koordinasyon. Roller ayrı süreçler veya bağımsız LLM çağrıları olmak zorunda değildir.

Statik analiz Python AST ve sınırlı JavaScript/TypeScript örüntüleri kullanır. Bulgular adaydır. JavaScript örüntüleri yorumları da eşleyebilir. Analiz tüm veri akışını veya iş mantığını doğrulamaz.

Bilgi getirme, izin verilen dizinden Markdown ve metin parçalarını yerel olarak sıralar. Her çalıştırmada dizin yeniden okunur. Bu sürüm vektör veritabanı, sürekli çalışan dosya izleyicisi veya model eğitimi içermez. `knowledge` komutu içerik döndürebilir, çıktıyı hassas kabul edin.

Dinamik kontroller açıkça verilen manifest ile yalnızca HTTP loopback adreslerine GET isteği yapar. Yönlendirme ve proxy kullanılmaz. Bu kontroller tam bir DAST tarayıcısı değildir. GET uç noktalarının yan etkisiz olması hedef uygulamanın sorumluluğundadır.

İsteğe bağlı yerel model yalnızca bulgu özetleri ve kaynak konumlarını alır. Modelin kendi araç yetkisi yoktur. Model sunucusunun kendi veri işleme ayarlarını ayrıca kontrol edin. Model çıktısı politika kararını değiştiremez.

Politika motoru yapılandırılmış kural kimlikleriyle engeller. Bu sürümde statik adayların otomatik engellenmesi muhafazakâr bir tercihtir ve yanlış pozitif oluşturabilir. Üretim öncesi insan incelemesi ve uygulamaya özel politika gerekir. Eksik tarama, `block_incomplete` açıkken engellenir.

CI işinin başarılı olması dağıtımın kendiliğinden korunduğu anlamına gelmez. Zorunlu durum kontrolü ve dağıtım kimlik bilgileri üzerinde ayrı koruma kurulmalıdır. Build özeti doğrulama ve imzalı provenance sonraki sürüm hedefidir.

Web SDK olayları güvenilmeyen istemci sinyalleridir. Alıcı endpoint kimlik doğrulama, CSRF, hız sınırı ve veri doğrulama uygulamalıdır. Bu sinyallerle tek başına yetki verilmez.
