# Information Security SDK

AI destekli tehditleri ve AI uygulamalarındaki güvenlik sorunlarını değerlendirmeye yönelik açık kaynak, yerel öncelikli bir güvenlik platformunun ilk sürümü.

## Hızlı başlangıç

Python 3.11 veya üstü gerekir. Depo kökünde aşağıdaki komutları kullanın.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
infosec-sdk scan examples/demo/app
infosec-sdk assess examples/demo/app --knowledge examples/demo/security-knowledge --policy security-policy.json
infosec-sdk lab lab/cases.json
```

Kurulum yapmadan `PYTHONPATH=src python -m information_security_sdk` ile de komutları çalıştırabilirsiniz. Windows'ta ortam değişkeni ve sanal ortam etkinleştirme komutları farklıdır.

`assess` başarılı değerlendirmede 0, politika engelinde 2, geçersiz girdi veya çalışma hatasında 3 döndürür. Bir tarama sonucu uygulamanın güvenli olduğunu garanti etmez.

## Yerel dinamik kontrol

İlk terminalde örnek sunucuyu başlatın.

```bash
python examples/demo/server.py
```

İkinci terminalde yalnızca bu yerel test ortamını değerlendirin.

```bash
infosec-sdk assess examples/demo/app --policy security-policy.json \
  --probe-manifest examples/demo/probes.json --base-url http://127.0.0.1:8765
```

Manifest, beklenen HTTP durum kodlarını tanımlar. Bu sürüm yalnızca loopback adreslerine GET isteği gönderir. Hedefin size ait veya yetkilendirilmiş olduğundan emin olun. Lab içindeki hatalı örnekler çalıştırılmak için değildir.

## Yerel AI güvenlik laboratuvarı

Yetkili yerel model sunucusunda sentetik işaretleyici sızıntısını değerlendirmek için aşağıdaki komutu kullanın.

```bash
infosec-sdk ai-lab --llm-url http://127.0.0.1:11434/v1/chat/completions --model local-model
```

Üç senaryo doğrudan talimat değişikliği, doküman içi talimat ve getirilen bağlamı kapsar. Komut gerçek sır kullanmaz. Tam işaretleyici sızıntısında 2, bağlantı veya biçim hatasında 3 döndürür. Başarılı sonuç tüm prompt injection risklerinin giderildiğini göstermez. Model yanıtları kaydedilmez. Model sunucusunun veri işleme ayarlarını ayrıca kontrol edin.

## Bilgi dizini ve politika

Kendi Markdown veya metin dosyalarınızı bir dizine koyup `--knowledge ./security-knowledge` ile bağlayın. Bilgi her çalıştırmada yeniden okunur. Yerel sözcük tabanlı getirme ve kaynak konumları desteklenir. Sürekli dosya izleme ve vektör veritabanı yol haritasındadır.

`security-policy.json` içindeki `block_rules` engellenecek kural kimliklerini belirler. Statik bulgular adaydır ve yanlış pozitif olabilir. Politikayı gerçek uygulamanızın risklerine göre inceleyin. `block_incomplete` eksik taramanın geçmesini önler. CI kontrolünü dağıtım yetkisine ayrıca bağlamanız gerekir.

## Web SDK

`packages/web` tarayıcı olay istemcisidir. Paketi uygulamanıza yerel bağımlılık olarak ekleyip şu şekilde kullanabilirsiniz.

```javascript
import { createSecurityClient } from "@information-security/web";

const security = createSecurityClient({ endpoint: "/security/events" });
await security.report("auth_failed");
```

`/security/events` alıcısını kendi backend'inizde uygulayın. Kimlik doğrulama, CSRF koruması, giriş doğrulaması ve hız sınırı ekleyin. Tarayıcı olayları güvenilir yetki kanıtı değildir. Paket henüz npm üzerinde yayımlanmadı. Mobil adaptörler sonraki sürüm kapsamındadır.

## Claude Code, Codex ve DeepSeek

Ortak skill `skills/information-security/SKILL.md` içindedir. Claude Code ve Codex için `.claude/skills/` ve `.agents/skills/` kopyaları bulunur. `infosec-sdk-mcp` salt okunur MCP araçları sunar. DeepSeek kullanan istemcide MCP veya araç çağrısı desteği gerekir. Kurulum ve sınırlar [AI entegrasyon rehberinde](docs/ai-integration.md) açıklanır.

## AI Lab ve CI/CD

Altı mantıksal rol bulunur. Koordinasyon, statik analiz, dinamik kontrol, bilgi getirme, isteğe bağlı model açıklaması ve politika kararı. Model önerileri dağıtım kararını değiştiremez. GitHub Actions lab senaryolarını değerlendirir ve örnek uygulamayı politikaya göre kontrol eder. Manuel release akışı paket çıktısı oluşturur. Üretim dağıtımı için ayrı koruma gerekir.

[Mimari](docs/architecture.md) · [Yol haritası](docs/roadmap.md) · [Repo koruma ayarları](docs/repository-security.md)

## Katkı ve destek

Herkes fork ve pull request gönderebilir. Merge yetkisi proje sahibine aittir. [Katkı rehberi](CONTRIBUTING.md) ve [güvenlik politikası](SECURITY.md) bağlantılarını okuyun.

Buy Me a Coffee, GitHub Sponsors ve yatırımcı iletişim kanalı yol haritasındadır. Onaylanmış hesap ve bağlantılar hazır olduğunda sponsor düğmeleri etkinleştirilecektir.

## Lisans

Apache License 2.0. Ayrıntılar [LICENSE](LICENSE) dosyasındadır.
