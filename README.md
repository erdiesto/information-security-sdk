# Information Security Skill

Open-source AI security skills for Claude Code, Codex and MCP hosts. Assess web, mobile and fintech applications with `/protectMe`, OWASP evidence reports and a local Python SDK.

[English overview and installation](docs/overview.md) · [Release notes](docs/releases/v0.1.0.md) · [SEO and GEO](docs/seo-geo-strategy.md)

AI destekli tehditleri ve AI uygulamalarındaki güvenlik sorunlarını değerlendirmeye yönelik açık kaynak, yerel öncelikli bir güvenlik platformunun ilk sürümü.

## Hızlı başlangıç

Python 3.11 veya üstü gerekir. Depo kökünde aşağıdaki komutları kullanın.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .
infosec-skill scan examples/demo/app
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

`/security/events` alıcısını kendi backend'inizde uygulayın. Kimlik doğrulama, CSRF koruması, giriş doğrulaması ve hız sınırı ekleyin. Tarayıcı olayları güvenilir yetki kanıtı değildir. Paket henüz npm üzerinde yayımlanmadı. Android ve iOS sinyal toplayıcıları ile sınırları [mobil ve oyun rehberinde](docs/mobile-game-resilience.md) açıklanır.

## Mobil, oyun ve reverse engineering

`/protectMe` raporu kontrolleri gruplar. Android/iOS yapılandırmaları, root/jailbreak sinyalleri, release minification ve oyun bütünlüğü için kapsam ve eksik kanıt durumları [mobil ve oyun rehberinde](docs/mobile-game-resilience.md) açıklanır. `reverse-engineering-resilience` skill'i Claude Code ve Codex için bulunur.

## Claude Code, Codex ve DeepSeek

`/protectMe` için SDK, CLI ve MCP girişleri bulunur. Claude Code komutu ve Codex skill'i dahildir. GPT ve DeepSeek için uygulama tarafında araç bağlantısı gerekir. [Protect Me entegrasyonu](docs/protect-me.md)

Sunucuda veri erişimi, dışa aktarım, AI araç yetkileri ve denetim kayıtları için [runtime kontrolleri](docs/runtime-security.md) kullanılabilir.

SEO ve GEO değerlendirmesi için `skills/seo-geo/` skill'i sağlanır. [Google arama rehberi](https://developers.google.com/search/docs/fundamentals/ai-optimization-guide)

Ortak skill `skills/information-security/SKILL.md` içindedir. Claude Code ve Codex için `.claude/skills/` ve `.agents/skills/` kopyaları bulunur. `infosec-sdk-mcp` salt okunur MCP araçları sunar. DeepSeek kullanan istemcide MCP veya araç çağrısı desteği gerekir. Kurulum ve sınırlar [AI entegrasyon rehberinde](docs/ai-integration.md) açıklanır.

## AI Lab ve CI/CD

Altı mantıksal rol bulunur. Koordinasyon, statik analiz, dinamik kontrol, bilgi getirme, isteğe bağlı model açıklaması ve politika kararı. Model önerileri dağıtım kararını değiştiremez. GitHub Actions lab senaryolarını değerlendirir ve örnek uygulamayı politikaya göre kontrol eder. Manuel release akışı paket çıktısı oluşturur. Üretim dağıtımı için ayrı koruma gerekir.

[Mimari](docs/architecture.md) · [Yol haritası](docs/roadmap.md) · [Repo koruma ayarları](docs/repository-security.md)

## Katkı ve destek

Herkes fork ve pull request gönderebilir. Merge yetkisi proje sahibine aittir. [Katkı rehberi](CONTRIBUTING.md) ve [güvenlik politikası](SECURITY.md) bağlantılarını okuyun.

Buy Me a Coffee, GitHub Sponsors ve yatırımcı iletişim kanalı yol haritasındadır. Onaylanmış hesap ve bağlantılar hazır olduğunda sponsor düğmeleri etkinleştirilecektir.

## Lisans

Apache License 2.0. Ayrıntılar [LICENSE](LICENSE) dosyasındadır.

## Banking and fintech

The [fintech security guide](docs/fintech-security.md) covers TLS pinning evidence, transaction checks and expiring false-positive reviews. The `fintech-security` skill is available for Claude Code and Codex.

## OWASP kapsamı

[OWASP kapsam rehberi](docs/owasp-coverage.md) sürümlü ASVS, MASVS, WSTG ve MASTG kataloglarını, kanıt durumlarını ve sınırlı yerel HSTS doğrulamasını açıklar. Katalogdaki her madde otomatik test edilmiş sayılmaz.

[Bilgi sızıntısı kontrolleri](docs/information-disclosure.md) iç hostname/IP, sistem kullanıcı bilgileri, hata izleri ve yetkisiz yanıtlardaki olası veri alanlarını değerlendirir.

## İlk sürüm

[v0.1.0 sürüm notları](docs/releases/v0.1.0.md) kurulum varlıklarını ve kapsam sınırlarını açıklar. SQL injection adayları ve uygulama düzeyinde hız sınırı için [sorgu ve erişilebilirlik rehberine](docs/query-and-availability.md) bakın.

[Offline penetration-testing exercises](docs/pentest-lab.md) — `infosec-sdk pentest-lab`.

[Detailed reports and feedback](docs/reporting-and-feedback.md)

[Game security review](docs/game-security.md) · [Published bounty scope](docs/bounty-scope.md)
