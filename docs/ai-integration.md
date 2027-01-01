# AI araçlarıyla entegrasyon

Skill'in ortak kaynağı `skills/information-security/SKILL.md` dosyasıdır. Claude Code için `.claude/skills/information-security/`, Codex için `.agents/skills/information-security/` kopyaları sağlanır. Kullanılan aracın proje veya kullanıcı skill dizinine kopyalayın. Değişikliklerde üç kopyayı birlikte güncelleyin.

MCP sunucusu stdio üzerinden `security_scan`, `security_assess` ve `security_knowledge` araçlarını sunar. `INFOSEC_SDK_WORKSPACE` yetkili proje dizinine ayarlanmalıdır. Sunucu yalnızca bu dizindeki yolları kabul eder. Değişiklik, merge veya deploy aracı sunmaz. Bilgi araması belge parçalarını döndürebilir. Hassas verileri modele göndermeden önce sağlayıcının veri politikasını inceleyin.

Python paketini kurduktan sonra sunucuyu `infosec-sdk-mcp` ile başlatın. `security_assess` çalışma alanının kökünde `security-policy.json` bekler.

## Claude Code

Kurulu MCP istemcisinde stdio sunucusu olarak `infosec-sdk-mcp` ekleyin ve `INFOSEC_SDK_WORKSPACE` değişkenini mutlak proje yoluna ayarlayın. Skill dizinini hedef projenin `.claude/skills/` dizinine kopyalayın.

## Codex

Skill dizinini hedef projenin `.agents/skills/` dizinine kopyalayın. Codex MCP yapılandırmasına aşağıdaki örneğe göre sunucuyu ekleyin. Yolu kendi projenizin mutlak yoluyla değiştirin.

```toml
[mcp_servers.infosec-sdk]
command = "infosec-sdk-mcp"

[mcp_servers.infosec-sdk.env]
INFOSEC_SDK_WORKSPACE = "/absolute/path/to/project"
```

## DeepSeek ve diğer modeller

DeepSeek modelini kullanan uygulamada MCP destekleyen bir istemci veya kendi araç yönlendiriciniz gerekir. Modelin kullandığı ortam skill biçimini destekliyorsa ortak `SKILL.md` içeriğini yükleyin. Aksi halde ilgili yönergeleri uygulamanın talimatlarına ekleyin ve MCP araçlarını istemci tarafında bağlayın. DeepSeek için evrensel bir yerel skill kurulum yolu varsayılmıyor.

İsteğe bağlı model açıklaması için yalnızca loopback HTTP üzerindeki OpenAI uyumlu chat completions sunucusu desteklenir. Örneğin yerel sunucunuzun model adını kullanarak aşağıdaki seçenekleri ekleyebilirsiniz.

```bash
infosec-sdk assess ./src --policy security-policy.json --llm-url http://127.0.0.1:11434/v1/chat/completions --model local-model
```

Bu bağlantı yalnızca özet bulguları ve belge kaynak konumlarını gönderir. Uzak DeepSeek API bağlantısı bu sürümde yapılandırılmamıştır.
