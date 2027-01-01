# AI araçlarıyla entegrasyon

Skill'in ortak kaynağı `skills/bilgi-guvenligi/SKILL.md` dosyasıdır. Claude Code için `.claude/skills/bilgi-guvenligi/`, Codex için `.agents/skills/bilgi-guvenligi/` kopyaları sağlanır. Kullanılan aracın proje veya kullanıcı skill dizinine kopyalayın. Değişikliklerde üç kopyayı birlikte güncelleyin.

MCP sunucusu stdio üzerinden `security_scan`, `security_assess` ve `security_knowledge` araçlarını sunar. `BGSEC_WORKSPACE` yetkili proje dizinine ayarlanmalıdır. Sunucu yalnızca bu dizindeki yolları kabul eder. Değişiklik, merge veya deploy aracı sunmaz. Bilgi araması belge parçalarını döndürebilir. Hassas verileri modele göndermeden önce sağlayıcının veri politikasını inceleyin.

Python paketini kurduktan sonra sunucuyu `bgsec-mcp` ile başlatın. `security_assess` çalışma alanının kökünde `security-policy.json` bekler.

## Claude Code

Kurulu MCP istemcisinde stdio sunucusu olarak `bgsec-mcp` ekleyin ve `BGSEC_WORKSPACE` değişkenini mutlak proje yoluna ayarlayın. Skill dizinini hedef projenin `.claude/skills/` dizinine kopyalayın.

## Codex

Skill dizinini hedef projenin `.agents/skills/` dizinine kopyalayın. Codex MCP yapılandırmasına aşağıdaki örneğe göre sunucuyu ekleyin. Yolu kendi projenizin mutlak yoluyla değiştirin.

```toml
[mcp_servers.bgsec]
command = "bgsec-mcp"

[mcp_servers.bgsec.env]
BGSEC_WORKSPACE = "/absolute/path/to/project"
```

## DeepSeek ve diğer modeller

DeepSeek modelini kullanan uygulamada MCP destekleyen bir istemci veya kendi araç yönlendiriciniz gerekir. Modelin kullandığı ortam skill biçimini destekliyorsa ortak `SKILL.md` içeriğini yükleyin. Aksi halde ilgili yönergeleri uygulamanın talimatlarına ekleyin ve MCP araçlarını istemci tarafında bağlayın. DeepSeek için evrensel bir yerel skill kurulum yolu varsayılmıyor.

İsteğe bağlı model açıklaması için yalnızca loopback HTTP üzerindeki OpenAI uyumlu chat completions sunucusu desteklenir. Örneğin yerel sunucunuzun model adını kullanarak aşağıdaki seçenekleri ekleyebilirsiniz.

```bash
bgsec assess ./src --policy security-policy.json --llm-url http://127.0.0.1:11434/v1/chat/completions --model local-model
```

Bu bağlantı yalnızca özet bulguları ve belge kaynak konumlarını gönderir. Uzak DeepSeek API bağlantısı bu sürümde yapılandırılmamıştır.
