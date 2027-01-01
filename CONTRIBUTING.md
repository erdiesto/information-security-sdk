# Katkı rehberi

Herkes issue açabilir, repoyu fork edebilir ve kendi branch'inden pull request gönderebilir. Ana repoya doğrudan yazma ve merge yetkisi proje sahibine aittir.

PR açıklamasında değişikliğin amacını, güvenlik etkisini ve doğrulama yöntemini belirtin. Güvenlik politikaları, ajan izinleri, CI ve yayımlama değişiklikleri özel inceleme gerektirir. Gerçek kimlik bilgileri veya müşteri verisi eklemeyin.

Yerelde Python 3.11 veya üstüyle `PYTHONPATH=src python -m information_security_sdk lab lab/cases.json` komutu lab senaryolarını değerlendirir. Bu senaryolardaki kaynak dosyalar yalnızca statik analiz girdisidir, çalıştırılmamalıdır.

Güvenlik açıklarını herkese açık issue yerine SECURITY.md'deki özel bildirim yoluyla iletin.
