# Depo koruması

Bu proje tek bakım sahibi olarak `erdiesto` hesabını hedefler. Herkes fork açabilir ve PR gönderebilir. Ana depoya yazma yetkisi verilmedikçe dış katkıcılar ana depoda branch oluşturamaz veya PR birleştiremez. Kendi fork'larında branch açabilirler.

`main` korumasında PR zorunluluğunu, `security-ci` durum kontrolünü, force push ve silme engelini etkinleştirin. Yönetici bypass yetkisini sınırlandırın. Kişisel repoda tek sahip kendi PR'ını onaylayamadığı için zorunlu onay sayısı sıfır tutulabilir. Merge kararı sahibin incelemesiyle verilir. İkinci yetkili eklenirse zorunlu insan onayı ve CODEOWNERS kuralları etkinleştirilebilir.

Workflow token izinleri varsayılan salt okunur olmalı. Release ortamına yalnızca `main` erişmeli ve uygun planlarda koruma kuralları uygulanmalı. Repo sahibinin GitHub ayarlarını değiştirme yetkisi devam eder. GitHub planına göre bazı özellikler değişebilir.

Özel güvenlik bildirimi özelliğini etkinleştirin. Yayın öncesinde paket imzası, provenance ve SBOM desteğini tamamlayın. Mevcut release akışı yalnızca workflow artifact üretir.

Kaynaklar [GitHub branch protection](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use), [SLSA](https://slsa.dev/how-to/get-started).
