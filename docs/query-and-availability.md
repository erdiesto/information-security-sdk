# Query safety and availability

The source assessment flags selected Python SQL string construction and JavaScript template interpolation as `SQL001` and `SQL002`. Both map to ASVS V1.2.4 and WSTG-INPV-05 as candidates. Parameterized queries are preferred. These patterns cannot establish exploitability or find every injection. Validate findings in an authorized test environment.

The Python SDK includes a bounded, thread-safe, in-process token bucket.

```python
from information_security_sdk import RateLimiter

limiter = RateLimiter(capacity=20, refill_per_second=5, max_keys=10_000)
if not limiter.allow(authenticated_principal_id):
    # Return HTTP 429 in your application.
    pass
```

Use a trusted identity or a carefully validated gateway-derived key. This limiter is per process and loses state on restart. It is not distributed and does not absorb network floods. Production deployments need ingress rate limits, connection and body limits, queues, monitoring and upstream DDoS protection. Test capacity and recovery with explicitly scoped, bounded staging traffic.

The [release example policy](../examples/release-security-policy.json) blocks selected SQL, TLS, mobile and disclosure candidates. Review it for your release inputs. A protected CI or deployment job must enforce the CLI exit code. No deployment is automatically controlled by installing the SDK.

## Bellek içi SQL laboratuvarı

`infosec-sdk sql-lab` sabit sentetik kayıtlarla SQLite üzerinde dize birleştirme ve parametre bağlama davranışlarını karşılaştırır. Ağ bağlantısı kurmaz, hedef adres kabul etmez ve gerçek uygulama hakkında açık kararı vermez. Kaynak kod taramasındaki SQL001 ve SQL002 adayları ayrıca incelenmelidir.
