# Changelog — `pfm-ingestion-bff-go`

Todas as alterações notáveis neste repositório são documentadas neste arquivo seguindo o padrão [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento semântico [SemVer 2.0.0](https://semver.org/lang/pt-BR/).

---

## [Unreleased]

---

## [2.1.0] - 2026-12-07

### Security
- **Autenticação JWT/OIDC Fail-Closed (`internal/adapter/in/http/auth.go`, `server.go`, `swagger_and_local_endpoints.go`):** `isLocalDevEnvironment()` restrita exclusivamente a `APP_ENV=local|development` (vazio/desconhecido falha fechado); verificação criptográfica completa (`RS256`/`ES256`/`HS256`, `exp`, `nbf`, `iss`, `aud`), isolamento de headers locais e `/api/v1/auth/dev-token` com JWT HS256 assinado, e derivação exclusiva de `tenant_id`, `sub` e `role` das claims verificadas com correspondência exata contra `X-Tenant-ID`.
- **Propagação East-West & TLS 1.2+ (`forecast_ledger_client.go`, `nfce_scraper.go`, `cmd/server/main.go`):** Obrigatoriedade de `https://` e TLS 1.2+ fora de `local|development`, propagação fail-closed de credencial Bearer/service-token e validação de consistência de `tenant_id` com o contexto autenticado.
- **Rate Limiter & Caches em Memória Limitados (`rate_limiter.go`, `swagger_and_local_endpoints.go`):** Limite máximo de entradas, teto global por janela e despejo por TTL/capacidade no rate limiter e nos mapas em memória de NFC-e (`localNfceKeys`/`localEanHistory`).
- **Upload PDF, Context Cancellation & Cota Mensal (`ram_statement_parser.go`, `statement_ingestion_service.go`, `server.go`):** Propagação de `ctx` para `pdfcpu`, semáforo de concorrência, validação de assinatura mágica `%PDF-`, falha fechada em erro de descriptografia com senha e reserva prévia de cota/assinatura via `SubscriptionQuotaPort`.
- **Proteção SSRF NFC-e & Estorno por Cartão (`nfce_scraper.go`, `swagger_and_local_endpoints.go`):** Remoção de atalho `.gov.br` em produção, allowlist exata de hosts SEFAZ HTTPS, `DialContext` bloqueando IPs privados/loopback/link-local/CGNAT/metadata, validação de redirects e limite de corpo de 2 MB; débito/crédito estritamente no `CardID` correspondente com bloqueio de estorno duplicado (`409`) e estorno sobre `REFUND_CREDIT` (`422`).
- **Logs LGPD (`server.go`, `otel_lgpd.go`, `logging.go`):** Remoção de `payload_preview` dos logs HTTP e ampliação do mascaramento de PII/dados financeiros (CPF, CNPJ, e-mail, JWT/Bearer, PAN/CVV, segredos e valores monetários).
- **CI/CD Supply Chain (`.github/workflows/ci.yml`):** Pinning do workflow reutilizável por commit SHA de 40 caracteres.

---

## [2.0.1] - 2026-12-06

### Security
- **Hardening JWT Zero-Trust (`internal/adapter/in/http/auth.go`):** Validação criptográfica estrita restrita a `RS256`, `ES256` e `HS256`, rejeição explícita de `alg=none` ou algoritmos inesperados, obrigatoriedade de `exp` e validação condicional de `JWT_ISSUER` e `JWT_AUDIENCE`.
- **Bloqueio Anti-Spoofing de `X-Tenant-ID`:** `tenant_id` derivado exclusivamente das claims verificadas do JWT, retornando `403 Forbidden` em divergência de header e `401 Unauthorized` para JWT ausente ou inválido.
- **Propagação East-West de Bearer/Service Token (`internal/adapter/out/grpc/forecast_ledger_client.go`, `server.go`):** Encaminhamento do token `Authorization: Bearer ...` verificado (ou token de serviço via `EAST_WEST_SERVICE_TOKEN` / `INTERNAL_SERVICE_TOKEN`) nas chamadas ao Core Ledger e Forecast Engine.
- **TLS 1.2+ Estrito:** Configuração explícita de `MinVersion: tls.VersionTLS12` (sem `InsecureSkipVerify`) em todos os transportes HTTP/gRPC do BFF.

### Testing
- Ampliação da suíte unitária com `-race` cobrindo validação JWT (`RS256`/`ES256`/`HS256`/`alg=none`/`aud`/`iss`), anti-spoofing, encaminhamento de Bearer token, TLS 1.2+ e observabilidade OTLP, atingindo **92.9%** de cobertura total (>= 90.0%).

---

## [2.0.0] - 2026-12-06

### Breaking Changes
- **Domínio Single-Owner (PF / PJ):** Removidas rotas HTTP de família/membros/convites (`GET/POST /api/v1/profile/members`, `DELETE /api/v1/profile/members/{member_id}`), middleware `requireFamilyOwnerOrMember` e métodos East-West `ListFamilyMembers`, `InviteFamilyMember` e `RemoveFamilyMember`.
- Consolidados payloads de perfil e onboarding de tenant para titular único PF/PJ (`holder_type`: `PF` | `PJ`, `owner_user_id`, `display_name`) e plano `BUSINESS_PJ`.

### Added
- Suporte ao adaptador **Upstash Kafka Serverless (`SASL_SSL` / SCRAM-SHA-256 + TLS 1.2)** via `NewUpstashStatementEventProducer` e `NewStatementEventProducerFromEnv`.
- Integração de Circuit Breaker com `github.com/sony/gobreaker` e retry idempotente (timeout 3s) no cliente East-West gRPC (`EastWestGrpcBridgeClient`).
- Padronização de governança DevEx (`README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`) e workflow de validação de **Conventional Commits** em Pull Requests para `develop` e `main`.

---

## [0.2.0] - 2026-11-20

### Added
- BFF Go com ingestão PDF Zero-Disk em RAM, deduplicação SHA-256 no Redis e scraper SEFAZ resiliente.

### Changed
- Alinhamento com a arquitetura **PFM Core Banking V3.0 (Production-Ready FinOps & Multi-Cloud)**.

### Security
- Aplicação estrita de políticas Zero-Trust (OIDC sem chaves estáticas, Trivy/Semgrep/Gitleaks gates e isolamento por tenant).

### Infrastructure
- Instrumentação OpenTelemetry Go SDK (OTLP) e cobertura de testes $\ge 95\%$.

---

## [0.1.0] - 2026-11-15

### Added
- Estrutura inicial do repositório `pfm-ingestion-bff-go`, pipelines GitHub Actions e integração ao ecossistema Gitflow `Sorobanerp`.
