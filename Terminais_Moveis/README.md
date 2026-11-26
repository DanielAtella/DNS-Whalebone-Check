# Whalebone Check — ConsoleLab (Arquitetura Hexagonal)

Ferramenta CLI em Python para auditoria de bloqueio DNS/Whalebone em terminais móveis Android, integrada à API REST oficial do **ConsoleLab (OpenAPI v0.3.0)** e com suporte aos modos locais **ADB** e **Termux**.

## Arquitetura

O projeto utiliza **Arquitetura Hexagonal (Ports & Adapters)** com injeção explícita de dependências (sem monkey-patching global e sem duplicação entre execução local e remota):

```text
ConsoleLab/
├── pyproject.toml
├── .env.example
├── README.md
├── src/whalebone_check/
│   ├── domain/          # Regras puras: BypassRiskEvaluator, BlockingClassifier, SimSlotSelector
│   ├── ports/           # Contratos Protocol: DeviceFarmClient, DeviceBackend, EndpointProber, ReportWriter
│   ├── application/     # Casos de uso: AuditSessionOrchestrator, DevicePreparationService, AppAndChromeAuditService
│   ├── adapters/
│   │   ├── consolelab/  # Integracao REST ConsoleLab v0.3.0 (reservas, adb/shell, adb/screenshot, adb/info)
│   │   ├── android/     # ADBBackend, TermuxBackend, UiXmlParser, PillowEvidenceRenderer
│   │   ├── probing/     # Sondagem DNS/HTTP exclusivamente on-device e alcancabilidade DNS
│   │   ├── reporting/   # JsonCsvReportWriter e ScreenshotOrganizer (screenshots/<MSISDN>/)
│   │   └── config/      # EnvConfigLoader em cascata (.env -> os.environ -> CLI)
│   └── cli/             # Composition Root e entrypoint `whalebone-check`
└── tests/
    ├── unit/            # Testes unitarios 100% offline do dominio
    └── parity/          # Testes de paridade comportamental e contrato OpenAPI
```

## Pré-requisitos

- Python `>= 3.9`
- [uv](https://docs.astral.sh/uv/) instalado

## Configuração (`.env`)

1. Copie o modelo `.env.example` para `.env`:
   ```bash
   cp ConsoleLab/.env.example ConsoleLab/.env
   ```
2. Preencha as credenciais do ConsoleLab (`CONSOLELAB_API_KEY` **ou** `CONSOLELAB_USERNAME` + `CONSOLELAB_PASSWORD`) e os parâmetros obrigatórios de auditoria (`DNS_SERVERS` e `BLOCK_IPS`).
   - O carregador também aceita os aliases `DNS_SERVER`, `BLOCK_IP` e `DOMAINS`.
   - Não existem IPs privados hardcoded no código: `DNS_SERVERS` e `BLOCK_IPS` devem ser informados via `.env` ou flags CLI durante a auditoria.

## Como executar com `uv run`

### 1. Executando de dentro do diretório `ConsoleLab/`

```bash
cd ConsoleLab
```

**Exibir ajuda da CLI:**
```bash
uv run whalebone-check --help
```

**Listar dispositivos Android disponíveis no ConsoleLab:**
```bash
uv run whalebone-check --env-file .env --list-devices
```
*(Se o seu `.env` estiver na raiz do repositório pai, use `--env-file ../.env`)*

**Executar auditoria em um dispositivo específico no ConsoleLab (por `adb_serial` ou `device_id`):**
```bash
uv run whalebone-check \
  --env-file .env \
  --udids <ADB_SERIAL_OU_DEVICE_ID> \
  --target-msisdn +5511999998888 \
  --urls https://example.com,https://malware.test \
  --output-dir output
```

**Executar em múltiplos dispositivos em paralelo (padrão até 4 simultâneos; gera `<msisdn>_<udid>_results_<ts>/` para cada aparelho):**
```bash
uv run whalebone-check \
  --env-file .env \
  --udids <UDID_1>,<UDID_2> \
  --max-workers 4 \
  --output-dir output
```

**Executar com banner visual habilitado (dependência opcional `Pillow`):**
```bash
uv run --extra imaging whalebone-check --env-file .env --udids <ADB_SERIAL_OU_DEVICE_ID>
```

**Executar em modo local via ADB (USB/TCP):**
```bash
uv run whalebone-check \
  --mode adb \
  --serial <ADB_SERIAL> \
  --dns-servers 8.8.8.8 \
  --block-ips <IP_SINKHOLE> \
  --urls https://example.com
```

### 2. Executando a partir da raiz do repositório (`Terminais_Moveis/`)

Use `--project ConsoleLab` para rodar sem sair da raiz (o `.env` da raiz é detectado automaticamente):

```bash
# Listar dispositivos disponiveis
uv run --project ConsoleLab whalebone-check --list-devices

# Rodar auditoria usando as variaveis do .env na raiz
uv run --project ConsoleLab whalebone-check --udids <ADB_SERIAL_OU_DEVICE_ID>

# Se o dispositivo nao reportar nome de APN mas tiver IPv4 e internet ativos
uv run --project ConsoleLab whalebone-check --udids <ADB_SERIAL_OU_DEVICE_ID> --allow-missing-apn
```

## Testes

Rodar toda a suíte unitária e de paridade (100% offline):

```bash
# De dentro de ConsoleLab/
uv run python -m unittest discover -s tests -v

# Ou a partir da raiz do repositorio
uv run --project ConsoleLab python -m unittest discover -s ConsoleLab/tests -v
```

## Artefatos Gerados

Ao final de cada sessão (inclusive em casos de erro/aborte, com restauração garantida de Wi-Fi, Private DNS, SIM, Modo Avião e liberação da reserva no ConsoleLab), o diretório de saída contém:

- `report.json` — relatório completo da sessão (`device`, `private_dns`, `sim_initial`, `sim_actions`, `dns_connectivity`, `apps`, `chrome_urls`, `telemetry.cellular_apn`).
- `report.csv` — visão tabular consolidada por categoria.
- `screenshots/<MSISDN>/` — capturas de tela organizadas pelo MSISDN ativo (incluindo avisos SSL, visualizador de certificados e cards de evidência).
- `ui_dumps/` — dumps XML da hierarquia de tela do Android (quando `--save-ui-dumps` está ativo).
