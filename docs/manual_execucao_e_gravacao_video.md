# Manual Completo de Execução, Gravação de Vídeo e Continuidade (Guia para Novo Chat)

> **Propósito deste documento:** servir como **manual autossuficiente** tanto para o operador/aluno quanto para um **novo chat/assistente de IA** retomar exatamente de onde o projeto parou, subir o laboratório sem erro, resolver travamentos comuns no Windows/Docker e gravar o **vídeo de apresentação sem áudio (somente captura de tela, 5 a 8 minutos)**.

---

## 1. Contexto Rápido do Projeto (Resumo para Novo Chat)

- **Projeto:** `SOC-SIEM` (`open-soc-lab` v0.1.0), ambiente acadêmico completo de **SOC/SIEM 100% Open-Source** cobrindo todas as **4 etapas** (HIDS + NIDS + SIEM + SOAR + Dashboards + Simulação de Ataques + 1-Clique).
- **Estado atual do código:** **100% implementado, provisionado e testado** (**97 testes unitários** passando em `pytest`, `ruff check .` sem erros e `mypy src` em modo `strict` sem erros em 35 arquivos).
- **Regras importantes já aplicadas no repositório (NÃO desfazer):**
  1. **Privacidade / Caminhos relativos:** nenhum arquivo do repositório (`.md`, `.ps1`, `.py`, `.yaml`) deve conter caminhos absolutos da máquina local — use apenas caminhos relativos à raiz do repositório.
  2. **Segurança do host Windows:** `.env` no host mantém `SOCLAB_RESPONSE_DRY_RUN=true` (nunca tocar no firewall físico do Windows). O bloqueio real via `nftables` roda **isolado dentro do container `soclab`**, que compartilha o namespace de rede do container alvo `linux-target` (`network_mode: "service:linux-target"`).
  3. **Higiene Git:** `.env`, `.venv/`, `infra/wazuh-docker/`, `runtime/`, `logs/`, `.pytest_tmp/` e `.coverage` estão no `.gitignore` e não devem ser comitados nem enviados em `.zip`.
  4. **Modo do vídeo:** a apresentação é **individual, sem áudio/microfone (somente tela)**, com duração alvo de **5 a 8 minutos**, para entrega de **código + vídeo**.

---

## 2. Arquitetura e Componentes em Execução

```text
[kali-attacker (172.28.0.200)]
        │  Recon (ICMP/Nmap) / Web SQLi / SSH Brute-Force / Path Traversal
        ▼
[linux-target (172.28.0.20)] ─── Ubuntu 24.04 + Nginx (:80/:8081) + OpenSSH (:22/:2222)
   ├── Suricata 7.0.3 NIDS (eth0 -> /var/log/suricata/eve.json, SIDs 910001-910006)
   └── Wazuh Agent 4.14.8 (auth.log, nginx, eve.json, FIM /etc/soclab-protected, audit.jsonl)
        │  TCP :1514
        ▼
[Wazuh SIEM v4.14.8: wazuh.manager + wazuh.indexer (:9200) + wazuh.dashboard (:443)]
   ├── local_rules.xml (regras 100101-100151; 100150/100151 em nível 4/5 evitam loop!)
   └── <integration> shuffle (dispara em level >= 6)
        │  HTTP POST :5001/api/v1/hooks/...
        ▼
[Shuffle SOAR: shuffle-frontend (:3001), shuffle-backend (:5001), shuffle-orborus, shuffle-opensearch]
   ├── Nó 1 (soclab_decision): POST http://soclab:8080/api/v1/alerts (header X-SOCLAB-TOKEN)
   └── Condição (action == NOTIFY ou BLOCK_IP):
         └── Nó 2 (notify_mailpit): SMTP -> mailpit (:1025 / Webmail :8025)
        │
        ▼
[soclab-1 (FastAPI :8080, network_mode: "service:linux-target", CAP_NET_ADMIN)]
   ├── Política: LOW/MEDIUM -> LOG | HIGH -> NOTIFY | CRITICAL -> BLOCK_IP
   ├── Redes protegidas: 172.28.0.0/25 (protege o SOC; 172.28.0.200 é bloqueável)
   ├── Bloqueio real: nft add rule inet filter input ip saddr 172.28.0.200 drop
   ├── Coleta forense: logs/evidence/<alert_id>.json (HIGH e CRITICAL)
   └── Auditoria: logs/audit.jsonl -> reingerida pelo Wazuh Agent -> Dashboard
```

### 2.1. Os 12 Containers Esperados no `docker ps`
- **Stack Wazuh (`single-node`):** `single-node-wazuh.manager-1`, `single-node-wazuh.indexer-1`, `single-node-wazuh.dashboard-1`.
- **Stack Lab (`soclab`, profile `full`):** `soclab-linux-target-1`, `soclab-soclab-1` `(healthy)`, `soclab-kali-attacker-1`, `soclab-mailpit-1` `(healthy)`, `soclab-shuffle-frontend-1`, `soclab-shuffle-backend-1`, `soclab-shuffle-opensearch-1`, `shuffle-orborus`.
- **Auxiliar interno do Shuffle:** `tenzir-node` (subido automaticamente pelo Shuffle via `docker.sock`; normal aparecer).

### 2.2. URLs, Portas e Credenciais Locais

| Aba | Serviço | URL | Login | Senha / Token |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Alvo Web Nginx** (`linux-target`) | `http://127.0.0.1:8081` | *(público)* | *(sem senha)* |
| **2** | **Mailpit Webmail** (alertas SMTP) | `http://127.0.0.1:8025` | *(sem login)* | *(sem senha)* |
| **3** | **Shuffle SOAR UI** | `http://localhost:3001` | `admin` | `soclab-shuffle-admin` |
| **4** | **Wazuh Dashboard** | `https://localhost` | `admin` | `SecretPassword` |
| — | **SOC Lab FastAPI Swagger** | `http://127.0.0.1:8080/docs` | `X-SOCLAB-TOKEN` | `soclab-dev-token` |
| — | **Wazuh REST API** | `https://127.0.0.1:55000` | `wazuh-wui` | `MyS3cr37P450r.*-` |

---

## 3. Como Subir e Preparar o Ambiente (Passo a Passo)

### Passo 3.1 — Abrir o PowerShell na raiz do repositório e ativar o `.venv`
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
```
*(O prompt passa a exibir `(open-soc-lab)` antes de `PS`.)*

### Passo 3.2 — Testar se o Docker Desktop está respondendo
```powershell
docker ps
```

> **SE `docker ps` OU `up.ps1` TRAVAR em `Checking Docker CLI and daemon...`:**  
> Isso ocorre no Windows quando o backend do Docker Desktop + WSL2 trava após suspensão/hibernação do PC. Destrave **sem perder nenhum dado** executando:
> ```powershell
> Stop-Process -Name "Docker Desktop","com.docker.backend","com.docker.build","docker" -Force -ErrorAction SilentlyContinue
> wsl --shutdown
> ```
> Aguarde 5 segundos, abra o **Docker Desktop** pelo Menu Iniciar, espere a barra inferior ficar verde (`Engine running`, ~20–40s) e teste `docker ps` novamente.

### Passo 3.3 — Subir/Validar o Laboratório e Preparar para Gravação
```powershell
# 1. Garante vm.max_map_count no WSL2, containers de pé, provisionamento e health checks
.\scripts\up.ps1 -SkipBuild

# 2. Desbloqueia o Kali (172.28.0.200), roda stage4 verify --quick e confirma ACCESS: OPEN
.\scripts\demo_video.ps1 -Prepare
```
*(Saída esperada ao final: **`STAGE 4 STATUS: READY`** e **`ACCESS: OPEN (HTTP 200 reachable from attacker)`**.)*

> **Nota:** se for a primeira vez em uma máquina nova (sem imagens construídas), use `.\scripts\up.ps1` (sem `-SkipBuild`).

---

## 4. Preparação das 4 Abas do Navegador (Antes de Apertar REC)

Abra o navegador com exatamente estas **4 abas da esquerda para a direita**:

1. **Aba 1 — Servidor Web Alvo (`http://127.0.0.1:8081`):**
   - Deve exibir: `Open SOC Lab - Monitored Linux Server`.
2. **Aba 2 — Mailpit (`http://127.0.0.1:8025`):**
   - Clique no botão **Delete all** no topo para começar a gravação com a caixa de entrada limpa.
3. **Aba 3 — Shuffle SOAR (`http://localhost:3001`):**
   - Login: `admin` / `soclab-shuffle-admin`.
   - Clique no workflow **`SOC Lab - Wazuh Automated Response`**.
   - **Verificação obrigatória do gatilho Webhook após reinício do Docker:**
     - Olhe o **octógono à esquerda** do círculo `Soclab decision`.
     - Se ele estiver com **borda vermelha**, clique nele $\rightarrow$ no painel lateral direito, clique em **`Start`** (para a borda ficar verde) $\rightarrow$ clique em **`Save`** na barra inferior.
     - *(Se já estiver verde / `Running`, não precisa mexer.)*
4. **Aba 4 — Wazuh Dashboard (`https://localhost`):**
   - Aceite o certificado autoassinado (*Avançado $\rightarrow$ Continuar para localhost*).
   - Login: `admin` / `SecretPassword`.
   - Menu **`≡`** (canto superior esquerdo) $\rightarrow$ **Explore** $\rightarrow$ **Dashboards** $\rightarrow$ **`Open SOC Lab - SOC Overview`**.
   - No canto superior direito, mude o período de tempo para **`Last 15 minutes`**.

---

## 5. Como Gravar o Vídeo Sem Áudio (Passo a Passo da Captura)

O script [`scripts/demo_video.ps1`](../scripts/demo_video.ps1) foi feito especificamente para **vídeo sem microfone**: ele limpa a tela (`Clear-Host`) entre cenas, imprime quadros explicativos legíveis em português antes e depois de cada comando, e pausa esperando **`ENTER`**.

### Antes de apertar REC:
1. Aumente a fonte do PowerShell (`Ctrl + Roda do Mouse`) para que o texto fique grande e legível em 1080p.
2. Execute:
   ```powershell
   .\scripts\demo_video.ps1
   ```
   A **Tela de Abertura** (diagrama da arquitetura + tabela de política) aparecerá limpa e parada.

### Aperte REC e siga esta sequência (espere 4–6s em cada tela para leitura!):

1. **Tela de Abertura (já visível):** aguarde **6–8 segundos** $\rightarrow$ aperte **`ENTER`**.
2. **Cena 1/6 — Estado Inicial (`stage4 verify`, `/ready`, `ACCESS: OPEN`):**
   - Aguarde terminar e espere **4s** no terminal;
   - Mostre a **Aba 1 (Nginx)** por **3s**;
   - Volte ao PowerShell e aperte **`ENTER`**.
3. **Cena 2/6 — Ataque 1: Reconhecimento (`LOW/MEDIUM -> LOG`):**
   - Executa `soclab attack recon`, lista alertas no Suricata, mostra `action: LOG` em `audit.jsonl` e confirma `ACCESS: OPEN`;
   - Espere **5s** no terminal;
   - Mostre a **Aba 2 (Mailpit vazio, sem spam)** por **3s**;
   - Volte ao PowerShell e aperte **`ENTER`**.
4. **Cena 3/6 — Ataque 2: Web SQL Injection (`HIGH -> NOTIFY`):**
   - Executa `soclab attack web`, mostra 2 alertas `HIGH` (defesa em profundidade: Suricata NIDS + Nginx HIDS), `action: NOTIFY` com `evidence_path` e confirma `ACCESS: OPEN`;
   - Espere **4s** no terminal;
   - Vá na **Aba 2 (Mailpit)**, clique no e-mail **`[SOC Lab] HIGH - NOTIFY (172.28.0.200)`** e deixe **5–6s**;
   - Volte ao PowerShell e aperte **`ENTER`**.
5. **Cena 4/6 — Ataque 3: Brute-Force SSH & `/etc/passwd` (`CRITICAL -> BLOCK_IP` Real):**
   - Executa `soclab attack ssh`, mostra **`ACCESS: BLOCKED` (timeout)** e exibe **`ip saddr 172.28.0.200 drop`** no `nftables` do `linux-target`;
   - Espere **5s** no terminal e passe nas **4 abas nesta ordem**:
     1. **Aba 1 (Nginx):** aperte **`F5`** e deixe **4s** *(comprova que apenas o atacante foi bloqueado e o site continua normal no Windows)*.
     2. **Aba 2 (Mailpit):** clique no e-mail **`[SOC Lab] CRITICAL - BLOCK_IP (172.28.0.200)`** (`Executed: True`) e deixe **5–6s**.
     3. **Aba 3 (Shuffle):** clique na aba **`Debug`** (bem no **topo central**, ao lado de `Build`), clique na execução `FINISHED` mais recente e deixe **5–6s**.
     4. **Aba 4 (Wazuh Dashboard):** clique em **`Refresh`** (canto superior direito), espere carregar os gráficos e role devagar até a tabela de **Threat Hunting** no rodapé (**~10s**).
   - Volte ao PowerShell e aperte **`ENTER`**.
6. **Cena 5/6 — Evidência Forense JSON (`logs/evidence/`):**
   - Exibe o resumo compacto e legível do JSON forense capturado no ataque crítico;
   - Aguarde **5–6s** $\rightarrow$ aperte **`ENTER`**.
7. **Cena 6/6 — Rollback (`unblock`) e Testes Automatizados (`97 passed`):**
   - Executa `soclab unblock 172.28.0.200`, exibe a chain `nftables` limpa, confirma **`ACCESS: OPEN`** e roda `pytest -q` (**`97 passed`**);
   - Aguarde **5s** na tela verde final (`DEMONSTRACAO CONCLUIDA COM SUCESSO!`) $\rightarrow$ **aperte STOP na gravação!**

---

## 6. Desligar o Ambiente e Entregar o Trabalho

### Desligar os containers após terminar de gravar
```powershell
.\scripts\down.ps1
```

### Conferir antes de entregar (GitHub ou `.zip`)
- **Validar testes e qualidade (se fizer qualquer alteração):**
  ```powershell
  pytest --basetemp .\.pytest_tmp
  ruff check .
  mypy src
  ```
- **Arquivos/pastas que NÃO devem ir no `.zip` nem no Git:** `.env`, `.venv/`, `infra/wazuh-docker/`, `runtime/`, `logs/`, `.pytest_tmp/`, `.pytest_cache/`, `__pycache__/`, `.mypy_cache/`, `.ruff_cache/`, `.coverage`.
- **Arquivos/pastas que DEVEM ir na entrega:** `README.md`, `compose.yaml`, `Dockerfile`, `pyproject.toml`, `.env.example`, `.gitignore`, `.gitattributes`, `main.py`, `src/`, `tests/`, `scripts/`, `docs/`, `infra/kali-attacker/`, `infra/linux-target/`, `infra/shuffle/`, `infra/wazuh-custom/`, `infra/wazuh-dashboard/`.

---

## 7. Orientações Diretas para o Próximo Chat (Assistente de IA)

Se o usuário iniciar uma nova conversa enviando este manual:
1. **Não reconstrua a arquitetura nem altere regras já validadas** sem necessidade — o projeto já passou integralmente em `pytest` (97 testes), `ruff`, `mypy` e `soclab stage4 verify`.
2. **Objetivo imediato do usuário:** deixar o laboratório no ar, confirmar o gatilho Webhook do Shuffle (borda verde) + 4 abas prontas, acompanhar a gravação do vídeo **sem áudio** via `.\scripts\demo_video.ps1` e, ao final, ajudá-lo a commitar no Git ou empacotar o `.zip` limpo junto com o vídeo.
3. **Se `soclab attack ssh` não disparar bloqueio durante um teste:**
   - Verifique primeiro se o octógono do Webhook no Shuffle está verde (`Running`) ou rode `soclab lab provision` para ressincronizar o webhook e as regras do Wazuh.
   - Verifique se `soclab-soclab-1` está saudável (`Invoke-RestMethod http://127.0.0.1:8080/ready` $\rightarrow$ `dry_run: False`, `adapter: linux-nftables`).
4. **Se precisar consultar mais detalhes do projeto:**
   - Arquitetura técnica detalhada: [`arquitetura_e_detalhes_tecnicos.md`](arquitetura_e_detalhes_tecnicos.md)
   - Referência completa de comandos e troubleshooting: [`guia_de_uso_e_operacao.md`](guia_de_uso_e_operacao.md)
   - Relatórios de cada etapa: [`relatorios-etapas/README.md`](relatorios-etapas/README.md)
