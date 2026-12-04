# Roteiro de Gravação de Vídeo Sem Áudio (Somente Tela — 5 a 8 min)

Este roteiro é a sua **cola exata de mouse e cliques durante a gravação sem microfone**. Ele acompanha o script [`scripts/demo_video.ps1`](../scripts/demo_video.ps1), que exibe títulos técnicos naturais no terminal (`ETAPA 1/6` a `ETAPA 6/6`) sem expor nenhuma instrução de gravação na tela.

---

## Parte 1 — Preparar ANTES de apertar REC (não grave esta parte)

1. Abra o **PowerShell** na raiz do repositório (`SOC-SIEM`), aumente a fonte (`Ctrl + Roda do Mouse`) para ficar bem legível e rode:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
   .\scripts\up.ps1 -SkipBuild
   .\scripts\demo_video.ps1 -Prepare
   ```
   *(Confirme que no final apareceu `STAGE 4 STATUS: READY` e `ACCESS: OPEN`.)*

2. Abra o **navegador** e deixe estas **4 abas abertas e já logadas**, nesta ordem da esquerda para a direita:
   - **Aba 1 — Alvo Web Nginx:** `http://127.0.0.1:8081` *(deve mostrar `Open SOC Lab - Monitored Linux Server`)*
   - **Aba 2 — Mailpit Webmail:** `http://127.0.0.1:8025` *(clique em **Delete all** no topo para começar com a caixa zerada)*
   - **Aba 3 — Shuffle SOAR:** `http://localhost:3001` (`admin` / `soclab-shuffle-admin`)
     - Entre no workflow **`SOC Lab - Wazuh Automated Response`**;
     - Confira o **octógono à esquerda** de `Soclab decision`: se a borda estiver vermelha, clique nele $\rightarrow$ **`Start`** no painel direito $\rightarrow$ **`Save`** na barra inferior (borda deve ficar verde/`Running`).
   - **Aba 4 — Wazuh Dashboard:** `https://localhost` (`admin` / `SecretPassword`)
     - Menu **`≡` $\rightarrow$ Explore $\rightarrow$ Dashboards $\rightarrow$ `Open SOC Lab - SOC Overview`**;
     - No canto superior direito, deixe selecionado **`Last 15 minutes`**.

3. *(Opcional)* Deixe uma janela do **VS Code** ou prévia de [`README.md`](../README.md) aberta caso queira mostrar rapidamente a estrutura do código antes de iniciar as etapas, ou comece direto pelo PowerShell.

4. No **PowerShell**, limpe o histórico visual com `cls` e rode:
   ```powershell
   .\scripts\demo_video.ps1
   ```
   A tela inicial (**`OPEN SOC LAB - AMBIENTE SOC/SIEM 100% OPEN-SOURCE`**) aparecerá limpa e parada esperando o primeiro **`ENTER`**.

---

## Parte 2 — Sequência Exata Durante a Gravação

> **Regra de ouro para vídeo sem áudio:** como não há narração, **passe o cursor do mouse devagar** por cima dos resultados principais e espere **4 a 6 segundos** em cada tela/aba antes de trocar, para dar tempo de quem assiste ler tudo com calma.

### 1. Abertura — Visão Geral da Arquitetura (PowerShell)
- **Ação:** Aperte **REC** com o PowerShell já mostrando a tela de abertura.
- **Movimento de mouse:** Passe o cursor devagar pelo fluxo da arquitetura (`Kali Attacker -> Linux Target -> Wazuh SIEM -> Shuffle SOAR -> API FastAPI -> nftables / Mailpit / Evidencias`) e pelas 3 regras da política (`LOW/MEDIUM -> LOG`, `HIGH -> NOTIFY`, `CRITICAL -> BLOCK_IP`).
- **Próximo passo:** Aperte **`ENTER`**.

---

### 2. Etapa 1/6 — Verificação do Ambiente e Estado Inicial
- **Aguarde os 3 comandos rodarem** (`stage4 verify --quick`, `/ready` e `attack check`).
- **O que apontar com o mouse no terminal:**
  1. `STAGE 4 STATUS: READY` (todos os serviços em `PASS`);
  2. `dry_run: False` e `adapter: linux-nftables` no `/ready` da API FastAPI;
  3. `ACCESS: OPEN (HTTP 200 reachable from attacker)` no `soclab attack check`.
- **O que mostrar no navegador:**
  - Clique na **Aba 1 (`http://127.0.0.1:8081`)** e deixe visível por alguns segundos para mostrar que o servidor web Nginx alvo está no ar e acessível.
- **Próximo passo:** Volte ao PowerShell e aperte **`ENTER`**.

---

### 3. Etapa 2/6 — Cenário 1: Reconhecimento (`LOW / MEDIUM -> LOG`)
- **Aguarde os comandos rodarem** (`soclab attack recon`, `nids alerts`, `audit.jsonl`, `attack check`).
- **O que apontar com o mouse no terminal:**
  1. Tabela `Open SOC Lab - NIDS Alerts` mostrando alertas `LOW` (ICMP) e `MEDIUM` (`/admin` e `Nmap HTTP Scanner User-Agent`);
  2. Últimas linhas do `logs\audit.jsonl` mostrando `"action": "LOG"` e `"executed": false`;
  3. `soclab attack check` continuando como **`ACCESS: OPEN`**.
- **O que mostrar no navegador:**
  - Clique na **Aba 2 (`Mailpit - http://127.0.0.1:8025`)** e deixe alguns segundos mostrando que a caixa de entrada **continua vazia** (comprova que alertas leves `LOW/MEDIUM` não geram spam de e-mail para o analista).
- **Próximo passo:** Volte ao PowerShell e aperte **`ENTER`**.

---

### 4. Etapa 3/6 — Cenário 2: Web SQL Injection (`HIGH -> NOTIFY`)
- **Aguarde os comandos rodarem** (`soclab attack web`, `nids alerts --severity high`, `audit.jsonl`, `attack check`).
- **O que apontar com o mouse no terminal:**
  1. Alerta `HIGH` (`SOCLAB NIDS SQL Injection Attempt`) detectado pelo Suricata;
  2. Os **2 registros `HIGH`** em `audit.jsonl` (defesa em profundidade: um da rede via Suricata NIDS e outro do host via log do Nginx no Wazuh Agent) com **`"action": "NOTIFY"`** e **`evidence_path`** preenchido;
  3. `soclab attack check` ainda em **`ACCESS: OPEN`** (em severidade `HIGH`, o SOAR coleta prova e notifica sem bloquear o IP).
- **O que mostrar no navegador:**
  - Clique na **Aba 2 (`Mailpit - http://127.0.0.1:8025`)**;
  - **Clique no e-mail `[SOC Lab] HIGH - NOTIFY (172.28.0.200)`** que acabou de chegar e passe o mouse em `Action: NOTIFY`, `Target IP: 172.28.0.200` e `Evidence:`.
- **Próximo passo:** Volte ao PowerShell e aperte **`ENTER`**.

---

### 5. Etapa 4/6 — Cenário 3: Brute-Force SSH & `/etc/passwd` (`CRITICAL -> BLOCK_IP` Real)
- **Aguarde os comandos rodarem** (`soclab attack ssh`, `attack check`, `nft list chain`).
- **O que apontar com o mouse no terminal:**
  1. **`ACCESS: BLOCKED (connection timed out or refused)`** — o atacante Kali não alcança mais o servidor alvo;
  2. **`ip saddr 172.28.0.200 drop`** na saída de `nft list chain inet filter input` — regra real inserida pela API FastAPI no firewall Linux do container alvo.
- **Agora passe pelas 4 abas do navegador nesta ordem:**
  1. **Aba 1 (`Nginx - http://127.0.0.1:8081`):** aperte **`F5`** para recarregar a página $\rightarrow$ mostra que o usuário legítimo no Windows continua acessando o site normalmente enquanto só o IP `172.28.0.200` está bloqueado.
  2. **Aba 2 (`Mailpit - http://127.0.0.1:8025`):** clique no novo e-mail **`[SOC Lab] CRITICAL - BLOCK_IP (172.28.0.200)`** e passe o mouse em **`Action: BLOCK_IP`** e **`Executed: True`**.
  3. **Aba 3 (`Shuffle - http://localhost:3001`):** clique na aba **`Debug`** (bem no topo central, ao lado de `Build`) e clique na execução `FINISHED` mais recente para mostrar o fluxo completo executado (`Wazuh Webhook` $\rightarrow$ `soclab_decision` $\rightarrow$ `notify_mailpit`).
  4. **Aba 4 (`Wazuh Dashboard - https://localhost`):**
     - Clique em **`Refresh`** no canto superior direito;
     - Passe o mouse nos gráficos do topo (`Total de Alertas`, `Alertas por Severidade`, `Eventos por Host / Agente e Origem`, `Tendência Temporal`);
     - Role devagar até a metade/rodapé para mostrar **`Anomalias de Rede (Suricata NIDS)`**, **`Respostas Automatizadas do SOAR`** (`BLOCK_IP`, `NOTIFY`, `LOG`) e a tabela de **`Threat Hunting`**.
- **Próximo passo:** Volte ao PowerShell e aperte **`ENTER`**.

---

### 6. Etapa 5/6 — Evidência Forense JSON (`logs/evidence/`)
- **Permaneça no PowerShell.**
- **O que apontar com o mouse:** passe devagar pelos campos do JSON exibido na tela (`file`, `captured_at`, `severity: "CRITICAL"`, `signature`, e o bloco `response` com `action: "BLOCK_IP"`, `executed: true`, `adapter: "linux-nftables"`).
- **Próximo passo:** Aperte **`ENTER`**.

---

### 7. Etapa 6/6 — Rollback (Desbloqueio) e Testes Automatizados
- **Aguarde os comandos rodarem** (`soclab unblock 172.28.0.200`, `nft list chain`, `attack check` e `pytest`).
- **O que apontar com o mouse no terminal:**
  1. Tabela `Open SOC Lab - Firewall unblock` (`Executed: YES` e `removed ... block rule(s)`);
  2. Chain `inet filter input` limpa novamente;
  3. `soclab attack check` voltando para **`ACCESS: OPEN`**;
  4. **`97 passed`** no `pytest` e o quadro verde **`DEMONSTRACAO CONCLUIDA COM SUCESSO!`**.
- **Finalização:** Deixe ~5 segundos parado na tela final e **aperte STOP na gravação!**

---

## Parte 3 — Checklist Depois da Gravação (Entrega)

1. **Desligue o laboratório quando terminar** para liberar RAM/CPU:
   ```powershell
   .\scripts\down.ps1
   ```
2. **Assista rapidamente ao início e ao fim do vídeo** para conferir resolução e legibilidade.
3. **Se for entregar via `.zip` (ou Git):**
   - **Não inclua:** `.env`, `.venv/`, `infra/wazuh-docker/`, `runtime/`, `logs/`, `.pytest_tmp/`, `.pytest_cache/`, `__pycache__/`, `.mypy_cache/`, `.ruff_cache/`, `.coverage`.
   - **Inclua:** `src/`, `tests/`, `scripts/`, `docs/`, `infra/` (**sem** `infra/wazuh-docker/`), `compose.yaml`, `Dockerfile`, `pyproject.toml`, `.env.example`, `.gitignore`, `.gitattributes`, `main.py` e `README.md`.
