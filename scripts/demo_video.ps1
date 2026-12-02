[CmdletBinding()]
param(
    [switch]$Prepare
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $projectRoot

$soclabExe = Join-Path $projectRoot ".venv\Scripts\soclab.exe"
$pytestExe = Join-Path $projectRoot ".venv\Scripts\pytest.exe"
if (-not (Test-Path $soclabExe)) {
    throw "Executavel .venv\Scripts\soclab.exe nao encontrado. Rode 'uv sync' ou '.\scripts\up.ps1' primeiro."
}

function Show-Banner {
    param(
        [string]$Title,
        [string[]]$Lines
    )
    Clear-Host
    Write-Host "==============================================================================" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host "==============================================================================" -ForegroundColor Cyan
    foreach ($line in $Lines) {
        Write-Host "  $line" -ForegroundColor White
    }
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor DarkCyan
}

function Show-Command {
    param([string]$Text)
    Write-Host ""
    Write-Host ">>> $Text" -ForegroundColor Yellow
}

function Show-Takeaway {
    param([string[]]$Lines)
    Write-Host ""
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Green
    foreach ($line in $Lines) {
        Write-Host "  $line" -ForegroundColor Green
    }
    Write-Host "------------------------------------------------------------------------------" -ForegroundColor Green
}

function Wait-Step {
    param([string]$Label = "Pressione ENTER para continuar")
    Write-Host ""
    $null = Read-Host "[$Label]"
}

if ($Prepare.IsPresent) {
    Show-Banner "PREPARACAO ANTES DE GRAVAR O VIDEO (NAO PRECISA GRAVAR ESTA TELA)" @(
        "Garantindo atacante desbloqueado, verificando servicos e conectividade inicial..."
    )

    Show-Command "docker compose --profile full exec -T soclab soclab unblock 172.28.0.200"
    docker compose --profile full exec -T soclab soclab unblock 172.28.0.200 | Out-Null

    Show-Command "soclab stage4 verify --quick"
    & $soclabExe stage4 verify --quick

    Show-Command "soclab attack check"
    & $soclabExe attack check

    Show-Takeaway @(
        "PRONTO PARA GRAVAR! Deixe as 4 abas abertas nesta ordem no navegador:",
        "  Aba 1: http://127.0.0.1:8081  (Servidor Web Alvo Nginx)",
        "  Aba 2: http://127.0.0.1:8025  (Mailpit - clique em 'Delete all' para limpar)",
        "  Aba 3: http://localhost:3001  (Shuffle -> workflow 'SOC Lab - Wazuh Automated Response')",
        "  Aba 4: https://localhost      (Wazuh -> 'Open SOC Lab - SOC Overview' / Last 15 min)",
        "",
        "Depois rode:  .\scripts\demo_video.ps1  -> e aperte REC!"
    )
    exit 0
}

# ============================================================================
# TELA DE ABERTURA (AUTOEXPLICATIVA PARA VIDEO SEM AUDIO)
# ============================================================================
Show-Banner "OPEN SOC LAB - AMBIENTE SOC/SIEM 100% OPEN-SOURCE" @(
    "Camadas integradas em Docker (rede isolada soclab-net 172.28.0.0/24):",
    "",
    "  [Kali Attacker .200] ---> [Linux Target .20: Nginx + SSH + Suricata + Wazuh Agent]",
    "                                         |",
    "                                         v (logs de host + EVE JSON da rede)",
    "                                   [Wazuh SIEM] ---> [Shuffle SOAR] ---> [API FastAPI]",
    "                                                                              |",
    "                                     +--------------------+-------------------+",
    "                                     v                    v                   v",
    "                              [nftables DROP]      [Mailpit E-mail]    [Evidencias +",
    "                           (isolado no container)  (HIGH / CRITICAL)    Auditoria SIEM]",
    "",
    "Politica de resposta automatica da API FastAPI:",
    "  - LOW / MEDIUM -> LOG      (apenas auditoria, sem bloqueio e sem spam)",
    "  - HIGH         -> NOTIFY   (evidencia forense + e-mail, sem bloqueio)",
    "  - CRITICAL     -> BLOCK_IP (bloqueio REAL no nftables + evidencia + e-mail)",
    "  - Seguranca    -> redes internas protegidas (172.28.0.0/25); host Windows em dry-run"
)
Wait-Step "Aguarde ~6s para leitura e pressione ENTER para iniciar a Cena 1/6"

# ============================================================================
# CENA 1/6: Saude do ambiente e estado inicial
# ============================================================================
Show-Banner "CENA 1/6 - VERIFICACAO DO AMBIENTE E ESTADO INICIAL" @(
    "Objetivo: comprovar que todas as camadas (Wazuh, Suricata, Shuffle, Mailpit,",
    "API FastAPI e Dashboard) estao prontas e que o Kali (172.28.0.200) tem acesso OPEN."
)

Show-Command "soclab stage4 verify --quick"
& $soclabExe stage4 verify --quick

Show-Command "Invoke-RestMethod -Uri http://127.0.0.1:8080/ready"
Invoke-RestMethod -Uri "http://127.0.0.1:8080/ready" | Format-Table -AutoSize

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "OBSERVADO: Ambiente READY | API em modo LIVE isolado (linux-nftables) | Kali = OPEN.",
    "NAVEGADOR: Mostre a Aba 1 (Nginx http://127.0.0.1:8081) por ~3s e volte aqui."
)
Wait-Step "Pressione ENTER para a Cena 2/6 (Ataque LOW/MEDIUM -> LOG)"

# ============================================================================
# CENA 2/6: Ataque 1 - Reconhecimento (LOW / MEDIUM -> LOG)
# ============================================================================
Show-Banner "CENA 2/6 - ATAQUE DE RECONHECIMENTO (LOW / MEDIUM -> ACAO: LOG)" @(
    "Acao: Kali executa ICMP ping, port scan Nmap (22, 80, 8080) e sonda HTTP /admin.",
    "Esperado: Suricata detecta, API registra LOG na auditoria, SEM bloqueio e SEM e-mail."
)

Show-Command "soclab attack recon"
& $soclabExe attack recon

Write-Host "`nAguardando 5s para o fluxo Suricata -> Wazuh -> Shuffle -> API..." -ForegroundColor DarkGray
Start-Sleep -Seconds 5

Show-Command "soclab nids alerts --limit 5"
& $soclabExe nids alerts --limit 5

Show-Command "Get-Content .\logs\audit.jsonl -Tail 2"
Get-Content .\logs\audit.jsonl -Tail 2

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "OBSERVADO: Suricata detectou LOW/MEDIUM | API decidiu action=LOG | Kali segue OPEN.",
    "NAVEGADOR: Mostre a Aba 2 (Mailpit vazio, sem spam de e-mail) por ~3s e volte aqui."
)
Wait-Step "Pressione ENTER para a Cena 3/6 (Ataque HIGH -> NOTIFY + Mailpit)"

# ============================================================================
# CENA 3/6: Ataque 2 - Web SQL Injection (HIGH -> NOTIFY + Evidencia + Mailpit)
# ============================================================================
Show-Banner "CENA 3/6 - ATAQUE WEB SQL INJECTION (HIGH -> ACAO: NOTIFY)" @(
    "Acao: Kali envia tentativa de SQL Injection (UNION SELECT) contra o Nginx.",
    "Esperado: Defesa em profundidade (Suricata NIDS + log Nginx HIDS) -> NOTIFY,",
    "coleta de evidencia JSON e envio de e-mail no Mailpit (ainda SEM bloqueio)."
)

Show-Command "soclab attack web"
& $soclabExe attack web

Write-Host "`nAguardando 8s para processamento e envio SMTP ao Mailpit..." -ForegroundColor DarkGray
Start-Sleep -Seconds 8

Show-Command "soclab nids alerts --limit 3 --severity high"
& $soclabExe nids alerts --limit 3 --severity high

Show-Command "Get-Content .\logs\audit.jsonl -Tail 2"
Get-Content .\logs\audit.jsonl -Tail 2

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Takeaway @(
    "OBSERVADO: 2 alertas HIGH (NIDS + HIDS) | action=NOTIFY + evidence_path | Kali = OPEN.",
    "NAVEGADOR: Abra a Aba 2 (Mailpit) e clique no e-mail [HIGH - NOTIFY] (~5s)."
)
Wait-Step "Pressione ENTER para a Cena 4/6 (Ataque CRITICAL -> BLOCK_IP REAL)"

# ============================================================================
# CENA 4/6: Ataque 3 - Brute-Force SSH + Path Traversal (CRITICAL -> BLOCK_IP)
# ============================================================================
Show-Banner "CENA 4/6 - ATAQUE CRITICO: BRUTE-FORCE SSH & /etc/passwd (CRITICAL -> BLOCK_IP)" @(
    "Acao: Kali executa 6 tentativas falhas de SSH + Path Traversal (/etc/passwd).",
    "Esperado: Wazuh eleva para nivel 13 (CRITICAL) -> Shuffle -> API FastAPI aplica",
    "bloqueio REAL no firewall nftables do linux-target (ip saddr 172.28.0.200 drop)."
)

Show-Command "soclab attack ssh"
& $soclabExe attack ssh

Write-Host "`nAguardando 10s para correlacao Wazuh -> Shuffle -> API -> nftables + Mailpit..." -ForegroundColor DarkGray
Start-Sleep -Seconds 10

Show-Command "soclab attack check"
& $soclabExe attack check

Show-Command "docker compose --profile full exec linux-target nft list chain inet filter input"
docker compose --profile full exec linux-target nft list chain inet filter input

Show-Takeaway @(
    "OBSERVADO: Atacante Kali BLOQUEADO (timeout) com regra real DROP no nftables!",
    "NAVEGADOR (mostre ~5s em cada aba):",
    "  1) Aba 1 (Nginx :8081) -> F5: usuario legitimo continua acessando normalmente!",
    "  2) Aba 2 (Mailpit)     -> abrir e-mail [CRITICAL - BLOCK_IP] (Executed: True)",
    "  3) Aba 3 (Shuffle)     -> clicar na aba 'Debug' (topo central) -> execucoes FINISHED",
    "  4) Aba 4 (Wazuh)       -> Refresh no 'Open SOC Lab - SOC Overview' (graficos + SOAR)"
)
Wait-Step "Apos mostrar as 4 abas, pressione ENTER para a Cena 5/6 (Evidencia Forense)"

# ============================================================================
# CENA 5/6: Evidencia Forense JSON
# ============================================================================
Show-Banner "CENA 5/6 - COLETA AUTOMATICA DE EVIDENCIA FORENSE (logs/evidence/)" @(
    "Objetivo: exibir o registro forense salvo em disco pela API FastAPI no momento",
    "do incidente critico (dados do alerta normalizado + decisao aplicada no firewall)."
)

$latestEvidence = Get-ChildItem .\logs\evidence\ -Filter *.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($null -ne $latestEvidence) {
    Show-Command "Resumo da evidencia: logs\evidence\$($latestEvidence.Name)"
    $parsed = Get-Content $latestEvidence.FullName -Raw | ConvertFrom-Json
    $summary = [ordered]@{
        file        = "logs/evidence/$($latestEvidence.Name)"
        captured_at = $parsed.captured_at
        alert       = [ordered]@{
            alert_id     = $parsed.alert.alert_id
            severity     = $parsed.alert.severity
            src_ip       = $parsed.alert.src_ip
            dst_ip       = $parsed.alert.dst_ip
            dst_port     = $parsed.alert.dst_port
            protocol     = $parsed.alert.protocol
            signature_id = $parsed.alert.signature_id
            signature    = $parsed.alert.signature
        }
        response    = $parsed.response
    }
    $summary | ConvertTo-Json -Depth 4
}
else {
    Write-Host "Nenhum arquivo de evidencia encontrado em logs\evidence\." -ForegroundColor Red
}

Show-Takeaway @(
    "OBSERVADO: Evidencia JSON salva automaticamente (alert + response executed=true)."
)
Wait-Step "Aguarde ~5s para leitura e pressione ENTER para a Cena 6/6 (Unblock + Testes)"

# ============================================================================
# CENA 6/6: Rollback (Desbloqueio) e Testes Automatizados
# ============================================================================
Show-Banner "CENA 6/6 - ROLLBACK (DESBLOQUEIO) E TESTES AUTOMATIZADOS" @(
    "Objetivo: simular o analista encerrando o incidente (removendo a regra do nftables),",
    "comprovar o retorno do acesso e executar a suite de 97 testes unitarios (pytest)."
)

Show-Command "docker compose --profile full exec soclab soclab unblock 172.28.0.200"
docker compose --profile full exec soclab soclab unblock 172.28.0.200

Show-Command "docker compose --profile full exec linux-target nft list chain inet filter input"
docker compose --profile full exec linux-target nft list chain inet filter input

Show-Command "soclab attack check"
& $soclabExe attack check

if (Test-Path $pytestExe) {
    Show-Command "pytest --basetemp .\.pytest_tmp -q"
    & $pytestExe --basetemp .\.pytest_tmp -q
}

Show-Takeaway @(
    "DEMONSTRACAO CONCLUIDA COM SUCESSO!",
    "HIDS + NIDS + SIEM + SOAR + Bloqueio Real Isolado + Evidencias + Dashboard + 97 Testes."
)
