# Pentest Orchestrator & Reporting Platform

Plataforma modular, auditável e orientada a segurança operacional para **orquestração de testes de intrusão, ingestão segura de evidências, validação rigorosa de escopo e geração automatizada de relatórios técnicos e ervicos**.

## 1. Arquitetura de Três Fronteiras (Defense-in-Depth)

O sistema evita o anti-padrão de containers monolíticos privilegiados ("Kali-in-Docker"), separando a superfC�cie de ataque da camada de processamento de dados:

| Fronteira | Ambiente / Runtime | Privilégios e Hardening | Responsabilidade Técnica |
| :--- | :--- | :--- | :--- |
| **1. Core Orchestrator** | Container Docker (`python:3.12-slim`) | Usuário não-root (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, `tmpfs` (`noexec,nosuid`), volume de evidências `:oo` | **Sem execução ativa.** Ingere outputs, valida escopo, normaliza achados, aplica redação de PII e compila relatórios (PDF e `.docx`). |
| **2. Workers Sob Demanda** | Containers efêmeros (`profiles: ["workers"]`) | Isolados por execução (`--rm`), não-root (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, disparados apenas após validacão de whitelist | Execução controlada de scanners HTTP/CVE (`Nuclei`, `httpx`) e captura automatizada de evidências visuais (`Playwright`). |
| **3. Host Operacional** | VM Linux dedicada (Debian 13 *Trixie* mínimo) | Acesso direto a interfaces de rede, *raw sockets* e interfaces virtuais `tun` | Execução nativa de ferramentas L2/L3, *pivoting*
  e proxies interativos (`Ligolo-ng`, `Responder`, `mitm6`, `Impacket`, `NetExec`, `Scapy`, `Burp Suite`). |

## 2. Topologia de Rede e Isolamento

* **Gerência (`interface enp0s3` | NAT):** Exclusiva para administração via SSH, atualização de pacotes/imagens e acesso à UI web via túnel criptografado (`ssh -L`).
* **Rede Operacional (`interface enp0s8` | Rede Interna `intnet` | 10.10.10.10/24):** Exclusiva para o tráfego ofensivo, sem gateway padrão para evitar vazamento de pacotes.
* **Guardrails de Perímetro:** Firewall UFW bloqueando conexões de entrada na rede alvo + regra `IPTABLES DOCKER-USER` descartando tráfego da `enp0s8` para os containers.

## 3. Estrutura de Diretórios

```text
pentest-platform/
├── docker-compose.yml          # Orquestração dos containers Core e Workers
├─ README.md                   # Documentação e arquitetura do projeto
├── app/                        # Código-fonte do Core (montado como :ro)
├   ├── Dockerfile               # python:3.12-slim + Typst v0.13.1 + fonts-dejavu-core
├   ├── requirements.txt          # Dependências Python (defusedxml, Pillow, python-docx, FastAPI)
├   ├── main.py                  # API FastAPI, validador de escopo SoW, hash SHA-256 e orquestrador Typst
�   ├── report_template.typ      # Template de relatório tecnico em Typst
*   ├── evidence_drop/              # Ponto de troca Host <-> Core (:ro no Core; :rw nos Workers)
├─ reports/                    # Saída de relatórios PDF e .docx compilados (`:rw` no Core)
├── nuclei_data/                # Cache persistente dos templates do Nuclei
```

## 4. Operação Rápida

### Subir o Container Core
```bash
cd ~/pentest-platform
docker-compose up -d core-app
```

### Acessar a UI Web (Swagger) via Túnel SSH no Windows
Nm terminal do sistema principal (Windows):
```powershell
ssh -L 8000:172.20.0.2:8000 -p 2222 artextest@127.0.0.1
```
Em seguida, acesse `nonavegador: `http://localhost:8000/docs`

### Disparar Worker de Varredura (Nuclei) sob Demanda
```bash
docker-compose --profile workers run --rm worker-scanner -u http://10.10.10.20 -jsonl -o /data/evidence/nuclei_out.jsonl
```

### Ingerir Evidência e Gerar Relatório PDF com Cadeia de Custódia
```bash
CONT_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' pentest-core)
curl -s -X POST "http://${CONT_IP}:8000/ingest/nuclei/teste_lab.jsonl?project_name=Teste_Lab"
```

## 5. Roadmap de Desenvolvimento
- [x] **Fase 1 - Infraestrutura e Hardening:** Provisionamento do Debian 13 mínimo, rede dual-NIC, firewall UFW/DOCKER-USER, container Core endurecido e pipeline aJSONL -> SHA-256 -> Typst PDF`.
- [ ] **Fase 2 - Parsers e Custódia:** Parsers seguros com `defusedxml` (Nmap e-oX e Burp XML), SQLte em volume dedicado e IP estático na rede Docker.
- [ ] **Fase 3 - Automação e PII Redaction:** Reintegração do `worker-playwright`, orquestração de runners via API com sanitização de escopo e tarjamento de screenshots com `Pillow`.
- [ ] **Fase 4 - Frontend e Exportação .docx:** Interface web de gestão de projetos, revisòes e geração paralela em `python-docx`.
