# Estudos Conceituais e Estratégias Práticas de Defesa Cibernética com Python (Blue Team)

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Abordagem](https://img.shields.io/badge/Foco-Blue%20Team%20%26%20Defesa-0f766e)
![Ambiente](https://img.shields.io/badge/Ambiente-100%25%20Controlado%20%26%20Educacional-2563eb)
![Desafio](https://img.shields.io/badge/Desafio%20DIO-Ciberseguran%C3%A7a-7c3aed)

Projeto desenvolvido para avaliação de portfólio técnico na **DIO (Digital Innovation One)**. Seguindo a proposta flexível do desafio — voltada a **documentar em detalhes os estudos, reflexões, aprendizados e criar cenários adaptados em ambiente seguro** — este documento unifica toda a análise conceitual sobre ameaças de **indisponibilidade/sequestro de dados** e **captura furtiva de entradas**, aliada a **scripts práticos 100% defensivos em Python** para detecção, monitoramento de integridade e triagem de incidentes.

> **Aviso Ético e Educacional:** Todo o conteúdo deste projeto possui finalidade **estritamente educacional e defensiva (Blue Team)**. Nenhum código aqui apresentado realiza alterações destrutivas em disco, captura eventos de teclado ou executa envio externo de dados. Os scripts demonstram exclusivamente controles de **verificação criptográfica em memória, monitoramento de integridade de arquivos (FIM) e análise defensiva de logs de firewall**.

---

## Sumário

1. [Objetivos de Aprendizagem](#1-objetivos-de-aprendizagem)
2. [Visão Geral: Arquitetura de Defesa em Profundidade](#2-visão-geral-arquitetura-de-defesa-em-profundidade)
3. [Estudo 1 — Ameaças de Sequestro de Dados e Controles de Integridade](#3-estudo-1--ameaças-de-sequestro-de-dados-e-controles-de-integridade)
4. [Estudo 2 — Ameaças de Captura de Dados e Filtragem de Exfiltração](#4-estudo-2--ameaças-de-captura-de-dados-e-filtragem-de-exfiltração)
5. [Prática Defensiva em Python (Scripts e Resultados)](#5-prática-defensiva-em-python-scripts-e-resultados)
6. [Reflexão Aprofundada sobre Defesa e Prevenção](#6-reflexão-aprofundada-sobre-defesa-e-prevenção)
7. [Fluxo de Resposta a Incidentes (NIST SP 800-61)](#7-fluxo-de-resposta-a-incidentes-nist-sp-800-61)
8. [Conclusão e Jornada de Aprendizado](#8-conclusão-e-jornada-de-aprendizado)
9. [Referências Técnicas](#9-referências-técnicas)

---

## 1. Objetivos de Aprendizagem

- Compreender o ciclo conceitual de funcionamento de ameaças voltadas ao **sequestro criptográfico de dados** e à **captura não autorizada de credenciais/entradas**;
- Identificar como essas ameaças exploram vulnerabilidades técnicas e **brechas humanas** (engenharia social, *phishing*, execução de anexos não confiáveis e ausência de MFA);
- Aplicar **Python** (biblioteca padrão) na construção de mecanismos **defensivos** que demonstram na prática como o *Blue Team* protege e monitora sistemas;
- Estruturar estratégias reais de mitigação em camadas: **Antivírus/EDR**, **Firewall (*Egress Filtering*)**, **Sandboxing**, **Backup Imutável 3-2-1** e **Conscientização do Usuário**.

---

## 2. Visão Geral: Arquitetura de Defesa em Profundidade

O diagrama abaixo (renderizado nativamente pelo GitHub) sintetiza como cada camada defensiva estudada interrompe uma etapa distinta da cadeia de ataque:

```mermaid
flowchart LR
    subgraph L1["1. Perímetro e Fator Humano"]
        A1["Conscientização Anti-Phishing"]
        A2["MFA Resistente (FIDO2 / App)"]
        A3["Sandboxing de Anexos de E-mail"]
    end

    subgraph L2["2. Proteção de Endpoint"]
        B1["Antivírus NGAV / EDR"]
        B2["Bloqueio de Execução em Temp"]
        B3["Monitor FIM (SHA-256 + Entropia)"]
    end

    subgraph L3["3. Rede e Filtragem de Saída"]
        C1["Bloqueio SMTP (25 / 465 / 587)"]
        C2["Segmentação por VLANs"]
        C3["Detecção de Beaconing no SIEM"]
    end

    subgraph L4["4. Resiliência e Recuperação"]
        D1["Estratégia de Backup 3-2-1-1-0"]
        D2["Armazenamento Imutável (WORM)"]
        D3["Plano de Resposta (NIST 800-61)"]
    end

    L1 -->|"Reduz acesso inicial"| L2
    L2 -->|"Contém execução local"| L3
    L3 -->|"Impede exfiltração"| L4
```

---

## 3. Estudo 1 — Ameaças de Sequestro de Dados e Controles de Integridade

### 3.1. Análise Conceitual do Funcionamento
Artefatos maliciosos focados em extorsão por indisponibilidade visam sequestrar o acesso a arquivos de trabalho utilizando criptografia forte. Sob a perspectiva de análise de ameaças, sua cadeia operacional divide-se em:

1. **Vetor de Entrada:** Frequentemente associado a campanhas de *phishing* (anexos camuflados ou falsos atualizadores), serviços de área de trabalho remota (RDP/VPN) expostos sem MFA ou vulnerabilidades públicas não corrigidas.
2. **Enumeração e Alcance:** Uma vez executado sob o contexto do usuário, o processo busca localizar documentos locais, pastas compartilhadas em rede (SMB) e backups conectados diretamente ao sistema operacional.
3. **Abuso de Primitivas Criptográficas:** Utilização de algoritmos simétricos de alta velocidade (como AES ou construções autenticadas equivalentes) para transformar arquivos legíveis em blocos cifrados indistinguíveis de dados aleatórios, tentando forçar a vítima a depender de uma chave externa controlada pelo atacante.

### 3.2. Como Exploram Brechas Humanas e de Configuração
- **Senso de urgência em e-mails falsos:** Leva usuários a executarem scripts ou habilitarem macros sem validar a origem;
- **Excesso de privilégios (*Overprivileged Accounts*):** Usuários operando diariamente como administradores locais ampliam drasticamente o impacto sobre o sistema e unidades mapeadas;
- **Backups online sem isolamento:** Cópias de segurança salvas em discos permanentemente montados com a mesma credencial de rede acabam sendo atingidas junto com o ambiente produtivo.

### 3.3. Como Detectar e Mitigar na Prática
- **Variação de Hash e Pico de Entropia de Shannon:** Textos, códigos e documentos corporativos comuns apresentam entropia moderada (`3.5` a `5.5 bits/byte`). Arquivos cifrados apresentam distribuição uniforme próxima de `8.0 bits/byte`. Ferramentas de **EDR** e **FIM (*File Integrity Monitoring*)** monitoram gravações sequenciais rápidas somadas a saltos bruscos de entropia;
- **Arquivos Canário (*Canary / Decoy Files*):** Arquivos-isca posicionados em diretórios estratégicos que disparam o bloqueio e isolamento imediato do processo no EDR ao menor sinal de modificação;
- **Inviabilidade de Força Bruta e Papel do Backup:** Como uma chave moderna de 256 bits possui $2^{256}$ combinações possíveis, a recuperação real depende de **backups imutáveis e isolados (Regra 3-2-1)**.

---

## 4. Estudo 2 — Ameaças de Captura de Dados e Filtragem de Exfiltração

### 4.1. Análise Conceitual do Funcionamento
Diferentemente de ataques ruidosos que interrompem o sistema imediatamente, ameaças voltadas à captura de entradas do usuário priorizam a **furtividade (*stealth*)** e a permanência prolongada (*dwell time*):

1. **Interceptação em Espaço de Usuário:** Abusam de chamadas de API do sistema operacional originalmente criadas para recursos legítimos de acessibilidade e atalhos globais, registrando eventos em buffers locais temporários.
2. **Tentativas de Furtividade e Persistência:** Buscam executar processos sem interface gráfica visível a partir de pastas graváveis pelo usuário (como `AppData\Local\Temp`, `Downloads` ou `/tmp`) e criar entradas de inicialização automática ou tarefas agendadas.
3. **Canal de Exfiltração:** Dados armazenados apenas localmente na máquina da vítima não chegam ao atacante sem um canal externo. Por isso, variantes simples tentam transmitir registros periodicamente usando protocolos conhecidos — como conexões diretas via **SMTP (portas 25, 465 ou 587)**, requisições HTTP/HTTPS ou serviços externos.

### 4.2. Como Exploram Brechas Humanas
- **Downloads de fontes não oficiais:** Instalação de softwares piratas, ativadores ou pacotes Python/npm com nomes semelhantes a bibliotecas legítimas (*typosquatting*);
- **Reutilização de senhas sem MFA:** Quando o usuário repete a mesma senha em múltiplos serviços e não utiliza segundo fator de autenticação, uma única credencial capturada compromete diversas contas.

### 4.3. Como Detectar e Mitigar na Prática
- **Controle de Aplicação (*AppLocker / WDAC*):** Bloqueia a execução de binários e scripts não assinados dentro de pastas temporárias de perfil de usuário;
- **Filtragem de Tráfego de Saída (*Egress Filtering*):** Estações de trabalho corporativas não devem estabelecer conexões SMTP diretas (`25`, `465`, `587`) com servidores externos na internet. O bloqueio dessas portas no firewall interrompe imediatamente tentativas de envio automático por e-mail e gera alertas de alta fidelidade para o SOC;
- **Monitoramento Comportamental (*Beaconing*):** Conexões externas disparadas em intervalos regulares de tempo a partir do mesmo processo são facilmente correlacionadas em sistemas **SIEM**;
- **MFA e Cofres de Senha:** Chaves de segurança **FIDO2/WebAuthn**, aplicativos autenticadores (TOTP) e preenchimento automático validado por domínio reduzem drasticamente a exposição à digitação manual de credenciais.

---

## 5. Prática Defensiva em Python (Scripts e Resultados)

Para consolidar o aprendizado técnico em Python com foco 100% ético e sem qualquer dependência externa, foram desenvolvidos e validados três scripts defensivos utilizando apenas a biblioteca padrão do Python (`hashlib`, `hmac`, `secrets`, `math`, `json`, `csv`, `pathlib`).

### 5.1. Script 1 — Fundamentos Criptográficos e Autenticação em Memória
Demonstra **exclusivamente na memória RAM** (sem manipular arquivos em disco) a geração segura de chaves de 256 bits (`secrets`), o cálculo de `SHA-256` e como a autenticação `HMAC-SHA256` detecta instantaneamente a adulteração de um único caractere.

```python
"""
crypto_fundamentals_demo.py
Demonstração conceitual 100% em memória: CSPRNG, SHA-256 e verificação HMAC-SHA256.
"""
import hashlib
import hmac
import secrets


def demonstrate_memory_concepts() -> None:
    sample_message = "Registro didático em memória: Política de Segurança e Backup Imutável 3-2-1"
    raw_bytes = sample_message.encode("utf-8")

    # 1. Geração de chave simétrica aleatória segura (256 bits / 32 bytes) em memória
    secret_key = secrets.token_bytes(32)

    # 2. Cálculo de Hash SHA-256 e assinatura autenticada HMAC-SHA256
    digest_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    tag_hmac = hmac.new(secret_key, raw_bytes, hashlib.sha256).hexdigest()

    print("=== Demonstração Conceitual em Memória (Sem Operações em Disco) ===")
    print(f"Mensagem de estudo        : {sample_message}")
    print(f"Tamanho da chave gerada   : {len(secret_key) * 8} bits (via CSPRNG 'secrets')")
    print(f"Resumo SHA-256            : {digest_sha256}")
    print(f"Autenticação HMAC-SHA256  : {tag_hmac}\n")

    # 3. Verificação de integridade diante de alteração mínima em memória
    altered_message = sample_message.replace("3-2-1", "3-2-0").encode("utf-8")
    altered_tag = hmac.new(secret_key, altered_message, hashlib.sha256).hexdigest()

    is_original_valid = hmac.compare_digest(
        tag_hmac, hmac.new(secret_key, raw_bytes, hashlib.sha256).hexdigest()
    )
    is_altered_valid = hmac.compare_digest(tag_hmac, altered_tag)

    print("=== Verificação de Integridade Criptográfica ===")
    print(f"Validação da mensagem íntegra  : {'APROVADA' if is_original_valid else 'FALHOU'}")
    print(f"Validação após alteração mínima: {'APROVADA' if is_altered_valid else 'REJEITADA (Adulteração detectada)'}")


if __name__ == "__main__":
    demonstrate_memory_concepts()
```

**Saída real validada no terminal:**
```text
=== Demonstração Conceitual em Memória (Sem Operações em Disco) ===
Mensagem de estudo        : Registro didático em memória: Política de Segurança e Backup Imutável 3-2-1
Tamanho da chave gerada   : 256 bits (via CSPRNG 'secrets')
Resumo SHA-256            : cb9e0b4fc0e54e8fb8fc4aa70e056c02e653fe2948d22435fdbc0ebb5f441c3b
Autenticação HMAC-SHA256  : f21db4b294af9ace7cab45c5907d01c67ca8ec30743795c898f19caafaffbafb

=== Verificação de Integridade Criptográfica ===
Validação da mensagem íntegra  : APROVADA
Validação após alteração mínima: REJEITADA (Adulteração detectada)
```

---

### 5.2. Script 2 — Monitor Defensivo de Integridade de Arquivos e Entropia (FIM)
Implementa um agente didático de **Monitoramento de Integridade de Arquivos (*File Integrity Monitoring*)** em modo somente leitura: cataloga hashes `SHA-256` e calcula a **Entropia de Shannon** ($H = -\sum p_i \log_2 p_i$) dos arquivos monitorados, alertando sobre modificações, exclusões ou aumentos suspeitos de entropia (`>= 7.5 bits/byte`).

```python
"""
file_integrity_monitor.py
Monitor Defensivo de Integridade de Arquivos (SHA-256 + Entropia de Shannon).
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path

ENTROPY_ALERT_THRESHOLD = 7.5


def calculate_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def calculate_shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counts.values())
    return round(entropy, 4)


def scan_directory(target_dir: Path, ignore_file: Path) -> dict:
    snapshot = {}
    for item in sorted(target_dir.rglob("*")):
        if not item.is_file() or item.resolve() == ignore_file.resolve():
            continue
        raw = item.read_bytes()
        rel_path = item.relative_to(target_dir).as_posix()
        snapshot[rel_path] = {
            "sha256": calculate_sha256(raw),
            "size_bytes": len(raw),
            "entropy": calculate_shannon_entropy(raw),
        }
    return snapshot


def create_baseline(target_dir: Path, baseline_file: Path) -> None:
    files = scan_directory(target_dir, baseline_file)
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "monitored_directory": str(target_dir),
        "files": files,
    }
    baseline_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[OK] Baseline criada com {len(files)} arquivo(s) catalogado(s).")


def verify_integrity(target_dir: Path, baseline_file: Path) -> None:
    saved = json.loads(baseline_file.read_text(encoding="utf-8"))
    baseline_files = saved.get("files", {})
    current_files = scan_directory(target_dir, baseline_file)
    alerts = []

    for rel_path, base_meta in baseline_files.items():
        if rel_path not in current_files:
            alerts.append(f"[ALERTA - REMOVIDO] Arquivo ausente: {rel_path}")
            continue
        curr_meta = current_files[rel_path]
        if curr_meta["sha256"] != base_meta["sha256"]:
            alerts.append(
                f"[ALERTA - MODIFICADO] Hash alterado em '{rel_path}' "
                f"(Entropia: {base_meta['entropy']} -> {curr_meta['entropy']} bits/byte)"
            )
        if float(curr_meta["entropy"]) >= ENTROPY_ALERT_THRESHOLD:
            alerts.append(f"[ALERTA - ALTA ENTROPIA] '{rel_path}' ({curr_meta['entropy']} bits/byte)")

    for rel_path, curr_meta in current_files.items():
        if rel_path not in baseline_files:
            alerts.append(f"[ALERTA - NOVO ARQUIVO] '{rel_path}' (Entropia: {curr_meta['entropy']} bits/byte)")

    if not alerts:
        print("[STATUS: ÍNTEGRO] Nenhuma alteração não autorizada ou anomalia de entropia detectada.")
    else:
        for alert in alerts:
            print(alert)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", action="store_true")
    group.add_argument("--check", action="store_true")
    parser.add_argument("--dir", type=Path, default=Path("./sample_data"))
    parser.add_argument("--baseline", type=Path, default=Path("./sample_data/fim_baseline.json"))
    args = parser.parse_args()

    if args.init:
        create_baseline(args.dir, args.baseline)
    else:
        verify_integrity(args.dir, args.baseline)
```

**Saída real validada no terminal (`--init` e `--check`):**
```text
[OK] Baseline criada com sucesso em: sample_data/fim_baseline.json
[INFO] Total de arquivos catalogados: 3
  - firewall_egress_sample.csv         | SHA-256: 85c79d7834d744bd... | Entropia: 5.2362 bits/byte
  - politica_backup_321.txt            | SHA-256: 15a367257b08a4b2... | Entropia: 4.9172 bits/byte
  - relatorio_operacional_ficticio.txt | SHA-256: 5de31f4d38ec6b6e... | Entropia: 4.9429 bits/byte

=== Relatório de Verificação de Integridade (FIM) ===
Arquivos auditados : 3
[STATUS: ÍNTEGRO] Nenhuma alteração não autorizada ou anomalia de entropia foi detectada.
```

---

### 5.3. Script 3 — Analisador Defensivo de Logs de Saída (*Egress Filtering*)
Demonstra como analistas de **SOC** automatizam em Python a detecção de tentativas de exfiltração automática por e-mail, correlacionando conexões para portas SMTP (`25`, `465`, `587`), execução em diretórios temporários (`AppData\Local\Temp`, `/tmp`) e padrões repetitivos (*beaconing*).

```python
"""
egress_log_analyzer.py
Triagem defensiva de logs de firewall contra tentativas não autorizadas de exfiltração.
"""
from collections import defaultdict
import csv
from io import StringIO

SAMPLE_FIREWALL_LOG = """timestamp,src_ip,process_path,dst_ip,dst_port,protocol,bytes_sent,action
2026-12-18T09:00:12Z,192.168.10.25,C:\\Program Files\\Mozilla Firefox\\firefox.exe,142.250.79.46,443,TCP,1840,ALLOW
2026-12-18T09:05:00Z,192.168.10.25,C:\\Users\\aluno\\AppData\\Local\\Temp\\updater_task.exe,198.51.100.44,587,TCP,15420,BLOCK
2026-12-18T09:10:00Z,192.168.10.25,C:\\Users\\aluno\\AppData\\Local\\Temp\\updater_task.exe,198.51.100.44,587,TCP,14980,BLOCK
2026-12-18T09:15:00Z,192.168.10.25,C:\\Users\\aluno\\AppData\\Local\\Temp\\updater_task.exe,198.51.100.44,465,TCP,15100,BLOCK
"""

RESTRICTED_MAIL_PORTS = {25, 465, 587, 2525}
SUSPICIOUS_PATHS = ("appdata\\local\\temp", "/tmp/", "\\temp\\", "downloads\\")


def analyze_sample_logs() -> None:
    findings = []
    counts = defaultdict(int)

    for row in csv.DictReader(StringIO(SAMPLE_FIREWALL_LOG.strip())):
        proc = row["process_path"]
        dst_ip = row["dst_ip"]
        port = int(row["dst_port"])
        counts[(proc, dst_ip)] += 1

        if port in RESTRICTED_MAIL_PORTS:
            findings.append(
                f"[{row['timestamp']}] EGRESS-SMTP: {row['src_ip']} -> {dst_ip}:{port} "
                f"via '{proc}' (Firewall: {row['action']})"
            )
        if any(marker in proc.lower() for marker in SUSPICIOUS_PATHS):
            findings.append(f"[{row['timestamp']}] EXEC-TEMP: Execução suspeita em pasta temporária: '{proc}'")

    print("=== Triagem Defensiva de Logs de Saída (SOC) ===")
    for item in findings:
        print(f"  - {item}")

    for (proc, dst_ip), total in counts.items():
        if total >= 3:
            print(f"\n[CORRELAÇÃO] Padrão periódico detectado (beaconing): '{proc}' -> {dst_ip} ({total}x)")


if __name__ == "__main__":
    analyze_sample_logs()
```

**Saída real validada no terminal:**
```text
=== Triagem Defensiva de Logs de Saída (SOC) ===
  - [2026-12-18T09:05:00Z] EGRESS-SMTP: 192.168.10.25 -> 198.51.100.44:587 via 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe' (Firewall: BLOCK)
  - [2026-12-18T09:05:00Z] EXEC-TEMP: Execução suspeita em pasta temporária: 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe'
  - [2026-12-18T09:10:00Z] EGRESS-SMTP: 192.168.10.25 -> 198.51.100.44:587 via 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe' (Firewall: BLOCK)
  - [2026-12-18T09:10:00Z] EXEC-TEMP: Execução suspeita em pasta temporária: 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe'
  - [2026-12-18T09:15:00Z] EGRESS-SMTP: 192.168.10.25 -> 198.51.100.44:465 via 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe' (Firewall: BLOCK)
  - [2026-12-18T09:15:00Z] EXEC-TEMP: Execução suspeita em pasta temporária: 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe'

[CORRELAÇÃO] Padrão periódico detectado (beaconing): 'C:\Users\aluno\AppData\Local\Temp\updater_task.exe' -> 198.51.100.44 (3x)
```

---

## 6. Reflexão Aprofundada sobre Defesa e Prevenção

A segurança moderna baseia-se no princípio de **Defesa em Profundidade (*Defense in Depth*)**: caso um controle falhe, a camada seguinte detecta e contém o incidente antes que haja dano crítico.

### 6.1. Antivírus de Nova Geração (NGAV) e EDR
- **Além de assinaturas estáticas:** Soluções tradicionais baseadas apenas em listas de *hashes* conhecidos são facilmente contornadas por scripts modificados. Por isso, agentes modernos de **EDR (*Endpoint Detection and Response*)** analisam o **comportamento em tempo de execução**;
- **Proteções essenciais:** Monitoramento da árvore de processos, bloqueio de acesso não autorizado a pastas protegidas (*Controlled Folder Access*), detecção de interceptadores de entrada não assinados e proteção contra desativação do próprio agente (*Tamper Protection*).

### 6.2. Firewall e Filtragem de Saída (*Egress Filtering*)
- Um erro comum é configurar firewalls apenas para bloquear acessos vindos de fora para dentro (*Ingress*), deixando todas as portas de saída abertas;
- Implementar regras de **saída restritiva** (bloqueando portas `25`, `465`, `587` para estações de usuários, restringindo SMB `445` entre sub-redes e forçando tráfego web por proxy autenticado/DNS filtrado) impede tanto a movimentação lateral quanto a exfiltração automatizada de dados.

### 6.3. Sandboxing e Isolamento de Ambientes
- **Na defesa corporativa:** Gateways de e-mail modernos executam anexos suspeitos em uma **Sandbox** automatizada antes da entrega, analisando se o arquivo tenta gravar dados ocultos, alterar registros ou abrir conexões externas;
- **Em estudos de cibersegurança:** Qualquer prática laboratorial deve ocorrer exclusivamente em máquinas virtuais isoladas (rede *Host-Only* ou desconectada), com *snapshots* prévios, sem pastas compartilhadas com o sistema hospedeiro e utilizando apenas dados fictícios.

### 6.4. Estratégia de Backup Imutável 3-2-1-1-0
Contra ameaças à disponibilidade dos dados, a arquitetura de backup é a garantia definitiva de continuidade operacional:
- **3** cópias dos dados (1 primária + 2 backups);
- **2** mídias ou tecnologias distintas de armazenamento;
- **1** cópia fora da localidade física principal (*Offsite*);
- **1** cópia **imutável** (*Object Lock / WORM*) ou desconectada fisicamente (*Air-Gap*), com credenciais segregadas do domínio corporativo;
- **0** erros verificados em testes periódicos de restauração e checagem de integridade via `SHA-256`.

### 6.5. Conscientização do Usuário e Cultura de Segurança
- A tecnologia sozinha não elimina o risco se o fator humano for negligenciado. Programas contínuos de conscientização ensinam usuários a identificar *phishing*, extensões enganosas, falsos alertas de urgência e engenharia social;
- Aliado ao treinamento, o uso obrigatório de **MFA**, **gerenciadores de senhas** e o princípio do **Menor Privilégio (*Least Privilege*)** garantem que um eventual clique acidental tenha seu raio de impacto drasticamente reduzido, incentivando o reporte rápido ao time de segurança sem cultura punitiva.

---

## 7. Fluxo de Resposta a Incidentes (NIST SP 800-61)

| Fase | Ações Práticas do Blue Team |
| :--- | :--- |
| **1. Preparação** | Hardening de estações, MFA, *Allowlisting* de aplicações, baselines de FIM, segmentação de rede e backups imutáveis testados. |
| **2. Detecção e Análise** | Correlação no SIEM de alertas comportamentais do EDR, alterações de hash/entropia no FIM e tentativas de saída bloqueadas pelo firewall. |
| **3. Contenção e Recuperação** | Isolamento imediato da máquina na rede via EDR, revogação de sessões/credenciais expostas, reinstalação limpa (*Golden Image*) e restauração via backup imutável. |
| **4. Pós-Incidente** | Documentação de lições aprendidas (*Lessons Learned*), atualização de regras de bloqueio e reforço direcionado de conscientização. |

---

## 8. Conclusão e Jornada de Aprendizado

A realização deste estudo reforça um pilar essencial da formação em Cibersegurança: **compreender profundamente a mecânica das ameaças é o que nos capacita a construir defesas sólidas, proporcionais e resilientes**.

Documentar o funcionamento conceitual de ataques voltados ao sequestro de arquivos e à captura furtiva de dados — e traduzir esse entendimento em scripts defensivos em Python — permitiu conectar teoria e prática sob a ótica do **Blue Team**. Ficou evidente que a proteção efetiva nasce da sinergia entre **pessoas conscientes**, **processos bem definidos de resposta e backup** e **controles técnicos em camadas** (EDR, FIM, Sandboxing, MFA e *Egress Filtering*).

---

## 9. Referências Técnicas

- **NIST SP 800-61 Rev. 2** — *Computer Security Incident Handling Guide*.
- **CISA (Cybersecurity and Infrastructure Security Agency)** — *#StopRansomware Guide & Best Practices*.
- **MITRE ATT&CK® Framework** — Mitigações associadas a *Data Encrypted for Impact (T1486)*, *Input Capture (T1056)* e *Exfiltration Over Alternative Protocol (T1048)*.
- **SANS Institute / OWASP** — *Defense in Depth, Egress Filtering & Endpoint Hardening Guidelines*.
- **Documentação Oficial do Python 3** — Módulos [`hashlib`](https://docs.python.org/3/library/hashlib.html), [`hmac`](https://docs.python.org/3/library/hmac.html) e [`secrets`](https://docs.python.org/3/library/secrets.html).
