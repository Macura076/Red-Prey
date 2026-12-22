<div align="center">

# 🩸 Red-Prey

**Ferramenta educacional de reconhecimento de rede · Educational network reconnaissance tool**

![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Nmap](https://img.shields.io/badge/engine-Nmap-4682B4?logo=nmap&logoColor=white)
![Uso](https://img.shields.io/badge/uso-apenas%20autorizado-E11D2A)

</div>

---

## 🇧🇷 Sobre

Red-Prey é uma ferramenta de linha de comando, escrita em Python, para **reconhecimento de rede em ambientes de laboratório e de estudo**. Ela usa o Nmap por baixo para automatizar duas tarefas comuns no início de um pentest:

- **Descoberta de hosts** (ping scan `-sn`) na sua sub-rede `/24`, listando IP, status, hostname e MAC.
- **Varredura de portas** em um alvo, mostrando portas abertas e os serviços detectados.

O IP local é detectado automaticamente para montar a faixa da rede.

## 🇺🇸 About

Red-Prey is a Python command-line tool for **network reconnaissance in lab and learning environments**. It wraps Nmap to automate two common early-stage pentest tasks: host discovery (`-sn` ping scan over your `/24` subnet) and port scanning of a chosen target, reporting open ports and detected services. The local IP is auto-detected to build the network range.

---

## ⚙️ Requisitos · Requirements

- Python 3.8+
- **Nmap** instalado no sistema · Nmap installed on the system
- Pacotes Python · Python packages: `python-nmap`, `pyfiglet`

```bash
# Debian/Ubuntu
sudo apt install nmap
pip install python-nmap pyfiglet
```

## ▶️ Uso · Usage

```bash
python red_prey.py
```

O menu interativo oferece · The interactive menu offers:

1. **Scan**
   - `1` — descoberta de hosts na rede (ping scan) · host discovery
   - `2` — varredura de portas em um alvo · port scan of a target
2. **IP** — mostra o IP local detectado · shows the detected local IP

---

## ⚠️ Aviso legal · Legal notice

Esta ferramenta é para **fins educacionais e de teste autorizado**. Rode-a apenas em redes e sistemas que você **possui** ou para os quais tem **permissão explícita por escrito**. Escanear redes de terceiros sem autorização é ilegal na maioria dos países. O autor não se responsabiliza por uso indevido.

This tool is for **educational and authorized-testing purposes only**. Use it only on networks and systems you **own** or have **explicit written permission** to test. Unauthorized scanning is illegal in most jurisdictions. The author takes no responsibility for misuse.

---

<div align="center">
<sub>Parte dos estudos de segurança ofensiva de <b>Red Viper</b> · Part of <b>Red Viper</b>'s offensive-security studies</sub>
</div>
