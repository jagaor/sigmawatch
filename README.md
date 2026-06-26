![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md)

# SigmaWatch

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python 3.11](https://img.shields.io/badge/Python-3.11-blue.svg)
![Status: Active](https://img.shields.io/badge/Status-Active-green.svg)

SigmaWatch detecta persistencia en Linux mediante reglas Sigma para cron, systemd, bashrc, at, profile y XDG autostart. Está diseñado para integrarse con SIEMs como Splunk o Elasticsearch, permitiendo la detección temprana de mecanismos de persistencia utilizados por atacantes tras una intrusión.

## Descripción y motivación

La persistencia en Linux es un vector real de post-explotación. Los atacantes, una vez obtenido acceso a un sistema, suelen establecer mecanismos para mantener el acceso incluso después de reinicios o cambios de credenciales. SigmaWatch permite detectar estas técnicas mediante reglas Sigma, un estándar abierto para descripción de reglas de detección, facilitando su exportación a diversos SIEM.

## Arquitectura

```mermaid
flowchart TD
    A[Reglas Sigma YAML] --> B[loader.py]
    B --> C[matcher.py]
    C --> D[reporter.py]
    D --> E[Terminal / SIEM]
    B --> F[converter.py]
    F --> G[SPL / DSL]
```

## Reglas incluidas

| Nombre | Técnica MITRE | Severidad | Vector |
|--------|---------------|-----------|--------|
| Persistence via Cron Job | T1053.003 | Alta | cron |
| Persistence via Systemd Unit | T1543.002 | Alta | systemd |
| Persistence via Bashrc Modification | T1546.004 | Media | bashrc |
| Persistence via At Job | T1053.002 | Media | at |
| Persistence via Profile Modification | T1546.004 | Media | profile |
| Persistence via XDG Autostart | T1546.004 | Media | xdg |

## Instalación

```bash
pip install -r requirements.txt
```

## Uso

### Escaneo de logs

```bash
python src/main.py scan /var/log/auth.log
```

Ejemplo de salida:

```
Line 123: /var/log/auth.log: Persistence via Cron Job detected
```

### Conversión a queries SIEM

```bash
python src/main.py convert --splunk --elasticsearch
```

Esto genera ficheros `.spl` y `.json` con las queries correspondientes.

## MITRE ATT&CK

- **T1053.003**: Scheduled Task/Job: Cron
- **T1543.002**: Create or Modify System Process: Systemd Service
- **T1546.004**: Event Triggered Execution: Unix Shell Configuration Modification
- **T1053.002**: Scheduled Task/Job: At

## Advertencia de uso responsable

SigmaWatch debe utilizarse únicamente en entornos propios o con permiso explícito del propietario. El uso indebido puede violar leyes y normativas.

## Estructura del repositorio

```
.
├── README.md
├── README.en.md
├── LICENSE
├── requirements.txt
├── .gitignore
├── rules/
│   ├── persistence_cron_new_job.yml
│   ├── persistence_systemd_new_unit.yml
│   ├── persistence_bashrc_modified.yml
│   ├── persistence_at_job_created.yml
│   ├── persistence_profile_modified.yml
│   └── persistence_xdg_autostart.yml
├── src/
│   ├── main.py
│   ├── loader.py
│   ├── matcher.py
│   ├── converter.py
│   └── reporter.py
└── tests/
    └── test_main.py
```

## Licencia

MIT License. Copyright (c) 2025 Javier Garrido Ortiz. Ver [LICENSE](LICENSE) para más detalles.