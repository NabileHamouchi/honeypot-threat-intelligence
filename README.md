<p align="center">
  <img src="assets/banniere.svg" alt="Honeypot Threat Intelligence" width="100%">
</p>

# Honeypot Threat Intelligence Platform

Infrastructure complète de détection de menaces SSH avec monitoring SIEM temps réel et automatisation SOC.

![Honeypot](https://img.shields.io/badge/Honeypot-Cowrie-0B1F19?style=flat-square)
![SIEM](https://img.shields.io/badge/SIEM-Splunk-0B1F19?style=flat-square&logo=splunk&logoColor=white)
![Cloud](https://img.shields.io/badge/Cloud-Google%20Cloud-0B1F19?style=flat-square&logo=googlecloud&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-0B1F19?style=flat-square&logo=python&logoColor=white)
![Statut](https://img.shields.io/badge/Statut-Termin%C3%A9-3DDC97?style=flat-square)

---

## Le projet en bref

Projet SOC démontrant la mise en place d'une infrastructure complète de détection et d'analyse de menaces SSH en environnement cloud réel, avec monitoring SIEM, alerting automatisé et toolkit d'automatisation Python.

<p align="center">
  <img src="assets/chiffres-cles.svg" alt="Résultats clés sur 48 heures" width="100%">
</p>

| | |
|---|---|
| **1. Attirer** | Un honeypot Cowrie exposé sur Google Cloud se fait passer pour un serveur SSH vulnérable |
| **2. Collecter** | Chaque tentative de connexion et chaque commande des attaquants est enregistrée |
| **3. Détecter** | Splunk indexe les journaux en temps réel et déclenche des alertes en moins d'une minute |
| **4. Analyser** | Dashboards, investigation et rapport d'incident, avec des scripts Python pour automatiser le tri |

---

## Architecture

<p align="center">
  <img src="screenshots/architecture_lab.png" alt="Architecture du laboratoire" width="100%">
</p>

| Composant | Technologie |
|---|---|
| **Honeypot** | Cowrie (honeypot SSH/Telnet) |
| **SIEM** | Splunk Enterprise et Universal Forwarder |
| **Cloud** | Google Cloud Platform (2 VM) |
| **Scripting** | Python 3 |
| **Alerting** | SPL (Splunk Processing Language) |
| **Visualisation** | Dashboard Splunk (3 panneaux temps réel) |

---

## Résultats (48 h de collecte)

| Métrique | Valeur |
|---|---|
| **Tentatives d'intrusion** | 2 642 captées et analysées |
| **IP malveillantes uniques** | 20+ identifiées |
| **Compromissions réussies** | 110 sessions (environ 4 %) |
| **Incidents détectés** | 18 alertes déclenchées |
| **Temps de détection** | < 1 minute après compromission |
| **Disponibilité** | 99,9 % (48 h de fonctionnement continu) |
| **Latence d'ingestion** | < 30 secondes |

### Dashboard temps réel

<p align="center">
  <img src="screenshots/01_dashboard_complet.png" alt="Dashboard Splunk temps réel" width="100%">
</p>

---

## Alerting temps réel

| Alerte | Sévérité | Condition | Délai |
|---|---|---|---|
| **Brute-Force Attack** | ![HIGH](https://img.shields.io/badge/HIGH-B7791F?style=flat-square) | ≥ 15 tentatives en 10 min | < 1 min |
| **Compromission SSH** | ![CRITICAL](https://img.shields.io/badge/CRITICAL-B42318?style=flat-square) | 3 échecs puis 1 succès | < 1 min |

<details>
<summary><b>Voir la configuration et les alertes déclenchées</b></summary>
<br>

**Configuration de l'alerte**

<img src="screenshots/alerte_configurer.png" alt="Configuration d'une alerte Splunk" width="100%">

**Alertes déclenchées**

<img src="screenshots/03_triggered_alerts.png" alt="Alertes déclenchées dans Splunk" width="100%">

</details>

### Rapport d'incident

Une compromission SSH détectée le 13 février 2026 a fait l'objet d'un rapport d'incident complet : alerte déclenchée, règle SPL, analyse, actions de réponse.

**[Lire le rapport d'incident](reports/rapport_incident_13fev2026.md)**

---

## Composant 2 · SOC Automation Toolkit

En complément du honeypot, j'ai développé un toolkit de 5 scripts Python pour automatiser les tâches répétitives en SOC.

| Script | Rôle | Gain |
|---|---|---|
| `ip_enrichment.py` | Enrichit une IP avec du renseignement sur la menace (AbuseIPDB, IPInfo) | 5 min → 30 s par IP |
| `ioc_extractor.py` | Extrait les IoC d'un texte (IP, URL, domaines, e-mails, empreintes) | 10 min → 10 s |
| `alert_triage.py` | Calcule un score de risque et recommande vrai ou faux positif | 30 min → 2 min par alerte |
| `ir_report_generator.py` | Génère un rapport d'incident prérempli | 1 h → 15 min |
| `bulk_ip_checker.py` | Vérifie la réputation de plus de 100 IP à la fois | 5 h → 5 min |

**[Documentation complète du toolkit](soc-toolkit/README.md)**

---

## Compétences démontrées

| Domaine | Ce que j'ai fait |
|---|---|
| **Infrastructure** | Déploiement multi-VM sur le cloud (GCP), isolation réseau, configuration des services |
| **SIEM** | Configuration complète de Splunk : indexation, parsing, dashboards, alertes SPL |
| **Requêtes SPL** | Agrégations, corrélations, top commands, timechart |
| **Alerting** | Monitoring temps réel, détection en moins d'une minute |
| **Investigation** | Analyse comportementale, extraction d'IoC, documentation structurée |
| **Python** | Automatisation du parsing des journaux, génération de statistiques |
| **Automatisation SOC** | Toolkit de 5 scripts ([voir le toolkit](soc-toolkit/README.md)) |

---

## Structure du projet

```
honeypot-threat-intelligence/
├── README.md
├── requirements.txt
├── assets/                     # Visuels du README
├── scripts/
│   └── analyze_honey.py        # Analyse des journaux JSON de Cowrie
├── screenshots/                # Architecture, dashboard et alertes
├── reports/
│   └── rapport_incident_13fev2026.md
└── soc-toolkit/                # SOC Automation Toolkit
    ├── README.md
    ├── ip_enrichment.py
    ├── ioc_extractor.py
    ├── alert_triage.py
    ├── ir_report_generator.py
    └── bulk_ip_checker.py
```

---

**Auteur** : Nabile Hamouchi · Cybersécurité GRC · Master 2 Cybersécurité et e-Santé, Université Paris Cité<br>
Février 2026

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Nabile%20Hamouchi-0A66C2?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/hamouchi-nabile-935429357/)
