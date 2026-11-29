# 🛰️ Incident Response & CTF Technical Report — Operazione SAT-LEO-04

![Status](https://img.shields.io/badge/Challenge_Risolte-17%2F18-brightgreen)
![Event](https://img.shields.io/badge/Hackathon-New_Space_Economy_2026-blue)
![Framework](https://img.shields.io/badge/Compliance-NIS2_%7C_GDPR-orange)
![Organizer](https://img.shields.io/badge/Challenge_by-EPICODE-darkred)

**Team:** Team 1  
**Componenti gruppo:** *(Inserisci qui i nomi dei membri del team)*  
**Data:** 26 Novembre 2026  
**Organizzatore Challenge:** [EPICODE](https://www.epicode.com)
📄 **[Scarica il report completo in formato PDF](docs/Hackathon_2026_NSE_git.pdf)**

---

## Indice
- [Baseline Iniziale — Bollettino CSIRT-NSE-2026-B0](#baseline-iniziale--bollettino-csirt-nse-2026-b0)
- [1. Fascia 1 (Easy / Easy-Medium) — Bollettino CSIRT-NSE-2026-B1](#1-fascia-1-easy--easy-medium--bollettino-csirt-nse-2026-b1)
  - [01. Voci dal Perimetro (OSINT Spaziale)](#01-voci-dal-perimetro-osint-spaziale)
  - [02. Telemetria Grezza (Encoding / Decoding)](#02-telemetria-grezza-encoding--decoding)
  - [03. Mappa Orbitale (Steganografia)](#03-mappa-orbitale-steganografia)
  - [04. Dispaccio Cifrato (Crittografia Classica)](#04-dispaccio-cifrato-crittografia-classica)
  - [05. Diagnostica Esposta (Web / Misconfiguration)](#05-diagnostica-esposta-web--misconfiguration)
  - [06. Nodo di Guardia (Linux / Permessi)](#06-nodo-di-guardia-linux--permessi)
  - [[SPECIALE] Capsula alla Deriva Major Tom](#speciale-capsula-alla-deriva-major-tom)
- [2. Fascia 2 (Medium) — Bollettino CSIRT-NSE-2026-B2](#2-fascia-2-medium--bollettino-csirt-nse-2026-b2)
  - [07. Passaggi Cancellati (SQL Injection)](#07-passaggi-cancellati-sql-injection)
  - [08. L'Uomo Invisibile (Forensics / Log Correlation)](#08-luomo-invisibile-forensics--log-correlation)
  - [09. Segnale Fantasma (Network / Packet Analysis)](#09-segnale-fantasma-network--packet-analysis)
  - [10. Identità Forgiata (Autenticazione / Sessioni)](#10-identità-forgiata-autenticazione--sessioni)
  - [11. Endpoint Orfano (API Security)](#11-endpoint-orfano-api-security)
  - [12. Bucket Aperto (Cloud Security)](#12-bucket-aperto-cloud-security)
- [3. Fascia 3 (Hard) — Bollettino CSIRT-NSE-2026-B3](#3-fascia-3-hard--bollettino-csirt-nse-2026-b3)
  - [13. Guardia di Bordo (Reverse Engineering)](#13-guardia-di-bordo-reverse-engineering)
  - [14. Tracce Volatili (Memory Analysis)](#14-tracce-volatili-memory-analysis)
  - [15. Catena degli Eventi (Incident Response / SIEM)](#15-catena-degli-eventi-incident-response--siem)
  - [16. Cavallo di Troia (Firmware / Supply-Chain)](#16-cavallo-di-troia-firmware--supply-chain)
  - [17. Il Mandante (Crittografia Applicata Two-Time Pad)](#17-il-mandante-crittografia-applicata-two-time-pad)

---

## Baseline Iniziale — Bollettino CSIRT-NSE-2026-B0

* **Contesto Operativo:** Allerta anomalia orbitale sul satellite `SAT-LEO-04` registrata alle **08:45 UTC** (variazione d'assetto non programmata di `+4.2°` sull'asse di imbardata).
* **Ipotesi Preliminare:** Guasto hardware ai giroscopi causato da tempesta geomagnetica; i sistemi perimetrali appaiono nominali ma emergono incongruenze nei flussi di telemetria.
* **Impatto e Normativa:** Degrado del 35% nell'osservazione in banda X sul Mediterraneo e rischio perdita di sincronizzazione oraria su 3 Ground Station. Attivazione pre-allerta CSIRT e verifica soglia di incidente significativo ai sensi della **Direttiva NIS2 (D.Lgs. 138/2024)**.

---

## 1. Fascia 1 (Easy / Easy-Medium) — Bollettino CSIRT-NSE-2026-B1

* **Obiettivo Investigativo:** Smentire l'ipotesi del guasto casuale e dimostrare la manipolazione deliberata proveniente dalla rete interna.
* **Esito e Impatto (600 PT):** Cecità Early Warning per 42 minuti, penali SLA pari a **€ 45.000/ora** e attivazione dell'obbligo di pre-notifica ad ACN / NIS2 entro 24 ore.

### 01. Voci dal Perimetro (OSINT Spaziale)
* **Traccia:** Analisi delle fonti aperte e dei repository pubblici collegati al segmento di terra per individuare eventuali fughe di informazioni o configurazioni esposte.
* **Metodologia e Soluzione:** Esaminando la cronologia dei commit sul repository pubblico del progetto satellitare, è stata individuata una revisione non sanitizzata contenente la flag in chiaro (`plaintext`) all'interno dei commenti di configurazione.

### 02. Telemetria Grezza (Encoding / Decoding)
* **Traccia:** Decodificare i pacchetti telemetrici intercettati sul portale `portal.space.lan` per isolare i parametri reali d'assetto del satellite.
* **Metodologia e Soluzione:** Il file `telemetry_beacon_dump.txt` presentava un payload offuscato tramite tre livelli di codifica concatenati (**Base64**, **Hex** e **ROT13**). Seguendo gli indicatori presenti nell'intestazione del dump stesso, sono state applicate le decodifiche inverse in sequenza fino a ottenere la stringa in chiaro.

### 03. Mappa Orbitale (Steganografia)
* **Traccia:** Analizzare la mappa di tracciamento orbitale distribuita dal portale per verificare la presenza di dati nascosti.
* **Metodologia e Soluzione:** L'ispezione dei metadati EXIF e delle stringhe incorporate nel file immagine `satellite_orbit_map.png` (tramite `exiftool` e `strings`) ha rivelato la flag occultata all'interno di un campo commento personalizzato.

### 04. Dispaccio Cifrato (Crittografia Classica)
* **Traccia:** Decifrare il comando di override manuale intercettato tra il centro di controllo e l'uplink per confermare l'intenzionalità della manovra.
* **Metodologia e Soluzione:** Il file `intercepted_transmission.txt` conteneva un messaggio cifrato tramite cifrario polialfabetico di **Vigenère**. Utilizzando la chiave `kepler` (ricavata dai riferimenti operativi della missione), è stato decifrato il dispaccio confermando l'invio deliberato del comando.

### 05. Diagnostica Esposta (Web / Misconfiguration)
* **Traccia:** Ispezionare il nodo diagnostico `http://telemetry-status.space.lan` per accertare lo stato dei filtri di allerta prima della manovra.
* **Metodologia e Soluzione:** Tramite enumerazione delle directory web con DirBuster (o `gobuster`), è stato individuato un endpoint diagnostico non protetto. L'analisi della pagina ha dimostrato la disattivazione manuale dei filtri di allerta telemetrica poco prima delle 08:45 UTC, fornendo inoltre il secondo indizio per la sfida speciale.

### 06. Nodo di Guardia (Linux / Permessi)
* **Traccia:** Accedere al nodo di guardia `http://log-node.space.lan:8080` per individuare l'account responsabile dell'override.
* **Metodologia e Soluzione:** Verificando i privilegi dell'utente tramite `sudo -l`, è emersa la possibilità di eseguire `/bin/cat` con i privilegi del gruppo `auditor` sul file protetto `telemetry_override.log`. La lettura del log ha attribuito l'azione all'operatore `OP-312` restituendo la flag `SPACE{linux_permessi_37bbe8edd982}`.

```bash
sudo -g auditor /bin/cat /var/log/ground_segment/telemetry_override.log