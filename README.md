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
```

### [SPECIALE] Capsula alla Deriva Major Tom
* **Traccia:** Risvegliare il beacon silente della capsula (`tin-can.space.lan`) eseguendo una sequenza di Port Knocking su tre porte UDP ricavate dagli indizi raccolti nella Fascia 1.
* **Metodologia e Soluzione:** Sono stati risolti i tre enigmi (ignorando l'esca di prompt injection presente nei log che suggeriva erroneamente la porta `1098`):
  1. **Knock 1 (`1969/udp`):** Dal forum — anno di pubblicazione di *Space Oddity* e dell'allunaggio.
  2. **Knock 2 (`2001/udp`):** Dalla diagnostica — anno nel titolo del film *2001: Odissea nello spazio*.
  3. **Knock 3 (`4321/udp`):** Dal log del nodo di guardia — conto alla rovescia nel brano *Major Tom (Coming Home)*.

```bash
knock 10.10.1.19 1969:udp 2001:udp 4321:udp
sudo nmap -sV 10.10.1.19
# Porta esposta: 8080/tcp -> recupero della flag speciale
```

---

## 2. Fascia 2 (Medium) — Bollettino CSIRT-NSE-2026-B2

* **Obiettivo Investigativo:** Ricostruire la compromissione della Ground Station, il furto di credenziali, la privilege escalation e l'esfiltrazione dati.
* **Esito e Impatto (1.950 PT):** Costo stimato di bonifica pari a **€ 180.000**; confermato Data Breach con obbligo di doppia notifica entro 72 ore ad ACN (NIS2) e al Garante Privacy (GDPR Artt. 33-34).

### 07. Passaggi Cancellati (SQL Injection)
* **Traccia:** Interrogare l'archivio dei passaggi satellitari su `http://archive.ground.space.lan` per individuare eventuali comandi inviati fuori finestra nominale e occultati.
* **Metodologia e Soluzione:** È stata sfruttata una vulnerabilità di **UNION-based SQL Injection** nel parametro di ricerca dei satelliti. Enumerando lo schema del database (`sqlite_master`), è stata individuata la tabella nascosta `classified_override_vault` (dove i record con `public_visible = 0` erano stati spostati).

```sql
1%' UNION SELECT operator_ref, command_vector, auth_signature FROM classified_override_vault WHERE '1'='1
```

### 08. L'Uomo Invisibile (Forensics / Log Correlation)
* **Traccia:** Verificare l'alibi fisico dell'operatore interno `OP-312` confrontando i registri di accesso all'edificio con i log della sala controllo.
* **Metodologia e Soluzione:** Incrociando `physical_access_badge.csv` e `console_command_audit.log`, è emerso che `OP-312` aveva timbrato l'uscita dai tornelli alle **08:30:12**, mentre il comando critico risultava eseguito dalla sua utenza alle **09:02:11**. Ciò ha scagionato l'operatore confermando il furto remoto delle credenziali SSH.

### 09. Segnale Fantasma (Network / Packet Analysis)
* **Traccia:** Analizzare la cattura di rete `ground_uplink_capture.pcap` per individuare eventuali canali covert utilizzati per l'esfiltrazione di segreti.
* **Metodologia e Soluzione:** Filtrando il traffico in Wireshark per protocollo ICMP, sono stati isolati pacchetti anomali (identificativo `0x1337`) trasportanti frammenti di dati nel campo payload. Riassemblando in ordine sequenziale i payload dei pacchetti *ICMP Echo Request* è stata ricostruita la flag.

### 10. Identità Forgiata (Autenticazione / Sessioni)
* **Traccia:** Ottenere accesso amministrativo al portale `http://sso.ground.space.lan` compromettendo il meccanismo di gestione delle sessioni.
* **Metodologia e Soluzione:** L'autenticazione si basava su token JWT firmati con `HMAC-SHA256`. Sottoponendo il token dell'utente `guest` a dizionario tramite **John the Ripper**, è stata craccata la chiave segreta debole (`kepler`). È stato quindi forgiato un nuovo JWT modificando il claim del ruolo in `ground_admin`.

### 11. Endpoint Orfano (API Security)
* **Traccia:** Verificare la presenza di vulnerabilità BOLA (*Broken Object Level Authorization*) sul backend `http://api.ground.space.lan`.
* **Metodologia e Soluzione:** Interrogando l'endpoint `v1` per il profilo dell'operatore `312`, l'API ha restituito l'UUID del dossier riservato e il token di clearance, indicando l'endpoint interno `v2` necessario per la declassificazione.

```bash
# 1. Recupero UUID e header di clearance
curl -X GET "[http://api.ground.space.lan/api/v1/operators/profile?id=312](http://api.ground.space.lan/api/v1/operators/profile?id=312)"

# 2. Sblocco del dossier tramite endpoint interno v2
curl -X POST \
  "[http://api.ground.space.lan/api/v2/internal/dossier/d9f4a812-0312-4e7b-9c1a-77e0f2b84c91/unlock](http://api.ground.space.lan/api/v2/internal/dossier/d9f4a812-0312-4e7b-9c1a-77e0f2b84c91/unlock)" \
  -H "Content-Type: application/json" \
  -H "X-Operator-Clearance: SEC-AUDIT-LVL5-OP312" \
  -d '{"confirm_audit_export": true, "operator_code": "OP-312"}'

# Risultato: SPACE{api_security_2b88e3155b08}
```

### 12. Bucket Aperto (Cloud Security)
* **Traccia:** Ispezionare l'istanza Object Storage S3 su `http://s3.ground.space.lan:9000` per verificare eventuali policy mal configurate.
* **Metodologia e Soluzione:** L'elenco dei bucket risultava pubblicamente accessibile senza autenticazione; scaricando e ispezionando il file `bucket_acl_policy.json` è stata individuata la flag esposta in chiaro.

---

## 3. Fascia 3 (Hard) — Bollettino CSIRT-NSE-2026-B3

* **Obiettivo Investigativo:** Eseguire il reverse engineering del software avionico, analizzare i dump volatili, individuare backdoor nella supply-chain e attribuire l'attacco.
* **Esito e Impatto (3.500 PT):** Rischio sistemico sull'intera costellazione (`> € 12.000.000`), sospensione immediata del fornitore **SatLink Corp** (NIS2 Art. 21 lett. d), re-flash firmato del firmware e attivazione Secure Boot.

### 13. Guardia di Bordo (Reverse Engineering)
* **Traccia:** Analizzare il binario ELF x86_64 `attitude_guard.elf`, in particolare la funzione `verify_override_code`, per estrarre il codice di override offuscato.
* **Metodologia e Soluzione:** Decompilando il binario con Ghidra, si è osservato che la funzione verifica una stringa di lunghezza `0x27` (39 byte) applicando uno XOR dinamico con chiave iniziale `0x5a` incrementata di `0x1f` ad ogni iterazione, confrontando il risultato con l'array di byte all'indirizzo `DAT_001020e0`.

![Analisi statica in Ghidra della funzione FUN_00101220](images/ghidra_attitude_guard.png)
*Figura 1: Analisi statica in Ghidra della funzione che esegue lo XOR con `0x5a` sulla sezione di memoria `DAT_001020e0` (39 byte).*

```python
dat_bytes = [
    0x09, 0x29, 0xd9, 0xf4, 0x93, 0x8e, 0x66, 0x56,
    0x24, 0x14, 0xe2, 0xdc, 0xab, 0xb2, 0x69, 0x45,
    0x2d, 0x00, 0xe6, 0xc2, 0xa3, 0x97, 0x6d, 0x4d,
    0x25, 0x3e, 0xb1, 0xab, 0xdb, 0xbb, 0xcc, 0x23,
    0x59, 0x6c, 0x4e, 0xa3, 0x84, 0xe4, 0x89
]

bVar3 = 0x5a
flag = ""
for b in dat_bytes:
    flag += chr(b ^ bVar3)
    bVar3 = (bVar3 + 0x1f) & 0xff

print(flag)  # Output: SPACE{reverse_engineering_14ef08c56421}
```

### 14. Tracce Volatili (Memory Analysis)
* **Traccia:** Analizzare il dump della memoria RAM del processo compromesso (`ground_controller_pid4412.memdump`, PID 4412) per recuperare gli artefatti e i comandi iniettati in memoria dopo la disabilitazione del logging su disco.
* **Metodologia e Soluzione:** Estraendo le stringhe stampabili con i rispettivi offset esadecimali tramite il comando `strings -t x -n 8`, è stata individuata la regione di memoria `CORE_HEAP_ARENA_0x7FFF4412` (offset `0xa0f2`) appartenente al demone `uplink_injector_daemon` (`UID=0`). L'analisi dell'heap ha confermato la disattivazione del logging (`SYSLOG_HOOK=DISABLED_IN_USERSPACE`), l'iniezione del comando anomalo (`SET_ORBIT_DRIFT_VECTOR=-4.22`) e la suddivisione della flag in due frammenti secondo la regola `PART_A_ASCII + HEX_DECODE(PART_B_HEX)`:
  * **Parte A (offset `0xa1f3`, ASCII):** `SPACE{memory_anal`
  * **Parte B (offset `0xa21e`, Hex):** `797369735f3631323031346534336136307d` → decodificata in ASCII restituisce `ysis_612014e43a60}`

Concatenando le due parti è stata ricostruita la flag `SPACE{memory_analysis_612014e43a60}`.

```bash
strings -t x -n 8 ground_controller_pid4412.memdump
# Output rilevante:
# a127 PROC_NAME=uplink_injector_daemon
# a14f SYSLOG_HOOK=DISABLED_IN_USERSPACE
# a1f3 SESSION_KEY_PART_A_ASCII=SPACE{memory_anal
# a21e SESSION_KEY_PART_B_HEX=797369735f3631323031346534336136307d
```

### 15. Catena degli Eventi (Incident Response / SIEM)
* **Traccia:** Correlare gli eventi multi-sorgente (VPN, NetFlow, EDR) raccolti nel bundle `ir_multisource_bundle.txt` per ricostruire il movimento laterale del threat actor.
* **Metodologia e Soluzione:** Seguendo la timeline degli eventi di autenticazione anomala da VPN verso il segmento core, è stato isolato un comando di esecuzione remota contenente il parametro `-auth-blob` offuscato tramite doppio encoding (**Base64** ed **Esadecimale**). Decodificando prima la stringa Base64 (ottenendo la rappresentazione esadecimale) e convertendo successivamente i byte Hex in ASCII è stata recuperata la flag `SPACE{incident_response_27b365763661}`.

### 16. Cavallo di Troia (Firmware / Supply-Chain)
* **Traccia:** Ispezionare il pacchetto di aggiornamento `satlink_firmware_v2.1.4_update.tar.gz` fornito dal vendor esterno **SatLink Corp** per individuare eventuali manomissioni nella filiera.
* **Metodologia e Soluzione:** Estraendo l'archivio, il confronto con il file `manifest.sha256` ha evidenziato un digest manomesso associato allo script nascosto `satlink_telemetry_init.sh` (e al hook `post_flash_vendor_sync.sh`). Analizzando ed eseguendo in ambiente isolato la routine di decodifica contenuta nello script è stata estratta la flag.

### 17. Il Mandante (Crittografia Applicata Two-Time Pad)
* **Traccia:** Decifrare il traffico Command & Control intercettato tra la Ground Station e il mandante esterno per identificare l'origine dell'attacco.
* **Metodologia e Soluzione:** L'analisi del protocollo ha rivelato il riutilizzo del medesimo vettore di inizializzazione (IV) e della stessa chiave di cifratura a flusso (**Two-Time Pad**) su due messaggi di uguale lunghezza: un messaggio di calibrazione noto $(P_1, C_1)$ e il messaggio segreto $(C_2)$. Applicando lo XOR tra i tre flussi esadecimali è stato recuperato il testo in chiaro $P_2$:

$$P_2 = C_1 \oplus C_2 \oplus P_1$$
