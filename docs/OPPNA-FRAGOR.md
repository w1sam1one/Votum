# VOTUM – öppna frågor

Varje punkt är tänkt som en egen tråd (GitHub-issue). Tills svar finns gäller det säkraste antagandet, som står under "Antagande".

| # | Fråga | Antagande tills vidare |
|---|---|---|
| F1 | Aktiveringskort: smartkort, QR på papper eller något annat? | Kortet är ca 55 kB med de kvantsäkra signaturerna (B14) och ryms inte i en QR-kod. Fil i prototypen, smartkort eller NFC-bricka med minst 64 kB på riktig hårdvara |
| F2 | Hur ser valsedeln ut (parti, personröst, tre val samtidigt)? | Ett val, ett parti, ingen personröst i första versionen |
| F3 | Vilken skrivare och skanner? | Utskrift till PDF tills flödet fungerar |
| F4 | Tillgänglighet: talstöd, stor text, punktskrift? | Stor text och hög kontrast från start, talstöd senare |
| F5 | Hur delas valnämndens rotnyckel (antal personer, tröskel)? | 3 av 5 |
| F6 | Licens för koden? | Inte vald. Förslag: AGPL-3.0 för kod, CC BY-SA för dokument |
| F7 | Vem granskar utifrån? | Ingen än. Behövs före all extern presentation som "säker" |
| F8 | Ska röstlängdsstationen ingå i VOTUM eller bara ha ett gränssnitt mot den? | Simuleras i prototypen |
| F9 | Vilken riktig hårdvara (TPM, ECC-minne, utan trådlösa kretsar)? | Väntar till steg 7 |
| F10 | Målgrupp för prototypen: valnämnder, inkubatorn eller jobbansökningar? | Styr hur mycket som läggs på gränssnitt kontra dokumentation |
| F11 | Granskade bibliotek för ML-DSA, SLH-DSA, ML-KEM och Classic McEliece? RustCrypto-implementationerna och `classic-mceliece-rust` är inte oberoende granskade, och TPM 2.0 har inte stöd för ML-DSA än | RustCrypto i prototypen, alltid tillsammans med en klassisk algoritm (B14, B15). Byt till en FIPS 140-3-validerad modul (t.ex. AWS-LC) eller en HSM med PQC-stöd före riktig hårdvara |
| F12 | Ska aktiveringskortet bindas till en bestämd enhet när det lämnas ut, så att ett kopierat kort stoppas direkt? Det kräver att personalen väljer bås åt väljaren | Kortet gäller i hela distriktet, och kopior upptäcks av valnämnden (B19) |
