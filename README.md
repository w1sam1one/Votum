# VOTUM

Ett koncept för säkra, digitala röstningsstationer i fysiska vallokaler. Inte internetröstning, inte hemröstning.

> **Status: tidig prototyp för forskning och demonstration. Får inte användas i ett riktigt val.**

## Idén i fyra rader

1. Personalen kontrollerar ID och prickar av väljaren, precis som i dag.
2. Väljaren får ett anonymt aktiveringskort och går in i båset.
3. Väljaren väljer på pekskärm. Enheten skriver ut en valsedel som väljaren läser och lägger i urnan.
4. Pappret är rösten. Den digitala räkningen är snabb och kontrolleras mot pappret.

## Säkerhetsprinciper

- **Valhemlighet:** identitet och röst finns aldrig i samma maskin.
- **Mjukvaruoberoende:** ett fel i koden kan inte ändra resultatet utan att det syns i pappret.
- **Offline:** röstningsenheten har inget nätverk.
- **Öppet:** all kod och dokumentation går att granska.
- **Reservrutin:** går något fel fortsätter röstningen med vanliga valsedlar.

## Innehåll

| Sökväg | Vad |
|---|---|
| [`docs/BESLUT.md`](docs/BESLUT.md) | Arkitekturbeslut och varför |
| [`docs/HOTMODELL.md`](docs/HOTMODELL.md) | Hot och skydd |
| [`docs/OPPNA-FRAGOR.md`](docs/OPPNA-FRAGOR.md) | Det som inte är bestämt än |
| [`votum-core/`](votum-core/) | Kärnan i Rust: kort, röstposter, logg, resultat, kontroll |
| [`legacy/`](legacy/) | Första skissen, sparad som historik |

## Plattform

Debian 13, minimal skrivskyddad avbild, Secure Boot, TPM 2.0, AppArmor. Kärnan skrivs i Rust. Utveckling sker i tre isolerade virtuella maskiner. Se `docs/BESLUT.md`.

## Köra

```
cargo test                    # alla tester, även de som försöker fuska
cargo run --bin votum-demo    # ett litet låtsasval från början till slut
```

Det som finns i v0.1 körs helt i minnet. Det finns ännu inget gränssnitt, ingen utskrift och ingen härdad avbild.

## Säkerhetsproblem

Se [`SECURITY.md`](SECURITY.md).
