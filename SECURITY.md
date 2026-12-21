# Säkerhet

VOTUM är en prototyp och får inte användas i ett riktigt val.

## Rapportera ett säkerhetsproblem

Öppna inte en offentlig issue för ett allvarligt säkerhetsproblem. Använd i stället "Report a vulnerability" under fliken Security i repot (GitHub Private Vulnerability Reporting).

Fel i resonemang, hotmodell eller dokumentation får gärna tas upp öppet som vanliga issues.

## Regler för repot

- Inga nycklar, lösenord eller riktiga personuppgifter i Git. Testdata ska vara påhittad.
- Ingen egen kryptografi. Bara etablerade bibliotek, och kvantsäkra algoritmer används alltid tillsammans med en klassisk (se `docs/BESLUT.md`, B14–B16, och F11).
- Ändringar i `main` går via pull request.
