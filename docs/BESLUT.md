# VOTUM – arkitekturbeslut (v0.3)

Datum: 2026-12-18. Status: förslag, gäller tills Wisam ändrar dem.

Regeln bakom varje beslut: **när två alternativ finns väljs det som är säkrast, även om det är långsammare eller svårare att bygga.**

VOTUM är en prototyp för forskning och demonstration. Den får inte användas i ett riktigt val. Det finns inget lagstöd för röstningsmaskiner i svenska allmänna val.

---

## B1. Papper är rösten, maskinen är en penna

**Beslut:** VOTUM blir en *valsedelsskrivare* (ballot marking device). Väljaren väljer på pekskärm, maskinen skriver ut en valsedel med klartext och QR-kod, väljaren läser den och lägger den i urnan. Pappret är den giltiga rösten. Den digitala räkningen är bara en snabb förhandsräkning som kontrolleras mot pappret.

**Varför:** Ett fel eller intrång i mjukvaran får aldrig kunna ändra valresultatet utan att det syns. Det kallas mjukvaruoberoende och är ett krav i den amerikanska standarden VVSG 2.0. Det går bara att nå med papper eller med kryptografisk end-to-end-verifiering, och papper är det enda som en vanlig väljare kan kontrollera själv.

**Ersätter:** "File named XXXXX / VVVVV" och "Mitt VAL" som enda sanning.

## B2. Helt offline, inget nätverk alls

**Beslut:** Röstningsenheten har ingen nätverksutrustning. Inget wifi, Bluetooth, mobilmodem eller ethernet i drift. Resultat flyttas på signerat USB-minne som två personer bär tillsammans.

**Varför:** En enhet utan nätverk kan inte angripas över nätverk. VVSG 2.0 förbjuder både trådlöst och externa nätverk.

**Ersätter:** iPad + WireGuard + central server + Mullvad + BankID. Det spåret läggs ner. En iPad är stängd hårdvara som vi inte kan granska, och en tunnel till en central server är precis den attackyta som air-gap ska ta bort.

## B3. Identitet och röst möts aldrig i samma maskin

**Beslut:** Två skilda stationer.

1. **Röstlängdsstation** (personal): kontrollerar ID, prickar av väljaren, lämnar ut ett anonymt aktiveringskort.
2. **Röstningsenhet** (bås): tar emot kortet, vet bara "en giltig väljare i det här distriktet", inget om vem.

Kortet innehåller ett slumptal och en signatur, inget som går att härleda från personen. Det går att använda en gång.

**Varför:** Valhemligheten ska hålla även om någon får tag på alla filer i efterhand. Det gör den bara om kopplingen aldrig har funnits.

**Ersätter:**
- `SHA512(namn + val)` i `Votum-plan.py`. En hash av namn eller personnummer är inte anonym: det finns så få möjliga värden att vem som helst kan räkna ut alla hashar och slå upp vem som röstade på vad.
- Paketet `030414:1:0101abc$X`, som har födelsedatum och val i samma rad.
- QR-kod från Kivra som krav. Den som saknar Kivra ska också få rösta.

## B4. Operativsystem: Debian stable, minimal, skrivskyddad

**Beslut:** Debian 13, byggd som en färdig avbild med bara de paket som behövs. Rotpartitionen är skrivskyddad och verifieras med dm-verity. Secure Boot med egna nycklar. TPM 2.0 håller enhetens nyckel och släpper den bara om rätt avbild har startat. Ingen root-inloggning. AppArmor på alla VOTUM-processer. Kiosk-läge med en enda app i helskärm.

**Varför Debian och inte något annat:**

| Alternativ | Bedömning |
|---|---|
| **Debian stable** | Valt. Samma bas som VotingWorks VxSuite (Debian 12), ett öppet röstningssystem med certifikat från amerikanska EAC. Långa supporttider, reproducerbara byggen, beprövad kedja Secure Boot → TPM → dm-verity. |
| FreeBSD/OpenBSD | Bra säkerhetsrykte, men sämre stöd för pekskärmar, skrivare och uppmätt uppstart, och ingen känd röstningsreferens att jämföra mot. |
| Fedora | Bra för utveckling, men ny version var sjätte månad. För rörligt för en enhet som ska frysas och granskas. |
| Egen distro | Fler egna fel, ingen som granskar den. En minimal Debian-avbild ger samma lilla attackyta. |
| iPad/Android | Stängd plattform. Kan inte granskas eller byggas om från källkod. |

**ZFS-snapshots per röst stryks.** Snapshots har tidsordning. Tidsordning + röstlängdens ordning = man kan räkna ut vem som röstade på vad. Röster lagras i stället i slumpad ordning utan tidsstämpel.

## B5. Var koden körs under utveckling

**Beslut:** Tre virtuella maskiner i Proxmox i hemlabbet, på ett isolerat nät utan internet (egen brygga utan uplink):

| VM | Roll |
|---|---|
| `votum-rostlangd` | Röstlängdsstation |
| `votum-enhet` | Röstningsenhet |
| `votum-valnamnd` | Verifierar signaturer, räknar, gör revisionsrapport |

Varje VM: Debian 13, UEFI med Secure Boot, virtuell TPM 2.0. Kod skrivs och byggs på Fedora-datorn och flyttas in som signerad avbild. Riktig hårdvara (pekskärm, kvittoskrivare, skanner) kommer först när flödet fungerar i VM.

## B6. Språk: Rust för allt som rör röster

**Beslut:** Rust för kärnan (röstpost, signering, räkning, logg). Python får användas för testverktyg och simuleringar, aldrig i enheten.

**Varför:** Minnesfel är den vanligaste typen av allvarliga säkerhetshål, och Rust tar bort dem vid kompilering. Kostnaden är att Rust tar tid att lära sig. Det säkrare valet vinner enligt regeln ovan.

**Ingen egen kryptografi.** Bara granskade bibliotek.

## B7. Nycklar och signaturer

**Beslut:**
- Varje enhet har ett eget nyckelpar som skapas i TPM och aldrig lämnar den (ECDSA P-256).
- Valnämnden har en rotnyckel som hålls offline och delas mellan flera personer.
- Enheten signerar sin resultatfil. Valnämnden verifierar.
- Loggen är hashkedjad: varje rad innehåller hashen av den förra, så att ingen rad kan tas bort eller ändras obemärkt.

**Ersätter:** En delad, förkonfigurerad AES-nyckel och det fasta värdet `0101abc`. En delad nyckel betyder att en stulen enhet avslöjar alla. Ett fast värde kan spelas in och skickas igen.

## B8. Räkning och revision

**Beslut:** Tre siffror ska alltid stämma: avprickade i röstlängden = utlämnade kort = valsedlar i urnan. Efter valet dras ett slumpurval av pappersvalsedlar och jämförs med den digitala räkningen (riskbegränsande revision). Skiljer det sig gäller pappret.

## B9. Inga kameror med AI i vallokalen

**Beslut:** Stryks. Kameror som kan se väljare eller skärmar hotar valhemligheten mer än de skyddar den. Lampsystemet till personalen (ledig / upptagen / nästa) behålls.

## B10. Öppen källkod, inga hemligheter i repot

**Beslut:** All kod och dokumentation är öppen. Säkerheten får inte bero på att något är hemligt, utom nycklarna. Nycklar, även testnycklar för riktig hårdvara, läggs aldrig i Git.

## B11. Senare steg: end-to-end-verifiering

**Beslut:** ElectionGuard utvärderas först när B1–B8 fungerar. Det körs bredvid pappersflödet, inte i stället för det.

## B12. Aktiveringskortet rivs i två halvor

**Beslut:** Kortet från B3 görs som ett gammalt kinesiskt kontrakt: man stämplar tvärs över mitten och river pappret itu. Väljaren får den ena halvan, personalen behåller talongen. Bara de äkta halvorna passar ihop.

Digitalt: stationen slumpar en hemlighet och delar den i två halvor som var för sig inte säger något. Stämpeln över rivkanten är en hash av hela hemligheten, signerad av stationen. Röstningsenheten kontrollerar signaturen. Efter valet lägger valnämnden ihop varje använt kort med sin talong och ser att de passar.

**Varför:** Det stoppar tre sorters fusk på en gång: hemgjorda kort (saknar stationens stämpel), kort som används två gånger, och talonger som läggs till eller byts ut i efterhand (passar inte mot något använt kort). För att fuska måste någon kontrollera både röstlängdsstationen och röstningsenheten.

Samma princip används fysiskt: enheter och USB-minnen förseglas med ett unikt mönster som fotograferas före transport och jämförs vid ankomst.

**Gäller inte valsedeln.** Väljaren får aldrig behålla något som visar valet. Det vore ett kvitto som gör röstköp och tvång möjligt.

Kod: `votum-core/src/tally.rs`.

## B13. Ingen blockchain, men slut-hashen görs offentlig

**Beslut:** Ingen blockchain. När vallokalen stänger skrivs loggens sista hash och det signerade resultatet ut, sätts upp på dörren och publiceras.

**Varför inte blockchain:**
- Den kräver nätverk mellan många datorer. Det krockar med B2.
- Den skyddar data efter att den skrivits. Den svåra frågan är om det som skrevs var det väljaren menade, och det löser pappret i B1.
- Röster i en offentlig kedja ligger kvar för alltid. Knäcks krypteringen om 20 år är valhemligheten borta i efterhand.
- Forskningen avråder (Park, Specter, Narula, Rivest: "Going from bad to worse", Journal of Cybersecurity 2021).

Det nyttiga med blockchain, att ingen kan ändra historiken obemärkt, ger den hashkedjade loggen i B7 redan. Publiceringen gör att vem som helst kan se att siffrorna inte ändras på vägen till valnämnden.

---

## Byggordning

1. Datamodell och hotmodell (dokument).
2. `votum-core` i Rust: aktiveringskort, röstpost, signering, hashkedjad logg, räkning, valnämndens kontroll. Tester. **Klart i v0.1.**
3. Röstlängdsstation och aktiveringskort (simulerat med fil/QR).
4. Röstningsenhet med pekskärmsgränssnitt och utskrift till PDF.
5. Valnämndsnod: verifiering, räkning, revisionsrapport.
6. Härdad Debian-avbild: Secure Boot, vTPM, dm-verity, AppArmor.
7. Riktig hårdvara.

## Källor

- VotingWorks VxSuite TDP v4: https://docs.voting.works/vxsuite-tdp-v4/
- EAC, VVSG 2.0: https://www.eac.gov/voting-equipment/voluntary-voting-system-guidelines
- Park m.fl., Going from bad to worse: https://doi.org/10.1093/cybsec/tyaa025
- ElectionGuard (USENIX Security 2024): https://www.usenix.org/conference/usenixsecurity24/presentation/benaloh
