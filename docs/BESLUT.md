# VOTUM – arkitekturbeslut (v0.6)

Datum: 2026-12-18, senast ändrat 2026-12-22 (B17–B19). Status: förslag, gäller tills Wisam ändrar dem.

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
- Varje enhet har ett eget nyckelpar som skapas i TPM eller HSM och aldrig lämnar den. Vilka algoritmer: se B14.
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

## B14. Kvantsäkra signaturer: tre algoritmer, alla krävs

**Beslut:** Varje signatur i VOTUM är tre signaturer över samma meddelande, och alla tre måste stämma:

| Algoritm | Standard | Vilar på | Kvantsäker |
|---|---|---|---|
| ML-DSA-87 | FIPS 204 | gitterproblem (Module-LWE) | ja |
| SLH-DSA-SHAKE-256f | FIPS 205 | bara hashfunktionen SHAKE256 | ja |
| ECDSA P-521 med SHA-512 | FIPS 186-5 | elliptiska kurvor | nej |

**Varför:** Kryptering ska vara overkill. ML-DSA-87 och SLH-DSA-256 är de högsta nivåerna i NIST:s standarder (kategori 5, i nivå med AES-256), och ML-DSA-87 är den nivå som NSA kräver i CNSA 2.0. Att kräva alla tre betyder att en förfalskning kräver att gitterproblemet, hashfunktionen och elliptiska kurvor knäcks samtidigt. Om en algoritm eller ett bibliotek visar sig ha ett fel håller de andra två. SLH-DSA är med för att den bara bygger på att hashfunktionen håller, det mest konservativa antagande som finns. Elliptiska kurvor är med för att de är beprövade i decennier. P-521 är den starkaste NIST-kurvan, ungefär 256 bitars klassisk säkerhet. Den valdes framför Ed448, som ger ungefär 224 bitar.

**SLH-DSA i varianten 256f (ändrat 2026-12-21):** 256f och 256s har samma säkerhetsnivå (kategori 5). Skillnaden är bara avvägningen: 256f signerar ungefär nio gånger snabbare men ger större signaturer.

Varje delsignatur täcker också hela den sammansatta publika nyckeln, så att ingen kan klippa ut en delsignatur och sätta ihop den med en annan nyckel. ML-DSA och SLH-DSA körs i slumpade ("hedged") varianter med kontextsträngen `VOTUM/v3`.

**Kostnad (uppmätt i utvecklingsmiljön, release-bygge):**

| | 256s + P-384 (v0.2) | 256f + P-521 (nu) |
|---|---|---|
| Signatur | 34 570 bytes | 54 670 bytes |
| Tid att signera | ca 0,9 s | ca 0,1 s |
| Tid att kontrollera | ca 2 ms | ca 9 ms |
| Publik nyckel | 2 806 bytes | 2 842 bytes |
| Aktiveringskort | 34 794 bytes | 54 894 bytes |

Aktiveringskortet är för stort för en QR-kod (se F1 och F11). En avprickning tar nu ungefär 0,1 s extra i stället för en sekund.

**Bibliotek:** RustCrypto (`ml-dsa`, `slh-dsa`, `p521`). ML-DSA- och SLH-DSA-biblioteken är inte oberoende granskade än (se F11). Det är en av anledningarna till att tre algoritmer krävs samtidigt.

Kod: `votum-core/src/keys.rs`.

## B15. Exporten krypteras och signeras (kuvert)

**Beslut:** Allt som lämnar röstningsenheten (resultat, röstposter, använda kort, logg) krypteras till valnämnden och signeras av enheten innan det skrivs till USB-minnet:

1. **Nyckelutbyte på tre oberoende vägar:** ML-KEM-1024 (FIPS 203, gitter), Classic McEliece 8192128 (felrättande koder, kategori 5) och ECDH P-521 med en engångsnyckel. Alla tre hemligheterna går in i HKDF-SHA-512 tillsammans med allt publikt i kuvertet. För att läsa kuvertet måste alla tre knäckas.
2. **Kryptering i två lager:** AES-256-GCM inuti XChaCha20-Poly1305, med oberoende nycklar. Ett blockchiffer och ett strömchiffer.
3. **Signatur utanpå** med hybridsignaturen i B14. Valnämnden kontrollerar signaturen innan något dekrypteras.
4. Kuvertet är bundet till val, distrikt och enhet. Ett kuvert kan inte lämnas in som ett annat distrikts eller en annan enhets.

**Varför Classic McEliece (tillagt 2026-12-21):** Det är det äldsta kvantsäkra systemet (McEliece 1978) och har klarat över 45 års kryptoanalys. Det bygger på helt annan matematik än ML-KEM, så ett genombrott mot gitter påverkar det inte. NIST valde det inte som standard, men det håller på att standardiseras i ISO och rekommenderas av bland andra tyska BSI. Priset är storleken: valnämndens publika nyckel blir 1,36 MB. Det spelar ingen roll här, eftersom nyckeln bara läggs in i varje enhet en gång före valet och aldrig skickas över nätverk.

**Storlekar (uppmätt):** valnämndens publika kuvertnyckel 1 359 578 bytes, varav 1 357 824 är McEliece. Varje kuvert har ungefär 57 kB fast overhead (mest enhetens signatur). Att skapa ett kuvert tar ca 0,1 s och att öppna det ca 0,08 s. Valnämndens nyckelpar tar ca 0,5 s att skapa.

**Varför:** "Spara nu, knäck senare": den som kopierar ett USB-minne i dag kan spara det tills en kvantdator finns. Röstposterna ska aldrig gå att läsa av fel person, inte heller om 30 år. Med ML-KEM-1024, Classic McEliece och ECDH tillsammans måste alla tre knäckas. Två chifferlager med 256-bitars nycklar ger ungefär 128 bitars säkerhet var även mot Grovers algoritm.

Samtidigt skriver enheten ut det signerade resultatet och loggens slut-hash i klartext för anslaget på dörren (B13). Anslaget innehåller inga röstposter och inga kort. Valnämnden kontrollerar att resultatet i kuvertet är exakt det som sattes upp.

Valnämndens privata nyckel ska delas mellan flera ledamöter så att ingen ensam kan öppna kuverten (F5). Prototypen har den i ett stycke.

Kod: `votum-core/src/kuvert.rs`, `votum-core/src/device.rs`, `votum-core/src/board.rs`.

## B16. Dubbelhash: SHA-512 och SHA3-512

**Beslut:** Allt som hashas (rivkanten på aktiveringskortet, loggkedjan, sammanfattningar av urnan och korten) hashas med både SHA-512 och SHA-3-512, och de två resultaten läggs efter varandra (128 bytes). Kort-id och röstpostnummer är 32 slumpade bytes, och kortets hemlighet är 64 bytes.

**Varför:** För en kollision måste en angripare hitta en kollision i två hashfunktioner med helt olika uppbyggnad samtidigt. Varje halva har 256 bitars motstånd mot förbilder även med Grovers algoritm. SHA-256 (i v0.1) räcker i dag, men overkill är målet.

Resultatet innehåller nu dubbelhashen av hela urnan och alla använda kort. Valnämnden upptäcker därför också om någon byter plats på nummer mellan röstposter, inte bara om siffrorna ändras.

Kod: `votum-core/src/hash.rs`.

## B17. Enheten sparar allt krypterat och glömmer inget vid omstart

**Beslut:** Varje händelse sparas på disken innan enheten svarar. Ett kort är alltså sparat som använt innan väljaren får rösta, och en röst är sparad innan valsedeln skrivs ut.

- **Ny nyckel varje gång.** Hela tillståndet skrivs till en ny fil med en ny slumpad nyckel, i samma två chifferlager som kuvertet (B15). Nyckeln läggs i en *nyckelplats* och ersätter den förra. Det bytet gör ändringen giltig, så ett strömavbrott lämnar aldrig ett halvt tillstånd.
- **Gamla filer går inte att läsa.** Annars kunde två versioner efter varandra jämföras och visa i vilken ordning rösterna lades, vilket är skälet till att ZFS-snapshots ströks i B4. Det går inte heller att lägga tillbaka en gammal fil för att få använda kort att fungera igen.
- **Filstorleken avslöjar inte valet.** Valet sparas som ett nummer, inte som partiets namn.
- **Enheten kan inte börja om.** Finns det redan ett val i lagringen vägrar den starta ett nytt, och en stängd enhet lämnar bara ut samma kuvert igen.
- **Misslyckas en sparning stannar enheten** tills den har startats om.
- **Väljare i båset vid ett avbrott:** sessionen räknas som avbruten, eftersom någon annan kan ha gått in. Kortet är förbrukat och personalen använder reservrutinen.

**Begränsningar:**
- I prototypen är nyckelplatsen en fil. Den som kan kopiera och lägga tillbaka både den och tillståndet kan spela tillbaka tiden, och på ett SSD kan gamla nycklar ligga kvar. På riktig hårdvara ska nyckelplatsen vara TPM:ens skyddade minne.
- Korten ligger i egna filer. Filsystemets tider kan visa när ett kort användes, men inte vad någon röstade på.
- Bryts strömmen mellan sparning och utskrift finns en digital röst utan papper. Då stämmer inte urnkontrollen i B19, och pappret gäller.

Kod: `votum-core/src/storage.rs`, `votum-core/src/device.rs`.

## B18. Valsedeln signeras av valnämnden

**Beslut:** Valnämnden signerar valdefinitionen (val, distrikt och alternativen i ordning) med hybridsignaturen i B14. Enheten startar inte utan en giltig signatur. Hashen av valsedeln ingår i varje aktiveringskort, i resultatet och i kuvertet.

**Varför:** Tidigare jämfördes bara namnet på valet och distriktet. En enhet med fel partilista tog emot kort som vanligt, och felet syntes först efter stängning. Nu avvisar enheten korten direkt om dess valsedel skiljer sig från stationens, även när bara ordningen är en annan.

Kod: `votum-core/src/election.rs`.

## B19. Hela distriktet kontrolleras på en gång

**Beslut:** Valnämnden kontrollerar alla distriktets enheter tillsammans. Kontrollen kräver att varje registrerad enhet har lämnat in exakt ett resultat, att inget kort har använts i mer än en enhet, och att antalet pappersvalsedlar i urnan är lika med antalet digitala röster (B8).

**Varför:** Enheterna är offline och vet inte vad som händer i de andra. Ett kopierat kort kunde därför ge en röst i varje enhet, och kontrollen av en enhet i taget godkände båda. Totalsummorna räcker inte: om en annan väljare hämtar ett kort men aldrig röstar går alla summor ihop.

**Begränsning:** Dubbelröstningen upptäcks efter stängning, den stoppas inte i båset. Då går det inte att se vilken pappersvalsedel som är den extra. För att stoppa den direkt måste kortet bindas till en bestämd enhet när det lämnas ut, eller ligga på ett chip som inte går att kopiera (F1, F12).

Kod: `votum-core/src/board.rs`.

---

## Byggordning

1. Datamodell och hotmodell (dokument).
2. `votum-core` i Rust: aktiveringskort, röstpost, signering, hashkedjad logg, räkning, valnämndens kontroll. Tester. **Klart i v0.1.** Kvantsäker kryptografi (B14–B16). **Klart i v0.2.** Krypterad lagring, signerad valsedel och kontroll av hela distriktet (B17–B19). **Klart i v0.3.**
3. Röstlängdsstation och aktiveringskort (simulerat med fil/QR).
4. Röstningsenhet med pekskärmsgränssnitt och utskrift till PDF.
5. Valnämndsnod: verifiering, räkning, revisionsrapport.
6. Härdad Debian-avbild: Secure Boot, vTPM, dm-verity, AppArmor.
7. Riktig hårdvara.

## Källor

- VotingWorks VxSuite TDP v4: https://docs.voting.works/vxsuite-tdp-v4/
- EAC, VVSG 2.0: https://www.eac.gov/voting-equipment/voluntary-voting-system-guidelines
- Park m.fl., Going from bad to worse: https://doi.org/10.1093/cybsec/tyaa025
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204 (ML-DSA): https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205 (SLH-DSA): https://csrc.nist.gov/pubs/fips/205/final
- Classic McEliece: https://classic.mceliece.org/
- NSA CNSA 2.0: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- ElectionGuard (USENIX Security 2024): https://www.usenix.org/conference/usenixsecurity24/presentation/benaloh
