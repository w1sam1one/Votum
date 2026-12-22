# VOTUM – hotmodell (v0.3)

## Vad som ska skyddas

| Tillgång | Krav |
|---|---|
| Valhemligheten | Ingen ska kunna koppla väljare till val, inte heller i efterhand och inte heller en insider. |
| Resultatet | Varje giltig röst räknas en gång, exakt som den lades. |
| En person, en röst | Ingen röstar två gånger, ingen obehörig röstar. |
| Tillgänglighet | Röstningen fortsätter under valdagen även om enheten faller bort. |
| Förtroendet | En väljare utan teknisk kunskap ska kunna förstå varför resultatet stämmer. |

## Angripare

| Angripare | Kan |
|---|---|
| Väljare | Röra pekskärm och kort i båset, utan uppsikt. |
| Valpersonal (insider) | Hantera enheter, kort och USB-minnen. |
| Leverantör/utvecklare | Ändra kod, avbild eller hårdvara före leverans. |
| Yttre angripare | Komma åt enheter under transport och lagring. |
| Främmande stat | Allt ovan, med mycket resurser och lång tid. |

## Hot och skydd

| # | Hot | Skydd | Beslut |
|---|---|---|---|
| H1 | Skadlig kod ändrar röster | Pappersvalsedel som väljaren läser, revision mot papper | B1, B8 |
| H2 | Angrepp över nätverk | Ingen nätverksutrustning | B2 |
| H3 | Någon kopplar väljare till röst via loggar eller ordning | Skilda stationer, anonymt kort, slumpad lagringsordning, inga tidsstämplar på röster | B3, B4 |
| H4 | Hash av personnummer gissas fram | Personuppgifter hashas aldrig in i röstsystemet, kortet bär bara slumptal | B3 |
| H5 | Dubbelröstning | Avprickning i röstlängd, engångskort, avstämning av tre siffror | B3, B8 |
| H6 | Förfalskat aktiveringskort | Kortet signeras av röstlängdsstationen med tre algoritmer, enheten verifierar, valnämnden parar ihop kort och talong | B3, B7, B12, B14 |
| H7 | Manipulerad avbild eller uppstart | Secure Boot, TPM-bunden nyckel, dm-verity | B4 |
| H8 | Stulen enhet avslöjar nycklar | Nyckel per enhet i TPM, ingen delad hemlighet | B7 |
| H9 | Resultatfil byts ut under transport | Krypterat och signerat kuvert, signerat anslag på dörren, två personer bär, valnämnden verifierar | B2, B7, B15 |
| H10 | Logg ändras i efterhand | Hashkedjad logg | B7 |
| H11 | Insider med full åtkomst | Rollseparation, två personer vid kritiska moment, talonger, offentlig slut-hash, papper som facit | B7, B8, B12, B13 |
| H12 | Bakdörr i hårdvara eller firmware | Kan inte uteslutas. Därför får resultatet aldrig bero enbart på maskinen | B1 |
| H13 | Enheten slutar fungera | Reservrutin med vanliga valsedlar | – |
| H14 | Väljaren läser inte sin utskrift | Tydlig uppmaning på skärm, stor klartext på valsedeln | B1 |
| H15 | QR-koden säger något annat än klartexten | Revisionen läser klartexten, inte QR-koden | B8 |
| H16 | Röstköp och tvång | Röstning sker bara i bås i vallokal, inget kvitto som visar valet | – |
| H17 | USB-minnet läses, kopieras eller byts ut på vägen | Kuvert: ML-KEM-1024 + Classic McEliece 8192128 + ECDH P-521, AES-256-GCM i XChaCha20-Poly1305, signerat och bundet till val, distrikt och enhet | B15 |
| H18 | Kvantdator: förfalskade signaturer, eller "spara nu, knäck senare" | ML-DSA-87 + SLH-DSA-256f + P-521 där alla krävs, ML-KEM-1024 och Classic McEliece i kuvertet, 256-bitars chiffer, SHA-512 ‖ SHA3-512 | B14, B15, B16 |
| H19 | Fel i ett kryptobibliotek | Signaturer och nyckelutbyte vilar på tre oberoende algoritmer från olika matematiska familjer, chiffret och hashen på två | B14, B15, B16 |
| H20 | Kopierat kort används i flera enheter i samma distrikt | Valnämnden jämför korten mellan alla enheter. Upptäcks efter stängning, stoppas inte i båset | B19 |
| H21 | Omstart eller strömavbrott gör att använda kort fungerar igen eller att röster försvinner | Allt sparas krypterat före svar, ny nyckel varje gång, gammalt tillstånd går inte att återspela | B17 |
| H22 | Enheten visar fel valsedel | Valsedeln är signerad av valnämnden och dess hash ingår i kort, resultat och kuvert | B18 |
| H23 | Valsedlar läggs till eller tas bort ur urnan | Antalet i urnan räknas för hand och jämförs med antalet digitala röster | B8, B19 |

## Kända svagheter

- H20 upptäcks men stoppas inte i förväg (F12).
- Skyddet mot återspelning i H21 kräver att nyckelplatsen är en TPM. Prototypens fil räcker inte mot någon som kan skriva på hela disken.
- H12 och H14 går att minska men inte ta bort. De är skälet till att pappret är rösten.
- En prototyp i virtuella maskiner säger inget om fysisk säkerhet (förseglingar, transport, lagring).
- Hotmodellen är inte granskad av någon utomstående.
- Biblioteken för ML-DSA, SLH-DSA, ML-KEM och Classic McEliece är inte oberoende granskade (F11). H19 är skälet till att de aldrig används ensamma.
- Kvantsäkerheten gäller kryptografin. Den skyddar inte mot H1, H11 eller H12, där pappret fortfarande är facit.
