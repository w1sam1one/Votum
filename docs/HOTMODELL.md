# VOTUM – hotmodell (v0.1)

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
| H6 | Förfalskat aktiveringskort | Kortet signeras av röstlängdsstationen, enheten verifierar, valnämnden parar ihop kort och talong | B3, B7, B12 |
| H7 | Manipulerad avbild eller uppstart | Secure Boot, TPM-bunden nyckel, dm-verity | B4 |
| H8 | Stulen enhet avslöjar nycklar | Nyckel per enhet i TPM, ingen delad hemlighet | B7 |
| H9 | Resultatfil byts ut under transport | Signatur från enheten, två personer bär, valnämnden verifierar | B2, B7 |
| H10 | Logg ändras i efterhand | Hashkedjad logg | B7 |
| H11 | Insider med full åtkomst | Rollseparation, två personer vid kritiska moment, talonger, offentlig slut-hash, papper som facit | B7, B8, B12, B13 |
| H12 | Bakdörr i hårdvara eller firmware | Kan inte uteslutas. Därför får resultatet aldrig bero enbart på maskinen | B1 |
| H13 | Enheten slutar fungera | Reservrutin med vanliga valsedlar | – |
| H14 | Väljaren läser inte sin utskrift | Tydlig uppmaning på skärm, stor klartext på valsedeln | B1 |
| H15 | QR-koden säger något annat än klartexten | Revisionen läser klartexten, inte QR-koden | B8 |
| H16 | Röstköp och tvång | Röstning sker bara i bås i vallokal, inget kvitto som visar valet | – |

## Kända svagheter

- H12 och H14 går att minska men inte ta bort. De är skälet till att pappret är rösten.
- En prototyp i virtuella maskiner säger inget om fysisk säkerhet (förseglingar, transport, lagring).
- Hotmodellen är inte granskad av någon utomstående.
