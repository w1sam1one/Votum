# Legacy

`votum_plan_v0.py` är den första skissen av räknemekanismen. Den sparas som historik och ska inte byggas vidare på.

Kända fel, som ledde till besluten i `docs/BESLUT.md`:

1. **Ingen valhemlighet.** Rösten lagras som `SHA512(namn + val)`. Med en namnlista och tre kandidater kan vem som helst räkna ut alla hashar och se vem som röstade på vad.
2. **Fel räkning.** Rösterna räknas ur mängder (`set`). Två väljare med samma förnamn och samma val blir en röst.
3. **Dubbelröstning.** Samma person kan rösta en gång per kandidat, eller byta namn.
4. **Ingen identifiering.** Namnet skrivs in för hand.
5. **Inget skydd av filerna.** Vem som helst med filåtkomst kan lägga till eller ta bort rader.
