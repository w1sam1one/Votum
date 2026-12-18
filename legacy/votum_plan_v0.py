import hashlib
from pathlib import Path

def sha512_hex(text: str) -> str:
    return hashlib.sha512(text.encode("utf-8")).hexdigest()

Robert = "Robert"
Johan  = "Johan"
Simon  = "Simon"

file_chosen_ones = []
file_those_who_chose_Robert = set()
file_those_who_chose_Johan  = set()
file_those_who_chose_Simon  = set()

while True:
    iwv = input("Do you want to vote? (yes/no): ").strip().lower()

    if iwv == "no":
        break
    if iwv != "yes":
        print("Please answer 'yes' or 'no'.")
        continue

    voters_name = input("What is your first name? ").strip().capitalize()
    voters_choice = input("Choose your favorite teacher? (Robert, Johan, Simon): ").strip()

    choice_norm = voters_choice.strip().lower().capitalize()

    if choice_norm not in {Robert, Johan, Simon}:
        print("Invalid choice.")
        continue

    sha_vote = sha512_hex(voters_name + choice_norm)

    # Spara rösten i "alla"
    file_chosen_ones.append(sha_vote)

    # Spara rösten i rätt kandidat-"fil" (set)
    if choice_norm == Robert:
        file_those_who_chose_Robert.add(sha_vote)
    elif choice_norm == Johan:
        file_those_who_chose_Johan.add(sha_vote)
    else:
        file_those_who_chose_Simon.add(sha_vote)

# ---- Statistik vid avslut ----
count_robert = len(file_those_who_chose_Robert)
count_johan  = len(file_those_who_chose_Johan)
count_simon  = len(file_those_who_chose_Simon)

total_votes = count_robert + count_johan + count_simon

def pct(part: int, whole: int) -> float:
    return (part / whole * 100.0) if whole > 0 else 0.0

print("\n--- Voting statistics ---")
print(f"Total votes: {total_votes}")
print(f"Robert: {count_robert} ({pct(count_robert, total_votes):.1f}%)")
print(f"Johan:  {count_johan} ({pct(count_johan, total_votes):.1f}%)")
print(f"Simon:  {count_simon} ({pct(count_simon, total_votes):.1f}%)")

# ---- Spara hashar till filer (efter statistiken) ----
output_dir = Path("/home/v/Documents/CERT/VOT")
output_dir.mkdir(parents=True, exist_ok=True)

def write_hashes(path: Path, hashes) -> None:
    with path.open("w", encoding="utf-8") as f:
        for h in hashes:
            f.write(h + "\n")

# Filnamn exakt som variabelnamnen (inga filändelser behövs på Linux)
write_hashes(output_dir / "file_chosen_ones", file_chosen_ones)
write_hashes(output_dir / "file_those_who_chose_Robert", sorted(file_those_who_chose_Robert))
write_hashes(output_dir / "file_those_who_chose_Johan",  sorted(file_those_who_chose_Johan))
write_hashes(output_dir / "file_those_who_chose_Simon",  sorted(file_those_who_chose_Simon))

print(f"\nSaved hash files to: {output_dir}")
