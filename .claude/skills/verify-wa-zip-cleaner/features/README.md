# WA-ZIP Cleaner verification map

What a clinic worker sees and can do in the tool, and how to prove each part with `scripts/verify`. Read this before driving, then use the matching feature file as the recipe.

## Baseline preconditions

- `verify doctor` is ok on both lines.
- Every recipe starts on a PC that `verify launch` has just made. Names are free; two PCs with different names can run side by side.
- `verify prove` and `verify suite` use the names `clean`, `infected` and `suite`, so run one of each at a time.

## Driving conventions

- Start the tool through the `.bat` files, as the user does.
- `--answer QUESTION=TEXT` types TEXT once QUESTION is on screen. Leave TEXT empty for a bare Enter. "Press any key" and the offers to send something are answered with Enter unless an answer names them.
- A window that prints nothing for 180 seconds is closed and reported as stuck, with the question it was waiting on.

## Proof and skip reporting

- Name the screens and the files. A green screen alone is not proof: `prove` hashes every file before and after.
- Report what only real Windows can show as not checked. The list is in `../SKILL.md`.

## Feature entry contract

Each file has an H1, one paragraph, and exactly these H2 sections: `Sub-features`, `How to get to it (user POV)`, `Driving it with verify`, `Gotchas`. Screen titles go in backticks under `Sub-features`, starter files and switches under `How to get to it (user POV)`. `verify map` reads both from the tool's own code and fails when one is missing here or no longer exists.

## Features

- [Scan](./scan.md): what is wrong with this PC, without changing it.
- [Clean](./clean.md): Y moves what was found to quarantine, by Safe Mode when Windows is in the way.
- [Restore](./restore.md): put back what a clean-up moved.
- [Repair Windows](./repair.md): switch Windows Update and Windows Security back on.
- [Report](./report.md): send the maker a report, and the malware files, only when the user says so.
