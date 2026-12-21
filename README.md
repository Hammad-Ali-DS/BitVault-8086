# BitVault

A console utility written entirely in 16-bit 8086 assembly for emu8086. It derives site-specific passwords from one master phrase and scores the strength of any password.

## Features

- **Derive a password:** enter a master phrase (max 32 chars) and a site name (max 16 chars) to get a 16-character password. The same input always gives the same output, so nothing has to be stored.
- **Check strength:** enter a password to get a score from 0 to 100 and a verdict (Weak, Fair, Strong).
- Hidden input: the master phrase and the password being checked show as `*`.

## How it works

**Derivation:** the program keeps four 16-bit state words. Each input character goes through XOR, ROL and ADD rounds across those words. After the input, 16 extra rounds spread the last characters through the whole state, then 16 more rounds each produce one output character. Six bits of state are used as an index into a 64-character table.

**Scoring:** 3 points per character (up to 20), 10 points per character class used (lowercase, uppercase, digit, symbol, tracked in a 4-bit mask), minus 5 points for each repeated character. Below 40 is Weak, below 70 is Fair, otherwise Strong.

## Run it

1. Open `bitvault.asm` in emu8086.
2. Click **Compile**, then **Run**.
3. Choose 1 (derive), 2 (check), or 3 (exit).

## Sample output

| Phrase | Site | Password |
|---|---|---|
| hello | gmail | `NbyLUWSu#xjpZhnU` |
| hello | github | `o3ZuiCqA8UxthTK4` |
| hellp | gmail | `blhx2u7kfGMWnlMH` |

| Password | Score | Verdict |
|---|---|---|
| abc | 19 | Weak |
| Password1 | 52 | Fair |
| Tr0ub4dor&3 | 73 | Strong |

## Assembly concepts used

Registers and flags, indexed memory addressing, bitwise instructions (XOR, ROL, OR, AND, SHR), lookup tables, loops, and DOS interrupts (INT 21h).

## Limitations

The mixer is an educational design, **not real cryptography**. Do not use it for real accounts. Use a standard key derivation function such as PBKDF2, bcrypt or Argon2 for that.

## Future work

Selectable output length, a no-symbols option, a diffusion test mode, and a 32-bit NASM port.

## Authors

Hammad Ali, Umair, Hammad Iqbal, Mehmood Iqbal

University project for Computer Organization & Assembly Language, The University of Lahore.
