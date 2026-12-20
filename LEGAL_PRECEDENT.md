# U.S. Legal Precedent for Clean-Room File-Format Interoperability

> **Disclaimer:** This document is a concise informational summary of publicly available U.S.
> statutes and court decisions. It is **not** legal advice; consult qualified counsel for
> legal questions regarding your own use.

This repository decodes `.hoot` telemetry files using independently written code derived
strictly from raw paired telemetry data files, without ever agreeing to a vendor EULA or
copying vendor code or documentation. Below is the core U.S. legal framework covering this
approach.

---

## 1. Copyright Does Not Protect Facts, Wire Formats, or Compatibility Constraints

- **`17 U.S.C. § 102(b)`**: Excludes any *"idea, procedure, process, system, method of
  operation, concept, principle, or discovery"* from copyright protection. Wire layouts,
  bit offsets, scaling factors, and compatibility specs are functional systems, not protected
  expression.
- ***Feist Publications, Inc. v. Rural Telephone Service Co.*, 499 U.S. 340 (1991)**:
  Raw facts (such as logged sensor measurements and wire constants) lack copyright protection.
- ***Computer Associates International, Inc. v. Altai, Inc.*, 982 F.2d 693 (2d Cir. 1992)**:
  Under the widely adopted Abstraction–Filtration–Comparison test, elements dictated by
  **external compatibility requirements** (hardware specs, software interfaces, and file-format
  standards) are filtered out as unprotectable.
- ***Lotus Development Corp. v. Borland International, Inc.*, 49 F.3d 807 (1st Cir. 1995),
  *aff'd by an equally divided Court*, 516 U.S. 233 (1996)**: Held that a functional command
  hierarchy is an uncopyrightable "method of operation" under § 102(b) (binding in the 1st
  Circuit; the 4–4 Supreme Court affirmance carries no nationwide precedential weight).
- ***Google LLC v. Oracle America, Inc.*, 593 U.S. 1 (2021)**: The Supreme Court held (6–2)
  that reusing functional software interface elements (Java API declaring code) to build an
  independent, interoperable implementation was fair use as a matter of law.

## 2. Reverse Engineering for Interoperability Is Protected

- ***Sega Enterprises Ltd. v. Accolade, Inc.*, 977 F.2d 1510 (9th Cir. 1992)**: Held that
  even disassembling copyrighted binaries is fair use as a matter of law where the party has
  a legitimate reason (interoperability) and no other means of accessing the unprotected
  functional elements.
- ***Sony Computer Entertainment, Inc. v. Connectix Corp.*, 203 F.3d 596 (9th Cir. 2000)**:
  Confirmed that intermediate copying of a copyrighted BIOS during reverse engineering to
  build an independent, competing platform is protected fair use.
- **`17 U.S.C. § 1201(f)` (DMCA, 1998)**: Carves out a statutory interoperability exemption
  to DMCA anti-circumvention (bypassing technological protection measures / TPMs), subject
  to statutory conditions. Because `.hoot` files involve **no TPM or encryption circumvention**,
  `§ 1201` is not even triggered here.

## 3. Trade Secret Law Explicitly Permits Independent Discovery & Reverse Engineering

- ***Kewanee Oil Co. v. Bicron Corp.*, 416 U.S. 470 (1974)**: The Supreme Court confirmed
  that trade secret law *"does not offer protection against discovery by fair and honest
  means, such as by independent invention, accidental disclosure, or by so-called reverse
  engineering"* (416 U.S. at 476).
- **Defend Trade Secrets Act (`18 U.S.C. § 1839(6)(B)`) & Uniform Trade Secrets Act (UTSA)**:
  `18 U.S.C. § 1839(6)(B)` explicitly excludes *"reverse engineering, independent derivation,
  or any other lawful means of acquisition"* from improper means; the **UTSA Commissioners'
  Comment to § 1** (and state enactments/case law) likewise treats reverse engineering and
  independent derivation as proper means.

## 4. Trademark Nominative Fair Use

- ***New Kids on the Block v. News America Publishing, Inc.*, 971 F.2d 302 (9th Cir. 1992)**:
  Naming product/brand marks (`Phoenix 6`, `TalonFX`, `CANcoder`, `Pigeon2`, `CANdle`,
  `CANivore`, `CTRE`) in plain text strictly to describe factual compatibility—without logos
  or any suggestion of sponsorship or endorsement—is protected **nominative fair use**.

## 5. Contract / EULA Boundaries (Two Independent Layers of Protection)

- ***Bowers v. Baystate Technologies, Inc.*, 320 F.3d 1317 (Fed. Cir. 2003)** (shrink-wrap)
  and ***Davidson & Associates v. Jung*, 422 F.3d 630 (8th Cir. 2005)** (click-wrap): Held
  that contractual anti-reverse-engineering clauses in software licenses are not preempted
  by federal copyright law and can be enforced **against parties who assented to them**
  (contrast ***Vault Corp. v. Quaid Software Ltd.*, 847 F.2d 255 (5th Cir. 1988)**, which
  invalidated a state shrink-wrap anti-reverse-engineering statute on preemption grounds).
- ***Specht v. Netscape Communications Corp.*, 306 F.3d 17 (2d Cir. 2002)**: Fundamental
  contract law requires mutual assent—a party who never agreed to a license is not bound by
  its terms.

### Why `hootlib` Is Covered Twice Over

1. **Layer 1 — Data-only analysis (even if you *did* agree to a software EULA):**
   Unlike *Sega* or *Connectix*, analyzing your own robot's output telemetry files (`.hoot` /
   `.wpilog`) never copies, decompiles, or disassembles vendor executables or bypasses TPMs.
   Wire layouts are unprotectable compatibility constraints (`§ 102(b)`, *Altai*), telemetry
   values are facts (*Feist*), and under a typical software EULA governing vendor *software*,
   reversing your own output data files doesn't touch vendor software in the first place.
2. **Layer 2 — Zero EULA assent (zero contract privity):**
   Because aggressive EULAs sometimes try to stretch beyond binaries to restrict protocols,
   formats, or vendor CLI tool outputs (*Bowers* / *Davidson*), building `hootlib` without
   ever downloading, installing, running, or assenting to any CTRE software or EULA removes
   contract privity completely (*Specht*)—making even the broadest click-wrap clause
   irrelevant.
