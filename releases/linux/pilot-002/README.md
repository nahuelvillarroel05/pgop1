# PGOPCore · Linux Pilot 002

An experimental command-line reviewer for small Python deliveries. You choose the plan and run trusted checks. The reviewer compares eight claims against the evidence you provide. In the example, two checks pass while the handoff says three passed. The plan is complete and the report stays on hold.

## Try it locally
Use a cooperative, trusted Ubuntu x86-64 environment with CPython 3.14 on PATH, local ext4, procfs and openat2. Tested on Ubuntu 26.04.1. Download both release assets to an empty directory. Check the ZIP against the independently approved digest.

```sh
sha256sum -c PGOPCore-Pilot-Linux-002.zip.sha256
python3.14 -I -m zipfile -e PGOPCore-Pilot-Linux-002.zip pilot-002
cd pilot-002
sh setup.sh ./reviewer
./reviewer/pilot demo sample
```

Expect HOLD. Two passes contradict three. Process state was never measured, so that claim is unaccredited. Read README.md for the two explicit gate checks. GUIDED.md shows how to observe your own change. The docs folder covers JSON, manual collection, agent handoffs, troubleshooting and removal.

## What changed
- Guided before and after capture with operator approval of the exact test script and case names.
- One source capture for up to 16 distinct symbol queries on a single Python file.
- Installation checks, panel guidance and explanations for review holds.

The installer uses the Python standard library. The kit includes two unchanged Apache-2.0 engine wheels, dev15 and dev19 v003. See LICENSE, NOTICE and manifests/ENGINES.md in the kit.

## Scope and support
Run only reviewed code. Python tests have your permissions. Keep reports private. Review eligibility is limited to the plan. The tool cannot establish complete coverage, independent custody or agent authorship. The limit is 256 KiB per captured file including ZIPs, with a separate 1 MiB combined expansion limit. No Windows, container or hosted runtime support is claimed for this pilot. The earlier Windows kit remains available on the repository's main branch.

This free pilot is experimental. Report problems or optional feedback in a public GitHub issue using a minimal synthetic example. Omit personal information, private logs, source and paths. Include the platform, pilot version, expected result and observed exit code.

Project page https://pgopcore.com/ · Repository https://github.com/nahuelvillarroel05/pgop1
