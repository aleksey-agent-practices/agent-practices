# Unicode Character Database 16.0.0 (vendored)

UnicodeData.txt, PropList.txt, DerivedCoreProperties.txt and DerivedAge.txt from the `Public/16.0.0/ucd`
directory on Unicode's web site. Each file is Unicode's own minus its full-line comments: the headers name
Unicode's web site, which the privacy gate flags as a host, and this repo does not widen a gate rule to carry them.
The data rows are unchanged. The files are © 2024 Unicode, Inc. and are used under the Unicode License v3 in
`LICENSE.txt`.

`scripts/gen-unicode-classes.py` pins two SHA-256 values for each file: `UPSTREAM` for the file as published, and
`VENDORED` for the copy here. To rebuild the copies, download the four files into a folder and run
`python3 -I scripts/gen-unicode-classes.py --import FOLDER`. It checks both hashes before it writes anything.

Who reads them:
- `scripts/gen-unicode-classes.py` writes the gate's `CLASS_TABLE` from them. CI runs it and fails on a diff.
- `tests/test_privacy_gate.py` parses them with its own parser. It checks the table against them, and checks them
  against the running Python's `unicodedata` and against hand-written lists.
