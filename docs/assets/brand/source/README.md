# Diagram source

Edit [sources.json](sources.json) and [providers.json](providers.json) to update
the diagram labels and their order. Use the configuration identifiers from
`registerSources` and `registerProviderFactories` in `cmd/dnsweaver/setup.go`.
The build checks that every registered type appears once. The four SVG
templates preserve the weave, headers, wordmarks and banner art. Their
placeholders set the position and row spacing of the outlined labels.

From the repository root, run:

```sh
python3 scripts/build_brand_diagrams.py
python3 scripts/build_brand_diagrams.py --check
```

Use Python 3.10 or later, FreeType with WOFF2 support, HarfBuzz 4 or later
with its FreeType integration, and FFmpeg built with librsvg. The script reads
JetBrains Mono from the repository and uses local libraries. It exports six
outlined SVGs and the RGB social and OG PNGs, including the marketing site's
OG copy. The check compares every output byte-for-byte. Use the same
renderer versions for reproducible PNG bytes. The generator was verified
with Debian 13's FreeType 2.13.3, HarfBuzz 10.2.0, librsvg 2.60.0 and
FFmpeg 7.1.6.
