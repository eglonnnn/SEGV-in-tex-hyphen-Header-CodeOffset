# SEGV in tex-hyphen `Header::CodeOffset`

## Description

A segmentation fault vulnerability in tex-hyphen (denial-of-service). When `HyphenReader::Read()` loads a crafted `.hpb` file via `mmap`, the file header fields such as offsets and counts are used directly as memory addresses without any validation. A malformed or truncated file can cause out-of-bounds memory access, triggering a SEGV.

The crash occurs at `Header::CodeOffset()` line 79 in `hyphen_pattern_reader.cpp`, called through `CodeInfo::GetCodeInfo()` → `ProcessCodeInfo()` → `HyphenReader::Read()`.

## Affected version

tex-hyphen (OpenHarmony fork)

## Reproduction

This repository includes `poc_tex_hyphen_reader_segv.hpb`, a 1-byte crafted hyphenation pattern file that triggers the crash.

```bash
ASAN_OPTIONS=detect_leaks=0 \
/home/tex_hyphen_reader_fuzzer \
/home/poc_tex_hyphen_reader_segv.hpb
```

### Expected output

```
Attempt to mmap /tmp/tex_hyphen_hpb_XXXXXX
Magic: 61
min/max: 0/0 count 97
size of top level mappings: 97
AddressSanitizer:DEADLYSIGNAL
=================================================================
==...==ERROR: AddressSanitizer: SEGV on unknown address ...
The signal is caused by a READ memory access.
    #0 Header::CodeOffset() hyphen_pattern_reader.cpp:79:36
    #1 CodeInfo::GetCodeInfo() hyphen_pattern_reader.cpp:217:24
    #2 ProcessCodeInfo() hyphen_pattern_reader.cpp:426:22
    #3 HyphenReader::Read() hyphen_pattern_reader.cpp:442:5

SUMMARY: AddressSanitizer: SEGV in Header::CodeOffset
==...==ABORTING
```
