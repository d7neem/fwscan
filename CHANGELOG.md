# Changelog

All notable changes to this project will be documented in this file.

## [0.2.0] - 2026-12-13

### Added
- Expanded magic-byte signature catalog (`DTB`, `CramFS`, `JFFS2`, `UBIFS`, `ROMFS`, `bzip2`, `XZ`, `Zstandard`, `LZ4`, `7z`, `TAR`, `SQLite`, `PEM`, `JPEG`) with header validation.
- ELF header parser (`parse_elf_header`) and U-Boot legacy uImage parser (`parse_uboot_header`).
- Block-level Shannon entropy analysis (`--entropy`, `--block-size`) with high-entropy region merging.
- Security/configuration indicator extraction (`--indicators`) for URLs, IPv4 addresses, PEM markers, and system paths.
- Bounded safe extraction (`--extract DIR`) for embedded `gzip` and `zip` payloads with Zip Slip protection.
- Markdown (`--markdown`) and file output (`--out FILE`) reporting, plus SHA-256 and MD5 checksums.

## [0.1.0] - 2026-12-13

### Added
- Initial release with basic magic-byte signature scanning, string extraction, and JSON output.
